"""How the C functions of ``_spec.py`` map onto the public Python API of each scheme package.

The mapping is mechanical and follows PORTING.md:

* ``nc_<scheme>_<ps>_<method>``  ->  method ``<method>`` of the parameter-set object, which is
  looked up in the package as ``PARAMETER_SETS[<ps>]``, ``PARAMETER_SETS[<scheme>_<ps>]``,
  ``<scheme>_<ps>`` or ``<ps>``;
* ``nc_<scheme>_<name>`` (no parameter set)  ->  module-level function ``<scheme>_<name>``;
* Python arguments are the C inputs in C order (no output buffers, no lengths); results are the
  C outputs in C order.

Only what cannot follow that rule is written out below:

* the stateful classes (``Rijndael256``, ``AsconHash256`` / ``AsconXof128`` / ``AsconCxof128``,
  ``Hash``, ``Hmac``, ``HpkeContext``, ``keys.der.Reader``): with a native backend selected,
  constructing the public class yields a subclass defined here that keeps its state in a C
  structure and overrides every public method. The subclass uses nothing private of the pure
  class;
* ``WgcmIvgen`` and ``AeadNoncegen`` (their state is three public attributes);
* the run-time caps of the accordion modes and FAEST's ``validate_keypair`` length rule;
* ``hpke`` and ``keys``, whose Python API differs in shape from the C one (a suite is a tuple
  in Python and a structure in C; errors carry a code; keys, containers and parse results are
  named tuples in Python and structures of pointers in C). Their functions are listed one by
  one in ``_wire_hpke`` and ``_wire_keys``; each is still one or two calls of ``_ffi`` callers
  with public values (types, lengths, identifiers) converted here.

A C function without a Python counterpart is still made available (native-only); a public Python
operation without a C counterpart is guarded (reference-only). Nothing is skipped silently:
``wire_scheme`` returns the three lists and ``tests/test_native_cross.py`` checks them.
"""

import ctypes
import inspect
import keyword
import sys

from .. import backend as _backend
from ..common.errors import NcError
from . import _ffi, _rng, _spec

_INPUT_KINDS = ("in", "int", "size", "struct", "cstr", "pin", "uint")
_BUFFERS = (bytes, bytearray, memoryview)

# Module-level helpers that configure or describe a scheme and touch no key material: they are
# the same in every backend and are left alone.
NEUTRAL = {
    "accordion": {"get_caps", "set_max_bits_log2"},
    # NC_AEAD_AES_KWP_CTBYTES(n) is a macro in C: arithmetic on a public length, no function
    "aead": {"aes_kwp_ctbytes"},
}


def _n_inputs(params):
    return sum(1 for p in params if p[0] in _INPUT_KINDS)


def _caller(name):
    return _backend._library().caller(name)


def _find_parameter_set(module, scheme, ps):
    table = getattr(module, "PARAMETER_SETS", None)
    candidates = []
    if isinstance(table, dict):
        candidates += [table.get(ps), table.get(scheme + "_" + ps)]
    candidates += [module.__dict__.get(scheme + "_" + ps), module.__dict__.get(ps)]
    for obj in candidates:
        if obj is not None and not inspect.ismodule(obj) and not inspect.isclass(obj) \
                and not inspect.isroutine(obj) and callable(getattr(obj, "keypair", None)):
            return obj
    return None


class NativeParameterSet:
    """A parameter set that exists in the C library but has no pure-Python port (native-only)."""

    def __init__(self, scheme, ps):
        self.name = "%s_%s" % (scheme, ps)
        self._prefix = "NC_%s_%s_" % (scheme.upper(), ps.upper())

    def __repr__(self):
        return "<native-only parameter set %s>" % self.name

    def __getattr__(self, attr):
        # size constants (PUBLICKEYBYTES, ...) come from the loaded library
        if attr.isupper() and not attr.startswith("_") and (self._prefix + attr) in _spec.MACROS:
            return _backend._library().constant(self._prefix + attr)
        raise AttributeError(attr)


def _native_subclass(pure_cls, native_cls):
    """Make ``pure_cls(...)`` build a ``native_cls`` instance while a native mode is selected.

    Only ``__new__`` of the pure class is replaced; ``native_cls`` derives from ``pure_cls``, so
    ``isinstance`` checks keep working, and Python runs the subclass's ``__init__``.
    """
    def __new__(cls, *args, **kwargs):
        if cls is pure_cls and _backend.current() != "pure":
            _backend._library()                 # BackendUnavailableError instead of a pure object
            return object.__new__(native_cls)
        return object.__new__(cls)

    pure_cls.__new__ = staticmethod(__new__)
    native_cls.__name__ = pure_cls.__name__
    native_cls.__qualname__ = pure_cls.__qualname__ + "[native]"
    native_cls.__doc__ = pure_cls.__doc__


# ------------------------------------------------------- per-function adapters (public lengths)
def _accordion_adapter(module, c_name, native):
    # The pure port lets a caller LOWER the per-mode length caps at run time (set_max_bits_log2);
    # the C library has them as compile-time constants. Lengths are public, so the lowered cap is
    # enforced here, before the call; the compiled cap is still enforced by the C code itself.
    short = c_name[len("nc_accordion_"):]
    cap_key = "hctr2_r256" if short.startswith("hctr2_r256") else ("chctr2" if short.startswith("chctr2") else "hctr2")

    def call(key, tweak, data):
        cap = module.get_caps()[cap_key]
        for what, value in (("tweak", tweak), ("data", data)):
            if isinstance(value, _BUFFERS) and len(value) > cap:
                raise NcError("accordion: the %s is longer than the cap of this mode" % what)
        return native(key, tweak, data)

    call.c_name = c_name
    return call


def _faest_adapter(module, c_name, native):
    if not c_name.endswith("_validate_keypair"):
        return native
    prefix = "NC_FAEST_%s_" % c_name[len("nc_faest_"):-len("_validate_keypair")].upper()

    # "Keys of the wrong length are invalid (False)": a length is public, so it is decided here.
    def call(pk, sk):
        lib = _backend._library()
        for value, macro in ((pk, "PUBLICKEYBYTES"), (sk, "SECRETKEYBYTES")):
            if not isinstance(value, _BUFFERS):
                raise NcError("faest: keys must be bytes")
            if memoryview(value).nbytes != lib.constant(prefix + macro):
                return False
        return native(pk, sk)

    call.c_name = c_name
    return call


def _input_names(c_name):
    return [p[1] for p in _spec.FUNCTIONS[c_name][4] if p[0] in _INPUT_KINDS]


def _none_is_empty_adapter(module, c_name, native):
    # The symmetric ports accept None for an empty message / associated data / tweak, like a NULL
    # pointer with length 0 in C. Only inputs of variable length are concerned; a key is never None.
    variable = [p[0] == "in" and p[2] is None for p in _spec.FUNCTIONS[c_name][4] if p[0] in _INPUT_KINDS]
    if not any(variable):
        return native

    def call(*args):
        if None in args:
            args = tuple(b"" if (a is None and i < len(variable) and variable[i]) else a
                         for i, a in enumerate(args))
        return native(*args)

    call.c_name = c_name
    return call


def _accordion_chain(module, c_name, native):
    return _none_is_empty_adapter(module, c_name, _accordion_adapter(module, c_name, native))


def _context_and_prehash_adapter(module, c_name, native):
    """ML-DSA and SLH-DSA: argument errors are NcError also for the verify functions.

    The C verify functions return one "non-zero" for a bad argument and for a bad signature. The
    Python API separates the two: a context string of more than 255 bytes, an unknown pre-hash
    function or a digest of the wrong length raise NcError; only a signature that does not verify
    is False. All of these are public values (lengths and an algorithm identifier), so they are
    checked here. A pre-hash function may also be given by its ACVP name, as in the pure port.
    """
    names = _input_names(c_name)
    scheme = _spec.FUNCTIONS[c_name][0]
    core = sys.modules.get(type(_find_parameter_set(module, scheme, _spec.FUNCTIONS[c_name][1])).__module__)
    by_name = getattr(core, "_PREHASH_BY_NAME", {})
    table = getattr(core, "_PREHASH", {})
    i_ctx = names.index("ctx") if "ctx" in names else None
    alg_name = "hashalg" if scheme == "mldsa" else "ph"
    i_alg = names.index(alg_name) if alg_name in names and (scheme == "slhdsa" or "ph" in names) else None
    i_digest = names.index("ph") if scheme == "mldsa" and "ph" in names else None
    if i_ctx is None and i_alg is None:
        return native
    if i_alg is not None and (not by_name or not table):
        raise _backend.BackendError("newciphers.%s: the pre-hash tables moved; update _schemes.py" % scheme)

    def call(*args):
        if len(args) == len(names):
            if i_ctx is not None:
                ctx = args[i_ctx]
                if isinstance(ctx, _BUFFERS) and len(ctx) > 255:
                    raise NcError("%s: context string longer than 255 bytes" % scheme)
            if i_alg is not None:
                alg = args[i_alg]
                if isinstance(alg, str):
                    alg = by_name.get(alg)
                if isinstance(alg, bool) or not isinstance(alg, int) or alg not in table:
                    raise NcError("%s: unknown pre-hash function" % scheme)
                if i_digest is not None:
                    digest = args[i_digest]
                    if isinstance(digest, _BUFFERS) and len(digest) != table[alg][2]:
                        raise NcError("%s: the digest has the wrong length for this pre-hash function" % scheme)
                args = args[:i_alg] + (int(alg),) + args[i_alg + 1:]
        return native(*args)

    call.c_name = c_name
    return call


def _ed25519_adapter(module, c_name, native):
    """Ed25519ctx / Ed25519ph: a bad context is NcError also for the verify functions.

    The C verify functions return one "non-zero" for a bad argument and for a bad signature. The
    Python API separates the two (PORTING.md): a context of more than 255 bytes, and an empty
    context for Ed25519ctx, raise NcError; only a signature that does not verify is False. The
    length of the context is public, so it is checked here.
    """
    names = _input_names(c_name)
    if "ctx" not in names:
        return native
    i_ctx = names.index("ctx")
    needs_ctx = c_name.endswith("_ctx")

    def call(*args):
        if len(args) == len(names):
            ctx = args[i_ctx]
            if isinstance(ctx, _BUFFERS):
                n = memoryview(ctx).nbytes
                if n > 255:
                    raise NcError("ed25519: the context must be at most 255 bytes, got %d" % n)
                if needs_ctx and n == 0:
                    raise NcError("ed25519: Ed25519ctx needs a context of 1 to 255 bytes")
        return native(*args)

    call.c_name = c_name
    return call


_ADAPTERS = {"accordion": _accordion_chain, "ed25519": _ed25519_adapter, "faest": _faest_adapter, "ascon": _none_is_empty_adapter,
             "wgcm": _none_is_empty_adapter, "mldsa": _context_and_prehash_adapter,
             "slhdsa": _context_and_prehash_adapter, "aead": _none_is_empty_adapter}


# ------------------------------------------------------------------- Rijndael-256: context
def _wire_rijndael256(module, report, make_dispatcher=None, native_call=None):
    pure_cls = module.Rijndael256
    block_bytes = 32

    class NativeRijndael256(pure_cls):
        __slots__ = ("_ctx",)

        def __init__(self, key):
            self._ctx = None
            struct = _ffi.Struct(_backend._library(), "nc_rijndael256_ctx")
            _caller("nc_rijndael256_init")(struct, key)      # NcError for a wrong type or length
            self._ctx = struct

        def _struct(self):
            if self._ctx is None:
                raise NcError("Rijndael-256: the context was cleared")
            return self._ctx

        def encrypt_block(self, block):
            return _caller("nc_rijndael256_encrypt_block")(self._struct(), block)

        def decrypt_block(self, block):
            return _caller("nc_rijndael256_decrypt_block")(self._struct(), block)

        def encrypt_blocks(self, data):
            struct = self._struct()
            if not isinstance(data, _BUFFERS):
                raise NcError("Rijndael-256: the data must be bytes")
            view = memoryview(data).cast("B")
            if view.nbytes % block_bytes:
                raise NcError("Rijndael-256: the data length must be a multiple of 32 bytes")
            enc = _caller("nc_rijndael256_encrypt_block")
            # each slice is copied into a private buffer by the binding and wiped after the call
            return b"".join([enc(struct, view[i:i + block_bytes]) for i in range(0, view.nbytes, block_bytes)])

        def clear(self):
            if self._ctx is not None:
                _caller("nc_rijndael256_clear")(self._ctx)   # wipes the expanded key
                self._ctx = None

    public = {n for n, f in inspect.getmembers(pure_cls, inspect.isfunction) if not n.startswith("_")}
    missing = public - set(vars(NativeRijndael256))
    if missing:
        raise _backend.BackendError("Rijndael256 has public methods without a native counterpart: %s"
                                    % ", ".join(sorted(missing)))
    _native_subclass(pure_cls, NativeRijndael256)
    report["native"].update({
        "Rijndael256()": "nc_rijndael256_init", "Rijndael256.encrypt_block": "nc_rijndael256_encrypt_block",
        "Rijndael256.encrypt_blocks": "nc_rijndael256_encrypt_block",
        "Rijndael256.decrypt_block": "nc_rijndael256_decrypt_block", "Rijndael256.clear": "nc_rijndael256_clear"})
    # rijndael256_init / _encrypt_block / _decrypt_block / _clear are thin wrappers over the class
    names = {"rijndael256_init", "rijndael256_encrypt_block", "rijndael256_decrypt_block", "rijndael256_clear"}
    for fn_name in names:
        if not callable(getattr(module, fn_name, None)):
            raise _backend.BackendError("newciphers.rijndael256.%s is missing" % fn_name)
        report["native"]["rijndael256." + fn_name] = "nc_" + fn_name
    return {"nc_" + n for n in names}, names


# ------------------------------------------------------------------ Ascon: incremental API
def _wire_ascon(module, report, make_dispatcher=None, native_call=None):
    hash_cls, xof_cls, cxof_cls = module.AsconHash256, module.AsconXof128, module.AsconCxof128

    class _Native:
        """Shared part: the sponge state lives in one ``nc_ascon_hash_ctx``."""

        __slots__ = ()
        _KIND = None

        def _start(self, *init_args):
            self._ctx = None
            struct = _ffi.Struct(_backend._library(), "nc_ascon_hash_ctx")
            _caller("nc_ascon_%s_init" % self._KIND)(struct, *init_args)
            self._ctx = struct

        def _struct(self, finished="the state was cleared"):
            if self._ctx is None:
                raise NcError("Ascon: %s" % finished)
            return self._ctx

        def copy(self):
            """An independent copy of the current state."""
            twin = object.__new__(type(self))
            twin._ctx = None
            if self._ctx is not None:
                struct = _ffi.Struct(_backend._library(), "nc_ascon_hash_ctx")
                # nc_ascon.h: "Contexts may be copied with plain assignment"
                ctypes.memmove(ctypes.byref(struct.fields), ctypes.byref(self._ctx.fields),
                               ctypes.sizeof(struct.fields))
                twin._ctx = struct
            return twin

        def clear(self):
            """Wipe the state (``nc_ascon_hash_clear``); the object cannot be used afterwards."""
            if self._ctx is not None:
                _caller("nc_ascon_hash_clear")(self._ctx)
                self._ctx = None

    class NativeHash(_Native, hash_cls):
        __slots__ = ("_ctx",)
        _KIND = "hash256"

        def __init__(self, data=None):
            self._start()
            if data is not None:
                self.update(data)

        def update(self, data):
            _caller("nc_ascon_hash256_update")(self._struct("the computation is finished"), data)
            return self

        def final(self):
            out = _caller("nc_ascon_hash256_final")(self._struct("the computation is finished"))
            self.clear()        # the C function has wiped the context already
            return out

    class _NativeXofOps(_Native):
        __slots__ = ()

        def absorb(self, data):
            _caller("nc_ascon_%s_absorb" % self._KIND)(self._struct(), data)   # NcError after a squeeze
            return self

        def squeeze(self, outlen):
            return _caller("nc_ascon_%s_squeeze" % self._KIND)(self._struct(), outlen)

    class NativeXof(_NativeXofOps, xof_cls):
        __slots__ = ("_ctx",)
        _KIND = "xof128"

        def __init__(self):
            self._start()

    class NativeCxof(_NativeXofOps, cxof_cls):
        __slots__ = ("_ctx",)
        _KIND = "cxof128"

        def __init__(self, cs=None):
            self._start(b"" if cs is None else cs)    # more than 256 bytes: NcError from the C code

    for pure_cls, native_cls in ((hash_cls, NativeHash), (xof_cls, NativeXof), (cxof_cls, NativeCxof)):
        public = {n for n, f in inspect.getmembers(pure_cls, inspect.isfunction) if not n.startswith("_")}
        have = set()
        for klass in native_cls.__mro__:
            if klass is pure_cls:
                break
            have |= set(vars(klass))
        if public - have:
            raise _backend.BackendError("%s has public methods without a native counterpart: %s"
                                        % (pure_cls.__name__, ", ".join(sorted(public - have))))
        _native_subclass(pure_cls, native_cls)
    report["native"].update({
        "AsconHash256()": "nc_ascon_hash256_init", "AsconHash256.update": "nc_ascon_hash256_update",
        "AsconHash256.final": "nc_ascon_hash256_final", "AsconXof128()": "nc_ascon_xof128_init",
        "AsconXof128.absorb": "nc_ascon_xof128_absorb", "AsconXof128.squeeze": "nc_ascon_xof128_squeeze",
        "AsconCxof128()": "nc_ascon_cxof128_init", "AsconCxof128.absorb": "nc_ascon_cxof128_absorb",
        "AsconCxof128.squeeze": "nc_ascon_cxof128_squeeze", "Ascon*.clear": "nc_ascon_hash_clear"})
    claimed = {"nc_ascon_hash_clear"}
    for kind, ops in (("hash256", ("init", "update", "final")), ("xof128", ("init", "absorb", "squeeze")),
                      ("cxof128", ("init", "absorb", "squeeze"))):
        claimed |= {"nc_ascon_%s_%s" % (kind, op) for op in ops}
    return claimed, set()


# ----------------------------------------------------------------------- wGCM: IV generator
def _wire_wgcm_ivgen(module, report, make_dispatcher=None, native_call=None):
    cls = module.WgcmIvgen
    pure_init, pure_next = cls.__dict__["__init__"], cls.__dict__["next"]

    # The Python object stays the holder of the generator state, which is public (the fixed
    # field, a counter, a flag; IVs are public values). The C structure exists for one call.
    def __init__(self, fixed=None):
        if _backend.current() == "pure":
            return pure_init(self, fixed)
        lib = _backend._library()
        struct = _ffi.Struct(lib, "nc_wgcm_ivgen")
        if fixed is None:
            lib.caller("nc_wgcm_ivgen_init_random")(struct)
        else:
            lib.caller("nc_wgcm_ivgen_init_deterministic")(struct, fixed)
        f = struct.fields
        self.fixed, self.count, self.random = bytes(f.fixed), int(f.count), int(f.random)

    def next(self):
        if _backend.current() == "pure":
            return pure_next(self)
        lib = _backend._library()
        struct = _ffi.Struct(lib, "nc_wgcm_ivgen")
        f = struct.fields
        fixed, count, random = self.fixed, self.count, self.random
        if not isinstance(fixed, (bytes, bytearray)) or len(fixed) != len(f.fixed) \
                or not isinstance(count, int) or not 0 <= count < (1 << 64) or random not in (0, 1):
            raise NcError("wGCM: the IV generator state is invalid")
        f.fixed[:] = list(fixed)
        f.count = count
        f.random = int(random)
        iv = lib.caller("nc_wgcm_ivgen_next")(struct)   # NcError once the invocation limit is reached
        self.count = int(f.count)
        return iv

    __init__.__doc__, next.__doc__ = pure_init.__doc__, pure_next.__doc__
    __init__.newciphers_pure, next.newciphers_pure = pure_init, pure_next
    cls.__init__, cls.next = __init__, next
    report["native"].update({"WgcmIvgen()": "nc_wgcm_ivgen_init_deterministic / nc_wgcm_ivgen_init_random",
                             "WgcmIvgen.next": "nc_wgcm_ivgen_next"})
    names = {"wgcm_ivgen_init_deterministic", "wgcm_ivgen_init_random", "wgcm_ivgen_next"}
    for fn_name in names:
        if not callable(getattr(module, fn_name, None)):
            raise _backend.BackendError("newciphers.wgcm.%s is missing" % fn_name)
        report["native"]["wgcm." + fn_name] = "nc_" + fn_name
    return {"nc_" + n for n in names}, names


# ------------------------------------------------------------ shared helpers of the wiring
def _nbytes(value):
    return memoryview(value).nbytes


def _check_methods(pure_cls, native_cls):
    """Every public method of the pure class must be overridden by the native one."""
    public = {n for n, f in inspect.getmembers(pure_cls, inspect.isfunction) if not n.startswith("_")}
    have = set()
    for klass in native_cls.__mro__:
        if klass is pure_cls:
            break
        have |= set(vars(klass))
    if public - have:
        raise _backend.BackendError("%s has public methods without a native counterpart: %s"
                                    % (pure_cls.__name__, ", ".join(sorted(public - have))))


def _named(c_name, fn):
    fn.c_name = c_name
    return fn


def _c_names(report):
    """The C functions that the report of a scheme names."""
    return {n for value in report["native"].values() for n in value.replace("/", " ").split()}


def _install(make_dispatcher, report, scheme, owners, name, c_name, native, qual=None):
    """Replace the function ``name`` (found in the first of ``owners`` that has it) by a
    dispatcher in every owner that holds the same object. ``native`` takes exactly the Python
    parameters of the pure function."""
    pure = None
    for owner in owners:
        pure = owner.__dict__.get(name)
        if pure is not None:
            break
    if not inspect.isfunction(pure):
        raise _backend.BackendError("newciphers.%s: the function %s moved; update _schemes.py" % (scheme, name))
    qual = qual or "%s.%s" % (scheme, name)
    disp = make_dispatcher(qual, pure, _named(c_name, native), len(inspect.signature(pure).parameters))
    for owner in owners:
        if owner.__dict__.get(name) is pure:
            setattr(owner, name, disp)
    report["native"][qual] = c_name
    return disp


# ----------------------------------------------------------------------------- hash
def _hash_adapter(module, c_name, native):
    native = _none_is_empty_adapter(module, c_name, native)
    if c_name not in ("nc_hash_digest_len", "nc_hash_block_len"):
        return native

    # "0 for an unknown identifier": something that is no identifier at all is unknown too
    def call(id):
        if isinstance(id, bool) or not isinstance(id, int) or not -(1 << 31) <= id < (1 << 31):
            return 0
        return native(id)

    call.c_name = c_name
    return call


def _wire_hash(module, report, make_dispatcher, native_call):
    pure_cls = module.Hash
    hash_id = module.HashId

    class NativeHash(pure_cls):
        """The state lives in one ``nc_hash_ctx``; it is wiped by ``final`` and ``clear``."""

        def __init__(self, id):
            self._ctx = None
            struct = _ffi.Struct(_backend._library(), "nc_hash_ctx")
            _caller("nc_hash_init")(struct, id)         # NcError: wrong type, unknown identifier
            self._ctx = struct
            self._id = hash_id(int(id))

        def _struct(self):
            if self._ctx is None:
                raise NcError("nc_hash: context is not initialised (already finished or cleared)")
            return self._ctx

        def update(self, data):
            _caller("nc_hash_update")(self._struct(), b"" if data is None else data)   # NcError after a squeeze

        def final(self):
            out = _caller("nc_hash_final")(self._struct())   # NcError on an XOF; the context stays usable
            self.clear()                                      # the C function has wiped the context already
            return out

        def squeeze(self, outlen):
            return _caller("nc_hash_squeeze")(self._struct(), outlen)   # NcError on a fixed-length hash

        def copy(self):
            twin = object.__new__(type(self))
            twin._ctx = None
            twin._id = self._id
            struct = _ffi.Struct(_backend._library(), "nc_hash_ctx")
            _caller("nc_hash_copy")(struct, self._struct())
            twin._ctx = struct
            return twin

        def clear(self):
            if self._ctx is not None:
                _caller("nc_hash_clear")(self._ctx)
                self._ctx = None

    _check_methods(pure_cls, NativeHash)
    _native_subclass(pure_cls, NativeHash)
    report["native"].update({
        "Hash()": "nc_hash_init", "Hash.update": "nc_hash_update", "Hash.final": "nc_hash_final",
        "Hash.squeeze": "nc_hash_squeeze", "Hash.copy": "nc_hash_copy", "Hash.clear": "nc_hash_clear"})
    return {"nc_hash_init", "nc_hash_update", "nc_hash_final", "nc_hash_squeeze", "nc_hash_copy",
            "nc_hash_clear"}, set()


# ------------------------------------------------------------------------------ kdf
def _hmac_tag_check(id, tag):
    """FIPS 198-1 section 5 as nc_kdf.h applies it: a tag has min(L / 2, 16) .. L bytes. The
    C functions answer "non-zero" for a bad length and for a wrong tag alike; the Python API
    raises NcError for the first (a length is public) and returns False only for the second."""
    if isinstance(id, bool) or not isinstance(id, int):
        raise NcError("nc_kdf: the hash identifier must be an integer")
    if not isinstance(tag, _BUFFERS):
        raise NcError("nc_kdf: tag must be bytes")
    digest = _caller("nc_hash_digest_len")(id) if -(1 << 31) <= id < (1 << 31) else 0
    if digest == 0:
        raise NcError("nc_kdf: %r is not a fixed-length hash identifier" % (id,))
    if not min(digest // 2, 16) <= _nbytes(tag) <= digest:
        raise NcError("nc_kdf: tag length %d not accepted" % _nbytes(tag))


def _kdf_adapter(module, c_name, native):
    native = _none_is_empty_adapter(module, c_name, native)
    if c_name != "nc_kdf_hmac_verify":
        return native

    def call(id, tag, key, msg):
        _hmac_tag_check(id, b"" if tag is None else tag)
        return native(id, tag, key, msg)

    call.c_name = c_name
    return call


def _wire_kdf(module, report, make_dispatcher, native_call):
    pure_cls = module.Hmac

    class NativeHmac(pure_cls):
        """The keyed state lives in one ``nc_kdf_hmac_ctx``; wiped by ``final``, ``final_verify``
        and ``clear``."""

        def __init__(self, id, key):
            self._ctx = None
            struct = _ffi.Struct(_backend._library(), "nc_kdf_hmac_ctx")
            _caller("nc_kdf_hmac_init")(struct, id, b"" if key is None else key)
            self._ctx = struct
            self._id = id

        def _struct(self):
            if self._ctx is None:
                raise NcError("nc_kdf: HMAC context is not initialised (already finished or cleared)")
            return self._ctx

        def update(self, data):
            _caller("nc_kdf_hmac_update")(self._struct(), b"" if data is None else data)

        def final(self):
            try:
                return _caller("nc_kdf_hmac_final")(self._struct())
            finally:
                self.clear()        # the C function wipes the context, also when it fails

        def final_verify(self, tag):
            struct = self._struct()
            try:
                tag = b"" if tag is None else tag
                _hmac_tag_check(self._id, tag)
                return _caller("nc_kdf_hmac_final_verify")(struct, tag)
            finally:
                self.clear()

        def copy(self):
            twin = object.__new__(type(self))
            twin._ctx = None
            twin._id = self._id
            struct = _ffi.Struct(_backend._library(), "nc_kdf_hmac_ctx")
            _caller("nc_kdf_hmac_copy")(struct, self._struct())
            twin._ctx = struct
            return twin

        def clear(self):
            if self._ctx is not None:
                _caller("nc_kdf_hmac_clear")(self._ctx)
                self._ctx = None

    _check_methods(pure_cls, NativeHmac)
    _native_subclass(pure_cls, NativeHmac)
    report["native"].update({
        "Hmac()": "nc_kdf_hmac_init", "Hmac.update": "nc_kdf_hmac_update", "Hmac.final": "nc_kdf_hmac_final",
        "Hmac.final_verify": "nc_kdf_hmac_final_verify", "Hmac.copy": "nc_kdf_hmac_copy",
        "Hmac.clear": "nc_kdf_hmac_clear"})
    return {"nc_kdf_hmac_init", "nc_kdf_hmac_update", "nc_kdf_hmac_final", "nc_kdf_hmac_final_verify",
            "nc_kdf_hmac_copy", "nc_kdf_hmac_clear"}, set()


# ----------------------------------------------------------------------------- aead
def _wire_aead_noncegen(module, report, make_dispatcher, native_call):
    cls = module.AeadNoncegen
    pure_init, pure_next = cls.__dict__["__init__"], cls.__dict__["next"]

    # As for WgcmIvgen: the Python object holds the generator state, which is public (a fixed
    # field, a counter, a flag; nonces are public values). The C structure exists for one call.
    def __init__(self, fixed=None):
        if _backend.current() == "pure":
            return pure_init(self, fixed)
        lib = _backend._library()
        struct = _ffi.Struct(lib, "nc_aead_noncegen")
        if fixed is None:
            lib.caller("nc_aead_noncegen_init_random")(struct)
        else:
            lib.caller("nc_aead_noncegen_init_deterministic")(struct, fixed)
        f = struct.fields
        self.fixed, self.count, self.random = bytes(f.fixed), int(f.count), int(f.random)

    def next(self):
        if _backend.current() == "pure":
            return pure_next(self)
        lib = _backend._library()
        struct = _ffi.Struct(lib, "nc_aead_noncegen")
        f = struct.fields
        fixed, count, random = self.fixed, self.count, self.random
        if not isinstance(fixed, (bytes, bytearray)) or len(fixed) != len(f.fixed) \
                or isinstance(count, bool) or not isinstance(count, int) or not 0 <= count < (1 << 64) \
                or random not in (0, 1):
            raise NcError("aead: the nonce generator state is invalid")
        f.fixed[:] = list(fixed)
        f.count = count
        f.random = int(random)
        nonce = lib.caller("nc_aead_noncegen_next")(struct)   # NcError once the limit is reached
        self.count = int(f.count)
        return nonce

    __init__.__doc__, next.__doc__ = pure_init.__doc__, pure_next.__doc__
    __init__.newciphers_pure, next.newciphers_pure = pure_init, pure_next
    cls.__init__, cls.next = __init__, next
    report["native"].update({
        "AeadNoncegen()": "nc_aead_noncegen_init_deterministic / nc_aead_noncegen_init_random",
        "AeadNoncegen.next": "nc_aead_noncegen_next"})
    names = {"aead_noncegen_init_deterministic", "aead_noncegen_init_random", "aead_noncegen_next"}
    for fn_name in names:
        if not callable(getattr(module, fn_name, None)):
            raise _backend.BackendError("newciphers.aead.%s is missing" % fn_name)
        report["native"]["aead." + fn_name] = "nc_" + fn_name
    return {"nc_" + n for n in names}, names


# ----------------------------------------------------------------------------- ecdh
def _ecdh_adapter(module, c_name, native):
    if not c_name.endswith("_validate_public"):
        return native
    macro = "NC_ECDH_%s_PUBLICKEYBYTES" % c_name[len("nc_ecdh_"):-len("_validate_public")].upper()

    # A key of the wrong length (or something that is no byte string) is simply not a valid
    # public key: False, as in the pure port. The length is public, so it is decided here.
    def call(pk):
        if not isinstance(pk, _BUFFERS) or _nbytes(pk) != _backend._library().constant(macro):
            return False
        return native(pk)

    call.c_name = c_name
    return call


# ----------------------------------------------------------------------------- hpke
def _wire_hpke(module, report, make_dispatcher, native_call):
    core = sys.modules[module.HpkeContext.__module__]
    pure_ctx = module.HpkeContext
    HpkeError, HpkeSuite = module.HpkeError, module.HpkeSuite
    ERR_FAIL, ERR_UNSUPPORTED, ERR_RNG = module.ERR_FAIL, module.ERR_UNSUPPORTED, module.ERR_RNG
    owners = (module, core)

    def run(c_name, *args):
        """One C call; a failure becomes HpkeError with the C return code. An argument that the
        binding refuses before the call (wrong type) is ERR_FAIL, as in the pure port."""
        _rng.forget_failure()
        try:
            return _caller(c_name)(*args)
        except HpkeError:
            raise
        except NcError as e:
            code = getattr(e, "code", None)
            raise HpkeError(code if isinstance(code, int) else ERR_FAIL, str(e)) from None
        except Exception:
            if _rng.hook_failed():      # the test RNG hook raised: the C function saw an RNG failure
                raise HpkeError(ERR_RNG, "random number generator failed") from None
            raise

    def is_id(value):
        return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFF

    def need_id(value, what):
        if not is_id(value):
            raise HpkeError(ERR_UNSUPPORTED, "unknown %s" % what)
        return int(value)

    def suite_of(suite):
        """(HpkeSuite, nc_hpke_suite structure) of a (kem, kdf, aead) triple."""
        try:
            kem, kdf, aead = suite
        except (TypeError, ValueError):
            raise HpkeError(ERR_FAIL, "suite must be (kem, kdf, aead)") from None
        if not (is_id(kem) and is_id(kdf) and is_id(aead)):
            raise HpkeError(ERR_UNSUPPORTED, "unknown algorithm in the suite")
        struct = _ffi.Struct(_backend._library(), "nc_hpke_suite")
        struct.fields.kem, struct.fields.kdf, struct.fields.aead = kem, kdf, aead
        return HpkeSuite(int(kem), int(kdf), int(aead)), struct

    def e(value):       # None stands for an empty byte string
        return b"" if value is None else value

    # ---- the context: its state is one nc_hpke_ctx owned by the object
    def test_view(self, field, length):
        """KAT access to a secret field of the context (the tests compare key, base nonce and
        exporter secret with the published vectors). Not an API: refused in the strict mode."""
        if _backend.current() == "native":
            raise _backend.ReferenceOnlyError(
                "newciphers: reading the secrets of an HPKE context is a test facility; select the "
                "backend 'native+reference' or 'pure' to use it")
        struct = self._ctx
        if struct.get("role") == 0 or length == 0:
            return b""
        cls = type(struct.fields)
        return ctypes.string_at(ctypes.addressof(struct.fields) + getattr(cls, field).offset, length)

    class NativeHpkeContext(pure_ctx):
        """An encryption context whose keys never leave the C structure ``nc_hpke_ctx``."""

        def __init__(self, *args, **kwargs):
            raise _backend.ReferenceOnlyError(
                "newciphers: an HPKE context is created by hpke_setup_sender, hpke_setup_receiver or "
                "hpke_key_schedule; building one from raw keys exists only in the pure-Python reference")

        # the pure class reads these names; here they are views of the C structure
        @property
        def _role(self):
            return self._ctx.get("role")

        @property
        def _seq(self):
            return self._ctx.get("seq")

        @_seq.setter
        def _seq(self, value):
            # the sequence number is public; the known-answer tests jump to a later message
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < (1 << 64):
                raise NcError("hpke: the sequence number must be an integer of 64 bits")
            self._ctx.fields.seq = value

        @property
        def _suite(self):
            return self._native_suite

        @property
        def _key(self):
            return test_view(self, "key", _caller("nc_hpke_aead_nk")(self._native_suite.aead))

        @property
        def _base_nonce(self):
            return test_view(self, "base_nonce", _caller("nc_hpke_aead_nn")(self._native_suite.aead))

        @property
        def _exporter_secret(self):
            return test_view(self, "exporter_secret", _caller("nc_hpke_kdf_nh")(self._native_suite.kdf))

        def seal(self, aad, pt):
            return run("nc_hpke_context_seal", self._ctx, e(aad), e(pt))

        def open(self, aad, ct):
            return run("nc_hpke_context_open", self._ctx, e(aad), e(ct))

        def export(self, exporter_context, outlen):
            return run("nc_hpke_context_export", self._ctx, outlen, e(exporter_context))

        def clear(self):
            _caller("nc_hpke_context_clear")(self._ctx)     # wipes; the context refuses every later call

    _check_methods(pure_ctx, NativeHpkeContext)
    _native_subclass(pure_ctx, NativeHpkeContext)

    def new_context(suite):
        ctx = object.__new__(NativeHpkeContext)
        ctx._native_suite = suite
        ctx._ctx = _ffi.Struct(_backend._library(), "nc_hpke_ctx")
        return ctx

    report["native"].update({
        "HpkeContext.seal": "nc_hpke_context_seal", "HpkeContext.open": "nc_hpke_context_open",
        "HpkeContext.export": "nc_hpke_context_export", "HpkeContext.clear": "nc_hpke_context_clear"})
    wrappers = {"hpke_context_seal", "hpke_context_open", "hpke_context_export", "hpke_context_clear"}
    for fn_name in wrappers:     # thin wrappers over the methods of the class
        if not callable(getattr(module, fn_name, None)):
            raise _backend.BackendError("newciphers.hpke.%s is missing" % fn_name)
        report["native"]["hpke." + fn_name] = "nc_" + fn_name

    def install(name, native, c_name=None):
        _install(make_dispatcher, report, "hpke", owners, name, c_name or "nc_" + name, native)

    # ---- lookups: 0 / False for an identifier the library does not have
    def lookup(c_name, miss):
        def call(ident):
            return _caller(c_name)(ident) if is_id(ident) else miss
        return call

    for short in ("kem_nsecret", "kem_nenc", "kem_npk", "kem_nsk", "kem_nrandom", "kdf_nh", "aead_nk",
                  "aead_nn", "aead_nt"):
        install("hpke_" + short, lookup("nc_hpke_" + short, 0))
    for short in ("kem_has_auth", "kdf_is_one_stage"):
        install("hpke_" + short, lookup("nc_hpke_" + short, False))

    def suite_flag(c_name):
        def call(suite):
            try:
                _, struct = suite_of(suite)
            except NcError:
                return False
            return _caller(c_name)(struct)
        return call

    install("hpke_suite_is_supported", suite_flag("nc_hpke_suite_is_supported"))
    install("hpke_suite_is_provisional", suite_flag("nc_hpke_suite_is_provisional"))

    # ---- keys
    install("hpke_generate_key_pair", lambda kem: run("nc_hpke_generate_key_pair", need_id(kem, "KEM")))
    install("hpke_derive_key_pair", lambda kem, ikm: run("nc_hpke_derive_key_pair", need_id(kem, "KEM"), e(ikm)))
    install("hpke_public_from_private",
            lambda kem, sk: run("nc_hpke_public_from_private", need_id(kem, "KEM"), sk))
    install("hpke_deserialize_public_key",
            lambda kem, data: run("nc_hpke_deserialize_public_key", need_id(kem, "KEM"), data))
    install("hpke_deserialize_private_key",
            lambda kem, data: run("nc_hpke_deserialize_private_key", need_id(kem, "KEM"), data))
    install("hpke_kdf_derive", lambda kdf, outlen, ikm: run("nc_hpke_kdf_derive", need_id(kdf, "KDF"), outlen, e(ikm)))
    install("hpke_kem_encap_derand",
            lambda kem, pkR, skS, ikmE: run("nc_hpke_kem_encap_derand", need_id(kem, "KEM"), pkR, skS, e(ikmE)))
    install("hpke_kem_decap",
            lambda kem, enc, skR, pkS=None: run("nc_hpke_kem_decap", need_id(kem, "KEM"), enc, skR, pkS))

    # ---- key schedule and setup: the C functions fill a context structure
    def key_schedule(suite, role, mode, shared_secret, info=b"", psk=b"", psk_id=b"", trace=None):
        s, struct = suite_of(suite)
        ctx = new_context(s)
        kat = _ffi.Struct(_backend._library(), "nc_hpke_kat_trace")
        try:
            run("nc_hpke_key_schedule", ctx._ctx, struct, role, mode, e(shared_secret), e(info), e(psk),
                e(psk_id), kat)
            if trace is not None:   # known-answer tests: the intermediate values, as Python bytes
                base, cls = ctypes.addressof(kat.fields), type(kat.fields)
                trace.key_schedule_context = ctypes.string_at(
                    base + cls.key_schedule_context.offset, kat.get("key_schedule_context_len"))
                trace.secret = ctypes.string_at(base + cls.secret.offset, kat.get("secret_len"))
        finally:
            kat.wipe()
        return ctx

    def setup_sender(suite, mode, pkR, info=b"", psk=b"", psk_id=b"", skS=None):
        s, struct = suite_of(suite)
        ctx = new_context(s)
        enc = run("nc_hpke_setup_sender", ctx._ctx, struct, mode, pkR, e(info), e(psk), e(psk_id), skS)
        return enc, ctx

    def setup_sender_derand(suite, mode, pkR, info, psk, psk_id, skS, ikmE):
        s, struct = suite_of(suite)
        ctx = new_context(s)
        enc = run("nc_hpke_setup_sender_derand", ctx._ctx, struct, mode, pkR, e(info), e(psk), e(psk_id),
                  skS, e(ikmE))
        return enc, ctx

    def setup_receiver(suite, mode, enc, skR, info=b"", psk=b"", psk_id=b"", pkS=None):
        s, struct = suite_of(suite)
        ctx = new_context(s)
        run("nc_hpke_setup_receiver", ctx._ctx, struct, mode, enc, skR, e(info), e(psk), e(psk_id), pkS)
        return ctx

    install("hpke_key_schedule", key_schedule)
    install("hpke_setup_sender", setup_sender)
    install("hpke_setup_sender_derand", setup_sender_derand)
    install("hpke_setup_receiver", setup_receiver)

    # ---- single-shot
    def single(c_name, keys, auth):
        # seal(suite, pkR, info, aad, pt, ...), open(suite, enc, skR, info, aad, ct, ...): the
        # first ``keys`` arguments and, in the Auth modes, the last one are keys; None stands
        # for an empty byte string only in the others
        def call(suite, *args):
            _, struct = suite_of(suite)
            last = len(args) - 1 if auth else len(args)
            return run(c_name, struct, *[a if (i < keys or i >= last) else e(a) for i, a in enumerate(args)])
        return call

    for short in ("seal", "open", "seal_psk", "open_psk", "seal_auth", "open_auth", "seal_auth_psk",
                  "open_auth_psk"):
        install("hpke_" + short, single("nc_hpke_" + short, 1 if short.startswith("seal") else 2, "auth" in short))

    claimed = {n for n, f in _spec.FUNCTIONS.items() if f[0] == "hpke"}
    missing = sorted(claimed - _c_names(report))
    if missing:
        raise _backend.BackendError("newciphers.hpke: no Python operation for %s" % ", ".join(missing))
    return claimed, wrappers


# ----------------------------------------------------------------------------- keys
_KEYS_CODES = {-1: "arg", -2: "buffer", -3: "format", -4: "unsupported", -5: "length", -6: "mismatch",
               -7: "rng", -8: "auth"}


def _wire_keys(module, report, make_dispatcher, native_call):
    name = module.__name__
    alg_m, der, pem, pkix, check, env, hier = (sys.modules[name + "." + m] for m in (
        "alg", "der", "pem", "pkix", "check", "envelope", "hierarchy"))
    KeysError, Alg, AlgInfo = module.KeysError, module.Alg, module.AlgInfo
    PrivateKey = module.PrivateKey

    def run(c_name, *args):
        """One C call; a failure becomes KeysError with the name of the C error code. What the
        binding refuses before the call (a wrong type) is an invalid argument."""
        try:
            return _caller(c_name)(*args)
        except KeysError:
            raise
        except NcError as e:
            raise KeysError(_KEYS_CODES.get(getattr(e, "code", None), "arg"), str(e)) from None

    def run_rng(c_name, *args):
        """The same for the functions that draw randomness through HPKE: a failing test RNG
        hook is the error "rng", as in the pure port."""
        _rng.forget_failure()
        try:
            return run(c_name, *args)
        except NcError:
            raise
        except Exception:
            if _rng.hook_failed():
                raise KeysError("rng", "the random number generator failed") from None
            raise

    def struct(type_name):
        return _ffi.Struct(_backend._library(), type_name)

    def const(macro):
        return _backend._library().constant(macro)

    def buf(value, what, lo=0, hi=None):
        """Type and length check of the pure port (``arg`` / ``length``), without a copy."""
        if not isinstance(value, _BUFFERS):
            raise KeysError("arg", "%s must be bytes" % what)
        n = _nbytes(value)
        if n < lo or (hi is not None and n > hi):
            raise KeysError("length", "%s has the wrong length" % what)
        return value

    def pin(s, field, value):
        try:
            s.set_buffer(field, value)
        except NcError as e:
            raise KeysError("arg", str(e)) from None

    def install(owner, fn_name, c_name, native):
        qual = "keys.%s" % fn_name if owner is module or module.__dict__.get(fn_name) is owner.__dict__.get(fn_name) \
            else "keys.%s.%s" % (owner.__name__.rsplit(".", 1)[-1], fn_name)
        _install(make_dispatcher, report, "keys", (owner, module), fn_name, c_name, native, qual)

    # ---- algorithm table: the rows of the C library
    python_rows = {a.alg: a for a in module.ALGS}

    def info_of(row):
        if row is None:
            return None
        kinds = {const("NC_KEYS_KIND_KEM"): alg_m.KEM, const("NC_KEYS_KIND_SIG"): alg_m.SIG,
                 const("NC_KEYS_KIND_DH"): alg_m.DH}
        formats = {const("NC_KEYS_SKFMT_NONE"): alg_m.SKFMT_NONE,
                   const("NC_KEYS_SKFMT_SEED_CHOICE"): alg_m.SKFMT_SEED_CHOICE,
                   const("NC_KEYS_SKFMT_RAW"): alg_m.SKFMT_RAW, const("NC_KEYS_SKFMT_CURVE"): alg_m.SKFMT_CURVE}
        info = AlgInfo(Alg(row.get("id")), row.text("name"), row.text("std_name"), kinds[row.get("kind")],
                       formats[row.get("sk_format")], row.text("oid_text"), row.data("oid"),
                       row.get("pk_len"), row.get("sk_len"), row.get("seed_len"))
        # The answer is the row of the C library. The Python table has the same row (both are
        # generated from one source); its object is returned, so that ``alg_info(a.alg) is a``
        # holds in every mode. A difference means that library and package do not belong together.
        own = python_rows.get(info.alg)
        if own != info:
            raise _backend.BackendError("newciphers.keys: the algorithm table of the native library differs "
                                        "from the one of this package (%s)" % info.name)
        return own

    def alg_number(alg):
        """The number of an algorithm identifier; None if it is not one."""
        try:
            return int(Alg(alg))
        except ValueError:
            return None

    def need_alg(alg):
        number = alg_number(alg)
        if number is None:
            raise KeysError("arg", "unknown algorithm")
        return number

    def alg_info(alg):
        number = alg_number(alg)
        return None if number is None else info_of(_caller("nc_keys_alg_get")(number))

    def alg_from_name(name):
        if type(name) is not str:
            return None
        try:
            number = _caller("nc_keys_alg_from_name")(name)
        except NcError:         # not a short ASCII text: no algorithm has such a name
            return None
        return Alg(number) if number else None

    def alg_from_oid(oid):
        number = _caller("nc_keys_alg_from_oid")(oid if isinstance(oid, _BUFFERS) else bytes(oid))
        return Alg(number) if number else None

    install(alg_m, "alg_info", "nc_keys_alg_get", alg_info)
    install(alg_m, "alg_from_name", "nc_keys_alg_from_name", alg_from_name)
    install(alg_m, "alg_from_oid", "nc_keys_alg_from_oid", alg_from_oid)

    # the pure port has the table as the tuple ALGS; the C library has an accessor by index
    def alg_at(index):
        return info_of(_caller("nc_keys_alg_at")(index))

    module.keys_alg_at = make_dispatcher("keys.keys_alg_at", None, _named("nc_keys_alg_at", alg_at), 1)
    report["native"]["keys.keys_alg_at"] = "nc_keys_alg_at"
    report["native_only"].append("keys.keys_alg_at")

    # ---- DER
    pure_reader = der.Reader

    class NativeReader(pure_reader):
        """The cursor is one ``nc_keys_der_reader``; it points into a buffer this object owns."""

        def __init__(self, buf):
            self.buf = bytes(buf)
            self._r = struct("nc_keys_der_reader")
            run("nc_keys_der_init", self._r, self.buf)

        @property
        def pos(self):
            return self._r.get("pos")

        @pos.setter
        def pos(self, value):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= len(self.buf):
                raise KeysError("arg", "position outside the input")
            self._r.fields.pos = value

        def at_end(self):
            return run("nc_keys_der_at_end", self._r)

        def read(self):
            tag, val = run("nc_keys_der_read", self._r)
            return tag, val or b""

        def expect(self, tag):
            return run("nc_keys_der_expect", self._r, tag) or b""

    _check_methods(pure_reader, NativeReader)
    _native_subclass(pure_reader, NativeReader)
    report["native"].update({
        "keys.der.Reader()": "nc_keys_der_init", "keys.der.Reader.read": "nc_keys_der_read",
        "keys.der.Reader.expect": "nc_keys_der_expect", "keys.der.Reader.at_end": "nc_keys_der_at_end"})

    def get_bits(val):
        bits, unused = run("nc_keys_der_get_bits", val)
        return bits or b"", unused

    def header(tag, content_len):
        # tag and at most five length octets
        return run("nc_keys_der_put_header", 6, tag, content_len)

    def tlv(tag, content):
        content = content if isinstance(content, _BUFFERS) else bytes(content)
        n = _nbytes(content)
        if run("nc_keys_der_tlv_len", n) == 0:
            raise KeysError("arg", "cannot encode")
        return header(tag, n) + (run("nc_keys_der_put_bytes", n, content) if n else b"")

    install(der, "get_uint", "nc_keys_der_get_uint", lambda val: run("nc_keys_der_get_uint", val))
    install(der, "check_oid", "nc_keys_der_check_oid", lambda val: run("nc_keys_der_check_oid", val))
    install(der, "get_bits", "nc_keys_der_get_bits", get_bits)
    install(der, "check_tree", "nc_keys_der_check_tree", lambda buf: run("nc_keys_der_check_tree", buf))
    install(der, "header", "nc_keys_der_put_header", header)
    install(der, "tlv", "nc_keys_der_tlv_len / nc_keys_der_put_header / nc_keys_der_put_bytes", tlv)

    # ---- PEM
    def pem_encode(label, data):
        if not isinstance(label, str):
            raise KeysError("arg", "invalid PEM label")
        data = data if isinstance(data, _BUFFERS) else bytes(data)
        # 0 for an invalid label: the encoder then reports the error itself
        return run("nc_keys_pem_encode", label, data, run("nc_keys_pem_len", label, _nbytes(data)) + 1)

    def pem_decode(label, text):
        if not isinstance(label, str):
            raise KeysError("arg", "invalid PEM label")
        if isinstance(text, str):
            try:
                text = text.encode("ascii")
            except UnicodeEncodeError:
                raise KeysError("format", "malformed PEM: non-ASCII text") from None
        elif not isinstance(text, _BUFFERS):
            text = bytes(text)
        return run("nc_keys_pem_decode", label, text, run("nc_keys_pem_decoded_max", _nbytes(text)))

    install(pem, "encode", "nc_keys_pem_len / nc_keys_pem_encode", pem_encode)
    install(pem, "decode", "nc_keys_pem_decoded_max / nc_keys_pem_decode", pem_decode)

    # ---- SubjectPublicKeyInfo, PKCS#8, raw container
    forms = {pkix.SEED: "NC_KEYS_FORM_SEED", pkix.EXPANDED: "NC_KEYS_FORM_EXPANDED",
             pkix.BOTH: "NC_KEYS_FORM_BOTH", pkix.RAW: "NC_KEYS_FORM_RAW"}

    def private_struct(key):
        """``nc_keys_private`` for a ``PrivateKey``: numbers, and the addresses and lengths of
        its byte strings. The checks of form, lengths and consistency are the C library's."""
        if not isinstance(key, PrivateKey):
            raise KeysError("arg", "PrivateKey expected")
        alg = key.alg
        if isinstance(alg, bool) or not isinstance(alg, int) or not 0 <= alg < (1 << 31):
            raise KeysError("arg", "unknown algorithm")
        s = struct("nc_keys_private")
        try:
            s.fields.alg = int(alg)
            s.fields.form = const(forms[key.form]) if isinstance(key.form, str) and key.form in forms else 0
            pin(s, "seed", key.seed)
            pin(s, "key", key.key)
            pin(s, "pub", key.public)
            s.fields.has_attributes = 1 if key.has_attributes else 0
        except BaseException:
            s.wipe()
            raise
        return s

    def spki_parse(data):
        s = struct("nc_keys_spki_raw")
        try:
            run("nc_keys_spki_parse", data, s)
            v = s.views
            return pkix.SpkiRaw(v["oid"], v["params"], v["key"] or b"", s.get("unused_bits"))
        finally:
            s.wipe()

    def spki_encode(alg, pk):
        number = need_alg(alg)
        return run("nc_keys_spki_encode", number, pk, run("nc_keys_spki_len", number))

    def spki_decode(data):
        number, pk = run("nc_keys_spki_decode", data)
        return Alg(number), pk or b""

    def pkcs8_parse(data):
        s = struct("nc_keys_pkcs8_raw")
        try:
            run("nc_keys_pkcs8_parse", data, s)
            v = s.views
            return pkix.Pkcs8Raw(s.get("version"), v["oid"], v["params"], v["private_key"] or b"",
                                 v["attributes"], v["public_key"])
        finally:
            s.wipe()

    def pkcs8_encode(key):
        s = private_struct(key)
        try:
            return run("nc_keys_pkcs8_encode", s, run("nc_keys_pkcs8_len", s))
        finally:
            s.wipe()

    form_names = {}

    def pkcs8_decode(data):
        if not form_names:
            form_names.update({const(macro): text for text, macro in forms.items()})
        s = struct("nc_keys_private")
        try:
            run("nc_keys_pkcs8_decode", data, s)
            v = s.views
            return PrivateKey(Alg(s.get("alg")), form_names[s.get("form")], v["seed"], v["key"], v["pub"],
                              bool(s.get("has_attributes")))
        finally:
            s.wipe()

    def raw_encode(alg, is_private, key):
        number = alg_number(alg)
        if number is None or not isinstance(is_private, bool):
            raise KeysError("arg", "invalid argument")
        buf(key, "key")
        return run("nc_keys_raw_encode", number, int(is_private), key, run("nc_keys_raw_len", _nbytes(key)))

    def raw_decode(data):
        number, is_private, key = run("nc_keys_raw_decode", data)
        return Alg(number), bool(is_private), key or b""

    install(pkix, "spki_parse", "nc_keys_spki_parse", spki_parse)
    install(pkix, "spki_encode", "nc_keys_spki_len / nc_keys_spki_encode", spki_encode)
    install(pkix, "spki_decode", "nc_keys_spki_decode", spki_decode)
    install(pkix, "pkcs8_parse", "nc_keys_pkcs8_parse", pkcs8_parse)
    install(pkix, "pkcs8_encode", "nc_keys_pkcs8_len / nc_keys_pkcs8_encode", pkcs8_encode)
    install(pkix, "pkcs8_decode", "nc_keys_pkcs8_decode", pkcs8_decode)
    install(pkix, "raw_encode", "nc_keys_raw_len / nc_keys_raw_encode", raw_encode)
    install(pkix, "raw_decode", "nc_keys_raw_decode", raw_decode)

    # ---- import checks (each needs its scheme: libraries nc_keys_mlkem / _mldsa / _slhdsa)
    def importer(c_name):
        def call(key):
            s = private_struct(key)
            try:
                return run(c_name, s)       # a failing RNG hook propagates unchanged, as in the pure port
            finally:
                s.wipe()
        return call

    for scheme in ("mlkem", "mldsa", "slhdsa"):
        install(check, scheme + "_import", "nc_keys_%s_import" % scheme, importer("nc_keys_%s_import" % scheme))

    # ---- envelope
    def info_of_container(data):
        """(WrappedInfo, capacity that unwrapping needs) of a container. Public data only."""
        buf(data, "container")
        s = struct("nc_keys_wrapped_info")
        try:
            run("nc_keys_wrapped_parse", data, s)
            v, f = s.views, s.fields
            method = s.get("method")
            suite = None if method == env.METHOD_KWP else env.Suite(int(f.suite.kem), int(f.suite.kdf),
                                                                    int(f.suite.aead))
            header = bytes(memoryview(data).cast("B")[:s.get("header_len")])
            info = env.WrappedInfo(s.get("version"), method, suite, s.get("key_alg"), s.get("key_form"),
                                   v["key_id"] or b"", v["kek_id"] or b"", v["enc"] or b"", v["ct"] or b"", header)
            return info, s.get("key_cap")
        finally:
            s.wipe()

    def number(value, what):
        if isinstance(value, bool) or not isinstance(value, int) or not -(1 << 31) <= value < (1 << 31):
            raise KeysError("arg", "%s must be an integer" % what)
        return int(value)

    def wrap_to_struct(to):
        """``nc_keys_wrap_to`` for a ``WrapTo``; only the fields of its method are filled."""
        if not isinstance(to, env.WrapTo):
            raise KeysError("arg", "WrapTo expected")
        kek_id = buf(to.kek_id, "kek_id", 0, env.MAX_IDBYTES)
        s = struct("nc_keys_wrap_to")
        try:
            s.fields.method = number(to.method, "method")
            pin(s, "kek_id", kek_id)
            if to.method == env.METHOD_KWP:
                pin(s, "kek", buf(to.kek, "kek", env.KEKBYTES, env.KEKBYTES))
            elif to.method in (env.METHOD_HPKE_BASE, env.METHOD_HPKE_PSK):
                try:
                    kem, kdf, aead = to.suite
                except (TypeError, ValueError):
                    raise KeysError("arg", "HPKE suite not available") from None
                for ident in (kem, kdf, aead):
                    if isinstance(ident, bool) or not isinstance(ident, int) or not 0 <= ident <= 0xFFFF:
                        raise KeysError("unsupported", "HPKE suite not available")
                # Identifiers are public: the question is put to the library first, so that an
                # unavailable suite is reported before the keys are looked at, as in the pure port.
                probe = struct("nc_hpke_suite")
                probe.fields.kem, probe.fields.kdf, probe.fields.aead = kem, kdf, aead
                if not _caller("nc_hpke_suite_is_supported")(probe) or aead == const("NC_HPKE_AEAD_EXPORT_ONLY"):
                    raise KeysError("unsupported", "HPKE suite not available")
                s.fields.suite.kem, s.fields.suite.kdf, s.fields.suite.aead = kem, kdf, aead
                pin(s, "pk", buf(to.pk, "recipient public key"))
                if to.method == env.METHOD_HPKE_PSK:
                    if to.psk is None or to.psk_id is None:
                        raise KeysError("arg", "the PSK mode needs psk and psk_id")
                    pin(s, "psk", buf(to.psk, "psk"))
                    pin(s, "psk_id", buf(to.psk_id, "psk_id"))
            else:
                raise KeysError("arg", "unknown wrapping method")
        except BaseException:
            s.wipe()
            raise
        return s

    def unwrap_with_struct(with_, info):
        """``nc_keys_unwrap_with`` for the method of the container. A container that is not of
        the kind the caller holds keys for is refused here, as in the pure port and in C."""
        if info.method == env.METHOD_KWP:
            if with_.kek is None or with_.sk is not None or with_.psk is not None:
                raise KeysError("auth", "wrong key or modified container")
            fill = (("kek", buf(with_.kek, "kek", env.KEKBYTES, env.KEKBYTES)),)
        else:
            want_psk = info.method == env.METHOD_HPKE_PSK
            if with_.sk is None or with_.kek is not None or (with_.psk is not None) != want_psk:
                raise KeysError("auth", "wrong key or modified container")
            fill = (("sk", buf(with_.sk, "sk")),)
            if want_psk:
                if with_.psk_id is None:
                    raise KeysError("auth", "wrong key or modified container")
                fill += (("psk", buf(with_.psk, "psk")), ("psk_id", buf(with_.psk_id, "psk_id")))
        s = struct("nc_keys_unwrap_with")
        try:
            for field, value in fill:
                pin(s, field, value)
        except BaseException:
            s.wipe()
            raise
        return s

    def wrap(to, key, key_alg=0, key_form=env.FORM_OPAQUE, key_id=b""):
        if not isinstance(to, env.WrapTo):
            raise KeysError("arg", "WrapTo expected")
        buf(key, "key", 1, env.MAX_KEYBYTES)
        buf(key_id, "key_id", 0, env.MAX_IDBYTES)
        to_s = wrap_to_struct(to)
        meta = struct("nc_keys_wrap_meta")
        try:
            try:
                meta.fields.key_alg = number(int(key_alg), "key_alg")
            except (TypeError, ValueError):
                raise KeysError("arg", "key_alg must be an algorithm number") from None
            meta.fields.key_form = number(key_form, "key_form")
            pin(meta, "key_id", key_id)
            cap = run("nc_keys_wrapped_len", to_s, _nbytes(key_id), _nbytes(key))
            return run_rng("nc_keys_wrap", to_s, meta, key, cap)
        finally:
            to_s.wipe()
            meta.wipe()

    def unwrap(with_, data):
        if not isinstance(with_, env.UnwrapWith):
            raise KeysError("arg", "UnwrapWith expected")
        info, key_cap = info_of_container(data)
        with_s = unwrap_with_struct(with_, info)
        seen = struct("nc_keys_wrapped_info")
        try:
            return run("nc_keys_unwrap", with_s, data, key_cap, seen), info
        finally:
            with_s.wipe()
            seen.wipe()

    def rewrap(with_, to, data):
        if not isinstance(with_, env.UnwrapWith):
            raise KeysError("arg", "UnwrapWith expected")
        info, _ = info_of_container(data)
        with_s = unwrap_with_struct(with_, info)
        try:
            to_s = wrap_to_struct(to)
        except BaseException:
            with_s.wipe()
            raise
        try:
            return run_rng("nc_keys_rewrap", with_s, to_s, data, run("nc_keys_rewrap_bufsize", to_s, data))
        finally:
            with_s.wipe()
            to_s.wipe()

    def kwp_wrap(kek, key):
        buf(kek, "kek", env.KEKBYTES, env.KEKBYTES)
        buf(key, "key", 1, env.MAX_KEYBYTES)
        return run("nc_keys_kwp_wrap", kek, key, (_nbytes(key) + 7) // 8 * 8 + 8)

    def kwp_unwrap(kek, ct):
        buf(ct, "ciphertext", 16, env.MAX_KEYBYTES + 16)
        buf(kek, "kek", env.KEKBYTES, env.KEKBYTES)
        try:
            return _caller("nc_keys_kwp_unwrap")(kek, ct, _nbytes(ct) - 8)
        except NcError:
            raise KeysError("auth", "wrong key or modified container") from None

    install(env, "wrapped_parse", "nc_keys_wrapped_parse", lambda data: info_of_container(data)[0])
    install(env, "wrap", "nc_keys_wrapped_len / nc_keys_wrap", wrap)
    install(env, "unwrap", "nc_keys_wrapped_parse / nc_keys_unwrap", unwrap)
    install(env, "rewrap", "nc_keys_rewrap_bufsize / nc_keys_rewrap", rewrap)
    install(env, "kwp_wrap", "nc_keys_kwp_wrap", kwp_wrap)
    install(env, "kwp_unwrap", "nc_keys_kwp_unwrap", kwp_unwrap)

    # ---- key hierarchy. The checks of the pure port run first (public values: types, lengths,
    # the hash identifier), so that both backends name the same error.
    digests = {hier.SHA256: 32, hier.SHA384: 48, hier.SHA512: 64}

    def derive_args(purpose, key_id, epoch, outlen):
        if isinstance(purpose, str):
            purpose = purpose.encode("utf-8")
        for value, what, lo, hi in ((purpose, "purpose", 1, hier.MAX_PURPOSEBYTES),
                                    (key_id, "key_id", 0, hier.MAX_KEYIDBYTES)):
            buf(value, what, lo, hi)
        if not isinstance(epoch, int) or isinstance(epoch, bool) or not 0 <= epoch < 1 << 64:
            raise KeysError("arg", "epoch must be an integer of 64 bits")
        if not isinstance(outlen, int) or isinstance(outlen, bool) or not 1 <= outlen < 1 << 32:
            raise KeysError("length", "invalid output length")
        return purpose

    def derive_info(purpose, key_id=b"", epoch=0, outlen=32):
        purpose = derive_args(purpose, key_id, epoch, outlen)
        return run("nc_keys_derive_info", purpose, key_id, epoch, outlen, const("NC_KEYS_DERIVE_MAX_INFOBYTES"))

    def derive(master, purpose, key_id=b"", epoch=0, outlen=32, hash=hier.DEFAULT_HASH):
        if isinstance(hash, bool) or not isinstance(hash, int) or hash not in digests:
            raise KeysError("unsupported", "hash must be SHA-256, SHA-384 or SHA-512")
        buf(master, "master", hier.MIN_MASTERBYTES, hier.MAX_MASTERBYTES)
        purpose = derive_args(purpose, key_id, epoch, outlen)
        if outlen > 255 * digests[hash]:
            raise KeysError("length", "output longer than 255 * HashLen")
        return run("nc_keys_derive", int(hash), master, purpose, key_id, epoch, outlen)

    install(hier, "derive_info", "nc_keys_derive_info", derive_info)
    install(hier, "derive", "nc_keys_derive", derive)

    claimed = {n for n, f in _spec.FUNCTIONS.items() if f[0] == "keys"}
    missing = sorted(claimed - _c_names(report))
    if missing:
        raise _backend.BackendError("newciphers.keys: no Python operation for %s" % ", ".join(missing))
    return claimed, set()


_ADAPTERS.update({"hash": _hash_adapter, "kdf": _kdf_adapter, "ecdh": _ecdh_adapter})
_SPECIAL = {"rijndael256": _wire_rijndael256, "wgcm": _wire_wgcm_ivgen, "ascon": _wire_ascon,
            "hash": _wire_hash, "kdf": _wire_kdf, "aead": _wire_aead_noncegen, "hpke": _wire_hpke,
            "keys": _wire_keys}


# ----------------------------------------------------------------------------- the wiring
def wire_scheme(module, scheme, make_dispatcher, native_call):
    report = {"native": {}, "reference_only": [], "native_only": []}
    functions = {n: f for n, f in _spec.FUNCTIONS.items() if f[0] == scheme}
    claimed, handled_names = set(), set()
    if scheme in _SPECIAL:
        claimed, handled_names = _SPECIAL[scheme](module, report, make_dispatcher, native_call)
    adapter = _ADAPTERS.get(scheme)

    objects = {}     # parameter set -> object
    bound = {}       # id(object) -> set of method names bound natively
    for c_name in sorted(functions):
        _, ps, method, policy, params = functions[c_name]
        if c_name in claimed:
            continue
        native = native_call(c_name)
        if adapter is not None:
            native = adapter(module, c_name, native)
        n_inputs = _n_inputs(params)
        if ps is not None:
            if ps not in objects:
                obj = _find_parameter_set(module, scheme, ps)
                if obj is None:  # the C library has a parameter set the pure port does not have
                    obj = NativeParameterSet(scheme, ps)
                    for alias in (scheme + "_" + ps, ps):
                        if alias.isidentifier() and not keyword.iskeyword(alias) and alias not in module.__dict__:
                            setattr(module, alias, obj)
                    table = getattr(module, "PARAMETER_SETS", None)
                    if isinstance(table, dict):
                        table.setdefault(ps, obj)
                    report["native_only"].append("%s (whole parameter set)" % obj.name)
                objects[ps] = obj
            obj = objects[ps]
            pure = getattr(obj, method, None)
            if pure is not None and not callable(pure):
                raise _backend.BackendError("newciphers.%s: %s.%s is not callable" % (scheme, ps, method))
            qual = "%s.%s.%s" % (scheme, ps, method)
            setattr(obj, method, make_dispatcher(qual, pure, native, n_inputs))
            bound.setdefault(id(obj), set()).add(method)
            if pure is None and not isinstance(obj, NativeParameterSet):
                report["native_only"].append(qual)
            report["native"][qual] = c_name
        else:
            attr = "%s_%s" % (scheme, method)
            pure = module.__dict__.get(attr)
            if pure is not None and not inspect.isfunction(pure):
                raise _backend.BackendError("newciphers.%s.%s is not a function" % (scheme, attr))
            disp = make_dispatcher("%s.%s" % (scheme, attr), pure, native, n_inputs)
            owners = [module]
            if pure is not None:
                home = sys.modules.get(pure.__module__)
                if home is not None and home is not module and home.__dict__.get(attr) is pure:
                    owners.append(home)   # the defining submodule: internal calls take the same route
            else:
                report["native_only"].append("%s.%s" % (scheme, attr))
            for owner in owners:
                setattr(owner, attr, disp)
            handled_names.add(attr)
            report["native"]["%s.%s" % (scheme, attr)] = c_name

    # ---- public operations that exist only in pure Python: guard them
    seen = set()
    for ps, obj in objects.items():
        if isinstance(obj, NativeParameterSet) or id(obj) in seen:
            continue
        seen.add(id(obj))
        for name, fn in inspect.getmembers(type(obj), inspect.isfunction):
            if name.startswith("_") or name in bound.get(id(obj), ()):
                continue
            qual = "%s.%s.%s" % (scheme, ps, name)
            setattr(obj, name, make_dispatcher(qual, getattr(obj, name), None, 0))
            report["reference_only"].append(qual)
    neutral = NEUTRAL.get(scheme, set())
    for name in getattr(module, "__all__", ()):
        fn = module.__dict__.get(name)
        if name.startswith("_") or name in handled_names or name in neutral or not inspect.isfunction(fn):
            continue
        if hasattr(fn, "newciphers_native") or not fn.__module__.startswith(module.__name__):
            continue
        disp = make_dispatcher("%s.%s" % (scheme, name), fn, None, 0)
        setattr(module, name, disp)
        home = sys.modules.get(fn.__module__)
        if home is not None and home is not module and home.__dict__.get(name) is fn:
            setattr(home, name, disp)
        report["reference_only"].append("%s.%s" % (scheme, name))
    report["reference_only"].sort()
    report["native_only"].sort()
    return report
