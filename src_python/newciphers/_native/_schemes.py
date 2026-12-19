"""How the C functions of ``_spec.py`` map onto the public Python API of each scheme package.

The mapping is mechanical and follows PORTING.md:

* ``nc_<scheme>_<ps>_<method>``  ->  method ``<method>`` of the parameter-set object, which is
  looked up in the package as ``PARAMETER_SETS[<ps>]``, ``PARAMETER_SETS[<scheme>_<ps>]``,
  ``<scheme>_<ps>`` or ``<ps>``;
* ``nc_<scheme>_<name>`` (no parameter set)  ->  module-level function ``<scheme>_<name>``;
* Python arguments are the C inputs in C order (no output buffers, no lengths); results are the
  C outputs in C order.

Only what cannot follow that rule is written out below:

* the stateful classes (``Rijndael256``, ``AsconHash256`` / ``AsconXof128`` / ``AsconCxof128``):
  with a native backend selected, constructing the public class yields a subclass defined here
  that keeps its state in a C structure and overrides every public method. The subclass uses
  nothing private of the pure class;
* ``WgcmIvgen`` (its state is three public attributes);
* the run-time caps of the accordion modes and FAEST's ``validate_keypair`` length rule.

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
from . import _ffi, _spec

_INPUT_KINDS = ("in", "int", "size", "struct")
_BUFFERS = (bytes, bytearray, memoryview)

# Module-level helpers that configure or describe a scheme and touch no key material: they are
# the same in every backend and are left alone.
NEUTRAL = {
    "accordion": {"get_caps", "set_max_bits_log2"},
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


_ADAPTERS = {"accordion": _accordion_chain, "faest": _faest_adapter, "ascon": _none_is_empty_adapter,
             "wgcm": _none_is_empty_adapter, "mldsa": _context_and_prehash_adapter,
             "slhdsa": _context_and_prehash_adapter}


# ------------------------------------------------------------------- Rijndael-256: context
def _wire_rijndael256(module, report):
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
def _wire_ascon(module, report):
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
def _wire_wgcm_ivgen(module, report):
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


_SPECIAL = {"rijndael256": _wire_rijndael256, "wgcm": _wire_wgcm_ivgen, "ascon": _wire_ascon}


# ----------------------------------------------------------------------------- the wiring
def wire_scheme(module, scheme, make_dispatcher, native_call):
    report = {"native": {}, "reference_only": [], "native_only": []}
    functions = {n: f for n, f in _spec.FUNCTIONS.items() if f[0] == scheme}
    claimed, handled_names = set(), set()
    if scheme in _SPECIAL:
        claimed, handled_names = _SPECIAL[scheme](module, report)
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
