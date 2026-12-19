"""The only place where Python values are turned into C arguments.

``build_caller(lib, name)`` returns a function that takes the C function's inputs in C order
(buffers as ``bytes`` / ``bytearray`` / ``memoryview``, integers as ``int``, text as ``str``,
structures as ``Struct``) and returns its outputs in C order.

What this layer guarantees, for every function alike:

* every buffer length is checked against the specification BEFORE the call; a fixed-size C
  parameter never receives a Python buffer of another length, and every output buffer is
  allocated here with the capacity the specification gives;
* the control flow and the memory use of this layer depend only on the types and lengths of the
  arguments and on the C return code, never on the contents of a buffer: no byte of a key,
  message, signature or shared secret is inspected, compared, indexed or converted to a Python
  integer here;
* ``bytes`` inputs are passed by pointer without a copy; other buffer types are copied into a
  private buffer first (so that a concurrent change by another thread cannot reach the C code),
  and that copy is wiped after the call;
* output buffers carry a guard zone that is checked after the call (a mismatch means the library
  wrote out of bounds: the process is aborted), are copied once into the returned ``bytes`` and
  then wiped with ``nc_memzero``;
* a capacity that the specification derives from the library itself (``("lookup", ...)``: the
  digest length of a hash identifier, the key lengths of a KEM) is obtained by calling that size
  function with the public identifier, before the call;
* a pointer that the C function returns (a place inside the caller's input: the DER decoders)
  is followed only if it lies, with its length, inside an input buffer of the same call;
  anything else aborts the process;
* on failure no output is returned; the ``NcError`` carries the C return code in ``code``.

The returned ``bytes`` objects are immutable and cannot be wiped; see the README.
"""

import ctypes
import os
import sys

from ..common.errors import NcError
from . import _rng, _spec

_GUARD_LEN = 16
_GUARD = os.urandom(_GUARD_LEN)  # per process; public value, only has to be unpredictable to a bug
_SIZE_MAX = min(sys.maxsize, (1 << (8 * ctypes.sizeof(ctypes.c_size_t))) - 1)
_INT_MIN = -(1 << (8 * ctypes.sizeof(ctypes.c_int) - 1))
_INT_MAX = (1 << (8 * ctypes.sizeof(ctypes.c_int) - 1)) - 1
_BUFFER_TYPES = (bytes, bytearray, memoryview)
_TEXT_MAX = 1024     # longest text argument (PEM labels, algorithm names): public, short
_UINTS = {"uint8_t": ctypes.c_uint8, "uint16_t": ctypes.c_uint16, "uint32_t": ctypes.c_uint32,
          "uint64_t": ctypes.c_uint64, "unsigned": ctypes.c_uint}
_OUTVALS = dict(_UINTS, int=ctypes.c_int)


def _fatal(message):
    try:
        sys.stderr.write("newciphers: FATAL: %s\n" % message)
        sys.stderr.flush()
    finally:
        os.abort()


def _copy_in(arg, label, pname):
    """(object to keep alive, address, length, private) of one input buffer.

    ``bytes`` is used in place; any other buffer is copied into a private array (so that a
    concurrent change by another thread cannot reach the C code), which the caller wipes.
    Types and lengths only: no byte is looked at.
    """
    t = type(arg)
    if t is bytes:
        n = len(arg)
        address = ctypes.cast(ctypes.c_char_p(arg), ctypes.c_void_p).value if n else None
        return arg, address, n, False
    if isinstance(arg, _BUFFER_TYPES):
        try:
            view = memoryview(arg).cast("B")
            n = view.nbytes
            tmp = (ctypes.c_ubyte * n).from_buffer_copy(view) if n else None
        except (TypeError, ValueError, BufferError):
            flat = bytes(arg)         # non-contiguous view: an immutable copy is unavoidable
            n = len(flat)
            tmp = (ctypes.c_ubyte * n).from_buffer_copy(flat) if n else None
        if tmp is None:
            return b"", None, 0, False
        return tmp, ctypes.addressof(tmp), n, True
    raise NcError("%s: %s must be bytes, not %s" % (label, pname, t.__name__))


def _inside(regions, address, n):
    for start, size in regions:
        if start <= address and address + n <= start + size:
            return True
    return False


class Struct:
    """Storage for one public C structure (for example ``nc_rijndael256_ctx``), owned by Python.

    The memory is wiped when ``wipe()`` is called and, as a best effort, when the object is
    collected. A structure may hold key material, so it refuses to be copied or pickled.

    Pointer fields are never set from Python integers. ``set_buffer(field, data)`` stores the
    address AND the length of one Python buffer (and keeps that buffer alive); after a call that
    let the library fill the structure, ``views[field]`` holds a copy of what each pointer field
    pointed to, taken only if the place was inside an input buffer of that call.
    """

    __slots__ = ("type", "_lib", "_buf", "_pins", "views", "__weakref__")

    def __init__(self, lib, type_name):
        if type_name not in lib.structs:
            raise NcError("unknown structure %r" % (type_name,))
        self.type = type_name
        self._lib = lib
        self._buf = lib.structs[type_name]()
        self._pins = {}     # field -> (object kept alive, address, length, private copy?)
        self.views = {}

    @property
    def fields(self):
        """The ``ctypes.Structure`` itself (for reading or setting public integer fields)."""
        return self._buf

    def get(self, path):
        """The integer in the field ``path`` (``"id"``, ``"inner.id"``)."""
        value = self._buf
        for part in path.split("."):
            value = getattr(value, part)
        return int(value)

    def set_buffer(self, field, data):
        """Make pointer field ``field`` (and its length field) describe ``data``; ``None``
        clears it (NULL, length 0). ``NcError`` for a wrong type or a wrong fixed length."""
        role = self._lib.pointer_roles[self.type].get(field)
        if role is None or role[0] not in ("buf", "fix"):
            raise NcError("%s.%s is not an input buffer field" % (self.type, field))
        label = "%s.%s" % (self.type, field)
        if data is None:
            keep, address, n, private = None, None, 0, False
        else:
            keep, address, n, private = _copy_in(data, self.type, field)
        try:
            if role[0] == "fix":
                if data is not None and n != role[1]:
                    raise NcError("%s must be %d bytes, got %d" % (label, role[1], n))
            elif n > _SIZE_MAX:
                raise NcError("%s is too long" % label)
        except NcError:
            if private:
                self._lib.memzero(keep, n)
            raise
        self._drop(field)
        if address is None and data is not None:
            # an empty buffer: a valid non-NULL address with length 0
            keep = ctypes.create_string_buffer(1)
            address = ctypes.addressof(keep)
        setattr(self._buf, field, address)
        if role[0] == "buf":
            setattr(self._buf, role[1], n)
        if data is not None:
            self._pins[field] = (keep, address, n, private)
        return address, n

    def _drop(self, field):
        old = self._pins.pop(field, None)
        if old is not None and old[3]:
            self._lib.memzero(old[0], old[2])

    def regions(self):
        """(address, length) of the buffers this structure points to."""
        return [(p[1], p[2]) for p in self._pins.values() if p[2]]

    def capture(self, regions):
        """Copy what the library made the pointer fields point to. Each place must lie inside
        one of ``regions`` (the input buffers of the call); otherwise the process is aborted."""
        self.views = {}
        for field, role in self._lib.pointer_roles[self.type].items():
            if role[0] != "buf" or field in self._pins:
                continue    # only what the library set; a buffer pinned from Python is the caller's
            address, n = getattr(self._buf, field), int(getattr(self._buf, role[1]))
            if not address:
                self.views[field] = None
            elif n == 0:
                self.views[field] = b""
            elif not _inside(regions, address, n):
                _fatal("%s.%s points outside the input of the call" % (self.type, field))
            else:
                self.views[field] = ctypes.string_at(address, n)

    def wipe(self):
        for field in list(self._pins):
            self._drop(field)
        self.views = {}
        self._lib.memzero(ctypes.byref(self._buf), ctypes.sizeof(self._buf))

    def __copy__(self):
        raise NcError("a %s structure must not be copied" % self.type)

    def __deepcopy__(self, memo):
        raise NcError("a %s structure must not be copied" % self.type)

    def __reduce__(self):
        raise NcError("a %s structure must not be pickled" % self.type)

    def __del__(self):
        try:
            self.wipe()
        except Exception:  # noqa: BLE001 - interpreter shutdown
            pass


class StaticStruct:
    """A row of a constant table inside the library (``nc_keys_alg_info``): read-only, public."""

    __slots__ = ("type", "_lib", "_row")

    def __init__(self, lib, type_name, address):
        self.type = type_name
        self._lib = lib
        self._row = lib.structs[type_name].from_address(address)

    def get(self, field):
        return int(getattr(self._row, field))

    def text(self, field):
        """A NUL-terminated ASCII text field, or None."""
        role = self._lib.pointer_roles[self.type].get(field)
        if role is None or role[0] != "cstr":
            raise NcError("%s.%s is not a text field" % (self.type, field))
        address = getattr(self._row, field)
        if not address:
            return None
        raw = ctypes.string_at(address)
        if len(raw) > _TEXT_MAX:
            _fatal("%s.%s is not a short text" % (self.type, field))
        return raw.decode("ascii")

    def data(self, field):
        """A constant byte-string field with its length field, or None."""
        role = self._lib.pointer_roles[self.type].get(field)
        if role is None or role[0] != "static":
            raise NcError("%s.%s is not a constant byte string" % (self.type, field))
        address, n = getattr(self._row, field), int(getattr(self._row, role[1]))
        if not address:
            return None
        if n > _TEXT_MAX:
            _fatal("%s.%s is not a short constant" % (self.type, field))
        return ctypes.string_at(address, n)


_BINARY = ("add", "sub", "sub0", "mul", "div")


def _resolve(lib, expr, where):
    """Replace macro names by their values (taken from the loaded library), fold constants and
    bind the size functions of ("lookup", ...) expressions."""
    if isinstance(expr, str):
        return lib.constant(expr)
    if isinstance(expr, tuple) and expr[0] in _BINARY:
        a, b = _resolve(lib, expr[1], where), _resolve(lib, expr[2], where)
        if isinstance(a, int) and isinstance(b, int):
            return _apply(expr[0], a, b, where)
        return (expr[0], a, b)
    if isinstance(expr, tuple) and expr[0] == "lookup":
        fn_name, arg = expr[1], expr[2]
        _, _, _, fn_policy, fn_params = _spec.FUNCTIONS[fn_name]
        if len(fn_params) != 1 or fn_params[0][0] not in ("int", "uint"):
            raise NcError("%s: %s is not a size function of one integer" % (where, fn_name))
        argtype = ctypes.c_int if fn_params[0][0] == "int" else _UINTS[fn_params[0][2]]
        if len(expr) == 3:
            if fn_policy != "size":
                raise NcError("%s: %s does not return a size" % (where, fn_name))
            return ("lookup", lib.function(fn_name, ctypes.c_size_t, (argtype,)), argtype, arg, None)
        if not fn_policy.startswith("static:"):
            raise NcError("%s: %s does not return a table row" % (where, fn_name))
        row = lib.structs[fn_policy[7:]]
        if dict(row._fields_).get(expr[3]) is not ctypes.c_size_t:
            raise NcError("%s: %s is not a size field" % (where, expr[3]))
        return ("lookup", lib.function(fn_name, ctypes.c_void_p, (argtype,)), argtype, arg, (row, expr[3]))
    return expr


def _apply(op, a, b, where):
    if op == "add":
        return a + b
    if op == "sub":
        return a - b
    if op == "sub0":
        return max(a - b, 0)
    if op == "mul":
        return a * b
    if b <= 0:
        raise NcError("%s: division by a non-positive size" % where)
    return a // b


def _evaluate(expr, lengths, sizes, values, structs, where):
    if isinstance(expr, int):
        return expr
    op = expr[0]
    if op == "len":
        return lengths[expr[1]]
    if op == "arg":
        return sizes[expr[1]]
    if op == "lookup":
        _, cfunc, argtype, arg, row = expr
        # a public identifier (hash id, KEM id, algorithm id) taken from an argument that has
        # passed its type and range check, or from a public field of a structure argument
        value = values[arg] if isinstance(arg, str) else structs[arg[1]].get(arg[2])
        limit = 1 << (8 * ctypes.sizeof(argtype))
        if argtype is ctypes.c_int:
            if not _INT_MIN <= value <= _INT_MAX:
                return 0
        elif not 0 <= value < limit:
            return 0
        result = cfunc(value)
        if row is None:
            return int(result)
        if not result:
            return 0
        return int(getattr(row[0].from_address(result), row[1]))
    return _apply(op, _evaluate(expr[1], lengths, sizes, values, structs, where),
                  _evaluate(expr[2], lengths, sizes, values, structs, where), where)


def build_caller(lib, name):
    scheme, ps, method, policy, params = _spec.FUNCTIONS[name]
    label = name[3:] if name.startswith("nc_") else name
    nparams = len(params)

    in_plan, len_plan, out_plan, val_plan, ptr_plan, argtypes = [], [], [], [], [], []
    for idx, p in enumerate(params):
        kind = p[0]
        if kind == "in":
            size = _resolve(lib, p[2], name)
            if size is not None and not isinstance(size, int):
                raise NcError("%s: input %s has a computed size" % (name, p[1]))
            in_plan.append((idx, "in", p[1], size, p[3]))
            argtypes.append(ctypes.c_void_p)
        elif kind == "pin":
            in_plan.append((idx, "pin", p[1], p[2], p[3]))
            argtypes.append(ctypes.c_void_p)
        elif kind == "cstr":
            in_plan.append((idx, "cstr", p[1], None, None))
            argtypes.append(ctypes.c_char_p)
        elif kind == "int":
            in_plan.append((idx, "int", p[1], None, None))
            argtypes.append(ctypes.c_int)
        elif kind == "uint":
            ctype = _UINTS[p[2]]
            in_plan.append((idx, "uint", p[1], (1 << (8 * ctypes.sizeof(ctype))) - 1, None))
            argtypes.append(ctype)
        elif kind == "size":
            limit = _resolve(lib, p[2], name)
            if limit is not None and not isinstance(limit, int):
                raise NcError("%s: the limit of %s is not a constant" % (name, p[1]))
            in_plan.append((idx, "size", p[1], limit, None))
            argtypes.append(ctypes.c_size_t)
        elif kind == "struct":
            in_plan.append((idx, "struct", p[1], p[2], p[3]))
            argtypes.append(ctypes.c_void_p)
        elif kind == "len":
            len_plan.append((idx, p[2], 1))
            argtypes.append(ctypes.c_size_t)
        elif kind == "count":
            unit = _resolve(lib, p[3], name)
            if not isinstance(unit, int) or unit <= 0:
                raise NcError("%s: bad unit for %s" % (name, p[1]))
            len_plan.append((idx, p[2], unit))
            argtypes.append(ctypes.c_size_t)
        elif kind == "out":
            out_plan.append((idx, p[1], _resolve(lib, p[2], name), p[3]))
            argtypes.append(ctypes.c_void_p)
        elif kind in ("outlen", "cursor", "outptrlen"):
            argtypes.append(ctypes.POINTER(ctypes.c_size_t))
        elif kind == "outval":
            val_plan.append((idx, _OUTVALS[p[2]]))
            argtypes.append(ctypes.c_void_p)
        elif kind == "outptr":
            ptr_plan.append((idx, p[1], p[2]))
            argtypes.append(ctypes.POINTER(ctypes.c_void_p))
        else:
            raise NcError("%s: unknown parameter kind %r" % (name, kind))
    index_of = {p[1]: i for i, p in enumerate(params)}
    cursors = {p[1] for p in params if p[0] == "cursor"}
    # (index, name, capacity, index of the size_t* or None, the size_t* is a write position)
    out_plan = [(idx, pname, cap, None if lenptr is None else index_of[lenptr], lenptr in cursors)
                for idx, pname, cap, lenptr in out_plan]
    ptr_plan = [(idx, pname, index_of[lenptr]) for idx, pname, lenptr in ptr_plan]
    n_results = len(out_plan) + len(val_plan) + len(ptr_plan)
    if policy not in ("raise", "void") and n_results:
        raise NcError("%s: a function that returns a value cannot have outputs as well" % name)

    static_type = policy[7:] if policy.startswith("static:") else None
    if static_type is not None and static_type not in lib.structs:
        raise NcError("%s: unknown structure %s" % (name, static_type))
    restype = {"void": None, "size": ctypes.c_size_t}.get(policy, ctypes.c_void_p if static_type else ctypes.c_int)
    cfunc = lib.function(name, restype, argtypes)
    memzero = lib.memzero
    n_inputs = len(in_plan)
    input_names = tuple(p[2] for p in in_plan)
    # structures that the library fills with pointers into the input of the call
    filled = [p[1] for p in params if p[0] == "struct" and not p[3]
              and any(r[0] == "buf" for r in lib.pointer_roles[p[2]].values())]
    need_regions = bool(ptr_plan or filled)

    def call(*args):
        if len(args) != n_inputs:
            raise TypeError("%s() takes %d argument(s) (%s), got %d"
                            % (label, n_inputs, ", ".join(input_names), len(args)))
        cargs = [None] * nparams
        lengths, sizes, values, structs = {}, {}, {}, {}
        private = []   # (ctypes array, length): copies of mutable inputs, wiped below
        keep = []      # objects that must stay alive during the call
        regions = []   # (address, length) of the input buffers, for pointer results
        outs = []      # (ctypes buffer, capacity, index of the size_t* or None)
        lenvars = {}
        try:
            # ---- inputs: types and lengths only
            for (idx, kind, pname, a, extra), arg in zip(in_plan, args):
                if kind == "in":
                    if arg is None and extra:
                        lengths[pname] = 0
                        continue                      # NULL
                    obj, address, n, is_private = _copy_in(arg, label, pname)
                    if is_private:
                        private.append((obj, n))
                    if a is not None and n != a:
                        raise NcError("%s: %s must be %d bytes, got %d" % (label, pname, a, n))
                    lengths[pname] = n
                    cargs[idx] = obj                  # bytes: pointer to the object's data, no copy
                    if need_regions and n:
                        regions.append((address, n))
                elif kind == "cstr":
                    if type(arg) is not str or len(arg) > _TEXT_MAX:
                        raise NcError("%s: %s must be a short text" % (label, pname))
                    try:
                        text = arg.encode("ascii")
                    except UnicodeEncodeError:
                        raise NcError("%s: %s must be ASCII text" % (label, pname)) from None
                    if b"\x00" in text:
                        raise NcError("%s: %s contains a NUL character" % (label, pname))
                    keep.append(text)
                    cargs[idx] = text                 # bytes objects end with a NUL
                elif kind == "int":
                    if not isinstance(arg, int) or isinstance(arg, bool) or not _INT_MIN <= arg <= _INT_MAX:
                        raise NcError("%s: %s must be an integer that fits a C int" % (label, pname))
                    values[pname] = cargs[idx] = int(arg)
                elif kind == "uint":
                    if not isinstance(arg, int) or isinstance(arg, bool) or not 0 <= arg <= a:
                        raise NcError("%s: %s must be an integer from 0 to %d" % (label, pname, a))
                    values[pname] = cargs[idx] = int(arg)
                elif kind == "size":
                    if not isinstance(arg, int) or isinstance(arg, bool) or not 0 <= arg <= _SIZE_MAX:
                        raise NcError("%s: %s must be a non-negative integer" % (label, pname))
                    if a is not None and arg > a:
                        raise NcError("%s: %s must be at most %d" % (label, pname, a))
                    sizes[pname] = int(arg)
                    cargs[idx] = int(arg)
                elif kind == "struct":
                    if not isinstance(arg, Struct) or arg.type != a or arg._lib is not lib:
                        raise NcError("%s: %s must be a %s structure" % (label, pname, a))
                    structs[pname] = arg
                    cargs[idx] = ctypes.byref(arg._buf)
            for (idx, kind, pname, a, extra), arg in zip(in_plan, args):
                if kind == "pin":       # the structure keeps the pointer: it owns the buffer
                    if arg is None:
                        raise NcError("%s: %s must be bytes, not NoneType" % (label, pname))
                    address, n = structs[a].set_buffer(extra, arg)
                    lengths[pname] = n
                    cargs[idx] = address
            if need_regions:
                for s in structs.values():
                    regions.extend(s.regions())
            for idx, of, unit in len_plan:
                n = lengths[of]
                if unit != 1:
                    if n % unit:
                        raise NcError("%s: the length of %s must be a multiple of %d bytes" % (label, of, unit))
                    n //= unit
                cargs[idx] = n
            # ---- outputs: allocated here, capacity from the specification
            for idx, pname, cap_expr, lenidx, is_cursor in out_plan:
                cap = _evaluate(cap_expr, lengths, sizes, values, structs, label)
                if cap < 0:
                    raise NcError("%s: an input is too short" % label)
                if cap > _SIZE_MAX - _GUARD_LEN:
                    raise NcError("%s: the requested output is too large" % label)
                buf = ctypes.create_string_buffer(cap + _GUARD_LEN)
                ctypes.memmove(ctypes.addressof(buf) + cap, _GUARD, _GUARD_LEN)
                outs.append((buf, cap, lenidx))
                cargs[idx] = buf
                if lenidx is not None:
                    lenvars[lenidx] = ctypes.c_size_t(0 if is_cursor else cap)
                    cargs[lenidx] = ctypes.byref(lenvars[lenidx])
            valvars = []
            for idx, ctype in val_plan:
                var = ctype(0)
                valvars.append((idx, var))
                cargs[idx] = ctypes.byref(var)
            ptrvars = []
            for idx, pname, lenidx in ptr_plan:
                var, lenvar = ctypes.c_void_p(None), ctypes.c_size_t(0)
                ptrvars.append((idx, pname, var, lenvar))
                cargs[idx] = ctypes.byref(var)
                cargs[lenidx] = ctypes.byref(lenvar)

            _rng.sync(lib)
            rc = cfunc(*cargs)          # the GIL is released for the duration of the call
            hook_error = _rng.take_error()

            # ---- nothing below looks at buffer contents except the guard zones (not secret)
            for buf, cap, lenidx in outs:
                if ctypes.string_at(ctypes.addressof(buf) + cap, _GUARD_LEN) != _GUARD:
                    _fatal("%s wrote past the end of an output buffer" % name)
                if lenidx is not None and lenvars[lenidx].value > cap:
                    _fatal("%s reported an output longer than its buffer" % name)
            if hook_error is not None:
                raise hook_error
            if policy == "bool":
                return rc == 0
            if policy == "flag":
                return rc != 0
            if policy in ("size", "value"):
                return int(rc)
            if static_type is not None:
                return StaticStruct(lib, static_type, rc) if rc else None
            if policy == "raise" and rc != 0:
                error = NcError("%s failed (code %d)" % (label, rc))
                error.code = rc
                raise error
            for pname in filled:
                structs[pname].capture(regions)
            if not n_results:
                return None
            results = [(idx, ctypes.string_at(ctypes.addressof(buf), cap if lenidx is None else lenvars[lenidx].value))
                       for (idx, _, _, lenidx, _), (buf, cap, _) in zip(out_plan, outs)]
            results += [(idx, int(var.value)) for idx, var in valvars]
            for idx, pname, var, lenvar in ptrvars:
                address, n = var.value, int(lenvar.value)
                if not address:
                    results.append((idx, None))
                elif n == 0:
                    results.append((idx, b""))
                elif not _inside(regions, address, n):
                    _fatal("%s returned a pointer (%s) outside its input" % (name, pname))
                else:
                    results.append((idx, ctypes.string_at(address, n)))
            results.sort(key=lambda r: r[0])        # C parameter order
            return results[0][1] if len(results) == 1 else tuple(r[1] for r in results)
        finally:
            for buf, cap, _ in outs:
                memzero(buf, cap)
            for tmp, n in private:
                memzero(tmp, n)

    call.__name__ = label
    call.__qualname__ = label
    call.__doc__ = "Native %s(%s)." % (name, ", ".join(input_names))
    call.input_names = input_names
    call.c_name = name
    return call
