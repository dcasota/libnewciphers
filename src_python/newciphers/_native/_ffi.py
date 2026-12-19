"""The only place where Python values are turned into C arguments.

``build_caller(lib, name)`` returns a function that takes the C function's inputs in C order
(buffers as ``bytes`` / ``bytearray`` / ``memoryview``, integers as ``int``, structures as
``Struct``) and returns its outputs in C order.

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
* on failure no output is returned.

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


def _fatal(message):
    try:
        sys.stderr.write("newciphers: FATAL: %s\n" % message)
        sys.stderr.flush()
    finally:
        os.abort()


class Struct:
    """Storage for one public C structure (for example ``nc_rijndael256_ctx``), owned by Python.

    The memory is wiped when ``wipe()`` is called and, as a best effort, when the object is
    collected.
    """

    __slots__ = ("type", "_lib", "_buf", "__weakref__")

    def __init__(self, lib, type_name):
        if type_name not in lib.structs:
            raise NcError("unknown structure %r" % (type_name,))
        self.type = type_name
        self._lib = lib
        self._buf = lib.structs[type_name]()

    @property
    def fields(self):
        """The ``ctypes.Structure`` itself (for reading or setting public fields)."""
        return self._buf

    def wipe(self):
        self._lib.memzero(ctypes.byref(self._buf), ctypes.sizeof(self._buf))

    def __del__(self):
        try:
            self.wipe()
        except Exception:  # noqa: BLE001 - interpreter shutdown
            pass


def _resolve(lib, expr):
    """Replace macro names by their values (taken from the loaded library)."""
    if isinstance(expr, str):
        return lib.constant(expr)
    if isinstance(expr, tuple) and expr[0] in ("add", "sub"):
        return (expr[0], _resolve(lib, expr[1]), _resolve(lib, expr[2]))
    return expr


def _evaluate(expr, lengths, sizes):
    if isinstance(expr, int):
        return expr
    op = expr[0]
    if op == "len":
        return lengths[expr[1]]
    if op == "arg":
        return sizes[expr[1]]
    a, b = _evaluate(expr[1], lengths, sizes), _evaluate(expr[2], lengths, sizes)
    return a + b if op == "add" else a - b


def build_caller(lib, name):
    scheme, ps, method, policy, params = _spec.FUNCTIONS[name]
    label = name[3:] if name.startswith("nc_") else name
    nparams = len(params)

    in_plan, len_plan, out_plan, argtypes = [], [], [], []
    for idx, p in enumerate(params):
        kind = p[0]
        if kind == "in":
            size = _resolve(lib, p[2])
            if size is not None and not isinstance(size, int):
                raise NcError("%s: input %s has a computed size" % (name, p[1]))
            in_plan.append((idx, "in", p[1], size, p[3]))
            argtypes.append(ctypes.c_void_p)
        elif kind == "int":
            in_plan.append((idx, "int", p[1], None, None))
            argtypes.append(ctypes.c_int)
        elif kind == "size":
            in_plan.append((idx, "size", p[1], _resolve(lib, p[2]), None))
            argtypes.append(ctypes.c_size_t)
        elif kind == "struct":
            in_plan.append((idx, "struct", p[1], p[2], None))
            argtypes.append(ctypes.c_void_p)
        elif kind == "len":
            len_plan.append((idx, p[2], 1))
            argtypes.append(ctypes.c_size_t)
        elif kind == "count":
            unit = _resolve(lib, p[3])
            if not isinstance(unit, int) or unit <= 0:
                raise NcError("%s: bad unit for %s" % (name, p[1]))
            len_plan.append((idx, p[2], unit))
            argtypes.append(ctypes.c_size_t)
        elif kind == "out":
            out_plan.append((idx, p[1], _resolve(lib, p[2]), p[3]))
            argtypes.append(ctypes.c_void_p)
        elif kind == "outlen":
            argtypes.append(ctypes.POINTER(ctypes.c_size_t))
        else:
            raise NcError("%s: unknown parameter kind %r" % (name, kind))
    index_of = {p[1]: i for i, p in enumerate(params)}
    out_plan = [(idx, pname, cap, None if lenptr is None else index_of[lenptr]) for idx, pname, cap, lenptr in out_plan]
    if policy == "bool" and out_plan:
        raise NcError("%s: a yes/no function with output buffers is not supported" % name)

    cfunc = lib.function(name, None if policy == "void" else ctypes.c_int, argtypes)
    memzero = lib.memzero
    n_inputs = len(in_plan)
    input_names = tuple(p[2] for p in in_plan)

    def call(*args):
        if len(args) != n_inputs:
            raise TypeError("%s() takes %d argument(s) (%s), got %d"
                            % (label, n_inputs, ", ".join(input_names), len(args)))
        cargs = [None] * nparams
        lengths, sizes = {}, {}
        private = []   # (ctypes array, length): copies of mutable inputs, wiped below
        outs = []      # (ctypes buffer, capacity, index of the size_t* or None)
        lenvars = {}
        try:
            # ---- inputs: types and lengths only
            for (idx, kind, pname, a, nullable), arg in zip(in_plan, args):
                if kind == "in":
                    if arg is None and nullable:
                        lengths[pname] = 0
                        continue                      # NULL
                    t = type(arg)
                    if t is bytes:
                        n = len(arg)
                        carg = arg                    # pointer to the immutable object's data, no copy
                    elif isinstance(arg, _BUFFER_TYPES):
                        try:
                            view = memoryview(arg).cast("B")
                            n = view.nbytes
                            tmp = (ctypes.c_ubyte * n).from_buffer_copy(view) if n else None
                        except (TypeError, ValueError, BufferError):
                            flat = bytes(arg)         # non-contiguous view: an immutable copy is unavoidable
                            n = len(flat)
                            tmp = (ctypes.c_ubyte * n).from_buffer_copy(flat) if n else None
                        if tmp is None:
                            carg = b""
                        else:
                            private.append((tmp, n))
                            carg = tmp
                    else:
                        raise NcError("%s: %s must be bytes, not %s" % (label, pname, t.__name__))
                    if a is not None and n != a:
                        raise NcError("%s: %s must be %d bytes, got %d" % (label, pname, a, n))
                    lengths[pname] = n
                    cargs[idx] = carg
                elif kind == "int":
                    if not isinstance(arg, int) or isinstance(arg, bool) or not _INT_MIN <= arg <= _INT_MAX:
                        raise NcError("%s: %s must be an integer that fits a C int" % (label, pname))
                    cargs[idx] = int(arg)
                elif kind == "size":
                    if not isinstance(arg, int) or isinstance(arg, bool) or not 0 <= arg <= _SIZE_MAX:
                        raise NcError("%s: %s must be a non-negative integer" % (label, pname))
                    if a is not None and arg > a:
                        raise NcError("%s: %s must be at most %d" % (label, pname, a))
                    sizes[pname] = int(arg)
                    cargs[idx] = int(arg)
                else:  # struct
                    if not isinstance(arg, Struct) or arg.type != a or arg._lib is not lib:
                        raise NcError("%s: %s must be a %s structure" % (label, pname, a))
                    cargs[idx] = ctypes.byref(arg._buf)
            for idx, of, unit in len_plan:
                n = lengths[of]
                if unit != 1:
                    if n % unit:
                        raise NcError("%s: the length of %s must be a multiple of %d bytes" % (label, of, unit))
                    n //= unit
                cargs[idx] = n
            # ---- outputs: allocated here, capacity from the specification
            for idx, pname, cap_expr, lenidx in out_plan:
                cap = _evaluate(cap_expr, lengths, sizes)
                if cap < 0:
                    raise NcError("%s: an input is too short" % label)
                if cap > _SIZE_MAX - _GUARD_LEN:
                    raise NcError("%s: the requested output is too large" % label)
                buf = ctypes.create_string_buffer(cap + _GUARD_LEN)
                ctypes.memmove(ctypes.addressof(buf) + cap, _GUARD, _GUARD_LEN)
                outs.append((buf, cap, lenidx))
                cargs[idx] = buf
                if lenidx is not None:
                    lenvars[lenidx] = ctypes.c_size_t(cap)
                    cargs[lenidx] = ctypes.byref(lenvars[lenidx])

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
            if policy == "raise" and rc != 0:
                raise NcError("%s failed (code %d)" % (label, rc))
            if not outs:
                return None
            results = tuple(
                ctypes.string_at(ctypes.addressof(buf), cap if lenidx is None else lenvars[lenidx].value)
                for buf, cap, lenidx in outs)
            return results[0] if len(results) == 1 else results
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
