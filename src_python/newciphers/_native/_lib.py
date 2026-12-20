"""Locate, load and check the shared library ``newciphers_native``.

The library is loaded by absolute path only, from one of two places:

1. the file named by the environment variable ``NEWCIPHERS_NATIVE_LIB``;
2. ``newciphers/_native/lib/newciphers_native.{dll,so,dylib}`` (``build.py --install``).

There is no search along ``PATH`` / ``LD_LIBRARY_PATH`` and no download. Before any function is
used the library has to prove that it was built from the same headers as ``_spec.py`` (API hash),
that it exports every function of the specification, and that the basic C types and the public
structures have the layout this binding assumes. Any mismatch is a ``NativeLoadError``.
"""

import ctypes
import os
import sys
import threading

from . import _spec

ENV_LIB = "NEWCIPHERS_NATIVE_LIB"

_CTYPES = {"uint8_t": ctypes.c_uint8, "uint16_t": ctypes.c_uint16, "uint32_t": ctypes.c_uint32,
           "uint64_t": ctypes.c_uint64, "int": ctypes.c_int, "unsigned": ctypes.c_uint,
           "size_t": ctypes.c_size_t}


class NativeLoadError(Exception):
    """The native library is missing or does not match this version of the package."""


def library_file_name():
    if sys.platform == "win32":
        return "newciphers_native.dll"
    if sys.platform == "darwin":
        return "newciphers_native.dylib"
    return "newciphers_native.so"


def candidate_paths():
    """The places that are tried, in order, as ``(origin, path)``."""
    out = []
    env = os.environ.get(ENV_LIB)
    if env:
        out.append(("environment variable " + ENV_LIB, env))
    out.append(("package directory", os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib",
                                                  library_file_name())))
    return out


class _Function(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("fn", ctypes.c_void_p)]


class _Constant(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("value", ctypes.c_uint64), ("negative", ctypes.c_int)]


class Library:
    """One loaded and verified ``newciphers_native`` library."""

    def __init__(self, path, origin="explicit path"):
        if not os.path.isabs(path):
            raise NativeLoadError("the native library must be given by absolute path, got %r" % (path,))
        if not os.path.isfile(path):
            raise NativeLoadError("native library not found: %s (%s)" % (path, origin))
        try:
            # CDLL: the GIL is released around every call into the library.
            dll = ctypes.CDLL(path)
        except OSError as e:
            raise NativeLoadError("cannot load %s: %s" % (path, e)) from None
        self.path = path
        self.origin = origin
        self._dll = dll  # keeps the library mapped for the life of this object

        try:
            api_hash = dll.nc_native_api_hash
            functions = dll.nc_native_functions
            constants = dll.nc_native_constants
        except AttributeError:
            raise NativeLoadError("%s is not a newciphers_native library (export table missing)" % path) from None
        api_hash.restype = ctypes.c_char_p
        api_hash.argtypes = []
        self.api_hash = (api_hash() or b"").decode("ascii", "replace")
        if self.api_hash != _spec.API_HASH:
            raise NativeLoadError(
                "%s was built from different headers than this package (library API hash %s..., package %s...); "
                "rebuild it with src_python/native/build.py" % (path, self.api_hash[:16], _spec.API_HASH[:16]))

        count = ctypes.c_size_t(0)
        constants.restype = ctypes.POINTER(_Constant)
        constants.argtypes = [ctypes.POINTER(ctypes.c_size_t)]
        table = constants(ctypes.byref(count))
        self.constants = {}
        for i in range(count.value):
            c = table[i]
            self.constants[c.name.decode("ascii")] = c.value - (1 << 64) if c.negative else c.value

        for cname, ctype in (("size_t", ctypes.c_size_t), ("int", ctypes.c_int), ("pointer", ctypes.c_void_p)):
            if self.constants.get("sizeof:" + cname) != ctypes.sizeof(ctype):
                raise NativeLoadError("%s: sizeof(%s) differs between the library and this Python build "
                                      "(32-bit / 64-bit mix?)" % (path, cname))

        functions.restype = ctypes.POINTER(_Function)
        functions.argtypes = [ctypes.POINTER(ctypes.c_size_t)]
        table = functions(ctypes.byref(count))
        self._addresses = {}
        for i in range(count.value):
            f = table[i]
            if not f.fn:
                raise NativeLoadError("%s: null entry in the function table" % path)
            self._addresses[f.name.decode("ascii")] = f.fn
        missing = [n for n in _spec.FUNCTIONS if n not in self._addresses]
        if missing:
            raise NativeLoadError("%s lacks %d function(s) of the specification, e.g. %s"
                                  % (path, len(missing), missing[0]))

        # enums are passed and stored as C int
        for ename in _spec.ENUMS:
            if self.constants.get("sizeof:" + ename) != ctypes.sizeof(ctypes.c_int):
                raise NativeLoadError("%s: the enum %s does not have the size of int" % (path, ename))

        # public C structures: same size and field offsets as the compiler laid them out.
        # A field is a number, an array of numbers, an enum, another structure, or a pointer
        # (kept as an address; what it points to is stated by its role, see _ffi.Struct).
        self.structs = {}
        self.pointer_roles = {}

        def build(sname, depth=0):
            if sname in self.structs:
                return self.structs[sname]
            if depth > 8 or sname not in _spec.STRUCTS:
                raise NativeLoadError("%s: bad structure description %s" % (path, sname))
            cfields, roles = [], {}
            for fname, ftype, arr, role in _spec.STRUCTS[sname]:
                if ftype == "ptr":
                    base = ctypes.c_void_p
                    if role[0] == "fix":
                        role = ("fix", self.constant(role[1]) if isinstance(role[1], str) else role[1])
                    roles[fname] = role
                elif ftype in _CTYPES:
                    base = _CTYPES[ftype]
                elif ftype in _spec.ENUMS:
                    base = ctypes.c_int
                else:
                    base = build(ftype, depth + 1)
                cfields.append((fname, base * arr if arr else base))
            cls = type(sname, (ctypes.Structure,), {"_fields_": cfields})
            if ctypes.sizeof(cls) != self.constants.get("sizeof:" + sname):
                raise NativeLoadError("%s: size of %s differs from the library's" % (path, sname))
            for fname, _, _, _ in _spec.STRUCTS[sname]:
                if getattr(cls, fname).offset != self.constants.get("offsetof:%s.%s" % (sname, fname)):
                    raise NativeLoadError("%s: layout of %s.%s differs from the library's" % (path, sname, fname))
            self.structs[sname] = cls
            self.pointer_roles[sname] = roles
            return cls

        for sname in _spec.STRUCTS:
            build(sname)

        # functions of nc_common.h
        self.memzero = self.function("nc_memzero", None, (ctypes.c_void_p, ctypes.c_size_t))
        self.randombytes = self.function("nc_randombytes", ctypes.c_int, (ctypes.c_void_p, ctypes.c_size_t))
        self.randombytes_set_hook = self.function("nc_randombytes_set_hook", None, (ctypes.c_void_p,))
        self._cpu_features = self.function("nc_cpu_features", ctypes.c_size_t, (ctypes.c_void_p, ctypes.c_size_t))
        self._callers = {}
        self._callers_lock = threading.Lock()
        self.trace = None   # tests set this to a set(): names of the C functions that were called

    def cpu_features(self):
        """The CPU features the C library uses in this process (``nc_cpu_features()``): a tuple of
        names such as ``("sse2", ..., "aes", "avx2")``, empty if it uses none."""
        buf = ctypes.create_string_buffer(256)      # "256 bytes are always enough" (nc_common.h)
        n = self._cpu_features(buf, len(buf))
        if n >= len(buf):
            raise NativeLoadError("%s: nc_cpu_features() wants %d bytes" % (self.path, n + 1))
        return tuple(buf.value.decode("ascii").split())

    def function(self, name, restype, argtypes):
        """A foreign function for table entry ``name``. CFUNCTYPE releases the GIL during the call."""
        try:
            address = self._addresses[name]
        except KeyError:
            raise NativeLoadError("%s does not export %s" % (self.path, name)) from None
        return ctypes.CFUNCTYPE(restype, *argtypes)(address)

    def constant(self, name):
        try:
            return self.constants[name]
        except KeyError:
            raise NativeLoadError("%s does not define the constant %s" % (self.path, name)) from None

    def caller(self, name):
        """The checked Python entry point of C function ``name`` (see ``_ffi.build_caller``)."""
        if self.trace is not None:
            self.trace.add(name)
        c = self._callers.get(name)
        if c is None:
            from . import _ffi
            with self._callers_lock:
                c = self._callers.get(name)
                if c is None:
                    c = self._callers[name] = _ffi.build_caller(self, name)
        return c


_lock = threading.Lock()
_library = None
_error = None


def load(path=None):
    """Return the process-wide library, loading it on first use.

    ``path`` forces a specific file (absolute path); it is an error to name a second, different
    file once a library is loaded. Raises ``NativeLoadError``; the failure is remembered, so every
    later call fails the same way without touching the file system again (``reset()`` clears it).
    """
    global _library, _error
    with _lock:
        if _library is not None:
            if path is not None and os.path.normcase(os.path.abspath(path)) != os.path.normcase(_library.path):
                raise NativeLoadError("a different native library is already loaded: %s" % _library.path)
            return _library
        if path is None and _error is not None:
            raise NativeLoadError(_error)
        tried = []
        try:
            if path is not None:
                _library = Library(os.path.abspath(path))
                return _library
            for origin, cand in candidate_paths():
                cand = os.path.abspath(cand)
                if origin.startswith("environment"):
                    # an explicit request: a missing file is an error, not a reason to look elsewhere
                    _library = Library(cand, origin)
                    return _library
                if os.path.isfile(cand):
                    _library = Library(cand, origin)  # a file that exists but is wrong is an error,
                    return _library                   # not a reason to try the next place
                tried.append("%s (%s)" % (cand, origin))
            raise NativeLoadError(
                "the native library %s was not found; tried: %s. Build it with "
                "'python src_python/native/build.py --build-dir <dir>' and set %s to the resulting file, "
                "or build with --install." % (library_file_name(), "; ".join(tried), ENV_LIB))
        except NativeLoadError as e:
            if path is None:
                _error = str(e)
            raise


def loaded():
    """The library if one is loaded, else ``None`` (never triggers a load)."""
    return _library


def reset():
    """Forget a remembered load failure (the next ``load()`` looks again). For tests."""
    global _error
    with _lock:
        _error = None
