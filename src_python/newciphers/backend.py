"""Backend selection for ``newciphers``: constant-time native code or the pure-Python reference.

Pure Python cannot keep secrets out of timing (see README.md). Every public operation of the
package that has a counterpart in the C library therefore runs in the C library, through the
shared library ``newciphers_native`` (built by ``src_python/native/build.py``). The pure-Python
code stays as the readable reference and is used only when it is asked for by name.

Modes::

    "native"            (default) operations run in the C library. If the library cannot be
                        loaded, they raise BackendUnavailableError. Operations that exist only in
                        pure Python (test hooks such as FAEST sign_with_randomness or QR-UOV
                        spec_compat=True) raise ReferenceOnlyError.
    "native+reference"  as "native", but pure-only operations run in pure Python and emit a
                        ReferenceBackendWarning. For test suites.
    "pure"              everything runs in pure Python: NOT constant-time, not for secrets.

There is no automatic fall-back from native to pure in any mode.

Select with the environment variable ``NEWCIPHERS_BACKEND`` (read once, at import), with
``select(mode)`` (process-wide) or with ``with use(mode):`` (current thread only).

    from newciphers import backend
    backend.require_native()        # raises unless the native library is loaded and verified
    backend.info()                  # mode, library path, API hash, what is wired
"""

import functools
import importlib
import inspect
import os
import threading
import warnings

__all__ = ["MODES", "DEFAULT_MODE", "ENV_BACKEND", "BackendError", "BackendUnavailableError",
           "ReferenceOnlyError", "ReferenceBackendWarning", "select", "current", "use",
           "native_available", "native_error", "require_native", "load_native", "info", "wire",
           "wire_all", "is_wired", "native_struct"]

MODES = ("native", "native+reference", "pure")
DEFAULT_MODE = "native"
ENV_BACKEND = "NEWCIPHERS_BACKEND"


class BackendError(RuntimeError):
    """A backend problem (not an invalid input: those raise ``NcError``)."""


class BackendUnavailableError(BackendError):
    """The native backend is required but its library cannot be loaded."""


class ReferenceOnlyError(BackendError):
    """The operation exists only in the pure-Python reference and the mode forbids running it."""


class ReferenceBackendWarning(RuntimeWarning):
    """A pure-Python (not constant-time) operation ran while the native backend is selected."""


def _check_mode(mode):
    if mode not in MODES:
        raise ValueError("unknown backend %r; choose one of %s" % (mode, ", ".join(MODES)))
    return mode


_env = os.environ.get(ENV_BACKEND)
if _env is not None and _env not in MODES:
    # A misspelt request must not silently become some other backend.
    raise ImportError("%s=%r is not a backend; choose one of %s" % (ENV_BACKEND, _env, ", ".join(MODES)))
_mode = _env or DEFAULT_MODE
_tls = threading.local()
_wire_lock = threading.RLock()
_wired = {}   # scheme -> {"native": {python name: C function}, "reference_only": [...], "native_only": [...]}


# ------------------------------------------------------------------------------ selection
def current():
    """The mode in force for the calling thread."""
    stack = getattr(_tls, "stack", None)
    return stack[-1] if stack else _mode


def select(mode):
    """Set the process-wide mode. Selecting a native mode loads and verifies the library now and
    raises ``BackendUnavailableError`` (leaving the mode unchanged) if that fails."""
    global _mode
    _check_mode(mode)
    if mode != "pure":
        require_native()
    _mode = mode


class use:
    """``with backend.use("pure"): ...`` selects a mode for the current thread only."""

    def __init__(self, mode):
        self.mode = _check_mode(mode)

    def __enter__(self):
        if self.mode != "pure":
            require_native()
        if not hasattr(_tls, "stack"):
            _tls.stack = []
        _tls.stack.append(self.mode)
        return self

    def __exit__(self, *exc):
        _tls.stack.pop()
        return False


# ------------------------------------------------------------------------- native library
def _library():
    from ._native import _lib
    try:
        return _lib.load()
    except _lib.NativeLoadError as e:
        raise BackendUnavailableError(
            "newciphers: the native (constant-time) backend is not available: %s  To run the pure-Python "
            "reference instead, which is NOT constant-time and must not handle real secrets, select it "
            "explicitly: %s=pure or newciphers.backend.select('pure')." % (e, ENV_BACKEND)) from None


def load_native(path):
    """Load the native library from ``path`` (absolute) instead of the default places."""
    from ._native import _lib
    try:
        return _lib.load(os.path.abspath(path)).path
    except _lib.NativeLoadError as e:
        raise BackendUnavailableError("newciphers: %s" % e) from None


def require_native():
    """Return normally only if the native library is loaded and verified."""
    _library()


def native_available():
    try:
        _library()
        return True
    except BackendUnavailableError:
        return False


def native_error():
    """Why the native backend is unavailable, or ``None`` if it is available."""
    try:
        _library()
        return None
    except BackendUnavailableError as e:
        return str(e)


def native_struct(type_name):
    """A zeroed C structure (for example ``"nc_ascon_hash_ctx"``) for the native C-style functions.
    It is wiped when it is collected and cannot be copied or pickled."""
    from ._native import _ffi
    return _ffi.Struct(_library(), type_name)


def info():
    """A snapshot for logs and audits. Does not load the library."""
    from ._native import _lib, _rng, _spec
    lib = _lib.loaded()
    return {
        "mode": current(),
        "process_mode": _mode,
        "default_mode": DEFAULT_MODE,
        "native_loaded": lib is not None,
        "library_path": lib.path if lib else None,
        "library_origin": lib.origin if lib else None,
        "library_api_hash": lib.api_hash if lib else None,
        "package_api_hash": _spec.API_HASH,
        # What the C library found on this machine and may use (after NC_CPU_DISABLE); None while
        # no library is loaded. The pure-Python code uses no CPU features.
        "cpu_features": lib.cpu_features() if lib else None,
        "candidate_paths": [p for _, p in _lib.candidate_paths()],
        "rng": "python hook (test mode)" if _rng.hook_active() else "C library OS RNG",
        "wired": {k: {"native": dict(v["native"]), "reference_only": list(v["reference_only"]),
                      "native_only": list(v["native_only"])} for k, v in _wired.items()},
    }


# ------------------------------------------------------------------------------ dispatch
def _native_call(c_name):
    def call(*args):
        return _library().caller(c_name)(*args)
    call.c_name = c_name
    return call


_EMPTY = inspect.Parameter.empty


def _dispatcher(qualname, pure_fn, native_fn, n_inputs):
    """One public operation. ``pure_fn`` or ``native_fn`` may be None (native-only / reference-only)."""
    sig = defaults = None
    if pure_fn is not None and native_fn is not None:
        sig = inspect.signature(pure_fn)
        params = list(sig.parameters.values())
        if any(p.kind not in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) for p in params):
            raise BackendError("%s: cannot map a signature with *args/**kwargs/keyword-only parameters" % qualname)
        if len(params) < n_inputs or any(p.default is _EMPTY for p in params[n_inputs:]):
            raise BackendError("%s%s does not match the %d inputs of the C function %s"
                               % (qualname, sig, n_inputs, native_fn.c_name))
        defaults = [p.default for p in params[n_inputs:]]
        names = [p.name for p in params]

    def reference(args, kwargs, what):
        mode = current()
        if mode == "native":
            raise ReferenceOnlyError(
                "newciphers: %s exists only in the pure-Python reference, which is not constant-time. "
                "Select the backend 'native+reference' or 'pure' to run it." % what)
        warnings.warn("newciphers: %s runs in pure Python (not constant-time)" % what,
                      ReferenceBackendWarning, stacklevel=3)
        return pure_fn(*args, **kwargs)

    def op(*args, **kwargs):
        if current() == "pure":
            if pure_fn is None:
                raise BackendError("newciphers: %s has no pure-Python implementation; it needs the "
                                   "native backend" % qualname)
            return pure_fn(*args, **kwargs)
        if native_fn is None:
            return reference(args, kwargs, qualname)
        if sig is None:
            if kwargs:
                raise TypeError("%s() takes positional arguments only" % qualname)
            return native_fn(*args)
        if not kwargs and len(args) == n_inputs:
            return native_fn(*args)
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
        values = [bound.arguments[n] for n in names]
        for value, default in zip(values[n_inputs:], defaults):
            if value is not default and value != default:
                return reference(args, kwargs, "%s with non-default options" % qualname)
        return native_fn(*values[:n_inputs])

    if pure_fn is not None:
        try:
            functools.update_wrapper(op, pure_fn)
        except (AttributeError, TypeError):
            pass
    op.__qualname__ = qualname
    op.newciphers_pure = pure_fn
    op.newciphers_native = getattr(native_fn, "c_name", None) if native_fn is not None else None
    return op


def is_wired(scheme):
    return scheme in _wired


def wire(module):
    """Route the public operations of one scheme package through the selected backend.

    ``module`` is the package (``newciphers.mlkem``) or its name. The parameter-set objects and
    module-level functions keep their identity and their names; their public operations are
    replaced, in place, by dispatchers that consult the mode on every call. Idempotent.
    Returns the scheme's entry of ``info()["wired"]``.
    """
    from ._native import _schemes, _spec
    if isinstance(module, str):
        module = importlib.import_module(module if "." in module else "newciphers." + module)
    scheme = module.__name__.rsplit(".", 1)[-1]
    if scheme not in _spec.SCHEMES:
        raise BackendError("newciphers: %r is not a scheme package" % (module.__name__,))
    with _wire_lock:
        if scheme not in _wired:
            _wired[scheme] = _schemes.wire_scheme(module, scheme, _dispatcher, _native_call)
        return _wired[scheme]


def wire_all():
    """Import and wire every scheme package (import cost: all of them, see ``_spec.SCHEMES``)."""
    from ._native import _spec
    return {s: wire("newciphers." + s) for s in _spec.SCHEMES}

