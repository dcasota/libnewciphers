"""Random bytes for the native library.

Default: the C library's own generator (``nc_randombytes`` -> BCryptGenRandom / getrandom /
arc4random_buf); no random byte passes through Python.

When a hook is installed with ``newciphers.common.set_randombytes_hook`` (known-answer tests), the
C library is given a callback that fetches the bytes from that hook, so the native backend
consumes exactly the bytes the pure backend would. This is a test facility: the bytes then live in
Python objects and the callback is not constant-time.

The state of the Python hook is looked up before every native call, so it does not matter in which
order the hook is installed and the library is loaded. Like the hook itself, the C override is
process-wide.
"""

import ctypes
import threading

from ..common import rng as _pyrng

if not hasattr(_pyrng, "_hook") or not hasattr(_pyrng, "randombytes"):  # pragma: no cover
    raise ImportError("newciphers.common.rng changed: the native backend needs its _hook and randombytes")

_HOOKTYPE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
_local = threading.local()
_lock = threading.Lock()
_installed = False


def _fetch(buf, n):
    # Runs inside a C call, with the GIL re-acquired by ctypes, on the thread that made the call.
    # An exception must not propagate into C: it is parked and re-raised by the caller.
    try:
        data = _pyrng.randombytes(n)
        if len(data) != n:
            raise ValueError("randombytes returned %d bytes instead of %d" % (len(data), n))
        ctypes.memmove(buf, data, n)
        return 0
    except BaseException as e:  # noqa: BLE001 - re-raised in take_error()
        _local.error = e
        return -1


_trampoline = _HOOKTYPE(_fetch)  # module-level reference: must outlive every C call
_trampoline_ptr = ctypes.cast(_trampoline, ctypes.c_void_p)


def sync(lib):
    """Make the C library's RNG override follow the Python hook. Called before every native call."""
    global _installed
    want = _pyrng._hook is not None
    if want != _installed:
        with _lock:
            want = _pyrng._hook is not None
            if want != _installed:
                lib.randombytes_set_hook(_trampoline_ptr if want else None)
                _installed = want
    _local.error = None


def take_error():
    """The exception raised by the Python hook during the last native call of this thread, if any."""
    e = getattr(_local, "error", None)
    _local.error = None
    if e is not None:
        _local.failed = True
    return e


def forget_failure():
    """Start of an operation whose caller wants to know afterwards whether the hook failed."""
    _local.failed = False


def hook_failed():
    """True if the Python hook raised during a native call of this thread since the last
    ``forget_failure()``. The scheme adapters that report an RNG failure as an error code of
    their own (HPKE, wrapped keys) use it; everywhere else the hook's exception propagates."""
    return bool(getattr(_local, "failed", False))


def hook_active():
    return _installed
