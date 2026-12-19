"""Random bytes, with an optional hook (the counterpart of ``nc_randombytes.c``)."""

import secrets
from typing import Callable, Optional

from .errors import NcError

_hook: Optional[Callable[[int], bytes]] = None


def set_randombytes_hook(fn: Optional[Callable[[int], bytes]]) -> None:
    """Install a process-wide override RNG ``fn(n) -> bytes``; ``None`` restores the system RNG.

    Uses: the deterministic DRBG of the known-answer tests, or a hardware RNG / approved
    DRBG in an application. The hook replaces the system RNG for every thread. Installing
    it is safe while other threads call ``randombytes`` (a call already in progress
    finishes with the RNG it started with), but the hook itself is then called from several
    threads at once and must cope with that; ``NistCtrDrbg`` does not, so known-answer
    tests are single-threaded. The hook must be cryptographically secure: nothing is added
    to its output. An exception raised by the hook propagates to the caller of the scheme.
    """
    global _hook
    if fn is not None and not callable(fn):
        raise NcError("randombytes hook must be callable or None")
    _hook = fn


def randombytes(n: int) -> bytes:
    """Return ``n`` random bytes.

    Uses the system RNG (``secrets.token_bytes``, that is ``os.urandom``) unless a hook is
    installed. Raises ``NcError`` if ``n`` is not a non-negative integer or if the hook
    returns something other than exactly ``n`` bytes; there is no fallback from a failing
    hook to the system RNG.
    """
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        raise NcError("randombytes: n must be a non-negative integer")
    hook = _hook  # read once: another thread may install or remove the hook meanwhile
    if hook is None:
        return secrets.token_bytes(n)
    out = hook(n)
    if not isinstance(out, (bytes, bytearray, memoryview)):
        raise NcError("randombytes hook must return bytes")
    out = bytes(out)
    if len(out) != n:
        raise NcError("randombytes hook returned %d bytes, expected %d" % (len(out), n))
    return out
