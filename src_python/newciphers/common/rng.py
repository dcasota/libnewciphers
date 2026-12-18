"""Random bytes, with an optional hook (the counterpart of ``nc_randombytes.c``)."""

import secrets
from typing import Callable, Optional

from .errors import NcError

_hook: Optional[Callable[[int], bytes]] = None


def set_randombytes_hook(fn: Optional[Callable[[int], bytes]]) -> None:
    """Install an override RNG ``fn(n) -> bytes``; pass ``None`` to restore the system RNG.

    Test use only (deterministic known-answer tests). Not thread-safe.
    """
    global _hook
    if fn is not None and not callable(fn):
        raise NcError("randombytes hook must be callable or None")
    _hook = fn


def randombytes(n: int) -> bytes:
    """Return ``n`` random bytes.

    Uses the system RNG (``secrets.token_bytes``) unless a hook is installed.
    Raises ``NcError`` if ``n`` is not a non-negative integer or if the hook
    returns something other than exactly ``n`` bytes.
    """
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        raise NcError("randombytes: n must be a non-negative integer")
    if _hook is None:
        return secrets.token_bytes(n)
    out = _hook(n)
    if not isinstance(out, (bytes, bytearray, memoryview)):
        raise NcError("randombytes hook must return bytes")
    out = bytes(out)
    if len(out) != n:
        raise NcError("randombytes hook returned %d bytes, expected %d" % (len(out), n))
    return out
