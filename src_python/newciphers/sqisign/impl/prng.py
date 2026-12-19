"""SHAKE-256 based PRNG of SQIsign (port of upstream src/common/generic/prng.c).

A 48-byte root seed is drawn from ``newciphers.common.randombytes`` by ``prng_seed()``.
Every domain stream is ``SHAKE256(seed || d)`` for a 3-character separator ``d``; the
default domain ("def") is created by ``prng_seed()`` itself.

``hashlib`` has no incremental squeeze, so a stream keeps the absorbed state plus an
offset and re-digests with a doubling cache.
"""
import hashlib
import threading

from ...common import NcError, randombytes

PRNG_DOMAIN_SEP_BYTES = 3
PRNG_SEED_BYTES = 48

DS_DEFAULT_DOMAIN = "def"
DS_RESPONSE_DOMAIN = "res"
DS_COMMITMENT_DOMAIN = "com"
DS_KEYGEN_DOMAIN = "key"


class PrngDomain:
    """One independent SHAKE-256 output stream."""

    __slots__ = ("_xof", "_buf", "_off")

    def __init__(self, seed, domain):
        if isinstance(domain, str):
            domain = domain.encode("ascii")
        if len(domain) != PRNG_DOMAIN_SEP_BYTES:
            raise NcError("sqisign prng: domain separator must be 3 characters")
        self._xof = hashlib.shake_256(bytes(seed) + domain)
        self._buf = b""
        self._off = 0

    def random_bytes(self, n):
        end = self._off + n
        if end > len(self._buf):
            size = max(end, 2 * len(self._buf), 256)
            self._buf = self._xof.digest(size)
        out = self._buf[self._off:end]
        self._off = end
        return out


# The root seed and the default domain are per thread, as in C (_Thread_local) and Rust (thread_local!).
# They used to be plain module globals: two threads signing at the same time then shared one root seed,
# i.e. the same commitment randomness for two different challenges, which reveals the secret key.
_state = threading.local()


def prng_seed():
    """(Re)seeds the root of this thread from randombytes() and derives the default domain. Returns 0."""
    _state.root_seed = None
    _state.default = None
    seed = randombytes(PRNG_SEED_BYTES)
    if len(seed) != PRNG_SEED_BYTES:
        raise NcError("sqisign prng: randombytes returned a wrong length")
    _state.root_seed = bytes(seed)
    _state.default = PrngDomain(_state.root_seed, DS_DEFAULT_DOMAIN)
    return 0


def prng_clear():
    """Forgets the root seed and the default domain of this thread."""
    _state.root_seed = None
    _state.default = None


def prng_domain_seed(domain):
    """Returns a fresh stream for the given 3-character separator, derived from the root seed.
    Two contexts for the same domain and root yield the same stream (as in C)."""
    root = getattr(_state, "root_seed", None)
    if root is None:
        raise NcError("sqisign prng: domain derived before prng_seed()")
    return PrngDomain(root, domain)


def prng_domain_clear(ctx):
    """No-op (kept for symmetry with the C code)."""
    return None


def default_domain():
    """The DS_DEFAULT_DOMAIN stream (C: PRNG_default_domain)."""
    default = getattr(_state, "default", None)
    if default is None:
        raise NcError("sqisign prng: used before prng_seed()")
    return default


def prng_random_bytes(ctx, n):
    """n pseudorandom bytes from the given domain stream (streaming semantics)."""
    return ctx.random_bytes(n)
