"""Byte string comparison."""

import hmac


def ct_eq(a: bytes, b: bytes) -> bool:
    """Return True if ``a`` and ``b`` are equal.

    Uses ``hmac.compare_digest``, whose running time does not depend on where the
    inputs differ. Inputs of different lengths compare unequal.
    """
    return hmac.compare_digest(bytes(a), bytes(b))
