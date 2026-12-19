"""SQIsign (isogeny-based signatures, NIST additional signatures round 3, "nist-v3") in pure Python.

One namespace per parameter set, named like the C suffix (``nc_sqisign_<ps>_*``)::

    from newciphers.sqisign import lvl1          # also lvl3, lvl5
    pk, sk = lvl1.keypair()
    sig = lvl1.sign(msg, sk)
    ok = lvl1.verify(sig, msg, pk)               # -> bool

Signatures are detached and of fixed length ``BYTES``.  Randomness comes from
``newciphers.common.randombytes`` (48 bytes per key generation and per signature, expanded
with SHAKE-256 exactly as the C library does), so the port reproduces the C library's keys
and signatures bit for bit.  See README.md for the test status and the security statement:
this code is NOT constant-time and must not be used to protect secrets.
"""
from ..common import NcError
from ._loader import load

__all__ = ["lvl1", "lvl3", "lvl5", "SqisignParameterSet"]

# Exceptions the arithmetic layers can raise on inputs outside their domain (malformed keys or signatures).
# The public API reports them as NcError (keypair, sign) or as "invalid" (verify).
_INTERNAL_ERRORS = (ArithmeticError, ValueError, IndexError, TypeError, AttributeError, AssertionError,
                    RecursionError, RuntimeError)


class SqisignParameterSet:
    """keypair / sign / verify for one SQIsign parameter set."""

    def __init__(self, level, variant, pk_bytes, sk_bytes, sig_bytes):
        self.level = level
        self.name = "lvl%d" % level
        self.variant = variant
        self.PUBLICKEYBYTES = pk_bytes
        self.SECRETKEYBYTES = sk_bytes
        self.BYTES = sig_bytes

    def __repr__(self):
        return "<SQIsign %s (%s)>" % (self.name, self.variant)

    @staticmethod
    def _bytes(x, what):
        if not isinstance(x, (bytes, bytearray, memoryview)):
            raise NcError("sqisign: %s must be bytes" % what)
        return bytes(x)

    def keypair(self):
        """Returns (pk, sk)."""
        s = load(self.level, "sign")
        v = load(self.level, "verify")
        try:
            found, pk, sk = s.protocols_keygen()
        except _INTERNAL_ERRORS as exc:  # fail closed: no partial key, no foreign exception type
            raise NcError("sqisign: key generation failed (%s)" % type(exc).__name__) from None
        if not found:
            raise NcError("sqisign: key generation failed")
        return v.public_key_to_bytes(pk), s.secret_key_to_bytes(sk, pk)

    def sign(self, msg, sk):
        """Returns the detached signature (BYTES bytes) of msg."""
        msg = self._bytes(msg, "message")
        sk = self._bytes(sk, "secret key")
        if len(sk) != self.SECRETKEYBYTES:
            raise NcError("sqisign: wrong secret key length")
        s = load(self.level, "sign")
        v = load(self.level, "verify")
        # Fail closed, as the C library: the secret key is validated (the upstream decoder accepts anything;
        # a corrupted key then crashes, loops forever or yields a signature that does not verify), internal
        # arithmetic errors become NcError, and the signature is verified against the public key stored in
        # the secret key before it is returned.  None of this changes the signature of a valid key.
        try:
            ok, skt, pkt = s.secret_key_from_bytes_checked(sk)
        except _INTERNAL_ERRORS:
            ok = False
        if not ok:
            raise NcError("sqisign: invalid secret key")
        try:
            ret, sig = s.protocols_sign(pkt, skt, msg)
            enc = v.signature_to_bytes(sig) if ret else None
        except _INTERNAL_ERRORS as exc:
            raise NcError("sqisign: signing failed (%s)" % type(exc).__name__) from None
        if not ret:
            raise NcError("sqisign: signing failed")
        if not self._verify(v, enc, msg, sk[: self.PUBLICKEYBYTES]):
            raise NcError("sqisign: signing failed (the signature does not verify; inconsistent secret key?)")
        return enc

    @staticmethod
    def _verify(v, sig, msg, pk):
        # Strict decoding: the upstream decoder silently replaces a coordinate >= p by 0; such non-canonical
        # encodings are rejected here.  Arithmetic exceptions on malformed input mean "invalid".
        try:
            ok_pk, pkt = v.public_key_from_bytes_checked(pk)
            ok_sig, sigt = v.signature_from_bytes_checked(sig)
            if not (ok_pk and ok_sig):
                return False
            return bool(v.protocols_verify(sigt, pkt, msg))
        except _INTERNAL_ERRORS:
            return False

    def verify(self, sig, msg, pk):
        """Returns True iff sig is a valid signature of msg under pk.  A signature of the wrong
        length is not valid (False); a public key of the wrong length raises NcError."""
        sig = self._bytes(sig, "signature")
        msg = self._bytes(msg, "message")
        pk = self._bytes(pk, "public key")
        if len(pk) != self.PUBLICKEYBYTES:
            raise NcError("sqisign: wrong public key length")
        if len(sig) != self.BYTES:
            return False
        v = load(self.level, "verify")
        return self._verify(v, sig, msg, pk)


lvl1 = SqisignParameterSet(1, "SQIsign_p324_3", 83, 270, 200)
lvl3 = SqisignParameterSet(3, "SQIsign_p500_27", 129, 417, 306)
lvl5 = SqisignParameterSet(5, "SQIsign_p664_17", 169, 549, 406)

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)
