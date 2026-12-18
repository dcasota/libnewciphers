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
        found, pk, sk = s.protocols_keygen()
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
        skt, pkt = s.secret_key_from_bytes(sk)
        ret, sig = s.protocols_sign(pkt, skt, msg)
        if not ret:
            raise NcError("sqisign: signing failed")
        return v.signature_to_bytes(sig)

    def verify(self, sig, msg, pk):
        """Returns True iff sig is a valid signature of msg under pk.  Wrong lengths raise NcError."""
        sig = self._bytes(sig, "signature")
        msg = self._bytes(msg, "message")
        pk = self._bytes(pk, "public key")
        if len(pk) != self.PUBLICKEYBYTES:
            raise NcError("sqisign: wrong public key length")
        if len(sig) != self.BYTES:
            raise NcError("sqisign: wrong signature length")
        v = load(self.level, "verify")
        return bool(v.protocols_verify(v.signature_from_bytes(sig), v.public_key_from_bytes(pk), msg))


lvl1 = SqisignParameterSet(1, "SQIsign_p324_3", 83, 270, 200)
lvl3 = SqisignParameterSet(3, "SQIsign_p500_27", 129, 417, 306)
lvl5 = SqisignParameterSet(5, "SQIsign_p664_17", 169, 549, 406)
