"""Hybrid (post-quantum / traditional) key establishment: X-Wing and the TLS 1.3 groups of
RFC 10024. NOT constant-time (see the package README).

X-Wing follows draft-connolly-cfrg-xwing-kem-11 (PROVISIONAL: an Internet-Draft).
"""

import hashlib

from ..common import NcError, randombytes
from ..ecdh import p256 as _p256, p384 as _p384
from ..mlkem import mlkem_768 as _mlkem_768, mlkem_1024 as _mlkem_1024
from ..x25519 import (
    x25519_public_from_private,
    x25519_shared_secret,
    x25519_shared_secret_raw,
)

# draft-connolly-cfrg-xwing-kem-11 Sec. 5.3: the 6 bytes "\./" "/^\" = 5c2e2f2f5e5c
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")


def _need(what, value, length):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("hybrid: %s must be bytes" % what)
    value = bytes(value)
    if len(value) != length:
        raise NcError("hybrid: %s must be %d bytes, got %d" % (what, length, len(value)))
    return value


def _random(n):
    raw = randombytes(n)
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != n:
        raise NcError("hybrid: random number generator failed")
    return bytes(raw)


# ---- X-Wing ------------------------------------------------------------------------------


class XWing:
    """X-Wing (draft-connolly-cfrg-xwing-kem-11): X25519 + ML-KEM-768, SHA3-256 combiner."""

    name = "X-Wing"
    PUBLICKEYBYTES = 1216  # ML-KEM-768 encapsulation key || X25519 public key
    SECRETKEYBYTES = 32  # the seed
    CIPHERTEXTBYTES = 1120  # ML-KEM-768 ciphertext || X25519 ephemeral public key
    BYTES = 32
    KEYPAIR_SEEDBYTES = 32
    ENCAPS_SEEDBYTES = 64  # ML-KEM m (32) || X25519 ephemeral private key (32)
    HPKE_KEM_ID = 0x647A  # requested in the draft (Sec. 7)
    TLS_GROUP = 0x647A  # requested in the draft (Sec. 7)

    def __repr__(self):
        return "<newciphers.hybrid X-Wing>"

    @staticmethod
    def _expand(sk):
        """expandDecapsulationKey (Sec. 5.2): (sk_M, sk_X, pk_M, pk_X)."""
        expanded = hashlib.shake_256(sk).digest(96)
        pk_m, sk_m = _mlkem_768.keypair_derand(expanded[0:64])
        sk_x = expanded[64:96]
        return sk_m, sk_x, pk_m, x25519_public_from_private(sk_x)

    @staticmethod
    def _combiner(ss_m, ss_x, ct_x, pk_x):
        return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()

    def keypair_derand(self, seed):
        """GenerateKeyPairDerand(sk): returns ``(pk, sk)`` with ``sk == seed`` (32 bytes)."""
        seed = _need("X-Wing seed", seed, self.KEYPAIR_SEEDBYTES)
        _, _, pk_m, pk_x = self._expand(seed)
        return pk_m + pk_x, seed

    def keypair(self):
        """GenerateKeyPair(): one draw of 32 random bytes, the decapsulation key."""
        return self.keypair_derand(_random(self.KEYPAIR_SEEDBYTES))

    def derive_keypair(self, ikm):
        """HPKE DeriveKeyPair (Sec. 5.6): sk = SHAKE256(ikm, 32 bytes).

        ``ikm`` has at least 32 bytes (the length of the private key) and should have 32 bytes
        of entropy; shorter raises ``NcError``. The minimum is a hardening of this library
        beyond draft-connolly-cfrg-xwing-kem-11, which states no length for ``ikm``: an empty or
        short ``ikm`` would give a key pair that anyone can compute."""
        if not isinstance(ikm, (bytes, bytearray, memoryview)):
            raise NcError("hybrid: ikm must be bytes")
        if len(ikm) < self.SECRETKEYBYTES:
            raise NcError("hybrid: ikm must be at least %d bytes" % self.SECRETKEYBYTES)
        return self.keypair_derand(hashlib.shake_256(bytes(ikm)).digest(32))

    def encaps_derand(self, pk, eseed):
        """EncapsulateDerand(pk, eseed): returns ``(ct, ss)``.

        ``eseed`` = ML-KEM randomness m (32 bytes) || X25519 ephemeral private key (32 bytes).
        Raises ``NcError`` if the ML-KEM part of ``pk`` fails the FIPS 203 Sec. 7.2 check.
        """
        pk = _need("X-Wing encapsulation key", pk, self.PUBLICKEYBYTES)
        eseed = _need("X-Wing eseed", eseed, self.ENCAPS_SEEDBYTES)
        pk_m, pk_x = pk[:1184], pk[1184:]
        ek_x = eseed[32:64]
        ct_x = x25519_public_from_private(ek_x)
        ss_x = x25519_shared_secret_raw(ek_x, pk_x)  # the draft has no all-zero check
        ct_m, ss_m = _mlkem_768.encaps_derand(pk_m, eseed[0:32])
        return ct_m + ct_x, self._combiner(ss_m, ss_x, ct_x, pk_x)

    def encaps(self, pk):
        """Encapsulate(pk) = EncapsulateDerand(pk, random(64)): one draw of 64 bytes."""
        pk = _need("X-Wing encapsulation key", pk, self.PUBLICKEYBYTES)
        if not _mlkem_768.check_pk(pk[:1184]):
            raise NcError("hybrid: X-Wing: invalid ML-KEM encapsulation key")
        return self.encaps_derand(pk, _random(self.ENCAPS_SEEDBYTES))

    def decaps(self, ct, sk):
        """Decapsulate(ct, sk): returns the 32-byte shared secret. Never fails for inputs of
        the right length (ML-KEM implicit rejection; X25519 without the all-zero check)."""
        ct = _need("X-Wing ciphertext", ct, self.CIPHERTEXTBYTES)
        sk = _need("X-Wing decapsulation key", sk, self.SECRETKEYBYTES)
        sk_m, sk_x, _, pk_x = self._expand(sk)
        ct_m, ct_x = ct[:1088], ct[1088:]
        ss_m = _mlkem_768.decaps(ct_m, sk_m)
        ss_x = x25519_shared_secret_raw(sk_x, ct_x)
        return self._combiner(ss_m, ss_x, ct_x, pk_x)


# ---- TLS 1.3 hybrid groups (RFC 10024) -----------------------------------------------------


class _X25519:
    """X25519 as RFC 8446 / RFC 9846 Sec. 7.4.2 uses it: with the all-zero check."""

    PUBLICKEYBYTES = 32
    SECRETKEYBYTES = 32
    BYTES = 32

    @staticmethod
    def public_from_private(sk):
        return x25519_public_from_private(sk)

    @staticmethod
    def keypair():
        sk = _random(32)
        return x25519_public_from_private(sk), sk

    @staticmethod
    def shared_secret(sk, peer_pk):
        return x25519_shared_secret(sk, peer_pk)


class TlsHybridGroup:
    """One hybrid group of RFC 10024: ECDHE and ML-KEM side by side, secrets concatenated.

    The 64- or 80-byte result is NOT a key: it is the (EC)DHE input of the TLS 1.3 key
    schedule (HKDF-Extract) and must only be used through a KDF.
    """

    def __init__(self, name, group, ecdh, kem, ecdh_first):
        self.name = name
        self.GROUP = group
        self._ecdh = ecdh
        self._kem = kem
        self._ecdh_first = ecdh_first
        self.PUBLICKEYBYTES = ecdh.PUBLICKEYBYTES + kem.PUBLICKEYBYTES  # client key share
        self.CIPHERTEXTBYTES = ecdh.PUBLICKEYBYTES + kem.CIPHERTEXTBYTES  # server key share
        self.SECRETKEYBYTES = ecdh.SECRETKEYBYTES + kem.SECRETKEYBYTES  # client private state
        self.BYTES = ecdh.BYTES + kem.BYTES
        self.CLIENTSHAREBYTES = self.PUBLICKEYBYTES
        self.SERVERSHAREBYTES = self.CIPHERTEXTBYTES
        self.KEYPAIR_SEEDBYTES = 64 + ecdh.SECRETKEYBYTES
        self.ENCAPS_SEEDBYTES = 32 + ecdh.SECRETKEYBYTES

    def __repr__(self):
        return "<newciphers.hybrid %s>" % self.name

    def _join(self, ecdh_part, kem_part):
        return ecdh_part + kem_part if self._ecdh_first else kem_part + ecdh_part

    def _split(self, value, kem_len):
        """(ecdh part, kem part) of a share or of the private state."""
        if self._ecdh_first:
            cut = len(value) - kem_len
            return value[:cut], value[cut:]
        return value[kem_len:], value[:kem_len]

    # -- client: key generation --

    def _keypair(self, kem_coins, ec_pk, ec_sk):
        ek, dk = self._kem.keypair_derand(kem_coins)
        return self._join(ec_pk, ek), self._join(ec_sk, dk)

    def keypair_derand(self, coins):
        """Client key share from ``coins`` = ML-KEM d || z (64 bytes) || ECDH private key.

        Returns ``(client_share, sk)``. For the P-curve groups the ECDH private key must be a
        big-endian scalar in [1, n-1] (``NcError`` otherwise).
        """
        coins = _need("%s keypair coins" % self.name, coins, self.KEYPAIR_SEEDBYTES)
        ec_sk = coins[64:]
        return self._keypair(coins[:64], self._ecdh.public_from_private(ec_sk), ec_sk)

    def keypair(self):
        """Client key share: draws 64 bytes for ML-KEM, then the ECDH key pair is generated."""
        kem_coins = _random(64)
        ec_pk, ec_sk = self._ecdh.keypair()
        return self._keypair(kem_coins, ec_pk, ec_sk)

    # -- server: encapsulation --

    def _encaps(self, client_share, m, ec_pk, ec_sk):
        peer_ec, ek = self._split(client_share, self._kem.PUBLICKEYBYTES)
        ct, ss_kem = self._kem.encaps_derand(ek, m)  # includes the FIPS 203 Sec. 7.2 check
        ss_ec = self._ecdh.shared_secret(ec_sk, peer_ec)  # point validation / all-zero check
        return self._join(ec_pk, ct), self._join(ss_ec, ss_kem)

    def encaps_derand(self, client_share, coins):
        """Server side from ``coins`` = ML-KEM m (32 bytes) || ECDH ephemeral private key.

        Returns ``(server_share, ss)``. Raises ``NcError`` if the client share is invalid
        (ML-KEM encapsulation-key check, invalid curve point, all-zero X25519 result).
        """
        client_share = _need("%s client share" % self.name, client_share, self.PUBLICKEYBYTES)
        coins = _need("%s encaps coins" % self.name, coins, self.ENCAPS_SEEDBYTES)
        ec_sk = coins[32:]
        return self._encaps(client_share, coins[:32], self._ecdh.public_from_private(ec_sk), ec_sk)

    def encaps(self, client_share):
        """Server side: draws 32 bytes for ML-KEM, then the ECDH key pair is generated."""
        client_share = _need("%s client share" % self.name, client_share, self.PUBLICKEYBYTES)
        _, ek = self._split(client_share, self._kem.PUBLICKEYBYTES)
        if not self._kem.check_pk(ek):
            raise NcError("hybrid: %s: invalid ML-KEM encapsulation key" % self.name)
        m = _random(32)
        ec_pk, ec_sk = self._ecdh.keypair()
        return self._encaps(client_share, m, ec_pk, ec_sk)

    # -- client: decapsulation --

    def decaps(self, server_share, sk):
        """Client side: returns the concatenated shared secret.

        Raises ``NcError`` if the ECDH part of the server share is invalid (curve point not
        valid, all-zero X25519 result) or the private state is damaged. A modified ML-KEM
        ciphertext gives a different secret, not an error (implicit rejection).
        """
        server_share = _need("%s server share" % self.name, server_share, self.CIPHERTEXTBYTES)
        sk = _need("%s private state" % self.name, sk, self.SECRETKEYBYTES)
        peer_ec, ct = self._split(server_share, self._kem.CIPHERTEXTBYTES)
        ec_sk, dk = self._split(sk, self._kem.SECRETKEYBYTES)
        ss_kem = self._kem.decaps(ct, dk)
        ss_ec = self._ecdh.shared_secret(ec_sk, peer_ec)
        return self._join(ss_ec, ss_kem)


xwing = XWing()
# RFC 10024 Sec. 4: X25519MLKEM768 puts the ML-KEM part first, the SecP groups the ECDHE part.
x25519mlkem768 = TlsHybridGroup("X25519MLKEM768", 0x11EC, _X25519, _mlkem_768, False)
secp256r1mlkem768 = TlsHybridGroup("SecP256r1MLKEM768", 0x11EB, _p256, _mlkem_768, True)
secp384r1mlkem1024 = TlsHybridGroup("SecP384r1MLKEM1024", 0x11ED, _p384, _mlkem_1024, True)

PARAMETER_SETS = {
    "xwing": xwing,
    "x25519mlkem768": x25519mlkem768,
    "secp256r1mlkem768": secp256r1mlkem768,
    "secp384r1mlkem1024": secp384r1mlkem1024,
}
