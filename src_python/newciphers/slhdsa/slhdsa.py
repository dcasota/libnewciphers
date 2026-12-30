"""SLH-DSA (FIPS 205): WOTS+, XMSS, hypertree, FORS and the signature scheme on top.

Addresses (ADRS) are not kept as mutable 32-byte arrays. An address is assembled as
``head(layer, tree, type) + word1 + word2 + word3``, where the three 4-byte words are the
type-specific fields (key pair / chain / hash, or key pair / tree height / tree index) and
``head`` is 20 bytes for SHAKE (the full ADRS) or 10 bytes for SHA-2 (the compressed ADRSc
of FIPS 205 section 11.2: 1 byte layer, 8 bytes tree, 1 byte type).

Whole Merkle trees are built once per signature and the authentication path is read off
them. That yields the same bytes as the per-node recursion of FIPS 205 (Algorithms 9, 10
and 15, 16) at about half the number of hash calls.
"""

import enum
import hashlib
import hmac

from ..common import NcError, ct_eq, randombytes
from . import sha512t

MAX_CONTEXTBYTES = 255

# address types (FIPS 205 section 4.2)
_WOTS_HASH = 0
_WOTS_PK = 1
_TREE = 2
_FORS_TREE = 3
_FORS_ROOTS = 4
_WOTS_PRF = 5
_FORS_PRF = 6

_I4 = [i.to_bytes(4, "big") for i in range(1024)]
_Z4 = bytes(4)
_Z8 = bytes(8)


def _i4(i):
    return i.to_bytes(4, "big")


class Prehash(enum.IntEnum):
    """Pre-hash functions for HashSLH-DSA (values as in ``nc_slhdsa_prehash``)."""

    SHA2_224 = 1
    SHA2_256 = 2
    SHA2_384 = 3
    SHA2_512 = 4
    SHA2_512_224 = 5
    SHA2_512_256 = 6
    SHA3_224 = 7
    SHA3_256 = 8
    SHA3_384 = 9
    SHA3_512 = 10
    SHAKE_128 = 11   # 256-bit output
    SHAKE_256 = 12   # 512-bit output


# NIST CSOR hash-function OIDs 2.16.840.1.101.3.4.2.x, DER encoded
_OID_PREFIX = bytes.fromhex("06096086480165030402")

# Prehash -> (ACVP name, last OID byte, function msg -> digest)
_PREHASH = {
    Prehash.SHA2_224: ("SHA2-224", 0x04, lambda m: hashlib.sha224(m).digest()),
    Prehash.SHA2_256: ("SHA2-256", 0x01, lambda m: hashlib.sha256(m).digest()),
    Prehash.SHA2_384: ("SHA2-384", 0x02, lambda m: hashlib.sha384(m).digest()),
    Prehash.SHA2_512: ("SHA2-512", 0x03, lambda m: hashlib.sha512(m).digest()),
    # SHA-512/t: hashlib (OpenSSL) when it has them, the pure-Python code of sha512t otherwise
    Prehash.SHA2_512_224: ("SHA2-512/224", 0x05, sha512t.sha512_224),
    Prehash.SHA2_512_256: ("SHA2-512/256", 0x06, sha512t.sha512_256),
    Prehash.SHA3_224: ("SHA3-224", 0x07, lambda m: hashlib.sha3_224(m).digest()),
    Prehash.SHA3_256: ("SHA3-256", 0x08, lambda m: hashlib.sha3_256(m).digest()),
    Prehash.SHA3_384: ("SHA3-384", 0x09, lambda m: hashlib.sha3_384(m).digest()),
    Prehash.SHA3_512: ("SHA3-512", 0x0A, lambda m: hashlib.sha3_512(m).digest()),
    Prehash.SHAKE_128: ("SHAKE-128", 0x0B, lambda m: hashlib.shake_128(m).digest(32)),
    Prehash.SHAKE_256: ("SHAKE-256", 0x0C, lambda m: hashlib.shake_256(m).digest(64)),
}
_PREHASH_BY_NAME = {v[0]: k for k, v in _PREHASH.items()}

# Classical security strength in bits against collision attacks (FIPS 202 Table 4; SHAKE128 /
# SHAKE256 with the 256 / 512 output bits of FIPS 205 Algorithm 23). FIPS 205 section 10.2: the
# digest "needs to be generated using an approved hash function or XOF ... that provides at least
# 8n bits of classical security strength against both collision and second preimage attacks".
# For these 12 functions the second-preimage strength is never below the collision strength, so
# the collision strength decides; the rule is the same as "digest at least 2n bytes" (footnote 18).
_PREHASH_COLLISION_BITS = {
    Prehash.SHA2_224: 112, Prehash.SHA2_256: 128, Prehash.SHA2_384: 192, Prehash.SHA2_512: 256,
    Prehash.SHA2_512_224: 112, Prehash.SHA2_512_256: 128,
    Prehash.SHA3_224: 112, Prehash.SHA3_256: 128, Prehash.SHA3_384: 192, Prehash.SHA3_512: 256,
    Prehash.SHAKE_128: 128, Prehash.SHAKE_256: 256,
}


def _prehash_strong_enough(n, ph):
    """True if the pre-hash ph (a known Prehash) has at least 8n bits of collision strength."""
    return _PREHASH_COLLISION_BITS[ph] >= 8 * n


def _as_bytes(name, value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("%s must be bytes" % name)
    return bytes(value)


def _need_bytes(name, value, length):
    value = _as_bytes(name, value)
    if len(value) != length:
        raise NcError("%s must be %d bytes, got %d" % (name, length, len(value)))
    return value


def _mgf1(hash_fn, seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hash_fn(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


class _Hashes:
    """The tweakable hash functions of one key (PK.seed fixed).

    ``f``, ``h`` and ``t`` take (adrs, message) and return n bytes; ``head`` formats the
    first three address fields. PRF(PK.seed, SK.seed, ADRS) is ``f(adrs, sk_seed)`` in both
    families.
    """

    __slots__ = ("f", "h", "t", "head")


def _shake_hashes(n, pk_seed):
    shake = hashlib.shake_256

    def f(adrs, m):
        return shake(pk_seed + adrs + m).digest(n)

    def head(layer, tree, typ):
        return layer.to_bytes(4, "big") + tree.to_bytes(12, "big") + typ.to_bytes(4, "big")

    hs = _Hashes()
    hs.f = hs.h = hs.t = f
    hs.head = head
    return hs


def _sha2_hashes(n, pk_seed):
    # the first compression-function block (PK.seed padded to the block size) is absorbed once
    base256 = hashlib.sha256(pk_seed + bytes(64 - n))

    def f(adrs, m):
        ctx = base256.copy()
        ctx.update(adrs + m)
        return ctx.digest()[:n]

    def head(layer, tree, typ):
        return bytes([layer]) + tree.to_bytes(8, "big") + bytes([typ])

    hs = _Hashes()
    hs.f = f
    hs.head = head
    if n == 16:
        hs.h = hs.t = f
    else:
        base512 = hashlib.sha512(pk_seed + bytes(128 - n))

        def h(adrs, m):
            ctx = base512.copy()
            ctx.update(adrs + m)
            return ctx.digest()[:n]

        hs.h = hs.t = h
    return hs


class SLHDSA:
    """One SLH-DSA parameter set."""

    def __init__(self, name, family, n, h, d, hp, a, k, m):
        self.name = name
        self.family = family          # "sha2" or "shake"
        self.n = n
        self.h = h
        self.d = d
        self.hp = hp                  # h' = h / d, height of one XMSS tree
        self.a = a
        self.k = k
        self.m = m
        self.len1 = 2 * n             # lg_w = 4
        self.len = 2 * n + 3
        self.N = n
        self.PUBLICKEYBYTES = 2 * n
        self.SECRETKEYBYTES = 4 * n
        self.BYTES = n * (1 + k * (1 + a) + h + d * self.len)
        self.MAX_CONTEXTBYTES = MAX_CONTEXTBYTES

    def __repr__(self):
        return "<%s>" % self.name

    # ---- hash functions that depend on more than PK.seed ----

    def _hashes(self, pk_seed):
        if self.family == "shake":
            return _shake_hashes(self.n, pk_seed)
        return _sha2_hashes(self.n, pk_seed)

    def _prf_msg(self, sk_prf, opt_rand, msg):
        if self.family == "shake":
            return hashlib.shake_256(sk_prf + opt_rand + msg).digest(self.n)
        fn = hashlib.sha256 if self.n == 16 else hashlib.sha512
        return hmac.new(sk_prf, opt_rand + msg, fn).digest()[:self.n]

    def _h_msg(self, r, pk_seed, pk_root, msg):
        if self.family == "shake":
            return hashlib.shake_256(r + pk_seed + pk_root + msg).digest(self.m)
        fn = hashlib.sha256 if self.n == 16 else hashlib.sha512
        return _mgf1(fn, r + pk_seed + fn(r + pk_seed + pk_root + msg).digest(), self.m)

    def _split_digest(self, digest):
        """md, idx_tree, idx_leaf from the H_msg output (Algorithm 19 lines 6 to 10)."""
        ka = (self.k * self.a + 7) // 8
        tb = (self.h - self.hp + 7) // 8
        lb = (self.hp + 7) // 8
        md = digest[:ka]
        idx_tree = int.from_bytes(digest[ka:ka + tb], "big") & ((1 << (self.h - self.hp)) - 1)
        idx_leaf = int.from_bytes(digest[ka + tb:ka + tb + lb], "big") & ((1 << self.hp) - 1)
        return md, idx_tree, idx_leaf

    # ---- WOTS+ (FIPS 205 section 5) ----

    def _wots_digits(self, msg):
        """The len base-16 digits signed by WOTS+: message digits, then the checksum."""
        digits = []
        for byte in msg:
            digits.append(byte >> 4)
            digits.append(byte & 15)
        csum = sum(15 - x for x in digits)
        # csum << 4, written as 2 bytes, read as 3 base-16 digits
        digits.append((csum >> 8) & 15)
        digits.append((csum >> 4) & 15)
        digits.append(csum & 15)
        return digits

    def _wots_pk(self, hs, sk_seed, layer, tree, kp):
        """wots_pkGen (Algorithm 6)."""
        f = hs.f
        kpb = _i4(kp)
        prf_prefix = hs.head(layer, tree, _WOTS_PRF) + kpb
        hash_prefix = hs.head(layer, tree, _WOTS_HASH) + kpb
        steps = _I4[:15]
        tmp = []
        for j in range(self.len):
            jb = _I4[j]
            x = f(prf_prefix + jb + _Z4, sk_seed)
            prefix = hash_prefix + jb
            for sb in steps:
                x = f(prefix + sb, x)
            tmp.append(x)
        return hs.t(hs.head(layer, tree, _WOTS_PK) + kpb + _Z8, b"".join(tmp))

    def _wots_sign(self, hs, msg, sk_seed, layer, tree, kp):
        """wots_sign (Algorithm 7)."""
        f = hs.f
        kpb = _i4(kp)
        prf_prefix = hs.head(layer, tree, _WOTS_PRF) + kpb
        hash_prefix = hs.head(layer, tree, _WOTS_HASH) + kpb
        out = []
        for j, digit in enumerate(self._wots_digits(msg)):
            jb = _I4[j]
            x = f(prf_prefix + jb + _Z4, sk_seed)
            prefix = hash_prefix + jb
            for s in range(digit):
                x = f(prefix + _I4[s], x)
            out.append(x)
        return b"".join(out)

    def _wots_pk_from_sig(self, hs, sig, msg, layer, tree, kp):
        """wots_pkFromSig (Algorithm 8)."""
        f = hs.f
        n = self.n
        kpb = _i4(kp)
        hash_prefix = hs.head(layer, tree, _WOTS_HASH) + kpb
        tmp = []
        for j, digit in enumerate(self._wots_digits(msg)):
            x = sig[j * n:(j + 1) * n]
            prefix = hash_prefix + _I4[j]
            for s in range(digit, 15):
                x = f(prefix + _I4[s], x)
            tmp.append(x)
        return hs.t(hs.head(layer, tree, _WOTS_PK) + kpb + _Z8, b"".join(tmp))

    # ---- XMSS (FIPS 205 section 6) ----

    def _xmss_tree(self, hs, sk_seed, layer, tree):
        """All levels of one XMSS tree: levels[z][i] is xmss_node(i, z); levels[h'] = [root]."""
        h = hs.h
        nodes = [self._wots_pk(hs, sk_seed, layer, tree, i) for i in range(1 << self.hp)]
        levels = [nodes]
        prefix = hs.head(layer, tree, _TREE) + _Z4
        for z in range(1, self.hp + 1):
            zb = prefix + _i4(z)
            nodes = [h(zb + _i4(i), nodes[2 * i] + nodes[2 * i + 1])
                     for i in range(len(nodes) // 2)]
            levels.append(nodes)
        return levels

    def _xmss_sign(self, hs, msg, sk_seed, idx, layer, tree):
        """xmss_sign (Algorithm 10): returns (SIG_XMSS, root of the tree)."""
        levels = self._xmss_tree(hs, sk_seed, layer, tree)
        auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(self.hp))
        return self._wots_sign(hs, msg, sk_seed, layer, tree, idx) + auth, levels[self.hp][0]

    def _xmss_pk_from_sig(self, hs, idx, sig, msg, layer, tree):
        """xmss_pkFromSig (Algorithm 11)."""
        n = self.n
        h = hs.h
        wots_len = self.len * n
        node = self._wots_pk_from_sig(hs, sig[:wots_len], msg, layer, tree, idx)
        prefix = hs.head(layer, tree, _TREE) + _Z4
        for z in range(self.hp):
            sibling = sig[wots_len + z * n:wots_len + (z + 1) * n]
            adrs = prefix + _i4(z + 1) + _i4(idx >> (z + 1))
            if (idx >> z) & 1:
                node = h(adrs, sibling + node)
            else:
                node = h(adrs, node + sibling)
        return node

    # ---- FORS (FIPS 205 section 8) ----

    def _fors_indices(self, md):
        """base_2b(md, a, k) (Algorithm 4)."""
        a = self.a
        total = int.from_bytes(md, "big")
        bits = 8 * len(md)
        mask = (1 << a) - 1
        return [(total >> (bits - a * (i + 1))) & mask for i in range(self.k)]

    def _fors_sign(self, hs, md, sk_seed, tree, kp):
        """fors_sign (Algorithm 16): returns (SIG_FORS, FORS public key)."""
        f, h = hs.f, hs.h
        a = self.a
        kpb = _i4(kp)
        prf_prefix = hs.head(0, tree, _FORS_PRF) + kpb + _Z4
        tree_prefix = hs.head(0, tree, _FORS_TREE) + kpb
        leaf_prefix = tree_prefix + _Z4
        out = []
        roots = []
        for i, idx in enumerate(self._fors_indices(md)):
            base = i << a
            sks = [f(prf_prefix + _i4(base + j), sk_seed) for j in range(1 << a)]
            out.append(sks[idx])
            nodes = [f(leaf_prefix + _i4(base + j), sk) for j, sk in enumerate(sks)]
            for z in range(1, a + 1):
                out.append(nodes[(idx >> (z - 1)) ^ 1])
                zb = tree_prefix + _i4(z)
                off = i << (a - z)
                nodes = [h(zb + _i4(off + j), nodes[2 * j] + nodes[2 * j + 1])
                         for j in range(len(nodes) // 2)]
            roots.append(nodes[0])
        pk = hs.t(hs.head(0, tree, _FORS_ROOTS) + kpb + _Z8, b"".join(roots))
        return b"".join(out), pk

    def _fors_pk_from_sig(self, hs, sig, md, tree, kp):
        """fors_pkFromSig (Algorithm 17)."""
        f, h = hs.f, hs.h
        n, a = self.n, self.a
        kpb = _i4(kp)
        tree_prefix = hs.head(0, tree, _FORS_TREE) + kpb
        leaf_prefix = tree_prefix + _Z4
        roots = []
        pos = 0
        for i, idx in enumerate(self._fors_indices(md)):
            node = f(leaf_prefix + _i4((i << a) + idx), sig[pos:pos + n])
            pos += n
            for z in range(a):
                sibling = sig[pos:pos + n]
                pos += n
                adrs = tree_prefix + _i4(z + 1) + _i4((i << (a - z - 1)) + (idx >> (z + 1)))
                if (idx >> z) & 1:
                    node = h(adrs, sibling + node)
                else:
                    node = h(adrs, node + sibling)
            roots.append(node)
        return hs.t(hs.head(0, tree, _FORS_ROOTS) + kpb + _Z8, b"".join(roots))

    # ---- internal interface (FIPS 205 section 9) ----

    def keypair_internal(self, sk_seed, sk_prf, pk_seed):
        """slh_keygen_internal (Algorithm 18): returns (pk, sk) from three n-byte seeds."""
        n = self.n
        sk_seed = _need_bytes("sk_seed", sk_seed, n)
        sk_prf = _need_bytes("sk_prf", sk_prf, n)
        pk_seed = _need_bytes("pk_seed", pk_seed, n)
        hs = self._hashes(pk_seed)
        pk_root = self._xmss_tree(hs, sk_seed, self.d - 1, 0)[self.hp][0]
        return pk_seed + pk_root, sk_seed + sk_prf + pk_seed + pk_root

    def sign_internal(self, msg, sk, addrnd=None):
        """slh_sign_internal (Algorithm 19). addrnd: n bytes, or None for the deterministic
        variant (opt_rand = PK.seed). No domain separation: known-answer testing only."""
        n = self.n
        msg = _as_bytes("msg", msg)
        sk = _need_bytes("sk", sk, self.SECRETKEYBYTES)
        sk_seed, sk_prf, pk_seed, pk_root = sk[:n], sk[n:2 * n], sk[2 * n:3 * n], sk[3 * n:]
        opt_rand = pk_seed if addrnd is None else _need_bytes("addrnd", addrnd, n)
        hs = self._hashes(pk_seed)
        r = self._prf_msg(sk_prf, opt_rand, msg)
        md, idx_tree, idx_leaf = self._split_digest(self._h_msg(r, pk_seed, pk_root, msg))
        sig_fors, root = self._fors_sign(hs, md, sk_seed, idx_tree, idx_leaf)
        parts = [r, sig_fors]
        # ht_sign (Algorithm 12)
        mask = (1 << self.hp) - 1
        for layer in range(self.d):
            sig_xmss, root = self._xmss_sign(hs, root, sk_seed, idx_leaf, layer, idx_tree)
            parts.append(sig_xmss)
            idx_leaf = idx_tree & mask
            idx_tree >>= self.hp
        return b"".join(parts)

    def verify_internal(self, sig, msg, pk):
        """slh_verify_internal (Algorithm 20): True if the signature is valid."""
        n = self.n
        sig = _as_bytes("sig", sig)
        msg = _as_bytes("msg", msg)
        pk = _need_bytes("pk", pk, self.PUBLICKEYBYTES)
        if len(sig) != self.BYTES:
            return False
        pk_seed, pk_root = pk[:n], pk[n:]
        hs = self._hashes(pk_seed)
        r = sig[:n]
        fors_len = self.k * (1 + self.a) * n
        md, idx_tree, idx_leaf = self._split_digest(self._h_msg(r, pk_seed, pk_root, msg))
        node = self._fors_pk_from_sig(hs, sig[n:n + fors_len], md, idx_tree, idx_leaf)
        # ht_verify (Algorithm 13)
        xmss_len = (self.len + self.hp) * n
        pos = n + fors_len
        mask = (1 << self.hp) - 1
        for layer in range(self.d):
            node = self._xmss_pk_from_sig(hs, idx_leaf, sig[pos:pos + xmss_len], node, layer,
                                          idx_tree)
            pos += xmss_len
            idx_leaf = idx_tree & mask
            idx_tree >>= self.hp
        return ct_eq(node, pk_root)

    # ---- external interface (FIPS 205 section 10) ----

    def keypair(self):
        """slh_keygen (Algorithm 21): SK.seed || SK.prf || PK.seed is one 3n-byte RNG draw."""
        n = self.n
        seeds = randombytes(3 * n)
        return self.keypair_internal(seeds[:n], seeds[n:2 * n], seeds[2 * n:])

    def _pure_message(self, msg, ctx):
        msg = _as_bytes("msg", msg)
        ctx = _as_bytes("ctx", ctx)
        if len(ctx) > MAX_CONTEXTBYTES:
            raise NcError("%s: context string longer than 255 bytes" % self.name)
        return bytes([0, len(ctx)]) + ctx + msg

    def _prehash_message(self, msg, ctx, ph):
        msg = _as_bytes("msg", msg)
        ctx = _as_bytes("ctx", ctx)
        if len(ctx) > MAX_CONTEXTBYTES:
            raise NcError("%s: context string longer than 255 bytes" % self.name)
        if isinstance(ph, str):
            ph = _PREHASH_BY_NAME.get(ph)
        if isinstance(ph, bool) or ph not in _PREHASH:
            raise NcError("%s: unknown pre-hash function" % self.name)
        if not _prehash_strong_enough(self.n, ph):
            # refused on signing and on verification (fail-closed), like an unknown function
            raise NcError("%s: pre-hash function %s is weaker than the parameter set (FIPS 205 "
                          "section 10.2 asks for %d bits of collision strength)"
                          % (self.name, _PREHASH[ph][0], 8 * self.n))
        _, oid_last, fn = _PREHASH[ph]
        return bytes([1, len(ctx)]) + ctx + _OID_PREFIX + bytes([oid_last]) + fn(msg)

    def _sign(self, mprime, sk, hedged):
        sk = _need_bytes("sk", sk, self.SECRETKEYBYTES)
        return self.sign_internal(mprime, sk, randombytes(self.n) if hedged else None)

    def sign_ctx(self, msg, ctx, sk):
        """slh_sign (Algorithm 22), hedged, with a context string of 0..255 bytes."""
        return self._sign(self._pure_message(msg, ctx), sk, True)

    def sign_ctx_deterministic(self, msg, ctx, sk):
        """slh_sign, deterministic variant (opt_rand = PK.seed)."""
        return self._sign(self._pure_message(msg, ctx), sk, False)

    def sign(self, msg, sk):
        """Pure SLH-DSA with the empty context string (hedged)."""
        return self.sign_ctx(msg, b"", sk)

    def verify_ctx(self, sig, msg, ctx, pk):
        """slh_verify (Algorithm 24): True if the signature is valid."""
        return self.verify_internal(sig, self._pure_message(msg, ctx), pk)

    def verify(self, sig, msg, pk):
        """Pure SLH-DSA verification with the empty context string."""
        return self.verify_ctx(sig, msg, b"", pk)

    def hash_sign(self, msg, ctx, ph, sk):
        """hash_slh_sign (Algorithm 23), hedged. ph: a ``Prehash`` member (or its ACVP name).

        NcError if ph has fewer than 8n bits of collision strength (FIPS 205 section 10.2): the
        224-bit functions on every set, the 256-bit ones on the 192 and 256 sets, SHA2-384 and
        SHA3-384 on the 256 sets. hash_verify raises the same error (it does not return False).
        """
        return self._sign(self._prehash_message(msg, ctx, ph), sk, True)

    def hash_sign_deterministic(self, msg, ctx, ph, sk):
        """hash_slh_sign, deterministic variant."""
        return self._sign(self._prehash_message(msg, ctx, ph), sk, False)

    def hash_verify(self, sig, msg, ctx, ph, pk):
        """hash_slh_verify (Algorithm 25): True if the signature is valid."""
        return self.verify_internal(sig, self._prehash_message(msg, ctx, ph), pk)


#                         name                 family   n   h   d  h'  a   k   m
sha2_128s = SLHDSA("SLH-DSA-SHA2-128s", "sha2", 16, 63, 7, 9, 12, 14, 30)
sha2_128f = SLHDSA("SLH-DSA-SHA2-128f", "sha2", 16, 66, 22, 3, 6, 33, 34)
sha2_192s = SLHDSA("SLH-DSA-SHA2-192s", "sha2", 24, 63, 7, 9, 14, 17, 39)
sha2_192f = SLHDSA("SLH-DSA-SHA2-192f", "sha2", 24, 66, 22, 3, 8, 33, 42)
sha2_256s = SLHDSA("SLH-DSA-SHA2-256s", "sha2", 32, 64, 8, 8, 14, 22, 47)
sha2_256f = SLHDSA("SLH-DSA-SHA2-256f", "sha2", 32, 68, 17, 4, 9, 35, 49)
shake_128s = SLHDSA("SLH-DSA-SHAKE-128s", "shake", 16, 63, 7, 9, 12, 14, 30)
shake_128f = SLHDSA("SLH-DSA-SHAKE-128f", "shake", 16, 66, 22, 3, 6, 33, 34)
shake_192s = SLHDSA("SLH-DSA-SHAKE-192s", "shake", 24, 63, 7, 9, 14, 17, 39)
shake_192f = SLHDSA("SLH-DSA-SHAKE-192f", "shake", 24, 66, 22, 3, 8, 33, 42)
shake_256s = SLHDSA("SLH-DSA-SHAKE-256s", "shake", 32, 64, 8, 8, 14, 22, 47)
shake_256f = SLHDSA("SLH-DSA-SHAKE-256f", "shake", 32, 68, 17, 4, 9, 35, 49)

PARAMETER_SETS = {
    "sha2_128s": sha2_128s, "sha2_128f": sha2_128f,
    "sha2_192s": sha2_192s, "sha2_192f": sha2_192f,
    "sha2_256s": sha2_256s, "sha2_256f": sha2_256f,
    "shake_128s": shake_128s, "shake_128f": shake_128f,
    "shake_192s": shake_192s, "shake_192f": shake_192f,
    "shake_256s": shake_256s, "shake_256f": shake_256f,
}
