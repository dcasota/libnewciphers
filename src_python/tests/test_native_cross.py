"""The native backend against the pure-Python reference, and against itself.

1. ``RoundTrip``      every parameter set of every scheme, natively: key sizes, sign / verify or
                      encaps / decaps, tampered inputs.
2. ``Extras``         every further function of ML-KEM, ML-DSA, SLH-DSA and FAEST (context strings,
                      pre-hash, deterministic and internal interfaces, external mu, key checks).
3. ``BitExact``       same random bytes -> same keys, signatures and ciphertexts in both
                      backends. Pure Python is slow, so only the parameter sets in ``FAST`` run
                      by default; ``NC_FULL_KAT=1`` runs every set that has a pure port.
4. ``Symmetric``      Ascon, wGCM, accordion modes and Rijndael-256 on random inputs, both
                      backends, including the stateful interfaces.
5. ``Classical``      hash functions, HMAC / HKDF, AES-GCM / ChaCha20-Poly1305 / key wrap, X25519,
                      ECDH on the NIST curves, LMS / HSS verification and the hybrid groups: both backends bit for bit
                      (random inputs, derandomised interfaces, the same DRBG bytes), the stateful
                      classes ``Hash``, ``Hmac``, ``AeadNoncegen``, and the error cases.
6. ``Hpke``           every HPKE function in both backends from the same randomness (four suites
                      by default, 63 with ``NC_FULL_KAT=1``), the context rules (no copies) and the
                      error codes.
7. ``Keys``           the algorithm table of the C library against the Python one, DER, PEM,
                      SubjectPublicKeyInfo, PKCS#8, the raw container, the import checks, wrapped
                      keys and the key hierarchy in both backends, with the error codes.
8. ``ErrorParity``    wrong lengths and wrong types give the same kind of result in both backends,
                      for every function that exists in both.
9. ``ZzCoverage``     every function of ``include/nc_*.h`` was called through the Python API by
                      the tests above (runs last; needs the whole module to run).

Needs the native library (``native/build.py``); without it the module is skipped.
"""

import hashlib
import importlib
import os
import random
import time
import unittest

from newciphers import backend
from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook

FULL = os.environ.get("NC_FULL_KAT") == "1"
KEMS = ("mlkem", "hqc", "frodokem")
# KEMs without a pure-Python port (native only): round trips and coverage, no bit-exact comparison
NATIVE_ONLY_KEMS = ("mceliece",)
SIGNATURES = ("mldsa", "slhdsa", "faest", "mayo", "uov", "qruov", "snova", "mqom", "sdith", "sqisign")

# Parameter sets whose pure-Python key generation + signing is quick enough for a default run.
FAST = {
    "mlkem": ("512", "768", "1024"),
    "hqc": ("1",),
    "frodokem": ("640_aes", "640_shake"),
    "mldsa": ("44", "65", "87"),
    "slhdsa": ("shake_128f",),
    "faest": ("128f",),
    "mayo": ("mayo_1", "mayo_2"),
    "uov": ("ip_pkc_skc",),
    "qruov": ("1q127l3_aes",),
    "snova": ("i_k",),
    "mqom": ("cat1_gf16_fast_ct",),
    "sdith": ("cat1_fast",),
    "sqisign": ("lvl1",),
    "ecdh": ("p256",),
    "hybrid": ("xwing", "x25519mlkem768"),
}

_spec = _schemes = _lib = None
_trace = set()


def setUpModule():
    global _spec, _schemes, _lib
    backend.wire_all()      # imports every scheme package (each wires itself on import)
    if not backend.native_available():
        raise unittest.SkipTest("native library not available: %s" % backend.native_error())
    from newciphers._native import _lib as lib_module, _schemes as schemes_module, _spec as spec_module
    _spec, _schemes, _lib = spec_module, schemes_module, lib_module
    backend.wire_all()
    _lib.loaded().trace = _trace


def tearDownModule():
    if _lib is not None and _lib.loaded() is not None:
        _lib.loaded().trace = None
    set_randombytes_hook(None)


def parameter_sets(scheme):
    module = importlib.import_module("newciphers." + scheme)
    names = sorted({f[1] for f in _spec.FUNCTIONS.values() if f[0] == scheme and f[1] is not None})
    out = []
    for ps in names:
        obj = _schemes._find_parameter_set(module, scheme, ps)
        if obj is None:
            raise AssertionError("no object for %s %s" % (scheme, ps))
        out.append((ps, obj))
    return out


def has_pure(obj, method="keypair"):
    return getattr(getattr(obj, method, None), "newciphers_pure", None) is not None


def const(name):
    return _lib.loaded().constant(name)


def flip(data, index=0):
    b = bytearray(data)
    b[index % len(b)] ^= 0x01
    return bytes(b)


class RoundTrip(unittest.TestCase):
    def setUp(self):
        ctx = backend.use("native")
        ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)

    def test_signatures_every_parameter_set(self):
        for scheme in SIGNATURES:
            for ps, o in parameter_sets(scheme):
                with self.subTest(scheme=scheme, ps=ps):
                    prefix = "NC_%s_%s_" % (scheme.upper(), ps.upper())
                    pk, sk = o.keypair()
                    self.assertEqual((len(pk), len(sk)), (const(prefix + "PUBLICKEYBYTES"), const(prefix + "SECRETKEYBYTES")))
                    self.assertEqual((o.PUBLICKEYBYTES, o.SECRETKEYBYTES, o.BYTES),
                                     (len(pk), len(sk), const(prefix + "BYTES")))
                    msg = b"libnewciphers native round trip " + ps.encode()
                    sig = o.sign(msg, sk)
                    self.assertIs(type(sig), bytes)
                    self.assertEqual(len(sig), o.BYTES)
                    self.assertIs(o.verify(sig, msg, pk), True)
                    self.assertIs(o.verify(sig, msg + b"x", pk), False)
                    self.assertIs(o.verify(flip(sig, len(sig) // 2), msg, pk), False)
                    pk2, _ = o.keypair()
                    self.assertNotEqual(pk2, pk)
                    self.assertIs(o.verify(sig, msg, pk2), False)
                    self.assertIs(o.verify(o.sign(b"", sk), b"", pk), True)        # empty message

    def test_kems_every_parameter_set(self):
        for scheme in KEMS + NATIVE_ONLY_KEMS:
            for ps, o in parameter_sets(scheme):
                with self.subTest(scheme=scheme, ps=ps):
                    prefix = "NC_%s_%s_" % (scheme.upper(), ps.upper())
                    pk, sk = o.keypair()
                    ct, ss = o.encaps(pk)
                    self.assertEqual((len(pk), len(sk), len(ct), len(ss)),
                                     tuple(const(prefix + n) for n in ("PUBLICKEYBYTES", "SECRETKEYBYTES",
                                                                       "CIPHERTEXTBYTES", "BYTES")))
                    self.assertEqual((o.PUBLICKEYBYTES, o.SECRETKEYBYTES, o.CIPHERTEXTBYTES, o.BYTES),
                                     (len(pk), len(sk), len(ct), len(ss)))
                    self.assertEqual(o.decaps(ct, sk), ss)
                    rejected = o.decaps(flip(ct, 7), sk)             # implicit rejection: no error,
                    self.assertEqual(len(rejected), len(ss))          # an unrelated secret
                    self.assertNotEqual(rejected, ss)
                    ct2, ss2 = o.encaps(pk)
                    self.assertNotEqual((ct2, ss2), (ct, ss))


class Extras(unittest.TestCase):
    def setUp(self):
        ctx = backend.use("native")
        ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)

    def test_mlkem(self):
        for ps, o in parameter_sets("mlkem"):
            with self.subTest(ps=ps):
                coins, m = bytes(range(64)), bytes(range(32))
                pk, sk = o.keypair_derand(coins)
                self.assertEqual(o.keypair_derand(coins), (pk, sk))
                ct, ss = o.encaps_derand(pk, m)
                self.assertEqual(o.encaps_derand(pk, m), (ct, ss))
                self.assertEqual(o.decaps(ct, sk), ss)
                self.assertIs(o.check_pk(pk), True)
                self.assertIs(o.check_sk(sk), True)
                self.assertIs(o.check_pk(b"\xff" * len(pk)), False)     # coefficients >= q
                self.assertIs(o.check_sk(flip(sk, len(sk) - 40)), False)  # H(ek) no longer matches
                with self.assertRaises(NcError):
                    o.encaps(b"\xff" * len(pk))                          # the modulus check is part of encaps

    def test_mldsa(self):
        digests = {"NC_MLDSA_PH_SHA2_256": hashlib.sha256, "NC_MLDSA_PH_SHA2_512": hashlib.sha512,
                   "NC_MLDSA_PH_SHA3_384": hashlib.sha3_384}
        for ps, o in parameter_sets("mldsa"):
            with self.subTest(ps=ps):
                pk, sk = o.keypair_internal(bytes(range(32)))
                self.assertEqual(o.keypair_internal(bytes(range(32))), (pk, sk))
                msg, ctx = b"message", b"context"
                sig = o.sign_ctx(msg, ctx, sk)
                self.assertTrue(o.verify_ctx(sig, msg, ctx, pk))
                self.assertFalse(o.verify_ctx(sig, msg, b"other", pk))
                self.assertFalse(o.verify(sig, msg, pk))
                self.assertTrue(o.verify(o.sign(msg, sk), msg, pk))
                mprime = b"\x00" + bytes([len(ctx)]) + ctx + msg
                self.assertTrue(o.verify_internal(sig, mprime, pk))
                si = o.sign_internal(mprime, bytes(32), sk)
                self.assertEqual(o.sign_internal(mprime, bytes(32), sk), si)
                self.assertTrue(o.verify_ctx(si, msg, ctx, pk))
                if hasattr(o, "sign_ctx_deterministic"):
                    self.assertEqual(o.sign_ctx_deterministic(msg, ctx, sk), si)
                if hasattr(o, "compute_mu"):
                    mu = o.compute_mu(msg, ctx, pk)
                    self.assertEqual(len(mu), 64)
                    se = o.sign_extmu(mu, sk)
                    self.assertTrue(o.verify_extmu(se, mu, pk))
                    self.assertTrue(o.verify_ctx(se, msg, ctx, pk))
                    self.assertTrue(o.verify_extmu(sig, mu, pk))
                    self.assertFalse(o.verify_extmu(se, flip(mu), pk))
                    self.assertEqual(o.sign_extmu_deterministic(mu, sk), si)
                if hasattr(o, "hash_sign_digest"):
                    for macro, h in digests.items():
                        alg, ph = const(macro), h(msg).digest()
                        hs = o.hash_sign_digest(ph, ctx, alg, sk)
                        self.assertTrue(o.hash_verify_digest(hs, ph, ctx, alg, pk))
                        self.assertFalse(o.hash_verify_digest(hs, flip(ph), ctx, alg, pk))
                        self.assertFalse(o.verify_ctx(hs, msg, ctx, pk))          # domain separation
                        hd = o.hash_sign_digest_deterministic(ph, ctx, alg, sk)
                        self.assertEqual(o.hash_sign_digest_deterministic(ph, ctx, alg, sk), hd)
                        self.assertTrue(o.hash_verify_digest(hd, ph, ctx, alg, pk))
                        with self.assertRaises(NcError):
                            o.hash_sign_digest(ph + b"\0", ctx, alg, sk)           # wrong digest length
                if hasattr(o, "pk_from_sk"):
                    self.assertEqual(o.pk_from_sk(sk), pk)
                    with self.assertRaises(NcError):
                        o.pk_from_sk(flip(sk, 100))

    def test_faest(self):
        for ps, o in parameter_sets("faest"):
            with self.subTest(ps=ps):
                pk, sk = o.keypair()
                self.assertIs(o.validate_keypair(pk, sk), True)
                self.assertIs(o.validate_keypair(flip(pk, 5), sk), False)
                self.assertIs(o.validate_keypair(pk[:-1], sk), False)       # wrong length: invalid
                self.assertIs(o.validate_keypair(pk, sk + bytes(1)), False)
                with self.assertRaises(NcError):
                    o.validate_keypair("pk", sk)
                a = o.sign_with_randomness(b"msg", sk, bytes(16))
                self.assertEqual(o.sign_with_randomness(b"msg", sk, bytes(16)), a)
                self.assertNotEqual(o.sign_with_randomness(b"msg", sk, b"other rho"), a)
                self.assertTrue(o.verify(a, b"msg", pk))
                self.assertTrue(o.verify(o.sign_with_randomness(b"msg", sk, b""), b"msg", pk))

    def test_slhdsa(self):
        from newciphers.slhdsa import Prehash
        for ps, o in parameter_sets("slhdsa"):
            with self.subTest(ps=ps):
                n = o.N
                pk, sk = o.keypair_internal(bytes([1]) * n, bytes([2]) * n, bytes([3]) * n)
                self.assertEqual(o.keypair_internal(bytes([1]) * n, bytes([2]) * n, bytes([3]) * n), (pk, sk))
                self.assertEqual((len(pk), len(sk)), (2 * n, 4 * n))
                msg, ctx = b"message", b"context"
                det = o.sign_ctx_deterministic(msg, ctx, sk)
                self.assertEqual(len(det), o.BYTES)
                self.assertTrue(o.verify_ctx(det, msg, ctx, pk))
                self.assertFalse(o.verify_ctx(det, msg, b"", pk))
                self.assertFalse(o.verify(det, msg, pk))
                mprime = b"\x00" + bytes([len(ctx)]) + ctx + msg
                self.assertEqual(o.sign_internal(mprime, sk, None), det)        # addrnd = NULL
                self.assertEqual(o.sign_internal(mprime, sk), det)              # default argument
                self.assertTrue(o.verify_internal(det, mprime, pk))
                rnd = o.sign_internal(mprime, sk, bytes([9]) * n)
                self.assertNotEqual(rnd, det)
                self.assertTrue(o.verify_internal(rnd, mprime, pk))
                with self.assertRaises(NcError):
                    o.sign_internal(mprime, sk, bytes(n + 1))
                self.assertTrue(o.verify_ctx(o.sign_ctx(msg, ctx, sk), msg, ctx, pk))
                hd = o.hash_sign_deterministic(msg, ctx, Prehash.SHA2_512, sk)
                self.assertTrue(o.hash_verify(hd, msg, ctx, Prehash.SHA2_512, pk))
                self.assertFalse(o.hash_verify(hd, msg, ctx, Prehash.SHA3_512, pk))
                # a pre-hash weaker than the set (FIPS 205 section 10.2) is an argument error on
                # signing and on verification, in both backends
                weak = Prehash.SHA3_224 if n == 16 else Prehash.SHA2_256
                with self.assertRaises(NcError):
                    o.hash_sign_deterministic(msg, ctx, weak, sk)
                with self.assertRaises(NcError):
                    o.hash_verify(hd, msg, ctx, weak, pk)
                self.assertFalse(o.verify_ctx(hd, msg, ctx, pk))
                self.assertTrue(o.hash_verify(o.hash_sign(msg, ctx, Prehash.SHAKE_256, sk), msg, ctx,
                                              Prehash.SHAKE_256, pk))


class BitExact(unittest.TestCase):
    """The same random bytes give the same outputs in both backends."""

    def tearDown(self):
        set_randombytes_hook(None)

    def run_both(self, fn):
        out = {}
        for mode in ("pure", "native"):
            set_randombytes_hook(NistCtrDrbg(hashlib.sha384(b"newciphers cross-check").digest()).random_bytes)
            try:
                with backend.use(mode):
                    out[mode] = fn()
            finally:
                set_randombytes_hook(None)
        return out["pure"], out["native"]

    def chosen(self, scheme):
        sets = [(ps, o) for ps, o in parameter_sets(scheme) if has_pure(o)]
        self.assertTrue(sets, "no parameter set of %s has a pure port" % scheme)
        if FULL:
            return sets
        fast = [(ps, o) for ps, o in sets if ps in FAST[scheme]]
        self.assertTrue(fast, "FAST names no existing parameter set of %s" % scheme)
        return fast

    def test_signatures(self):
        for scheme in SIGNATURES:
            for ps, o in self.chosen(scheme):
                with self.subTest(scheme=scheme, ps=ps):
                    def flow(o=o):
                        pk, sk = o.keypair()
                        return pk, sk, o.sign(b"cross-check message", sk)
                    t = time.perf_counter()
                    pure, native = self.run_both(flow)
                    self.assertEqual(pure[0], native[0], "public key")
                    self.assertEqual(pure[1], native[1], "secret key")
                    self.assertEqual(pure[2], native[2], "signature")
                    # each backend accepts the other's signature and rejects a damaged one
                    with backend.use("pure"):
                        self.assertTrue(o.verify(native[2], b"cross-check message", pure[0]))
                        self.assertFalse(o.verify(flip(native[2], 3), b"cross-check message", pure[0]))
                    with backend.use("native"):
                        self.assertTrue(o.verify(pure[2], b"cross-check message", native[0]))
                    if os.environ.get("NC_NATIVE_TIMES"):
                        print("  bit-exact %s %s: %.1f s" % (scheme, ps, time.perf_counter() - t), flush=True)

    def test_kems(self):
        for scheme in KEMS:
            for ps, o in self.chosen(scheme):
                with self.subTest(scheme=scheme, ps=ps):
                    def flow(o=o):
                        pk, sk = o.keypair()
                        ct, ss = o.encaps(pk)
                        return pk, sk, ct, ss, o.decaps(ct, sk), o.decaps(flip(ct, 11), sk)
                    pure, native = self.run_both(flow)
                    self.assertEqual(pure, native)
                    self.assertEqual(native[3], native[4])

    def test_deterministic_interfaces(self):
        from newciphers.mldsa import mldsa_44
        from newciphers.mlkem import mlkem_768
        from newciphers.slhdsa import Prehash, shake_128f
        rnd = random.Random(2026)

        def blob(n):
            return bytes(rnd.getrandbits(8) for _ in range(n))

        cases = []
        coins, m = blob(64), blob(32)
        cases.append(lambda: mlkem_768.keypair_derand(coins))
        cases.append(lambda: mlkem_768.encaps_derand(mlkem_768.keypair_derand(coins)[0], m))
        xi, msg, ctx = blob(32), blob(57), blob(9)
        mprime = b"\x00" + bytes([len(ctx)]) + ctx + msg
        cases.append(lambda: mldsa_44.keypair_internal(xi))
        cases.append(lambda: mldsa_44.sign_internal(mprime, blob(0) + bytes(32), mldsa_44.keypair_internal(xi)[1]))
        for name, args in (("sign_ctx_deterministic", (msg, ctx)), ("compute_mu", None), ("pk_from_sk", None)):
            fn = getattr(mldsa_44, name, None)
            if fn is None or fn.newciphers_pure is None:
                continue
            if name == "sign_ctx_deterministic":
                cases.append(lambda fn=fn: fn(msg, ctx, mldsa_44.keypair_internal(xi)[1]))
            elif name == "compute_mu":
                cases.append(lambda fn=fn: fn(msg, ctx, mldsa_44.keypair_internal(xi)[0]))
            else:
                cases.append(lambda fn=fn: fn(mldsa_44.keypair_internal(xi)[1]))
        n = shake_128f.N
        seeds = (blob(n), blob(n), blob(n))
        cases.append(lambda: shake_128f.keypair_internal(*seeds))
        cases.append(lambda: shake_128f.sign_ctx_deterministic(msg, ctx, shake_128f.keypair_internal(*seeds)[1]))
        cases.append(lambda: shake_128f.hash_sign_deterministic(msg, ctx, Prehash.SHA2_256,
                                                                shake_128f.keypair_internal(*seeds)[1]))
        for i, case in enumerate(cases):
            with self.subTest(case=i):
                pure, native = self.run_both(case)
                self.assertEqual(pure, native)


class Symmetric(unittest.TestCase):
    def both(self, fn):
        with backend.use("pure"):
            pure = fn()
        with backend.use("native"):
            native = fn()
        self.assertEqual(pure, native)
        return native

    def outcome(self, fn):
        try:
            return ("value", fn())
        except NcError:
            return ("NcError", None)

    def test_ascon(self):
        from newciphers import ascon
        rnd = random.Random(1)
        for _ in range(60):
            m, ad = rnd.randbytes(rnd.randrange(0, 70)), rnd.randbytes(rnd.randrange(0, 40))
            k, npub = rnd.randbytes(16), rnd.randbytes(16)
            c = self.both(lambda: ascon.ascon_aead128_encrypt(m, ad, npub, k))
            self.assertEqual(self.both(lambda: ascon.ascon_aead128_decrypt(c, ad, npub, k)), m)
            self.both(lambda: ascon.ascon_hash256(m))
            outlen = rnd.randrange(0, 100)
            self.both(lambda: ascon.ascon_xof128(outlen, m))
            self.both(lambda: ascon.ascon_cxof128(outlen, m, ad))
            if hasattr(ascon, "ascon_aead128_encrypt_ex"):
                taglen = rnd.choice((4, 8, 12, 16))
                k2 = rnd.choice((k, k + rnd.randbytes(16)))
                cx = self.both(lambda: ascon.ascon_aead128_encrypt_ex(m, ad, npub, k2, taglen))
                self.assertEqual(len(cx), len(m) + taglen)
                self.assertEqual(self.both(lambda: ascon.ascon_aead128_decrypt_ex(cx, ad, npub, k2, taglen)), m)
                for mode in ("pure", "native"):
                    with backend.use(mode):
                        with self.assertRaises(NcError):
                            ascon.ascon_aead128_decrypt_ex(flip(cx, -1), ad, npub, k2, taglen)
        for mode in ("pure", "native"):
            with backend.use(mode):
                with self.assertRaises(NcError):
                    ascon.ascon_cxof128(8, b"", bytes(257))
                if hasattr(ascon, "ascon_aead128_encrypt_ex"):
                    for bad_tag in (0, 3, 17):
                        with self.assertRaises(NcError):
                            ascon.ascon_aead128_encrypt_ex(b"m", b"", bytes(16), bytes(16), bad_tag)
                    with self.assertRaises(NcError):
                        ascon.ascon_aead128_encrypt_ex(b"m", b"", bytes(16), bytes(24), 16)

    def test_ascon_incremental(self):
        from newciphers import ascon
        if not hasattr(ascon, "AsconHash256"):
            self.skipTest("this tree has no incremental Ascon interface")
        rnd = random.Random(2)
        for _ in range(25):
            parts = [rnd.randbytes(rnd.randrange(0, 23)) for _ in range(rnd.randrange(0, 6))]
            whole = b"".join(parts)
            cs = rnd.randbytes(rnd.randrange(0, 30))
            cuts = [rnd.randrange(0, 20) for _ in range(3)]

            def hash_flow():
                h = ascon.AsconHash256()
                for p in parts:
                    h.update(p)
                twin = h.copy()
                twin.update(b"tail")
                return h.final(), twin.final()

            def xof_flow(make):
                x = make()
                for p in parts:
                    x.absorb(p)
                twin = x.copy()
                return [x.squeeze(c) for c in cuts], twin.squeeze(sum(cuts))

            digest, twin = self.both(hash_flow)
            pieces, joined = self.both(lambda: xof_flow(ascon.AsconXof128))
            cpieces, cjoined = self.both(lambda: xof_flow(lambda: ascon.AsconCxof128(cs)))
            with backend.use("native"):
                self.assertEqual(digest, ascon.ascon_hash256(whole))
                self.assertEqual(twin, ascon.ascon_hash256(whole + b"tail"))
                self.assertEqual(b"".join(pieces), ascon.ascon_xof128(sum(cuts), whole))
                self.assertEqual(joined, b"".join(pieces))
                self.assertEqual(b"".join(cpieces), ascon.ascon_cxof128(sum(cuts), whole, cs))
                self.assertEqual(cjoined, b"".join(cpieces))
        for mode in ("pure", "native"):
            with backend.use(mode):
                h = ascon.AsconHash256(b"abc")
                h.final()
                with self.assertRaises(NcError):
                    h.update(b"x")
                with self.assertRaises(NcError):
                    h.final()
                x = ascon.AsconXof128()
                x.absorb(b"abc")
                x.squeeze(5)
                with self.assertRaises(NcError):
                    x.absorb(b"more")
                with self.assertRaises(NcError):
                    ascon.AsconCxof128(bytes(257))
                y = ascon.AsconXof128().absorb(b"abc")
                y.clear()

    def test_wgcm(self):
        from newciphers import wgcm
        rnd = random.Random(3)
        for i in range(40):
            key, nonce = rnd.randbytes(32), rnd.randbytes(24)
            aad, pt = rnd.randbytes(rnd.randrange(0, 70)), rnd.randbytes(rnd.randrange(0, 100))
            taglen = rnd.choice((16, 24, 32))
            profile = rnd.choice((wgcm.PROFILE_WGHASH, wgcm.PROFILE_DGGP, wgcm.PROFILE_AVANZI))
            ct, tag = self.both(lambda: wgcm.wgcm_encrypt(key, nonce, aad, pt, taglen))
            self.assertEqual((len(ct), len(tag)), (len(pt), taglen))
            self.assertEqual(self.both(lambda: wgcm.wgcm_decrypt(key, nonce, aad, ct, tag)), pt)
            ct2, tag2 = self.both(lambda: wgcm.wgcm_encrypt_profile(profile, key, nonce, aad, pt, taglen))
            self.assertEqual(self.both(lambda: wgcm.wgcm_decrypt_profile(profile, key, nonce, aad, ct2, tag2)), pt)
            self.both(lambda: wgcm.wgcm_encrypt(key, nonce, aad, pt))               # default tag length
            blocks = rnd.randbytes(32 * rnd.randrange(0, 4))
            self.both(lambda: wgcm.wgcm_hash(profile, key, blocks))
            for mode in ("pure", "native"):
                with backend.use(mode):
                    with self.assertRaises(NcError):
                        wgcm.wgcm_decrypt(key, nonce, aad, ct, flip(tag))
                    with self.assertRaises(NcError):
                        wgcm.wgcm_decrypt(key, nonce, aad + b"x", ct, tag)
        bad = [lambda: wgcm.wgcm_encrypt(bytes(31), bytes(24), b"", b"x", 16),
               lambda: wgcm.wgcm_encrypt(bytes(32), bytes(23), b"", b"x", 16),
               lambda: wgcm.wgcm_encrypt(bytes(32), bytes(24), b"", b"x", 20),
               lambda: wgcm.wgcm_encrypt_profile(7, bytes(32), bytes(24), b"", b"x", 16),
               lambda: wgcm.wgcm_hash(0, bytes(32), bytes(33)),
               lambda: wgcm.wgcm_hash(0, bytes(31), bytes(32)),
               lambda: wgcm.wgcm_decrypt(bytes(32), bytes(24), b"", b"x", bytes(15))]
        for i, fn in enumerate(bad):
            for mode in ("pure", "native"):
                with self.subTest(case=i, mode=mode), backend.use(mode):
                    with self.assertRaises(NcError):
                        fn()

    def test_wgcm_iv_generator(self):
        from newciphers import wgcm
        for mode in ("pure", "native"):
            with self.subTest(mode=mode), backend.use(mode):
                g = wgcm.wgcm_ivgen_init_deterministic(bytes(range(12)))
                ivs = [wgcm.wgcm_ivgen_next(g) for _ in range(3)]
                self.assertEqual(ivs, [bytes(range(12)) + i.to_bytes(12, "big") for i in range(3)])
                self.assertEqual((g.count, g.random, g.fixed), (3, 0, bytes(range(12))))
                g.count = wgcm.MAX_INVOCATIONS
                with self.assertRaises(NcError):
                    g.next()
                r = wgcm.wgcm_ivgen_init_random()
                a, b = r.next(), wgcm.wgcm_ivgen_next(r)
                self.assertEqual((len(a), len(b), r.count, r.random), (24, 24, 2, 1))
                self.assertNotEqual(a, b)
                for bad in (bytes(11), bytes(13), "x", None):
                    with self.assertRaises(NcError):
                        wgcm.wgcm_ivgen_init_deterministic(bad)
        # under the RNG hook both backends draw the same bytes for random IVs
        out = []
        for mode in ("pure", "native"):
            set_randombytes_hook(NistCtrDrbg(bytes(48)).random_bytes)
            try:
                with backend.use(mode):
                    r = wgcm.wgcm_ivgen_init_random()
                    out.append((r.next(), r.next()))
            finally:
                set_randombytes_hook(None)
        self.assertEqual(out[0], out[1])

    def test_accordion(self):
        from newciphers import accordion as acc
        rnd = random.Random(4)
        modes = [("hctr2_aes128", 16, 16), ("hctr2_aes192", 24, 16), ("hctr2_aes256", 32, 16),
                 ("chctr2_aes128", 32, 16), ("chctr2_aes256", 64, 16), ("hctr2_r256", 32, 32)]
        for name, keylen, minlen in modes:
            enc, dec = getattr(acc, "accordion_%s_encrypt" % name), getattr(acc, "accordion_%s_decrypt" % name)
            for _ in range(12):
                key, tweak = rnd.randbytes(keylen), rnd.randbytes(rnd.randrange(0, 50))
                data = rnd.randbytes(rnd.randrange(minlen, minlen + 80))
                ct = self.both(lambda: enc(key, tweak, data))
                self.assertEqual(len(ct), len(data))
                self.assertEqual(self.both(lambda: dec(key, tweak, ct)), data)
            for mode in ("pure", "native"):
                with self.subTest(name=name, mode=mode), backend.use(mode):
                    with self.assertRaises(NcError):
                        enc(bytes(keylen + 1), b"", bytes(minlen))
                    with self.assertRaises(NcError):
                        enc(bytes(keylen), b"", bytes(minlen - 1))
        # caps lowered at run time are honoured by both backends
        acc.set_max_bits_log2(hctr2=12, chctr2=13, hctr2_r256=13)
        try:
            for mode in ("pure", "native"):
                with self.subTest(mode=mode), backend.use(mode):
                    self.assertEqual(len(acc.accordion_hctr2_aes128_encrypt(bytes(16), b"", bytes(512))), 512)
                    with self.assertRaises(NcError):
                        acc.accordion_hctr2_aes128_encrypt(bytes(16), b"", bytes(513))
                    with self.assertRaises(NcError):
                        acc.accordion_hctr2_aes128_encrypt(bytes(16), bytes(513), bytes(16))
                    with self.assertRaises(NcError):
                        acc.accordion_chctr2_aes128_encrypt(bytes(32), b"", bytes(1025))
                    with self.assertRaises(NcError):
                        acc.accordion_hctr2_r256_decrypt(bytes(32), b"", bytes(1025))
        finally:
            acc.set_max_bits_log2()

    def test_rijndael256(self):
        from newciphers import rijndael256 as rj
        rnd = random.Random(5)
        for _ in range(30):
            key, block, many = rnd.randbytes(32), rnd.randbytes(32), rnd.randbytes(32 * rnd.randrange(0, 5))

            def flow():
                c = rj.Rijndael256(key)
                ct = c.encrypt_block(block)
                ctx = rj.rijndael256_init(key)
                out = (ct, c.decrypt_block(ct), c.encrypt_blocks(many), rj.rijndael256_encrypt_block(ctx, block),
                       rj.rijndael256_decrypt_block(ctx, ct), c.encrypt_blocks(bytearray(many)))
                c.clear()
                rj.rijndael256_clear(ctx)
                return out

            out = self.both(flow)
            self.assertEqual((out[1], out[3], out[4], out[5]), (block, out[0], block, out[2]))
        for mode in ("pure", "native"):
            with self.subTest(mode=mode), backend.use(mode):
                for bad in (bytes(16), bytes(24), bytes(31), bytes(33), "k" * 32, None):
                    with self.assertRaises(NcError):
                        rj.Rijndael256(bad)
                c = rj.Rijndael256(bytes(32))
                for bad in (bytes(31), bytes(33), b""):
                    with self.assertRaises(NcError):
                        c.encrypt_block(bad)
                    with self.assertRaises(NcError):
                        c.decrypt_block(bad)
                with self.assertRaises(NcError):
                    c.encrypt_blocks(bytes(33))
                self.assertEqual(c.encrypt_blocks(b""), b"")
                c.clear()
                with self.assertRaises(NcError):
                    c.encrypt_block(bytes(32))
                with self.assertRaises(NcError):
                    rj.rijndael256_encrypt_block("not a context", bytes(32))
        # a context keeps the backend it was created with
        with backend.use("native"):
            native_ctx = rj.Rijndael256(bytes(range(32)))
        with backend.use("pure"):
            pure_ctx = rj.Rijndael256(bytes(range(32)))
            a = native_ctx.encrypt_block(bytes(32))
        with backend.use("native"):
            self.assertEqual(pure_ctx.encrypt_block(bytes(32)), a)


class Classical(unittest.TestCase):
    """Hash, HMAC / HKDF, AEAD, X25519, ECDH and the hybrid groups: both backends, bit for bit,
    on random and derandomised inputs, including the stateful classes and the error cases."""

    def tearDown(self):
        set_randombytes_hook(None)

    def both(self, fn):
        with backend.use("pure"):
            pure = fn()
        with backend.use("native"):
            native = fn()
        self.assertEqual(pure, native)
        return native

    def both_rng(self, fn):
        """The same with the same DRBG bytes behind the RNG of both backends."""
        out = []
        for mode in ("pure", "native"):
            set_randombytes_hook(NistCtrDrbg(hashlib.sha384(b"newciphers classical").digest()).random_bytes)
            try:
                with backend.use(mode):
                    out.append(fn())
            finally:
                set_randombytes_hook(None)
        self.assertEqual(out[0], out[1])
        return out[1]

    def outcome(self, fn):
        try:
            return ("value", fn())
        except NcError:
            return ("NcError", None)

    def same_outcome(self, fn):
        with backend.use("pure"):
            pure = self.outcome(fn)
        with backend.use("native"):
            native = self.outcome(fn)
        self.assertEqual(pure, native)
        return native

    def test_hash(self):
        from newciphers import hash as nh
        rnd = random.Random(11)
        fixed = ("sha224", "sha256", "sha384", "sha512", "sha512_256", "sha3_224", "sha3_256", "sha3_384", "sha3_512")
        refs = {"sha224": hashlib.sha224, "sha256": hashlib.sha256, "sha384": hashlib.sha384,
                "sha512": hashlib.sha512, "sha3_224": hashlib.sha3_224, "sha3_256": hashlib.sha3_256,
                "sha3_384": hashlib.sha3_384, "sha3_512": hashlib.sha3_512}
        for _ in range(12):
            data = rnd.randbytes(rnd.choice((0, 1, 55, 56, 63, 64, 111, 112, 135, 136, 137, 300)))
            for i, name in enumerate(fixed, 1):
                digest = self.both(lambda: getattr(nh, "hash_" + name)(data))
                if name in refs:
                    self.assertEqual(digest, refs[name](data).digest())
                self.assertEqual(self.both(lambda: nh.hash_digest(i, data)), digest)
                self.assertEqual(len(digest), self.both(lambda: nh.hash_digest_len(i)))
            outlen = rnd.randrange(0, 400)
            a = self.both(lambda: nh.hash_shake128(outlen, data))
            b = self.both(lambda: nh.hash_shake256(outlen, data))
            self.assertEqual((a, b), (hashlib.shake_128(data).digest(outlen), hashlib.shake_256(data).digest(outlen)))
            self.assertEqual(self.both(lambda: nh.hash_xof(nh.SHAKE128, outlen, data)), a)
            self.assertEqual(self.both(lambda: nh.hash_xof(nh.SHAKE256, outlen, bytearray(data))), b)
        for ident in (-1, 0, 1, 5, 9, 10, 11, 12, 1 << 40, "sha256", None, 2.0):
            self.both(lambda: (nh.hash_digest_len(ident), nh.hash_block_len(ident)))
        self.both(lambda: nh.hash_sha256(None))                     # None = empty input
        # incremental: pieces, copies, the XOF squeezed in pieces
        for ident in list(range(1, 12)):
            parts = [rnd.randbytes(rnd.randrange(0, 200)) for _ in range(rnd.randrange(0, 5))]
            cuts = [rnd.randrange(0, 150) for _ in range(3)]

            def flow():
                h = nh.Hash(ident)
                for p in parts:
                    h.update(p)
                twin = h.copy()
                twin.update(b"tail")
                if nh.hash_digest_len(ident):
                    return h.final(), twin.final(), int(h.id)
                out = [h.squeeze(c) for c in cuts], twin.squeeze(40), int(h.id)
                h.clear()
                return out

            got = self.both(flow)
            with backend.use("native"):
                whole = b"".join(parts)
                if nh.hash_digest_len(ident):
                    self.assertEqual(got[:2], (nh.hash_digest(ident, whole), nh.hash_digest(ident, whole + b"tail")))
                else:
                    self.assertEqual(b"".join(got[0]), nh.hash_xof(ident, sum(cuts), whole))
        bad = [lambda: nh.hash_digest(0, b"x"), lambda: nh.hash_digest(nh.SHAKE128, b"x"), lambda: nh.hash_digest(12, b"x"),
               lambda: nh.hash_xof(nh.SHA256, 8, b"x"), lambda: nh.hash_xof(nh.SHAKE128, -1, b"x"),
               lambda: nh.hash_sha256("text"), lambda: nh.hash_shake128(True, b"x"), lambda: nh.Hash(0),
               lambda: nh.Hash("sha256"), lambda: nh.Hash(nh.SHA256).squeeze(4),
               lambda: nh.Hash(nh.SHAKE256).final(), lambda: nh.Hash(nh.SHA256).update("text")]
        for i, fn in enumerate(bad):
            with self.subTest(case=i):
                self.assertEqual(self.same_outcome(fn)[0], "NcError")
        for mode in ("pure", "native"):
            with self.subTest(mode=mode), backend.use(mode):
                h = nh.Hash(nh.SHA3_256)
                h.update(b"abc")
                self.assertEqual(h.final(), hashlib.sha3_256(b"abc").digest())
                for use in (lambda: h.update(b"x"), h.final, h.copy):       # ended by final
                    with self.assertRaises(NcError):
                        use()
                x = nh.Hash(nh.SHAKE128)
                x.update(b"abc")
                with self.assertRaises(NcError):
                    x.final()                                   # an XOF has no digest ...
                self.assertEqual(x.squeeze(5), hashlib.shake_128(b"abc").digest(5))     # ... and stays usable
                with self.assertRaises(NcError):
                    x.update(b"more")                           # no input after the first squeeze
                x.clear()
                with self.assertRaises(NcError):
                    x.squeeze(1)

    def test_kdf(self):
        import hmac as std_hmac
        from newciphers import hash as nh, kdf
        rnd = random.Random(12)
        names = {1: "sha224", 2: "sha256", 3: "sha384", 4: "sha512", 6: "sha3_224", 7: "sha3_256", 8: "sha3_384",
                 9: "sha3_512"}
        for ident in range(1, 10):
            for _ in range(4):
                key, msg = rnd.randbytes(rnd.choice((0, 1, 20, 64, 65, 128, 200))), rnd.randbytes(rnd.randrange(0, 300))
                tag = self.both(lambda: kdf.kdf_hmac(ident, key, msg))
                if ident in names:
                    self.assertEqual(tag, std_hmac.new(key, msg, names[ident]).digest())
                digest = len(tag)
                short = max(digest // 2, 16) if digest >= 32 else min(digest // 2, 16)
                self.assertIs(self.both(lambda: kdf.kdf_hmac_verify(ident, tag, key, msg)), True)
                self.assertIs(self.both(lambda: kdf.kdf_hmac_verify(ident, tag[:short], key, msg)), True)
                self.assertIs(self.both(lambda: kdf.kdf_hmac_verify(ident, flip(tag, 3), key, msg)), False)
                self.assertIs(self.both(lambda: kdf.kdf_hmac_verify(ident, tag, key, msg + b"x")), False)
                for bad in (tag[:min(digest // 2, 16) - 1], tag + b"\0", b""):
                    self.assertEqual(self.same_outcome(lambda: kdf.kdf_hmac_verify(ident, bad, key, msg))[0], "NcError")
                parts = [msg[:len(msg) // 3], msg[len(msg) // 3:]]

                def flow():
                    h = kdf.Hmac(ident, key)
                    h.update(parts[0])
                    twin = h.copy()
                    third = h.copy()
                    h.update(parts[1])
                    twin.update(parts[1])
                    third.update(b"other")
                    return h.final(), twin.final_verify(tag), third.final_verify(tag), kdf.Hmac(ident, None).final()

                got = self.both(flow)
                self.assertEqual(got[:3], (tag, True, False))
                salt, ikm, info = rnd.randbytes(rnd.choice((0, 13, 80))), rnd.randbytes(rnd.randrange(0, 90)), rnd.randbytes(rnd.randrange(0, 60))
                okmlen = rnd.choice((0, 1, digest, digest + 1, 3 * digest + 7, 255 * digest))
                prk = self.both(lambda: kdf.kdf_hkdf_extract(ident, salt, ikm))
                okm = self.both(lambda: kdf.kdf_hkdf_expand(ident, okmlen, prk, info))
                self.assertEqual(self.both(lambda: kdf.kdf_hkdf(ident, okmlen, salt, ikm, info)), okm)
                self.assertEqual((len(prk), len(okm)), (digest, okmlen))
        bad = [lambda: kdf.kdf_hmac(nh.SHAKE128, b"k", b"m"), lambda: kdf.kdf_hmac(0, b"k", b"m"),
               lambda: kdf.kdf_hmac(2, "k", b"m"), lambda: kdf.kdf_hmac_verify(nh.SHAKE256, bytes(32), b"k", b"m"),
               lambda: kdf.kdf_hmac_verify(2, "tag", b"k", b"m"), lambda: kdf.kdf_hmac_verify("sha", bytes(32), b"k", b"m"),
               lambda: kdf.kdf_hkdf_expand(2, 255 * 32 + 1, bytes(32), b""), lambda: kdf.kdf_hkdf_expand(2, 16, bytes(31), b""),
               lambda: kdf.kdf_hkdf(2, -1, b"", b"", b""), lambda: kdf.kdf_hkdf(11, 16, b"", b"", b""),
               lambda: kdf.kdf_hkdf_extract(10, b"", b""), lambda: kdf.Hmac(10, b"k"), lambda: kdf.Hmac(2, 5)]
        for i, fn in enumerate(bad):
            with self.subTest(case=i):
                self.assertEqual(self.same_outcome(fn)[0], "NcError")
        for mode in ("pure", "native"):
            with self.subTest(mode=mode), backend.use(mode):
                h = kdf.Hmac(nh.SHA256, b"key")
                h.update(b"msg")
                with self.assertRaises(NcError):
                    h.final_verify(bytes(15))                   # a tag length that is never accepted ...
                with self.assertRaises(NcError):
                    h.final()                                   # ... and the object is ended by the attempt
                g = kdf.Hmac(nh.SHA256, b"key")
                g.clear()
                for use in (lambda: g.update(b"x"), g.final, g.copy, lambda: g.final_verify(bytes(32))):
                    with self.assertRaises(NcError):
                        use()

    def test_aead(self):
        from newciphers import aead
        rnd = random.Random(13)
        for _ in range(25):
            key = rnd.randbytes(rnd.choice((16, 24, 32)))
            nonce, aad, pt = rnd.randbytes(12), rnd.randbytes(rnd.randrange(0, 50)), rnd.randbytes(rnd.randrange(0, 150))
            taglen = rnd.choice((12, 13, 14, 15, 16))
            ct, tag = self.both(lambda: aead.aead_aes_gcm_encrypt(key, nonce, aad, pt, taglen))
            self.assertEqual((len(ct), len(tag)), (len(pt), taglen))
            self.assertEqual(self.both(lambda: aead.aead_aes_gcm_decrypt(key, nonce, aad, ct, tag)), pt)
            self.assertEqual(self.both(lambda: aead.aead_aes_gcm_encrypt(key, nonce, aad, pt))[0], ct)    # default tag
            iv = rnd.randbytes(rnd.choice((1, 8, 12, 13, 60)))
            ct2, tag2 = self.both(lambda: aead.aead_aes_gcm_encrypt_iv(key, iv, aad, pt, taglen))
            self.assertEqual(self.both(lambda: aead.aead_aes_gcm_decrypt_iv(key, iv, aad, ct2, tag2)), pt)
            sealed = self.both(lambda: aead.aead_aes_gcm_seal(key, nonce, aad, pt))
            self.assertEqual(self.both(lambda: aead.aead_aes_gcm_open(key, nonce, aad, sealed)), pt)
            k32 = rnd.randbytes(32)
            ct3, tag3 = self.both(lambda: aead.aead_chacha20_poly1305_encrypt(k32, nonce, aad, pt))
            self.assertEqual(self.both(lambda: aead.aead_chacha20_poly1305_decrypt(k32, nonce, aad, ct3, tag3)), pt)
            sealed3 = self.both(lambda: aead.aead_chacha20_poly1305_seal(k32, nonce, aad, pt))
            self.assertEqual(sealed3, ct3 + tag3)
            self.assertEqual(self.both(lambda: aead.aead_chacha20_poly1305_open(k32, nonce, aad, sealed3)), pt)
            counter = rnd.choice((0, 1, 7, 0xFFFFFFF0))
            stream = self.both(lambda: aead.aead_chacha20_xor(k32, nonce, counter, pt))
            self.assertEqual(self.both(lambda: aead.aead_chacha20_xor(k32, nonce, counter, stream)), pt)
            self.assertEqual(len(self.both(lambda: aead.aead_poly1305(k32, pt))), 16)
            kek = rnd.randbytes(rnd.choice((16, 24, 32)))
            block = rnd.randbytes(8 * rnd.randrange(2, 9))
            wrapped = self.both(lambda: aead.aead_aes_kw_wrap(kek, block))
            self.assertEqual(len(wrapped), len(block) + 8)
            self.assertEqual(self.both(lambda: aead.aead_aes_kw_unwrap(kek, wrapped)), block)
            odd = rnd.randbytes(rnd.randrange(1, 70))
            padded = self.both(lambda: aead.aead_aes_kwp_wrap(kek, odd))
            self.assertEqual(len(padded), aead.aes_kwp_ctbytes(len(odd)))
            self.assertEqual(self.both(lambda: aead.aead_aes_kwp_unwrap(kek, padded)), odd)
            bad = [lambda: aead.aead_aes_gcm_decrypt(key, nonce, aad, ct, flip(tag)),
                   lambda: aead.aead_aes_gcm_decrypt(key, nonce, aad + b"x", ct, tag),
                   lambda: aead.aead_aes_gcm_decrypt_iv(key, iv + b"x", aad, ct2, tag2),
                   lambda: aead.aead_aes_gcm_open(key, nonce, aad, flip(sealed, -1)),
                   lambda: aead.aead_chacha20_poly1305_decrypt(k32, nonce, aad, ct3, flip(tag3)),
                   lambda: aead.aead_chacha20_poly1305_open(k32, nonce, aad, flip(sealed3)),
                   lambda: aead.aead_aes_kw_unwrap(kek, flip(wrapped, 9)),
                   lambda: aead.aead_aes_kwp_unwrap(kek, flip(padded, 3))]
            for i, fn in enumerate(bad):
                self.assertEqual(self.same_outcome(fn)[0], "NcError", "case %d" % i)
        self.both(lambda: aead.aead_aes_gcm_seal(bytes(32), bytes(12), None, None))      # None = empty
        bad = [lambda: aead.aead_aes_gcm_encrypt(bytes(15), bytes(12), b"", b"x"),
               lambda: aead.aead_aes_gcm_encrypt(bytes(16), bytes(11), b"", b"x"),
               lambda: aead.aead_aes_gcm_encrypt(bytes(16), bytes(12), b"", b"x", 11),
               lambda: aead.aead_aes_gcm_encrypt(bytes(16), bytes(12), b"", b"x", 17),
               lambda: aead.aead_aes_gcm_encrypt_iv(bytes(16), b"", b"", b"x"),
               lambda: aead.aead_aes_gcm_decrypt(bytes(16), bytes(12), b"", b"x", bytes(11)),
               lambda: aead.aead_aes_gcm_open(bytes(16), bytes(12), b"", bytes(15)),
               lambda: aead.aead_chacha20_poly1305_encrypt(bytes(31), bytes(12), b"", b"x"),
               lambda: aead.aead_chacha20_poly1305_decrypt(bytes(32), bytes(12), b"", b"x", bytes(15)),
               lambda: aead.aead_chacha20_poly1305_open(bytes(32), bytes(12), b"", bytes(15)),
               lambda: aead.aead_chacha20_xor(bytes(32), bytes(12), 0xFFFFFFFF, bytes(65)),
               lambda: aead.aead_poly1305(bytes(33), b"x"),
               lambda: aead.aead_aes_kw_wrap(bytes(16), bytes(15)), lambda: aead.aead_aes_kw_wrap(bytes(17), bytes(16)),
               lambda: aead.aead_aes_kw_unwrap(bytes(16), bytes(16)), lambda: aead.aead_aes_kwp_wrap(bytes(16), b""),
               lambda: aead.aead_aes_kwp_unwrap(bytes(16), bytes(8)), lambda: aead.aead_aes_gcm_seal("key", bytes(12), b"", b"")]
        for i, fn in enumerate(bad):
            with self.subTest(case=i):
                self.assertEqual(self.same_outcome(fn)[0], "NcError")

    def test_aead_nonce_generator(self):
        from newciphers import aead
        for mode in ("pure", "native"):
            with self.subTest(mode=mode), backend.use(mode):
                g = aead.aead_noncegen_init_deterministic(b"\x01\x02\x03\x04")
                nonces = [aead.aead_noncegen_next(g) for _ in range(3)]
                self.assertEqual(nonces, [b"\x01\x02\x03\x04" + i.to_bytes(8, "big") for i in range(3)])
                self.assertEqual((g.count, g.random, g.fixed), (3, 0, b"\x01\x02\x03\x04"))
                g.count = aead.NONCE_MAX_DETERMINISTIC
                with self.assertRaises(NcError):
                    g.next()
                r = aead.aead_noncegen_init_random()
                a, b = r.next(), aead.aead_noncegen_next(r)
                self.assertEqual((len(a), len(b), r.count, r.random), (12, 12, 2, 1))
                self.assertNotEqual(a, b)
                r.count = aead.NONCE_MAX_RANDOM
                with self.assertRaises(NcError):
                    r.next()
                self.assertEqual(len(aead.aead_random_nonce()), 12)
                for bad in (bytes(3), bytes(5), "x", None):
                    with self.assertRaises(NcError):
                        aead.aead_noncegen_init_deterministic(bad)
                with self.assertRaises(NcError):
                    aead.aead_noncegen_next("not a generator")

        def flow():
            r = aead.aead_noncegen_init_random()
            return r.next(), r.next(), aead.aead_random_nonce()
        self.both_rng(flow)

    def test_x25519(self):
        from newciphers import x25519 as x
        rnd = random.Random(14)
        for _ in range(8):
            sk, sk2, u = rnd.randbytes(32), rnd.randbytes(32), rnd.randbytes(32)
            pk = self.both(lambda: x.x25519_public_from_private(sk))
            pk2 = self.both(lambda: x.x25519_public_from_private(bytearray(sk2)))
            ss = self.both(lambda: x.x25519_shared_secret(sk, pk2))
            self.assertEqual(self.both(lambda: x.x25519_shared_secret(sk2, pk)), ss)
            self.assertEqual(self.both(lambda: x.x25519_shared_secret_raw(sk, pk2)), ss)
            self.assertEqual(self.both(lambda: x.x25519_scalarmult(sk, pk2)), ss)
            self.both(lambda: x.x25519_scalarmult(sk, u))
            self.assertIs(self.both(lambda: x.x25519_check_nonzero(ss)), True)
        self.assertIs(self.both(lambda: x.x25519_check_nonzero(bytes(32))), False)
        low = bytes(32)                                         # a point of low order
        self.assertEqual(self.both(lambda: x.x25519_shared_secret_raw(bytes(range(32)), low)), bytes(32))
        bad = [lambda: x.x25519_shared_secret(bytes(range(32)), low), lambda: x.x25519_shared_secret(bytes(31), bytes(32)),
               lambda: x.x25519_public_from_private(bytes(33)), lambda: x.x25519_scalarmult("k", bytes(32)),
               lambda: x.x25519_check_nonzero(bytes(31)), lambda: x.x25519_check_nonzero(None)]
        for i, fn in enumerate(bad):
            with self.subTest(case=i):
                self.assertEqual(self.same_outcome(fn)[0], "NcError")
        pk, sk = self.both_rng(x.x25519_keypair)
        self.assertEqual(self.both(lambda: x.x25519_public_from_private(sk)), pk)

    def test_lms(self):
        """LMS / HSS verification: the vectors of tests/kat/lms in both backends, and random
        changes of them (each must give the same answer in both, which is False)."""
        from newciphers import lms
        kat = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "lms")

        def records(name):
            """The tests of a record file of tools/convert_lms.py (one group), as dicts."""
            tests, cur = [], None
            with open(os.path.join(kat, name), "r", encoding="ascii") as f:
                for line in f:
                    line = line.rstrip("\n")
                    if line.startswith("tcId = "):
                        cur = {}
                    elif line == "end":
                        tests.append(cur)
                        cur = None
                    elif cur is not None and " = " in line:
                        k, _, v = line.partition(" = ")
                        cur[k] = v
            return [({}, tests)]

        rnd = random.Random(15)
        groups = records("draft_fluhrer_lms_more_parm_sets_19.txt")
        for t in groups[0][1]:
            pk, msg, sig = (bytes.fromhex(t[k]) for k in ("pk", "msg", "sig"))
            self.assertIs(self.both(lambda: lms.lms_hss_verify(sig, msg, pk)), True)
            self.assertIs(self.both(lambda: lms.lms_verify(sig[4:], msg, pk[4:])), True)
            for _ in range(6):
                s, k = bytearray(sig), bytearray(pk)
                if rnd.random() < 0.7:
                    s[rnd.randrange(len(s))] ^= 1 + rnd.randrange(255)
                else:
                    k[rnd.randrange(len(k))] ^= 1 + rnd.randrange(255)
                if s[4:] != sig[4:] or k[4:] != pk[4:]:
                    self.assertIs(self.both(lambda: lms.lms_verify(bytes(s[4:]), msg, bytes(k[4:]))), False)
                self.assertIs(self.both(lambda: lms.lms_hss_verify(bytes(s), msg, bytes(k))), False)
            for n in (0, 4, len(sig) - 1):
                self.assertIs(self.both(lambda: lms.lms_hss_verify(sig[:n], msg, pk)), False)
        groups = records("rfc8554_testcases.txt")
        for t in groups[0][1]:
            pk, msg, sig = (bytes.fromhex(t[k]) for k in ("pk", "msg", "sig"))
            self.assertIs(self.both(lambda: lms.lms_hss_verify(sig, msg, pk)), True)
            self.assertIs(self.both(lambda: lms.lms_hss_verify(sig + b"\0", msg, pk)), False)
        for fn in (lambda: lms.lms_verify("s", b"", b""), lambda: lms.lms_hss_verify(b"", None, b"")):
            self.assertEqual(self.same_outcome(fn)[0], "NcError")

    def test_ecdh(self):
        from newciphers import ecdh
        for name, curve in sorted(ecdh.PARAMETER_SETS.items()):
            with self.subTest(curve=name):
                def flow(curve=curve):
                    pk, sk = curve.keypair()
                    pk2, sk2 = curve.keypair()
                    return pk, sk, pk2, sk2, curve.shared_secret(sk, pk2)
                pk, sk, pk2, sk2, ss = self.both_rng(flow)
                self.assertEqual((len(pk), len(sk), len(ss)), (curve.PUBLICKEYBYTES, curve.SECRETKEYBYTES, curve.BYTES))
                self.assertEqual((len(pk), len(sk), len(ss)), tuple(
                    const("NC_ECDH_%s_%s" % (name.upper(), n)) for n in ("PUBLICKEYBYTES", "SECRETKEYBYTES", "BYTES")))
                self.assertEqual(self.both(lambda: curve.shared_secret(sk2, pk)), ss)
                self.assertEqual(self.both(lambda: curve.public_from_private(sk)), pk)
                self.assertIs(self.both(lambda: curve.validate_public(pk)), True)
                off_curve = flip(pk, -1)
                for not_a_key in (off_curve, b"\x02" + pk[1:], pk[:-1], pk + b"\0", b"", "text", None, 5):
                    self.assertIs(self.both(lambda: curve.validate_public(not_a_key)), False)
                n = len(sk)
                bad = [lambda: curve.shared_secret(sk, off_curve), lambda: curve.shared_secret(bytes(n), pk2),
                       lambda: curve.shared_secret(b"\xff" * n, pk2), lambda: curve.shared_secret(sk, pk2[:-1]),
                       lambda: curve.public_from_private(bytes(n)), lambda: curve.public_from_private(sk + b"\0"),
                       lambda: curve.shared_secret("sk", pk2)]
                for i, fn in enumerate(bad):
                    self.assertEqual(self.same_outcome(fn)[0], "NcError", "case %d" % i)

    def test_hybrid(self):
        from newciphers import hybrid
        rnd = random.Random(15)
        for name, o in sorted(hybrid.PARAMETER_SETS.items()):
            with self.subTest(set=name):
                prefix = "NC_HYBRID_%s_" % name.upper()
                sizes = tuple(const(prefix + n) for n in ("PUBLICKEYBYTES", "SECRETKEYBYTES", "CIPHERTEXTBYTES", "BYTES"))
                self.assertEqual((o.PUBLICKEYBYTES, o.SECRETKEYBYTES, o.CIPHERTEXTBYTES, o.BYTES), sizes)

                def flow(o=o):
                    pk, sk = o.keypair()
                    ct, ss = o.encaps(pk)
                    return pk, sk, ct, ss, o.decaps(ct, sk)
                pk, sk, ct, ss, ss2 = self.both_rng(flow)
                self.assertEqual((len(pk), len(sk), len(ct), len(ss)), sizes)
                self.assertEqual(ss, ss2)
                # derandomised: a valid ECDH scalar for the P-curve groups (big-endian, small)
                kc, ec = const(prefix + "KEYPAIR_SEEDBYTES"), const(prefix + "ENCAPS_SEEDBYTES")
                kcoins = rnd.randbytes(kc) if name in ("xwing", "x25519mlkem768") else rnd.randbytes(64) + bytes(8) + rnd.randbytes(kc - 72)
                ecoins = rnd.randbytes(ec) if name in ("xwing", "x25519mlkem768") else rnd.randbytes(32) + bytes(8) + rnd.randbytes(ec - 40)
                dpk, dsk = self.both(lambda: o.keypair_derand(kcoins))
                dct, dss = self.both(lambda: o.encaps_derand(dpk, ecoins))
                self.assertEqual(self.both(lambda: o.decaps(dct, dsk)), dss)
                # implicit rejection: a byte of the ML-KEM ciphertext (the SecP shares start with the point)
                damaged = flip(dct, 200 if name.startswith("secp") else 40)
                self.assertNotEqual(self.both(lambda: o.decaps(damaged, dsk)), dss)
                bad = [lambda: o.encaps(pk[:-1]), lambda: o.encaps(b"\xff" * len(pk)), lambda: o.decaps(ct[:-1], sk),
                       lambda: o.decaps(ct, sk + b"\0"), lambda: o.keypair_derand(kcoins[:-1]),
                       lambda: o.encaps_derand(dpk, ecoins + b"\0"), lambda: o.encaps("pk"), lambda: o.decaps(ct, None)]
                if name.startswith("secp"):
                    bad_point = flip(dct, 5)                       # the ECDH point comes first: no longer on the curve
                    bad.append(lambda: o.decaps(bad_point, dsk))
                    bad.append(lambda: o.keypair_derand(kcoins[:64] + bytes(kc - 64)))       # scalar 0
                if name == "x25519mlkem768":
                    bad.append(lambda: o.decaps(dct[:-32] + bytes(32), dsk))                 # all-zero X25519 result
                for i, fn in enumerate(bad):
                    self.assertEqual(self.same_outcome(fn)[0], "NcError", "case %d" % i)
        xw = hybrid.xwing
        ikm = rnd.randbytes(47)
        pk, sk = self.both(lambda: xw.derive_keypair(ikm))
        for n in (0, 1, 31, 32, 33):  # at least 32 bytes of ikm, in both backends
            self.assertEqual(self.same_outcome(lambda: xw.derive_keypair(ikm[:n]))[0], "NcError" if n < 32 else "value", n)
        self.assertEqual(self.both(lambda: xw.keypair_derand(sk)), (pk, sk))
        self.assertEqual(sk, hashlib.shake_256(ikm).digest(32))
        self.assertEqual((xw.HPKE_KEM_ID, hybrid.x25519mlkem768.GROUP), (const("NC_HYBRID_XWING_HPKE_KEM_ID"),
                                                                        const("NC_HYBRID_X25519MLKEM768_GROUP")))


class Hpke(unittest.TestCase):
    """HPKE: both backends from the same randomness, every function, error codes."""

    SUITES_FAST = ((0x0020, 1, 1), (0x0010, 1, 3), (0x0041, 0x11, 2), (0x647A, 2, 2))
    PSK, PSK_ID = bytes(range(40)), b"psk id"

    def tearDown(self):
        set_randombytes_hook(None)

    def suites(self):
        if not FULL:
            return self.SUITES_FAST
        return tuple((kem, kdf, aead) for kem in (0x10, 0x11, 0x20, 0x40, 0x41, 0x42, 0x50, 0x51, 0x647A)
                     for kdf, aead in ((1, 1), (2, 2), (3, 3), (0x10, 1), (0x11, 2), (0x12, 3), (0x13, 0xFFFF)))

    def both(self, fn, seed=b"newciphers hpke"):
        out = []
        for mode in ("pure", "native"):
            set_randombytes_hook(NistCtrDrbg(hashlib.sha384(seed).digest()).random_bytes)
            try:
                with backend.use(mode):
                    out.append(fn())
            finally:
                set_randombytes_hook(None)
        self.assertEqual(out[0], out[1])
        return out[1]

    def code(self, fn):
        from newciphers import hpke
        try:
            fn()
        except hpke.HpkeError as e:
            return e.code
        return 0

    def same_code(self, fn, expect=None):
        with backend.use("pure"):
            pure = self.code(fn)
        with backend.use("native"):
            native = self.code(fn)
        self.assertEqual(pure, native)
        self.assertNotEqual(native, 0)
        if expect is not None:
            self.assertEqual(native, expect)
        return native

    def test_lookups(self):
        from newciphers import hpke
        idents = (0, 1, 2, 3, 4, 0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x40, 0x41, 0x42, 0x50, 0x51, 0x647A, 0xFFFF,
                  -1, 1 << 16, 1 << 40, None, "x", 1.5)
        for name in ("kem_nsecret", "kem_nenc", "kem_npk", "kem_nsk", "kem_nrandom", "kem_has_auth", "kdf_nh",
                     "kdf_is_one_stage", "aead_nk", "aead_nn", "aead_nt"):
            fn = getattr(hpke, "hpke_" + name)
            for ident in idents:
                with self.subTest(name=name, ident=ident):
                    self.both(lambda: (fn(ident), type(fn(ident)).__name__))
        suites = [(0x20, 1, 1), (0x647A, 2, 2), (0x10, 0x10, 0xFFFF), (0x21, 1, 1), (0x20, 4, 1), (0x20, 1, 4),
                  (1, 2), "abc", None, (0x20, 1, "x"), (0x20, 1, 1 << 20), hpke.HpkeSuite(0x41, 3, 3)]
        for su in suites:
            with self.subTest(suite=su):
                self.both(lambda: (hpke.hpke_suite_is_supported(su), hpke.hpke_suite_is_provisional(su)))

    def test_every_function(self):
        from newciphers import hpke
        rnd = random.Random(16)
        for kem, kdf, aead_id in self.suites():
            su = hpke.HpkeSuite(kem, kdf, aead_id)
            has_auth = hpke.hpke_kem_has_auth(kem)
            with self.subTest(suite=su):
                ikm, ikm_s = rnd.randbytes(hpke.hpke_kem_nsk(kem) + 5), rnd.randbytes(70)
                pk, sk = self.both(lambda: hpke.hpke_derive_key_pair(kem, ikm))
                pk_s, sk_s = self.both(lambda: hpke.hpke_derive_key_pair(kem, ikm_s))
                self.assertEqual((len(pk), len(sk)), (hpke.hpke_kem_npk(kem), hpke.hpke_kem_nsk(kem)))
                self.assertEqual(self.both(lambda: hpke.hpke_public_from_private(kem, sk)), pk)
                self.assertEqual(self.both(lambda: hpke.hpke_deserialize_public_key(kem, bytearray(pk))), pk)
                self.assertEqual(self.both(lambda: hpke.hpke_deserialize_private_key(kem, sk)), sk)
                gpk, gsk = self.both(lambda: hpke.hpke_generate_key_pair(kem))
                self.assertEqual(self.both(lambda: hpke.hpke_public_from_private(kem, gsk)), gpk)
                ikm_e = rnd.randbytes(hpke.hpke_kem_nrandom(kem))
                ss, enc = self.both(lambda: hpke.hpke_kem_encap_derand(kem, pk, None, ikm_e))
                self.assertEqual((len(ss), len(enc)), (hpke.hpke_kem_nsecret(kem), hpke.hpke_kem_nenc(kem)))
                self.assertEqual(self.both(lambda: hpke.hpke_kem_decap(kem, enc, sk)), ss)
                if has_auth:
                    ss_a, enc_a = self.both(lambda: hpke.hpke_kem_encap_derand(kem, pk, sk_s, ikm_e))
                    self.assertEqual(self.both(lambda: hpke.hpke_kem_decap(kem, enc_a, sk, pk_s)), ss_a)
                    self.assertNotEqual(ss_a, ss)
                info, aad, pts = rnd.randbytes(20), rnd.randbytes(9), [rnd.randbytes(rnd.randrange(0, 80)) for _ in range(3)]
                modes = [(0, b"", b"", None, None), (1, self.PSK, self.PSK_ID, None, None)]
                if has_auth:
                    modes += [(2, b"", b"", sk_s, pk_s), (3, self.PSK, self.PSK_ID, sk_s, pk_s)]
                for mode, psk, psk_id, auth_sk, auth_pk in modes:
                    def flow():
                        enc, cs = hpke.hpke_setup_sender_derand(su, mode, pk, info, psk, psk_id, auth_sk, ikm_e)
                        cr = hpke.hpke_setup_receiver(su, mode, enc, sk, info, psk, psk_id, auth_pk)
                        out = [enc, cs.role, cr.role, tuple(cs.suite), cs.export(b"ctx", 33),
                               hpke.hpke_context_export(cr, 70, b"other")]
                        if aead_id != hpke.AEAD_EXPORT_ONLY:
                            for i, pt in enumerate(pts):
                                ct = cs.seal(aad, pt) if i else hpke.hpke_context_seal(cs, aad, pt)
                                out.append(ct)
                                out.append(cr.open(aad, ct) if i else hpke.hpke_context_open(cr, aad, ct))
                            out += [cs.seq, cr.seq]
                        hpke.hpke_context_clear(cs)
                        cr.clear()
                        return out + [cs.role, cr.role, cs.seq]
                    got = self.both(flow)
                    self.assertEqual(got[1:3], [hpke.ROLE_SENDER, hpke.ROLE_RECEIVER])
                    if aead_id != hpke.AEAD_EXPORT_ONLY:
                        self.assertEqual(got[7::2][:3], pts)

                    # the randomised setup draws the same bytes in both backends
                    def rand_flow():
                        enc, cs = hpke.hpke_setup_sender(su, mode, pk, info, psk, psk_id, auth_sk)
                        cr = hpke.hpke_setup_receiver(su, mode, enc, sk, info, psk, psk_id, auth_pk)
                        return enc, cs.export(b"", 32), cr.export(b"", 32)
                    r = self.both(rand_flow)
                    self.assertEqual(r[1], r[2])
                # key schedule on its own, with the intermediate values of the known-answer tests
                def schedule():
                    trace = hpke.HpkeKatTrace()
                    c = hpke.hpke_key_schedule(su, hpke.ROLE_SENDER, 1, ss, info, self.PSK, self.PSK_ID, trace)
                    d = hpke.hpke_key_schedule(su, hpke.ROLE_RECEIVER, 0, ss, info)
                    return trace.key_schedule_context, trace.secret, c.export(b"x", 16), d.export(b"x", 16), c.role, d.role
                self.both(schedule)
                if aead_id == hpke.AEAD_EXPORT_ONLY:
                    self.same_code(lambda: hpke.hpke_seal(su, pk, info, aad, b"x"), hpke.ERR_UNSUPPORTED)
                    continue
                pt = pts[0] + b"single shot"
                enc, ct = self.both(lambda: hpke.hpke_seal(su, pk, info, aad, pt))
                self.assertEqual(self.both(lambda: hpke.hpke_open(su, enc, sk, info, aad, ct)), pt)
                enc_p, ct_p = self.both(lambda: hpke.hpke_seal_psk(su, pk, info, aad, pt, self.PSK, self.PSK_ID))
                self.assertEqual(self.both(lambda: hpke.hpke_open_psk(su, enc_p, sk, info, aad, ct_p, self.PSK, self.PSK_ID)), pt)
                self.same_code(lambda: hpke.hpke_open(su, enc, sk, info, aad, flip(ct, -1)), hpke.ERR_OPEN)
                self.same_code(lambda: hpke.hpke_open(su, enc, sk, info + b"x", aad, ct), hpke.ERR_OPEN)
                self.same_code(lambda: hpke.hpke_open(su, enc, sk, info, aad, ct[:15]), hpke.ERR_OPEN)
                self.same_code(lambda: hpke.hpke_open_psk(su, enc_p, sk, info, aad, ct_p, bytes(40), self.PSK_ID), hpke.ERR_OPEN)
                self.same_code(lambda: hpke.hpke_open(su, enc[:-1], sk, info, aad, ct), hpke.ERR_KEY)
                self.same_code(lambda: hpke.hpke_seal(su, pk[:-1], info, aad, pt), hpke.ERR_KEY)
                self.same_code(lambda: hpke.hpke_seal_psk(su, pk, info, aad, pt, bytes(31), self.PSK_ID), hpke.ERR_FAIL)
                self.same_code(lambda: hpke.hpke_seal_psk(su, pk, info, aad, pt, self.PSK, b""), hpke.ERR_FAIL)
                if has_auth:
                    enc_a, ct_a = self.both(lambda: hpke.hpke_seal_auth(su, pk, info, aad, pt, sk_s))
                    self.assertEqual(self.both(lambda: hpke.hpke_open_auth(su, enc_a, sk, info, aad, ct_a, pk_s)), pt)
                    self.same_code(lambda: hpke.hpke_open_auth(su, enc_a, sk, info, aad, ct_a, pk), hpke.ERR_OPEN)
                    enc_b, ct_b = self.both(lambda: hpke.hpke_seal_auth_psk(su, pk, info, aad, pt, self.PSK, self.PSK_ID, sk_s))
                    self.assertEqual(self.both(
                        lambda: hpke.hpke_open_auth_psk(su, enc_b, sk, info, aad, ct_b, self.PSK, self.PSK_ID, pk_s)), pt)
                    self.same_code(lambda: hpke.hpke_seal_auth(su, pk, info, aad, pt, None), hpke.ERR_FAIL)
                    self.same_code(lambda: hpke.hpke_setup_sender(su, 0, pk, info, b"", b"", sk_s), hpke.ERR_FAIL)
                else:
                    self.same_code(lambda: hpke.hpke_seal_auth(su, pk, info, aad, pt, sk), hpke.ERR_UNSUPPORTED)
                    self.same_code(lambda: hpke.hpke_setup_receiver(su, 2, enc, sk, info, b"", b"", pk), hpke.ERR_UNSUPPORTED)
                    self.same_code(lambda: hpke.hpke_kem_encap_derand(kem, pk, sk, ikm_e), hpke.ERR_UNSUPPORTED)
                if hpke.hpke_kdf_is_one_stage(kdf):
                    self.assertEqual(self.both(lambda: hpke.hpke_kdf_derive(kdf, 77, ikm)),
                                     self.both(lambda: hpke.hpke_kdf_derive(kdf, 100, ikm))[:77])
                else:
                    self.same_code(lambda: hpke.hpke_kdf_derive(kdf, 16, ikm), hpke.ERR_UNSUPPORTED)

    def test_context_rules_and_error_codes(self):
        import copy
        import pickle
        from newciphers import hpke
        su = hpke.HpkeSuite(0x0020, 1, 1)
        with backend.use("native"):
            pk, sk = hpke.hpke_generate_key_pair(su.kem)
        for mode in ("pure", "native"):
            with self.subTest(mode=mode), backend.use(mode):
                enc, cs = hpke.hpke_setup_sender(su, 0, pk)
                cr = hpke.hpke_setup_receiver(su, 0, enc, sk)
                self.assertIsInstance(cs, hpke.HpkeContext)
                for attempt in (copy.copy, copy.deepcopy, pickle.dumps):     # a copy would repeat nonces
                    with self.assertRaises(NcError):
                        attempt(cs)
                    with self.assertRaises(NcError):
                        attempt(cr)
                ct = cs.seal(b"", b"one")
                self.assertEqual(self.code(lambda: cr.seal(b"", b"x")), hpke.ERR_FAIL)        # wrong role
                self.assertEqual(self.code(lambda: cs.open(b"", ct)), hpke.ERR_FAIL)
                self.assertEqual(self.code(lambda: cr.open(b"", flip(ct))), hpke.ERR_OPEN)
                self.assertEqual(cr.seq, 0)                                                   # not advanced by a failure
                self.assertEqual(cr.open(b"", ct), b"one")
                self.assertEqual((cs.seq, cr.seq), (1, 1))
                self.assertEqual(self.code(lambda: cr.open(b"", ct)), hpke.ERR_OPEN)          # replay: next nonce
                self.assertEqual(self.code(lambda: cs.export(b"", 255 * 32 + 1)), hpke.ERR_FAIL)
                self.assertEqual(self.code(lambda: cs.seal("aad", b"x")), hpke.ERR_FAIL)
                cs.clear()
                self.assertEqual((cs.role, cs.seq), (0, 0))
                for use in (lambda: cs.seal(b"", b"x"), lambda: cs.export(b"", 8)):
                    self.assertEqual(self.code(use), hpke.ERR_FAIL)
        cases = [
            (lambda: hpke.hpke_generate_key_pair(0x21), hpke.ERR_UNSUPPORTED),
            (lambda: hpke.hpke_generate_key_pair("x"), hpke.ERR_UNSUPPORTED),
            (lambda: hpke.hpke_derive_key_pair(1 << 20, b"ikm"), hpke.ERR_UNSUPPORTED),
            (lambda: hpke.hpke_public_from_private(0x20, bytes(31)), hpke.ERR_KEY),
            (lambda: hpke.hpke_public_from_private(0x10, bytes(32)), hpke.ERR_KEY),
            (lambda: hpke.hpke_public_from_private(0x20, "sk"), hpke.ERR_FAIL),
            (lambda: hpke.hpke_deserialize_public_key(0x10, bytes(65)), hpke.ERR_KEY),
            (lambda: hpke.hpke_deserialize_public_key(0x41, b"\xff" * 1184), hpke.ERR_KEY),
            (lambda: hpke.hpke_deserialize_private_key(0x11, b"\xff" * 48), hpke.ERR_KEY),
            (lambda: hpke.hpke_setup_sender((0x20, 1), 0, pk), hpke.ERR_FAIL),
            (lambda: hpke.hpke_setup_sender((0x20, 9, 1), 0, pk), hpke.ERR_UNSUPPORTED),
            (lambda: hpke.hpke_setup_sender(su, 4, pk), hpke.ERR_FAIL),
            (lambda: hpke.hpke_setup_sender(su, 1, pk), hpke.ERR_FAIL),
            (lambda: hpke.hpke_setup_sender(su, 2, pk), hpke.ERR_FAIL),
            (lambda: hpke.hpke_setup_sender(su, 0, pk, b"", bytes(32), b""), hpke.ERR_FAIL),
            (lambda: hpke.hpke_setup_receiver(su, 0, bytes(32), sk), hpke.ERR_KEY),            # low-order point
            (lambda: hpke.hpke_setup_receiver(su, 0, pk, sk, b"", b"", b"", pk), hpke.ERR_FAIL),
            (lambda: hpke.hpke_key_schedule(su, 3, 0, bytes(32)), hpke.ERR_FAIL),
            (lambda: hpke.hpke_key_schedule(su, 1, 0, bytes(31)), hpke.ERR_FAIL),
            (lambda: hpke.hpke_kem_decap(0x20, bytes(31), sk), hpke.ERR_KEY),
            (lambda: hpke.hpke_kem_encap_derand(0x41, bytes(1184), None, bytes(31)), hpke.ERR_FAIL),
        ]
        for i, (fn, expect) in enumerate(cases):
            with self.subTest(case=i):
                self.same_code(fn, expect)

    def test_ikm_length(self):
        """DeriveKeyPair and the deterministic encapsulation for every KEM and ikm lengths around
        Nsk and Nrandom: the C library and the pure port accept and refuse the same inputs, with
        the same error code and the same keys. DeriveKeyPair: at least Nsk bytes for every KEM
        (RFC 9180 section 7.1.3, enforced). ikmE: at least Nsk bytes for the DHKEMs, exactly
        Nrandom bytes for the ML-KEM and hybrid KEMs."""
        from newciphers import hpke
        ikm = bytes((i * 11 + 5) & 0xFF for i in range(256))

        def outcome(fn):
            try:
                return ("value", fn())
            except hpke.HpkeError as e:
                return ("HpkeError", e.code)

        for kem in (0x10, 0x11, 0x20, 0x40, 0x41, 0x42, 0x50, 0x51, 0x647A):
            dh = kem in (0x10, 0x11, 0x20)
            nsk, nrand = hpke.hpke_kem_nsk(kem), hpke.hpke_kem_nrandom(kem)
            pk, _sk = self.both(lambda: hpke.hpke_derive_key_pair(kem, ikm[:nsk]))
            for n in (0, 1, nsk - 1, nsk, nsk + 1, 2 * nsk + 1):
                with self.subTest(kem=kem, ikm=n):
                    r = self.both(lambda: outcome(lambda: hpke.hpke_derive_key_pair(kem, ikm[:n])))
                    self.assertEqual(r[0] == "value", n >= nsk)
                    if r[0] != "value":
                        self.assertEqual(r[1], hpke.ERR_FAIL)
            for n in (0, nrand - 1, nrand, nrand + 1):
                with self.subTest(kem=kem, ikmE=n):
                    r = self.both(lambda: outcome(lambda: hpke.hpke_kem_encap_derand(kem, pk, None, ikm[:n])))
                    self.assertEqual(r[0] == "value", n >= nrand if dh else n == nrand)
                    r2 = self.both(lambda: outcome(lambda: hpke.hpke_setup_sender_derand(
                        (kem, 1, 1), 0, pk, b"", b"", b"", None, ikm[:n])[0]))
                    self.assertEqual(r2[0], r[0])
                    if r[0] != "value":
                        self.assertEqual((r[1], r2[1]), (hpke.ERR_FAIL, hpke.ERR_FAIL))

    def test_empty_plaintext(self):
        """Seal and open of a zero-length plaintext, with and without aad: both backends give
        the same 16-byte ciphertext from the same encapsulation randomness, and open it."""
        from newciphers import hpke
        for kem, kdf, aead_id in self.suites():
            if aead_id == hpke.AEAD_EXPORT_ONLY:
                continue
            su = hpke.HpkeSuite(kem, kdf, aead_id)
            pk, sk = self.both(lambda: hpke.hpke_generate_key_pair(kem))
            for aad in (b"", b"aad"):
                with self.subTest(suite=su, aad=aad):
                    enc, ct = self.both(lambda: hpke.hpke_seal(su, pk, b"info", aad, b""))
                    self.assertEqual(len(ct), 16)
                    self.assertEqual(self.both(lambda: hpke.hpke_open(su, enc, sk, b"info", aad, ct)), b"")
                    self.same_code(lambda: hpke.hpke_open(su, enc, sk, b"info", aad + b"x", ct), hpke.ERR_OPEN)
                    self.same_code(lambda: hpke.hpke_open(su, enc, sk, b"info", aad, ct[:15]), hpke.ERR_OPEN)


class Keys(unittest.TestCase):
    """Key encodings, import checks, wrapped keys and the key hierarchy in both backends."""

    def tearDown(self):
        set_randombytes_hook(None)

    def both(self, fn, seed=None):
        out = []
        for mode in ("pure", "native"):
            if seed is not None:
                set_randombytes_hook(NistCtrDrbg(hashlib.sha384(seed).digest()).random_bytes)
            try:
                with backend.use(mode):
                    out.append(fn())
            finally:
                set_randombytes_hook(None)
        self.assertEqual(out[0], out[1])
        return out[1]

    def code(self, fn):
        from newciphers import keys
        try:
            fn()
        except keys.KeysError as e:
            return e.code
        return "no error"

    def same_code(self, fn, expect=None):
        with backend.use("pure"):
            pure = self.code(fn)
        with backend.use("native"):
            native = self.code(fn)
        self.assertEqual(pure, native)
        self.assertNotEqual(native, "no error")
        if expect is not None:
            self.assertEqual(native, expect)

    def test_algorithm_table_is_the_one_of_the_c_library(self):
        from newciphers import keys
        count = const("NC_KEYS_ALG_COUNT")
        self.assertEqual(count, len(keys.ALGS))
        with backend.use("native"):
            rows = [keys.keys_alg_at(i) for i in range(count)]
            self.assertIsNone(keys.keys_alg_at(count))
            self.assertEqual(keys.keys_alg_at.newciphers_native, "nc_keys_alg_at")
        self.assertEqual(tuple(rows), keys.ALGS)                    # every field of every row
        for row in keys.ALGS:
            self.assertEqual(const("NC_KEYS_ALG_" + row.name.upper()), int(row.alg))
            self.assertEqual(self.both(lambda: keys.alg_info(row.alg)), row)
            self.assertEqual(self.both(lambda: keys.alg_info(int(row.alg))), row)
            self.assertEqual(self.both(lambda: keys.alg_from_name(row.name)), row.alg)
            if row.std_name:
                self.assertEqual(self.both(lambda: keys.alg_from_name(row.std_name)), row.alg)
            if row.oid:
                self.assertEqual(self.both(lambda: keys.alg_from_oid(row.oid)), row.alg)
                self.assertEqual(self.both(lambda: keys.alg_from_oid(bytearray(row.oid))), row.alg)
        for unknown in (0, 0x0104, 0x9999, -1, 1 << 40, None, "mlkem_768"):
            self.assertIsNone(self.both(lambda: keys.alg_info(unknown)))
        for unknown in ("", "ML-KEM-769", "mlkem_768 ", "ML-KEM-768\x00x", "schön", 5, None, b"mlkem_768"):
            self.assertIsNone(self.both(lambda: keys.alg_from_name(unknown)))
        for unknown in (b"", b"\x2b\x65", bytes.fromhex("608648016503040404")):
            self.assertIsNone(self.both(lambda: keys.alg_from_oid(unknown)))

    def test_der(self):
        from newciphers import keys
        from newciphers.keys import der
        rnd = random.Random(17)
        doc = der.tlv(der.SEQUENCE, der.tlv(der.INTEGER, b"\x01") + der.tlv(der.OID, bytes.fromhex("2b656e"))
                      + der.tlv(der.BIT_STRING, b"\x00" + bytes(40)) + der.tlv(der.OCTET_STRING, bytes(300))
                      + der.tlv(der.ctx_cons(0), der.tlv(der.NULL, b"")))

        def walk():
            top = der.Reader(doc)
            seq = top.expect(der.SEQUENCE)
            r = der.Reader(seq)
            out = [top.at_end(), r.at_end(), r.pos]
            out.append(der.get_uint(r.expect(der.INTEGER)))
            oid = r.expect(der.OID)
            der.check_oid(oid)
            out.append(der.get_bits(r.expect(der.BIT_STRING)))
            save = r.pos
            try:
                r.expect(der.INTEGER)
            except keys.KeysError as e:
                out.append((e.code, r.pos == save))                 # the reader does not advance on failure
            out.append(r.read())
            out.append(r.read())
            out += [r.at_end(), r.pos, oid]
            try:
                r.read()
            except keys.KeysError as e:
                out.append(e.code)
            r.pos = save                                            # the cursor is public and may be moved back
            out.append(r.read()[0])
            der.check_tree(doc)
            return out

        got = self.both(walk)
        self.assertEqual(got[:4], [True, False, 0, 1])
        for tag, n in ((0x04, 0), (0x30, 1), (0x04, 127), (0x04, 128), (0x30, 255), (0xA0, 256), (0x04, 65535),
                       (0x81, 65536), (0x04, 0xFFFFFFFF)):
            self.assertEqual(self.both(lambda: der.header(tag, n))[0], tag)
        for n in (0, 1, 127, 128, 300):
            content = rnd.randbytes(n)
            element = self.both(lambda: der.tlv(der.OCTET_STRING, content))
            self.assertTrue(element.endswith(content) and element[0] == der.OCTET_STRING)
            self.assertEqual(self.both(lambda: der.Reader(element).read()), (der.OCTET_STRING, content))
        self.same_code(lambda: der.header(0x1F, 1), "arg")
        self.same_code(lambda: der.header(0x04, 1 << 32), "arg")
        for blob in (b"", b"\x30", b"\x30\x80", b"\x30\x81\x05", b"\x30\x82\x00\x05" + bytes(5), b"\x1f\x01\x00",
                     b"\x30\x03\x02\x01", b"\x04\x85\x01\x00\x00\x00\x00"):
            self.same_code(lambda: der.Reader(blob).read(), "format")           # header rules
        for blob in (b"\x30\x02\x05\x01", b"\x05\x01\x00", b"\x01\x01\x05", b"\x10\x00", b"\x24\x00", b"\x00\x00",
                     b"".join(b"\x30" + bytes([2 * (18 - i)]) for i in range(1, 18)) + b"\x05\x00"):
            self.same_code(lambda: der.check_tree(blob), "format")              # content rules, nesting bound
        self.same_code(lambda: der.Reader(b"\x04\x00").expect(der.INTEGER), "format")
        for val in (b"", b"\x80", b"\x00\x01", bytes(5), b"\xff"):
            self.same_code(lambda: der.get_uint(val), "format")
        for val in (b"\x00", b"\x7f", b"\x00\x80", b"\x7f\xff\xff\xff"):
            self.both(lambda: der.get_uint(val))
        for val in (b"", b"\x80\x01", b"\x2b\x81"):
            self.same_code(lambda: der.check_oid(val), "format")
        for val in (b"", b"\x08\x00", b"\x01", b"\x03\x07"):
            self.same_code(lambda: der.get_bits(val), "format")
        self.assertEqual(self.both(lambda: der.get_bits(b"\x03\xf8")), (b"\xf8", 3))
        self.assertEqual(self.both(lambda: der.get_bits(b"\x00")), (b"", 0))
        for _ in range(60):                                         # a small mutation fuzzer over both readers
            blob = bytearray(doc[:rnd.randrange(1, 60)])
            for _ in range(rnd.randrange(1, 4)):
                blob[rnd.randrange(len(blob))] = rnd.randrange(256)
            blob = bytes(blob)
            self.both(lambda: (self.code(lambda: der.check_tree(blob)), self.code(lambda: der.Reader(blob).read())))

    def keypairs(self):
        """(algorithm, public key, private key in the library's format, seed or None)."""
        from newciphers import keys, mldsa, mlkem, slhdsa, x25519
        seed64, seed32 = bytes(range(64)), bytes(range(100, 132))
        with backend.use("native"):
            out = []
            for name in ("mlkem_512", "mlkem_768", "mlkem_1024"):
                pk, sk = getattr(mlkem, name).keypair_derand(seed64)
                out.append((keys.alg_from_name(name), pk, sk, seed64))
            for name in ("mldsa_44", "mldsa_65", "mldsa_87"):
                pk, sk = getattr(mldsa, name).keypair_internal(seed32)
                out.append((keys.alg_from_name(name), pk, sk, seed32))
            for name in ("sha2_128f", "shake_128f", "sha2_192s", "shake_256f"):
                pk, sk = slhdsa.PARAMETER_SETS[name].keypair()
                out.append((keys.alg_from_name("slhdsa_" + name), pk, sk, None))
            xsk = bytes(range(32))
            out.append((keys.Alg.X25519, x25519.x25519_public_from_private(xsk), xsk, None))
        return out

    def test_encodings(self):
        from newciphers import keys
        from newciphers.keys import pem
        for alg, pk, sk, seed in self.keypairs():
            with self.subTest(alg=alg.name):
                spki = self.both(lambda: keys.spki_encode(alg, pk))
                self.assertEqual(self.both(lambda: keys.spki_decode(spki)), (alg, pk))
                self.assertEqual(self.both(lambda: tuple(keys.spki_parse(bytearray(spki))))[2], pk)
                text = self.both(lambda: pem.encode(pem.PUBLIC, spki))
                self.assertEqual(self.both(lambda: pem.decode(pem.PUBLIC, text)), spki)
                self.assertEqual(self.both(lambda: pem.decode(pem.PUBLIC, text.decode("ascii").replace("\n", "\r\n"))), spki)
                forms = [keys.PrivateKey(alg, keys.RAW, None, sk)] if seed is None else [
                    keys.PrivateKey(alg, keys.SEED, seed), keys.PrivateKey(alg, keys.EXPANDED, None, sk),
                    keys.PrivateKey(alg, keys.BOTH, seed, sk)]
                forms.append(forms[-1]._replace(public=pk))
                for k in forms:
                    blob = self.both(lambda: keys.pkcs8_encode(k))
                    back = self.both(lambda: tuple(keys.pkcs8_decode(blob)))
                    self.assertEqual(back, tuple(k))
                    raw = self.both(lambda: tuple(keys.pkcs8_parse(blob)))
                    self.assertEqual((raw[0], raw[5]), (1 if k.public else 0, k.public))
                    ptext = self.both(lambda: pem.encode(pem.PRIVATE, blob))
                    self.assertEqual(self.both(lambda: pem.decode(pem.PRIVATE, ptext)), blob)
                    self.same_code(lambda: keys.pkcs8_decode(blob[:-1]), "format")
                    self.same_code(lambda: keys.pkcs8_decode(blob + b"\0"), "format")
                    self.same_code(lambda: pem.decode(pem.PUBLIC, ptext), "format")
                for is_private, key in ((False, pk), (True, sk)) + (((True, seed),) if seed else ()):
                    box = self.both(lambda: keys.raw_encode(alg, is_private, key))
                    self.assertEqual(self.both(lambda: keys.raw_decode(box)), (alg, is_private, key))
                    self.same_code(lambda: keys.raw_decode(box[:-1]), "format")
                self.same_code(lambda: keys.spki_encode(alg, pk[:-1]), "length")
                self.same_code(lambda: keys.spki_decode(spki[:-1]), "format")
                self.same_code(lambda: keys.raw_encode(alg, True, pk + sk + b"x"), "length")
                self.same_code(lambda: keys.pkcs8_encode(forms[0]._replace(form="other")), "arg")
                self.same_code(lambda: keys.pkcs8_encode(forms[0]._replace(has_attributes=True)), "arg")
        hqc = keys.alg_from_name("hqc_1")
        cases = [(lambda: keys.spki_encode(hqc, bytes(2241)), "unsupported"), (lambda: keys.spki_encode(0x9999, b"x"), "arg"),
                 (lambda: keys.spki_encode(keys.Alg.X25519, "pk"), "arg"), (lambda: keys.spki_decode("der"), "arg"),
                 (lambda: keys.pkcs8_encode("key"), "arg"),
                 (lambda: keys.pkcs8_encode(keys.PrivateKey(hqc, keys.RAW, None, bytes(32))), "unsupported"),
                 (lambda: keys.pkcs8_encode(keys.PrivateKey(keys.Alg.X25519, keys.RAW, None, bytes(31))), "length"),
                 (lambda: keys.pkcs8_encode(keys.PrivateKey(keys.Alg.X25519, keys.SEED, bytes(32))), "arg"),
                 (lambda: keys.pkcs8_encode(keys.PrivateKey(keys.Alg.X25519, keys.RAW, None, "sk")), "arg"),
                 (lambda: keys.raw_encode(hqc, 1, bytes(32)), "arg"), (lambda: keys.raw_encode(0x9999, True, bytes(32)), "arg"),
                 (lambda: keys.raw_decode(b"NCRK\x02\x01" + bytes(6)), "format"), (lambda: keys.raw_decode(bytes(11)), "format"),
                 (lambda: pem.encode("bad--label", b"x"), "arg"), (lambda: pem.encode(pem.PUBLIC, b""), "arg"),
                 (lambda: pem.encode(5, b"x"), "arg"), (lambda: pem.encode("nul\x00label", b"x"), "arg"),
                 (lambda: pem.decode(pem.PUBLIC, b"-----BEGIN PUBLIC KEY-----\n"), "format"),
                 (lambda: pem.decode(pem.PUBLIC, "-----BEGIN PUBLIC KEY-----\nä\n-----END PUBLIC KEY-----\n"), "format"),
                 (lambda: pem.decode("", b"x"), "arg")]
        for i, (fn, expect) in enumerate(cases):
            with self.subTest(case=i):
                self.same_code(fn, expect)
        self.both(lambda: keys.raw_encode(hqc, True, bytes(32)))         # the raw container takes every algorithm

    def test_import_checks(self):
        from newciphers import keys
        from newciphers.keys import check
        importers = {0x01: check.mlkem_import, 0x02: check.mldsa_import, 0x03: check.slhdsa_import}
        for alg, pk, sk, seed in self.keypairs():
            fn = importers.get(int(alg) >> 8)
            if fn is None or (not FULL and alg.name not in ("MLKEM_768", "MLDSA_44", "SLHDSA_SHAKE_128F", "SLHDSA_SHA2_128F")):
                continue
            with self.subTest(alg=alg.name):
                forms = [keys.PrivateKey(alg, keys.RAW, None, sk, pk)] if seed is None else [
                    keys.PrivateKey(alg, keys.SEED, seed), keys.PrivateKey(alg, keys.EXPANDED, None, sk, pk),
                    keys.PrivateKey(alg, keys.BOTH, seed, sk)]
                for k in forms:
                    self.assertEqual(self.both(lambda: fn(k), seed=b"import"), (pk, sk))
                self.same_code(lambda: fn(forms[-1]._replace(public=flip(pk, 9))), "mismatch")
                if seed is not None:
                    self.same_code(lambda: fn(forms[-1]._replace(key=flip(sk, 70))), "mismatch")
                    self.same_code(lambda: fn(forms[0]._replace(seed=seed[:-1])), "length")
                else:
                    self.same_code(lambda: fn(forms[0]._replace(key=flip(sk, len(sk) - 1))), "mismatch")
                self.same_code(lambda: fn(forms[0]._replace(alg=keys.Alg.X25519)), "arg")
                self.same_code(lambda: fn("key"), "arg")

    def test_envelope_and_hierarchy(self):
        from newciphers import hpke, keys
        from newciphers.keys import envelope as env, hierarchy
        rnd = random.Random(18)
        master = rnd.randbytes(48)
        for purpose, key_id, epoch, outlen, hash_id in (("kek", b"tenant-17", 3, 32, hierarchy.SHA384),
                                                        (b"aead-key", b"", 0, 1, hierarchy.SHA256),
                                                        ("p" * 255, bytes(255), (1 << 64) - 1, 255 * 64, hierarchy.SHA512)):
            sub = self.both(lambda: hierarchy.derive(master, purpose, key_id, epoch, outlen, hash_id))
            self.assertEqual(len(sub), outlen)
            self.both(lambda: hierarchy.derive_info(purpose, key_id, epoch, outlen))
        self.assertEqual(self.both(lambda: hierarchy.derive(master, "kek")), self.both(
            lambda: hierarchy.derive(master, b"kek", b"", 0, 32, hierarchy.SHA384)))
        for fn, expect in ((lambda: hierarchy.derive(master[:31], "kek"), "length"), (lambda: hierarchy.derive("m", "kek"), "arg"),
                           (lambda: hierarchy.derive(master, ""), "length"), (lambda: hierarchy.derive(master, "kek", bytes(256)), "length"),
                           (lambda: hierarchy.derive(master, "kek", b"", -1), "arg"), (lambda: hierarchy.derive(master, "kek", b"", 0, 0), "length"),
                           (lambda: hierarchy.derive(master, "kek", b"", 0, 255 * 32 + 1, hierarchy.SHA256), "length"),
                           (lambda: hierarchy.derive(master, "kek", b"", 0, 32, 7), "unsupported"),
                           (lambda: hierarchy.derive_info(5), "arg"), (lambda: hierarchy.derive_info("kek", b"", 1 << 64), "arg")):
            self.same_code(fn, expect)

        kek = self.both(lambda: hierarchy.derive(master, "kek", b"tenant-17", 3))
        data_key = rnd.randbytes(32)
        xsk = bytes(range(32))
        pkcs8 = keys.pkcs8_encode(keys.PrivateKey(keys.Alg.X25519, keys.RAW, None, xsk))
        raw = keys.raw_encode(keys.alg_from_name("hqc_1"), True, bytes(32))
        to_kek = env.WrapTo.with_kek(kek, b"tenant-17/3")
        with_kek = env.UnwrapWith(kek=kek)
        payloads = ((data_key, 0, env.FORM_OPAQUE, b"file-0042"), (pkcs8, keys.Alg.X25519, env.FORM_PKCS8, b""),
                    (raw, keys.alg_from_name("hqc_1"), env.FORM_RAW, bytes(255)), (rnd.randbytes(1), 0, env.FORM_OPAQUE, b"x"))
        for key, key_alg, key_form, key_id in payloads:
            c = self.both(lambda: env.wrap(to_kek, key, key_alg, key_form, key_id))         # KWP is deterministic
            got, info = self.both(lambda: env.unwrap(with_kek, c))
            self.assertEqual((got, info.key_id, info.kek_id, info.method, info.suite), (key, key_id, b"tenant-17/3", env.METHOD_KWP, None))
            self.assertEqual(self.both(lambda: env.wrapped_parse(bytearray(c))), info)
            self.assertEqual(self.both(lambda: env.from_pem(env.to_pem(c))), c)
        plain = self.both(lambda: env.kwp_wrap(kek, data_key))
        self.assertEqual(self.both(lambda: env.kwp_unwrap(kek, plain)), data_key)
        self.same_code(lambda: env.kwp_unwrap(kek, flip(plain)), "auth")
        self.same_code(lambda: env.kwp_unwrap(kek[:-1], plain), "length")   # not a key at all: an argument error, as in kwp_wrap
        self.same_code(lambda: env.kwp_unwrap(kek, plain[:-1]), "auth")
        self.same_code(lambda: env.kwp_unwrap(kek, plain[:8]), "length")
        self.same_code(lambda: env.kwp_wrap(kek[:-1], data_key), "length")
        self.same_code(lambda: env.kwp_wrap(kek, b""), "length")

        # the default suite (MLKEM1024-P384) and X-Wing, the former default, under its own name
        self.assertEqual(env.SUITE_DEFAULT, env.SUITE_MLKEM1024_P384)
        self.assertNotEqual(env.SUITE_XWING, env.SUITE_DEFAULT)
        suites = (env.SUITE_CLASSICAL_X25519, env.SUITE_DEFAULT, env.SUITE_XWING) if not FULL else (
            env.SUITE_CLASSICAL_X25519, env.SUITE_DEFAULT, env.SUITE_XWING, env.SUITE_MLKEM1024,
            env.SUITE_CLASSICAL_P384)
        psk, psk_id = rnd.randbytes(32), b"psk-1"
        c_kwp = env.wrap(to_kek, data_key, key_id=b"k")
        for suite in suites:
            with self.subTest(suite=suite):
                with backend.use("native"):
                    pk, sk = hpke.hpke_derive_key_pair(suite.kem, rnd.randbytes(64))
                for to, with_ in ((env.WrapTo.recipient(pk, suite, kek_id=b"r"), env.UnwrapWith(sk=sk)),
                                  (env.WrapTo.recipient(pk, suite, psk, psk_id), env.UnwrapWith(sk=sk, psk=psk, psk_id=psk_id))):
                    c = self.both(lambda: env.wrap(to, pkcs8, keys.Alg.X25519, env.FORM_PKCS8, b"id"), seed=b"wrap")
                    got, info = self.both(lambda: env.unwrap(with_, c))
                    self.assertEqual((got, info.suite, info.key_alg, info.key_form), (pkcs8, suite, keys.Alg.X25519, env.FORM_PKCS8))
                    self.assertEqual(self.both(lambda: env.wrapped_parse(c)), info)
                    moved = self.both(lambda: env.rewrap(with_, to_kek, c))                  # to the KEK: deterministic
                    self.assertEqual(self.both(lambda: env.unwrap(with_kek, moved))[0], pkcs8)
                    back = self.both(lambda: env.rewrap(with_kek, to, c_kwp), seed=b"rewrap")
                    self.assertEqual(self.both(lambda: env.unwrap(with_, back))[0], data_key)
                    for i in (0, 5, 13, 25, len(c) - 1):
                        self.both(lambda: self.code(lambda: env.unwrap(with_, flip(c, i))))
                    self.same_code(lambda: env.unwrap(with_kek, c), "auth")                  # a method the caller holds no key for
                    self.same_code(lambda: env.unwrap(env.UnwrapWith(sk=flip(sk, 1)), moved), "auth")
                self.same_code(lambda: env.wrap(env.WrapTo.recipient(pk[:-1], suite), data_key), "arg")
                self.same_code(lambda: env.wrap(env.WrapTo.recipient(pk, suite, bytes(31), b"id"), data_key), "arg")
        # the default suite, implied or given, with an X-Wing recipient key: refused by both backends
        with backend.use("native"):
            xpk, _ = hpke.hpke_derive_key_pair(env.SUITE_XWING.kem, rnd.randbytes(64))
        self.same_code(lambda: env.wrap(env.WrapTo.recipient(xpk), data_key), "arg")
        self.same_code(lambda: env.wrap(env.WrapTo.recipient(xpk, env.SUITE_DEFAULT), data_key), "arg")
        self.assertEqual(self.both(lambda: env.wrapped_parse(
            self.both(lambda: env.wrap(env.WrapTo.recipient(xpk, env.SUITE_XWING), data_key), seed=b"xw"))).suite, env.SUITE_XWING)
        cases = [(lambda: env.wrap("to", data_key), "arg"), (lambda: env.wrap(to_kek, b""), "length"),
                 (lambda: env.wrap(to_kek, "key"), "arg"), (lambda: env.wrap(to_kek, data_key, key_id=bytes(256)), "length"),
                 (lambda: env.wrap(env.WrapTo.with_kek(kek[:-1]), data_key), "length"),
                 (lambda: env.wrap(env.WrapTo.with_kek(kek, bytes(256)), data_key), "length"),
                 (lambda: env.wrap(to_kek, data_key, keys.Alg.X25519), "arg"),
                 (lambda: env.wrap(to_kek, data_key, keys.Alg.X25519, env.FORM_PKCS8), "format"),
                 (lambda: env.wrap(to_kek, data_key, 0, 9), None),
                 (lambda: env.wrap(env.WrapTo.recipient(bytes(32), (0x20, 1, 0xFFFF)), data_key), "unsupported"),
                 (lambda: env.wrap(env.WrapTo.recipient(bytes(32), (0x21, 1, 1)), data_key), "unsupported"),
                 (lambda: env.unwrap("with", c_kwp), "arg"), (lambda: env.unwrap(with_kek, c_kwp[:-1]), "format"),
                 (lambda: env.unwrap(with_kek, "c"), "arg"), (lambda: env.unwrap(env.UnwrapWith(kek=flip(kek)), c_kwp), "auth"),
                 (lambda: env.unwrap(env.UnwrapWith(kek=kek[:-1]), c_kwp), "length"),
                 (lambda: env.unwrap(env.UnwrapWith(sk=bytes(32)), c_kwp), "auth"),
                 (lambda: env.unwrap(env.UnwrapWith(), c_kwp), "auth"),
                 (lambda: env.wrapped_parse(b"NCWK" + bytes(20)), "unsupported"), (lambda: env.wrapped_parse(bytes(40)), "format"),
                 (lambda: env.rewrap(with_kek, "to", c_kwp), "arg"), (lambda: env.rewrap(with_kek, to_kek, flip(c_kwp, 30)), "auth")]
        for i, (fn, expect) in enumerate(cases):
            with self.subTest(case=i):
                self.same_code(fn, expect)
        for i in range(len(c_kwp)):                                 # every octet of a KWP container
            self.both(lambda: self.code(lambda: env.unwrap(with_kek, flip(c_kwp, i))))


class ErrorParity(unittest.TestCase):
    """Wrong lengths and types: the same kind of result from both backends.

    Only invalid calls are made here, so the pure side returns quickly. Each fixed-length input
    is tried one byte short, one byte long and empty; every input is tried with a wrong type.
    """

    def classify(self, fn, args):
        try:
            r = fn(*args)
        except NcError:
            return "NcError"
        except backend.BackendError as e:
            return "BackendError: %s" % e
        except Exception as e:  # noqa: BLE001 - reported as a difference
            return "%s" % type(e).__name__
        return "returns %s" % (r if isinstance(r, bool) else type(r).__name__)

    def test_every_function_with_a_pure_counterpart(self):
        lib = _lib.loaded()
        differences, checked, lax = [], 0, 0
        for scheme in _spec.SCHEMES:
            module = importlib.import_module("newciphers." + scheme)
            for c_name, (sch, ps, method, policy, params) in sorted(_spec.FUNCTIONS.items()):
                if sch != scheme or any(p[0] == "struct" for p in params):
                    continue
                if ps is not None:
                    if not FULL and ps not in FAST.get(scheme, ()):
                        continue
                    op = getattr(_schemes._find_parameter_set(module, scheme, ps), method, None)
                else:
                    op = getattr(module, "%s_%s" % (scheme, method), None)
                if op is None or getattr(op, "newciphers_pure", None) is None:
                    continue
                if any(p[0] in ("cstr", "pin", "outptr", "outval", "cursor") for p in params):
                    continue        # shapes of the key encodings: compared one by one in class Keys
                inputs = [p for p in params if p[0] in ("in", "int", "uint", "size")]
                base = []
                for p in inputs:
                    if p[0] == "in":
                        size = p[2] if not isinstance(p[2], str) else lib.constant(p[2])
                        base.append(bytes(size) if size is not None else b"abc")
                    else:
                        base.append(16 if p[0] == "size" else 1)
                variants = []       # (argument index, value, kind of variant)
                for i, p in enumerate(inputs):
                    if p[0] == "in":
                        if p[2] is not None:
                            n = len(base[i])
                            variants += [(i, bytes(n - 1), "length"), (i, bytes(n + 1), "length"), (i, b"", "length")]
                        variants += [(i, "text", "type"), (i, 7, "type")]
                        if not p[3]:
                            variants.append((i, None, "type"))
                    else:
                        variants += [(i, "text", "type"), (i, None, "type"),
                                     (i, -1 if p[0] == "size" else 1.5, "type")]
                if policy == "bool" and any(p[1] == "sig" for p in inputs):
                    i = [p[1] for p in inputs].index("sig")
                    # a scheme without parameter sets has NC_<SCHEME>_BYTES
                    macro = "NC_%s_BYTES" % scheme.upper() if ps is None else "NC_%s_%s_BYTES" % (scheme.upper(), ps.upper())
                    big = lib.constant(macro) + 1
                    variants += [(i, b"", "signature"), (i, bytes(big), "signature"), (i, bytes(big - 2), "signature")]
                for i, value, kind in variants:
                    args = list(base)
                    args[i] = value
                    with backend.use("pure"):
                        pure = self.classify(op, args)
                    with backend.use("native"):
                        native = self.classify(op, args)
                    checked += 1
                    if kind == "length":
                        # a fixed-size input of the wrong length: identical behaviour is required
                        same = pure == native
                    elif kind == "signature":
                        # a signature of the wrong length is never accepted and never crashes. The
                        # native side answers False; the pure side may instead raise NcError when the
                        # all-zero public key or digest of this probe is malformed in itself.
                        same = pure == native if native == "NcError" else                             (native == "returns False" and pure in ("returns False", "NcError"))
                    else:
                        # a wrong type: the native side must refuse with NcError. Several pure ports
                        # are laxer (TypeError, or bytes(7) taken as seven zero bytes); that is
                        # recorded in src_python/README.md and not required of them here.
                        # (None for an empty input is accepted by both backends of some schemes.)
                        same = native == "NcError" or native == pure
                        lax += pure != native
                    if not same:
                        differences.append("%s %s of %s (%s, len %s): pure %s, native %s" % (
                            c_name, kind, inputs[i][1], type(value).__name__,
                            len(value) if isinstance(value, bytes) else "-", pure, native))
        self.assertGreater(checked, 300)
        if os.environ.get("NC_NATIVE_TIMES"):
            print("  error parity: %d probes, pure laxer than NcError on %d wrong-type probes" % (checked, lax))
        self.assertEqual(differences, [], "\n" + "\n".join(differences))


class ZzCoverage(unittest.TestCase):
    """Runs last: accounts for every function of the C headers."""

    def test_every_c_function_is_wired(self):
        wired = backend.info()["wired"]
        self.assertEqual(sorted(wired), sorted(_spec.SCHEMES))
        named = {n for s in wired.values() for v in s["native"].values() for n in str(v).replace("/", " ").split()}
        self.assertEqual(sorted(set(_spec.FUNCTIONS) - named), [])
        self.assertEqual(sorted(named - set(_spec.FUNCTIONS)), [])      # and nothing that does not exist
        # helpers that stay pure Python in every mode are listed by name, with the reason in _schemes.py
        self.assertEqual(sorted(_schemes.NEUTRAL), ["accordion", "aead"])
        self.assertEqual(len(_spec.SCHEMES), 27)

    def test_every_c_function_was_called(self):
        never = sorted(set(_spec.FUNCTIONS) - _trace)
        self.assertEqual(never, [], "%d C functions were never called by this module" % len(never))


if __name__ == "__main__":
    unittest.main()
