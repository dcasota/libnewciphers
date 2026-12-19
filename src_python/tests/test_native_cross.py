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
5. ``ErrorParity``    wrong lengths and wrong types give the same kind of result in both backends,
                      for every function that exists in both.
6. ``ZzCoverage``     every function of ``include/nc_*.h`` was called through the Python API by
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
KEMS = ("mlkem", "hqc")
SIGNATURES = ("mldsa", "slhdsa", "faest", "mayo", "uov", "qruov", "snova", "mqom", "sdith", "sqisign")

# Parameter sets whose pure-Python key generation + signing is quick enough for a default run.
FAST = {
    "mlkem": ("512", "768", "1024"),
    "hqc": ("1",),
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
        for scheme in KEMS:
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
                hd = o.hash_sign_deterministic(msg, ctx, Prehash.SHA2_256, sk)
                self.assertTrue(o.hash_verify(hd, msg, ctx, Prehash.SHA2_256, pk))
                self.assertFalse(o.hash_verify(hd, msg, ctx, Prehash.SHA2_512, pk))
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
                inputs = [p for p in params if p[0] in ("in", "int", "size")]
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
                    big = lib.constant("NC_%s_%s_BYTES" % (scheme.upper(), ps.upper())) + 1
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
        text = " ".join(str(v) for s in wired.values() for v in s["native"].values())
        missing = [n for n in _spec.FUNCTIONS if n not in text]
        self.assertEqual(missing, [])
        self.assertEqual(len(_spec.SCHEMES), 16)

    def test_every_c_function_was_called(self):
        never = sorted(set(_spec.FUNCTIONS) - _trace)
        self.assertEqual(never, [], "%d C functions were never called by this module" % len(never))


if __name__ == "__main__":
    unittest.main()
