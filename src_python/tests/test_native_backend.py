"""Backend selection, the binding layer and its failure modes (see ``newciphers.backend``).

Covers: explicit selection and inspection, hard errors when the native library is missing or
does not match (no fall-back to pure Python), the strict handling of pure-only operations, the RNG
hook through the native library, argument checking before the C boundary, mutable inputs, the
shapes of the newer libraries (sizes given by the library, structures, contexts that hold keys,
text arguments, pointers into the input), the binding generator's refusal of anything it does
not fully understand, and a multi-threaded smoke test.

Needs the native library (``native/build.py``); without it the module is skipped.
"""

import os
import re
import subprocess
import sys
import threading
import unittest
import warnings

from newciphers import backend
from newciphers.common import NcError, NistCtrDrbg, set_randombytes_hook

SRC_PYTHON = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def setUpModule():
    backend.wire_all()      # imports every scheme package (each wires itself on import)
    if not backend.native_available():
        raise unittest.SkipTest("native library not available: %s" % backend.native_error())


def _child(code, **env):
    """Run ``code`` in a fresh interpreter with the scheme packages wired; return (rc, stdout, stderr)."""
    full = dict(os.environ)
    full.pop("NEWCIPHERS_BACKEND", None)
    full.pop("NEWCIPHERS_NATIVE_LIB", None)
    full.update(env)
    prelude = ("import sys; sys.path.insert(0, %r)\n"
               "from newciphers import backend\n"
               "from newciphers._native import _lib\n"
               # never pick up an installed copy: these tests are about a MISSING or WRONG library
               "_lib.candidate_paths = (lambda f: lambda: [c for c in f() if c[0].startswith('environment')])(_lib.candidate_paths)\n"
               "backend.wire('mlkem')\n"
               "from newciphers.mlkem import mlkem_512\n" % SRC_PYTHON)
    r = subprocess.run([sys.executable, "-c", prelude + code], capture_output=True, text=True, env=full, timeout=600)
    return r.returncode, r.stdout, r.stderr


class Selection(unittest.TestCase):
    def test_modes_and_default(self):
        self.assertEqual(backend.MODES, ("native", "native+reference", "pure"))
        self.assertEqual(backend.DEFAULT_MODE, "native")
        self.assertIn(backend.current(), backend.MODES)
        with self.assertRaises(ValueError):
            backend.select("fast")
        with self.assertRaises(ValueError):
            backend.use("Native")

    def test_use_is_thread_local_and_nests(self):
        before = backend.current()
        seen = {}
        with backend.use("pure"):
            self.assertEqual(backend.current(), "pure")
            t = threading.Thread(target=lambda: seen.setdefault("other", backend.current()))
            t.start()
            t.join()
            with backend.use("native"):
                self.assertEqual(backend.current(), "native")
            self.assertEqual(backend.current(), "pure")
        self.assertEqual(backend.current(), before)
        self.assertEqual(seen["other"], before)   # the other thread never saw "pure"

    # the names nc_cpu_features() can print (src/common/nc_cpu.c)
    CPU_NAMES = {"sse2", "ssse3", "sse4_1", "aes", "pclmulqdq", "avx", "avx2", "bmi1", "bmi2", "adx",
                 "sha_ni", "vaes", "vpclmulqdq", "rdrand", "rdseed", "popcnt",
                 "asimd", "pmull", "sha2", "sha512", "sha3", "dit"}

    def test_cpu_features_follow_nc_cpu_disable(self):
        """NC_CPU_DISABLE is read by the C library once per process, so each setting is a child.
        It can only remove: the list of a child is a subset of the unrestricted list."""
        lib = backend.info()["library_path"]
        probe = ("backend.require_native()\n"
                 "ct, ss = mlkem_512.encaps(mlkem_512.keypair()[0])\n"
                 "print('CPU', ' '.join(backend.info()['cpu_features']))\n")

        def features(**env):
            full = {"NEWCIPHERS_NATIVE_LIB": lib, "NC_CPU_DISABLE": ""}
            full.update(env)
            rc, out, err = _child(probe, **full)
            self.assertEqual(rc, 0, err)
            line = [l for l in out.splitlines() if l.startswith("CPU")]
            self.assertEqual(len(line), 1, out)
            return line[0].split()[1:]

        everything = features()
        self.assertTrue(set(everything) <= self.CPU_NAMES, everything)
        without_aes = features(NC_CPU_DISABLE="AES")
        self.assertNotIn("aes", without_aes)
        self.assertNotIn("vaes", without_aes)
        self.assertEqual([f for f in everything if f not in ("aes", "vaes")], without_aes)
        self.assertEqual(features(NC_CPU_DISABLE="all"), [f for f in everything if f == "dit"])
        # a value that is not understood switches everything off, it is not ignored
        self.assertEqual(features(NC_CPU_DISABLE="aes,no-such-feature"), [f for f in everything if f == "dit"])

    def test_info_and_dispatch_are_inspectable(self):
        from newciphers.mlkem import mlkem_768
        i = backend.info()
        self.assertTrue(i["native_loaded"])
        self.assertTrue(os.path.isabs(i["library_path"]))
        self.assertEqual(i["library_api_hash"], i["package_api_hash"])
        self.assertIsInstance(i["cpu_features"], tuple)
        self.assertTrue(set(i["cpu_features"]) <= self.CPU_NAMES, i["cpu_features"])
        self.assertEqual(len(set(i["cpu_features"])), len(i["cpu_features"]))
        self.assertEqual(i["wired"]["mlkem"]["native"]["mlkem.768.decaps"], "nc_mlkem_768_decaps")
        self.assertEqual(mlkem_768.decaps.newciphers_native, "nc_mlkem_768_decaps")
        self.assertTrue(callable(mlkem_768.decaps.newciphers_pure))
        backend.require_native()

    def test_same_result_in_both_backends(self):
        from newciphers.mlkem import mlkem_512
        coins = bytes(range(64))
        with backend.use("pure"):
            pure = mlkem_512.keypair_derand(coins)
        with backend.use("native"):
            native = mlkem_512.keypair_derand(coins)
        self.assertEqual(pure, native)


class Unavailable(unittest.TestCase):
    """A missing or wrong library is a hard error; pure Python is never used in its place."""

    PROBE = ("try:\n"
             "    pk, sk = mlkem_512.keypair()\n"
             "    print('KEYPAIR-RAN', len(sk))\n"
             "except backend.BackendUnavailableError as e:\n"
             "    print('UNAVAILABLE', backend.current(), backend.native_available())\n"
             "    print(str(e))\n")

    def assert_unavailable(self, out, *needles):
        self.assertIn("UNAVAILABLE native False", out)
        self.assertNotIn("KEYPAIR-RAN", out)
        for n in needles:
            self.assertIn(n, out)

    def test_no_library_at_all(self):
        rc, out, err = _child(self.PROBE)
        self.assertEqual(rc, 0, err)
        self.assert_unavailable(out, "was not found", "NEWCIPHERS_BACKEND=pure")

    def test_missing_file_named_by_environment(self):
        rc, out, err = _child(self.PROBE, NEWCIPHERS_NATIVE_LIB=os.path.join(SRC_PYTHON, "no_such_library.bin"))
        self.assertEqual(rc, 0, err)
        self.assert_unavailable(out, "not found")

    def test_file_that_is_not_the_library(self):
        rc, out, err = _child(self.PROBE, NEWCIPHERS_NATIVE_LIB=os.path.abspath(__file__))
        self.assertEqual(rc, 0, err)
        self.assert_unavailable(out, "cannot load")

    def test_library_built_from_other_headers(self):
        lib = backend.info()["library_path"]
        rc, out, err = _child("from newciphers._native import _spec\n_spec.API_HASH = '0' * 64\n" + self.PROBE,
                              NEWCIPHERS_NATIVE_LIB=lib)
        self.assertEqual(rc, 0, err)
        self.assert_unavailable(out, "different headers")

    def test_select_native_fails_early_and_keeps_the_mode(self):
        code = ("backend.select('pure')\n"
                "try:\n"
                "    backend.select('native')\n"
                "    print('SELECTED')\n"
                "except backend.BackendUnavailableError:\n"
                "    print('REFUSED', backend.current())\n"
                "try:\n"
                "    backend.require_native()\n"
                "except backend.BackendUnavailableError:\n"
                "    print('REQUIRE-REFUSED')\n")
        rc, out, err = _child(code)
        self.assertEqual(rc, 0, err)
        self.assertIn("REFUSED pure", out)
        self.assertIn("REQUIRE-REFUSED", out)
        self.assertNotIn("SELECTED", out)

    def test_pure_must_be_asked_for_and_then_works_without_the_library(self):
        code = ("pk, sk = mlkem_512.keypair()\n"
                "ct, ss = mlkem_512.encaps(pk)\n"
                "print('PURE-OK', backend.current(), mlkem_512.decaps(ct, sk) == ss, backend.info()['native_loaded'])\n")
        rc, out, err = _child(code, NEWCIPHERS_BACKEND="pure")
        self.assertEqual(rc, 0, err)
        self.assertIn("PURE-OK pure True False", out)

    def test_unknown_backend_name_in_environment_is_an_import_error(self):
        rc, out, err = _child("print('IMPORTED')\n", NEWCIPHERS_BACKEND="Native")
        self.assertNotEqual(rc, 0)
        self.assertNotIn("IMPORTED", out)
        self.assertIn("is not a backend", err)


class ReferenceOnly(unittest.TestCase):
    """Operations without a C counterpart never run silently while a native mode is selected."""

    def setUp(self):
        from newciphers import qruov
        self.ps = qruov.PARAMETER_SETS["1q127l3_aes"]

    def test_strict_mode_refuses(self):
        ps = self.ps
        with backend.use("native"):
            pk, sk = ps.keypair()
            sig = ps.sign(b"m", sk)                      # default (leak-free): native
            self.assertTrue(ps.verify(sig, b"m", pk))
            self.assertTrue(ps.verify(sig=sig, msg=b"m", pk=pk))
            self.assertEqual(len(ps.sign(b"m", sk, False)), ps.BYTES)
            with self.assertRaises(backend.ReferenceOnlyError):
                ps.sign(b"m", sk, spec_compat=True)      # exists only in pure Python
            with self.assertRaises(backend.ReferenceOnlyError):
                ps.sign(b"m", sk, True)
        self.assertFalse(issubclass(backend.ReferenceOnlyError, NcError))
        self.assertFalse(issubclass(backend.BackendUnavailableError, NcError))

    def test_reference_mode_runs_it_with_a_warning(self):
        ps = self.ps
        with backend.use("native+reference"):
            pk, sk = ps.keypair()
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                sig = ps.sign(b"m", sk, spec_compat=True)
            self.assertTrue(any(issubclass(w.category, backend.ReferenceBackendWarning) for w in caught))
            self.assertTrue(ps.verify(sig, b"m", pk))


class Rng(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_os_rng_by_default(self):
        from newciphers.mlkem import mlkem_512
        with backend.use("native"):
            a = mlkem_512.keypair()
            b = mlkem_512.keypair()
            self.assertEqual(backend.info()["rng"], "C library OS RNG")
        self.assertNotEqual(a, b)

    def test_hook_feeds_native_code_and_is_removed_again(self):
        from newciphers.mlkem import mlkem_768
        seed = bytes(range(48))
        results = []
        for mode in ("pure", "native", "native"):
            set_randombytes_hook(NistCtrDrbg(seed).random_bytes)
            with backend.use(mode):
                pk, sk = mlkem_768.keypair()
                ct, ss = mlkem_768.encaps(pk)
                results.append((pk, sk, ct, ss))
                if mode == "native":
                    self.assertEqual(backend.info()["rng"], "python hook (test mode)")
            set_randombytes_hook(None)
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[1], results[2])
        with backend.use("native"):
            self.assertNotEqual(mlkem_768.keypair(), results[0][:2])
            self.assertEqual(backend.info()["rng"], "C library OS RNG")

    def test_hook_calls_are_the_same_in_both_backends(self):
        from newciphers.mldsa import mldsa_44
        logs = {}
        for mode in ("pure", "native"):
            drbg = NistCtrDrbg(bytes(48))
            log = logs[mode] = []

            def hook(n, drbg=drbg, log=log):
                log.append(n)
                return drbg.random_bytes(n)
            set_randombytes_hook(hook)
            with backend.use(mode):
                pk, sk = mldsa_44.keypair()
                mldsa_44.sign(b"msg", sk)
            set_randombytes_hook(None)
        self.assertEqual(sum(logs["pure"]), sum(logs["native"]))
        self.assertTrue(logs["native"])

    def test_exception_in_hook_propagates_and_nothing_is_returned(self):
        from newciphers.mlkem import mlkem_512

        class Boom(Exception):
            pass

        def bad(n):
            raise Boom("rng down")
        set_randombytes_hook(bad)
        with backend.use("native"):
            with self.assertRaises(Boom):
                mlkem_512.keypair()
            set_randombytes_hook(lambda n: bytes(n - 1) if n else b"")   # wrong length
            with self.assertRaises(NcError):
                mlkem_512.keypair()
            set_randombytes_hook(None)
            pk, sk = mlkem_512.keypair()                                  # healthy again
            self.assertEqual(len(pk), mlkem_512.PUBLICKEYBYTES)


class Boundary(unittest.TestCase):
    """Types and lengths are rejected before the C function is entered."""

    def setUp(self):
        self._ctx = backend.use("native")
        self._ctx.__enter__()
        self.addCleanup(self._ctx.__exit__, None, None, None)

    def test_wrong_lengths(self):
        from newciphers.mlkem import mlkem_768 as k
        from newciphers.mldsa import mldsa_44 as d
        pk, sk = k.keypair()
        ct, ss = k.encaps(pk)
        for bad in (b"", pk[:-1], pk + b"\0", bytes(1 << 16)):
            with self.assertRaises(NcError):
                k.encaps(bad)
        for bad_ct, bad_sk in ((ct[:-1], sk), (ct + b"\0", sk), (ct, sk[:-1]), (ct, sk + b"\0"), (b"", b"")):
            with self.assertRaises(NcError):
                k.decaps(bad_ct, bad_sk)
        with self.assertRaises(NcError):
            k.keypair_derand(bytes(63))
        with self.assertRaises(NcError):
            k.encaps_derand(pk, bytes(33))
        dpk, dsk = d.keypair()
        sig = d.sign(b"m", dsk)
        with self.assertRaises(NcError):
            d.sign(b"m", dsk[:-1])
        with self.assertRaises(NcError):
            d.verify(sig, b"m", dpk + b"\0")
        with self.assertRaises(NcError):
            d.sign_ctx(b"m", bytes(256), dsk)          # context longer than 255 bytes
        # a signature of the wrong length is simply invalid
        self.assertFalse(d.verify(sig[:-1], b"m", dpk))
        self.assertFalse(d.verify(sig + b"\0", b"m", dpk))
        self.assertFalse(d.verify(b"", b"m", dpk))
        self.assertTrue(d.verify(sig, b"m", dpk))

    def test_wrong_types(self):
        from newciphers.mlkem import mlkem_512 as k
        from newciphers.slhdsa import shake_128f as s
        pk, sk = k.keypair()
        for bad in ("text", 5, None, 1.5, [1, 2], object()):
            with self.assertRaises(NcError):
                k.encaps(bad)
        with self.assertRaises(TypeError):
            k.encaps()
        with self.assertRaises(TypeError):
            k.encaps(pk, pk)
        spk, ssk = s.keypair()
        for bad_ph in (True, "sha2", 1.0, None, 1 << 40):
            with self.assertRaises(NcError):
                s.hash_sign(b"m", b"", bad_ph, ssk)
        with self.assertRaises(NcError):
            s.hash_sign(b"m", b"", 99, ssk)            # unknown pre-hash: rejected by the C code

    def test_sizes_chosen_by_the_caller(self):
        from newciphers import ascon, wgcm
        self.assertEqual(ascon.ascon_xof128(0, b"x"), b"")
        self.assertEqual(len(ascon.ascon_xof128(1000, b"x")), 1000)
        for bad in (-1, True, 1.0, "8", None, 1 << 70):
            with self.assertRaises(NcError):
                ascon.ascon_xof128(bad, b"x")
        key, nonce = bytes(32), bytes(24)
        for bad in (-1, 0, 17, 33, 1 << 40):
            with self.assertRaises(NcError):
                wgcm.wgcm_encrypt(key, nonce, b"", b"data", bad)
        with self.assertRaises(NcError):
            ascon.ascon_aead128_decrypt(bytes(15), b"", bytes(16), bytes(16))   # shorter than a tag

    def test_failed_authentication_returns_nothing(self):
        from newciphers import ascon
        k, n = bytes(range(16)), bytes(16)
        c = ascon.ascon_aead128_encrypt(b"attack at dawn", b"hdr", n, k)
        self.assertEqual(ascon.ascon_aead128_decrypt(c, b"hdr", n, k), b"attack at dawn")
        for i in (0, len(c) - 1):
            bad = bytearray(c)
            bad[i] ^= 1
            with self.assertRaises(NcError):
                ascon.ascon_aead128_decrypt(bytes(bad), b"hdr", n, k)
        with self.assertRaises(NcError):
            ascon.ascon_aead128_decrypt(c, b"HDR", n, k)

    def test_mutable_and_unusual_buffers(self):
        from newciphers.mldsa import mldsa_44 as d
        pk, sk = d.keypair_internal(bytes(32))
        msg = b"the quick brown fox"
        ref = d.sign_ctx_deterministic(msg, b"ctx", sk) if hasattr(d, "sign_ctx_deterministic") \
            else d.sign_internal(msg, bytes(32), sk)

        def sign(m, s):
            if hasattr(d, "sign_ctx_deterministic"):
                return d.sign_ctx_deterministic(m, b"ctx", s)
            return d.sign_internal(m, bytes(32), s)

        sk_ba, msg_ba = bytearray(sk), bytearray(msg)
        self.assertEqual(sign(msg_ba, sk_ba), ref)
        self.assertEqual((bytes(sk_ba), bytes(msg_ba)), (sk, msg))            # inputs untouched
        self.assertEqual(sign(memoryview(msg), memoryview(sk_ba)), ref)
        striped = bytearray(2 * len(sk))
        striped[::2] = sk
        self.assertEqual(sign(msg, memoryview(striped)[::2]), ref)            # non-contiguous view
        self.assertIs(type(ref), bytes)
        self.assertIs(type(pk), bytes)

    def test_keyword_arguments(self):
        from newciphers.mlkem import mlkem_512 as k
        pk, sk = k.keypair()
        ct, ss = k.encaps(pk=pk)
        self.assertEqual(k.decaps(sk=sk, ct=ct), ss)
        with self.assertRaises(TypeError):
            k.decaps(ct, sk, nonsense=1)


class Shapes(unittest.TestCase):
    """What the newer C libraries need from the binding: sizes that the library itself gives,
    structure arguments, text arguments, pointers into the input, contexts that hold keys."""

    def setUp(self):
        self._ctx = backend.use("native")
        self._ctx.__enter__()
        self.addCleanup(self._ctx.__exit__, None, None, None)

    def test_sizes_come_from_the_library(self):
        from newciphers import hash as nh, hpke, kdf
        for ident, n in ((nh.SHA224, 28), (nh.SHA512_256, 32), (nh.SHA3_384, 48), (nh.SHA512, 64)):
            self.assertEqual((nh.hash_digest_len(ident), len(nh.hash_digest(ident, b"abc"))), (n, n))
            self.assertEqual((len(kdf.kdf_hmac(ident, b"k", b"m")), len(kdf.kdf_hkdf_extract(ident, b"", b"ikm"))), (n, n))
        self.assertEqual(nh.hash_digest_len.newciphers_native, "nc_hash_digest_len")
        for bad in (0, 12, nh.SHAKE128, -5, 1 << 31, 1 << 80):       # an unknown identifier: no buffer, an error
            self.assertEqual(nh.hash_digest_len(bad), 0)
            with self.assertRaises(NcError):
                nh.hash_digest(bad, b"abc")
            with self.assertRaises(NcError):
                kdf.kdf_hmac(bad, b"k", b"m")
        for kem in (0x10, 0x11, 0x20, 0x42, 0x51, 0x647A):
            pk, sk = hpke.hpke_generate_key_pair(kem)
            self.assertEqual((len(pk), len(sk)), (hpke.hpke_kem_npk(kem), hpke.hpke_kem_nsk(kem)))
            self.assertIs(type(hpke.hpke_kem_has_auth(kem)), bool)
        self.assertEqual((hpke.hpke_kem_npk(0x21), hpke.hpke_kem_npk("x"), hpke.hpke_kem_has_auth(0x21)), (0, 0, False))
        for missing in (0x21, 0x12):                                 # DHKEM(X448), DHKEM(P-521): not in the library
            with self.assertRaises(hpke.HpkeError) as cm:
                hpke.hpke_generate_key_pair(missing)
            self.assertEqual(cm.exception.code, hpke.ERR_UNSUPPORTED)
        self.assertEqual((hpke.hpke_kem_npk(0x12), hpke.hpke_kem_has_auth(0x12)), (0, False))

    def test_structures_hold_keys_and_are_not_copied(self):
        import copy
        import pickle
        from newciphers import hpke
        from newciphers._native import _ffi
        s = backend.native_struct("nc_hpke_ctx")
        self.assertIsInstance(s, _ffi.Struct)
        for attempt in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaises(NcError):
                attempt(s)
        su = hpke.HpkeSuite(hpke.KEM_MLKEM768_X25519, hpke.KDF_HKDF_SHA384, hpke.AEAD_AES_256_GCM)
        pk, sk = hpke.hpke_generate_key_pair(su.kem)
        enc, cs = hpke.hpke_setup_sender(su, hpke.MODE_BASE, pk, b"info")
        cr = hpke.hpke_setup_receiver(su, hpke.MODE_BASE, enc, sk, b"info")
        self.assertEqual(type(cs).__qualname__, "HpkeContext[native]")
        for attempt in (copy.copy, copy.deepcopy, pickle.dumps):      # two copies would reuse nonces
            for ctx in (cs, cr):
                with self.assertRaises(NcError):
                    attempt(ctx)
        self.assertEqual(cr.open(b"", cs.seal(b"", b"message")), b"message")
        self.assertEqual((cs.role, cs.seq, cr.seq, cs.suite), (hpke.ROLE_SENDER, 1, 1, su))
        # the keys of a native context are not readable in the strict mode, and a context cannot
        # be built from raw keys there (both exist in the pure reference, for the vector tests)
        for name in ("_key", "_base_nonce", "_exporter_secret"):
            with self.assertRaises(backend.ReferenceOnlyError):
                getattr(cs, name)
        with self.assertRaises(backend.ReferenceOnlyError):
            hpke.HpkeContext(su, hpke.ROLE_SENDER, bytes(32), bytes(12), bytes(48))
        with backend.use("native+reference"):
            self.assertEqual((len(cs._key), len(cs._base_nonce), len(cs._exporter_secret)), (32, 12, 48))
        raw = bytes(cs._ctx.fields.key)
        self.assertNotEqual(raw, bytes(32))
        cs.clear()
        self.assertEqual((bytes(cs._ctx.fields.key), cs.role, cs.seq), (bytes(32), 0, 0))     # wiped by the C library
        with self.assertRaises(hpke.HpkeError):
            cs.seal(b"", b"again")
        # a context keeps the backend it was created with
        with backend.use("pure"):
            self.assertEqual(hpke.hpke_context_export(cr, 16, b"x"), cr.export(b"x", 16))
            pure_enc, pure_cs = hpke.hpke_setup_sender(su, hpke.MODE_BASE, pk, b"info")
            self.assertEqual(type(pure_cs).__qualname__, "HpkeContext")
        native_cr = hpke.hpke_setup_receiver(su, hpke.MODE_BASE, pure_enc, sk, b"info")
        self.assertEqual(native_cr.open(b"aad", pure_cs.seal(b"aad", b"across")), b"across")

    def test_text_arguments_and_pointer_results(self):
        from newciphers import keys
        from newciphers.keys import der, pem
        from newciphers.x25519 import x25519_keypair
        pk, sk = x25519_keypair()
        blob = keys.pkcs8_encode(keys.PrivateKey(keys.Alg.X25519, keys.RAW, None, sk, pk))
        self.assertEqual(keys.pkcs8_encode.newciphers_native, "nc_keys_pkcs8_len / nc_keys_pkcs8_encode")
        text = pem.encode(pem.PRIVATE, blob)
        self.assertTrue(text.startswith(b"-----BEGIN PRIVATE KEY-----\n") and text.endswith(b"-----END PRIVATE KEY-----\n"))
        self.assertEqual(pem.decode(pem.PRIVATE, text), blob)
        for label in ("with\x00nul", "non-ascii \u00e9", "x" * 5000, "", 5, None, b"PRIVATE KEY"):
            with self.assertRaises(keys.KeysError) as cm:
                pem.encode(label, blob)
            self.assertEqual(cm.exception.code, "arg")
        # the decoders return places inside the input: taken from every kind of buffer
        for form in (blob, bytearray(blob), memoryview(blob), memoryview(b"xx" + blob)[2:]):
            k = keys.pkcs8_decode(form)
            self.assertEqual((k.alg, k.form, k.key, k.public, k.seed), (keys.Alg.X25519, keys.RAW, sk, pk, None))
            self.assertIs(type(k.key), bytes)
            raw = keys.pkcs8_parse(form)
            self.assertEqual((raw.version, raw.public_key, raw.attributes, raw.params), (1, pk, None, None))
        r = der.Reader(bytearray(blob))
        self.assertEqual(type(r).__qualname__, "Reader[native]")
        tag, body = r.read()
        self.assertEqual((tag, r.at_end(), r.pos, len(body)), (der.SEQUENCE, True, len(blob), len(blob) - 2))
        for bad in (-1, len(blob) + 1, "0", None, True):             # the cursor cannot leave the buffer
            with self.assertRaises(keys.KeysError):
                r.pos = bad
        r.pos = 0
        self.assertEqual(r.expect(der.SEQUENCE), body)
        self.assertEqual(keys.alg_info(keys.Alg.MLKEM_768).oid_text, "2.16.840.1.101.3.4.4.2")
        self.assertEqual(keys.alg_info.newciphers_native, "nc_keys_alg_get")

    def test_wrapped_keys(self):
        from newciphers.keys import envelope as env, hierarchy
        master = bytes(range(64))
        kek = hierarchy.derive(master, "kek", b"tenant", epoch=1)
        to, with_ = env.WrapTo.with_kek(bytearray(kek), b"tenant/1"), env.UnwrapWith(kek=kek)
        key = bytes(range(100, 132))
        c = env.wrap(to, memoryview(key), key_id=b"file")
        self.assertEqual(env.unwrap(with_, c), (key, env.wrapped_parse(c)))
        self.assertEqual(env.unwrap(with_, bytearray(c))[0], key)
        with self.assertRaises(NcError) as cm:
            env.unwrap(env.UnwrapWith(kek=bytes(32)), c)
        self.assertEqual(cm.exception.code, "auth")
        self.assertEqual(env.wrap.newciphers_native, "nc_keys_wrapped_len / nc_keys_wrap")


class Generator(unittest.TestCase):
    """The binding generator stops, instead of guessing, when a declaration is not fully described.

    Runs ``native/gen_bindings.py`` in this process on the real headers (preprocessed once) and
    takes single rules away. Needs a C compiler for ``cc -E``; skipped without one.
    """

    @classmethod
    def setUpClass(cls):
        native_dir = os.path.join(SRC_PYTHON, "native")
        if native_dir not in sys.path:
            sys.path.insert(0, native_dir)
        import gen_bindings
        import rules
        cls.gen, cls.rules = gen_bindings, rules
        try:
            cls.cc = gen_bindings.find_cc(None)
        except gen_bindings.GenError as e:
            raise unittest.SkipTest(str(e))
        cls.include = os.path.join(os.path.dirname(SRC_PYTHON), "include")
        cls.saved = (list(rules.RULES), {k: dict(v) for k, v in rules.STRUCT_POINTERS.items()})
        real, cache = gen_bindings.preprocess, {}

        def cached(cc, include_dir, header):
            if header not in cache:
                cache[header] = real(cc, include_dir, header)
            return cache[header]
        cls.real_preprocess = real
        gen_bindings.preprocess = cached

    @classmethod
    def tearDownClass(cls):
        cls.gen.preprocess = cls.real_preprocess
        cls.restore()

    @classmethod
    def restore(cls):
        cls.rules.RULES = list(cls.saved[0])
        cls.rules.STRUCT_POINTERS = {k: dict(v) for k, v in cls.saved[1].items()}

    def setUp(self):
        self.restore()

    def drop(self, scheme, regex):
        before = len(self.rules.RULES)
        self.rules.RULES = [r for r in self.rules.RULES if not (r[0] == scheme and r[1] == regex)]
        self.assertEqual(len(self.rules.RULES), before - 1, "no such rule: %s %s" % (scheme, regex))

    def refused(self, needle):
        with self.assertRaises(self.gen.GenError) as cm:
            self.gen.collect(self.cc, self.include)
        self.assertIn(needle, str(cm.exception))

    def test_the_committed_specification_is_what_the_headers_give(self):
        from newciphers._native import _spec
        functions, structs, enums, macros = self.gen.collect(self.cc, self.include)
        self.assertEqual(self.gen.api_hash(functions, structs, enums, macros), _spec.API_HASH)
        self.assertEqual(sorted(functions), sorted(_spec.FUNCTIONS))
        # a private header (the test-only backend selector of nc_aead) is not in include/: never bound
        private = os.path.join(os.path.dirname(SRC_PYTHON), "src", "aead", "nc_aead_internal.h")
        with open(private, encoding="utf-8") as f:
            names = set(re.findall(r"\b(nc_\w+) ?\(", f.read()))
        self.assertTrue(names)
        self.assertEqual(names & set(functions), set())
        self.assertEqual(names & set(_spec.FUNCTIONS), set())

    def test_a_buffer_without_a_length_stops_it(self):
        self.drop("hash", "digest")
        self.refused("nc_hash_digest(out): no capacity rule")
        self.restore()
        self.drop("mlkem", ".*_keypair_derand")
        self.refused("no length rule for this input buffer")
        self.restore()
        self.drop("keys", "der_read")               # where val points to and what tag is: not stated any more
        self.refused("nc_keys_der_read(")

    def test_a_number_or_pointer_without_a_meaning_stops_it(self):
        self.drop("keys", "raw_len")
        self.refused("size_t with unknown meaning")
        self.restore()
        del self.rules.STRUCT_POINTERS["nc_keys_private"]
        self.refused("has no entry in rules.STRUCT_POINTERS")
        self.restore()
        self.rules.STRUCT_POINTERS["nc_keys_private"]["ghost"] = ("cstr",)
        self.refused("unknown field")
        self.restore()
        self.rules.RULES.append(("hash", "digest", {"ghost": ("fix", 4)}))
        self.refused("rule for unknown parameter")

    def test_a_size_lookup_must_be_a_size_function_of_an_identifier(self):
        for bad in (("lookup", "nc_hash_init", "id"),               # does not return a size
                    ("lookup", "nc_hash_no_such_function", "id"),
                    ("lookup", "nc_hash_digest_len", "in"),         # the argument is a buffer
                    ("lookup", "nc_hash_digest_len", ("field", "id", "x")),
                    ("lookup", "nc_keys_alg_get", "id"),            # a table row needs a field
                    ("len", "out"), ("arg", "id"), ("bogus", 1), "NC_NO_SUCH_MACRO", True):
            with self.subTest(expr=bad):
                self.restore()
                self.drop("hash", "digest")
                self.rules.RULES.append(("hash", "digest", {"out": ("cap", bad)}))
                with self.assertRaises(self.gen.GenError):
                    self.gen.collect(self.cc, self.include)

    def test_integer_expressions_are_parsed_not_evaluated(self):
        for text, value in (("1 + 2 * 64", 129), ("0x0101", 257), ("(1+2)*3-4/2", 7), ("-1", -1)):
            self.assertEqual(self.gen.const_int(text), value)
        for text in ("1 <<", "a+1", "__import__('os')", "1 2", "(1", "1/0", "", "2**3"):
            with self.assertRaises(self.gen.GenError):
                self.gen.const_int(text)


class Threads(unittest.TestCase):
    def test_many_threads_many_schemes(self):
        from newciphers import aead, ascon, hash as nh, hpke
        from newciphers.keys import envelope as env
        from newciphers.x25519 import x25519_keypair, x25519_shared_secret
        from newciphers.hqc import hqc_1
        from newciphers.mldsa import mldsa_44
        from newciphers.mlkem import mlkem_768
        errors = []
        dpk, dsk = mldsa_44.keypair()
        suite = hpke.HpkeSuite(hpke.KEM_MLKEM768_X25519, hpke.KDF_HKDF_SHA256, hpke.AEAD_CHACHA20_POLY1305)
        rpk, rsk = hpke.hpke_generate_key_pair(suite.kem)
        start = threading.Barrier(8)

        def work(i):
            try:
                start.wait()
                with backend.use("native"):
                    for j in range(12):
                        pk, sk = mlkem_768.keypair()
                        ct, ss = mlkem_768.encaps(pk)
                        assert mlkem_768.decaps(ct, sk) == ss
                        msg = b"thread %d round %d" % (i, j)
                        sig = mldsa_44.sign(msg, dsk)
                        assert mldsa_44.verify(sig, msg, dpk)
                        assert not mldsa_44.verify(sig, msg + b"!", dpk)
                        hpk, hsk = hqc_1.keypair()
                        hct, hss = hqc_1.encaps(hpk)
                        assert hqc_1.decaps(hct, hsk) == hss
                        key, nonce = bytes([i]) * 16, bytes([j]) * 16
                        c = ascon.ascon_aead128_encrypt(msg, b"", nonce, key)
                        assert ascon.ascon_aead128_decrypt(c, b"", nonce, key) == msg
                        # the newer libraries: X25519, hashing with a context, AES-GCM, HPKE with
                        # a context per thread, a wrapped key
                        apk, ask = x25519_keypair()
                        bpk, bsk = x25519_keypair()
                        assert x25519_shared_secret(ask, bpk) == x25519_shared_secret(bsk, apk)
                        h = nh.Hash(nh.SHA3_256)
                        h.update(msg)
                        h.update(msg)
                        assert h.final() == nh.hash_sha3_256(msg + msg)
                        k32 = nh.hash_sha256(msg)
                        sealed = aead.aead_aes_gcm_seal(k32, nonce[:12], b"aad", msg)
                        assert aead.aead_aes_gcm_open(k32, nonce[:12], b"aad", sealed) == msg
                        enc, cs = hpke.hpke_setup_sender(suite, hpke.MODE_BASE, rpk, b"threads")
                        cr = hpke.hpke_setup_receiver(suite, hpke.MODE_BASE, enc, rsk, b"threads")
                        for n in range(3):
                            assert cr.open(b"", cs.seal(b"", msg + bytes([n]))) == msg + bytes([n])
                        assert cs.export(b"e", 32) == cr.export(b"e", 32)
                        box = env.wrap(env.WrapTo.recipient(rpk, suite), k32, key_id=msg)
                        assert env.unwrap(env.UnwrapWith(sk=rsk), box)[0] == k32
            except BaseException as e:  # noqa: BLE001
                errors.append(repr(e))

        threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_the_gil_is_released_during_a_native_call(self):
        from newciphers.slhdsa import sha2_128s
        pk, sk = sha2_128s.keypair()
        done = threading.Event()
        out = {}

        def long_call():
            try:
                with backend.use("native"):
                    out["sig"] = sha2_128s.sign(b"long running signature", sk)   # one single C call
            finally:
                done.set()

        t = threading.Thread(target=long_call)
        ticks = 0
        t.start()
        while not done.is_set():
            ticks += 1          # only possible if the signing thread does not hold the GIL
        t.join()
        self.assertTrue(sha2_128s.verify(out["sig"], b"long running signature", pk))
        self.assertGreater(ticks, 1000)


if __name__ == "__main__":
    unittest.main()
