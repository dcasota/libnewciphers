"""Backend selection, the binding layer and its failure modes (see ``newciphers.backend``).

Covers: explicit selection and inspection, hard errors when the native library is missing or
does not match (no fall-back to pure Python), the strict handling of pure-only operations, the RNG
hook through the native library, argument checking before the C boundary, mutable inputs, and a
multi-threaded smoke test.

Needs the native library (``native/build.py``); without it the module is skipped.
"""

import os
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

    def test_info_and_dispatch_are_inspectable(self):
        from newciphers.mlkem import mlkem_768
        i = backend.info()
        self.assertTrue(i["native_loaded"])
        self.assertTrue(os.path.isabs(i["library_path"]))
        self.assertEqual(i["library_api_hash"], i["package_api_hash"])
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


class Threads(unittest.TestCase):
    def test_many_threads_many_schemes(self):
        from newciphers import ascon
        from newciphers.hqc import hqc_1
        from newciphers.mldsa import mldsa_44
        from newciphers.mlkem import mlkem_768
        errors = []
        dpk, dsk = mldsa_44.keypair()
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
