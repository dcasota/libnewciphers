"""Tests of newciphers.common: AES, NIST CTR_DRBG, randombytes hook, ct_eq.

Run from src_python:   python -m unittest discover -s tests

Sources of the expected values:
- AES: FIPS 197 (appendices B and C) and NIST SP 800-38A (appendix F) example vectors.
- CTR_DRBG: the known-answer files in ../tests/kat (read at run time, never copied).
  NIST's PQCgenKAT seeds the DRBG with the bytes 00..2F and then draws, per vector,
  a 48-byte seed (and, for signatures, a message of 33*(count+1) bytes), so the
  "seed" and "msg" lines of the files are direct DRBG outputs. The DRBG is then
  re-seeded with each "seed"; the first bytes it returns are the secret seed the
  scheme draws in keypair(), which MAYO and HQC store at the start of "sk".
"""

import os
import re
import unittest

from newciphers import common
from newciphers.common import (
    NcError,
    NistCtrDrbg,
    aes,
    ct_eq,
    randombytes,
    set_randombytes_hook,
)

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat")
)

H = bytes.fromhex


def read_rsp(*parts):
    """Parse a NIST .rsp file into a list of {field: value-string} records."""
    path = os.path.join(KAT_DIR, *parts)
    records = []
    with open(path, "r", encoding="ascii") as f:
        for line in f:
            m = re.match(r"^(\w+) = (.*)$", line.strip())
            if not m:
                continue
            if m.group(1) == "count":
                records.append({})
            if records:
                records[-1][m.group(1)] = m.group(2)
    return records


class TestAes(unittest.TestCase):
    # (key, plaintext, ciphertext)
    FIPS197 = [
        # Appendix C.1, C.2, C.3
        ("000102030405060708090a0b0c0d0e0f",
         "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("000102030405060708090a0b0c0d0e0f1011121314151617",
         "00112233445566778899aabbccddeeff", "dda97ca4864cdfe06eaf70a0ec0d7191"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089"),
        # Appendix B
        ("2b7e151628aed2a6abf7158809cf4f3c",
         "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32"),
    ]

    # NIST SP 800-38A, F.1.1 / F.1.3 / F.1.5 (ECB), four blocks each
    SP800_38A_PT = (
        "6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710"
    )
    SP800_38A_ECB = [
        ("2b7e151628aed2a6abf7158809cf4f3c",
         "3ad77bb40d7a3660a89ecaf32466ef97" "f5d3d58503b9699de785895a96fdbaaf"
         "43b1cd7f598ece23881b00e3ed030688" "7b0c785e27e8ad3f8223207104725dd4"),
        ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
         "bd334f1d6e45f25ff712a214571fa5cc" "974104846d0ad3ad7734ecb3ecee4eef"
         "ef7afd2270e2e60adce0ba2face6444e" "9a4b41ba738d6c72fb16691603c18e0e"),
        ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
         "f3eed1bdb5d2a03c064b5a7e3db181f8" "591ccb10d410ed26dc5ba74a31362870"
         "b6ed21b99ca6f4f9f153e7b1beafed1d" "23304b7a39f9f3ff067d8d8f9e24ecc7"),
    ]
    # NIST SP 800-38A, F.5.1 / F.5.3 / F.5.5 (CTR), same plaintext
    SP800_38A_CTR_IV = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
    SP800_38A_CTR = [
        ("2b7e151628aed2a6abf7158809cf4f3c",
         "874d6191b620e3261bef6864990db6ce" "9806f66b7970fdff8617187bb9fffdff"
         "5ae4df3edbd5d35e5b4f09020db03eab" "1e031dda2fbe03d1792170a0f3009cee"),
        ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
         "1abc932417521ca24f2b0459fe7e6e0b" "090339ec0aa6faefd5ccc2c6f4ce8e94"
         "1e36b26bd1ebc670d1bd1d665620abf7" "4f78a7f6d29809585a97daec58c6b050"),
        ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
         "601ec313775789a5b7a7f504bbf3d228" "f443e3ca4d62b59aca84e990cacaf5c5"
         "2b0930daa23de94ce87017ba2d84988d" "dfc9c58db67aada613c2dd08457941a6"),
    ]

    def test_fips197_encrypt(self):
        for key, pt, ct in self.FIPS197:
            with self.subTest(keybits=4 * len(key)):
                self.assertEqual(aes.AES(H(key)).encrypt_block(H(pt)), H(ct))

    def test_fips197_decrypt(self):
        for key, pt, ct in self.FIPS197:
            with self.subTest(keybits=4 * len(key)):
                self.assertEqual(aes.AES(H(key)).decrypt_block(H(ct)), H(pt))

    def test_sp800_38a_ecb(self):
        pt = H(self.SP800_38A_PT)
        for key, ct in self.SP800_38A_ECB:
            with self.subTest(keybits=4 * len(key)):
                self.assertEqual(aes.ecb_encrypt(H(key), pt), H(ct))
                c = aes.AES(H(key))
                back = b"".join(c.decrypt_block(H(ct)[i:i + 16]) for i in range(0, 64, 16))
                self.assertEqual(back, pt)

    def test_sp800_38a_ctr(self):
        pt = H(self.SP800_38A_PT)
        iv = H(self.SP800_38A_CTR_IV)
        for key, ct in self.SP800_38A_CTR:
            with self.subTest(keybits=4 * len(key)):
                ks = aes.ctr_keystream(H(key), iv, len(pt))
                self.assertEqual(bytes(a ^ b for a, b in zip(pt, ks)), H(ct))

    def test_ctr_lengths_and_wrap(self):
        key = H("2b7e151628aed2a6abf7158809cf4f3c")
        iv = H(self.SP800_38A_CTR_IV)
        full = aes.ctr_keystream(key, iv, 64)
        for n in (0, 1, 15, 16, 17, 33, 63):
            self.assertEqual(aes.ctr_keystream(key, iv, n), full[:n])
        # the counter is one 128-bit big-endian integer: ff..ff wraps to 00..00
        c = aes.AES(key)
        ks = aes.ctr_keystream(key, b"\xff" * 16, 48)
        self.assertEqual(ks[:16], c.encrypt_block(b"\xff" * 16))
        self.assertEqual(ks[16:32], c.encrypt_block(bytes(16)))
        self.assertEqual(ks[32:], c.encrypt_block(bytes(15) + b"\x01"))
        # the carry crosses the low 32 bits
        ks = aes.ctr_keystream(key, bytes(12) + b"\xff" * 4, 32)
        self.assertEqual(ks[16:], c.encrypt_block(bytes(11) + b"\x01" + bytes(4)))

    def test_roundtrip_all_key_sizes(self):
        for klen in (16, 24, 32):
            key = bytes(range(100, 100 + klen))
            c = aes.AES(key)
            for i in range(50):
                block = bytes((i * 17 + j * 29 + klen) & 0xFF for j in range(16))
                self.assertEqual(c.decrypt_block(c.encrypt_block(block)), block)
                self.assertEqual(c.encrypt_block(c.decrypt_block(block)), block)

    def test_batch_path_matches_single_blocks(self):
        """ecb_encrypt / ctr_keystream / encrypt_blocks use a batched code path:
        it must agree with encrypt_block (itself checked against FIPS 197)."""
        for klen in (16, 24, 32):
            key = bytes((7 * i + klen) & 0xFF for i in range(klen))
            c = aes.AES(key)
            for nblocks in (1, 2, 3, 17, 2047, 2048, 2049, 5000):
                data = NistCtrDrbg(bytes(48)).random_bytes(16 * nblocks)
                ref = b"".join([c.encrypt_block(data[i:i + 16]) for i in range(0, len(data), 16)])
                with self.subTest(klen=klen, nblocks=nblocks):
                    self.assertEqual(c.encrypt_blocks(data), ref)
                    self.assertEqual(aes.ecb_encrypt(key, data), ref)
            iv = bytes(8) + b"\xff" * 7 + b"\xfe"  # the carry crosses 64 bits
            ks = aes.ctr_keystream(key, iv, 16 * 2100 + 5)
            for i in (0, 1, 2, 3, 2047, 2048, 2100):
                block = ((int.from_bytes(iv, "big") + i) % (1 << 128)).to_bytes(16, "big")
                self.assertEqual(ks[16 * i:16 * i + 16], c.encrypt_block(block)[:len(ks) - 16 * i])

    def test_monte_carlo_all_key_sizes(self):
        """2000 chained encryptions and decryptions per key size with a fresh key in every
        step: 6000 different key schedules. The expected final blocks come from an
        independent implementation (OpenSSL through the ``cryptography`` package); the Rust
        port checks the same values."""
        expected = {
            16: ("325a61c5acca7fc5b687477b0ce91422", "52d6bfa1891e81f5cff3841cdd612496"),
            24: ("eb54756cba98c2c6d571a486af5329ec", "96ced9ee777289eab5728541865e8572"),
            32: ("a9243d8f3bed8b797cf6ce0c9034c55d", "949140b30acdf36762318ab8194694f9"),
        }
        for klen, (enc, dec) in expected.items():
            key = bytes((i * 11 + klen) & 0xFF for i in range(klen))
            e = d = bytes(range(16))
            for _ in range(2000):
                c = aes.AES(key)
                e = c.encrypt_block(e)
                d = c.decrypt_block(d)
                key = bytes(k ^ e[i % 16] ^ d[(i + 5) % 16] for i, k in enumerate(key))
            with self.subTest(keybits=8 * klen):
                self.assertEqual(e, H(enc))
                self.assertEqual(d, H(dec))

    def test_sbox(self):
        self.assertEqual(len(aes.SBOX), 256)
        self.assertEqual(sorted(aes.SBOX), list(range(256)))
        # FIPS 197, figure 7: S(00) = 63, S(53) = ed
        self.assertEqual(aes.SBOX[0x00], 0x63)
        self.assertEqual(aes.SBOX[0x53], 0xED)
        for x in range(256):
            self.assertEqual(aes.INV_SBOX[aes.SBOX[x]], x)

    def test_input_types(self):
        key = bytearray(range(16))
        c = aes.AES(key)
        out = c.encrypt_block(bytearray(16))
        self.assertIsInstance(out, bytes)
        self.assertEqual(out, aes.AES(bytes(key)).encrypt_block(bytes(16)))
        self.assertIsInstance(aes.ctr_keystream(key, bytes(16), 5), bytes)
        self.assertIsInstance(aes.ecb_encrypt(key, bytes(32)), bytes)
        self.assertEqual(aes.ecb_encrypt(key, b""), b"")

    def test_bad_lengths(self):
        for klen in (0, 15, 17, 31, 33):
            with self.assertRaises(NcError):
                aes.AES(bytes(klen))
        c = aes.AES(bytes(16))
        for blen in (0, 15, 17, 32):
            with self.assertRaises(NcError):
                c.encrypt_block(bytes(blen))
            with self.assertRaises(NcError):
                c.decrypt_block(bytes(blen))
        with self.assertRaises(NcError):
            aes.ecb_encrypt(bytes(16), bytes(17))
        with self.assertRaises(NcError):
            aes.ctr_keystream(bytes(16), bytes(15), 16)
        with self.assertRaises(NcError):
            aes.ctr_keystream(bytes(16), bytes(16), -1)
        with self.assertRaises(NcError):
            aes.ctr_keystream(bytes(15), bytes(16), 16)


class TestNistCtrDrbg(unittest.TestCase):
    ENTROPY = bytes(range(48))  # PQCgenKAT: entropy_input[i] = i

    def test_kem_seeds_hqc(self):
        """KEM KAT files: the seeds are consecutive 48-byte outputs."""
        for name in ("PQCkemKAT_32_hqc-1.rsp", "PQCkemKAT_32_hqc-3.rsp", "PQCkemKAT_32_hqc-5.rsp"):
            recs = read_rsp("hqc", name)
            self.assertGreaterEqual(len(recs), 2, name)
            drbg = NistCtrDrbg(self.ENTROPY)
            for i, rec in enumerate(recs):
                self.assertEqual(int(rec["count"]), i)
                self.assertEqual(drbg.random_bytes(48), H(rec["seed"]), "%s count %d" % (name, i))

    def test_sign_seeds_and_messages_mayo(self):
        """Signature KAT files: seed (48 bytes), then msg (mlen bytes), per vector."""
        for name in ("PQCsignKAT_24_MAYO_1.rsp", "PQCsignKAT_24_MAYO_2.rsp",
                     "PQCsignKAT_32_MAYO_3.rsp", "PQCsignKAT_40_MAYO_5.rsp"):
            recs = read_rsp("mayo", name)
            self.assertGreaterEqual(len(recs), 2, name)
            drbg = NistCtrDrbg(self.ENTROPY)
            for i, rec in enumerate(recs):
                self.assertEqual(int(rec["count"]), i)
                self.assertEqual(drbg.random_bytes(48), H(rec["seed"]), "%s count %d" % (name, i))
                mlen = int(rec["mlen"])
                self.assertEqual(mlen, 33 * (i + 1))
                self.assertEqual(drbg.random_bytes(mlen), H(rec["msg"]), "%s count %d" % (name, i))

    def test_first_output_after_reseed(self):
        """DRBG(seed) yields the secret seed that keypair() draws first (stored in sk)."""
        checked = 0
        for parts, nbytes in (
            (("mayo", "PQCsignKAT_24_MAYO_1.rsp"), 24),   # MAYO sk = 24-byte seed
            (("mayo", "PQCsignKAT_24_MAYO_2.rsp"), 24),
            (("mayo", "PQCsignKAT_32_MAYO_3.rsp"), 32),
            (("mayo", "PQCsignKAT_40_MAYO_5.rsp"), 40),
        ):
            for rec in read_rsp(*parts):
                sk = H(rec["sk"])
                self.assertEqual(len(sk), nbytes)
                self.assertEqual(NistCtrDrbg(H(rec["seed"])).random_bytes(nbytes), sk)
                checked += 1
        self.assertGreaterEqual(checked, 8)

    def test_chunking_matches_rng_c(self):
        """Each call ends with a state update, so split calls differ from one long call
        (as in rng.c); a zero-length call still advances the state."""
        a = NistCtrDrbg(self.ENTROPY)
        b = NistCtrDrbg(self.ENTROPY)
        one = a.random_bytes(32)
        two = b.random_bytes(16) + b.random_bytes(16)
        self.assertEqual(one[:16], two[:16])
        self.assertNotEqual(one[16:], two[16:])
        c = NistCtrDrbg(self.ENTROPY)
        d = NistCtrDrbg(self.ENTROPY)
        self.assertEqual(c.random_bytes(0), b"")
        self.assertNotEqual(c.random_bytes(16), d.random_bytes(16))

    def test_deterministic_and_types(self):
        x = NistCtrDrbg(bytearray(self.ENTROPY)).random_bytes(100)
        y = NistCtrDrbg(self.ENTROPY).random_bytes(100)
        self.assertIsInstance(x, bytes)
        self.assertEqual(len(x), 100)
        self.assertEqual(x, y)

    def test_bad_arguments(self):
        for n in (0, 32, 47, 49):
            with self.assertRaises(NcError):
                NistCtrDrbg(bytes(n))
        with self.assertRaises(NcError):
            NistCtrDrbg(self.ENTROPY).random_bytes(-1)


class TestRandombytes(unittest.TestCase):
    def tearDown(self):
        set_randombytes_hook(None)

    def test_system_rng(self):
        self.assertEqual(randombytes(0), b"")
        for n in (1, 16, 33, 1000):
            out = randombytes(n)
            self.assertIsInstance(out, bytes)
            self.assertEqual(len(out), n)
        self.assertNotEqual(randombytes(32), randombytes(32))

    def test_hook_is_used_and_removed(self):
        calls = []

        def hook(n):
            calls.append(n)
            return b"\xa5" * n

        set_randombytes_hook(hook)
        self.assertEqual(randombytes(5), b"\xa5" * 5)
        self.assertEqual(randombytes(0), b"")
        self.assertEqual(calls, [5, 0])
        set_randombytes_hook(None)
        self.assertEqual(len(randombytes(64)), 64)
        self.assertNotEqual(randombytes(64), b"\xa5" * 64)
        self.assertEqual(calls, [5, 0])

    def test_hook_with_drbg(self):
        """The way scheme KAT tests use it."""
        seed = H(read_rsp("hqc", "PQCkemKAT_32_hqc-1.rsp")[0]["seed"])
        set_randombytes_hook(NistCtrDrbg(seed).random_bytes)
        got = randombytes(24) + randombytes(7)
        ref = NistCtrDrbg(seed)
        self.assertEqual(got, ref.random_bytes(24) + ref.random_bytes(7))

    def test_hook_result_is_checked(self):
        set_randombytes_hook(lambda n: b"\x00" * (n + 1))
        with self.assertRaises(NcError):
            randombytes(4)
        set_randombytes_hook(lambda n: "x" * n)
        with self.assertRaises(NcError):
            randombytes(4)
        set_randombytes_hook(lambda n: bytearray(n))
        self.assertIsInstance(randombytes(4), bytes)

    def test_hook_errors_propagate(self):
        """A failing RNG must make the caller fail; nothing falls back to the system RNG."""
        class DeviceError(Exception):
            pass

        def broken(n):
            raise DeviceError("no entropy")

        set_randombytes_hook(broken)
        with self.assertRaises(DeviceError):
            randombytes(8)
        set_randombytes_hook(lambda n: None)
        with self.assertRaises(NcError):
            randombytes(8)
        set_randombytes_hook(lambda n: b"")
        with self.assertRaises(NcError):
            randombytes(8)

    def test_hook_swapped_while_threads_draw(self):
        """Installing and removing the hook while other threads call randombytes never
        makes a call fail (the hook is read once per call)."""
        import threading

        stop = threading.Event()
        errors = []

        def worker():
            try:
                while not stop.is_set():
                    out = randombytes(16)
                    if len(out) != 16:
                        errors.append("short output")
            except Exception as exc:  # pragma: no cover - only on a defect
                errors.append(repr(exc))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for i in range(20000):
            set_randombytes_hook((lambda n: b"Z" * n) if i % 2 else None)
        stop.set()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_bad_arguments(self):
        with self.assertRaises(NcError):
            randombytes(-1)
        with self.assertRaises(NcError):
            randombytes(1.5)
        with self.assertRaises(NcError):
            set_randombytes_hook(42)


class TestMisc(unittest.TestCase):
    def test_ct_eq(self):
        self.assertTrue(ct_eq(b"", b""))
        self.assertTrue(ct_eq(b"abc", b"abc"))
        self.assertTrue(ct_eq(bytearray(b"abc"), b"abc"))
        self.assertFalse(ct_eq(b"abc", b"abd"))
        self.assertFalse(ct_eq(b"abc", b"abcd"))
        self.assertIs(ct_eq(b"a", b"a"), True)

    def test_ncerror(self):
        self.assertTrue(issubclass(NcError, Exception))
        with self.assertRaises(NcError):
            raise NcError("x")

    def test_public_names(self):
        for name in ("randombytes", "set_randombytes_hook", "NistCtrDrbg", "aes", "ct_eq", "NcError"):
            self.assertTrue(hasattr(common, name), name)
        for name in ("AES", "ctr_keystream", "ecb_encrypt"):
            self.assertTrue(hasattr(aes, name), name)


if __name__ == "__main__":
    unittest.main()
