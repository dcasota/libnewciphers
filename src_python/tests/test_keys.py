"""Tests of newciphers.keys (counterpart of ../tests/test_keys.c).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_keys

Vectors in ../tests/kat/keys/ (see the README there): the example keys of RFC 9935, RFC 9881,
RFC 9909 and RFC 8410, interoperability samples written by OpenSSL 3.5, and self-made malformed
inputs. The manifests rfc.txt, openssl.txt and negative.txt say what each file is and what must
happen. Every private key of ML-KEM, ML-DSA and SLH-DSA is also run through the import check
of its scheme. Plus unit tests of the DER and PEM code, round trips for every algorithm and a
mutation fuzzer (fewer iterations than the C test; NC_FULL_KAT=1 runs the same number).
"""

import base64
import os
import random
import unittest

from newciphers import keys
from newciphers.common import NcError, set_randombytes_hook
from newciphers.keys import Alg, KeysError, PrivateKey, check, der, pem

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "keys")
)
FULL = os.environ.get("NC_FULL_KAT") == "1"


def kat(name):
    with open(os.path.join(KAT_DIR, *name.split("/")), "rb") as f:
        return f.read()


def manifest(name):
    out = []
    for line in kat(name).decode("ascii").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split()
        out.append(dict(file=f[0], kind=f[1], alg=f[2], form=f[3], expect=f[4], pair=f[5]))
    return out


def fill(n, seed):
    return bytes((seed + i * 131 + (i >> 8) * 7) & 0xFF for i in range(n))


IMPORT = {1: check.mlkem_import, 2: check.mldsa_import, 3: check.slhdsa_import}


class AlgTable(unittest.TestCase):
    def test_table(self):
        self.assertEqual(len(keys.ALGS), 123)
        n_oid = 0
        prev = 0
        names = set()
        for a in keys.ALGS:
            self.assertIs(keys.alg_info(a.alg), a)
            self.assertIs(keys.alg_info(int(a.alg)), a)
            self.assertEqual(keys.alg_from_name(a.name), a.alg)
            self.assertTrue(a.pk_len > 0 and a.sk_len > 0)
            self.assertLess(prev, int(a.alg))
            prev = int(a.alg)
            self.assertNotIn(a.name, names)
            names.add(a.name)
            if a.oid is not None:
                n_oid += 1
                self.assertTrue(a.std_name and a.oid_text and a.sk_format != keys.SKFMT_NONE)
                der.check_oid(a.oid)
                self.assertEqual(keys.alg_from_oid(a.oid), a.alg)
                self.assertEqual(keys.alg_from_name(a.std_name), a.alg)
            else:  # no standard encoding: nothing may be invented
                self.assertTrue(a.std_name is None and a.oid_text is None)
                self.assertTrue(a.sk_format == keys.SKFMT_NONE and a.seed_len == 0)
                with self.assertRaises(KeysError) as cm:
                    keys.spki_encode(a.alg, bytes(a.pk_len))
                self.assertEqual(cm.exception.code, "unsupported")
        self.assertEqual(n_oid, 20)  # 3 ML-KEM + 3 ML-DSA + 12 SLH-DSA + X25519 + Ed25519

    def test_known_values(self):
        # typed in from the RFC texts, independent of the generated table
        self.assertEqual(keys.alg_from_oid(bytes.fromhex("608648016503040402")), Alg.MLKEM_768)
        self.assertEqual(keys.alg_from_oid(bytes.fromhex("608648016503040313")), Alg.MLDSA_87)
        self.assertEqual(keys.alg_from_oid(bytes.fromhex("60864801650304031f")), Alg.SLHDSA_SHAKE_256F)
        self.assertEqual(keys.alg_from_oid(bytes.fromhex("2b656e")), Alg.X25519)
        self.assertEqual(keys.alg_from_oid(bytes.fromhex("2b6570")), Alg.ED25519)
        self.assertIsNone(keys.alg_from_oid(b""))
        self.assertIsNone(keys.alg_from_oid(b"\x2b\x65"))
        a = keys.alg_info(Alg.MLKEM_768)
        self.assertEqual((a.pk_len, a.sk_len, a.seed_len, a.kind, a.oid_text, a.std_name),
                         (1184, 2400, 64, keys.KEM, "2.16.840.1.101.3.4.4.2", "ML-KEM-768"))
        a = keys.alg_info(Alg.MLDSA_44)
        self.assertEqual((a.pk_len, a.sk_len, a.seed_len, a.oid_text), (1312, 2560, 32, "2.16.840.1.101.3.4.3.17"))
        a = keys.alg_info(Alg.SLHDSA_SHA2_128S)
        self.assertEqual((a.pk_len, a.sk_len, a.seed_len, a.oid_text), (32, 64, 0, "2.16.840.1.101.3.4.3.20"))
        a = keys.alg_info(Alg.X25519)
        self.assertEqual((a.pk_len, a.sk_len, a.kind, a.oid_text), (32, 32, keys.DH, "1.3.101.110"))
        a = keys.alg_info(Alg.ED25519)
        self.assertEqual((a.pk_len, a.sk_len, a.seed_len, a.kind, a.oid_text, a.std_name),
                         (32, 32, 0, keys.SIG, "1.3.101.112", "Ed25519"))
        self.assertEqual(Alg.ED25519, 0x0501)
        self.assertEqual((keys.alg_from_name("ed25519"), keys.alg_from_name("Ed25519")), (Alg.ED25519, Alg.ED25519))
        self.assertEqual((Alg.MLKEM_512, Alg.MLDSA_44, Alg.SLHDSA_SHA2_128S, Alg.X25519, Alg.HQC_1),
                         (0x0101, 0x0201, 0x0301, 0x0401, 0x1001))
        self.assertEqual(keys.alg_from_name("SLH-DSA-SHAKE-192f"), Alg.SLHDSA_SHAKE_192F)
        self.assertIsNone(keys.alg_from_name("ml-kem-768"))
        self.assertIsNone(keys.alg_info(0))
        self.assertIsNone(keys.alg_info(0x7777))


class Der(unittest.TestCase):
    def bad(self, fn, *args):
        with self.assertRaises(KeysError) as cm:
            fn(*args)
        self.assertEqual(cm.exception.code, "format")

    def test_lengths(self):
        for n, hdr in ((0, "0400"), (1, "0401"), (127, "047f"), (128, "048180"), (255, "0481ff"),
                       (256, "04820100"), (65535, "0482ffff"), (65536, "0483010000"),
                       (0xFFFFFF, "0483ffffff"), (0x1000000, "048401000000")):
            h = der.header(der.OCTET_STRING, n)
            self.assertEqual(h.hex(), hdr)
            if n == 0:
                self.assertEqual(der.Reader(h).read(), (4, b""))
            else:
                self.bad(der.Reader(h).read)
        with self.assertRaises(KeysError):
            der.header(0x1F, 0)
        with self.assertRaises(KeysError):
            der.header(4, 1 << 32)

    def test_reader(self):
        r = der.Reader(bytes.fromhex("0201050500"))
        self.bad(r.expect, der.NULL)
        self.assertEqual(r.pos, 0)
        self.assertEqual(r.expect(der.INTEGER), b"\x05")
        self.assertEqual(r.read(), (der.NULL, b""))
        self.assertTrue(r.at_end())
        self.bad(r.read)
        self.bad(der.Reader(b"\x02").read)

    def test_primitives(self):
        self.assertEqual([der.get_uint(bytes.fromhex(x)) for x in ("00", "7f", "0080", "7fffffff")],
                         [0, 127, 128, 0x7FFFFFFF])
        for x in ("007f", "80", "0100000000", ""):
            self.bad(der.get_uint, bytes.fromhex(x))
        der.check_oid(bytes.fromhex("2b656e"))
        der.check_oid(bytes.fromhex("2a864886f70d"))
        for x in ("2b8001", "2b86", ""):
            self.bad(der.check_oid, bytes.fromhex(x))
        self.assertEqual(der.get_bits(b"\x00"), (b"", 0))
        self.assertEqual(der.get_bits(b"\x00\xff"), (b"\xff", 0))
        self.assertEqual(der.get_bits(b"\x03\xf8"), (b"\xf8", 3))
        for x in ("03fc", "0800", "01", ""):
            self.bad(der.get_bits, bytes.fromhex(x))

    def test_tree(self):
        for x in ("300b0201050101ff31030c0141", "", "a3020500", "8702ffff"):
            der.check_tree(bytes.fromhex(x))
        for x in ("1000", "2203020100", "010101", "0000", "050100", "300304020000", "2403040100"):
            self.bad(der.check_tree, bytes.fromhex(x))
        for d in range(1, 31):
            deep = b"".join(bytes([0x30, 2 * (d - 1 - i)]) for i in range(d))
            if d <= der.MAX_DEPTH:
                der.check_tree(deep)
            else:
                self.bad(der.check_tree, deep)


class Pem(unittest.TestCase):
    def test_rfc4648(self):
        for plain, b64 in ((b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"), (b"foob", "Zm9vYg=="),
                           (b"fooba", "Zm9vYmE="), (b"foobar", "Zm9vYmFy")):
            text = pem.encode("X", plain)
            self.assertEqual(text, ("-----BEGIN X-----\n%s\n-----END X-----\n" % b64).encode())
            self.assertEqual(pem.decode("X", text), plain)
            self.assertEqual(pem.decode("X", text.decode()), plain)

    def test_all_lengths(self):
        for n in range(1, 401):
            data = bytes((i * 37 + n * 11 + (i >> 3)) & 0xFF for i in range(n))
            text = pem.encode(pem.PRIVATE, data)
            lines = text.split(b"\n")
            self.assertEqual((lines[0], lines[-2], lines[-1]),
                             (b"-----BEGIN PRIVATE KEY-----", b"-----END PRIVATE KEY-----", b""))
            self.assertTrue(all(len(l) == 64 for l in lines[1:-3]) and 0 < len(lines[-3]) <= 64)
            self.assertEqual(pem.decode(pem.PRIVATE, text), data)
            for bad in (text[:-2], text.replace(b"PRIVATE", b"PUBLIC")):
                with self.assertRaises(KeysError):
                    pem.decode(pem.PRIVATE, bad)

    def test_alphabet(self):
        table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        accepted = 0
        for c in range(256):
            if c == 0x3D:
                continue  # "AAA=" is valid: padding
            text = b"-----BEGIN X-----\nAAA" + bytes([c]) + b"\n-----END X-----\n"
            try:
                out = pem.decode("X", text)
            except KeysError as e:
                self.assertEqual(e.code, "format")
                continue
            accepted += 1
            self.assertEqual(out, bytes([0, 0, table.index(c)]))
        self.assertEqual(accepted, 64)

    def test_arguments(self):
        for bad in ("", "A-", " A", "A  B", "A\nB", "A" * 65, None, b"X"):
            with self.assertRaises(KeysError):
                pem.encode(bad, b"\x01")
            with self.assertRaises(KeysError):
                pem.decode(bad, b"x")
        pem.encode("A-B C", b"\x01")
        with self.assertRaises(KeysError):
            pem.encode("X", b"")
        with self.assertRaises(KeysError):
            pem.decode("X", b"")
        with self.assertRaises(KeysError):
            pem.decode("X", "-----BEGIN X-----\n\u00e4AAA\n-----END X-----\n")


class Vectors(unittest.TestCase):
    def run_vector(self, v):
        f = v["file"]
        text = kat(f)
        is_pub = v["kind"] == "pub"
        label = pem.PUBLIC if is_pub else pem.PRIVATE
        decode = keys.spki_decode if is_pub else keys.pkcs8_decode
        if v["expect"] == "pem":
            with self.assertRaises(KeysError, msg=f) as cm:
                pem.decode(label, text)
            self.assertEqual(cm.exception.code, "format", f)
            return 0
        data = pem.decode(label, text)
        if v["expect"] in ("format", "length", "unsupported"):
            with self.assertRaises(KeysError, msg=f) as cm:
                decode(data)
            self.assertEqual(cm.exception.code, v["expect"], f)
            if v["expect"] == "unsupported":  # the structure itself is fine
                if is_pub:
                    self.assertTrue(len(keys.spki_parse(data).key) > 0, f)
                else:
                    self.assertTrue(len(keys.pkcs8_parse(data).private_key) > 0, f)
            return 0
        want = keys.alg_from_name(v["alg"])
        self.assertIsNotNone(want, f)
        if not f.startswith(("rfc8410/", "variant/", "negative/")):
            self.assertEqual(pem.encode(label, data), text.replace(b"\r", b""), f)  # our PEM is the file
        if is_pub:
            alg, pk = keys.spki_decode(data)
            self.assertEqual((alg, len(pk)), (want, keys.alg_info(want).pk_len), f)
            self.assertEqual(keys.spki_encode(alg, pk), data, f)
            return 0
        k = keys.pkcs8_decode(data)
        self.assertEqual((k.alg, k.form), (want, v["form"]), f)
        if v["expect"] == "attrs":  # a key with attributes: decoded, but never written again with them
            self.assertTrue(k.has_attributes and k.public is not None and k.key is not None, f)
            with self.assertRaises(KeysError, msg=f) as cm:
                keys.pkcs8_encode(k)
            self.assertEqual(cm.exception.code, "arg", f)
            enc = keys.pkcs8_encode(k._replace(has_attributes=False))
            self.assertLess(len(enc), len(data), f)
            self.assertEqual(keys.pkcs8_decode(enc), k._replace(has_attributes=False), f)
            if v["pair"] != "-":  # the publicKey field is the key of the paired file
                self.assertEqual(keys.spki_decode(pem.decode(pem.PUBLIC, kat(v["pair"]))), (k.alg, k.public), f)
            return 0
        self.assertEqual(keys.pkcs8_encode(k), data, f)
        fn = IMPORT.get(int(k.alg) >> 8)
        if fn is None:
            return 0
        if v["expect"] == "mismatch":
            with self.assertRaises(KeysError, msg=f) as cm:
                fn(k)
            self.assertEqual(cm.exception.code, "mismatch", f)
            return 1
        pk, sk = fn(k)
        if k.key is not None:
            self.assertEqual(sk, k.key, f)
        if v["pair"] != "-":
            palg, ppk = keys.spki_decode(pem.decode(pem.PUBLIC, kat(v["pair"])))
            self.assertEqual(palg, k.alg, f)
            self.assertEqual(pk, ppk, f)  # the derived public key is the one of the paired file
            fn(k._replace(public=ppk))
            with self.assertRaises(KeysError, msg=f) as cm:
                fn(k._replace(public=ppk[:-1] + bytes([ppk[-1] ^ 1])))
            self.assertEqual(cm.exception.code, "mismatch", f)
        return 1

    def test_rfc8410_ed25519_values(self):
        """RFC 8410 section 10: the Ed25519 example keys, with the values typed in from the RFC
        text. That the public key belongs to the private key is checked where the arithmetic is
        (tests/test_ed25519.py); this layer does none."""
        seed = bytes.fromhex("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842")
        public = bytes.fromhex("19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1")
        der = pem.decode(pem.PUBLIC, kat("rfc8410/ed25519_pub.pem"))
        self.assertEqual(keys.spki_decode(der), (Alg.ED25519, public))
        self.assertEqual(len(der), 44)
        for i, f in enumerate(("rfc8410/ed25519_priv.pem", "rfc8410/ed25519_priv_attr_pub.pem")):
            k = keys.pkcs8_decode(pem.decode(pem.PRIVATE, kat(f)))
            self.assertEqual((k.alg, k.form, k.seed, k.key), (Alg.ED25519, "raw", None, seed), f)
            self.assertEqual((k.has_attributes, k.public), (i == 1, public if i == 1 else None), f)
        # our own encoding of the RFC key is the first example, octet for octet and as PEM text
        enc = keys.pkcs8_encode(keys.PrivateKey(Alg.ED25519, "raw", key=seed))
        self.assertEqual(len(enc), 48)
        self.assertEqual(pem.encode(pem.PRIVATE, enc), kat("rfc8410/ed25519_priv.pem"))

    def test_manifests(self):
        n = n_import = 0
        for m in ("rfc.txt", "openssl.txt", "negative.txt"):
            vs = manifest(m)
            self.assertGreaterEqual(len(vs), 30, m)
            for v in vs:
                with self.subTest(file=v["file"]):
                    n_import += self.run_vector(v)
                n += 1
        self.assertEqual((n, n_import), (174, 57))


class RoundTrips(unittest.TestCase):
    def test_all_algorithms(self):
        for a in keys.ALGS:
            pub, key, seed = fill(a.pk_len, 1), fill(a.sk_len, 2), fill(a.seed_len, 3)
            if a.oid is None:
                with self.assertRaises(KeysError) as cm:
                    keys.pkcs8_encode(PrivateKey(a.alg, keys.RAW, key=key))
                self.assertEqual(cm.exception.code, "unsupported")
                continue
            data = keys.spki_encode(a.alg, pub)
            self.assertEqual(keys.spki_decode(data), (a.alg, pub))
            with self.assertRaises(KeysError) as cm:
                keys.spki_encode(a.alg, pub[1:])
            self.assertEqual(cm.exception.code, "length")
            self.assertEqual(pem.decode(pem.PUBLIC, pem.encode(pem.PUBLIC, data)), data)
            for form in (keys.SEED, keys.EXPANDED, keys.BOTH, keys.RAW):
                valid = (a.sk_format == keys.SKFMT_SEED_CHOICE) != (form == keys.RAW)
                for with_pub in (False, True):
                    k = PrivateKey(a.alg, form, seed if form in (keys.SEED, keys.BOTH) else None,
                                   key if form != keys.SEED else None, pub if with_pub else None)
                    if not valid:
                        with self.assertRaises(KeysError):
                            keys.pkcs8_encode(k)
                        continue
                    data = keys.pkcs8_encode(k)
                    der.check_tree(data)
                    self.assertEqual(data[data.index(b"\x02\x01") + 2], 1 if with_pub else 0)
                    d = keys.pkcs8_decode(data)
                    self.assertEqual(tuple(d), tuple(k))
                    self.assertEqual(keys.pkcs8_encode(d), data)
                    self.assertEqual(pem.decode(pem.PRIVATE, pem.encode(pem.PRIVATE, data)), data)
                    for field in ("seed", "key", "public"):
                        if getattr(k, field) is not None:
                            with self.assertRaises(KeysError) as cm:
                                keys.pkcs8_encode(k._replace(**{field: getattr(k, field)[1:]}))
                            self.assertEqual(cm.exception.code, "length")
                    with self.assertRaises(KeysError) as cm:
                        keys.pkcs8_encode(k._replace(has_attributes=True))
                    self.assertEqual(cm.exception.code, "arg")
                    wrong = k._replace(key=key) if form == keys.SEED else k._replace(
                        seed=None if form == keys.BOTH else seed)
                    with self.assertRaises(KeysError) as cm:
                        keys.pkcs8_encode(wrong)
                    self.assertEqual(cm.exception.code, "arg")

    def test_arguments(self):
        for fn in (keys.pkcs8_decode, keys.spki_decode, keys.pkcs8_parse, keys.spki_parse, keys.raw_decode):
            with self.assertRaises(KeysError):
                fn(b"")
            with self.assertRaises(KeysError):
                fn(None)
            with self.assertRaises(KeysError):
                fn("text")
        with self.assertRaises(KeysError):
            keys.pkcs8_encode(None)
        with self.assertRaises(KeysError):
            keys.spki_encode(0x0199, bytes(32))
        with self.assertRaises(KeysError):
            keys.spki_encode(Alg.X25519, "x" * 32)
        self.assertIsInstance(KeysError("format"), NcError)
        self.assertNotIn("0102", repr(PrivateKey(Alg.X25519, keys.RAW, key=bytes.fromhex("0102") * 16)))

    def test_raw_container(self):
        for i, a in enumerate(keys.ALGS):
            for is_private, n in ((False, a.pk_len), (True, a.sk_len), (True, a.seed_len)):
                if n == 0 or (n > 100000 and not FULL and i % 7):
                    continue
                key = fill(n, i)
                out = keys.raw_encode(a.alg, is_private, key)
                self.assertEqual(len(out), n + keys.RAW_HEADERBYTES)
                self.assertEqual(out[:6], b"NCRK\x01" + (b"\x02" if is_private else b"\x01"))
                self.assertEqual(keys.raw_decode(out), (a.alg, is_private, key))
                for bad, code in ((out[:-1], "format"), (out[:4] + b"\x02" + out[5:], "format"),
                                  (out[:5] + b"\x03" + out[6:], "format"), (out[:6] + b"\x7f" + out[7:], "unsupported")):
                    with self.assertRaises(KeysError) as cm:
                        keys.raw_decode(bad)
                    self.assertEqual(cm.exception.code, code)
                with self.assertRaises(KeysError) as cm:
                    keys.raw_encode(a.alg, is_private, key[1:])
                self.assertEqual(cm.exception.code, "length")
        for data, code in ((b"NCRK\x01\x01\x04\x01\x00\x00\x00\x03\x01\x02\x03", "length"),
                           (b"NCRK\x01\x01\x04\x01\x00\x00\x00\x02\x01\x02\x03", "format"),
                           (b"NCRK\x01\x01\x04\x01\x00\x00\x00", "format")):
            with self.assertRaises(KeysError) as cm:
                keys.raw_decode(data)
            self.assertEqual(cm.exception.code, code)
        raw = keys.raw_encode(Alg.HQC_1, True, fill(32, 9))
        text = pem.encode(pem.RAW_PRIVATE, raw)
        self.assertTrue(text.startswith(b"-----BEGIN NEWCIPHERS RAW PRIVATE KEY-----\n"))
        self.assertEqual(pem.decode(pem.RAW_PRIVATE, text), raw)
        with self.assertRaises(KeysError):
            pem.decode(pem.PRIVATE, text)


class Fuzz(unittest.TestCase):
    """Nothing but KeysError may come out of a decoder, and whatever is accepted must be
    canonical: encoding the decoded key again gives the input back."""

    SEEDS = (("rfc9935/mlkem_512_seed.pem", pem.PRIVATE), ("rfc9935/mlkem_512_both.pem", pem.PRIVATE),
             ("rfc9935/mlkem_512_expanded.pem", pem.PRIVATE), ("rfc9881/mldsa_44_seed.pem", pem.PRIVATE),
             ("rfc9909/slhdsa_sha2_128s_priv.pem", pem.PRIVATE), ("rfc8410/ed25519_priv_attr_pub.pem", pem.PRIVATE),
             ("rfc9909/slhdsa_sha2_128s_pub.pem", pem.PUBLIC), ("rfc9935/mlkem_512_pub.pem", pem.PUBLIC),
             ("rfc8410/x25519_pub_from_cert.pem", pem.PUBLIC), ("negative/p8_public_short.pem", pem.PRIVATE))
    VALS = (0x00, 0x01, 0x7F, 0x80, 0x81, 0x82, 0x84, 0xFF, 0x30, 0x04, 0xA0, 0x1F)

    def one(self, p):
        self.n += 1
        for fn in (der.check_tree, keys.pkcs8_parse, keys.spki_parse, keys.raw_decode):
            try:
                fn(p)
            except KeysError:
                pass
        try:
            k = keys.pkcs8_decode(p)
        except KeysError:
            pass
        else:
            self.ok += 1
            if not k.has_attributes:
                self.assertEqual(keys.pkcs8_encode(k), p)
        try:
            alg, pk = keys.spki_decode(p)
        except KeysError:
            pass
        else:
            self.ok += 1
            self.assertEqual(keys.spki_encode(alg, pk), p)

    def one_pem(self, t, label):
        self.n += 1
        try:
            out = pem.decode(label, t)
        except KeysError:
            return
        self.ok += 1
        self.assertEqual(pem.decode(label, pem.encode(label, out)), out)
        self.one(out)

    def test_mutations(self):
        self.n = self.ok = 0
        rng = random.Random(20261219)
        rounds = 6000 if FULL else 1200
        for name, label in self.SEEDS:
            text = kat(name)
            data = pem.decode(label, text)
            dlen = len(data)
            lim = min(dlen, 300)
            for i in range(dlen):  # every truncation in the structured parts
                if i < 300 or dlen - i < 40 or i % 97 == 0:
                    self.one(data[:i])
            for i in range(1, 5):
                self.one(data + bytes([i * 0x55 & 0xFF]) * i)
            for i in range(dlen):  # every structural octet with a set of values
                if lim <= i < dlen - 40:
                    continue
                for v in self.VALS + (data[i] ^ 1, data[i] ^ 0x20):
                    self.one(data[:i] + bytes([v]) + data[i + 1:])
            for _ in range(rounds):  # random multi-octet mutations, insertions, deletions
                d = bytearray(data)
                for _ in range(rng.randint(1, 3)):
                    if len(d) < 2:
                        break
                    pos = rng.randrange(min(lim, 48) if rng.randrange(4) else len(d)) % len(d)
                    op = rng.randrange(4)
                    if op == 0:
                        d[pos] = rng.randrange(256)
                    elif op == 1:
                        d[pos] ^= 1 << rng.randrange(8)
                    elif op == 2:
                        del d[pos]
                    else:
                        d.insert(pos, rng.randrange(256))
                self.one(bytes(d))
            for i in range(0, len(text), 1 if len(text) < 400 else 13):
                self.one_pem(text[:i], label)
            for _ in range(rounds // 2):
                t = bytearray(text)
                pos = rng.randrange(len(t))
                op = rng.randrange(5)
                if op == 0:
                    t[pos] = rng.randrange(256)
                elif op == 1:
                    t[pos] = rng.choice(b"=-\n\r \tA/+_*")
                elif op == 2:
                    del t[pos]
                elif op == 3:
                    t.insert(pos, rng.choice(b"=-\n A"))
                else:
                    t[pos] ^= 1 << rng.randrange(8)
                self.one_pem(bytes(t), label)
        for it in range(30000 if FULL else 6000):  # random octets and random TLV soup
            n = rng.randrange(64)
            self.one(bytes(rng.randrange(256) if it & 1 else rng.choice(self.VALS) for _ in range(n)))
        self.assertGreater(self.n, 20000)
        self.assertGreater(self.ok, 1000)

    def test_base64_against_stdlib(self):
        rng = random.Random(7)
        for _ in range(300):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 200)))
            body = b"".join(pem.encode("X", data).split(b"\n")[1:-2])
            self.assertEqual(body, base64.b64encode(data))


class Import(unittest.TestCase):
    def test_rng_failure(self):
        k = keys.pkcs8_decode(pem.decode(pem.PRIVATE, kat("rfc9935/mlkem_768_expanded.pem")))

        class RngDown(Exception):
            pass

        def hook(n):
            raise RngDown()

        # the pairwise test of an expanded-only key draws randomness: failure is passed on
        set_randombytes_hook(hook)
        try:
            with self.assertRaises(RngDown):
                check.mlkem_import(k)
        finally:
            set_randombytes_hook(None)
        self.assertEqual(check.mlkem_import(k)[1], k.key)

    def test_arguments(self):
        k = keys.pkcs8_decode(pem.decode(pem.PRIVATE, kat("rfc9935/mlkem_768_expanded.pem")))
        cases = ((check.mlkem_import, None, "arg"), (check.mlkem_import, k._replace(alg=Alg.MLDSA_44), "arg"),
                 (check.mlkem_import, k._replace(alg=Alg.MLKEM_512), "length"),
                 (check.mlkem_import, k._replace(form=keys.RAW), "arg"),
                 (check.mlkem_import, k._replace(form=keys.BOTH), "arg"),
                 (check.mldsa_import, k, "arg"), (check.slhdsa_import, k, "arg"),
                 (check.mldsa_import, PrivateKey(Alg.MLDSA_65, keys.SEED, seed=bytes(31)), "length"),
                 (check.slhdsa_import, PrivateKey(Alg.SLHDSA_SHAKE_128F, keys.RAW, key=bytes(63)), "length"),
                 (check.slhdsa_import, PrivateKey(Alg.SLHDSA_SHAKE_128F, keys.SEED, seed=bytes(48)), "arg"))
        for fn, key, code in cases:
            with self.assertRaises(KeysError) as cm:
                fn(key)
            self.assertEqual(cm.exception.code, code)


if __name__ == "__main__":
    unittest.main()
