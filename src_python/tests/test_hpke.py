"""Tests of newciphers.hpke (counterpart of ../tests/test_hpke.c).

Run from src_python:   NEWCIPHERS_BACKEND=pure python -m unittest tests.test_hpke

Vector files from ../tests/kat/hpke/ (read at run time; sources in the README there):
- rfc9180_cfrg.txt: the official RFC 9180 vectors, 64 suite/mode combinations: DeriveKeyPair,
  enc, shared_secret, key_schedule_context, secret, key, base_nonce, exporter_secret, every
  ciphertext and every exported value
- hpke_pq_05.txt: the 12 vectors of draft-ietf-hpke-pq-05 (PROVISIONAL part)
- rfc9861_turboshake.txt: TurboSHAKE; messages up to 17**4 bytes by default, all with NC_FULL_KAT=1

Sequence numbers the files skip (5 .. 254) are reached by setting the private counter of both
contexts (the C and Rust tests send real messages instead); gaps of up to 4 use real messages.
"""

import copy
import os
import unittest

from newciphers import hpke
from newciphers.common import NcError, set_randombytes_hook
from newciphers.hpke import HpkeError, HpkeSuite

KAT_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "kat", "hpke")
)
h = bytes.fromhex
FULL = os.environ.get("NC_FULL_KAT") == "1"

KEMS = (0x0010, 0x0011, 0x0020, 0x0040, 0x0041, 0x0042, 0x0050, 0x0051, 0x647A)
KDFS = (1, 2, 3, 0x10, 0x11, 0x12, 0x13)
AEADS = (1, 2, 3, 0xFFFF)
PSK = b"0123456789abcdef0123456789abcdef"
PSK_ID = b"psk-id1"
INFO = b"test info"
AAD = b"aad"


def fields(name):
    with open(os.path.join(KAT_DIR, name), "r", encoding="ascii") as f:
        for line in f:
            s = line.strip()
            if s and not s.startswith("#"):
                k, v = s.split(" =", 1)
                yield k, v.strip()


def vectors(name):
    out, cur = [], None
    for k, v in fields(name):
        if k == "count":
            cur = {"enc_recs": [], "exp_recs": []}
            out.append(cur)
        elif k == "seq":
            rec = {"seq": int(v)}
        elif k in ("aad", "nonce", "pt"):
            rec[k] = h(v)
        elif k == "ct":
            rec["ct"] = h(v)
            cur["enc_recs"].append(rec)
        elif k == "exporter_context":
            xrec = {"ctx": h(v)}
        elif k == "L":
            xrec["L"] = int(v)
        elif k == "exported_value":
            xrec["val"] = h(v)
            cur["exp_recs"].append(xrec)
        elif k in ("mode", "kem_id", "kdf_id", "aead_id"):
            cur[k] = int(v)
        else:
            cur[k] = h(v)
    return out


def code(fn, *args, **kw):
    """The HPKE error code of a call that must fail."""
    try:
        fn(*args, **kw)
    except HpkeError as e:
        return e.code
    return 0


class Keys:
    _cache = {}

    def __init__(self, kem):
        self.pk, self.sk = hpke.hpke_generate_key_pair(kem)
        self.pkS, self.skS = hpke.hpke_generate_key_pair(kem)

    @classmethod
    def of(cls, kem):
        if kem not in cls._cache:
            cls._cache[kem] = cls(kem)
        return cls._cache[kem]


def seal_mode(su, mode, k, pt):
    if mode == 0:
        return hpke.hpke_seal(su, k.pk, INFO, AAD, pt)
    if mode == 1:
        return hpke.hpke_seal_psk(su, k.pk, INFO, AAD, pt, PSK, PSK_ID)
    if mode == 2:
        return hpke.hpke_seal_auth(su, k.pk, INFO, AAD, pt, k.skS)
    return hpke.hpke_seal_auth_psk(su, k.pk, INFO, AAD, pt, PSK, PSK_ID, k.skS)


def open_mode(su, mode, k, enc, ct):
    if mode == 0:
        return hpke.hpke_open(su, enc, k.sk, INFO, AAD, ct)
    if mode == 1:
        return hpke.hpke_open_psk(su, enc, k.sk, INFO, AAD, ct, PSK, PSK_ID)
    if mode == 2:
        return hpke.hpke_open_auth(su, enc, k.sk, INFO, AAD, ct, k.pkS)
    return hpke.hpke_open_auth_psk(su, enc, k.sk, INFO, AAD, ct, PSK, PSK_ID, k.pkS)


class TestVectors(unittest.TestCase):
    def run_vector(self, v, ident):
        su = HpkeSuite(v["kem_id"], v["kdf_id"], v["aead_id"])
        mode, kem = v["mode"], v["kem_id"]
        self.assertTrue(hpke.hpke_suite_is_supported(su), ident)
        info, ikmE, pkR, skR, enc, ss = v["info"], v["ikmE"], v["pkRm"], v["skRm"], v["enc"], v["shared_secret"]
        psk, psk_id = v.get("psk", b""), v.get("psk_id", b"")
        skS, pkS = v.get("skSm"), v.get("pkSm")

        self.assertEqual(hpke.hpke_derive_key_pair(kem, v["ikmR"]), (pkR, skR), ident)
        self.assertEqual(hpke.hpke_public_from_private(kem, skR), pkR, ident)
        if "skEm" in v:
            self.assertEqual(hpke.hpke_derive_key_pair(kem, ikmE), (v["pkEm"], v["skEm"]), ident)
        if "ikmS" in v:
            self.assertEqual(hpke.hpke_derive_key_pair(kem, v["ikmS"]), (pkS, skS), ident)
        self.assertEqual(hpke.hpke_deserialize_public_key(kem, pkR), pkR, ident)

        self.assertEqual(hpke.hpke_kem_encap_derand(kem, pkR, skS, ikmE), (ss, enc), ident)
        self.assertEqual(hpke.hpke_kem_decap(kem, enc, skR, pkS), ss, ident)

        tr = hpke.HpkeKatTrace()
        c3 = hpke.hpke_key_schedule(su, hpke.ROLE_SENDER, mode, ss, info, psk, psk_id, tr)
        if "key_schedule_context" in v:
            self.assertEqual(tr.key_schedule_context, v["key_schedule_context"], ident)
            self.assertEqual(tr.secret, v["secret"], ident)
        elif hpke.hpke_kdf_is_one_stage(su.kdf):
            self.assertEqual((tr.key_schedule_context, tr.secret), (b"", b""))
        if "suite_id" in v:
            self.assertEqual(v["suite_id"], b"HPKE" + b"".join(x.to_bytes(2, "big") for x in su), ident)
        want = (v.get("key", b""), v.get("base_nonce", b""), v["exporter_secret"])
        self.assertEqual((c3._key, c3._base_nonce, c3._exporter_secret), want, ident)

        enc2, cs = hpke.hpke_setup_sender_derand(su, mode, pkR, info, psk, psk_id, skS, ikmE)
        self.assertEqual(enc2, enc, ident)
        cr = hpke.hpke_setup_receiver(su, mode, enc, skR, info, psk, psk_id, pkS)
        for c in (cs, cr):
            self.assertEqual((c._key, c._base_nonce, c._exporter_secret), want, ident)

        seq = 0
        for e in v["enc_recs"]:
            if e["seq"] - seq > 4:
                cs._seq = cr._seq = seq = e["seq"]  # see the module docstring
            while seq < e["seq"]:
                self.assertEqual(cr.open(b"", cs.seal(b"", b"fill")), b"fill")
                seq += 1
            nonce = (int.from_bytes(want[1], "big") ^ e["seq"]).to_bytes(12, "big")
            self.assertEqual(nonce, e["nonce"], ident)
            self.assertEqual(cs.seal(e["aad"], e["pt"]), e["ct"], "%s seq %d" % (ident, e["seq"]))
            self.assertEqual(cr.open(e["aad"], e["ct"]), e["pt"], "%s seq %d" % (ident, e["seq"]))
            seq += 1
            self.assertEqual((cs.seq, cr.seq), (seq, seq))
            if e["seq"] == 0:
                if mode == 0:
                    got = hpke.hpke_open(su, enc, skR, info, e["aad"], e["ct"])
                elif mode == 1:
                    got = hpke.hpke_open_psk(su, enc, skR, info, e["aad"], e["ct"], psk, psk_id)
                elif mode == 2:
                    got = hpke.hpke_open_auth(su, enc, skR, info, e["aad"], e["ct"], pkS)
                else:
                    got = hpke.hpke_open_auth_psk(su, enc, skR, info, e["aad"], e["ct"], psk, psk_id, pkS)
                self.assertEqual(got, e["pt"], ident)
        if su.aead == hpke.AEAD_EXPORT_ONLY:
            self.assertEqual(v["enc_recs"], [])
            self.assertEqual(code(cs.seal, b"", b"x"), hpke.ERR_UNSUPPORTED)
            self.assertEqual(code(cr.open, b"", bytes(17)), hpke.ERR_UNSUPPORTED)
        for x in v["exp_recs"]:
            self.assertEqual(cs.export(x["ctx"], x["L"]), x["val"], ident)
            self.assertEqual(hpke.hpke_context_export(cr, x["L"], x["ctx"]), x["val"], ident)
        return len(v["enc_recs"]), len(v["exp_recs"])

    def run_file(self, name):
        vs = vectors(name)
        ne = nx = 0
        for i, v in enumerate(vs):
            a, b = self.run_vector(v, "%s #%d (kem %#06x kdf %#06x aead %#06x mode %d)"
                                   % (name, i, v["kem_id"], v["kdf_id"], v["aead_id"], v["mode"]))
            ne += a
            nx += b
        return len(vs), ne, nx

    def test_rfc9180(self):
        self.assertEqual(self.run_file("rfc9180_cfrg.txt"), (64, 48 * 6, 64 * 3))

    def test_hpke_pq_05(self):
        self.assertEqual(self.run_file("hpke_pq_05.txt"), (12, 120, 60))

    def test_turboshake_rfc9861(self):
        n = skipped = 0
        cur = {}
        for k, v in fields("rfc9861_turboshake.txt"):
            if k != "tail":
                cur[k] = int(v)
                continue
            if cur["msglen"] > 17 ** 4 and not FULL:
                skipped += 1
                continue
            msg = bytes(i % 251 for i in range(cur["msglen"]))
            out = hpke.hpke_kdf_derive(cur["kdf"], cur["outlen"], msg)
            self.assertEqual(out[-len(h(v)):], h(v), "TurboSHAKE vector %d" % cur["count"])
            n += 1
        self.assertEqual(n + skipped, 19)
        self.assertEqual(skipped, 0 if FULL else 4)
        self.assertEqual(hpke.hpke_kdf_derive(hpke.KDF_SHAKE128, 8, b""), h("7f9c2ba4e88f827d"))
        self.assertEqual(hpke.hpke_kdf_derive(hpke.KDF_SHAKE256, 8, b""), h("46b9dd2b0ba88d13"))
        self.assertEqual(code(hpke.hpke_kdf_derive, hpke.KDF_HKDF_SHA256, 8, b""), hpke.ERR_UNSUPPORTED)


class TestRoundTrips(unittest.TestCase):
    def test_all_suites_and_modes(self):
        msg = bytes((i * 7 + 1) & 0xFF for i in range(300))
        lens = (0, 1, 15, 16, 17, 300)
        n = 0
        for ki, kem in enumerate(KEMS):
            k = Keys.of(kem)
            self.assertEqual((len(k.pk), len(k.sk)), (hpke.hpke_kem_npk(kem), hpke.hpke_kem_nsk(kem)))
            self.assertEqual(hpke.hpke_public_from_private(kem, k.sk), k.pk)
            self.assertEqual(hpke.hpke_deserialize_private_key(kem, k.sk), k.sk)
            self.assertEqual(code(hpke.hpke_deserialize_public_key, kem, k.pk[1:]), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_deserialize_private_key, kem, k.sk[1:]), hpke.ERR_KEY)
            for di, kdf in enumerate(KDFS):
                for ai, aead in enumerate(AEADS):
                    for mode in range(4):
                        su = HpkeSuite(kem, kdf, aead)
                        ident = "kem %#06x kdf %#06x aead %#06x mode %d" % (kem, kdf, aead, mode)
                        psk, psk_id = (PSK, PSK_ID) if mode & 1 else (b"", b"")
                        if mode >= 2 and not hpke.hpke_kem_has_auth(kem):
                            self.assertEqual(code(seal_mode, su, mode, k, b"hello"), hpke.ERR_UNSUPPORTED, ident)
                            self.assertEqual(code(hpke.hpke_setup_receiver, su, mode, bytes(hpke.hpke_kem_nenc(kem)),
                                                  k.sk, b"", psk, psk_id, k.pkS), hpke.ERR_UNSUPPORTED, ident)
                            continue
                        n += 1
                        # pure Python is slow: the single-shot path for a rotating third of the
                        # combinations (all with NC_FULL_KAT=1), the context path for all
                        if aead == hpke.AEAD_EXPORT_ONLY:
                            self.assertEqual(code(seal_mode, su, mode, k, b"hello"), hpke.ERR_UNSUPPORTED, ident)
                        elif FULL or (ki + di + ai + mode) % 3 == 0:
                            ln = lens[(ki + di + ai + mode) % len(lens)]
                            enc, ct = seal_mode(su, mode, k, msg[:ln])
                            self.assertEqual((len(enc), len(ct)), (hpke.hpke_kem_nenc(kem), ln + 16), ident)
                            self.assertEqual(open_mode(su, mode, k, enc, ct), msg[:ln], ident)
                        skS, pkS = (k.skS, k.pkS) if mode >= 2 else (None, None)
                        enc, cs = hpke.hpke_setup_sender(su, mode, k.pk, INFO, psk, psk_id, skS)
                        cr = hpke.hpke_setup_receiver(su, mode, enc, k.sk, INFO, psk, psk_id, pkS)
                        if aead != hpke.AEAD_EXPORT_ONLY:
                            for i in range(2):
                                ct = hpke.hpke_context_seal(cs, AAD[:i], msg[:40 + i])
                                self.assertEqual(hpke.hpke_context_open(cr, AAD[:i], ct), msg[:40 + i], ident)
                                self.assertEqual((cs.seq, cr.seq), (i + 1, i + 1))
                        e1 = cs.export(b"ctx", 32)
                        self.assertEqual(e1, cr.export(b"ctx", 32), ident)
                        self.assertNotEqual(e1, cr.export(b"ctx2", 32), ident)
        self.assertEqual(n, 3 * 7 * 4 * 4 + 6 * 7 * 4 * 2)  # 3 DHKEMs with 4 modes, 6 KEMs with 2

    def test_empty_plaintext(self):
        """A plaintext of length zero is a valid message (RFC 9180 section 5.2 has no minimum):
        the ciphertext is the 16-byte tag, and it authenticates aad, key and sequence number."""
        msg, n = b"8 bytes.", 0
        for ki, kem in enumerate(KEMS):
            k = Keys.of(kem)
            for ai, aead in enumerate(AEADS[:3]):
                # pure Python is slow: Base and PSK mode alternate (both with NC_FULL_KAT=1)
                for mode in ((0, 1) if FULL else ((ki + ai) % 2,)):
                    for aad in (b"", AAD):
                        su = HpkeSuite(kem, KDFS[(ki + ai) % len(KDFS)], aead)
                        ident = "kem %#06x aead %#06x mode %d aad %d" % (kem, aead, mode, len(aad))
                        psk, psk_id = (PSK, PSK_ID) if mode else (b"", b"")
                        n += 1
                        # single-shot
                        if mode == 0:
                            enc, ct = hpke.hpke_seal(su, k.pk, INFO, aad, b"")
                            self.assertEqual(hpke.hpke_open(su, enc, k.sk, INFO, aad, ct), b"", ident)
                            # the tag is checked: other aad, modified tag, truncated tag
                            bad = ct[:15] + bytes([ct[15] ^ 1])
                            self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, b"aa", ct), hpke.ERR_OPEN, ident)
                            self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, aad, bad), hpke.ERR_OPEN, ident)
                            self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, aad, ct[:15]), hpke.ERR_OPEN, ident)
                        else:
                            enc, ct = hpke.hpke_seal_psk(su, k.pk, INFO, aad, b"", psk, psk_id)
                            self.assertEqual(hpke.hpke_open_psk(su, enc, k.sk, INFO, aad, ct, psk, psk_id), b"", ident)
                        self.assertEqual(len(ct), 16, ident)
                        # context: empty, empty again (another nonce: another tag), then a message
                        enc, cs = hpke.hpke_setup_sender(su, mode, k.pk, INFO, psk, psk_id)
                        cr = hpke.hpke_setup_receiver(su, mode, enc, k.sk, INFO, psk, psk_id)
                        t1 = cs.seal(aad, b"")
                        self.assertEqual((len(t1), cs.seq), (16, 1), ident)
                        self.assertEqual((cr.open(aad, t1), cr.seq), (b"", 1), ident)
                        t2 = cs.seal(aad, b"")
                        self.assertEqual((len(t2), cs.seq), (16, 2), ident)
                        self.assertNotEqual(t1, t2, ident)
                        self.assertEqual(code(cr.open, aad, t1), hpke.ERR_OPEN, ident)
                        self.assertEqual(cr.seq, 1, ident)
                        self.assertEqual((cr.open(aad, t2), cr.seq), (b"", 2), ident)
                        self.assertEqual((cr.open(aad, cs.seal(aad, msg)), cr.seq), (msg, 3), ident)
        self.assertEqual(n, 9 * 3 * (2 if FULL else 1) * 2)


# ikm[i] = 11 * i + 5 mod 256; DeriveKeyPair with the first n bytes gives this private key.
# The same table is in ../tests/test_hpke.c (test_ikm_length) and in
# ../src_rust/nc_hpke/tests/kat.rs (ikm_length_parity): the three languages agree.
IKM = bytes((i * 11 + 5) & 0xFF for i in range(256))
IKM_PARITY = (
    (0x0010, 32, "5651747b7a092a1e7d643afee8a2937a613a2513bf68840875d013b46baf8d3e"),
    (0x0010, 33, "3d06f7813667fe3afda150d1c5fb3d90438ccae4039a71343cde0a1b6dd90df6"),
    (0x0011, 48, "988acb285cc68b9421db361c1be1888439173f9b964f5f1d73ba748f679438e92023d75d5fff75505a18d61163042331"),
    (0x0011, 49, "2486babe299cb08ecebdf1e2c0cf09601c89a2f22ea6265563fe042643755c7ada51fd5ff55c560d85e79679fc9f3dbd"),
    (0x0020, 32, "ab9bfbcfe9d0f218e4c5f8c62d565a4c0e774b02d04f8a60d97e56ab398e65ca"),
    (0x0020, 33, "5fea43537c411cd8452d22ddff948938284abc328e63528d54d9da41c36384a4"),
    (0x0040, 64, "713a313fe021a6694344a07833eeee11826abeb5098a89f609296277c22eb64417f06cdcfb08e3621605ac054a1b21f7d38a79fc81c07915e74de4d1d614e506"),
    (0x0041, 64, "fb0e48e4d790a750487a3ceff7d6945f20aa771d1e9999a46670f48989f4d690d124531e2b743eab9a3ae59901682c7b2308f3d693ecf080db70cdb56ab08e4a"),
    (0x0042, 64, "3afe7e4285aa61bab008ec8ec26a4091a71c317b5802d7ddc752e182395f44e6040a0e4144357b94b056a6edec6dd5e14c587297b8a5bfaf2510e511bd06521a"),
    (0x0050, 32, "88e0e7706780c757fb2e384134ac396c53bb70c277ecaff2837728fbf4a47ca2"),
    (0x0051, 32, "5dbc83fc585450e31f1f0aa76c8c0380af03924b62719e923255c0d3d8255389"),
    (0x647a, 32, "500a2fcddc9bb84831d976401247c836dc6625f676cc6d72c6c971c178ffed10"),
)


class TestIkmLength(unittest.TestCase):
    """RFC 9180 section 7.1.3: "the ikm parameter given to DeriveKeyPair() SHOULD have length at
    least Nsk". The library enforces it for every KEM in DeriveKeyPair, and for the DHKEMs also
    in the deterministic encapsulation (ikmE is the ikm of the ephemeral key pair; the other
    KEMs take exactly Nrandom bytes there)."""

    def test_dhkem(self):
        for kem in (0x0010, 0x0011, 0x0020):
            k, nsk, su = Keys.of(kem), hpke.hpke_kem_nsk(kem), HpkeSuite(kem, 1, 1)
            self.assertEqual((nsk, hpke.hpke_kem_nrandom(kem)), (48, 48) if kem == 0x0011 else (32, 32))
            for n in (0, 1, nsk - 1):
                for ikm in (IKM[:n], bytearray(IKM[:n])):
                    with self.subTest(kem=kem, n=n, type=type(ikm).__name__):
                        self.assertEqual(code(hpke.hpke_derive_key_pair, kem, ikm), hpke.ERR_FAIL)
                        self.assertEqual(code(hpke.hpke_kem_encap_derand, kem, k.pk, None, ikm), hpke.ERR_FAIL)
                        self.assertEqual(code(hpke.hpke_kem_encap_derand, kem, k.pk, k.skS, ikm), hpke.ERR_FAIL)
                        self.assertEqual(code(hpke.hpke_setup_sender_derand, su, 0, k.pk, b"", b"", b"", None, ikm),
                                         hpke.ERR_FAIL)
            last = None
            for n in (nsk, nsk + 1, 2 * nsk + 1):  # accepted, and every length gives another key
                with self.subTest(kem=kem, n=n):
                    pk, sk = hpke.hpke_derive_key_pair(kem, IKM[:n])
                    self.assertEqual(hpke.hpke_public_from_private(kem, sk), pk)
                    self.assertNotEqual(sk, last)
                    self.assertEqual(hpke.hpke_kem_encap_derand(kem, k.pk, None, IKM[:n])[1], pk)  # enc = pkE
                    enc, cs = hpke.hpke_setup_sender_derand(su, 0, k.pk, b"", b"", b"", None, IKM[:n])
                    self.assertEqual((enc, cs.role), (pk, hpke.ROLE_SENDER))
                    last = sk

    def test_other_kems(self):
        """ML-KEM (Nsk = 64) and hybrid KEMs (Nsk = 32). DeriveKeyPair: the same minimum.
        Encapsulation: ikmE has exactly Nrandom bytes."""
        for kem in KEMS[3:]:
            k, nsk, nrand, su = Keys.of(kem), hpke.hpke_kem_nsk(kem), hpke.hpke_kem_nrandom(kem), HpkeSuite(kem, 1, 1)
            self.assertEqual(nsk, 64 if 0x40 <= kem <= 0x42 else 32)
            for n in (0, 1, nsk - 1):
                for ikm in (IKM[:n], bytearray(IKM[:n])):
                    with self.subTest(kem=kem, n=n, type=type(ikm).__name__):
                        self.assertEqual(code(hpke.hpke_derive_key_pair, kem, ikm), hpke.ERR_FAIL)
            last = None
            for n in (nsk, nsk + 1, 2 * nsk + 1):
                with self.subTest(kem=kem, n=n):
                    pk, sk = hpke.hpke_derive_key_pair(kem, IKM[:n])
                    self.assertEqual(hpke.hpke_public_from_private(kem, sk), pk)
                    self.assertNotEqual(sk, last)
                    last = sk
            self.assertEqual(len(hpke.hpke_kem_encap_derand(kem, k.pk, None, IKM[:nrand])[1]), hpke.hpke_kem_nenc(kem))
            for n in (0, nrand - 1, nrand + 1):
                with self.subTest(kem=kem, ikmE=n):
                    self.assertEqual(code(hpke.hpke_kem_encap_derand, kem, k.pk, None, IKM[:n]), hpke.ERR_FAIL)
                    self.assertEqual(code(hpke.hpke_setup_sender_derand, su, 0, k.pk, b"", b"", b"", None, IKM[:n]),
                                     hpke.ERR_FAIL)

    def test_parity_with_c_and_rust(self):
        for kem, n, sk in IKM_PARITY:
            with self.subTest(kem=kem, n=n):
                self.assertEqual(hpke.hpke_derive_key_pair(kem, IKM[:n])[1].hex(), sk)
        for kem in KEMS:
            for n in (0, hpke.hpke_kem_nsk(kem) - 1):
                self.assertEqual(code(hpke.hpke_derive_key_pair, kem, IKM[:n]), -1)

    def test_upper_limit_only_for_sha256_dhkems(self):
        """RFC 9180 table 4: ikm <= 2^61 - 84 bytes for the DHKEMs with HKDF-SHA256. The ML-KEM
        and hybrid KEMs derive with SHAKE256 (draft-ietf-hpke-pq-05 sections 3 and 4) and have
        no limit, as in C and Rust. A bytes object of 2^61 bytes cannot be made, so the
        predicate of the pure port is tested; _dhkem_derive is the only place that uses it."""
        from newciphers.hpke import core

        limit = (1 << 61) - 84
        limited = []
        for kem in KEMS:
            k = core._kem(kem)
            self.assertFalse(core._ikm_too_long(k, limit), kem)
            if core._ikm_too_long(k, limit + 1):
                limited.append(kem)
        self.assertEqual(limited, [0x0010, 0x0020])


class TestNegative(unittest.TestCase):
    def test_tampering_and_confusion(self):
        msg = b"attack at dawn, 24 bytes"
        for ki, kem in enumerate(KEMS):
            k = Keys.of(kem)
            su = HpkeSuite(kem, hpke.KDF_HKDF_SHA256 if ki % 2 else hpke.KDF_SHAKE256,
                           hpke.AEAD_CHACHA20_POLY1305 if ki % 3 == 0 else hpke.AEAD_AES_256_GCM)
            enc, ct = hpke.hpke_seal(su, k.pk, INFO, AAD, msg)
            self.assertEqual(hpke.hpke_open(su, enc, k.sk, INFO, AAD, ct), msg)
            # one KEM decapsulation per try: tamper through a context-free helper on the first
            # KEMs only would hide KEM-specific paths, so every byte for the DHKEM on X25519
            # and a sample for the slower KEMs
            step = 1 if kem == 0x0020 or FULL else 7
            for i in range(0, len(ct), step):
                bad = bytearray(ct)
                bad[i] ^= 1 << (i % 8)
                self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, AAD, bytes(bad)), hpke.ERR_OPEN)
            self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, b"aa", ct), hpke.ERR_OPEN)
            self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, b"test inf", AAD, ct), hpke.ERR_OPEN)
            self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, AAD, ct[:39]), hpke.ERR_OPEN)
            self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, AAD, ct[:15]), hpke.ERR_OPEN)
            self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, AAD, b""), hpke.ERR_OPEN)
            self.assertEqual(code(hpke.hpke_open, su, enc[1:], k.sk, INFO, AAD, ct), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_open, su, enc + b"\x00", k.sk, INFO, AAD, ct), hpke.ERR_KEY)
            for i in range(0, len(enc), 1 if len(enc) <= 32 else 211):
                bad = bytearray(enc)
                bad[i] ^= 0x04
                self.assertIn(code(hpke.hpke_open, su, bytes(bad), k.sk, INFO, AAD, ct), (hpke.ERR_OPEN, hpke.ERR_KEY))
            self.assertEqual(code(hpke.hpke_open, su, enc, k.skS, INFO, AAD, ct), hpke.ERR_OPEN, "wrong key")
            self.assertEqual(code(hpke.hpke_open_psk, su, enc, k.sk, INFO, AAD, ct, PSK, PSK_ID), hpke.ERR_OPEN)
            su2 = su._replace(kdf=hpke.KDF_HKDF_SHA512 if su.kdf == hpke.KDF_HKDF_SHA256 else hpke.KDF_SHAKE128)
            self.assertEqual(code(hpke.hpke_open, su2, enc, k.sk, INFO, AAD, ct), hpke.ERR_OPEN, "other KDF")
            su2 = su._replace(aead=hpke.AEAD_CHACHA20_POLY1305 if su.aead == hpke.AEAD_AES_256_GCM
                              else hpke.AEAD_AES_256_GCM)
            self.assertEqual(code(hpke.hpke_open, su2, enc, k.sk, INFO, AAD, ct), hpke.ERR_OPEN, "other AEAD")
            su2 = su._replace(aead=hpke.AEAD_AES_128_GCM)
            self.assertEqual(code(hpke.hpke_open, su2, enc, k.sk, INFO, AAD, ct), hpke.ERR_OPEN, "AES-128-GCM")
            if kem == 0x0020:
                p = Keys.of(0x0010)
                self.assertEqual(code(hpke.hpke_open, su._replace(kem=0x0010), enc, p.sk, INFO, AAD, ct), hpke.ERR_KEY)
        # auth
        su, k = HpkeSuite(0x0010, 1, 2), Keys.of(0x0010)
        enc, ct = hpke.hpke_seal_auth(su, k.pk, INFO, AAD, msg, k.skS)
        self.assertEqual(hpke.hpke_open_auth(su, enc, k.sk, INFO, AAD, ct, k.pkS), msg)
        self.assertEqual(code(hpke.hpke_open_auth, su, enc, k.sk, INFO, AAD, ct, k.pk), hpke.ERR_OPEN)
        self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, AAD, ct), hpke.ERR_OPEN)
        self.assertEqual(code(hpke.hpke_open_auth, su, enc, k.sk, INFO, AAD, ct, k.pkS[1:]), hpke.ERR_KEY)
        bad = k.pkS[:-1] + bytes([k.pkS[-1] ^ 1])
        self.assertEqual(code(hpke.hpke_open_auth, su, enc, k.sk, INFO, AAD, ct, bad), hpke.ERR_KEY)
        self.assertEqual(code(hpke.hpke_seal_auth, su, k.pk, INFO, AAD, msg, k.skS[1:]), hpke.ERR_KEY)
        self.assertEqual(code(hpke.hpke_seal_auth, su, k.pk, INFO, AAD, msg, None), hpke.ERR_FAIL)
        # PSK
        su, k = HpkeSuite(0x0041, 0x11, 3), Keys.of(0x0041)
        enc, ct = hpke.hpke_seal_psk(su, k.pk, INFO, AAD, msg, PSK, PSK_ID)
        self.assertEqual(hpke.hpke_open_psk(su, enc, k.sk, INFO, AAD, ct, PSK, PSK_ID), msg)
        self.assertEqual(code(hpke.hpke_open_psk, su, enc, k.sk, INFO, AAD, ct, PSK[:-1] + b"X", PSK_ID), hpke.ERR_OPEN)
        self.assertEqual(code(hpke.hpke_open_psk, su, enc, k.sk, INFO, AAD, ct, PSK, b"psk-id"), hpke.ERR_OPEN)
        self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, INFO, AAD, ct), hpke.ERR_OPEN)

    def test_sizes_and_identifiers(self):
        table = ((0x0010, 32, 65, 65, 32, 32), (0x0011, 48, 97, 97, 48, 48),
                 (0x0020, 32, 32, 32, 32, 32), (0x0040, 32, 768, 800, 64, 32), (0x0041, 32, 1088, 1184, 64, 32),
                 (0x0042, 32, 1568, 1568, 64, 32), (0x0050, 32, 1153, 1249, 32, 160),
                 (0x0051, 32, 1665, 1665, 32, 80), (0x647A, 32, 1120, 1216, 32, 64))
        for kem, nsecret, nenc, npk, nsk, nrandom in table:
            self.assertEqual((hpke.hpke_kem_nsecret(kem), hpke.hpke_kem_nenc(kem), hpke.hpke_kem_npk(kem),
                              hpke.hpke_kem_nsk(kem), hpke.hpke_kem_nrandom(kem)), (nsecret, nenc, npk, nsk, nrandom))
            self.assertEqual(hpke.hpke_kem_has_auth(kem), kem < 0x40)
        self.assertEqual([hpke.hpke_kdf_nh(x) for x in KDFS + (4,)], [32, 48, 64, 32, 64, 32, 64, 0])
        self.assertEqual([hpke.hpke_aead_nk(x) for x in AEADS + (0, 4)], [16, 32, 32, 0, 0, 0])
        self.assertEqual((hpke.hpke_aead_nn(1), hpke.hpke_aead_nt(3), hpke.hpke_aead_nn(0xFFFF)), (12, 16, 0))
        self.assertFalse(hpke.hpke_kdf_is_one_stage(3))
        self.assertTrue(hpke.hpke_kdf_is_one_stage(0x10) and hpke.hpke_kdf_is_one_stage(0x13))
        self.assertEqual((hpke.hpke_kem_npk(0x21), hpke.hpke_kem_has_auth(0x21)), (0, False))
        # DHKEM(P-521) of RFC 9180 is not in the library
        self.assertEqual((hpke.hpke_kem_nsecret(0x12), hpke.hpke_kem_nenc(0x12), hpke.hpke_kem_npk(0x12),
                          hpke.hpke_kem_nsk(0x12), hpke.hpke_kem_nrandom(0x12), hpke.hpke_kem_has_auth(0x12)),
                         (0, 0, 0, 0, 0, False))
        self.assertFalse(hasattr(hpke, "KEM_DHKEM_P521_HKDF_SHA512"))
        self.assertEqual((hpke.MAX_NSECRET, hpke.MAX_NSK, hpke.MAX_NPK, hpke.MAX_NENC), (48, 64, 1665, 1665))
        self.assertTrue(hpke.hpke_suite_is_supported((0x20, 1, 1)))
        for bad in ((0x21, 1, 1), (0x12, 3, 1), (0x20, 4, 1), (0x20, 1, 0)):
            self.assertFalse(hpke.hpke_suite_is_supported(bad))
            self.assertEqual(code(hpke.hpke_seal, bad, bytes(32), b"", b"", b"x"), hpke.ERR_UNSUPPORTED)
        self.assertFalse(hpke.hpke_suite_is_provisional((0x20, 1, 1)))
        self.assertTrue(hpke.hpke_suite_is_provisional((0x20, 0x11, 1)) and hpke.hpke_suite_is_provisional((0x41, 1, 1)))
        self.assertEqual(code(hpke.hpke_generate_key_pair, 0x21), hpke.ERR_UNSUPPORTED)
        self.assertEqual(code(hpke.hpke_generate_key_pair, 0x12), hpke.ERR_UNSUPPORTED)
        self.assertEqual(code(hpke.hpke_derive_key_pair, 0x12, b"x"), hpke.ERR_UNSUPPORTED)
        self.assertEqual(code(hpke.hpke_derive_key_pair, 0x21, b"x"), hpke.ERR_UNSUPPORTED)
        self.assertTrue(issubclass(HpkeError, NcError))

    def test_psk_rules_limits_roles(self):
        su, k, msg = HpkeSuite(0x0020, 1, 1), Keys.of(0x0020), b"8 bytes."
        self.assertEqual(code(hpke.hpke_seal, su, k.pk[1:], b"", b"", msg), hpke.ERR_KEY)
        self.assertEqual(code(hpke.hpke_seal, su, None, b"", b"", msg), hpke.ERR_FAIL)
        enc, ct = hpke.hpke_seal(su, k.pk, b"", b"", msg)
        self.assertEqual(code(hpke.hpke_open, su, enc, k.sk[1:], b"", b"", ct), hpke.ERR_KEY)
        self.assertEqual(hpke.hpke_open(su, enc, k.sk, None, None, ct), msg)  # None = empty
        for mode in range(4):
            want = bool(mode & 1)
            skS, pkS = (k.skS, k.pkS) if mode >= 2 else (None, None)
            self.assertEqual(code(hpke.hpke_setup_sender, su, mode, k.pk, b"", PSK, PSK_ID, skS) == 0, want)
            self.assertEqual(code(hpke.hpke_setup_sender, su, mode, k.pk, b"", b"", b"", skS) == 0, not want)
            self.assertEqual(code(hpke.hpke_setup_sender, su, mode, k.pk, b"", PSK, b"", skS), hpke.ERR_FAIL)
            self.assertEqual(code(hpke.hpke_setup_sender, su, mode, k.pk, b"", b"", PSK_ID, skS), hpke.ERR_FAIL)
            self.assertEqual(code(hpke.hpke_setup_receiver, su, mode, enc, k.sk, b"", PSK, b"", pkS), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_sender, su, 1, k.pk, b"", PSK[:31], PSK_ID), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_sender, su, 4, k.pk), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_sender, su, 0, k.pk, b"", b"", b"", k.skS), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_sender, su, 2, k.pk), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_receiver, su, 0, enc, k.sk, b"", b"", b"", k.pkS), hpke.ERR_FAIL)
        # one-stage KDF: 65535-byte limits
        big = bytes(70000)
        one = su._replace(kdf=hpke.KDF_SHAKE128)
        _, cs = hpke.hpke_setup_sender(one, 0, k.pk, big[:65535])
        self.assertEqual(len(cs.export(b"", 65535)), 65535)
        self.assertEqual(code(cs.export, b"", 65536), hpke.ERR_FAIL)
        self.assertEqual(len(cs.export(big, 8)), 8)
        self.assertEqual(code(hpke.hpke_setup_sender, one, 0, k.pk, big[:65536]), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_sender, one, 1, k.pk, b"", big[:65536], PSK_ID), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_sender, one, 1, k.pk, b"", PSK, big[:65536]), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_sender, one, 1, k.pk, b"", big[:65535], big[:65535]), 0)
        # HKDF: long info, export up to 255 * Nh
        enc, cs = hpke.hpke_setup_sender(su, 0, k.pk, big)
        cr = hpke.hpke_setup_receiver(su, 0, enc, k.sk, big)
        self.assertEqual(cs.export(b"", 255 * 32), cr.export(b"", 255 * 32))
        self.assertEqual(code(cs.export, b"", 255 * 32 + 1), hpke.ERR_FAIL)
        self.assertEqual(cs.export(b"", 0), b"")
        # roles
        self.assertEqual(code(cr.seal, b"", msg), hpke.ERR_FAIL)
        ct = cs.seal(b"", msg)
        self.assertEqual(code(cs.open, b"", ct), hpke.ERR_FAIL)
        self.assertEqual((cs.seq, cr.seq), (1, 0))
        # failed open: sequence number unchanged, context still usable
        bad = ct[:3] + bytes([ct[3] ^ 1]) + ct[4:]
        self.assertEqual(code(cr.open, b"", bad), hpke.ERR_OPEN)
        self.assertEqual(cr.seq, 0)
        self.assertEqual(cr.open(b"", ct), msg)
        self.assertEqual(code(cr.open, b"", ct), hpke.ERR_OPEN, "replay")
        c2, c3 = cs.seal(b"", msg), cs.seal(b"", msg)
        self.assertNotEqual(c2, c3)
        self.assertEqual(code(cr.open, b"", c3), hpke.ERR_OPEN, "skipped message")
        self.assertEqual((cr.open(b"", c2), cr.open(b"", c3)), (msg, msg))
        # sequence-number limit (64 bits, as in C)
        cs._seq = cr._seq = 2 ** 64 - 2
        last = cs.seal(b"", msg)
        self.assertEqual(cr.open(b"", last), msg)
        self.assertEqual(code(cs.seal, b"", msg), hpke.ERR_LIMIT)
        self.assertEqual(code(cs.seal, b"", msg), hpke.ERR_LIMIT)
        self.assertEqual(code(cr.open, b"", last), hpke.ERR_LIMIT)
        self.assertEqual(len(cs.export(b"", 16)), 16)
        # no copies, cleared contexts
        self.assertRaises(NcError, copy.copy, cs)
        self.assertRaises(NcError, copy.deepcopy, cs)
        hpke.hpke_context_clear(cs)
        hpke.hpke_context_clear(None)
        self.assertEqual((cs.role, cs._key, cs._exporter_secret), (0, b"", b""))
        self.assertEqual(code(cs.seal, b"", msg), hpke.ERR_FAIL)
        self.assertEqual(code(cs.export, b"", 8), hpke.ERR_FAIL)
        # building blocks
        self.assertEqual(code(hpke.hpke_key_schedule, su, hpke.ROLE_SENDER, 0, PSK[:31]), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_key_schedule, su, 3, 0, PSK), hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_key_schedule, (0x41, 1, 1), hpke.ROLE_SENDER, 2, PSK), hpke.ERR_UNSUPPORTED)
        m, x = Keys.of(0x0041), Keys.of(0x647A)
        self.assertEqual(code(hpke.hpke_setup_sender_derand, (0x41, 1, 1), 0, m.pk, b"", b"", b"", None, PSK[:31]),
                         hpke.ERR_FAIL)
        self.assertEqual(code(hpke.hpke_setup_sender_derand, (0x647A, 1, 1), 0, x.pk, b"", b"", b"", None, big[:65]),
                         hpke.ERR_FAIL)

    def test_invalid_keys_and_enc(self):
        msg = b"abc"
        su, k = HpkeSuite(0x0020, 1, 2), Keys.of(0x0020)
        low1 = b"\x01" + bytes(31)
        low2 = h("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
        for p in (bytes(32), low1, low2):  # X25519 low-order points (RFC 9180 section 7.1.4)
            self.assertEqual(code(hpke.hpke_seal, su, p, b"", b"", msg), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_open, su, p, k.sk, b"", b"", bytes(20)), hpke.ERR_KEY)
        enc, ct = hpke.hpke_seal_auth(su, k.pk, b"", b"", msg, k.skS)
        self.assertEqual(code(hpke.hpke_open_auth, su, enc, k.sk, b"", b"", ct, low1), hpke.ERR_KEY)
        for kem in (0x0010, 0x0011):
            su, k = HpkeSuite(kem, 1, 2), Keys.of(kem)
            off = k.pk[:-1] + bytes([k.pk[-1] ^ 1])
            self.assertEqual(code(hpke.hpke_deserialize_public_key, kem, off), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_seal, su, off, b"", b"", msg), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_open, su, off, k.sk, b"", b"", bytes(20)), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_seal, su, b"\x02" + k.pk[1:], b"", b"", msg), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_seal, su, b"\x04" + b"\xff" * (len(k.pk) - 1), b"", b"", msg), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_seal, su, bytes(len(k.pk)), b"", b"", msg), hpke.ERR_KEY)
            n = len(k.sk)
            self.assertEqual(code(hpke.hpke_public_from_private, kem, bytes(n)), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_deserialize_private_key, kem, bytes(n)), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_public_from_private, kem, b"\xff" * n), hpke.ERR_KEY)
            enc, ct = hpke.hpke_seal(su, k.pk, b"", b"", msg)
            self.assertEqual(code(hpke.hpke_open, su, enc, b"\xff" * n, b"", b"", ct), hpke.ERR_KEY)
        for kem in (0x0040, 0x0041, 0x0042, 0x0050, 0x0051, 0x647A):
            su, k = HpkeSuite(kem, 1, 2), Keys.of(kem)
            bad = b"\xff" * 16 + k.pk[16:]  # coefficients >= q: FIPS 203 section 7.2 check
            self.assertEqual(code(hpke.hpke_deserialize_public_key, kem, bad), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_seal, su, bad, b"", b"", msg), hpke.ERR_KEY)
            self.assertEqual(code(hpke.hpke_seal, su, k.pk[1:], b"", b"", msg), hpke.ERR_KEY)
            if kem in (0x0050, 0x0051):
                off = k.pk[:-1] + bytes([k.pk[-1] ^ 1])
                self.assertEqual(code(hpke.hpke_seal, su, off, b"", b"", msg), hpke.ERR_KEY)
                enc, ct = hpke.hpke_seal(su, k.pk, b"", b"", msg)
                enc = enc[:-1] + bytes([enc[-1] ^ 1])
                self.assertEqual(code(hpke.hpke_open, su, enc, k.sk, b"", b"", ct), hpke.ERR_KEY)

    def test_rng_use_and_failure(self):
        calls = []

        def hook(n):
            calls.append(n)
            return bytes(0xA5 ^ (i & 0xFF) for i in range(n))

        def failing(n):
            raise OSError("no entropy")

        try:
            for kem in KEMS:
                k, su = Keys.of(kem), HpkeSuite(kem, 1, 1)
                set_randombytes_hook(hook)
                del calls[:]
                enc, cs = hpke.hpke_setup_sender(su, 0, k.pk)
                self.assertEqual(calls, [hpke.hpke_kem_nrandom(kem)])
                enc2, cs2 = hpke.hpke_setup_sender_derand(su, 0, k.pk, b"", b"", b"", None, hook(calls[0]))
                self.assertEqual((enc, cs._key, cs._exporter_secret), (enc2, cs2._key, cs2._exporter_secret))
                del calls[:]
                hpke.hpke_generate_key_pair(kem)
                self.assertEqual(calls, [hpke.hpke_kem_nsk(kem)])
                set_randombytes_hook(failing)
                self.assertEqual(code(hpke.hpke_seal, su, k.pk, b"", b"", b"abc"), hpke.ERR_RNG)
                self.assertEqual(code(hpke.hpke_setup_sender, su, 0, k.pk), hpke.ERR_RNG)
                self.assertEqual(code(hpke.hpke_generate_key_pair, kem), hpke.ERR_RNG)
        finally:
            set_randombytes_hook(None)

    def test_mlkem768_x25519_is_xwing_of_newciphers_hybrid(self):
        """KEM 0x647a (generic hybrid framework here) == X-Wing of newciphers.hybrid for the same
        seeds; only the HPKE DeriveKeyPair differs between the two drafts (see README)."""
        from newciphers.hybrid import xwing
        for t in range(2):
            seed = bytes(i ^ (t * 37) for i in range(32))
            eseed = bytes(((i * 3) ^ (t * 91)) & 0xFF for i in range(64))
            xpk, xsk = xwing.keypair_derand(seed)
            self.assertEqual(xsk, seed)
            self.assertEqual(hpke.hpke_public_from_private(hpke.KEM_XWING, seed), xpk)
            xct, xss = xwing.encaps_derand(xpk, eseed)
            self.assertEqual(hpke.hpke_kem_encap_derand(hpke.KEM_XWING, xpk, None, eseed), (xss, xct))
            self.assertEqual(hpke.hpke_kem_decap(hpke.KEM_XWING, xct, seed), xss)
            self.assertNotEqual(hpke.hpke_derive_key_pair(hpke.KEM_XWING, seed)[1], xwing.derive_keypair(seed)[1])


if __name__ == "__main__":
    unittest.main()
