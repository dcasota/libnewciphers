"""Misuse recipe of nc_hpke (include/nc_hpke.h, src/hpke/README.md)."""

import re

from . import Baseline, Case, Expect, Limit, Null, Ref

H = "include/nc_hpke.h"
R = "src/hpke/README.md"

# RFC 9180 and draft identifiers the library has (nc_hpke.h "KEM / KDF / AEAD identifiers")
KEMS = (0x0010, 0x0011, 0x0020, 0x0040, 0x0041, 0x0042, 0x0050, 0x0051, 0x647A)
DHKEMS = (0x0010, 0x0011, 0x0020)
KDFS = (0x0001, 0x0002, 0x0003, 0x0010, 0x0011, 0x0012, 0x0013)
ONE_STAGE = (0x0010, 0x0011, 0x0012, 0x0013)
AEADS = (0x0001, 0x0002, 0x0003, 0xFFFF)

IDS = {"kem": KEMS, "kdf": KDFS, "aead": AEADS, "suite.kem": KEMS, "suite.kdf": KDFS,
       "suite.aead": AEADS, "mode": (0, 1, 2, 3), "role": (1, 2)}

# README "Constant time": "Secret: private keys, the encapsulation randomness, ikm, the PSK,
# Diffie-Hellman and KEM shared secrets ..."
# (nc_hpke_kdf_derive is the one-stage Derive primitive; its ikm is any KDF input, not a key seed)
SECRET = {"nc_hpke_derive_key_pair:ikm", "ikmE", "sk", "skR", "skS", "psk", "shared_secret",
          "nc_hpke_deserialize_private_key:in"}

VALIDATORS = [r"nc_hpke_deserialize_private_key", r"nc_hpke_deserialize_public_key",
              r"nc_hpke_public_from_private"]
ALIASES = {"nc_hpke_context_seal": [("ct", "pt")], "nc_hpke_context_open": [("pt", "ct")],
           "nc_hpke_deserialize_public_key": [("pk", "in")],
           "nc_hpke_deserialize_private_key": [("sk", "in")]}
RANDOMIZED = r"nc_hpke_generate_key_pair|nc_hpke_setup_sender|nc_hpke_seal(_.*)?"
ERROR_CODES = "exact"
# struct parameters that may be NULL (header): (function, param) -> sentence
NULL_OK = {("nc_hpke_context_clear", "ctx"): (H, "Wipe a context. It refuses every later call. NULL is ignored."),
           ("nc_hpke_key_schedule", "trace"): (H, "trace may be NULL")}
ZERO_ON_ERROR = None    # set in baselines() from the README sentence

# (suite, label) for the functions that take a suite: one RFC 9180 DHKEM suite with Auth, one
# NIST curve, one ML-KEM suite with a one-stage KDF, X-Wing with HKDF-SHA384
SUITES = ((0x0020, 0x0001, 0x0001), (0x0010, 0x0001, 0x0003), (0x0041, 0x0011, 0x0002),
          (0x647A, 0x0002, 0x0002))
INFO, AAD, PT = b"misuse-info", b"misuse-aad", b"misuse plaintext"
PSK, PSK_ID = bytes(range(32, 64)), b"misuse-psk-id"


def _fill(n, seed):
    return bytes((seed * 31 + 7 * i) & 0xFF for i in range(n))


def baselines(nc, cite):
    global ZERO_ON_ERROR
    h = nc.hpke
    ZERO_ON_ERROR = Expect("reject", cite(R, "On every failure all outputs are zeroed"))
    out = []
    keys = {}
    for kem in KEMS:
        ikm = _fill(h.hpke_kem_nsk(kem), kem & 0xFF)
        pk, sk = h.hpke_derive_key_pair(kem, ikm)
        keys[kem] = (pk, sk)
        v = "kem=0x%04x" % kem
        for fn in ("nsecret", "nenc", "npk", "nsk", "nrandom", "has_auth"):
            out.append(Baseline("nc_hpke_kem_" + fn, v, {"kem": kem}))
        out.append(Baseline("nc_hpke_generate_key_pair", v, {"kem": kem}))
        out.append(Baseline("nc_hpke_derive_key_pair", v, {"kem": kem, "ikm": ikm}))
        out.append(Baseline("nc_hpke_public_from_private", v, {"kem": kem, "sk": sk}))
        out.append(Baseline("nc_hpke_deserialize_public_key", v, {"kem": kem, "in": pk}))
        out.append(Baseline("nc_hpke_deserialize_private_key", v, {"kem": kem, "in": sk}))
        ikme = _fill(h.hpke_kem_nrandom(kem), 0x5A)
        ss, enc = h.hpke_kem_encap_derand(kem, pk, None, ikme)
        out.append(Baseline("nc_hpke_kem_encap_derand", v, {"kem": kem, "pkR": pk, "skS": Null(0), "ikmE": ikme}))
        out.append(Baseline("nc_hpke_kem_decap", v, {"kem": kem, "enc": enc, "skR": sk, "pkS": Null(0)}))
        if kem in DHKEMS:
            pkS, skS = h.hpke_derive_key_pair(kem, _fill(h.hpke_kem_nsk(kem), 0x33))
            ss, enc = h.hpke_kem_encap_derand(kem, pk, skS, ikme)
            out.append(Baseline("nc_hpke_kem_encap_derand", v + ",auth", {"kem": kem, "pkR": pk, "skS": skS,
                                                                            "ikmE": ikme}))
            out.append(Baseline("nc_hpke_kem_decap", v + ",auth", {"kem": kem, "enc": enc, "skR": sk, "pkS": pkS}))
    for kdf in KDFS:
        out.append(Baseline("nc_hpke_kdf_nh", "kdf=0x%04x" % kdf, {"kdf": kdf}))
        out.append(Baseline("nc_hpke_kdf_is_one_stage", "kdf=0x%04x" % kdf, {"kdf": kdf}))
        if kdf in ONE_STAGE:
            out.append(Baseline("nc_hpke_kdf_derive", "kdf=0x%04x" % kdf, {"kdf": kdf, "outlen": 32,
                                                                            "ikm": _fill(32, kdf)}))
    for aead in AEADS:
        for fn in ("nk", "nn", "nt"):
            out.append(Baseline("nc_hpke_aead_" + fn, "aead=0x%04x" % aead, {"aead": aead}))

    for kem, kdf, aead in SUITES + ((0x0020, 0x0001, 0xFFFF),):
        suite = {"kem": kem, "kdf": kdf, "aead": aead}
        hs = h.HpkeSuite(kem, kdf, aead)
        v = "suite=%04x/%04x/%04x" % (kem, kdf, aead)
        pk, sk = keys[kem]
        ikme = _fill(h.hpke_kem_nrandom(kem), 0x5A)
        out.append(Baseline("nc_hpke_suite_is_supported", v, {"suite": suite}))
        out.append(Baseline("nc_hpke_suite_is_provisional", v, {"suite": suite}))
        modes = [(0, b"", b"", Null(0), Null(0)), (1, PSK, PSK_ID, Null(0), Null(0))]
        if kem in DHKEMS:
            pkS, skS = h.hpke_derive_key_pair(kem, _fill(h.hpke_kem_nsk(kem), 0x33))
            modes += [(2, b"", b"", skS, pkS), (3, PSK, PSK_ID, skS, pkS)]
        for mode, psk, psk_id, skS, pkS in modes:
            mv = "%s,mode=%d" % (v, mode)
            py_skS = None if isinstance(skS, Null) else skS
            py_pkS = None if isinstance(pkS, Null) else pkS
            enc, sctx = h.hpke_setup_sender_derand(hs, mode, pk, INFO, psk, psk_id, py_skS, ikme)
            sender = ("nc_hpke_setup_sender_derand", {"suite": suite, "mode": mode, "pkR": pk, "info": INFO,
                                                      "psk": psk, "psk_id": psk_id, "skS": skS, "ikmE": ikme})
            receiver = ("nc_hpke_setup_receiver", {"suite": suite, "mode": mode, "enc": enc, "skR": sk,
                                                   "info": INFO, "psk": psk, "psk_id": psk_id, "pkS": pkS})
            out.append(Baseline(sender[0], mv, sender[1]))
            out.append(Baseline("nc_hpke_setup_sender", mv, {k: a for k, a in sender[1].items() if k != "ikmE"}))
            out.append(Baseline(receiver[0], mv, receiver[1]))
            out.append(Baseline("nc_hpke_context_export", mv + ",sender",
                                {"ctx": Ref(0, "ctx"), "outlen": 32, "exporter_context": b"exp"}, [sender]))
            out.append(Baseline("nc_hpke_context_clear", mv, {"ctx": Ref(0, "ctx")}, [sender]))
            out.append(Baseline("nc_hpke_context_export", mv + ",receiver",
                                {"ctx": Ref(0, "ctx"), "outlen": 32, "exporter_context": b"exp"}, [receiver]))
            ss = h.hpke_kem_decap(kem, enc, sk, py_pkS)
            out.append(Baseline("nc_hpke_key_schedule", mv, {
                "suite": suite, "role": 1, "mode": mode, "shared_secret": ss, "info": INFO, "psk": psk,
                "psk_id": psk_id, "trace": Null(0)}))
            if aead == 0xFFFF:
                continue
            ct = sctx.seal(AAD, PT)
            out.append(Baseline("nc_hpke_context_seal", mv, {"ctx": Ref(0, "ctx"), "aad": AAD, "pt": PT}, [sender]))
            out.append(Baseline("nc_hpke_context_open", mv, {"ctx": Ref(0, "ctx"), "aad": AAD, "ct": ct}, [receiver]))
            name = {0: "", 1: "_psk", 2: "_auth", 3: "_auth_psk"}[mode]
            seal = {"suite": suite, "pkR": pk, "info": INFO, "aad": AAD, "pt": PT}
            opn = {"suite": suite, "enc": enc, "skR": sk, "info": INFO, "aad": AAD, "ct": ct}
            if mode in (1, 3):
                seal.update(psk=psk, psk_id=psk_id)
                opn.update(psk=psk, psk_id=psk_id)
            if mode in (2, 3):
                seal["skS"] = skS
                opn["pkS"] = pkS
            out.append(Baseline("nc_hpke_seal" + name, mv, seal))
            out.append(Baseline("nc_hpke_open" + name, mv, opn))
    return out


def _kem_of(call):
    a = call.args
    return a["kem"] if "kem" in a else a["suite"]["kem"] if "suite" in a else None


def limits(call, nc):
    """Limits the header and README state for the parameters of one baseline call."""
    h, f, a = nc.hpke, call.function, call.args
    cite = call.cite
    kem = _kem_of(call)
    lim = {}
    if kem is not None and kem in KEMS:
        nsk, npk, nenc = h.hpke_kem_nsk(kem), h.hpke_kem_npk(kem), h.hpke_kem_nenc(kem)
        nsecret, nrandom = h.hpke_kem_nsecret(kem), h.hpke_kem_nrandom(kem)
        if f == "nc_hpke_derive_key_pair":
            lim["ikm"] = Limit(cite(H, "hardening: ikmlen < Nsk is NC_HPKE_ERR_FAIL"), min=nsk)
        if f == "nc_hpke_public_from_private":
            lim["sk"] = Limit(cite(H, "NC_HPKE_ERR_KEY if sk is not a valid private key"), exact=nsk)
        if f == "nc_hpke_deserialize_public_key":
            lim["in"] = Limit(cite(H, "DeserializePublicKey with the validation"), exact=npk)
        if f == "nc_hpke_deserialize_private_key":
            lim["in"] = Limit(cite(H, "DeserializePrivateKey: checks length and range"), exact=nsk)
        for p in ("pkR", "pkS"):
            if p in a and not isinstance(a[p], Null):
                lim[p] = Limit(cite(R, "Wrong lengths of `enc`, keys"), exact=npk)
        for p in ("skR", "skS"):
            if p in a and not isinstance(a[p], Null):
                lim[p] = Limit(cite(R, "Wrong lengths of `enc`, keys"), exact=nsk)
        if "enc" in a:
            lim["enc"] = Limit(cite(H, "NC_HPKE_ERR_KEY: enc of the wrong length"), exact=nenc)
        if "ikmE" in a:
            if kem in DHKEMS:
                lim["ikmE"] = Limit(cite(H, "(shorter: NC_HPKE_ERR_FAIL); other KEMs: exactly"), min=nsk)
            else:
                lim["ikmE"] = Limit(cite(H, "(shorter: NC_HPKE_ERR_FAIL); other KEMs: exactly"), exact=nrandom)
        if f == "nc_hpke_key_schedule":
            lim["shared_secret"] = Limit(cite(H, "shared_secretlen must be Nsecret of the KEM"), exact=nsecret)
    if "psk" in a and isinstance(a["psk"], bytes) and a["psk"]:
        lim["psk"] = Limit(cite(H, "psklen >= NC_HPKE_MIN_PSKBYTES"), min=32)
    kdf = a["suite"]["kdf"] if "suite" in a else None
    if kdf in ONE_STAGE:
        for p in ("info", "psk", "psk_id"):
            if p in a and isinstance(a[p], bytes):
                old = lim.get(p)
                lim[p] = Limit(cite(R, "One-stage KDFs: `psk`, `psk_id`, `info` at most 65535"),
                               min=old.min if old else None, max=65535)
    if f == "nc_hpke_context_open":
        lim["ct"] = Limit(cite(H, "On NC_HPKE_ERR_OPEN (also for ctlen < 16)"), min=16)
    return lim


def size_limits(call, nc):
    """Stated maxima of size_t parameters chosen by the caller."""
    if call.function == "nc_hpke_context_export":
        setup = call.setup[0][1]
        kdf = setup["suite"]["kdf"]
        cite = call.cite(H, "outlen <= 255 * Nh for the HKDF")
        if kdf in ONE_STAGE:
            return {"outlen": Limit(cite, max=65535)}
        return {"outlen": Limit(cite, max=255 * nc.hpke.hpke_kdf_nh(kdf))}
    return {}


def content_expect(call, param, kind, nc):
    """Expected verdict for an all-zero or all-0xFF value of a key or enc input, or None (not
    probed). Only what the header states is 'reject'; everything else is compared only."""
    cite = call.cite
    kem = _kem_of(call)
    if kem is None or kem not in KEMS:
        return None
    pub = param in ("pk", "pkR", "pkS") or (param == "in" and call.function == "nc_hpke_deserialize_public_key")
    priv = param in ("sk", "skR", "skS") or (param == "in" and call.function == "nc_hpke_deserialize_private_key")
    if pub:
        if kem in (0x0010, 0x0011):
            return Expect("reject", cite(H, "the key (P-256/384: uncompressed point on the curve"))
        if kem in (0x0040, 0x0041, 0x0042) and kind == "ff":
            return Expect("reject", cite(H, "part: FIPS 203 section 7.2 modulus check"))
        return Expect("any", "no stated rule for this content")
    if priv:
        if kem in (0x0010, 0x0011):
            return Expect("reject", cite(H, "(wrong length; P-256/384: scalar outside [1, n-1]"))
        return Expect("any", "no stated rule for this content")
    if param == "enc":
        return Expect("any", "no stated rule for this content")
    return None


def value_domain(call, param):
    """Values of a key input are comparable only for the same KEM and the same key kind."""
    kem = _kem_of(call)
    if kem is None:
        return None
    f = call.function
    if param in ("pk", "pkR", "pkS") or (param == "in" and f == "nc_hpke_deserialize_public_key"):
        return "kem=0x%04x:public" % kem
    if param in ("sk", "skR", "skS") or (param == "in" and f == "nc_hpke_deserialize_private_key"):
        return "kem=0x%04x:private" % kem
    if param == "enc":
        return "kem=0x%04x:enc" % kem
    return None


AUTHENTICATED = {r"nc_hpke_open(_.*)?": ["ct", "enc", "info", "aad", "psk", "psk_id"],
                 r"nc_hpke_context_open": ["ct", "aad"]}


def authenticated_why(call):
    return call.cite(H, "ContextR.Open: verifies, then decrypts")


def extra_cases(nc, cite, base):
    """State and reuse sequences on contexts."""
    out = []
    for b in base:
        if b.function == "nc_hpke_context_open" and b.variant.endswith("mode=0"):
            recv = b.setup[0]
            ct = b.args["ct"]
            bad = bytes([ct[0] ^ 1]) + ct[1:]
            out.append(Case("reuse:open-twice", b.variant, [
                recv, (b.function, b.args), (b.function, dict(b.args, ctx=Ref(0, "ctx")))],
                Expect("reject", cite(H, "number is incremented only when the call succeeds"))))
            out.append(Case("state:open-after-failed-open", b.variant, [
                recv, (b.function, dict(b.args, ct=bad)), (b.function, b.args)],
                Expect("accept", cite(H, "the sequence number is NOT incremented and the context stays"))))
            out.append(Case("state:open-after-clear", b.variant, [
                recv, ("nc_hpke_context_clear", {"ctx": Ref(0, "ctx")}), (b.function, b.args)],
                Expect("reject", cite(H, "Wipe a context. It refuses every later call."))))
            out.append(Case("state:seal-on-receiver", b.variant, [
                recv, ("nc_hpke_context_seal", {"ctx": Ref(0, "ctx"), "aad": AAD, "pt": PT})],
                Expect("reject", cite(R, "A sender context cannot open and a receiver context cannot seal."))))
        if b.function == "nc_hpke_context_seal" and b.variant.endswith("mode=0"):
            send = b.setup[0]
            out.append(Case("state:seal-after-clear", b.variant, [
                send, ("nc_hpke_context_clear", {"ctx": Ref(0, "ctx")}), (b.function, b.args)],
                Expect("reject", cite(H, "Wipe a context. It refuses every later call."))))
            out.append(Case("state:open-on-sender", b.variant, [
                send, ("nc_hpke_context_open", {"ctx": Ref(0, "ctx"), "aad": AAD, "ct": bytes(len(PT) + 16)})],
                Expect("reject", cite(R, "A sender context cannot open and a receiver context cannot seal."))))
        if b.function == "nc_hpke_context_export" and b.variant.endswith("mode=0,sender"):
            out.append(Case("state:export-after-clear", b.variant, [
                b.setup[0], ("nc_hpke_context_clear", {"ctx": Ref(0, "ctx")}), (b.function, b.args)],
                Expect("reject", cite(H, "Wipe a context. It refuses every later call."))))
        if b.function == "nc_hpke_seal" and b.args["suite"]["aead"] != 0xFFFF and \
                b.args["suite"]["kem"] == 0x0020:
            out.append(Case("state:seal-export-only", b.variant, [
                (b.function, dict(b.args, suite=dict(b.args["suite"], aead=0xFFFF)))],
                Expect("reject", cite(H, "seal/open on an export-only context"))))
        if re.fullmatch(r"nc_hpke_seal_psk|nc_hpke_open_psk", b.function):
            out.append(Case("psk:id-without-psk", b.variant, [(b.function, dict(b.args, psk=b""))],
                            Expect("reject", cite(H, "psk, psk_id     both present (PSK, AuthPSK mode) or both"))))
            out.append(Case("psk:psk-without-id", b.variant, [(b.function, dict(b.args, psk_id=b""))],
                            Expect("reject", cite(H, "psk, psk_id     both present (PSK, AuthPSK mode) or both"))))
        if b.function == "nc_hpke_setup_sender_derand" and b.args.get("mode") in (0, 2):
            out.append(Case("psk:psk-in-base-or-auth", b.variant, [(b.function, dict(b.args, psk=PSK, psk_id=PSK_ID))],
                            Expect("reject", cite(H, "both absent (length 0; Base, Auth);"))))
        if b.function == "nc_hpke_setup_sender_derand":
            # the direct probe of a 64-byte limit (RFC 9180 section 7.2.1 RECOMMENDS one; the
            # tree states none, so the case is only compared and read by the review mode)
            out.append(Case("len:65", b.variant, [(b.function, dict(b.args, info=bytes(range(65))))],
                            Expect("any", "no stated limit at 64 bytes"), target="info"))
        if b.function == "nc_hpke_setup_sender_derand" and b.args.get("mode") in (1, 3):
            out.append(Case("psk:psk-missing", b.variant, [(b.function, dict(b.args, psk=b"", psk_id=b""))],
                            Expect("reject", cite(H, "psk, psk_id     both present (PSK, AuthPSK mode) or both"))))
    for kem in (0x0041, 0x647A):
        pk, sk = nc.hpke.hpke_derive_key_pair(kem, _fill(nc.hpke.hpke_kem_nsk(kem), kem & 0xFF))
        suite = {"kem": kem, "kdf": 0x0001, "aead": 0x0001}
        out.append(Case("auth:kem-without-auth", "suite=%04x/0001/0001" % kem, [
            ("nc_hpke_seal_auth", {"suite": suite, "pkR": pk, "info": INFO, "aad": AAD, "pt": PT, "skS": sk})],
            Expect("reject", cite(H, "unknown algorithm; Auth mode with a KEM that has none"))))
    return out


# Review mode (scripts/matrix_review.py): the rows of docs/conformance/hpke.md, the conformance
# matrix of the skill spec-conformance-audit, and the cases that probe each row's limit:
# (function regex, parameter or None, rules, variant regex or None[, holds_if]). A row is
# "enforced" in a language when that language refuses every case listed for it (holds_if
# "accepted": accepts it). An entry ("untestable", reason) says why no black-box case can
# reach the limit.
_KEY_VALIDATION = [(r"nc_hpke_kem_encap_derand|nc_hpke_setup_sender_derand", "pkR", ("zero", "ff"), r"kem=0x001[01].*|suite=001[01]/.*"),
                   (r"nc_hpke_kem_decap|nc_hpke_setup_receiver", "enc", ("zero", "ff"), r"kem=0x001[01].*|suite=001[01]/.*")]
MATRIX = {
    "RFC9180-4-a": [(r"nc_hpke_derive_key_pair", "ikm", ("min-1", "empty", "null-empty"), None)],
    "RFC9180-7.1.3-a": [(r"nc_hpke_derive_key_pair", "ikm", ("min-1", "empty", "null-empty"), None)],
    "RFC9180-4.1-b": _KEY_VALIDATION,
    "RFC9180-5.1-a": _KEY_VALIDATION,
    "RFC9180-7.1.4-a": _KEY_VALIDATION,
    # (the psk:* sequences of extra_cases equal the "empty" cases of psk and psk_id in the PSK
    # mode, which the generator keeps instead)
    "RFC9180-5.1-b": [(r"nc_hpke_(seal|open)_psk", "psk_id", ("empty", "null-empty"), None)],
    "RFC9180-5.1-c": [(r"nc_hpke_(seal|open)_psk", "psk_id", ("empty", "null-empty"), None)],
    "RFC9180-5.1-i": [(r"nc_hpke_(seal|open)_psk", "psk_id", ("empty", "null-empty"), None)],
    "RFC9180-5.1-j": [(r"nc_hpke_setup_sender_derand", None, ("psk:psk-in-base-or-auth",), None)],
    "RFC9180-5.1-k": [(r"nc_hpke_setup_sender_derand", None, ("psk:psk-missing",), None)],
    "RFC9180-5.1.2-b": [(r"nc_hpke_(setup_sender_derand|setup_receiver|seal_psk|open_psk|key_schedule)", "psk", ("min-1",), None)],
    "RFC9180-5.1.4-a": [(r"nc_hpke_(setup_sender_derand|setup_receiver|seal_psk|open_psk|key_schedule)", "psk", ("min-1",), None)],
    "RFC9180-9.5-a": [(r"nc_hpke_(setup_sender_derand|setup_receiver|seal_psk|open_psk|key_schedule)", "psk", ("min-1",), None)],
    "RFC9180-5.2-b": ("untestable", "the sequence number reaches 2^64 - 1 only after 2^64 - 1 calls; the context is opaque"),
    "RFC9180-5.2-d": ("untestable", "the sequence number reaches 2^64 - 1 only after 2^64 - 1 calls; the context is opaque"),
    "RFC9180-5.2-h": ("untestable", "the sequence number reaches 2^64 - 1 only after 2^64 - 1 calls; the context is opaque"),
    "RFC9180-5.2-c": [(r"nc_hpke_context_open", "ct", ("min-1",), None),
                      (r"nc_hpke_context_open", None, ("state:open-after-failed-open",), None, "accepted")],
    "RFC9180-5.2-e": [(r"nc_hpke_context_open", None, ("state:open-on-sender",), None)],
    "RFC9180-5.2-f": [(r"nc_hpke_context_seal", None, ("state:seal-on-receiver",), None)],
    "RFC9180-5.3-a": [(r"nc_hpke_context_export", "outlen", ("size-max+1",), None)],
    "RFC9180-7.1.1-a": [(r"nc_hpke_deserialize_public_key", "in", ("zero", "ff"), r"kem=0x001[01]")],
    "RFC9180-7.1.4-b": [(r"nc_hpke_deserialize_public_key", "in", ("zero", "ff"), r"kem=0x001[01]")],
    "RFC9180-7.1.2-e": [(r"nc_hpke_deserialize_private_key", "in", ("zero",), r"kem=0x001[01]")],
    "RFC9180-7.1.2-b": [(r"nc_hpke_deserialize_private_key", "in", ("zero", "ff"), r"kem=0x001[01]")],
    "RFC9180-7.1.2-d": ("untestable", "a recorded deviation (unclamped X25519 keys), not a refusal"),
    "RFC9180-7.1.3-c": ("untestable", "no ikm is known whose 256 candidates are all >= n"),
    "RFC9180-7.1.4-c": ("untestable", "unreachable after the public key validation of RFC9180-7.1.4-b"),
    "RFC9180-7.1.4-d": [(r"nc_hpke_kem_encap_derand|nc_hpke_setup_sender_derand", "pkR", ("zero",), r"kem=0x0020.*|suite=0020/.*"),
                        (r"nc_hpke_kem_decap|nc_hpke_setup_receiver", "enc", ("zero",), r"kem=0x0020.*|suite=0020/.*")],
    "RFC9180-7.1.4-e": [(r"nc_hpke_kem_decap|nc_hpke_setup_receiver", "enc", ("zero",), r"kem=0x0020.*|suite=0020/.*")],
    "RFC9180-7.1.5-a": [(r"nc_hpke_seal_auth", None, ("auth:kem-without-auth",), None)],
    "RFC9180-7.2.1-c": ("untestable", "the HKDF-SHA256 limits are near 2^61 bytes"),
    # (sender side only: on the receiver another info is another key, refused by authentication)
    "RFC9180-7.2.1-g": [(r"nc_hpke_setup_sender_derand", "info", ("len:65",), None)],
}
