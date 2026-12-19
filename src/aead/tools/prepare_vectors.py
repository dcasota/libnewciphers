"""Build tests/kat/aead/ from the downloaded originals.

Usage: prepare_vectors.py <download dir> <out dir>
The download directory holds nist/gcm/*.rsp, nist/kw/kwtestvectors/*.txt (the two unpacked CAVP
archives), wyc/*.json (Wycheproof), rfc/rfc8439.txt, rfc3394.txt, rfc5649.txt and
gcmspec/gcm-spec.txt (pdftotext -layout of gcm-spec.pdf); URLs in tests/kat/aead/README.md.

Nothing here computes an expected value: the script only selects, re-formats and copies.
Trim rules (also stated in tests/kat/aead/README.md):
  * NIST CAVP gcmtestvectors: groups with Taglen >= 96 only; the first 3 tests (Count 0..2) of each group.
  * NIST CAVP kwtestvectors: the forward-cipher files only (no *_inv, no TKW); the first 20 tests
    (COUNT 0..19) of each plaintext length.
  * Wycheproof: every test, converted from JSON to "name = value" records (the JSON is kept too).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rfcdump  # noqa: E402

DL, OUT = sys.argv[1], sys.argv[2]
WYCHEPROOF_COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"


def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base.
    Every file this script reads or writes is named through this function, so that no name
    (from the command line, a directory listing or a vector file) can lead out of the two
    directories given on the command line."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise SystemExit("refusing to use %r: it is outside %r" % (path, base))
    return path


def write(name, text):
    with open(inside(OUT, name), "w", encoding="ascii", newline="\n") as f:
        f.write(text)
    print("%-36s %8d bytes" % (name, len(text)))


# ---------------------------------------------------------------- NIST CAVP GCM
def trim_gcm(name):
    with open(inside(DL, "nist", "gcm", name), encoding="ascii") as f:
        src = f.read().replace("\r", "")
    out = ["# Trimmed from NIST CAVP gcmtestvectors.zip, file " + name,
           "# Rule: groups with Taglen >= 96 only; Count 0..2 of each group. Original header follows."]
    groups = kept = 0
    hdr, keep_group, rec = {}, False, []
    pending_hdr = []

    def flush():
        nonlocal kept
        if rec and keep_group:
            m = re.match(r"Count = (\d+)", rec[0])
            if m and int(m.group(1)) < 3:
                out.extend(pending_hdr)
                pending_hdr.clear()
                out.extend(rec)
                out.append("")
                kept += 1
        rec.clear()

    for line in src.split("\n"):
        if line.startswith("#"):
            out.append(line)
        elif line.startswith("["):
            flush()
            m = re.match(r"\[(\w+) = (\d+)\]", line)
            hdr[m.group(1)] = int(m.group(2))
            if m.group(1) == "Keylen":
                pending_hdr.clear()
                pending_hdr.append("")
            pending_hdr.append(line)
            if m.group(1) == "Taglen":
                keep_group = hdr["Taglen"] >= 96
                pending_hdr.append("")
                groups += keep_group
                if not keep_group:
                    pending_hdr.clear()
        elif line.strip() == "":
            flush()
        else:
            rec.append(line)
    flush()
    write(name, "\n".join(out) + "\n")
    return groups, kept


# ---------------------------------------------------------------- NIST CAVP KW / KWP
def trim_kw(name):
    with open(inside(DL, "nist", "kw", "kwtestvectors", name), encoding="ascii") as f:
        src = f.read().replace("\r", "")
    out = ["# Trimmed from NIST CAVP kwtestvectors.zip, file " + name,
           "# Rule: COUNT 0..19 of each plaintext length. Original header follows."]
    rec, kept, fails = [], 0, 0

    def flush():
        nonlocal kept, fails
        if rec:
            m = re.match(r"COUNT = (\d+)", rec[0])
            if m and int(m.group(1)) < 20:
                out.extend(rec)
                out.append("")
                kept += 1
                fails += "FAIL" in rec
        rec.clear()

    for line in src.split("\n"):
        if line.startswith("#"):
            out.append(line)
        elif line.startswith("["):
            flush()
            out.extend(["", line, ""])
        elif line.strip() == "":
            flush()
        else:
            rec.append(line.strip())
    flush()
    write(name, "\n".join(out) + "\n")
    return kept, fails


# ---------------------------------------------------------------- Wycheproof
def wycheproof(name):
    with open(inside(DL, "wyc", name + ".json"), "rb") as f:
        raw = f.read()
    with open(inside(OUT, "wycheproof_" + name + ".json"), "wb") as f:
        f.write(raw)
    d = json.loads(raw)
    out = ["# Project Wycheproof testvectors_v1/%s.json, commit %s" % (name, WYCHEPROOF_COMMIT),
           "# Format conversion only (JSON -> records); every test of the file, in file order.",
           "# algorithm = %s, numberOfTests = %d" % (d["algorithm"], d["numberOfTests"]), ""]
    n = 0
    for g in d["testGroups"]:
        for t in g["tests"]:
            out.append("tcId = %d" % t["tcId"])
            for k in ("key", "iv", "aad", "msg", "ct", "tag"):
                if k in t:
                    out.append("%s = %s" % (k, t[k]))
            out.append("result = " + t["result"])
            out.append("flags = " + ",".join(t["flags"]))
            out.append("")
            n += 1
    assert n == d["numberOfTests"]
    write("wycheproof_" + name + ".txt", "\n".join(out))
    return n


# ---------------------------------------------------------------- McGrew-Viega GCM specification
def gcm_spec():
    """The 18 test cases of appendix B.  pdftotext keeps the VALUE column in document order but
    misaligns the labels, so the values are taken by position: K, P, [A], IV first; C then T last.
    The shape of each case (lengths of K, P, A, IV) is that of the specification:
      cases 1-6 AES-128, 7-12 AES-192, 13-18 AES-256; within each six:
      (P=0,A=0,IV=12) (P=16,A=0,IV=12) (P=64,A=0,IV=12) (P=60,A=20,IV=12) (P=60,A=20,IV=8) (P=60,A=20,IV=60)."""
    with open(inside(DL, "gcmspec", "gcm-spec.txt"), encoding="utf-8", errors="replace") as f:
        text = f.read()
    parts = re.split(r"Test Case (\d+)\s+Variable\s+Value", text)
    shapes = [(0, 0, 12), (16, 0, 12), (64, 0, 12), (60, 20, 12), (60, 20, 8), (60, 20, 60)]
    out = ["# Test cases 1-18 of appendix B of D. McGrew, J. Viega, 'The Galois/Counter Mode of Operation (GCM)'",
           "# (gcm-spec.pdf, the specification submitted to NIST). Values extracted with pdftotext; see README.md.", ""]
    for i in range(1, len(parts), 2):
        num = int(parts[i])
        body = parts[i + 1]
        toks = []
        for line in body.split("\n"):
            s = line.strip()
            m = re.search(r"([0-9a-f]{8,32})$", s)
            if m and re.fullmatch(r"[^0-9]*?(\([^)]*\))?[^0-9a-f]*[0-9a-f]{8,32}", s.replace(" ", "")) is not None:
                toks.append(m.group(1))
            elif m:
                toks.append(m.group(1))
        klen = (16, 24, 32)[(num - 1) // 6]
        plen, alen, ivlen = shapes[(num - 1) % 6]

        def take(nbytes):
            got = ""
            while len(got) < 2 * nbytes:
                got += toks.pop(0)
            assert len(got) == 2 * nbytes, (num, nbytes, got)
            return got

        key = take(klen)
        pt = take(plen)
        aad = take(alen)
        iv = take(ivlen)
        tag = toks.pop()
        assert len(tag) == 32, (num, tag)
        ct = ""
        while len(ct) < 2 * plen:
            ct = toks.pop() + ct
        assert len(ct) == 2 * plen, (num, ct)
        out += ["Count = %d" % num, "Key = " + key, "IV = " + iv, "PT = " + pt, "AAD = " + aad,
                "CT = " + ct, "Tag = " + tag, ""]
    assert len(parts) // 2 == 18
    write("gcm_spec_testcases.txt", "\n".join(out))


# ---------------------------------------------------------------- RFC 8439
def colon_hex(text, label):
    m = re.search(re.escape(label) + r"\s*\(?((?:[0-9a-f]{2}:|[0-9a-f]:?\s*)+[0-9a-f]{1,2})", text)
    assert m, label
    return re.sub(r"[^0-9a-f]", "", m.group(1))


def rfc8439():
    path = inside(DL, "rfc", "rfc8439.txt")
    with open(path, encoding="ascii") as f:
        text = f.read()
    text = re.sub(r"\n+Nir & Langley[^\n]*\n\f?\n?RFC 8439[^\n]*\n+", "\n", text)
    blocks = rfcdump.blocks(path)

    def sect(a, b):
        return text[text.index("\n" + a):text.index("\n" + b)]

    def dump(sec, tv, label):
        for s, t, lab, data in blocks:
            if s == sec and t == tv and lab.startswith(label) and data is not None:
                return bytes(data).hex()
        raise KeyError((sec, tv, label))

    def counter(sec, tv):
        for s, t, lab, data in blocks:
            if s == sec and t == tv and data is None:
                return int(lab.split("=")[1])
        raise KeyError((sec, tv))

    out = ["# Test vectors of RFC 8439 (ChaCha20 and Poly1305 for IETF Protocols, June 2018), extracted from",
           "# https://www.rfc-editor.org/rfc/rfc8439.txt by a script (hex dumps and colon-separated octets).",
           "# Type: block (keystream block), encrypt (ChaCha20), poly1305, keygen (Poly1305 key = first 32",
           "# bytes of block 0), aead (AEAD_CHACHA20_POLY1305).", ""]

    def rec(typ, where, **kv):
        out.append("Type = " + typ)
        out.append("Section = " + where)
        for k, v in kv.items():
            out.append("%s = %s" % (k, v))
        out.append("")

    s = sect("2.3.2.  Test Vector", "2.4.  The ChaCha20 Encryption")
    rec("block", "2.3.2", Key=colon_hex(s, "Key ="), Nonce=colon_hex(s, "Nonce ="), Counter=1,
        Out=dump("2.3.2", "", "Serialized Block"))
    s = sect("2.4.2.  Example and Test Vector", "2.5.  The Poly1305 Algorithm")
    rec("encrypt", "2.4.2", Key=colon_hex(s, "Key ="), Nonce=colon_hex(s, "Nonce ="), Counter=1,
        In=dump("2.4.2", "", "Plaintext Sunscreen"), Out=dump("2.4.2", "", "Ciphertext Sunscreen"))
    s = sect("2.5.2.  Poly1305 Example", "2.6.  Generating the Poly1305 Key")
    key = colon_hex(s, "Key Material:")
    assert len(key) == 64
    rec("poly1305", "2.5.2", Key=key, In=dump("2.5.2", "", "Message to be Authenticated"),
        Tag=colon_hex(s, "Tag:"))
    rec("keygen", "2.6.2", Key=dump("2.6.2", "", "Key"), Nonce=dump("2.6.2", "", "Nonce"),
        Out=dump("2.6.2", "", "Output bytes"))
    s = sect("2.8.2.  Example and Test Vector", "3.  Implementation Advice")
    nonce = dump("2.8.2", "", "32-bit fixed-common part") + dump("2.8.2", "", "IV")
    rec("aead", "2.8.2", Key=dump("2.8.2", "", "Key"), Nonce=nonce, AAD=dump("2.8.2", "", "AAD"),
        PT=dump("2.8.2", "", "Plaintext"), CT=dump("2.8.2", "", "Ciphertext"), Tag=colon_hex(s, "Tag:\n"))
    for tv in "12345":
        rec("block", "A.1 #" + tv, Key=dump("A.1", tv, "Key"), Nonce=dump("A.1", tv, "Nonce"),
            Counter=counter("A.1", tv), Out=dump("A.1", tv, "Keystream"))
    for tv in "123":
        rec("encrypt", "A.2 #" + tv, Key=dump("A.2", tv, "Key"), Nonce=dump("A.2", tv, "Nonce"),
            Counter=counter("A.2", tv), In=dump("A.2", tv, "Plaintext"), Out=dump("A.2", tv, "Ciphertext"))
    for tv in "1234":
        rec("poly1305", "A.3 #" + tv, Key=dump("A.3", tv, "One-time Poly1305 Key"),
            In=dump("A.3", tv, "Text to MAC"), Tag=dump("A.3", tv, "Tag"))
    a3 = sect("A.3.  Poly1305 Message", "A.4.  Poly1305 Key Generation")
    for tv in range(5, 12):
        m = re.search(r"Test Vector #%d:.*?R:\n((?:\s+(?:[0-9A-F]{2} ?)+\n)+)\s*S:\n((?:\s+(?:[0-9A-F]{2} ?)+\n)+)"
                      r"\s*data:\n((?:\s+(?:[0-9A-F]{2} ?)+\n)+)\s*tag:\n((?:\s+(?:[0-9A-F]{2} ?)+\n)+)" % tv,
                      a3, re.S)
        assert m, tv
        r, sk, data, tag = (re.sub(r"\s", "", x).lower() for x in m.groups())
        assert len(r) == 32 and len(sk) == 32 and len(tag) == 32
        rec("poly1305", "A.3 #%d" % tv, Key=r + sk, In=data, Tag=tag)
    for tv in "123":
        rec("keygen", "A.4 #" + tv, Key=dump("A.4", tv, "The ChaCha20 Key"), Nonce=dump("A.4", tv, "The nonce"),
            Out=dump("A.4", tv, "Poly1305 one-time key"))
    rec("aead", "A.5", Key=dump("A.5", "", "The ChaCha20 Key"), Nonce=dump("A.5", "", "The nonce"),
        AAD=dump("A.5", "", "The AAD"), PT=dump("A.5", "", "Plaintext"), CT=dump("A.5", "", "Ciphertext"),
        Tag=dump("A.5", "", "Received Tag"))
    write("rfc8439_vectors.txt", "\n".join(out))


# ---------------------------------------------------------------- RFC 3394 / RFC 5649
def rfc_kw():
    with open(inside(DL, "rfc", "rfc3394.txt"), encoding="ascii") as f:
        text = f.read()
    out = ["# RFC 3394 (AES Key Wrap Algorithm, September 2002) section 4.1-4.6 and RFC 5649 (AES Key Wrap",
           "# with Padding Algorithm, August 2009) section 6, extracted from https://www.rfc-editor.org/rfc/rfc3394.txt",
           "# and https://www.rfc-editor.org/rfc/rfc5649.txt by a script.  Alg: KW or KWP.", ""]

    def hexrun(s):
        return "".join(t for t in re.findall(r"\b[0-9A-Fa-f]{8,}\b", s) if len(t) % 2 == 0).lower()

    for i in range(1, 7):
        a = text.index("\n4.%d Wrap" % i)
        b = text.index("\n4.%d Wrap" % (i + 1)) if i < 6 else text.index("\n5. Security Considerations")
        s = text[a:b]
        inp = s[s.index("Input:"):s.index("Wrap:")]
        kek = hexrun(inp[inp.index("KEK:"):inp.index("Key Data:")])
        kd = hexrun(inp[inp.index("Key Data:"):])
        w = s[:s.index("Unwrap:")]
        ct = hexrun(w[w.rindex("Ciphertext"):])   # 4.5 has no "Output:" line before the ciphertext
        assert len(ct) == len(kd) + 16 and len(kek) in (32, 48, 64), (i, kek, kd, ct)
        out += ["Alg = KW", "Section = RFC 3394 4.%d" % i, "K = " + kek, "P = " + kd, "C = " + ct, ""]
    with open(inside(DL, "rfc", "rfc5649.txt"), encoding="ascii") as f:
        text = f.read()
    s = text[text.index("\n6.  Padded Key Wrap Examples"):text.index("\n7.  Security Considerations")]
    ex = re.findall(r"KEK\s+:(.*?)Key\s+:(.*?)Wrap\s+:(.*?)(?=The second|\n\n\n)", s, re.S)
    assert len(ex) == 2
    for n, (kek, kd, ct) in enumerate(ex, 1):
        kek, kd, ct = hexrun(kek), re.sub(r"[^0-9a-f]", "", kd), hexrun(ct)
        assert len(kek) == 48 and len(ct) % 16 == 0
        out += ["Alg = KWP", "Section = RFC 5649 6 example %d" % n, "K = " + kek, "P = " + kd, "C = " + ct, ""]
    write("rfc3394_rfc5649_vectors.txt", "\n".join(out))


if __name__ == "__main__":
    os.makedirs(os.path.realpath(OUT), exist_ok=True)
    for ks in ("128", "192", "256"):
        print(trim_gcm("gcmEncryptExtIV%s.rsp" % ks), trim_gcm("gcmDecrypt%s.rsp" % ks))
    for alg in ("KW", "KWP"):
        for d in ("AE", "AD"):
            for ks in ("128", "192", "256"):
                print(trim_kw("%s_%s_%s.txt" % (alg, d, ks)))
    for n in ("aes_gcm_test", "chacha20_poly1305_test", "aes_wrap_test", "aes_kwp_test"):
        print(wycheproof(n))
    gcm_spec()
    rfc8439()
    rfc_kw()
