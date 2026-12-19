"""Extract the test vectors of RFC 4231 (section 4) and RFC 5869 (appendix A, SHA-256 cases)
from the RFC text files into the CAVP-like "Name = value" form the tests read.

usage: python -I rfc_vectors.py <dir with rfc4231.txt, rfc5869.txt> <tests/kat/kdf>
"""
import os
import re
import sys

src, out = sys.argv[1], sys.argv[2]
HEX = re.compile(r"^(?:0x)?([0-9a-f]+)$")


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


def lines(name):
    with open(inside(src, name), "r", encoding="ascii") as f:
        return f.read().replace("\r\n", "\n").split("\n")


def fields(block, names):
    """block: list of text lines. A field starts at 'name = hex' and continues on the
    following lines whose first token is hexadecimal."""
    res = {}
    cur = None
    for ln in block:
        s = ln.strip()
        m = re.match(r"^([A-Za-z0-9-]+)\s*=\s*(.*)$", s)
        if not m and s.startswith("Key  "):  # RFC 4231 test case 3 prints "Key" without "="
            m = re.match(r"^(Key)\s+(.*)$", s)
        if m and m.group(1) in names:
            cur = m.group(1)
            res[cur] = ""
            s = m.group(2).strip()
        elif m:
            cur = None
            continue
        if cur is None or not s:
            if not s:
                cur = None
            continue
        tok = s.split()[0]
        h = HEX.match(tok)
        if h:
            res[cur] += h.group(1)
        else:
            cur = None
    return res


# ---- RFC 4231 ----
L = lines("rfc4231.txt")
starts = [i for i, l in enumerate(L) if re.match(r"^4\.\d\.\s+Test Case \d$", l)]
assert len(starts) == 7, starts
end = next(i for i, l in enumerate(L) if l.startswith("5.  Security Considerations") and i > starts[-1])
cases = []
for n, a in enumerate(starts):
    b = starts[n + 1] if n + 1 < len(starts) else end
    f = fields(L[a:b], ("Key", "Data", "HMAC-SHA-224", "HMAC-SHA-256", "HMAC-SHA-384", "HMAC-SHA-512"))
    assert len(f) == 6, (n, f.keys())
    cases.append(f)
txt = ["#  RFC 4231 (December 2005), section 4, test cases 1-7, extracted from",
       "#  https://www.rfc-editor.org/rfc/rfc4231.txt by a script (no value was typed by hand).",
       "#  Test case 3 prints its key line without '=' in the RFC text; the script accepts that.",
       "#  Layout as in the NIST CAVP file HMAC.rsp. Test case 5 is the truncated one (Tlen = 16).",
       ""]
for hname, hl in (("HMAC-SHA-224", 28), ("HMAC-SHA-256", 32), ("HMAC-SHA-384", 48), ("HMAC-SHA-512", 64)):
    txt += ["[L=%d]" % hl, ""]
    for n, f in enumerate(cases):
        mac = f[hname]
        txt += ["Count = %d" % (n + 1), "Klen = %d" % (len(f["Key"]) // 2), "Tlen = %d" % (len(mac) // 2),
                "Key = " + f["Key"], "Msg = " + f["Data"], "Mac = " + mac, ""]
        assert len(mac) // 2 == (16 if n == 4 else hl), (hname, n)
with open(inside(out, "rfc4231.rsp"), "w", encoding="ascii", newline="\n") as fo:
    fo.write("\n".join(txt))

# ---- RFC 5869 ----
L = lines("rfc5869.txt")
starts = [i for i, l in enumerate(L) if re.match(r"^A\.\d\.\s+Test Case \d$", l)]
assert len(starts) == 7
txt = ["#  RFC 5869 (May 2010), appendix A, test cases 1-3 (the SHA-256 ones; cases 4-7 use SHA-1,",
       "#  which this library does not implement), extracted from",
       "#  https://www.rfc-editor.org/rfc/rfc5869.txt by a script (no value was typed by hand).",
       ""]
kept = 0
for n, a in enumerate(starts):
    b = starts[n + 1] if n + 1 < len(starts) else len(L)
    blk = [l for l in L[a:b] if not l.startswith("Krawczyk") and not l.startswith("RFC 5869")]
    hashname = next(l.split("=")[1].strip() for l in blk if l.strip().startswith("Hash ="))
    if hashname != "SHA-256":
        continue
    f = fields(blk, ("IKM", "salt", "info", "PRK", "OKM"))
    ell = int(next(l.split("=")[1].strip() for l in blk if l.strip().startswith("L ")))
    for k in ("IKM", "salt", "info", "PRK", "OKM"):
        f.setdefault(k, "")
    assert len(f["OKM"]) == 2 * ell and len(f["PRK"]) == 64, (n, f)
    kept += 1
    txt += ["Count = %d" % (n + 1), "Hash = SHA-256", "IKM = " + f["IKM"], "salt = " + f["salt"],
            "info = " + f["info"], "L = %d" % ell, "PRK = " + f["PRK"], "OKM = " + f["OKM"], ""]
assert kept == 3
with open(inside(out, "rfc5869.rsp"), "w", encoding="ascii", newline="\n") as fo:
    fo.write("\n".join(txt))
print("ok")
