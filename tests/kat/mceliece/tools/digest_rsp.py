#!/usr/bin/env python3
"""Write (or check) tests/kat/mceliece/kat_<set>.txt from the official Classic McEliece KAT file.

The official known answers (mceliece-kat-20221023.tar.gz, KAT/kem/mceliece<set>/kat_kem.rsp,
classic.mceliece.org/nist.html) are 5.4 MB to 27.4 MB per parameter set, because every record
holds a public key of 261,120 to 1,357,824 bytes. The repository keeps, per set:

    # kem/mceliece<set>                         the header line of the .rsp
    rsp_sha256 = <SHA-256 of the whole .rsp>
    rsp_bytes = <its length>
    records = <number of records>
    count = <i>
    seed = <hex, as in the .rsp>
    pk_sha256 = <SHA-256 of the pk bytes>
    sk_sha256 = <SHA-256 of the sk bytes>
    ct = <hex, as in the .rsp>
    ss = <hex, as in the .rsp>

seed, ct and ss are copied; pk and sk are replaced by the SHA-256 of their bytes. The test
(tests/test_mceliece.c) regenerates every record, compares each field with this file, and
compares the SHA-256 of the regenerated .rsp text with rsp_sha256.

    python -I digest_rsp.py <dir with mceliece*/kat_kem.rsp> <tests/kat/mceliece> [--check]

Only the standard library. The .rsp is parsed strictly: anything unexpected is an error.
"""
import hashlib
import os
import re
import sys

SETS = ("348864", "348864f", "460896", "460896f", "6688128", "6688128f",
        "6960119", "6960119f", "8192128", "8192128f")
HEX = re.compile(r"^[0-9A-F]*$")


def parse(path, ps):
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("ascii")
    lines = text.split("\n")
    if lines[0] != "# kem/mceliece%s" % ps or lines[1] != "":
        raise SystemExit("%s: unexpected header" % path)
    recs, i = [], 2
    while i < len(lines) and lines[i] != "":
        rec = {}
        for key in ("count", "seed", "pk", "sk", "ct", "ss"):
            m = re.match(r"^%s = (.*)$" % key, lines[i])
            if not m:
                raise SystemExit("%s:%d: expected %s" % (path, i + 1, key))
            rec[key] = m.group(1)
            i += 1
        if lines[i] != "":
            raise SystemExit("%s:%d: expected an empty line" % (path, i + 1))
        i += 1
        if rec["count"] != str(len(recs)):
            raise SystemExit("%s: record %s out of order" % (path, rec["count"]))
        for key in ("seed", "pk", "sk", "ct", "ss"):
            if not HEX.match(rec[key]) or len(rec[key]) % 2:
                raise SystemExit("%s: record %s: %s is not hex" % (path, rec["count"], key))
        if len(rec["seed"]) != 96 or len(rec["ss"]) != 64:
            raise SystemExit("%s: record %s: bad seed or ss length" % (path, rec["count"]))
        recs.append(rec)
    if lines[i:] != [""]:
        raise SystemExit("%s: trailing content" % path)
    return raw, recs


def digest_text(ps, raw, recs):
    out = ["# kem/mceliece%s" % ps,
           "rsp_sha256 = %s" % hashlib.sha256(raw).hexdigest(),
           "rsp_bytes = %d" % len(raw),
           "records = %d" % len(recs)]
    for r in recs:
        out += ["count = %s" % r["count"], "seed = %s" % r["seed"],
                "pk_sha256 = %s" % hashlib.sha256(bytes.fromhex(r["pk"])).hexdigest(),
                "sk_sha256 = %s" % hashlib.sha256(bytes.fromhex(r["sk"])).hexdigest(),
                "ct = %s" % r["ct"], "ss = %s" % r["ss"]]
    return "\n".join(out) + "\n"


def main(argv):
    if len(argv) not in (3, 4) or (len(argv) == 4 and argv[3] != "--check"):
        raise SystemExit(__doc__)
    src, dst, check = argv[1], argv[2], len(argv) == 4
    bad = 0
    for ps in SETS:
        raw, recs = parse(os.path.join(src, "mceliece" + ps, "kat_kem.rsp"), ps)
        text = digest_text(ps, raw, recs)
        target = os.path.join(dst, "kat_%s.txt" % ps)
        if check:
            with open(target, "rb") as f:
                same = f.read() == text.encode("ascii")
            print("%s %s" % ("ok  " if same else "DIFF", target))
            bad |= not same
        else:
            with open(target, "wb") as f:
                f.write(text.encode("ascii"))
            print("wrote %s (%d records)" % (target, len(recs)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
