#!/usr/bin/env python3
"""Convert the official HPKE test vectors into the line-based files of tests/kat/hpke.

    python -I convert.py <cfrg test-vectors.json> <rfc9180.txt> <hpke-pq test-vectors.json> <outdir>

Only the layout changes; no value is computed here except the sequence number of an
encryption record, which the JSON files give only implicitly (seq = nonce XOR base_nonce;
the script checks that this is the index of the record in the JSON array).

rfc9180_cfrg.txt   every vector of the CFRG file whose KEM the library has (all but
                   DHKEM(P-521), kem_id 0x0012, and DHKEM(X448), kem_id 0x0021), every KDF,
                   AEAD and mode. Trimming rule: of the
                   257 encryption records per vector the six with sequence numbers 0, 1, 2, 4,
                   255, 256 are kept (the ones RFC 9180 appendix A prints); every key-schedule
                   value and every export record is kept.
hpke_pq_05.txt     every vector of the hpke-pq file except the one with DHKEM(X448); untrimmed.

The script also parses appendix A of the RFC text and checks that each of its vectors is
identical, field by field, to the JSON vector of the same suite and mode (this includes the
appendix vectors of DHKEM(P-521), which are then not written to the output file).
"""
import json
import os
import re
import sys

KEEP_SEQ = (0, 1, 2, 4, 255, 256)
DROPPED_KEMS = (0x12, 0x21)  # DHKEM(P-521), DHKEM(X448): not in the library
FIELDS = ("mode", "kem_id", "kdf_id", "aead_id", "info", "ikmE", "ikmR", "ikmS", "skEm", "skRm",
          "skSm", "pkEm", "pkRm", "pkSm", "psk", "psk_id", "enc", "shared_secret", "suite_id",
          "key_schedule_context", "secret", "key", "base_nonce", "exporter_secret")


def seq_of(v, e, i):
    if not v.get("base_nonce"):
        return i
    s = int(e["nonce"], 16) ^ int(v["base_nonce"], 16)
    if s != i:
        raise SystemExit("record %d has sequence number %d" % (i, s))
    return s


def emit(out, vectors, keep):
    n = 0
    for v in vectors:
        out.write("count = %d\n" % n)
        n += 1
        for f in FIELDS:
            if f in v:
                out.write("%s = %s\n" % (f, v[f]))
        for i, e in enumerate(v.get("encryptions", [])):
            s = seq_of(v, e, i)
            if keep is not None and s not in keep:
                continue
            out.write("seq = %d\naad = %s\nnonce = %s\npt = %s\nct = %s\n"
                      % (s, e["aad"], e["nonce"], e["pt"], e["ct"]))
        for e in v.get("exports", []):
            out.write("exporter_context = %s\nL = %d\nexported_value = %s\n"
                      % (e["exporter_context"], e["L"], e["exported_value"]))
        out.write("\n")
    return n


def parse_appendix(text):
    """RFC 9180 appendix A -> list of vectors shaped like the JSON ones."""
    start = text.index("\nA.1.  DHKEM")
    end = text.index("\nAcknowledgements\n", start)
    vectors, cur, key, target = [], None, None, None
    for raw in text[start:end].split("\n"):
        line = raw.strip()
        if not line or line.startswith("Barnes, et al.") or line.startswith("RFC 9180"):
            continue
        if re.match(r"A\.\d+\.\d+\.  .*Setup Information", line):
            cur = {"encryptions": [], "exports": []}
            vectors.append(cur)
            target, key = cur, None
            continue
        if re.match(r"A\.\d+\.", line):
            key = None
            continue
        m = re.match(r"([A-Za-z_ ]+):\s*(.*)$", line)
        if m:
            key, val = m.group(1), m.group(2)
            if key == "sequence number":
                target = {"seq": int(val)}
                cur["encryptions"].append(target)
                key = None
            elif key == "exporter_context":
                target = {"exporter_context": val}
                cur["exports"].append(target)
            elif key in ("mode", "kem_id", "kdf_id", "aead_id", "L"):
                target[key] = int(val)
            else:
                target[key] = val
        elif key is not None and re.fullmatch(r"[0-9a-f]+", line):
            target[key] += line
        else:
            raise SystemExit("appendix A: cannot parse %r" % raw)
    return vectors


def check_appendix(appendix, cfrg):
    index = {(v["kem_id"], v["kdf_id"], v["aead_id"], v["mode"]): v for v in cfrg}
    fields = encs = exps = 0
    for a in appendix:
        j = index[(a["kem_id"], a["kdf_id"], a["aead_id"], a["mode"])]
        for k, val in a.items():
            if k in ("encryptions", "exports"):
                continue
            if j[k] != val:
                raise SystemExit("appendix A differs from the JSON file in %s" % k)
            fields += 1
        for e in a["encryptions"]:
            je = j["encryptions"][e["seq"]]
            for k in ("pt", "aad", "nonce", "ct"):
                if je[k] != e[k]:
                    raise SystemExit("appendix A differs from the JSON file in an encryption")
            encs += 1
        for e, je in zip(a["exports"], j["exports"]):
            if (je["exporter_context"], je["L"], je["exported_value"]) != \
                    (e["exporter_context"], e["L"], e["exported_value"]):
                raise SystemExit("appendix A differs from the JSON file in an export")
            exps += 1
    return len(appendix), fields, encs, exps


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


def own_dir_file(path):
    """A file named on the command line: its directory is the base, and the file must really
    be in it (a link that leads elsewhere is refused)."""
    return inside(os.path.dirname(os.path.abspath(path)), os.path.basename(path))


def main():
    cfrg_path, rfc_path, pq_path, outdir = sys.argv[1:5]
    with open(own_dir_file(cfrg_path), encoding="utf-8") as f:
        cfrg = json.load(f)
    with open(own_dir_file(pq_path), encoding="utf-8") as f:
        pq = json.load(f)
    with open(own_dir_file(rfc_path), encoding="utf-8") as f:
        rfc = f.read().replace("\r", "").replace("\f", "")
    print("appendix A == JSON: %d vectors, %d setup values, %d encryptions, %d exports"
          % check_appendix(parse_appendix(rfc), cfrg))
    kept = [v for v in cfrg if v["kem_id"] not in DROPPED_KEMS]
    with open(inside(outdir, "rfc9180_cfrg.txt"), "w", newline="\n") as out:
        out.write(HEADER_CFRG)
        print("rfc9180_cfrg.txt: %d of %d vectors" % (emit(out, kept, KEEP_SEQ), len(cfrg)))
    kept = [v for v in pq if v["kem_id"] != 0x21]
    with open(inside(outdir, "hpke_pq_05.txt"), "w", newline="\n") as out:
        out.write(HEADER_PQ)
        print("hpke_pq_05.txt: %d of %d vectors" % (emit(out, kept, None), len(pq)))


HEADER_CFRG = """\
# RFC 9180 (HPKE) test vectors. Source: test-vectors.json of
# https://github.com/cfrg/draft-irtf-cfrg-hpke, commit b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb.
# Converted by tools/convert.py (layout only). Kept: every vector except DHKEM(X448)
# (kem_id 33) and DHKEM(P-521) (kem_id 18), which this library does not have; of each
# vector the encryptions with sequence numbers 0, 1, 2, 4, 255, 256,
# all key-schedule values and all exports. See README.md.

"""
HEADER_PQ = """\
# PROVISIONAL: test vectors of draft-ietf-hpke-pq-05. Source: test-vectors.json of
# https://github.com/hpkewg/hpke-pq, commit 6433c8fce0b8b749dfc86c1095081a88698ccfab
# (file last changed in 11b5b9541e9976fc9ce25902011d20dacc089066).
# Converted by tools/convert.py (layout only). Kept: every vector except the one with
# DHKEM(X448) (kem_id 33); nothing trimmed. ikmE is the input of the deterministic
# encapsulation (EncapsDerand). See README.md.

"""

if __name__ == "__main__":
    main()
