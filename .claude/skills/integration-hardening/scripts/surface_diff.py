#!/usr/bin/env python3
"""Compare the offered surface of ncprovider with OpenSSL's default provider.

    python -I .claude/skills/integration-hardening/scripts/surface_diff.py [--check] PROBE.tsv...
    python -I .claude/skills/integration-hardening/scripts/surface_diff.py --headers V1=DIR1 V2=DIR2 ...

Mode 1 reads the output of scripts/surface_probe.c (one file per OpenSSL version; the version
is in its "meta" line) and reports, for every algorithm and TLS group / signature algorithm
that both providers offer under the same name:

  only-default      a parameter in a list of OpenSSL's own implementation that ncprovider's
                    list lacks (for example a key parameter added by a newer OpenSSL);
  type              the same parameter with another data type;
  field             a TLS-GROUP / TLS-SIGALG capability field with another value (for example
                    the DTLS version range), or present on one side only;
  capability-missing  OpenSSL's own provider offers a TLS group or signature algorithm for an
                    algorithm that ncprovider also has, and ncprovider does not offer it;
  only-ncprovider   the reverse of only-default; listed for information, never a failure.

Fields that name the implementing algorithm inside a provider are not compared, because they
are internal fetch names and not seen by a peer: tls-group-name-internal, tls-group-alg,
tls-sigalg-sig-name, tls-sigalg-hash-name, tls-sigalg-keytype.

A difference is accepted only through reference/surface-judgements.json: an entry names the
kind, a regular expression over the algorithm or capability name, the list (or "*"), the
parameter or field, optionally a regular expression the text of the difference must match
("detail", for example the exact values), a status and the reason with its evidence. With --check the exit status
is 1 if a difference that is not judged exists, or if a judgement matches nothing in any of
the given files (a stale judgement hides nothing, but it is reported so that it is removed).

Mode 2 (--headers) compares the provider interface between OpenSSL versions: the function
ids of include/openssl/core_dispatch.h (OSSL_FUNC_*) and the parameter and capability names
of include/openssl/core_names.h (#define OSSL_... "..."), pairwise in the order given. It
prints what each version added and removed. It is a reading aid and never fails.
"""

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_JUDGEMENTS = os.path.join(os.path.dirname(HERE), "reference", "surface-judgements.json")
NOT_COMPARED = {"tls-group-name-internal", "tls-group-alg", "tls-sigalg-sig-name",
                "tls-sigalg-hash-name", "tls-sigalg-keytype"}


def read_probe(path):
    version = None
    params = {}   # (op, prov, alg, list) -> {param: type}
    caps = {}     # (what, prov, name) -> {field: value}
    missing = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            f = line.rstrip("\n").split("\t")
            if f[0] == "meta" and len(f) >= 3 and f[1] == "openssl-version":
                version = f[2]
            elif f[0] in ("keymgmt", "kem", "signature") and len(f) == 6:
                params.setdefault((f[0], f[1], f[2], f[3]), {})[f[4]] = f[5]
            elif f[0] in ("tls-group", "tls-sigalg") and len(f) == 5:
                caps.setdefault((f[0], f[1], f[2]), {})[f[3]] = f[4]
            elif f[0] == "missing" and len(f) == 4:
                missing.append((f[1], f[2], f[3]))
    if version is None:
        raise SystemExit("surface_diff.py: %s has no meta line (not a probe output)" % path)
    return version, params, caps, missing


def differences(params, caps):
    out = []
    algs = {(op, alg, lst) for (op, prov, alg, lst) in params}
    for op, alg, lst in sorted(algs):
        nc = params.get((op, "ncprovider", alg, lst))
        df = params.get((op, "default", alg, lst))
        if nc is None and df is None:
            continue
        # the default provider must have the algorithm at all for a comparison
        has_default = any(k[0] == op and k[1] == "default" and k[2] == alg for k in params)
        has_nc = any(k[0] == op and k[1] == "ncprovider" and k[2] == alg for k in params)
        if not (has_default and has_nc):
            continue
        nc = nc or {}
        df = df or {}
        for p in sorted(set(df) - set(nc)):
            out.append({"kind": op, "name": alg, "list": lst, "item": p, "class": "only-default",
                        "detail": "OpenSSL's own has %s (%s)" % (p, df[p])})
        for p in sorted(set(nc) - set(df)):
            out.append({"kind": op, "name": alg, "list": lst, "item": p, "class": "only-ncprovider",
                        "detail": "only ncprovider has %s (%s)" % (p, nc[p])})
        for p in sorted(set(nc) & set(df)):
            if nc[p] != df[p]:
                out.append({"kind": op, "name": alg, "list": lst, "item": p, "class": "type",
                            "detail": "ncprovider %s, OpenSSL's own %s" % (nc[p], df[p])})
    names = {(what, name) for (what, prov, name) in caps}
    nc_algs = {k[2] for k in params if k[1] == "ncprovider"}
    for what, name in sorted(names):
        nc = caps.get((what, "ncprovider", name))
        df = caps.get((what, "default", name))
        if nc is None and df is not None:
            # OpenSSL's own group / signature algorithm for an algorithm ncprovider has too
            alg = df.get("tls-group-alg" if what == "tls-group" else "tls-sigalg-name")
            if alg in nc_algs:
                out.append({"kind": what, "name": name, "list": "*", "item": "offered",
                            "class": "capability-missing",
                            "detail": "OpenSSL's own offers %s for %s; ncprovider has %s but not this capability" % (
                                name, alg, alg)})
            continue
        if nc is None or df is None:
            continue
        for fld in sorted(set(nc) | set(df)):
            if fld in NOT_COMPARED:
                continue
            a, b = nc.get(fld), df.get(fld)
            if a != b:
                out.append({"kind": what, "name": name, "list": "*", "item": fld, "class": "field",
                            "detail": "ncprovider %s, OpenSSL's own %s" % (
                                "absent" if a is None else a, "absent" if b is None else b)})
    return out


def cap_only(caps, prov):
    names = {}
    for (what, p, name) in caps:
        names.setdefault((what, name), set()).add(p)
    return sorted("%s %s" % k for k, v in names.items() if v == {prov})


def judge(diff, judgements, used):
    for i, j in enumerate(judgements):
        if j["kind"] != diff["kind"] or j["item"] != diff["item"]:
            continue
        if j.get("list", "*") not in ("*", diff["list"]):
            continue
        if j.get("class") and j["class"] != diff["class"]:
            continue
        if not re.fullmatch(j["names"], diff["name"]):
            continue
        if "detail" in j and not re.fullmatch(j["detail"], diff["detail"]):
            continue
        used.add(i)
        return j
    return None


def run_probes(files, judgements_path, check, out):
    judgements = []
    if os.path.exists(judgements_path):
        with open(judgements_path, encoding="utf-8") as fh:
            judgements = json.load(fh)["judgements"]
    used = set()
    hits = {}
    bad = 0
    w = out.append
    w("# Offered surface: ncprovider against OpenSSL's default provider")
    w("")
    w("Generated by `.claude/skills/integration-hardening/scripts/surface_diff.py` from the output of")
    w("`surface_probe` (what the running libcrypto reports for both providers).")
    for path in files:
        version, params, caps, missing = read_probe(path)
        diffs = differences(params, caps)
        w("")
        w("## %s" % version)
        w("")
        common = sorted({k[2] for k in params if k[1] == "default"} & {k[2] for k in params if k[1] == "ncprovider"})
        w("Algorithms both providers offer: %d. Default provider lacks: %d (%s)." % (
            len(common), len({m[2] for m in missing if m[0] == "default"}),
            ", ".join(sorted({m[2] for m in missing if m[0] == "default"})) or "none"))
        w("TLS groups / signature algorithms only ncprovider offers: %s." % (", ".join(cap_only(caps, "ncprovider")) or "none"))
        w("Only the default provider offers: %s." % (", ".join(cap_only(caps, "default")) or "none"))
        w("")
        rows = []
        info = []
        for d in diffs:
            j = judge(d, judgements, used)
            if d["class"] == "only-ncprovider" and j is None:
                info.append(d)
                continue
            if j is None:
                bad += 1
                rows.append(d)
            else:
                k = judgements.index(j)
                hits.setdefault(k, {}).setdefault(version, set()).add(d["name"])
        if rows:
            w("Differences that are not judged:")
            w("")
            w("| Class | Kind | Name | List | Parameter / field | Difference |")
            w("|---|---|---|---|---|---|")
            for d in rows:
                w("| %s | %s | %s | %s | `%s` | %s |" % (
                    d["class"], d["kind"], d["name"], d["list"], d["item"], d["detail"]))
        else:
            w("No difference that is not judged.")
        if info:
            w("")
            w("Only in ncprovider (information): " + "; ".join(
                "%s %s %s `%s`" % (d["kind"], d["name"], d["list"], d["item"]) for d in info))
    if hits:
        w("")
        w("## Judged differences")
        w("")
        w("| Status | Kind | List | Parameter / field | Versions (algorithms) | Reason |")
        w("|---|---|---|---|---|---|")
        for k in sorted(hits):
            j = judgements[k]
            vers = "; ".join("%s (%d)" % (v.split()[1] if v.startswith("OpenSSL ") else v, len(n))
                             for v, n in hits[k].items())
            w("| %s | %s | %s | `%s` | %s | %s |" % (j["status"], j["kind"], j.get("list", "*"), j["item"], vers, j["reason"]))
    stale = [j for i, j in enumerate(judgements) if i not in used]
    if stale:
        w("")
        w("## Judgements that matched nothing")
        w("")
        for j in stale:
            w("- %s %s `%s` (%s)" % (j["kind"], j["names"], j["item"], j["status"]))
    return (1 if (bad or stale) and check else 0), bad, len(stale)


DEF_FUNC = re.compile(r"^\s*#\s*define\s+(OSSL_FUNC_\w+)\s+(\d+)\b", re.M)
DEF_NAME = re.compile(r"^\s*#\s*define\s+(OSSL_\w+)\s+\"([^\"]*)\"", re.M)


def read_headers(d):
    res = {}
    for fn, rx in (("core_dispatch.h", DEF_FUNC), ("core_names.h", DEF_NAME)):
        p = os.path.join(d, "openssl", fn) if os.path.isdir(os.path.join(d, "openssl")) else os.path.join(d, fn)
        if not os.path.exists(p):
            raise SystemExit("surface_diff.py: %s not found" % p)
        with open(p, encoding="utf-8", errors="replace") as fh:
            for m in rx.finditer(fh.read()):
                res[m.group(1)] = m.group(2)
    return res


# The names that concern a provider of key management, KEM, signatures, encoders and TLS
# capabilities; --all lists every name.
RELEVANT = re.compile(r"^OSSL_(FUNC_(KEYMGMT|KEM|SIGNATURE|ENCODER|DECODER|PROVIDER|CORE)_|CAPABILITY_|"
                      r"PKEY_PARAM_(?!RSA_|EC_|DH_|FFC_|DSA_|FIPS_)|SIGNATURE_PARAM_|KEM_PARAM_|ALG_PARAM_|"
                      r"OBJECT_PARAM_|ENCODER_PARAM_|DECODER_PARAM_|PROV_PARAM_(?!.*_CHECK$|.*_DISABLED$))")


def run_headers(pairs, out, everything=False):
    seq = []
    for p in pairs:
        if "=" not in p:
            raise SystemExit("surface_diff.py: --headers takes VERSION=INCLUDE_DIR")
        v, d = p.split("=", 1)
        h = read_headers(d)
        if not everything:
            h = {k: x for k, x in h.items() if RELEVANT.match(k)}
        seq.append((v, h))
    w = out.append
    w("# Provider interface between OpenSSL versions")
    w("")
    w("`OSSL_FUNC_*` ids of core_dispatch.h and `OSSL_*` names of core_names.h, pairwise%s." % (
        "" if everything else "; only the names that concern key management, KEM, signatures, encoders, "
        "decoders and TLS capabilities (--all for every name)"))
    for (va, a), (vb, b) in zip(seq, seq[1:]):
        added = sorted(set(b) - set(a))
        removed = sorted(set(a) - set(b))
        changed = sorted(k for k in set(a) & set(b) if a[k] != b[k])
        w("")
        w("## %s -> %s" % (va, vb))
        w("")
        w("- added (%d): %s" % (len(added), ", ".join("`%s` (%s)" % (k, b[k]) for k in added) or "none"))
        w("- removed (%d): %s" % (len(removed), ", ".join("`%s`" % k for k in removed) or "none"))
        w("- value changed (%d): %s" % (len(changed), ", ".join("`%s` %s -> %s" % (k, a[k], b[k]) for k in changed) or "none"))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--headers", nargs="+", metavar="VERSION=DIR")
    ap.add_argument("--judgements", default=DEFAULT_JUDGEMENTS)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--all", action="store_true", help="--headers: every name, not only those concerning the provider")
    ap.add_argument("--output")
    a = ap.parse_args()
    out = []
    if a.headers:
        rc = run_headers(a.headers, out, a.all)
    elif a.files:
        rc, bad, stale = run_probes(a.files, a.judgements, a.check, out)
        if a.check:
            print("surface_diff.py: %d difference(s) not judged, %d judgement(s) that matched nothing" % (bad, stale),
                  file=sys.stderr)
    else:
        ap.error("give probe files or --headers")
    text = "\n".join(out) + "\n"
    if a.output:
        with open(a.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return rc


if __name__ == "__main__":
    sys.exit(main())
