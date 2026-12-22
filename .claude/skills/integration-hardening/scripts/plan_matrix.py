#!/usr/bin/env python3
"""Turn reference/matrix.json into the job matrices of integration-hardening.yml.

    python -I plan_matrix.py reference/matrix.json   >> "$GITHUB_OUTPUT"

Prints three lines, builds=<json>, tests=<json>, sanitize=<json>. Refuses a matrix whose
versions are not release numbers, whose digests are not 64 hex digits, whose compilers are
not gcc/clang, or whose sanitizer versions are not in the matrix: the values end up in cache
keys, file names and command arguments.
"""
import json
import re
import sys

m = json.load(open(sys.argv[1], encoding="utf-8"))
ver_re = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
sha_re = re.compile(r"[0-9a-f]{64}")
opt_re = re.compile(r"[A-Za-z0-9=,_.+ -]*")
ccs = m["compilers"]
if not ccs or any(c not in ("gcc", "clang") for c in ccs):
    sys.exit("plan_matrix.py: compilers must be gcc and/or clang")
sha = {}
for e in m["openssl"]:
    if not ver_re.fullmatch(e["version"]) or not sha_re.fullmatch(e["sha256"]):
        sys.exit("plan_matrix.py: bad entry %r" % (e,))
    if e["version"] in sha:
        sys.exit("plan_matrix.py: %s twice" % e["version"])
    sha[e["version"]] = e["sha256"]
san = m["sanitize"]
if san["compiler"] not in ("gcc", "clang"):
    sys.exit("plan_matrix.py: the sanitizer compiler must be gcc or clang")
for v in san["versions"]:
    if v not in sha:
        sys.exit("plan_matrix.py: sanitizer version %s is not in the matrix" % v)
for mode, opts in san["modes"].items():
    if mode not in ("tsan", "asan") or not opt_re.fullmatch(opts):
        sys.exit("plan_matrix.py: bad sanitizer mode %r" % mode)
# per-version additions to the OpenSSL build of a mode, each with its reason
exc = san.get("exceptions", {})
for v, modes in exc.items():
    if v not in san["versions"]:
        sys.exit("plan_matrix.py: exception for %s, which is not a sanitizer version" % v)
    for mode, e in modes.items():
        if mode not in san["modes"] or not opt_re.fullmatch(e["options"]) or len(e.get("reason", "")) < 40:
            sys.exit("plan_matrix.py: bad exception %s/%s (options, or a reason is missing)" % (v, mode))


def plain(v):
    # exactly the path and key prefix of the job openssl-provider in ci.yml
    return {"version": v, "sha256": sha[v], "variant": "plain", "options": "", "build_cc": "",
            "prefix": "nc-openssl/%s" % v, "cache_prefix": "nc-openssl-%s-%s-ubuntu-24.04" % (v, sha[v])}


def instrumented(v, mode):
    opts = san["modes"][mode]
    extra = exc.get(v, {}).get(mode)
    if extra:
        opts = opts + " " + extra["options"]
    return {"version": v, "sha256": sha[v], "variant": mode, "options": opts,
            "build_cc": san["compiler"], "prefix": "nc-openssl/%s-%s" % (v, mode),
            "cache_prefix": "nc-openssl-%s-%s-%s-ubuntu-24.04" % (v, sha[v], mode)}


builds = [plain(v) for v in sha] + [instrumented(v, mode) for v in san["versions"] for mode in san["modes"]]
tests = [dict(plain(v), cc=c) for v in sha for c in ccs]
sanitize = [dict(instrumented(v, mode), mode=mode) for v in san["versions"] for mode in san["modes"]]
for name, val in (("builds", builds), ("tests", tests), ("sanitize", sanitize)):
    print("%s=%s" % (name, json.dumps(val, separators=(",", ":"))))
