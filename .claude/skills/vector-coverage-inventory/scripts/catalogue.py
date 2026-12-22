#!/usr/bin/env python3
"""Refresh the external catalogue of the vector-coverage inventory.

    python -I .claude/skills/vector-coverage-inventory/scripts/catalogue.py --refresh \
        [--wycheproof-ref <commit|branch>] [--acvp-ref <commit|branch>] [--date YYYY-MM-DD]

Reads, through the GitHub REST API (read-only, no credentials needed; GITHUB_TOKEN is sent if
set, to raise the rate limit):

  * the file names of `testvectors_v1/` of C2SP/wycheproof at the given ref (default: main);
  * the directory names of `gen-val/json-files/` of usnistgov/ACVP-Server at the given ref
    (default: master).

A branch name is resolved to its commit id first, so the catalogue always names a commit.
Writes `reference/catalogue.json` (sorted, deterministic for the same commits and date).
Without --refresh it only prints what the current catalogue contains.

The responses are untrusted data: only names matching a strict character set are kept, and the
script fails if a response does not have the expected shape. Standard library only.
"""

import argparse
import datetime
import json
import os
import re
import sys
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOGUE = os.path.join(SKILL_DIR, "reference", "catalogue.json")
API = "https://api.github.com"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+\-]{0,200}$")
SHA = re.compile(r"^[0-9a-f]{40}$")
REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-/]{0,100}$")


def get(path):
    req = urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "vector-coverage-inventory",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=60) as r:
        if r.status != 200:
            raise RuntimeError("%s: HTTP %d" % (path, r.status))
        return json.loads(r.read(50 * 1024 * 1024).decode("utf-8"))


def commit_of(repo, ref):
    if not REF.match(ref):
        raise ValueError("bad ref %r" % ref)
    if SHA.match(ref):
        return ref
    data = get("/repos/%s/commits/%s" % (repo, ref))
    sha = data.get("sha") if isinstance(data, dict) else None
    if not isinstance(sha, str) or not SHA.match(sha):
        raise RuntimeError("%s@%s: no commit id in the response" % (repo, ref))
    return sha


def wycheproof(ref):
    sha = commit_of("C2SP/wycheproof", ref)
    data = get("/repos/C2SP/wycheproof/git/trees/%s?recursive=1" % sha)
    if not isinstance(data, dict) or not isinstance(data.get("tree"), list):
        raise RuntimeError("wycheproof tree: unexpected response")
    if data.get("truncated"):
        raise RuntimeError("wycheproof tree: the API truncated the listing")
    files = []
    for e in data["tree"]:
        p = e.get("path", "") if isinstance(e, dict) else ""
        if e.get("type") == "blob" and p.startswith("testvectors_v1/") and p.count("/") == 1:
            name = p.split("/", 1)[1]
            if name.endswith(".json") and NAME.match(name):
                files.append(name)
    if not files:
        raise RuntimeError("wycheproof: no file in testvectors_v1/")
    return sha, sorted(set(files))


def acvp(ref):
    sha = commit_of("usnistgov/ACVP-Server", ref)
    data = get("/repos/usnistgov/ACVP-Server/contents/gen-val/json-files?ref=%s" % sha)
    if not isinstance(data, list):
        raise RuntimeError("ACVP-Server: unexpected response")
    dirs = [e["name"] for e in data if isinstance(e, dict) and e.get("type") == "dir"
            and isinstance(e.get("name"), str) and NAME.match(e["name"])]
    if not dirs:
        raise RuntimeError("ACVP-Server: no directory in gen-val/json-files/")
    return sha, sorted(set(dirs))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--refresh", action="store_true", help="fetch and rewrite the catalogue")
    ap.add_argument("--wycheproof-ref", default="main")
    ap.add_argument("--acvp-ref", default="master")
    ap.add_argument("--date", help="date to record (default: today, UTC)")
    ap.add_argument("--output", default=CATALOGUE)
    a = ap.parse_args(argv)
    if not a.refresh:
        with open(a.output, encoding="utf-8") as fh:
            cat = json.load(fh)
        print("Wycheproof %s: %d files; ACVP-Server %s: %d directories; read on %s"
              % (cat["wycheproof"]["commit"], len(cat["wycheproof"]["files"]),
                 cat["acvp"]["commit"], len(cat["acvp"]["directories"]), cat["retrieved"]))
        return 0
    date = a.date or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
        print("catalogue: --date must be YYYY-MM-DD", file=sys.stderr)
        return 2
    try:
        wsha, wfiles = wycheproof(a.wycheproof_ref)
        asha, adirs = acvp(a.acvp_ref)
    except (OSError, ValueError, RuntimeError) as e:
        print("catalogue: %s" % e, file=sys.stderr)
        return 1
    cat = {
        "comment": "External test-vector suites, generated by catalogue.py --refresh. Do not "
                   "edit by hand.",
        "retrieved": date,
        "wycheproof": {"repository": "https://github.com/C2SP/wycheproof",
                       "path": "testvectors_v1/", "commit": wsha, "files": wfiles},
        "acvp": {"repository": "https://github.com/usnistgov/ACVP-Server",
                 "path": "gen-val/json-files/", "commit": asha, "directories": adirs},
    }
    with open(a.output, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(cat, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print("wrote %s: Wycheproof %s (%d files), ACVP-Server %s (%d directories)"
          % (a.output, wsha, len(wfiles), asha, len(adirs)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
