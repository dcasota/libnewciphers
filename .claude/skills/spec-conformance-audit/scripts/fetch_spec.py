#!/usr/bin/env python3
"""Fetch the text of a specification named in reference/spec-map.json.

    python -I fetch_spec.py MODULE SPEC_ID --dest DIR

Downloads the `url` of the specification over HTTPS into DIR/<SPEC_ID>.txt. DIR must not exist
or must be empty: downloaded text is untrusted data and gets a directory of its own, away from
scripts. Nothing in it is executed; the other scripts only read it.

Then the SHA-256 of the file is compared with the `sha256` of spec-map.json:

  * equal             exit status 0; the text is the one the matrix was built from
  * none recorded     exit status 3; the specification has not been audited yet. Record the
                      printed hash in spec-map.json together with the first matrix built from it
  * different         exit status 1; the text changed (an erratum applied, a new draft version
                      behind the same URL, or a corrupted download). The matrix must be checked
                      again against the new text before the hash is replaced

Limits: HTTPS only, at most 8 MiB, 60 s timeout, no redirects to another scheme. Python 3.8 or
newer, standard library only.
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC_MAP = os.path.join(SKILL_DIR, "reference", "spec-map.json")
MAX_BYTES = 8 * 1024 * 1024


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("redirect to a non-HTTPS URL refused: %s" % newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("module")
    ap.add_argument("spec_id")
    ap.add_argument("--dest", required=True, help="new or empty directory for the download")
    a = ap.parse_args(argv)
    with open(SPEC_MAP, encoding="utf-8") as fh:
        spec_map = json.load(fh)
    mod = spec_map["modules"].get(a.module)
    if mod is None:
        sys.stderr.write("error: no module %r in spec-map.json\n" % a.module)
        return 2
    spec = next((s for s in mod["specifications"] if s["id"] == a.spec_id), None)
    if spec is None:
        sys.stderr.write("error: module %s has no specification %r\n" % (a.module, a.spec_id))
        return 2
    url = spec.get("url")
    if not url or not url.lower().startswith("https://"):
        sys.stderr.write("error: %s has no HTTPS url in spec-map.json (%s)\n" % (
            a.spec_id, spec.get("format", "no text source recorded")))
        return 2
    if os.path.exists(a.dest) and (not os.path.isdir(a.dest) or os.listdir(a.dest)):
        sys.stderr.write("error: %s exists and is not an empty directory\n" % a.dest)
        return 2
    os.makedirs(a.dest, exist_ok=True)
    opener = urllib.request.build_opener(_HttpsOnly())
    req = urllib.request.Request(url, headers={"User-Agent": "spec-conformance-audit"})
    with opener.open(req, timeout=60) as resp:
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        sys.stderr.write("error: %s is larger than %d bytes\n" % (url, MAX_BYTES))
        return 2
    path = os.path.join(a.dest, a.spec_id + ".txt")
    with open(path, "wb") as fh:
        fh.write(data)
    digest = hashlib.sha256(data).hexdigest()
    print("%s  %s  (%d bytes from %s)" % (digest, path, len(data), url))
    want = spec.get("sha256")
    if not want:
        print("no sha256 recorded for %s: not audited yet" % a.spec_id)
        return 3
    if want != digest:
        print("CHANGED: spec-map.json records %s; check the matrix against the new text" % want)
        return 1
    print("same text as recorded in spec-map.json")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
