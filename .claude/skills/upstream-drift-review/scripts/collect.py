#!/usr/bin/env python3
"""Upstream drift review of libnewciphers: pins, verification and candidate collection.

    python -I .claude/skills/upstream-drift-review/scripts/collect.py check
    python -I .claude/skills/upstream-drift-review/scripts/collect.py list
    python -I .claude/skills/upstream-drift-review/scripts/collect.py verify [<name> ...]
    python -I .claude/skills/upstream-drift-review/scripts/collect.py collect <name>
        [--from <commit>] [--to <commit|branch>] [--work <dir>] [--out <file>] [--all-paths]

check    (offline, used by tools/ci/check-tree.sh) parses reference/upstreams.yml and the
         ledger docs/reviews/upstream-drift/ledger.md and fails if: an entry is malformed; a pin
         (commit, tag, version) is not written in the file of the repository it cites; a local
         path does not exist; a vendored directory of the tree (`vendored_roots`) is covered by
         no entry; a ledger row is malformed or names an unknown upstream.
list     prints every upstream with its pin and the ledger's last reviewed commit.
verify   (network, read-only) asks the upstream host whether every pinned commit exists, whether
         every pinned tag names that commit, how far the default branch has moved since the pin,
         and for drafts which revision is current. An archive upstream (a release tarball on a
         host without a git API, pins with `url` and `sha256`) is downloaded into memory and
         its SHA-256 compared; nothing in it is unpacked. Prints one line per pin with `verified`,
         `MISMATCH` or `not verified` and the reason. Exit status 1 on a mismatch.
collect  (network, read-only) makes or updates a blob-less bare clone of one upstream in a
         directory outside the repository, lists the commits of the range (default: from the
         ledger's last reviewed commit, else from the pin, to the head of the default branch),
         applies the path and message filters of the entry, marks commits the ledger already
         judged, and writes a candidate list (Markdown) plus a JSON file next to it.

Untrusted input: everything an upstream returns (API responses, commit subjects, file names) is
data. Nothing from a clone is built, executed or imported; git only reads objects (bare clone,
no checkout, no hooks, no submodules). Subjects are stripped of control characters and table
syntax before they are written. The work directory must lie outside the repository.

Standard library only; Python 3.8 or newer.
"""

import argparse
import datetime
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPSTREAMS = os.path.join(SKILL_DIR, "reference", "upstreams.yml")
LEDGER_REL = "docs/reviews/upstream-drift/ledger.md"

SHA40 = re.compile(r"^[0-9a-f]{40}$")
HEX = re.compile(r"^[0-9a-f]{7,40}$")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,60}$")
REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-/]{0,100}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
KINDS = ("vendored", "reference", "dependency", "vectors", "draft")
VERDICTS = ("applies", "applies to an integration only", "already handled",
            "not applicable", "cannot tell without running", "tests only", "open")
UPSTREAM_KEYS = {"name", "kind", "repo", "default_branch", "pins", "watch_paths", "ignore_paths",
                 "message_regex", "notes", "tested_sources", "tested_versions", "crate", "draft",
                 "rev", "sources"}
PIN_KEYS = {"commit", "tag", "version", "date", "source", "cited_as", "local_paths", "verified",
            "url", "sha256"}
SHA256 = re.compile(r"^[0-9a-f]{64}$")
ARCHIVE_MAX = 256 * 1024 * 1024     # largest archive verify downloads
CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def die(msg):
    sys.stderr.write("error: %s\n" % msg)
    sys.exit(2)


def repo_root():
    here = os.path.dirname(os.path.dirname(os.path.dirname(SKILL_DIR)))
    if not os.path.isfile(os.path.join(here, "CMakeLists.txt")):
        die("cannot find the repository root above %s" % SKILL_DIR)
    return here


# ---------------------------------------------------------------------------------------------
# A strict YAML subset: block mappings, block sequences, scalars (plain, '...', "..."), `[]`,
# comments. Anything else (anchors, tags, flow collections, block scalars, tabs) is an error.
# ---------------------------------------------------------------------------------------------

def _strip_comment(s):
    out, q = [], None
    for i, ch in enumerate(s):
        if q:
            out.append(ch)
            if ch == q and not (q == '"' and i > 0 and s[i - 1] == "\\"):
                q = None
        elif ch in "'\"":
            q = ch
            out.append(ch)
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        else:
            out.append(ch)
    if q:
        raise ValueError("unterminated quote")
    return "".join(out).rstrip()


def _scalar(s, where):
    if s == "[]":
        return []
    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            raise ValueError("%s: bad single-quoted scalar" % where)
        return s[1:-1].replace("''", "'")
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            raise ValueError("%s: bad double-quoted scalar" % where)
        body, out, i = s[1:-1], [], 0
        while i < len(body):
            ch = body[i]
            if ch == "\\":
                if i + 1 >= len(body) or body[i + 1] not in '"\\':
                    raise ValueError("%s: only \\\" and \\\\ escapes are allowed" % where)
                out.append(body[i + 1])
                i += 2
            elif ch == '"':
                raise ValueError("%s: unescaped quote inside a double-quoted scalar" % where)
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    if s[:1] in "&*!|>{[%@`":
        raise ValueError("%s: unsupported YAML syntax %r" % (where, s[:10]))
    return s


def load_yaml(path):
    lines = []
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            if "\t" in raw:
                raise ValueError("%s:%d: tab character" % (path, n))
            body = _strip_comment(raw.rstrip("\n"))
            if body.strip():
                lines.append((n, len(body) - len(body.lstrip(" ")), body.strip()))
    pos = [0]

    def block(indent):
        n, ind, text = lines[pos[0]]
        if ind != indent:
            raise ValueError("%s:%d: unexpected indentation" % (path, n))
        return seq(indent) if text.startswith("- ") or text == "-" else mapping(indent)

    def mapping(indent, first=None):
        out = {}
        while pos[0] < len(lines):
            n, ind, text = lines[pos[0]]
            if first is not None:
                text, ind, first = first, indent, None
            elif ind < indent:
                break
            elif ind > indent:
                raise ValueError("%s:%d: unexpected indentation" % (path, n))
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):(?: (.*))?$", text)
            if not m:
                raise ValueError("%s:%d: expected 'key: value'" % (path, n))
            key, val = m.group(1), (m.group(2) or "").strip()
            if key in out:
                raise ValueError("%s:%d: duplicate key %s" % (path, n, key))
            pos[0] += 1
            if val:
                out[key] = _scalar(val, "%s:%d" % (path, n))
            elif pos[0] < len(lines) and lines[pos[0]][1] > indent:
                out[key] = block(lines[pos[0]][1])
            elif (pos[0] < len(lines) and lines[pos[0]][1] == indent
                  and lines[pos[0]][2].startswith("- ")):
                out[key] = seq(indent)
            else:
                out[key] = ""
        return out

    def seq(indent):
        out = []
        while pos[0] < len(lines):
            n, ind, text = lines[pos[0]]
            if ind != indent or not text.startswith("- "):
                if ind > indent:
                    raise ValueError("%s:%d: unexpected indentation" % (path, n))
                break
            item = text[2:].strip()
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*:( |$)", item):
                out.append(mapping(indent + 2, first=item))
            else:
                pos[0] += 1
                out.append(_scalar(item, "%s:%d" % (path, n)))
        return out

    if not lines:
        raise ValueError("%s: empty" % path)
    data = block(0)
    if pos[0] != len(lines):
        raise ValueError("%s:%d: trailing content" % (path, lines[pos[0]][0]))
    return data


# ---------------------------------------------------------------------------------------------
# upstreams.yml
# ---------------------------------------------------------------------------------------------

def as_list(v, where):
    if v in (None, ""):
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ValueError("%s: expected a list of strings" % where)
    return v


def load_upstreams():
    data = load_yaml(UPSTREAMS)
    if not isinstance(data, dict) or not isinstance(data.get("upstreams"), list):
        raise ValueError("upstreams.yml: top level must have 'upstreams:' (a list)")
    ups, seen = [], set()
    for i, u in enumerate(data["upstreams"]):
        where = "upstreams[%d]" % i
        if not isinstance(u, dict):
            raise ValueError("%s: not a mapping" % where)
        name = u.get("name", "")
        if not NAME.match(name) or name in seen:
            raise ValueError("%s: missing, malformed or duplicate name %r" % (where, name))
        seen.add(name)
        where = "upstream %s" % name
        extra = set(u) - UPSTREAM_KEYS
        if extra:
            raise ValueError("%s: unknown field(s) %s" % (where, ", ".join(sorted(extra))))
        if u.get("kind") not in KINDS:
            raise ValueError("%s: kind must be one of %s" % (where, ", ".join(KINDS)))
        if u["kind"] == "draft":
            if not re.match(r"^draft-[a-z0-9-]+$", u.get("draft", "")) or \
               not re.match(r"^\d{2}$", u.get("rev", "")):
                raise ValueError("%s: a draft needs 'draft' (name without revision) and 'rev'" % where)
            u["sources"] = as_list(u.get("sources"), where + ".sources")
            if not u["sources"]:
                raise ValueError("%s: no sources" % where)
        else:
            repo = u.get("repo", "")
            pins0 = u.get("pins") if isinstance(u.get("pins"), list) else []
            u["archive"] = bool(pins0) and all(isinstance(p, dict) and "url" in p for p in pins0)
            if u["archive"]:
                # releases published as archives on a host without a git API: no commit history
                if not re.match(r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9_.~/-]*)?$", repo):
                    raise ValueError("%s: repo must be the https URL of the project's release page" % where)
                if "default_branch" in u:
                    raise ValueError("%s: an archive upstream has no default_branch" % where)
            else:
                if not re.match(r"^https://(github\.com|gitlab\.com)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
                    raise ValueError("%s: repo must be https://github.com/o/r or https://gitlab.com/o/r" % where)
                if not REF.match(u.get("default_branch", "")):
                    raise ValueError("%s: default_branch missing" % where)
        for key in ("watch_paths", "ignore_paths", "tested_versions", "tested_sources"):
            u[key] = as_list(u.get(key), "%s.%s" % (where, key))
        rx = u.get("message_regex", "")
        try:
            re.compile(rx)
        except re.error as e:
            raise ValueError("%s: message_regex: %s" % (where, e))
        pins = u.get("pins", [])
        if pins == "":
            pins = []
        if not isinstance(pins, list):
            raise ValueError("%s: pins must be a list" % where)
        for j, p in enumerate(pins):
            pw = "%s.pins[%d]" % (where, j)
            if not isinstance(p, dict):
                raise ValueError("%s: not a mapping" % pw)
            extra = set(p) - PIN_KEYS
            if extra:
                raise ValueError("%s: unknown field(s) %s" % (pw, ", ".join(sorted(extra))))
            if "commit" in p and not SHA40.match(p["commit"]):
                raise ValueError("%s: commit must be 40 lower-case hex digits" % pw)
            if "commit" not in p and "version" not in p:
                raise ValueError("%s: needs a commit or a version" % pw)
            if ("url" in p) != ("sha256" in p):
                raise ValueError("%s: url and sha256 go together" % pw)
            if "url" in p:
                if not re.match(r"^https://[A-Za-z0-9.-]+/[A-Za-z0-9_.~/%+-]+$", p["url"]):
                    raise ValueError("%s: url must be an https URL of the archive" % pw)
                if not SHA256.match(p["sha256"]):
                    raise ValueError("%s: sha256 must be 64 lower-case hex digits" % pw)
                if "version" not in p or "commit" in p or "tag" in p:
                    raise ValueError("%s: an archive pin has a version, no commit and no tag" % pw)
            if "tag" in p and not REF.match(p["tag"]):
                raise ValueError("%s: bad tag" % pw)
            if "date" in p and not DATE.match(p["date"]):
                raise ValueError("%s: date must be YYYY-MM-DD" % pw)
            if not p.get("source"):
                raise ValueError("%s: source (the file of this repository that records the pin) missing" % pw)
            p["local_paths"] = as_list(p.get("local_paths"), pw + ".local_paths")
            cited = p.get("cited_as", p.get("commit", ""))
            if cited and not (HEX.match(cited) and p.get("commit", "").startswith(cited)):
                raise ValueError("%s: cited_as must be a prefix of commit (7 or more digits)" % pw)
            v = p.get("verified")
            if not isinstance(v, dict) or v.get("result") not in ("verified", "not verified") \
               or not DATE.match(v.get("on", "")) or not v.get("how"):
                raise ValueError("%s: verified needs result (verified | not verified), on and how" % pw)
        if u["kind"] in ("vendored", "dependency", "vectors") and not pins:
            raise ValueError("%s: a %s upstream needs at least one pin" % (where, u["kind"]))
        u["pins"] = pins
        ups.append(u)
    roots = as_list(data.get("vendored_roots"), "vendored_roots")
    return ups, roots


def git_files(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], stdout=subprocess.PIPE,
                         check=True).stdout.decode("utf-8", "replace")
    return [f for f in out.split("\0") if f]


# ---------------------------------------------------------------------------------------------
# ledger
# ---------------------------------------------------------------------------------------------

def _cells(line):
    if not line.startswith("|") or not line.rstrip().endswith("|"):
        return None
    return [c.strip() for c in line.strip()[1:-1].split("|")]


WATCH_KINDS = ("standing condition", "tracking")


def load_ledger(root):
    """Return (state, verdicts, watch) of the ledger; watch are the rows of "Watch items"."""
    path = os.path.join(root, LEDGER_REL)
    state, verdicts, watch, section = {}, [], [], None
    hdr_watch = ["ID", "Upstream", "Kind", "Trigger", "Condition or action", "Source", "State"]
    hdr_state = ["Upstream", "Last reviewed commit", "Reviewed on", "Range", "Findings"]
    hdr_verd = ["ID", "Upstream", "Commits", "Area", "Category", "Verdict", "Local evidence",
                "Action", "State"]
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if line.startswith("## "):
                section = line[3:].strip()
                continue
            cells = _cells(line)
            if cells is None or all(re.match(r"^:?-+:?$", c) for c in cells):
                continue
            where = "%s:%d" % (LEDGER_REL, n)
            if section == "Review state":
                if cells == hdr_state:
                    continue
                if len(cells) != len(hdr_state):
                    raise ValueError("%s: expected %d cells" % (where, len(hdr_state)))
                m = re.match(r"^`([0-9a-f]{40})`$", cells[1])
                if not m or not DATE.match(cells[2]):
                    raise ValueError("%s: last reviewed commit (40 hex in backticks) and date needed" % where)
                if cells[0] in state:
                    raise ValueError("%s: second state row for %s" % (where, cells[0]))
                state[cells[0]] = {"commit": m.group(1), "date": cells[2], "line": n}
            elif section == "Verdicts":
                if cells == hdr_verd:
                    continue
                if len(cells) != len(hdr_verd):
                    raise ValueError("%s: expected %d cells" % (where, len(hdr_verd)))
                commits = re.findall(r"`([0-9a-f]{7,40})`", cells[2])
                if not commits:
                    raise ValueError("%s: no commit in backticks in column Commits" % where)
                if cells[5].strip("*") not in VERDICTS:
                    raise ValueError("%s: verdict %r is not one of: %s" % (where, cells[5], "; ".join(VERDICTS)))
                if not cells[6]:
                    raise ValueError("%s: local evidence is empty" % where)
                verdicts.append({"id": cells[0], "upstream": cells[1], "commits": commits,
                                 "verdict": cells[5].strip("*"), "line": n})
            elif section == "Watch items":
                if cells == hdr_watch:
                    continue
                if len(cells) != len(hdr_watch):
                    raise ValueError("%s: expected %d cells" % (where, len(hdr_watch)))
                if cells[2] not in WATCH_KINDS:
                    raise ValueError("%s: kind %r is not one of: %s" % (where, cells[2], "; ".join(WATCH_KINDS)))
                if not (cells[0] and cells[3] and cells[4] and cells[6]):
                    raise ValueError("%s: ID, trigger, condition and state are needed" % where)
                watch.append({"id": cells[0], "upstream": cells[1], "kind": cells[2],
                              "trigger": cells[3], "state": cells[6], "line": n})
    ids = [v["id"] for v in verdicts] + [w["id"] for w in watch]
    dup = sorted(set(i for i in ids if ids.count(i) > 1))
    if dup:
        raise ValueError("%s: duplicate IDs %s" % (LEDGER_REL, ", ".join(dup)))
    return state, verdicts, watch


# ---------------------------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------------------------

def cmd_check(_args):
    root = repo_root()
    problems = []
    try:
        ups, roots = load_upstreams()
    except (ValueError, OSError) as e:
        print("config  %s" % e)
        return 1
    files = git_files(root)
    fileset = set(files)
    dirs = set()
    for f in files:
        parts = f.split("/")
        for k in range(1, len(parts)):
            dirs.add("/".join(parts[:k]))
    text_cache = {}

    def text(rel):
        if rel not in text_cache:
            try:
                with open(os.path.join(root, rel), encoding="utf-8") as fh:
                    text_cache[rel] = fh.read()
            except OSError:
                text_cache[rel] = None
        return text_cache[rel]

    covered = []
    npins = 0
    for u in ups:
        if u["kind"] == "draft":
            ident = "%s-%s" % (u["draft"], u["rev"])
            for s in u["sources"]:
                t = text(s)
                if t is None or s not in fileset:
                    problems.append("missing   %s: source %s is not a tracked file" % (u["name"], s))
                elif ident not in t:
                    problems.append("pin       %s: %s does not name %s" % (u["name"], s, ident))
            continue
        if u["kind"] == "reference" and u["tested_versions"]:
            srcs = u["tested_sources"]
            texts = [text(x) if x in fileset else None for x in srcs]
            if not srcs or None in texts:
                problems.append("missing   %s: tested_sources %r are not all tracked files" % (u["name"], srcs))
            else:
                for v in u["tested_versions"]:
                    if not any(re.search(r"\b%s\b" % re.escape(v), t) for t in texts):
                        problems.append("pin       %s: no tested_sources file names version %s" % (u["name"], v))
        for p in u["pins"]:
            npins += 1
            t = text(p["source"])
            if t is None or p["source"] not in fileset:
                problems.append("missing   %s: source %s is not a tracked file" % (u["name"], p["source"]))
                continue
            for key in ("tag", "version", "sha256"):
                if key in p and p[key] not in t:
                    problems.append("pin       %s: %s does not contain %s %r" % (u["name"], p["source"], key, p[key]))
            cited = p.get("cited_as", p.get("commit"))
            if cited and cited not in t:
                problems.append("pin       %s: %s does not contain commit %s" % (u["name"], p["source"], cited))
            for lp in p["local_paths"]:
                lp = lp.rstrip("/")
                if lp not in fileset and lp not in dirs:
                    problems.append("missing   %s: local path %s does not exist" % (u["name"], lp))
                covered.append(lp)
    for pattern in roots:
        hits = sorted(d for d in dirs if fnmatch.fnmatchcase(d, pattern))
        if not hits:
            problems.append("config    vendored_roots: %r matches no directory" % pattern)
        for d in hits:
            if not any(d == c or d.startswith(c + "/") for c in covered):
                problems.append("uncovered %s: vendored directory is in no pin's local_paths" % d)
    try:
        state, verdicts, watch = load_ledger(root)
    except (ValueError, OSError) as e:
        problems.append("ledger    %s" % e)
        state, verdicts, watch = {}, [], []
    names = set(u["name"] for u in ups)
    for k, v in state.items():
        if k not in names:
            problems.append("ledger    %s:%d: unknown upstream %s" % (LEDGER_REL, v["line"], k))
    for v in verdicts + watch:
        if v["upstream"] not in names:
            problems.append("ledger    %s:%d: unknown upstream %s" % (LEDGER_REL, v["line"], v["upstream"]))
    if problems:
        print("\n".join(problems))
        return 1
    print("upstream pins: %d upstreams, %d pins recorded where they cite, %d vendored directories "
          "covered, ledger %d state rows, %d verdicts and %d watch items"
          % (len(ups), npins, sum(1 for pt in roots for d in dirs if fnmatch.fnmatchcase(d, pt)),
             len(state), len(verdicts), len(watch)))
    return 0


def cmd_list(_args):
    root = repo_root()
    ups, _ = load_upstreams()
    state, verdicts, watch = load_ledger(root)
    for u in ups:
        st = state.get(u["name"])
        last = "last reviewed %s (%s)" % (st["commit"][:12], st["date"]) if st else "never reviewed"
        nv = sum(1 for v in verdicts if v["upstream"] == u["name"])
        nw = sum(1 for w in watch if w["upstream"] == u["name"])
        if nw:
            last += "; %d watch item%s" % (nw, "" if nw == 1 else "s")
        if u["kind"] == "draft":
            print("%-22s draft      %s-%s; %s; %d verdicts" % (u["name"], u["draft"], u["rev"], last, nv))
            continue
        pins = "; ".join(
            "%s%s%s [%s]" % (p.get("commit", "")[:12], (" " + p["tag"]) if "tag" in p else "",
                             (" " + p["version"]) if "version" in p else "", p["verified"]["result"])
            for p in u["pins"]) or "no pin"
        print("%-22s %-10s %s; %s; %d verdicts" % (u["name"], u["kind"], pins, last, nv))
    return 0


# ---------------------------------------------------------------------------------------------
# network: verify
# ---------------------------------------------------------------------------------------------

def http_json(url, token=None):
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": "upstream-drift-review"})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read(20 * 1024 * 1024).decode("utf-8"))


class Host:
    def __init__(self, repo):
        p = urllib.parse.urlparse(repo)
        self.kind = "github" if p.netloc == "github.com" else "gitlab"
        self.path = p.path.strip("/")

    def get(self, sub):
        if self.kind == "github":
            return http_json("https://api.github.com/repos/%s%s" % (self.path, sub),
                             os.environ.get("GITHUB_TOKEN"))
        return http_json("https://gitlab.com/api/v4/projects/%s%s"
                         % (urllib.parse.quote(self.path, safe=""), sub))

    def commit(self, sha):
        d = self.get("/commits/%s" % sha if self.kind == "github" else "/repository/commits/%s" % sha)
        if self.kind == "github":
            return d["sha"], d["commit"]["committer"]["date"][:10], d["commit"]["author"]["date"][:10], \
                d["commit"]["message"].split("\n", 1)[0]
        return d["id"], d["committed_date"][:10], d["authored_date"][:10], d["title"]

    def tag_commit(self, tag):
        q = urllib.parse.quote(tag, safe="")
        if self.kind == "gitlab":
            return self.get("/repository/tags/%s" % q)["commit"]["id"]
        ref = self.get("/git/ref/tags/%s" % q)["object"]
        for _ in range(5):
            if ref["type"] == "commit":
                return ref["sha"]
            if ref["type"] != "tag":
                raise ValueError("tag points to a %s" % ref["type"])
            ref = self.get("/git/tags/%s" % ref["sha"])["object"]
        raise ValueError("tag chain too long")

    def distance(self, sha, branch):
        """(commits on branch since sha, sha is an ancestor of branch)."""
        if self.kind == "github":
            d = self.get("/compare/%s...%s" % (sha, urllib.parse.quote(branch, safe="")))
            return d["ahead_by"], d["status"] in ("ahead", "identical")
        d = self.get("/repository/compare?from=%s&to=%s&straight=true"
                     % (sha, urllib.parse.quote(branch, safe="")))
        anc = self.get("/repository/merge_base?refs[]=%s&refs[]=%s"
                       % (sha, urllib.parse.quote(branch, safe="")))["id"] == sha
        return len(d.get("commits", [])), anc


def cmd_verify(args):
    ups, _ = load_upstreams()
    if args.names:
        unknown = set(args.names) - set(u["name"] for u in ups)
        if unknown:
            die("unknown upstream(s): %s" % ", ".join(sorted(unknown)))
        ups = [u for u in ups if u["name"] in args.names]
    bad = 0
    for u in ups:
        if u["kind"] == "draft":
            try:
                d = http_json("https://datatracker.ietf.org/doc/%s/doc.json" % u["draft"])
                if not isinstance(d, dict) or not re.match(r"^\d{2}$", str(d.get("rev", ""))):
                    raise ValueError("unexpected datatracker response")
                cur = d["rev"]
                hist = d.get("rev_history") or []
                rfc = sorted(set(str(h.get("name")) for h in hist
                                 if isinstance(h, dict) and str(h.get("name", "")).startswith("rfc")))
                if d.get("state") == "RFC" and not rfc:
                    rfc = ["an RFC"]
                note = "current -%s, state %s%s" % (cur, clean(str(d.get("state")), 40),
                                                    (", published as " + ", ".join(rfc)) if rfc else "")
                status = "verified" if cur == u["rev"] and not rfc else "NEWER"
                print("%-22s %s-%s: %s: %s" % (u["name"], u["draft"], u["rev"], status, note))
            except Exception as e:  # network or shape: report, never pass
                print("%-22s %s-%s: not verified: %s" % (u["name"], u["draft"], u["rev"], e))
            continue
        if u.get("archive"):
            for p in u["pins"]:
                label = "%-22s %s" % (u["name"], p["version"][:24])
                try:
                    req = urllib.request.Request(p["url"], headers={"User-Agent": "upstream-drift-review"})
                    h, n = hashlib.sha256(), 0
                    with urllib.request.urlopen(req, timeout=120) as r:
                        while True:
                            chunk = r.read(1 << 20)
                            if not chunk:
                                break
                            n += len(chunk)
                            if n > ARCHIVE_MAX:
                                raise ValueError("archive larger than %d bytes" % ARCHIVE_MAX)
                            h.update(chunk)
                    if h.hexdigest() != p["sha256"]:
                        print("%s: MISMATCH: SHA-256 of %s is %s" % (label, p["url"], h.hexdigest()))
                        bad = 1
                        continue
                    print("%s: verified: SHA-256 of the archive (%d bytes) as pinned; newer releases: "
                          "compare %s by hand (no commit history)" % (label, n, u["repo"]))
                except Exception as e:
                    print("%s: not verified: %s: %s" % (label, type(e).__name__, str(e)[:200]))
            continue
        host = Host(u["repo"])
        for p in u["pins"]:
            label = "%-22s %s" % (u["name"], p.get("commit", p.get("version", ""))[:12])
            try:
                notes = []
                if u["kind"] == "dependency" and "version" in p and u.get("crate"):
                    crate = http_json("https://crates.io/api/v1/crates/%s" % u["crate"])
                    vers = [v["num"] for v in crate.get("versions", []) if not v.get("yanked")]
                    want = p["version"].lstrip("=")
                    if want not in vers:
                        raise ValueError("crate %s %s not published or yanked" % (u["crate"], want))
                    notes.append("crate %s %s published; newest stable %s"
                                 % (u["crate"], want, crate["crate"].get("max_stable_version")))
                if "tag" in p:
                    tc = host.tag_commit(p["tag"])
                    if "commit" in p and tc != p["commit"]:
                        print("%s: MISMATCH: tag %s names %s" % (label, p["tag"], tc))
                        bad = 1
                        continue
                    notes.append("tag %s -> %s" % (p["tag"], tc if "commit" not in p else "this commit"))
                if "commit" in p:
                    sha, cdate, adate, subj = host.commit(p["commit"])
                    if sha != p["commit"]:
                        print("%s: MISMATCH: host returned %s" % (label, sha))
                        bad = 1
                        continue
                    if "date" in p and p["date"] not in (cdate, adate):
                        notes.append("date in yml %s, author %s, committer %s" % (p["date"], adate, cdate))
                    ahead, anc = host.distance(p["commit"], u["default_branch"])
                    notes.append("%s: %d commits since the pin%s" % (
                        u["default_branch"], ahead, "" if anc else ", PIN NOT AN ANCESTOR of the branch"))
                    notes.append("subject %r" % CTRL.sub("", subj)[:80])
                if not notes:
                    print("%s: not verified: no commit, tag or crate version to check" % label)
                    continue
                print("%s: verified: %s" % (label, "; ".join(notes)))
            except Exception as e:
                print("%s: not verified: %s: %s" % (label, type(e).__name__, str(e)[:200]))
    return bad


# ---------------------------------------------------------------------------------------------
# network: collect
# ---------------------------------------------------------------------------------------------

def git(gitdir, *a, check=True):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="", GIT_CONFIG_NOSYSTEM="1",
               GIT_LFS_SKIP_SMUDGE="1")
    cmd = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
           "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
           "-c", "submodule.recurse=false"]
    if gitdir:
        cmd += ["--git-dir", gitdir]
    r = subprocess.run(cmd + list(a), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    if check and r.returncode != 0:
        die("git %s: %s" % (" ".join(a[:3]), r.stderr.decode("utf-8", "replace").strip()[:500]))
    return r


def clean(s, n=200):
    s = CTRL.sub("", s).replace("|", "/").replace("`", "'").strip()
    return s if len(s) <= n else s[:n - 1] + "~"


def path_match(f, pats):
    for p in pats:
        if p.endswith("/"):
            if f.startswith(p):
                return True
        elif any(ch in p for ch in "*?["):
            if fnmatch.fnmatchcase(f, p):
                return True
        elif f == p:
            return True
    return False


def cmd_collect(args):
    root = os.path.realpath(repo_root())
    ups, _ = load_upstreams()
    u = next((x for x in ups if x["name"] == args.name), None)
    if u is None:
        die("unknown upstream %s" % args.name)
    if u["kind"] == "draft":
        die("%s is a draft: use 'verify %s' (no commit history)" % (u["name"], u["name"]))
    if u.get("archive"):
        die("%s is published as release archives (%s), without a git history: compare the "
            "release list and the changelog of the new release by hand" % (u["name"], u["repo"]))
    work = os.path.realpath(args.work or os.path.join(tempfile.gettempdir(), "upstream-drift"))
    if work == root or work.startswith(root + os.sep):
        die("the work directory %s lies inside the repository; choose one outside" % work)
    os.makedirs(work, exist_ok=True)
    gitdir = os.path.join(work, u["name"] + ".git")
    url = u["repo"] + ".git"
    if os.path.isdir(gitdir):
        have = git(gitdir, "config", "--get", "remote.origin.url").stdout.decode().strip()
        if have != url:
            die("%s is a clone of %s, not %s; remove it or choose another --work" % (gitdir, have, url))
        git(gitdir, "fetch", "--quiet", "--prune", "--tags", "--filter=blob:none", "origin",
            "+refs/heads/*:refs/heads/*")
    else:
        git(None, "clone", "--quiet", "--bare", "--filter=blob:none", "--no-recurse-submodules",
            url, gitdir)
    state, verdicts, watch_items = load_ledger(root)
    pin = next((p["commit"] for p in u["pins"] if "commit" in p), None)
    start = args.start or (state[u["name"]]["commit"] if u["name"] in state else pin)
    origin = "--from" if args.start else ("ledger" if u["name"] in state else "pin")
    if not start:
        die("%s: no ledger entry and no pinned commit; give --from" % u["name"])
    to = args.to or u["default_branch"]
    for ref in (start, to):
        if not REF.match(ref):
            die("bad ref %r" % ref)
    r = git(gitdir, "rev-parse", "--verify", "--quiet", start + "^{commit}", check=False)
    if r.returncode != 0:
        die("start commit %s does not exist upstream" % start)
    start = r.stdout.decode().strip()
    head = git(gitdir, "rev-parse", "--verify", to + "^{commit}").stdout.decode().strip()
    is_anc = git(gitdir, "merge-base", "--is-ancestor", start, head, check=False).returncode == 0
    fmt = "%x1e%H%x1f%P%x1f%aI%x1f%cI%x1f%s"
    log = git(gitdir, "log", "--name-only", "--format=" + fmt, "%s..%s" % (start, head)
              ).stdout.decode("utf-8", "replace")
    judged = {}
    for v in verdicts:
        if v["upstream"] == u["name"]:
            for c in v["commits"]:
                judged[c] = v["id"]
    rx = re.compile(u["message_regex"], re.I) if u.get("message_regex") else None
    watch = [] if args.all_paths else u["watch_paths"]
    ignore = u["ignore_paths"]
    rows, counts = [], {"total": 0, "merges": 0, "candidate": 0, "dropped by path": 0,
                        "only ignored paths": 0, "already judged": 0}
    for rec in log.split("\x1e")[1:]:
        head_line, _, rest = rec.partition("\n")
        f = head_line.split("\x1f")
        if len(f) != 5 or not SHA40.match(f[0]):
            die("unexpected git log output")
        sha, parents, adate, cdate, subj = f
        files = [x for x in rest.split("\n") if x.strip()]
        counts["total"] += 1
        if len(parents.split()) > 1:
            counts["merges"] += 1
            continue
        jid = next((judged[c] for c in judged if sha.startswith(c)), None)
        by_path = [x for x in files if not path_match(x, ignore) and (not watch or path_match(x, watch))]
        by_msg = bool(rx and rx.search(subj))
        if files and all(path_match(x, ignore) for x in files) and not by_msg:
            status = "only ignored paths"
        elif by_path or by_msg:
            status = "candidate"
        else:
            status = "dropped by path"
        if jid:
            counts["already judged"] += 1
        counts[status] += 1
        rows.append({"commit": sha, "author_date": adate[:10], "commit_date": cdate[:10],
                     "subject": clean(subj), "files": [clean(x, 160) for x in files],
                     "matched": ("path" if by_path else "") + ("+message" if by_msg else ""),
                     "status": status, "judged": jid})
    tags = git(gitdir, "tag", "--contains", start, "--merged", head, "--no-merged", start).stdout.decode().split()
    tags = [t for t in tags if REF.match(t)]
    out = args.out or os.path.join(work, "%s-candidates-%s.md" % (u["name"], datetime.date.today()))
    if os.path.realpath(out).startswith(root + os.sep):
        die("refusing to write the candidate list (untrusted upstream text) into the repository")
    meta = {"upstream": u["name"], "repo": u["repo"], "from": start, "from_origin": origin,
            "to": head, "to_ref": to, "from_is_ancestor": is_anc, "pins": [p.get("commit") for p in u["pins"]],
            "watch_paths": watch, "ignore_paths": ignore, "message_regex": u.get("message_regex", ""),
            "counts": counts, "tags_in_range": tags, "date": str(datetime.date.today())}
    with open(out + ".json" if not out.endswith(".json") else out, "w", encoding="utf-8") as fh:
        json.dump({"meta": meta, "commits": rows}, fh, indent=1, sort_keys=True)
    lines = ["# Candidates: %s %s..%s" % (u["name"], start[:12], head[:12]), "",
             "Untrusted data from %s, collected %s. Range from the %s; %s." % (
                 u["repo"], meta["date"], origin,
                 "start is an ancestor of the head" if is_anc else
                 "START IS NOT AN ANCESTOR OF THE HEAD: the range lists the head's commits that the start lacks"),
             "", "Counts: " + ", ".join("%s %d" % kv for kv in counts.items()), "",
             "Tags in the range: " + (", ".join(tags) if tags else "none"), ""]
    mine = [w for w in watch_items if w["upstream"] == u["name"]]
    if mine:
        lines += ["Watch items of the ledger for this upstream (check each against this range):", ""]
        lines += ["- %s (%s): trigger %s; state %s" % (w["id"], w["kind"], w["trigger"], w["state"])
                  for w in mine]
        lines.append("")
    lines += ["| # | Commit | Date | Subject | Matched | Files | Ledger |", "|---|---|---|---|---|---|---|"]
    k = 0
    for row in rows:
        if row["status"] != "candidate":
            continue
        k += 1
        fl = row["files"]
        files = ", ".join(fl[:6]) + (" (+%d)" % (len(fl) - 6) if len(fl) > 6 else "")
        lines.append("| %d | `%s` | %s | %s | %s | %s | %s |" % (
            k, row["commit"][:12], row["commit_date"], row["subject"], row["matched"].lstrip("+"),
            files, row["judged"] or ""))
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("%s: %s..%s (from the %s%s), %s" % (
        u["name"], start[:12], head[:12], origin, "" if is_anc else ", NOT AN ANCESTOR",
        ", ".join("%s %d" % kv for kv in counts.items())))
    print("tags in range: %s" % (", ".join(tags) if tags else "none"))
    for w in mine:
        print("watch item %s (%s): %s" % (w["id"], w["kind"], w["trigger"]))
    print("clone: %s" % gitdir)
    print("candidates: %s" % out)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("check")
    sub.add_parser("list")
    v = sub.add_parser("verify")
    v.add_argument("names", nargs="*")
    c = sub.add_parser("collect")
    c.add_argument("name")
    c.add_argument("--from", dest="start")
    c.add_argument("--to")
    c.add_argument("--work")
    c.add_argument("--out")
    c.add_argument("--all-paths", action="store_true",
                   help="ignore watch_paths (ignore_paths and the message filter still apply)")
    args = ap.parse_args()
    if args.cmd is None:
        ap.print_help()
        return 2
    try:
        return {"check": cmd_check, "list": cmd_list, "verify": cmd_verify,
                "collect": cmd_collect}[args.cmd](args)
    except ValueError as e:
        die(str(e))


if __name__ == "__main__":
    sys.exit(main())
