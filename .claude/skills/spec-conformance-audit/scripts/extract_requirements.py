#!/usr/bin/env python3
"""Pre-select the normative statements of a plain-text specification.

    python -I extract_requirements.py SPEC.txt --id-prefix RFC9180 [--sections 4,5,7]
                                      [--sha256 HEX] [--format md|json|tsv]

Reads an RFC or Internet-Draft in its plain-text form (paginated or not) and prints one
candidate per sentence, code line or table that a conformance matrix has to account for:

  bcp14   a sentence with a BCP 14 keyword in capitals (MUST, MUST NOT, REQUIRED, SHALL,
          SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY, OPTIONAL). The
          level is the strongest keyword of the sentence. Lower-case "must" is not BCP 14
          (RFC 8174) and is reported as `limit` only if it matches a limit pattern.
  limit   a sentence without a keyword that states a length, range, count, error or
          assumption ("at least", "at most", "exactly", "less than", "no more than",
          "maximum", "minimum", "limit", "bound", "is assumed", "fails", "abort", ...).
  advice  a sentence without a keyword and without a limit pattern that uses a lower-case
          modal verb ("must", "should", "is required", "needs to"): no BCP 14 meaning
          (RFC 8174), but often a requirement in substance.
  code    a line of pseudocode that raises or aborts (`raise`, `abort`, an `if` that leads to
          one), with the function it belongs to.
  table   a table whose caption or content names limits, lengths or bounds.

The script only pre-selects. It never decides whether a candidate is a requirement on the
library; the reader of the surrounding paragraph does (SKILL.md, step 3).

Identifiers: <prefix>-<section>-<letter>, the letters counting the candidates of one section
in document order (a, b, ..., z, aa, ab, ...). They are stable for a given text and a given
version of this script; --sha256 makes sure the text is the one the matrix was built from.

Fail-safe behaviour: a text without a single section heading, a hash mismatch or an
unknown section in --sections ends with exit status 2 and no output, because a silent empty
result would look like "no requirements".

Python 3.8 or newer, standard library only. Run with -I; the input is untrusted text and is
only read, never executed.
"""

import argparse
import hashlib
import json
import re
import sys

BCP14 = ["MUST NOT", "SHALL NOT", "SHOULD NOT", "NOT RECOMMENDED",
         "MUST", "REQUIRED", "SHALL", "SHOULD", "RECOMMENDED", "MAY", "OPTIONAL"]
# Strength order for the level of a sentence with several keywords.
LEVEL_ORDER = ["MUST NOT", "MUST", "REQUIRED", "SHALL NOT", "SHALL", "SHOULD NOT", "SHOULD",
               "NOT RECOMMENDED", "RECOMMENDED", "MAY", "OPTIONAL"]
KEYWORD_RE = re.compile(r"(?<![A-Za-z])(" + "|".join(k.replace(" ", r"\s+") for k in BCP14)
                        + r")(?![A-Za-z])")
LIMIT_RE = re.compile(
    r"\b(at\s+least|at\s+most|exactly|less\s+than|greater\s+than|more\s+than|fewer\s+than|"
    r"no\s+more\s+than|no\s+longer\s+than|no\s+shorter\s+than|up\s+to|maximum|minimum|"
    r"limit(?:s|ed)?|bound(?:s|ed)?|in\s+the\s+range|range\s+of|out\s+of\s+range|"
    r"is\s+assumed|are\s+assumed|never|only\s+once|at\s+most\s+once|"
    r"overflow|exceed(?:s|ed)?|reject(?:s|ed)?|abort(?:s|ed)?|fail(?:s|ed)?\b)", re.I)
# Lower-case modal verbs: no BCP 14 meaning (RFC 8174), but often a requirement in substance.
ADVICE_RE = re.compile(r"\b(must|must\s+not|shall|should|should\s+not|required|is\s+required|"
                       r"are\s+required|has\s+to|have\s+to|needs?\s+to)\b")
TABLE_WORD_RE = re.compile(r"\b(limit|limits|length|lengths|maximum|minimum|bound|bounds|size)\b",
                           re.I)
# Boilerplate of section 2 of every RFC that uses BCP 14.
BOILERPLATE_RE = re.compile(r"key words .{0,200}are to be interpreted as described in", re.I | re.S)

HEADING_RE = re.compile(r"^(?:Appendix\s+)?((?:\d+|[A-Z])(?:\.\d+)*)\.\s{1,3}(\S.*)$")
PAGE_FOOTER_RE = re.compile(r"^\S.*\[Page \d+\]\s*$")
PAGE_HEADER_RE = re.compile(r"^(RFC \d+|Internet-Draft)\s{2,}.*\S\s{2,}\S.*$")
CODE_LINE_RE = re.compile(
    r"^\s*(def |class |raise |return\b|if .*:\s*$|elif .*:\s*$|else:\s*$|while .*:\s*$|"
    r"for .*:\s*$|try:\s*$|except\b)|^\s*[A-Za-z_][\w.\[\]]*\s*(=|\+=|-=|&=|\|=)\s*\S")
TABLE_LINE_RE = re.compile(r"^\s*(\+[=+-]{3,}|\|.*\|\s*$)")
CAPTION_RE = re.compile(r"^\s*Table\s+\d+:\s*(.*\S)\s*$")
RAISE_RE = re.compile(r"\b(raise|abort|Error\b|error\b)")
ABBREV = ("e.g.", "i.e.", "et al.", "cf.", "Sec.", "Fig.", "vs.", "etc.", "resp.", "No.")
# Sections that never hold requirements on an implementation.
SKIP_TITLES = re.compile(r"^(Table of Contents|References|Normative References|"
                         r"Informative References|Acknowledg(e)?ments|Authors'? Addresses?|"
                         r"Contributors|Status of This Memo|Copyright Notice|Abstract)\b", re.I)


class Fatal(Exception):
    pass


def read_lines(path, expected_sha256):
    with open(path, "rb") as fh:
        raw = fh.read()
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 and digest != expected_sha256.lower():
        raise Fatal("%s: SHA-256 %s, expected %s; the text is not the one the matrix was "
                    "built from" % (path, digest, expected_sha256.lower()))
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), digest


def strip_pagination(lines):
    """Remove page footers, form feeds and running headers; join a paragraph that a page
    break split (the line before the break does not end a sentence)."""
    out = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i].replace("\f", "")
        if PAGE_FOOTER_RE.match(line) or (PAGE_HEADER_RE.match(line) and lines[i].startswith(("RFC", "Internet-Draft", "\fRFC", "\fInternet-Draft"))):
            # drop blank lines around the break
            while out and out[-1].strip() == "":
                out.pop()
            j = i + 1
            while j < n and (lines[j].replace("\f", "").strip() == ""
                             or PAGE_HEADER_RE.match(lines[j].replace("\f", ""))):
                j += 1
            prev = out[-1].rstrip() if out else ""
            if prev.endswith((".", ":")) or prev == "":
                out.append("")
            i = j
            continue
        out.append(line)
        i += 1
    return out


def split_sections(lines):
    """Sections of the text: a heading starts at column 0, is a section number ("7.1.3.",
    "A.2.", "Appendix A.") followed by a title without a final period, or one of the
    unnumbered front and back matter titles. Tables of contents are indented in RFCs and
    drafts and therefore never match. Returns dicts with section, title, line, body; body is a
    list of (line number, text)."""
    sections = []
    current = None
    for idx, line in enumerate(lines, 1):
        if line and not line[0].isspace() and len(line.rstrip()) < 80:
            m = HEADING_RE.match(line.rstrip())
            if m and not m.group(2).endswith("."):
                current = {"section": m.group(1), "title": m.group(2).strip(), "line": idx,
                           "body": []}
                sections.append(current)
                continue
            if SKIP_TITLES.match(line.strip()):
                current = {"section": "-", "title": line.strip(), "line": idx, "body": []}
                sections.append(current)
                continue
        if current is not None:
            current["body"].append((idx, line))
    return sections


def blocks(body):
    """Blank-line separated blocks of (lineno, text)."""
    cur = []
    for item in body:
        if item[1].strip() == "":
            if cur:
                yield cur
                cur = []
        else:
            cur.append(item)
    if cur:
        yield cur


def block_kind(block):
    if any(TABLE_LINE_RE.match(t) for _, t in block):
        return "table"
    # Pseudocode: a block with a "def" line, or one where most lines look like code. A prose
    # line may start with "raise" or contain "=", so one such line does not make code.
    if any(re.match(r"^\s*def\s", t) for _, t in block):
        return "code"
    if 2 * sum(1 for _, t in block if CODE_LINE_RE.match(t)) > len(block):
        return "code"
    return "prose"


def split_sentences(text):
    protected = text
    for i, ab in enumerate(ABBREV):
        protected = protected.replace(ab, "\x00%d\x00" % i)
    parts = re.split(r"(?<=[.!?])[\"')\]]?\s+(?=[\"'(\[]?[A-Z0-9])", protected)
    out = []
    for p in parts:
        for i, ab in enumerate(ABBREV):
            p = p.replace("\x00%d\x00" % i, ab)
        p = p.strip()
        if p:
            out.append(p)
    return out


def level_of(keywords):
    norm = [re.sub(r"\s+", " ", k) for k in keywords]
    for lv in LEVEL_ORDER:
        if lv in norm:
            return lv
    return ""


def letters(n):
    s = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(ord("a") + r) + s
    return s


def in_scope(section, wanted):
    if not wanted:
        return True
    return any(section == w or section.startswith(w + ".") for w in wanted)


def candidates(sections, wanted):
    result = []
    for sec in sections:
        if sec["section"] == "-" or SKIP_TITLES.match(sec["title"]) \
                or not in_scope(sec["section"], wanted):
            continue
        found = []
        func = ""
        blist = list(blocks(sec["body"]))
        for bi, block in enumerate(blist):
            kind = block_kind(block)
            first = block[0][0]
            last = block[-1][0]
            if kind == "prose":
                text = " ".join(t.strip() for _, t in block)
                text = re.sub(r"\s+", " ", text)
                # Line of each sentence: search its first words in the block.
                for sent in split_sentences(text):
                    if BOILERPLATE_RE.search(sent):
                        continue
                    kws = KEYWORD_RE.findall(sent)
                    head = re.escape(" ".join(sent.split()[:3]))
                    line = first
                    for ln, t in block:
                        if re.search(head.replace(r"\ ", r"\s+"), t.strip() + " "):
                            line = ln
                            break
                    if kws:
                        found.append({"kind": "bcp14", "level": level_of(kws), "line": line,
                                      "text": sent})
                    elif LIMIT_RE.search(sent):
                        found.append({"kind": "limit", "level": "", "line": line, "text": sent})
                    elif ADVICE_RE.search(sent):
                        found.append({"kind": "advice", "level": "", "line": line, "text": sent})
            elif kind == "code":
                prev = ""
                for ln, t in block:
                    m = re.match(r"^\s*def\s+([\w.<>]+)\s*\(", t)
                    if m:
                        func = m.group(1)
                    if RAISE_RE.search(t):
                        # the condition line right above a raise belongs to it
                        cond = prev.strip() + " " if re.match(r"^\s*(if|elif|while)\s", prev) else ""
                        found.append({"kind": "code", "level": "", "line": ln,
                                      "text": (func + ": " if func else "") + cond + t.strip()})
                    prev = t
            else:
                caption = ""
                if bi + 1 < len(blist):
                    m = CAPTION_RE.match(blist[bi + 1][0][1])
                    if m:
                        caption = m.group(1)
                body = " ".join(t.strip() for _, t in block)
                if TABLE_WORD_RE.search(caption) or (not caption and TABLE_WORD_RE.search(body)):
                    found.append({"kind": "table", "level": "", "line": first,
                                  "text": "Table: %s (lines %d-%d)" % (caption or "untitled", first, last)})
        for i, c in enumerate(found):
            c["section"] = sec["section"]
            c["title"] = sec["title"]
            c["index"] = letters(i)
            result.append(c)
    return result


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("spec", help="plain-text specification")
    ap.add_argument("--id-prefix", required=True, help="for example RFC9180")
    ap.add_argument("--sections", default="", help="comma-separated section numbers (prefix match)")
    ap.add_argument("--sha256", default="", help="expected SHA-256 of the file")
    ap.add_argument("--format", choices=["md", "json", "tsv"], default="md")
    args = ap.parse_args(argv)
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]*$", args.id_prefix):
        raise Fatal("--id-prefix: letters, digits, '.' and '-' only")
    lines, digest = read_lines(args.spec, args.sha256)
    lines = strip_pagination(lines)
    sections = split_sections(lines)
    if not any(s["section"] != "-" for s in sections):
        raise Fatal("%s: no section heading found; not a plain-text RFC or draft?" % args.spec)
    wanted = [w.strip() for w in args.sections.split(",") if w.strip()]
    known = {s["section"] for s in sections if s["section"] != "-"}
    for w in wanted:
        if not any(k == w or k.startswith(w + ".") for k in known):
            raise Fatal("--sections: no section %s in %s" % (w, args.spec))
    cands = candidates(sections, wanted)
    for c in cands:
        c["id"] = "%s-%s-%s" % (args.id_prefix, c["section"], c["index"])
    if args.format == "json":
        json.dump({"spec": args.spec.replace("\\", "/").split("/")[-1], "sha256": digest,
                   "id_prefix": args.id_prefix, "sections": wanted,
                   "candidates": [{k: c[k] for k in ("id", "section", "title", "kind", "level",
                                                     "line", "text")} for c in cands]},
                  sys.stdout, indent=1, ensure_ascii=False)
        sys.stdout.write("\n")
    elif args.format == "tsv":
        for c in cands:
            sys.stdout.write("\t".join([c["id"], c["kind"], c["level"], str(c["line"]),
                                        c["text"].replace("\t", " ")]) + "\n")
    else:
        counts = {}
        for c in cands:
            key = c["level"] or c["kind"]
            counts[key] = counts.get(key, 0) + 1
        sys.stdout.write("# Candidates of %s (SHA-256 %s)\n\n" % (args.id_prefix, digest))
        sys.stdout.write("%d candidates: %s\n\n" % (len(cands), ", ".join(
            "%s %d" % (k, counts[k]) for k in sorted(counts))))
        sys.stdout.write("| ID | Kind | Level | Line | Text |\n|---|---|---|---|---|\n")
        for c in cands:
            sys.stdout.write("| %s | %s | %s | %d | %s |\n" % (
                c["id"], c["kind"], c["level"], c["line"], c["text"].replace("|", "\\|")))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Fatal as exc:
        sys.stderr.write("error: %s\n" % exc)
        sys.exit(2)
    except OSError as exc:
        sys.stderr.write("error: %s\n" % exc)
        sys.exit(2)
