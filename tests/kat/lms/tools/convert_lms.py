#!/usr/bin/env python3
"""LMS / HSS test vectors (RFC 8554, draft-fluhrer-lms-more-parm-sets-19, NIST ACVP) -> the
record files of tests/kat/lms. Format conversion only: no value is computed, every value is
copied from the document it comes from.

    python -I convert_lms.py fetch   <new or empty directory>
    python -I convert_lms.py convert <directory with the fetched files> <tests/kat/lms>
    python -I convert_lms.py check   <directory with the fetched files> <tests/kat/lms>

fetch    downloads the two IETF documents and, from the pinned commit of
         https://github.com/usnistgov/ACVP-Server, gen-val/json-files/<directory>/
         internalProjection.json of the four directories below and README.md (which holds the
         licence), into a directory that does not exist yet or is empty, and compares each
         SHA-256 with the tables below. Nothing that was downloaded is executed.
convert  writes the six record files and LICENSE.acvp into tests/kat/lms.
check    converts again in memory and compares the result byte for byte with the files in
         tests/kat/lms; then reads every record file back with an independent reader and
         compares every group and every test, field by field, with the source. Exit status 0
         only if all files agree.

Every command first checks the SHA-256 of each source file: the output is a function of the
pinned files alone. The downloaded files are untrusted input. The JSON files are parsed with
the json module and nothing else; every key is checked against the lists below, and an unknown
or missing key, a value of another type or a hex string with another character stops the
conversion. The IETF documents are read as text (RFC 8554: the text file; the draft: its XML
source, whose artwork blocks hold the same lines): inside a section "Test Case <n> Public Key",
"... Message" or "... Signature" every line of the form "[label] <lower-case hex word>
[# comment | |ascii|]" contributes the hex word; the label must be empty or one of LABELS,
anything else stops the conversion. The sections "Test Case <n> Private Key" are not copied (this library does not
generate keys or signatures).

Record format (UTF-8, LF line ends), the one of tools/acvp/convert_xwing_ascon.py:

    # comment lines
    algorithm = LMS                   file level fields
    ...
    group = 1                         a test group (file order)
    <key> = <value>                   the group fields
    tests = 4

    tcId = 1
    <key> = <value>                   the test fields, in the order of the tables below
    end

ACVP files: file fields algorithm, mode, revision, isSample, numberOfTests, groups; group fields
tgId, testType, lmsMode, lmOtsMode, publicKey (an LMS public key, RFC 8554 Section 5.3); test
fields testPassed and reason (sigVer only), messageLength (in bits; the SP800-208 revisions
only), message, signature (an LMS signature, Section 5.4). Not copied: vsId (0 in every file;
checked) and nothing else; there is no "deferred" key in these files. Hex strings are copied
as they are (upper case).

IETF files: file fields source, numberOfTests, groups; one group (group = 1, tests = n); test
fields pk (the HSS public key, RFC 8554 Section 6.2), msg, sig (the HSS signature), in lower
case as in the documents. tcId is the number of the test case in the document.
"""

import hashlib
import json
import os
import re
import sys

ACVP_REPO = "https://github.com/usnistgov/ACVP-Server"
ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_COMMIT_DATE = "2026-12-01"
ACVP_RAW = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/" + ACVP_COMMIT + "/"
README_SHA256 = "46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39"

# (output file, ACVP directory under gen-val/json-files, SHA-256 of its internalProjection.json)
ACVP = (
    ("acvp_lms_sigver.txt", "LMS-sigVer-1.0",
     "298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd"),
    ("acvp_lms_sigver_sp800208.txt", "LMS-sigVer-SP800-208",
     "015bb30cb60d4fb24bc69d0cb074965c5fd10d1c70b01d09a5914d4947e2dedf"),
    ("acvp_lms_siggen.txt", "LMS-sigGen-1.0",
     "32c6d19ce7af41eac61f2cb005c63a2eaaf5bbed2d6942954e23cece4bc2cbdc"),
    ("acvp_lms_siggen_sp800208.txt", "LMS-sigGen-SP800-208",
     "10c3cd4be12a8cf58bf4c3e2cf63b61b88688e7e7a9892eda01373538227968e"),
)

# (output file, local name, URL, SHA-256, source line, number of test cases, kind, page-break
#  lines of a text file)
IETF = (
    ("rfc8554_testcases.txt", "rfc8554.txt", "https://www.rfc-editor.org/rfc/rfc8554.txt",
     "d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055",
     "RFC 8554 (April 2019), Appendix F",
     2, "txt", (r"^McGrew, et al\. ", r"^RFC 8554 ")),
    # The XML source of the draft, the form it was written in. The text rendering of revision
    # 19 (SHA-256 96a87820d650935c1bf29054ff901fdbc38ab18a1703413b1c1425860d0954d2) gives the
    # same values for all four test cases (checked with this parser); in it the signature of
    # test case 4 is indented one column less than the rest, which is why data lines are
    # recognised by their tokens, not by a fixed column.
    ("draft_fluhrer_lms_more_parm_sets_19.txt", "draft-fluhrer-lms-more-parm-sets-19.xml",
     "https://www.ietf.org/archive/id/draft-fluhrer-lms-more-parm-sets-19.xml",
     "e5d4c88485e544064fe2c8502a691183597733045079dbfc0b81cd47fd656c26",
     "draft-fluhrer-lms-more-parm-sets-19 (12 February 2025), Appendix A",
     4, "xml", ()),
)

S, I, B, H = "text", "int", "bool", "hex"
# (mode, revision) -> (group keys, test keys); a key is (name, kind)
MODES = {
    ("sigVer", "1.0"): (
        (("testType", S), ("lmsMode", S), ("lmOtsMode", S), ("publicKey", H)),
        (("testPassed", B), ("reason", S), ("message", H), ("signature", H))),
    ("sigVer", "SP800-208"): (
        (("testType", S), ("lmsMode", S), ("lmOtsMode", S), ("publicKey", H)),
        (("testPassed", B), ("reason", S), ("messageLength", I), ("message", H), ("signature", H))),
    ("sigGen", "1.0"): (
        (("testType", S), ("lmsMode", S), ("lmOtsMode", S), ("publicKey", H)),
        (("message", H), ("signature", H))),
    ("sigGen", "SP800-208"): (
        (("testType", S), ("lmsMode", S), ("lmOtsMode", S), ("publicKey", H)),
        (("messageLength", I), ("message", H), ("signature", H))),
}
TOP_KEYS = {"vsId", "algorithm", "mode", "revision", "isSample", "testGroups"}
HEXDIGITS = frozenset("0123456789ABCDEF")
MAX_LINE = 40000  # the test programs read lines into buffers of 64 KiB

# labels of the IETF test-case sections that are copied
SECTIONS = ("Public Key", "Message", "Signature")
LABELS = re.compile(r"^(|levels|LMS type|LMOTS type|I|K|Message|Nspk|q|C|y\[\d+\]|path\[\d+\])$")
# a data line: an optional label, a lower-case hex word, an optional comment ("# ...") or
# ASCII column ("|...|"); a continuation line has no label
DATA_LINE = re.compile(r"^\s*(?:([A-Za-z][A-Za-z0-9\[\] ]*?)\s+)?([0-9a-f]+)(?:\s+(?:#|\|).*)?$")
HEADER = re.compile(r"^Test Case (\d+) (Private Key|Public Key|Message|Signature)\b")
XML_HEAD = re.compile(r"<t[^>]*>\s*Test Case \d+ ")
XML_SECTION = re.compile(r"<t[^>]*>\s*(?P<head>Test Case \d+ [^<]*?)\s*</t>\s*"
                         r"<artwork[^>]*><!\[CDATA\[(?P<body>.*?)\]\]></artwork>", re.S)


def die(msg):
    raise SystemExit("convert_lms: " + msg)


def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base.
    Every file this script reads or writes is named through this function, with names from
    the fixed tables above only."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        die("refusing to use %r: it is outside %r" % (path, base))
    return path


def read_pinned(srcdir, parts, digest):
    with open(inside(srcdir, *parts), "rb") as f:
        raw = f.read()
    got = hashlib.sha256(raw).hexdigest()
    if got != digest:
        die("%s: SHA-256 %s, expected %s" % ("/".join(parts), got, digest))
    return raw


def text(value, what):
    if not isinstance(value, str) or not value:
        die("%s: not a non-empty string" % what)
    if not all(ch.isascii() and (ch.isalnum() or ch in " -_.,()/") for ch in value) or value != value.strip():
        die("%s: unexpected text %r" % (what, value))
    return value


def hexstr(value, what):
    if not isinstance(value, str) or len(value) % 2 != 0 or not HEXDIGITS.issuperset(value):
        die("%s: not an upper-case hex string of even length" % what)
    return value


def integer(value, what):
    if type(value) is not int or value < 0 or value > 10 ** 7:
        die("%s: not an integer in 0..10^7" % what)
    return value


def boolean(value, what):
    if type(value) is not bool:
        die("%s: not a boolean" % what)
    return "true" if value else "false"


CONVERT = {S: text, I: integer, B: boolean, H: hexstr}


def check_line(line, name):
    if len(line.encode("utf-8")) > MAX_LINE:
        die("%s: a line of %d bytes exceeds MAX_LINE" % (name, len(line.encode("utf-8"))))
    return line


# ---------------------------------------------------------------------------------- ACVP
def parse_acvp(raw, name):
    def no_duplicates(pairs):
        keys = [k for k, _ in pairs]
        if len(set(keys)) != len(keys):
            die("%s: duplicate key in an object" % name)
        return dict(pairs)

    j = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    if not isinstance(j, dict) or set(j) != TOP_KEYS:
        die("%s: unexpected top-level keys" % name)
    if j["algorithm"] != "LMS" or (j["mode"], j["revision"]) not in MODES:
        die("%s: unknown algorithm / mode / revision" % name)
    if integer(j["vsId"], name + " vsId") != 0:
        die("%s: vsId is not 0" % name)
    gkeys, tkeys = MODES[(j["mode"], j["revision"])]
    doc = {"algorithm": "LMS", "mode": j["mode"], "revision": j["revision"],
           "isSample": boolean(j["isSample"], name + " isSample"), "groups": []}
    if not isinstance(j["testGroups"], list) or not j["testGroups"]:
        die("%s: no test groups" % name)
    seen = set()
    for g in j["testGroups"]:
        if not isinstance(g, dict):
            die("%s: a group is not an object" % name)
        tg = integer(g.get("tgId"), name + " tgId")
        where = "%s tgId %d" % (name, tg)
        if set(g) != {k for k, _ in gkeys} | {"tgId", "tests"}:
            die("%s: unexpected group keys" % where)
        group = {"tgId": tg, "tests": []}
        for k, kind in gkeys:
            group[k] = CONVERT[kind](g[k], where + " " + k)
        if not isinstance(g["tests"], list) or not g["tests"]:
            die("%s: no tests" % where)
        for t in g["tests"]:
            if not isinstance(t, dict):
                die("%s: a test is not an object" % where)
            tc = integer(t.get("tcId"), where + " tcId")
            twhere = "%s tcId %d" % (name, tc)
            if tc in seen:
                die("%s: duplicate tcId" % twhere)
            seen.add(tc)
            if set(t) != {k for k, _ in tkeys} | {"tcId"}:
                die("%s: unexpected test keys" % twhere)
            test = {"tcId": tc}
            for k, kind in tkeys:
                test[k] = CONVERT[kind](t[k], twhere + " " + k)
            if "messageLength" in test and test["messageLength"] != 4 * len(test["message"]):
                die("%s: messageLength does not match the message" % twhere)
            group["tests"].append(test)
        doc["groups"].append(group)
    doc["numberOfTests"] = len(seen)
    return doc


def render_acvp(doc, out, acvpdir, digest):
    gkeys, tkeys = MODES[(doc["mode"], doc["revision"])]
    lines = [
        "# NIST ACVP, %s, gen-val/json-files/%s/internalProjection.json" % (ACVP_REPO, acvpdir),
        "# commit %s (%s); SHA-256 of that file: %s" % (ACVP_COMMIT, ACVP_COMMIT_DATE, digest),
        "# Licence: the NIST software notice, see LICENSE.acvp in this directory. This file is a",
        "# changed form of the original: converted by tests/kat/lms/tools/convert_lms.py (format",
        "# conversion only, every test of the file in file order, every value copied unchanged).",
        "# Not copied: vsId. The format is described in that script and in README.md.",
        "algorithm = " + doc["algorithm"],
        "mode = " + doc["mode"],
        "revision = " + doc["revision"],
        "isSample = " + doc["isSample"],
        "numberOfTests = %d" % doc["numberOfTests"],
        "groups = %d" % len(doc["groups"]),
    ]
    for gi, g in enumerate(doc["groups"], 1):
        lines += ["", "group = %d" % gi, "tgId = %d" % g["tgId"]]
        for k, _ in gkeys:
            lines.append("%s = %s" % (k, g[k]))
        lines.append("tests = %d" % len(g["tests"]))
        for t in g["tests"]:
            lines += ["", "tcId = %d" % t["tcId"]]
            for k, _ in tkeys:
                lines.append("%s = %s" % (k, t[k]))
            lines.append("end")
    return ("\n".join(check_line(x, out) for x in lines) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------------- IETF
def data_word(line, where):
    """The hex word of a data line of a test-case section, or None for a title line."""
    d = DATA_LINE.match(line)
    if d is None:
        return None             # a title inside the section ("HSS signature", "sig[0]:", ...)
    label = (d.group(1) or "").strip()
    if not LABELS.match(label):
        die("%s: unexpected label %r" % (where, label))
    if len(d.group(2)) % 2:
        die("%s: hex word of odd length" % where)
    return d.group(2)


def sections_txt(txt, name, page_res):
    """(line number, header text, [(line number, line)]) of every test-case section of an
    RFC text file: from its header line to the next header or to the first line in column 1
    that is not a page header or footer."""
    page = [re.compile(p) for p in page_res]
    out, cur = [], None
    for lineno, line in enumerate(txt.split("\n"), 1):
        line = line.replace("\f", "").rstrip()
        m = HEADER.match(line.strip()) if line.startswith("   Test Case ") else None
        if m:
            cur = (lineno, line.strip(), [])
            out.append(cur)
            continue
        if cur is None or not line:
            continue
        if line[0] != " ":
            if any(p.match(line) for p in page):
                continue        # page footer or header
            cur = None          # the next section of the document: the test cases are over
            continue
        cur[2].append((lineno, line))
    return out


def sections_xml(txt, name):
    """The same for an Internet-Draft in xml2rfc v3 format: every <t> paragraph that is a
    test-case header, followed directly by an <artwork> with a CDATA body."""
    out = []
    for m in XML_SECTION.finditer(txt):
        first = txt.count("\n", 0, m.start("body")) + 1
        body = [(first + i, x.rstrip()) for i, x in enumerate(m.group("body").split("\n"))]
        out.append((txt.count("\n", 0, m.start()) + 1, m.group("head"), body))
    if len(out) != len(XML_HEAD.findall(txt)):
        die("%s: a test-case header is not followed by an artwork" % name)
    return out


def parse_ietf(raw, name, count, kind, page_res):
    """Test cases 1..count of the document: {tcId: {"pk": hex, "msg": hex, "sig": hex}}."""
    try:
        txt = raw.decode("ascii" if kind == "txt" else "utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        die("%s: not %s text" % (name, "ASCII" if kind == "txt" else "UTF-8"))
    secs = sections_txt(txt, name, page_res) if kind == "txt" else sections_xml(txt, name)
    cases = {}
    for lineno, head, body in secs:
        m = HEADER.match(head)
        if m is None:
            die("%s line %d: unexpected header %r" % (name, lineno, head))
        tc, what = int(m.group(1)), m.group(2)
        if not 1 <= tc <= count:
            die("%s line %d: test case %d out of range" % (name, lineno, tc))
        if what not in SECTIONS:
            continue            # a private key: not copied
        field = {"Public Key": "pk", "Message": "msg", "Signature": "sig"}[what]
        if field in cases.setdefault(tc, {}):
            die("%s line %d: second section %r of test case %d" % (name, lineno, what, tc))
        words = [data_word(x, "%s line %d" % (name, n)) for n, x in body if x]
        cases[tc][field] = [w for w in words if w is not None]
    if sorted(cases) != list(range(1, count + 1)):
        die("%s: expected test cases 1..%d, found %r" % (name, count, sorted(cases)))
    out = {}
    for tc in sorted(cases):
        if set(cases[tc]) != {"pk", "msg", "sig"}:
            die("%s: test case %d lacks a section" % (name, tc))
        out[tc] = {k: "".join(v) for k, v in cases[tc].items()}
        if not all(out[tc].values()):
            die("%s: test case %d has an empty section" % (name, tc))
    return out


def render_ietf(cases, out, url, digest, source):
    lines = [
        "# %s, the test cases, from %s" % (source, url),
        "# SHA-256 of that file: %s" % digest,
        "# Licence: IETF Trust Legal Provisions, see README.md in this directory. Extracted by",
        "# tests/kat/lms/tools/convert_lms.py (the hex values of the sections Public Key, Message",
        "# and Signature of every test case, joined in document order, unchanged; the private",
        "# keys are not copied). pk is the HSS public key, sig the HSS signature.",
        "source = " + source,
        "numberOfTests = %d" % len(cases),
        "groups = 1",
        "",
        "group = 1",
        "tests = %d" % len(cases),
    ]
    for tc in sorted(cases):
        lines += ["", "tcId = %d" % tc]
        for k in ("pk", "msg", "sig"):
            lines.append("%s = %s" % (k, cases[tc][k]))
        lines.append("end")
    return ("\n".join(check_line(x, out) for x in lines) + "\n").encode("utf-8")


# ------------------------------------------------------------------- independent reader
def read_back(data, name):
    """Record file -> (file fields, [(group fields, [test fields])]), all values as text."""
    fields, groups = {}, []
    group = test = None
    for lineno, line in enumerate(data.decode("utf-8").split("\n")[:-1], 1):
        where = "%s line %d" % (name, lineno)
        if line == "" or line.startswith("#"):
            continue
        if line == "end":
            if test is None:
                die("%s: 'end' outside a test" % where)
            group[1].append(test)
            test = None
            continue
        key, sep, value = line.partition(" = ")
        if sep == "" or not key or not value:
            die("%s: not a 'key = value' line" % where)
        if key == "group":
            if test is not None or int(value) != len(groups) + 1:
                die("%s: unexpected group line" % where)
            group = ({}, [])
            groups.append(group)
            continue
        if key == "tcId":
            if group is None or test is not None:
                die("%s: unexpected tcId line" % where)
            test = {}
        dst = test if test is not None else (group[0] if group is not None else fields)
        if key in dst:
            die("%s: duplicate key %r" % (where, key))
        dst[key] = value
    if test is not None:
        die("%s: last test has no 'end'" % name)
    if int(fields.get("groups", "-1")) != len(groups):
        die("%s: 'groups' does not match" % name)
    for g, tests in groups:
        if int(g.get("tests", "-1")) != len(tests):
            die("%s: 'tests' of a group does not match" % name)
    if int(fields.get("numberOfTests", "-1")) != sum(len(t) for _, t in groups):
        die("%s: 'numberOfTests' does not match" % name)
    return fields, groups


def compare_acvp(doc, data, name):
    fields, groups = read_back(data, name)
    gkeys, tkeys = MODES[(doc["mode"], doc["revision"])]
    want = {k: doc[k] for k in ("algorithm", "mode", "revision", "isSample")}
    want.update(numberOfTests=str(doc["numberOfTests"]), groups=str(len(doc["groups"])))
    if fields != want or len(groups) != len(doc["groups"]):
        return False
    for (gf, tests), g in zip(groups, doc["groups"]):
        gw = {"tgId": str(g["tgId"]), "tests": str(len(g["tests"]))}
        gw.update({k: str(g[k]) for k, _ in gkeys})
        if gf != gw or len(tests) != len(g["tests"]):
            return False
        for tf, t in zip(tests, g["tests"]):
            tw = {"tcId": str(t["tcId"])}
            tw.update({k: str(t[k]) for k, _ in tkeys})
            if tf != tw:
                return False
    return True


def compare_ietf(cases, source, data, name):
    fields, groups = read_back(data, name)
    if fields != {"source": source, "numberOfTests": str(len(cases)), "groups": "1"}:
        return False
    if len(groups) != 1 or groups[0][0] != {"tests": str(len(cases))}:
        return False
    want = [dict(tcId=str(tc), **cases[tc]) for tc in sorted(cases)]
    return groups[0][1] == want


# ----------------------------------------------------------------------------- commands
def licence(srcdir):
    """LICENSE.acvp: the section "License" of the pinned README.md, unchanged."""
    raw = read_pinned(srcdir, ("README.md",), README_SHA256).decode("utf-8")
    lines = raw.replace("\r\n", "\n").split("\n")
    try:
        start = next(i for i, x in enumerate(lines) if x.rstrip() == "## License")
    except StopIteration:
        die("README.md: no section '## License'")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    body = "\n".join(lines[start + 1:end]).strip("\n")
    if "NIST-developed software" not in body:
        die("README.md: the section 'License' is not the NIST software notice")
    head = ("The NIST ACVP test vectors in this directory (acvp_*.txt) come from %s,\n"
            "commit %s. Their licence is the section \"License\" of README.md\n"
            "at that commit (SHA-256 of README.md: %s), copied here unchanged:\n\n"
            % (ACVP_REPO, ACVP_COMMIT, README_SHA256))
    tail = ("\n\nChanges: the files were converted to the record format of this directory by\n"
            "tests/kat/lms/tools/convert_lms.py (format conversion only; see the header of each file).\n"
            "Source: the National Institute of Standards and Technology (NIST).\n")
    return (head + body + tail).encode("utf-8")


def outputs(srcdir):
    """(output name, bytes, comparison of the bytes read back with the source)."""
    for out, acvpdir, digest in ACVP:
        doc = parse_acvp(read_pinned(srcdir, (acvpdir, "internalProjection.json"), digest), acvpdir)
        data = render_acvp(doc, out, acvpdir, digest)
        yield out, data, (lambda d, doc=doc, out=out: compare_acvp(doc, d, out)), doc["numberOfTests"]
    for out, local, url, digest, source, count, kind, page in IETF:
        cases = parse_ietf(read_pinned(srcdir, (local,), digest), local, count, kind, page)
        data = render_ietf(cases, out, url, digest, source)
        yield out, data, (lambda d, c=cases, s=source, out=out: compare_ietf(c, s, d, out)), len(cases)


def cmd_fetch(dstdir):
    import urllib.request  # only this command uses the network

    if os.path.exists(dstdir) and os.listdir(dstdir):
        die("%r is not empty" % dstdir)
    os.makedirs(dstdir, exist_ok=True)
    todo = [(("README.md",), ACVP_RAW + "README.md", README_SHA256)]
    todo += [((d, "internalProjection.json"), ACVP_RAW + "gen-val/json-files/%s/internalProjection.json" % d, h)
             for _, d, h in ACVP]
    todo += [((local,), url, h) for _, local, url, h, _, _, _, _ in IETF]
    for parts, url, digest in todo:
        with urllib.request.urlopen(url, timeout=120) as r:
            raw = r.read(64 * 1024 * 1024)
        got = hashlib.sha256(raw).hexdigest()
        if got != digest:
            die("%s: SHA-256 %s, expected %s" % (url, got, digest))
        if len(parts) == 2:
            os.makedirs(inside(dstdir, parts[0]), exist_ok=True)
        with open(inside(dstdir, *parts), "wb") as f:
            f.write(raw)
        print("%s  %s" % (digest, url))


def cmd_convert(srcdir, katdir):
    with open(inside(katdir, "LICENSE.acvp"), "wb") as f:
        f.write(licence(srcdir))
    for out, data, _, n in outputs(srcdir):
        with open(inside(katdir, out), "wb") as f:
            f.write(data)
        print("%s  %s  %d bytes, %d tests" % (hashlib.sha256(data).hexdigest(), out, len(data), n))


def cmd_check(srcdir, katdir):
    bad = 0
    with open(inside(katdir, "LICENSE.acvp"), "rb") as f:
        ok = f.read() == licence(srcdir)
    bad += not ok
    print("%-7s LICENSE.acvp" % ("ok" if ok else "DIFFERS"))
    for out, data, compare, n in outputs(srcdir):
        with open(inside(katdir, out), "rb") as f:
            have = f.read()
        same = have == data
        back = compare(have)
        bad += not (same and back)
        print("%-7s %s  %d tests (identical: %s, read back: %s)"
              % ("ok" if same and back else "DIFFERS", out, n, same, back))
    if bad:
        die("%d file(s) differ" % bad)


def main(argv):
    if len(argv) == 3 and argv[1] == "fetch":
        cmd_fetch(argv[2])
    elif len(argv) == 4 and argv[1] == "convert":
        cmd_convert(argv[2], argv[3])
    elif len(argv) == 4 and argv[1] == "check":
        cmd_check(argv[2], argv[3])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
