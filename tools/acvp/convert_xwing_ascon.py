#!/usr/bin/env python3
"""NIST ACVP X-Wing and Ascon (SP 800-232) vectors -> the record files of tests/kat/hybrid and
tests/kat/ascon. Format conversion only: no value is computed, every value is copied from the
JSON file it comes from.

    python -I convert_xwing_ascon.py fetch   <new or empty directory>
    python -I convert_xwing_ascon.py convert <directory with the fetched files> <tests/kat>
    python -I convert_xwing_ascon.py check   <directory with the fetched files> <tests/kat>
    python -I convert_xwing_ascon.py table   <directory with the fetched files> <tests/kat>

fetch    downloads gen-val/json-files/<directory>/internalProjection.json of the five
         directories below and README.md (which holds the licence) from the pinned commit of
         https://github.com/usnistgov/ACVP-Server into a directory that does not exist yet or
         is empty, as <directory>/internalProjection.json and README.md, and compares each
         SHA-256 with the table below. Nothing that was downloaded is executed.
convert  writes tests/kat/hybrid/acvp_xwing_*.txt, tests/kat/ascon/acvp_ascon_*.txt and the
         licence files LICENSE.acvp next to them.
check    converts again in memory and compares the result byte for byte with the files in
         tests/kat; then reads the record files back with an independent reader and compares
         every group and every test, field by field, with the JSON. Exit status 0 only if all
         files agree.
table    prints the Markdown tables of the READMEs.

internalProjection.json is the file of a vector set that holds the prompt and the expected
result of each test in one object (prompt.json and expectedResults.json are the same tests
split into the two halves). Every command first checks the SHA-256 of each file against
PINNED: the output is a function of the pinned commit alone.

The JSON files are untrusted input. They are parsed with the json module and nothing else;
every key is checked against the lists below, and an unknown or missing key, a value of
another type or a hex string with another character stops the conversion.

Ascon tests whose bit lengths are not all multiples of 8 (most of them: ACVP draws lengths in
bits) cannot be given to a byte-oriented interface. For them the record has the lengths and a
line "bits = not byte-aligned" and no hex values: the test programs count them as not
applicable with that reason. This keeps the Ascon files at 0.2 MB instead of 6.4 MB; the
omitted values are in the pinned upstream file. Every other test is copied in full.

Record format (UTF-8, LF line ends): as tools/wycheproof/convert_hpke_ascon.py, that is

    # comment lines
    algorithm = Ascon                 file level: algorithm, mode, revision, isSample,
    mode = AEAD128                    numberOfTests, groups
    ...
    group = 1                         a test group (tgId order = file order)
    tgId = 1
    testType = AFT
    direction = encrypt               the group keys of the mode, see MODES
    tests = 60

    tcId = 1
    <key> = <value>                   the test keys of the mode, in the order of MODES
    end

X-WING-encapDecap-1.0 of the same commit is not converted: its data contradict FIPS 203 and
draft-connolly-cfrg-xwing-kem-11 (tests/kat/hybrid/README.md, "ACVP X-Wing encapDecap").

Not copied: "vsId" (42 in every sample file), "deferred" (false in every test; checked) and,
for tests that are not byte-aligned, the hex values (see above). Hex strings are copied as
they are (upper case).
"""

import hashlib
import json
import os
import sys

REPO = "https://github.com/usnistgov/ACVP-Server"
COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
COMMIT_DATE = "2026-12-01"
RAW = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/" + COMMIT + "/"
README_SHA256 = "46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39"

# (scheme directory, output file, ACVP directory under gen-val/json-files, SHA-256 of its
#  internalProjection.json at COMMIT)
PINNED = (
    ("hybrid", "acvp_xwing_keygen.txt", "X-WING-keyGen-1.0",
     "d9f110671dc82c358dca3105d23b9859f7486abc142e120d505f534dd85b982d"),
    ("ascon", "acvp_ascon_aead128.txt", "Ascon-AEAD128-SP800-232",
     "0c5baffbab9000cd2329c1a2670f4d480e4e184c52e49f9c785f9baebeb15b1b"),
    ("ascon", "acvp_ascon_hash256.txt", "Ascon-Hash256-SP800-232",
     "643274a80f256c517c2fbb34fca4eda13b6526d48f6f9387ad22ae6a515d0136"),
    ("ascon", "acvp_ascon_xof128.txt", "Ascon-XOF128-SP800-232",
     "66efeb34ae67c8ea01ef2fade03d9c61c3fc46a4a5c0a75cb5bb11627e66a983"),
    ("ascon", "acvp_ascon_cxof128.txt", "Ascon-CXOF128-SP800-232",
     "a387c6d9254a312a32c7bd23a23db68ec14fd1d8fe1d2854d07977642bd13db6"),
)

S, I, B, H = "text", "int", "bool", "hex"
# (algorithm, mode, revision) -> (group keys, test keys, bit-length keys); a key is
# (name, kind, required). Test keys are written in this order.
MODES = {
    ("X-WING", "keyGen", "1.0"): (
        (("testType", S, True),),
        (("seed", H, True), ("pk", H, True), ("dk", H, True)),
        ()),
    ("Ascon", "AEAD128", "SP800-232"): (
        (("testType", S, True), ("direction", S, True), ("supportsNonceMasking", B, True)),
        (("reason", S, True), ("testPassed", B, False), ("payloadLen", I, True), ("adLen", I, True),
         ("tagLen", I, True), ("key", H, True), ("secondKey", H, False), ("nonce", H, True),
         ("ad", H, True), ("pt", H, True), ("ct", H, True), ("tag", H, True)),
        ("payloadLen", "adLen", "tagLen")),
    ("Ascon", "Hash256", "SP800-232"): (
        (("testType", S, True),),
        (("len", I, True), ("msg", H, True), ("md", H, True)),
        ("len",)),
    ("Ascon", "XOF128", "SP800-232"): (
        (("testType", S, True),),
        (("len", I, True), ("outLen", I, True), ("msg", H, True), ("md", H, True)),
        ("len", "outLen")),
    ("Ascon", "CXOF128", "SP800-232"): (
        (("testType", S, True),),
        (("len", I, True), ("outLen", I, True), ("csLen", I, True), ("msg", H, True),
         ("cs", H, True), ("md", H, True)),
        ("len", "outLen", "csLen")),
}
TOP_KEYS = {"vsId", "algorithm", "mode", "revision", "isSample", "testGroups"}
HEXDIGITS = frozenset("0123456789ABCDEF")
NOT_ALIGNED = "not byte-aligned"
MAX_LINE = 40000  # the test programs read lines into buffers of 64 KiB; see check_line


def die(msg):
    raise SystemExit("convert_xwing_ascon: " + msg)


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
        die("%s: SHA-256 %s, expected %s (not the file of commit %s)" % ("/".join(parts), got, digest, COMMIT))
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


def parse(raw, name):
    def no_duplicates(pairs):
        keys = [k for k, _ in pairs]
        if len(set(keys)) != len(keys):
            die("%s: duplicate key in an object" % name)
        return dict(pairs)

    j = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    if not isinstance(j, dict) or set(j) != TOP_KEYS:
        die("%s: unexpected top-level keys" % name)
    key = (j["algorithm"], j["mode"], j["revision"])
    if key not in MODES:
        die("%s: unknown algorithm / mode / revision %r" % (name, key))
    gkeys, tkeys, bitkeys = MODES[key]
    integer(j["vsId"], name + " vsId")
    doc = {"algorithm": key[0], "mode": key[1], "revision": key[2],
           "isSample": boolean(j["isSample"], name + " isSample"), "groups": []}
    if not isinstance(j["testGroups"], list) or not j["testGroups"]:
        die("%s: no test groups" % name)
    seen = set()
    for g in j["testGroups"]:
        if not isinstance(g, dict):
            die("%s: a group is not an object" % name)
        tg = integer(g.get("tgId"), name + " tgId")
        where = "%s tgId %d" % (name, tg)
        allowed = {k for k, _, _ in gkeys} | {"tgId", "tests"}
        needed = {k for k, _, req in gkeys if req} | {"tgId", "tests"}
        if not needed <= set(g) <= allowed:
            die("%s: unexpected group keys %r" % (where, sorted(set(g) ^ needed)))
        group = {"tgId": tg, "tests": []}
        for k, kind, _ in gkeys:
            if k in g:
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
            allowed = {k for k, _, _ in tkeys} | {"tcId", "deferred"}
            needed = {k for k, _, req in tkeys if req} | {"tcId", "deferred"}
            if not needed <= set(t) <= allowed:
                die("%s: unexpected test keys %r" % (twhere, sorted(set(t) ^ needed)))
            if t["deferred"] is not False:
                die("%s: deferred is not false" % twhere)
            test = {"tcId": tc}
            aligned = all(integer(t[k], twhere + " " + k) % 8 == 0 for k in bitkeys)
            for k, kind, _ in tkeys:
                if k in t:
                    v = CONVERT[kind](t[k], twhere + " " + k)
                    if kind != H or aligned:
                        test[k] = v
            if not aligned:
                test["bits"] = NOT_ALIGNED
            group["tests"].append(test)
        doc["groups"].append(group)
    doc["numberOfTests"] = len(seen)
    return doc


def check_line(line, name):
    if len(line.encode("utf-8")) > MAX_LINE:
        die("%s: a line of %d bytes exceeds MAX_LINE" % (name, len(line.encode("utf-8"))))
    return line


def render(doc, out, acvpdir, digest):
    gkeys, tkeys, _ = MODES[(doc["algorithm"], doc["mode"], doc["revision"])]
    lines = [
        "# NIST ACVP, %s, gen-val/json-files/%s/internalProjection.json" % (REPO, acvpdir),
        "# commit %s (%s); SHA-256 of that file: %s" % (COMMIT, COMMIT_DATE, digest),
        "# Licence: the NIST software notice, see LICENSE.acvp in this directory. This file is a",
        "# changed form of the original: converted by tools/acvp/convert_xwing_ascon.py (format",
        "# conversion only, every test of the file in file order, every value copied unchanged).",
        "# Not copied: vsId, deferred, and the hex values of tests marked 'bits = %s'." % NOT_ALIGNED,
        "# The format is described in that script and in README.md.",
        "algorithm = " + doc["algorithm"],
        "mode = " + doc["mode"],
        "revision = " + doc["revision"],
        "isSample = " + doc["isSample"],
        "numberOfTests = %d" % doc["numberOfTests"],
        "groups = %d" % len(doc["groups"]),
    ]
    for gi, g in enumerate(doc["groups"], 1):
        lines += ["", "group = %d" % gi, "tgId = %d" % g["tgId"]]
        for k, _, _ in gkeys:
            if k in g:
                lines.append("%s = %s" % (k, g[k]))
        lines.append("tests = %d" % len(g["tests"]))
        for t in g["tests"]:
            lines += ["", "tcId = %d" % t["tcId"]]
            for k, _, _ in tkeys:
                if k in t:
                    lines.append("%s = %s" % (k, t[k]))
            if "bits" in t:
                lines.append("bits = " + t["bits"])
            lines.append("end")
    return ("\n".join(check_line(x, out) for x in lines) + "\n").encode("utf-8")


def read_back(data, name, mode_key):
    """Independent reader of a record file -> the same structure as parse()."""
    gkeys, tkeys, _ = MODES[mode_key]
    gnames = {k: kind for k, kind, _ in gkeys}
    tnames = {k: kind for k, kind, _ in tkeys}
    doc = {"groups": []}
    group = test = None
    ngroups = None
    for lineno, line in enumerate(data.decode("utf-8").split("\n")[:-1], 1):
        where = "%s line %d" % (name, lineno)
        if line == "" or line.startswith("#"):
            continue
        if line == "end":
            if test is None:
                die("%s: 'end' outside a test" % where)
            group["tests"].append(test)
            test = None
            continue
        key, sep, value = line.partition(" = ")
        if sep == "":
            key, sep, value = line.partition(" =")
            if sep == "" or value != "":
                die("%s: not a 'key = value' line" % where)
        if key == "group":
            if test is not None or int(value) != len(doc["groups"]) + 1:
                die("%s: unexpected group line" % where)
            group = {"tests": []}
            doc["groups"].append(group)
        elif key == "tcId":
            if group is None or test is not None:
                die("%s: unexpected tcId line" % where)
            test = {"tcId": int(value)}
        elif test is not None:
            if key in tnames:
                test[key] = int(value) if tnames[key] == I else value
            elif key == "bits":
                test[key] = value
            else:
                die("%s: unknown test key %r" % (where, key))
        elif group is not None:
            if key == "tgId":
                group[key] = int(value)
            elif key == "tests":
                group["_count"] = int(value)
            elif key in gnames:
                group[key] = int(value) if gnames[key] == I else value
            else:
                die("%s: unknown group key %r" % (where, key))
        elif key in ("algorithm", "mode", "revision", "isSample"):
            doc[key] = value
        elif key == "numberOfTests":
            doc[key] = int(value)
        elif key == "groups":
            ngroups = int(value)
        else:
            die("%s: unknown file key %r" % (where, key))
    if test is not None:
        die("%s: last test has no 'end'" % name)
    if ngroups != len(doc["groups"]):
        die("%s: 'groups' does not match the number of groups" % name)
    for g in doc["groups"]:
        if g.pop("_count", None) != len(g["tests"]):
            die("%s: 'tests' of a group does not match its number of tests" % name)
    return doc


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
            % (REPO, COMMIT, README_SHA256))
    tail = ("\n\nChanges: the files were converted to the record format of this directory by\n"
            "tools/acvp/convert_xwing_ascon.py (format conversion only; see the header of each file).\n"
            "Source: the National Institute of Standards and Technology (NIST).\n")
    return (head + body + tail).encode("utf-8")


def load_all(srcdir):
    for scheme, out, acvpdir, digest in PINNED:
        raw = read_pinned(srcdir, (acvpdir, "internalProjection.json"), digest)
        doc = parse(raw, acvpdir)
        yield scheme, out, acvpdir, digest, doc, render(doc, out, acvpdir, digest)


def cmd_fetch(dstdir):
    import urllib.request  # only this command uses the network

    if os.path.exists(dstdir) and os.listdir(dstdir):
        die("%r is not empty" % dstdir)
    os.makedirs(dstdir, exist_ok=True)
    todo = [(("README.md",), "README.md", README_SHA256)]
    todo += [((d, "internalProjection.json"), "gen-val/json-files/%s/internalProjection.json" % d, h)
             for _, _, d, h in PINNED]
    for parts, path, digest in todo:
        with urllib.request.urlopen(RAW + path, timeout=120) as r:
            raw = r.read(64 * 1024 * 1024)
        got = hashlib.sha256(raw).hexdigest()
        if got != digest:
            die("%s: SHA-256 %s, expected %s" % (path, got, digest))
        if len(parts) == 2:
            os.makedirs(inside(dstdir, parts[0]), exist_ok=True)
        with open(inside(dstdir, *parts), "wb") as f:
            f.write(raw)
        print("%s  %s" % (digest, path))


def cmd_convert(srcdir, katdir):
    lic = licence(srcdir)
    for scheme in sorted({p[0] for p in PINNED}):
        with open(inside(katdir, scheme, "LICENSE.acvp"), "wb") as f:
            f.write(lic)
    for scheme, out, _, _, _, data in load_all(srcdir):
        with open(inside(katdir, scheme, out), "wb") as f:
            f.write(data)
        print("%s  %s/%s  %d bytes" % (hashlib.sha256(data).hexdigest(), scheme, out, len(data)))


def counts(doc):
    tests = [t for g in doc["groups"] for t in g["tests"]]
    return len(tests), sum("bits" not in t for t in tests)


def cmd_check(srcdir, katdir):
    bad = 0
    lic = licence(srcdir)
    for scheme in sorted({p[0] for p in PINNED}):
        with open(inside(katdir, scheme, "LICENSE.acvp"), "rb") as f:
            ok = f.read() == lic
        bad += not ok
        print("%-7s %s/LICENSE.acvp" % ("ok" if ok else "DIFFERS", scheme))
    for scheme, out, acvpdir, _, doc, data in load_all(srcdir):
        with open(inside(katdir, scheme, out), "rb") as f:
            have = f.read()
        back = read_back(have, out, (doc["algorithm"], doc["mode"], doc["revision"]))
        want = json.loads(json.dumps(doc))
        ok = have == data and back == want
        bad += not ok
        n, full = counts(back)
        print("%-7s %s/%s: %d tests in %d groups, %d with values" % (
            "ok" if ok else "DIFFERS", scheme, out, n, len(back["groups"]), full))
    if bad:
        die("%d file(s) differ from the conversion of the pinned JSON files" % bad)
    print("all %d files are the conversion of commit %s" % (len(PINNED), COMMIT))


def cmd_table(srcdir, katdir):
    print("| File | ACVP directory | Tests | Byte-aligned (run) | Groups | Bytes |")
    print("|---|---|---|---|---|---|")
    rows = []
    for scheme, out, acvpdir, digest, doc, data in load_all(srcdir):
        with open(inside(katdir, scheme, out), "rb") as f:
            if f.read() != data:
                die("%s differs from the conversion; run 'check'" % out)
        n, full = counts(doc)
        print("| `%s/%s` | `%s` | %d | %d | %d | %d |" % (scheme, out, acvpdir, n, full, len(doc["groups"]), len(data)))
        rows.append((acvpdir, digest, out, hashlib.sha256(data).hexdigest()))
    print("\n| `internalProjection.json` of | SHA-256 of the upstream file | SHA-256 of the converted file |")
    print("|---|---|---|")
    for acvpdir, digest, _, mine in rows:
        print("| `%s` | `%s` | `%s` |" % (acvpdir, digest, mine))


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    if len(argv) == 3 and argv[1] == "fetch":
        cmd_fetch(argv[2])
    elif len(argv) == 4 and argv[1] in ("convert", "check", "table"):
        {"convert": cmd_convert, "check": cmd_check, "table": cmd_table}[argv[1]](argv[2], argv[3])
    else:
        die("usage: see the text at the top of this file")


if __name__ == "__main__":
    main(sys.argv)
