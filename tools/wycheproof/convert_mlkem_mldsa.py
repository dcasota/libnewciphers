#!/usr/bin/env python3
"""Project Wycheproof ML-KEM and ML-DSA vectors -> the record files of tests/kat/mlkem and
tests/kat/mldsa. Format conversion only: no value is computed, every string is copied from
the JSON file it comes from.

    python -I convert_mlkem_mldsa.py fetch   <new or empty directory>
    python -I convert_mlkem_mldsa.py convert <directory with the JSON files> <tests/kat>
    python -I convert_mlkem_mldsa.py check   <directory with the JSON files> <tests/kat>
    python -I convert_mlkem_mldsa.py table   <directory with the JSON files> <tests/kat>

fetch    downloads the 21 files and the licence text from the pinned commit of
         https://github.com/C2SP/wycheproof into a directory that does not exist yet or is
         empty, and compares each SHA-256 with the table below. Nothing that was downloaded
         is executed.
convert  writes tests/kat/mlkem/wycheproof_*.txt and tests/kat/mldsa/wycheproof_*.txt.
check    converts again in memory and compares the result byte for byte with the files in
         tests/kat; then reads these files back with an independent reader and compares
         every group and every test, field by field, with the JSON. Exit status 0 only if
         all 21 files agree.
table    prints the Markdown tables of tests/kat/mlkem/README.md and tests/kat/mldsa/README.md.

Every command first checks the SHA-256 of each JSON file against PINNED: the output is a
function of the pinned commit alone (no time stamp, no host name, fixed order).

The JSON files are untrusted input. They are parsed with the json module and nothing else;
every key is checked against the lists below and an unknown key, a value of another type, a
string with a line break or a hex string with another character stops the conversion, so a
changed upstream layout cannot be converted into silently incomplete files.

Record format (UTF-8, LF line ends):

    # comment lines
    algorithm = ML-DSA-44                     file level, once
    schema = mldsa_verify_schema.json
    numberOfTests = 180
    groups = 27
    note = <flag> | <bugType> | <description>     one line per entry of "notes"

    group = 1                                 starts a test group (counted from 1, file order)
    type = MlDsaVerify
    source = <name> | <version>
    publicKey = <hex>                         the key material of the group
    tests = 63                                number of tests of this group

    tcId = 1                                  starts a test
    comment = baseline
    flags = ValidSignature,ManySteps          empty if the test has no flags
    result = valid
    msg = <hex>
    sig = <hex>
    end

A key that is absent in the JSON has no line; a key with an empty string has a line with an
empty value ("ctx = "); the difference matters (an absent ctx and an empty ctx are both the
empty context, an absent mu means that mu cannot be computed). A JSON null (the publicKey of
groups whose private key has a wrong length) is written like an absent key.

Not copied: "header" (two lines of documentation), and the DER encodings of keys that are in
the file in raw form as well: "publicKeyDer" (SubjectPublicKeyInfo) and "privateKeyPkcs8".
"""

import hashlib
import json
import os
import sys

REPO = "https://github.com/C2SP/wycheproof"
COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
COMMIT_DATE = "2026-12-14"
RAW = "https://raw.githubusercontent.com/C2SP/wycheproof/" + COMMIT + "/"
LICENSE_SHA256 = "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd"

# (scheme directory, upstream file in testvectors_v1/, SHA-256 of that file at COMMIT)
PINNED = (
    ("mlkem", "mlkem_512_keygen_seed_test.json", "877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85"),
    ("mlkem", "mlkem_512_encaps_test.json", "85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c"),
    ("mlkem", "mlkem_512_test.json", "18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20"),
    ("mlkem", "mlkem_512_semi_expanded_decaps_test.json", "bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14"),
    ("mlkem", "mlkem_768_keygen_seed_test.json", "fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4"),
    ("mlkem", "mlkem_768_encaps_test.json", "9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713"),
    ("mlkem", "mlkem_768_test.json", "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90"),
    ("mlkem", "mlkem_768_semi_expanded_decaps_test.json", "e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a"),
    ("mlkem", "mlkem_1024_keygen_seed_test.json", "cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5"),
    ("mlkem", "mlkem_1024_encaps_test.json", "da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e"),
    ("mlkem", "mlkem_1024_test.json", "17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a"),
    ("mlkem", "mlkem_1024_semi_expanded_decaps_test.json", "a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c"),
    ("mldsa", "mldsa_44_sign_seed_test.json", "cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd"),
    ("mldsa", "mldsa_44_sign_noseed_test.json", "82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442"),
    ("mldsa", "mldsa_44_verify_test.json", "f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e"),
    ("mldsa", "mldsa_65_sign_seed_test.json", "e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0"),
    ("mldsa", "mldsa_65_sign_noseed_test.json", "a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223"),
    ("mldsa", "mldsa_65_verify_test.json", "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034"),
    ("mldsa", "mldsa_87_sign_seed_test.json", "6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e"),
    ("mldsa", "mldsa_87_sign_noseed_test.json", "911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad"),
    ("mldsa", "mldsa_87_verify_test.json", "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14"),
)

SCHEMAS = ("mlkem_keygen_seed_test_schema.json", "mlkem_encaps_test_schema.json",
           "mlkem_test_schema.json", "mlkem_semi_expanded_decaps_test_schema.json",
           "mldsa_sign_seed_schema.json", "mldsa_sign_noseed_schema.json",
           "mldsa_verify_schema.json")

TOP_KEYS = {"algorithm", "header", "notes", "numberOfTests", "schema", "testGroups"}
NOTE_KEYS = ("bugType", "description")
# group keys: copied as text / copied as hex / not copied (see the module text)
GROUP_TEXT = ("type", "parameterSet")
GROUP_HEX = ("privateSeed", "privateKey", "publicKey")
GROUP_DROPPED = ("publicKeyDer", "privateKeyPkcs8")
# test keys in the order in which they are written
TEST_HEX = ("seed", "ek", "dk", "m", "c", "K", "msg", "ctx", "mu", "rnd", "sig")
TEST_KEYS = {"tcId", "comment", "flags", "result"} | set(TEST_HEX)
RESULTS = ("valid", "invalid", "acceptable")
HEXDIGITS = frozenset("0123456789abcdef")
MAX_LINE = 16000  # the test programs read lines into fixed buffers; see check_line


def die(msg):
    raise SystemExit("convert_mlkem_mldsa: " + msg)


def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base.
    Every file this script reads or writes is named through this function, with names from
    the fixed tables above only."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        die("refusing to use %r: it is outside %r" % (path, base))
    return path


def out_name(upstream):
    return "wycheproof_" + upstream[:-len(".json")] + ".txt"


def read_pinned(srcdir, name, digest):
    with open(inside(srcdir, name), "rb") as f:
        raw = f.read()
    got = hashlib.sha256(raw).hexdigest()
    if got != digest:
        die("%s: SHA-256 %s, expected %s (not the file of commit %s)" % (name, got, digest, COMMIT))
    return raw


def text(value, what):
    """A JSON string that is written on one line."""
    if not isinstance(value, str):
        die("%s: not a string" % what)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value) or " " in value or " " in value:
        die("%s: control character or line break in %r" % (what, value))
    if value != value.strip():
        die("%s: leading or trailing blank in %r" % (what, value))
    return value


def token(value, what):
    """A JSON string used as a name: ASCII letters, digits and - _ . / only."""
    value = text(value, what)
    if not value or not all(ch.isascii() and (ch.isalnum() or ch in "-_./") for ch in value):
        die("%s: unexpected name %r" % (what, value))
    return value


def hexstr(value, what):
    if not isinstance(value, str):
        die("%s: not a string" % what)
    if len(value) % 2 != 0 or not HEXDIGITS.issuperset(value):
        die("%s: not a lower-case hex string of even length" % what)
    return value


def integer(value, what):
    if type(value) is not int or value < 0 or value > 999999:
        die("%s: not an integer in 0..999999" % what)
    return value


def parse(raw, name):
    """JSON text -> checked structure (plain dicts and lists, values as they will be written)."""
    def no_duplicates(pairs):
        keys = [k for k, _ in pairs]
        if len(set(keys)) != len(keys):
            die("%s: duplicate key in an object" % name)
        return dict(pairs)

    j = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    if not isinstance(j, dict) or not set(j) <= TOP_KEYS:
        die("%s: unexpected top-level keys %r" % (name, sorted(set(j) - TOP_KEYS)))
    doc = {"algorithm": token(j["algorithm"], name + " algorithm"),
           "schema": token(j["schema"], name + " schema"),
           "numberOfTests": integer(j["numberOfTests"], name + " numberOfTests"),
           "notes": [], "groups": []}
    if doc["schema"] not in SCHEMAS:
        die("%s: unknown schema %r" % (name, doc["schema"]))
    for line in j.get("header", []):
        text(line, name + " header")
    notes = j.get("notes", {})
    if not isinstance(notes, dict):
        die("%s: notes is not an object" % name)
    for flag, note in notes.items():
        if not isinstance(note, dict) or set(note) != set(NOTE_KEYS):
            die("%s: note %r has unexpected keys" % (name, flag))
        doc["notes"].append((token(flag, name + " note"), token(note["bugType"], name + " bugType"),
                             text(note["description"], name + " note description")))
    if not isinstance(j["testGroups"], list) or not j["testGroups"]:
        die("%s: no test groups" % name)
    seen = set()
    for gi, g in enumerate(j["testGroups"], 1):
        where = "%s group %d" % (name, gi)
        allowed = set(GROUP_TEXT) | set(GROUP_HEX) | set(GROUP_DROPPED) | {"source", "tests"}
        if not isinstance(g, dict) or not set(g) <= allowed:
            die("%s: unexpected keys %r" % (where, sorted(set(g) - allowed)))
        src = g["source"]
        if not isinstance(src, dict) or set(src) != {"name", "version"}:
            die("%s: unexpected source object" % where)
        if " | " in src["name"] or " | " in src["version"]:
            die("%s: source contains the field separator" % where)
        group = {"type": token(g["type"], where + " type"),
                 "source": (text(src["name"], where + " source name"),
                            text(src["version"], where + " source version")),
                 "tests": []}
        if "parameterSet" in g:
            group["parameterSet"] = token(g["parameterSet"], where + " parameterSet")
        for key in GROUP_HEX:
            if key in g and g[key] is not None:
                group[key] = hexstr(g[key], where + " " + key)
            elif key in g and key != "publicKey":
                die("%s: %s is null" % (where, key))
        for key in GROUP_DROPPED:
            if key in g:
                hexstr(g[key], where + " " + key)
        if not isinstance(g["tests"], list) or not g["tests"]:
            die("%s: no tests" % where)
        for t in g["tests"]:
            if not isinstance(t, dict) or not set(t) <= TEST_KEYS:
                die("%s: unexpected test keys %r" % (where, sorted(set(t) - TEST_KEYS)))
            tc = integer(t["tcId"], where + " tcId")
            twhere = "%s tcId %d" % (name, tc)
            if tc in seen:
                die("%s: duplicate tcId" % twhere)
            seen.add(tc)
            test = {"tcId": tc}
            if "comment" in t:
                test["comment"] = text(t["comment"], twhere + " comment")
            flags = t.get("flags", [])
            if not isinstance(flags, list):
                die("%s: flags is not a list" % twhere)
            # A flag need not have an entry in "notes": the ML-DSA verify files use
            # InvalidSignature without one. The test programs know every flag by name and
            # stop at one they do not know.
            test["flags"] = [token(f, twhere + " flag") for f in flags]
            if t["result"] not in RESULTS:
                die("%s: unknown result %r" % (twhere, t["result"]))
            test["result"] = t["result"]
            for key in TEST_HEX:
                if key in t:
                    test[key] = hexstr(t[key], twhere + " " + key)
            group["tests"].append(test)
        doc["groups"].append(group)
    if len(seen) != doc["numberOfTests"]:
        die("%s: %d tests, numberOfTests says %d" % (name, len(seen), doc["numberOfTests"]))
    return doc


def check_line(line, name):
    if len(line.encode("utf-8")) > MAX_LINE:
        die("%s: a line of %d bytes exceeds MAX_LINE" % (name, len(line.encode("utf-8"))))
    return line


def render(doc, name, digest):
    """Checked structure -> the bytes of the record file."""
    out = [
        "# Project Wycheproof, %s, testvectors_v1/%s" % (REPO, name),
        "# commit %s (%s); SHA-256 of that file: %s" % (COMMIT, COMMIT_DATE, digest),
        "# Licence: Apache-2.0, see LICENSE.wycheproof in this directory. This file is a changed form",
        "# of the original: converted by tools/wycheproof/convert_mlkem_mldsa.py (format conversion",
        "# only, every test of the file in file order, every value copied unchanged). Not copied:",
        "# \"header\" and the DER encodings \"publicKeyDer\" / \"privateKeyPkcs8\" of keys that are here",
        "# in raw form. The format is described in that script and in README.md.",
        "algorithm = " + doc["algorithm"],
        "schema = " + doc["schema"],
        "numberOfTests = %d" % doc["numberOfTests"],
        "groups = %d" % len(doc["groups"]),
    ]
    for flag, bug, desc in doc["notes"]:
        out.append("note = %s | %s | %s" % (flag, bug, desc))
    for gi, g in enumerate(doc["groups"], 1):
        out.append("")
        out.append("group = %d" % gi)
        out.append("type = " + g["type"])
        out.append("source = %s | %s" % g["source"])
        if "parameterSet" in g:
            out.append("parameterSet = " + g["parameterSet"])
        for key in GROUP_HEX:
            if key in g:
                out.append("%s = %s" % (key, g[key]))
        out.append("tests = %d" % len(g["tests"]))
        for t in g["tests"]:
            out.append("")
            out.append("tcId = %d" % t["tcId"])
            if "comment" in t:
                out.append("comment = " + t["comment"])
            out.append("flags = " + ",".join(t["flags"]))
            out.append("result = " + t["result"])
            for key in TEST_HEX:
                if key in t:
                    out.append("%s = %s" % (key, t[key]))
            out.append("end")
    return ("\n".join(check_line(line, name) for line in out) + "\n").encode("utf-8")


def read_back(data, name):
    """Independent reader of a record file -> the same structure as parse()."""
    doc = {"notes": [], "groups": []}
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
            if key == "flags":
                test[key] = value.split(",") if value else []
            elif key in ("comment", "result") or key in TEST_HEX:
                test[key] = value
            else:
                die("%s: unknown test key %r" % (where, key))
        elif group is not None:
            if key == "source":
                group[key] = tuple(value.split(" | "))
            elif key == "tests":
                group["_count"] = int(value)
            elif key in GROUP_TEXT or key in GROUP_HEX:
                group[key] = value
            else:
                die("%s: unknown group key %r" % (where, key))
        elif key == "note":
            doc["notes"].append(tuple(value.split(" | ", 2)))
        elif key == "numberOfTests":
            doc[key] = int(value)
        elif key == "groups":
            ngroups = int(value)
        elif key in ("algorithm", "schema"):
            doc[key] = value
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


def load_all(srcdir):
    for scheme, name, digest in PINNED:
        raw = read_pinned(srcdir, name, digest)
        doc = parse(raw, name)
        yield scheme, name, digest, doc, render(doc, name, digest)


def cmd_fetch(dstdir):
    import urllib.request  # only this command uses the network

    if os.path.exists(dstdir) and os.listdir(dstdir):
        die("%r is not empty" % dstdir)
    os.makedirs(dstdir, exist_ok=True)
    todo = [("testvectors_v1/" + name, name, digest) for _, name, digest in PINNED]
    todo.append(("LICENSE", "LICENSE", LICENSE_SHA256))
    for path, name, digest in todo:
        with urllib.request.urlopen(RAW + path, timeout=120) as r:
            raw = r.read(64 * 1024 * 1024)
        got = hashlib.sha256(raw).hexdigest()
        if got != digest:
            die("%s: SHA-256 %s, expected %s" % (path, got, digest))
        with open(inside(dstdir, name), "wb") as f:
            f.write(raw)
        print("%s  %s" % (digest, name))


def cmd_convert(srcdir, katdir):
    for scheme, name, _, _, data in load_all(srcdir):
        dst = inside(katdir, scheme, out_name(name))
        with open(dst, "wb") as f:
            f.write(data)
        print("%s  %s/%s  %d bytes" % (hashlib.sha256(data).hexdigest(), scheme, out_name(name), len(data)))


def cmd_check(srcdir, katdir):
    bad = 0
    for scheme, name, _, doc, data in load_all(srcdir):
        with open(inside(katdir, scheme, out_name(name)), "rb") as f:
            have = f.read()
        back = read_back(have, name)
        ok = have == data and back == doc
        bad += not ok
        print("%-7s %s/%s: %d tests in %d groups" % ("ok" if ok else "DIFFERS", scheme, out_name(name),
                                                    sum(len(g["tests"]) for g in back["groups"]),
                                                    len(back["groups"])))
    if bad:
        die("%d file(s) differ from the conversion of the pinned JSON files" % bad)
    print("all %d files are the conversion of commit %s" % (len(PINNED), COMMIT))


def cmd_table(srcdir, katdir):
    for want in ("mlkem", "mldsa"):
        print("\n%s\n" % want)
        print("| File | Upstream file in `testvectors_v1/` | Tests | valid / invalid | Groups | Bytes |")
        print("|---|---|---|---|---|---|")
        total = 0
        rows = []
        for scheme, name, digest, doc, data in load_all(srcdir):
            if scheme != want:
                continue
            with open(inside(katdir, scheme, out_name(name)), "rb") as f:
                have = f.read()
            if have != data:
                die("%s differs from the conversion; run 'check'" % out_name(name))
            res = [t["result"] for g in doc["groups"] for t in g["tests"]]
            if res.count("acceptable"):
                die("%s has 'acceptable' tests; extend the table" % name)
            total += len(res)
            print("| `%s` | `%s` | %d | %d / %d | %d | %d |" % (
                out_name(name), name, len(res), res.count("valid"), res.count("invalid"),
                len(doc["groups"]), len(data)))
            rows.append((name, digest, out_name(name), hashlib.sha256(data).hexdigest()))
        print("\nTotal: %d tests\n" % total)
        print("| Upstream file | SHA-256 of the upstream file | SHA-256 of the converted file |")
        print("|---|---|---|")
        for name, digest, _, mine in rows:
            print("| `%s` | `%s` | `%s` |" % (name, digest, mine))
        flags = {}
        for scheme, name, digest, doc, data in load_all(srcdir):
            if scheme != want:
                continue
            for g in doc["groups"]:
                for t in g["tests"]:
                    for fl in t["flags"]:
                        flags[fl] = flags.get(fl, 0) + 1
        print("\nFlags: " + ", ".join("`%s` (%d)" % kv for kv in sorted(flags.items())))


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
