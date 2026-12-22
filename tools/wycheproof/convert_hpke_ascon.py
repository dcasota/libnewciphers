#!/usr/bin/env python3
"""Project Wycheproof HPKE and Ascon vectors -> the record files of tests/kat/hpke and
tests/kat/ascon. Format conversion only: no value is computed, every string is copied from
the JSON file it comes from.

    python -I convert_hpke_ascon.py fetch   <new or empty directory>
    python -I convert_hpke_ascon.py convert <directory with the JSON files> <tests/kat>
    python -I convert_hpke_ascon.py check   <directory with the JSON files> <tests/kat>
    python -I convert_hpke_ascon.py table   <directory with the JSON files> <tests/kat>

fetch    downloads the 13 files and the licence text from the pinned commit of
         https://github.com/C2SP/wycheproof into a directory that does not exist yet or is
         empty, and compares each SHA-256 with the table below. Nothing that was downloaded
         is executed.
convert  writes tests/kat/hpke/wycheproof_*.txt and tests/kat/ascon/wycheproof_*.txt.
check    converts again in memory and compares the result byte for byte with the files in
         tests/kat; then reads these files back with an independent reader and compares
         every group and every test, field by field, with the JSON. Exit status 0 only if
         all 13 files agree.
table    prints the Markdown tables of tests/kat/hpke/README.md and tests/kat/ascon/README.md.

Every command first checks the SHA-256 of each JSON file against PINNED: the output is a
function of the pinned commit alone (no time stamp, no host name, fixed order).

The JSON files are untrusted input. They are parsed with the json module and nothing else;
every key is checked against the lists below, and an unknown key, a value of another type, a
string with a line break or a hex string with another character stops the conversion, so a
changed upstream layout cannot be converted into silently incomplete files.

Record format (UTF-8, LF line ends):

    # comment lines
    algorithm = HPKE                          file level, once
    schema = hpke_decrypt_test_schema.json
    numberOfTests = 83
    groups = 3
    note = <flag> | <bugType> | <description>     one line per entry of "notes"

    group = 1                                 starts a test group (counted from 1, file order)
    type = HpkeTest
    source = <name> | <version>
    kem = DHKEM(X25519, HKDF-SHA256)          HPKE: the names and identifiers of the suite
    kemId = 32
    ...
    ivSize = 128                              Ascon: the sizes in bits
    tests = 47                                number of tests of this group

    tcId = 1                                  starts a test
    comment = valid HPKE base-mode ciphertext
    flags = Pseudorandom                      empty if the test has no flags
    result = valid
    skRm = <hex>                              the hex fields of the test, in a fixed order
    ...
    decryption = 0                            HPKE sequence tests: one per entry of
    dresult = valid                           "decryptions", in file order; the number is the
    daad = <hex>                              sequenceNumber, the d* lines that follow
    dct = <hex>                               belong to it
    dpt = <hex>
    end

A key that is absent in the JSON has no line; a key with an empty string has a line with an
empty value ("info = "); the difference matters (absent ikmE: the case cannot be encapsulated
again; empty info: the empty string). Not copied: "header" and the "effect" and "links" of
the notes (documentation; their types are checked).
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
    ("hpke", "hpke_x25519_encap_test.json", "c77686bef493473500b8080dd1408260a4de63ea71dff5007576e439e8437d59"),
    ("hpke", "hpke_x25519_decrypt_test.json", "191cac36573d996fb792298a0368e4272dd4d761dcf628593ec129b553a48a58"),
    ("hpke", "hpke_x25519_sequence_test.json", "9149b05ef21c2639dbe61e25d545b0c614d300bc1b0cbc0c95ad1a6237c21caf"),
    ("hpke", "hpke_mlkem512_encap_test.json", "ac7c0989d99cb27cd8f3e5788ba37368cf203ed2fa6b0647d9043e454b8eacc0"),
    ("hpke", "hpke_mlkem512_decrypt_test.json", "6e6078851a603b4936216300295a140f1c708c723e3947bedfd5be3f72583110"),
    ("hpke", "hpke_mlkem512_sequence_test.json", "a50c2da80ba2bd6312520a93f8fa77e19b2f3055c6b0d3a69df39d8759981c14"),
    ("hpke", "hpke_mlkem768_encap_test.json", "e00d8b9d830cb94063b5f1e2bb6a7406747818822f896747f085fd023a83804e"),
    ("hpke", "hpke_mlkem768_decrypt_test.json", "4818d8d0590ecc24038accd489000e0fb8b93e85e445d0c66ee0d27492bdf072"),
    ("hpke", "hpke_mlkem768_sequence_test.json", "211ddb4fd46bc89402ad304c214bf2ab8f81ad82e1292d92b91fb9ff204cc4c2"),
    ("hpke", "hpke_mlkem1024_encap_test.json", "d25b393ef1a1375cc141b5795d81a7639bf76eeaf25da7259c78c6ee24ec228d"),
    ("hpke", "hpke_mlkem1024_decrypt_test.json", "877d98e4a567e0183b018d141120048c79bb90fdad331b4d9aa1eca2591cfef0"),
    ("hpke", "hpke_mlkem1024_sequence_test.json", "9198094a31bacc15dd40da33509bc441bc27e40eb14237f56a4611714e15e35f"),
    ("ascon", "ascon_sp800_232_aead128_test.json", "45605555aaf2fa9f35cc90dcbe3544c5c6d404918dac0e2e5b97170a42fa328b"),
)

# per schema: group keys copied as text, group keys copied as integers, test hex keys in the
# order in which they are written, and whether tests carry "decryptions"
SCHEMAS = {
    "hpke_encap_test_schema.json": (("type", "kem", "kdf", "aead"), ("kemId", "kdfId", "aeadId"),
                                    ("skRm", "pkRm", "ikmE", "skEm", "info", "aad", "pt", "enc", "ct"), False),
    "hpke_decrypt_test_schema.json": (("type", "kem", "kdf", "aead"), ("kemId", "kdfId", "aeadId"),
                                      ("skRm", "pkRm", "ikmE", "skEm", "info", "aad", "enc", "ct", "pt"), False),
    "hpke_sequence_test_schema.json": (("type", "kem", "kdf", "aead"), ("kemId", "kdfId", "aeadId"),
                                       ("skRm", "pkRm", "ikmE", "skEm", "info", "enc"), True),
    "aead_test_schema_v1.json": (("type",), ("ivSize", "keySize", "tagSize"),
                                 ("key", "iv", "aad", "msg", "ct", "tag"), False),
}
DEC_HEX = ("aad", "ct", "pt")
DEC_KEYS = {"sequenceNumber", "result"} | set(DEC_HEX)

TOP_KEYS = {"algorithm", "header", "notes", "numberOfTests", "schema", "testGroups"}
NOTE_KEYS = ("bugType", "description")
NOTE_DROPPED = ("effect", "links")  # documentation; checked, not copied
RESULTS = ("valid", "invalid", "acceptable")
HEXDIGITS = frozenset("0123456789abcdef")
MAX_LINE = 16000  # the test programs read lines into fixed buffers; see check_line
TEXT_SAFE = frozenset(" ()-_.,/0123456789")


def die(msg):
    raise SystemExit("convert_hpke_ascon: " + msg)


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
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value) or "\u2028" in value or "\u2029" in value:
        die("%s: control character or line break in %r" % (what, value))
    if value != value.strip():
        die("%s: leading or trailing blank in %r" % (what, value))
    if " | " in value:
        die("%s: contains the field separator ' | '" % what)
    return value


def token(value, what):
    """A JSON string used as a name: ASCII letters, digits and - _ . / only."""
    value = text(value, what)
    if not value or not all(ch.isascii() and (ch.isalnum() or ch in "-_./") for ch in value):
        die("%s: unexpected name %r" % (what, value))
    return value


def suite_name(value, what):
    """A KEM, KDF or AEAD name such as 'DHKEM(X25519, HKDF-SHA256)'."""
    value = text(value, what)
    if not value or not all(ch.isascii() and (ch.isalnum() or ch in TEXT_SAFE) for ch in value):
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
        die("%s: unexpected top-level keys" % name)
    doc = {"algorithm": token(j["algorithm"], name + " algorithm"),
           "schema": token(j["schema"], name + " schema"),
           "numberOfTests": integer(j["numberOfTests"], name + " numberOfTests"),
           "notes": [], "groups": []}
    if doc["schema"] not in SCHEMAS:
        die("%s: unknown schema %r" % (name, doc["schema"]))
    g_text, g_int, t_hex, with_dec = SCHEMAS[doc["schema"]]
    header = j.get("header", [])
    if not isinstance(header, list):
        die("%s: header is not a list" % name)
    for line in header:
        if not isinstance(line, str):
            die("%s: header line is not a string" % name)
    notes = j.get("notes", {})
    if not isinstance(notes, dict):
        die("%s: notes is not an object" % name)
    for flag, note in notes.items():
        if not isinstance(note, dict) or not set(NOTE_KEYS) <= set(note) <= set(NOTE_KEYS) | set(NOTE_DROPPED):
            die("%s: note %r has unexpected keys" % (name, flag))
        if "effect" in note:
            text(note["effect"], name + " note effect")
        if "links" in note and (not isinstance(note["links"], list)
                                or not all(isinstance(u, str) for u in note["links"])):
            die("%s: note %r: links is not a list of strings" % (name, flag))
        doc["notes"].append((token(flag, name + " note"), token(note["bugType"], name + " bugType"),
                             text(note["description"], name + " note description")))
    if not isinstance(j["testGroups"], list) or not j["testGroups"]:
        die("%s: no test groups" % name)
    seen = set()
    t_keys = {"tcId", "comment", "flags", "result"} | set(t_hex) | ({"decryptions"} if with_dec else set())
    for gi, g in enumerate(j["testGroups"], 1):
        where = "%s group %d" % (name, gi)
        allowed = set(g_text) | set(g_int) | {"source", "tests"}
        if not isinstance(g, dict) or set(g) != allowed:
            die("%s: unexpected keys %r" % (where, sorted(set(g) ^ allowed)))
        src = g["source"]
        if not isinstance(src, dict) or set(src) != {"name", "version"}:
            die("%s: unexpected source object" % where)
        group = {"source": (text(src["name"], where + " source name"),
                            text(src["version"], where + " source version")),
                 "tests": []}
        for key in g_text:
            group[key] = (token if key == "type" else suite_name)(g[key], where + " " + key)
        for key in g_int:
            group[key] = integer(g[key], where + " " + key)
        if not isinstance(g["tests"], list) or not g["tests"]:
            die("%s: no tests" % where)
        for t in g["tests"]:
            if not isinstance(t, dict) or not set(t) <= t_keys:
                die("%s: unexpected test keys %r" % (where, sorted(set(t) - t_keys)))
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
            test["flags"] = [token(f, twhere + " flag") for f in flags]
            if t["result"] not in RESULTS:
                die("%s: unknown result %r" % (twhere, t["result"]))
            test["result"] = t["result"]
            for key in t_hex:
                if key in t:
                    test[key] = hexstr(t[key], twhere + " " + key)
            if with_dec:
                decs = t.get("decryptions")
                if not isinstance(decs, list) or not decs:
                    die("%s: no decryptions" % twhere)
                test["decryptions"] = []
                for d in decs:
                    if not isinstance(d, dict) or set(d) != DEC_KEYS:
                        die("%s: unexpected decryption keys" % twhere)
                    if d["result"] not in RESULTS:
                        die("%s: unknown decryption result %r" % (twhere, d["result"]))
                    test["decryptions"].append(
                        {"seq": integer(d["sequenceNumber"], twhere + " sequenceNumber"),
                         "result": d["result"],
                         **{k: hexstr(d[k], twhere + " decryption " + k) for k in DEC_HEX}})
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
    g_text, g_int, t_hex, with_dec = SCHEMAS[doc["schema"]]
    out = [
        "# Project Wycheproof, %s, testvectors_v1/%s" % (REPO, name),
        "# commit %s (%s); SHA-256 of that file: %s" % (COMMIT, COMMIT_DATE, digest),
        "# Licence: Apache-2.0, see LICENSE.wycheproof in this directory. This file is a changed form",
        "# of the original: converted by tools/wycheproof/convert_hpke_ascon.py (format conversion",
        "# only, every test of the file in file order, every value copied unchanged). Not copied:",
        "# \"header\" and the \"effect\" and \"links\" of the notes. The format is described in that",
        "# script and in README.md.",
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
        out.append("source = %s | %s" % g["source"])
        for key in g_text:
            out.append("%s = %s" % (key, g[key]))
        for key in g_int:
            out.append("%s = %d" % (key, g[key]))
        out.append("tests = %d" % len(g["tests"]))
        for t in g["tests"]:
            out.append("")
            out.append("tcId = %d" % t["tcId"])
            if "comment" in t:
                out.append("comment = " + t["comment"])
            out.append("flags = " + ",".join(t["flags"]))
            out.append("result = " + t["result"])
            for key in t_hex:
                if key in t:
                    out.append("%s = %s" % (key, t[key]))
            for d in t.get("decryptions", []):
                out.append("decryption = %d" % d["seq"])
                out.append("dresult = " + d["result"])
                for key in DEC_HEX:
                    out.append("d%s = %s" % (key, d[key]))
            out.append("end")
    return ("\n".join(check_line(line, name) for line in out) + "\n").encode("utf-8")


def read_back(data, name, schema):
    """Independent reader of a record file -> the same structure as parse()."""
    g_text, g_int, t_hex, with_dec = SCHEMAS[schema]
    doc = {"notes": [], "groups": []}
    group = test = dec = None
    ngroups = None
    for lineno, line in enumerate(data.decode("utf-8").split("\n")[:-1], 1):
        where = "%s line %d" % (name, lineno)
        if line == "" or line.startswith("#"):
            continue
        if line == "end":
            if test is None:
                die("%s: 'end' outside a test" % where)
            group["tests"].append(test)
            test = dec = None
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
            if key == "flags":
                test[key] = value.split(",") if value else []
            elif key in ("comment", "result") or key in t_hex:
                test[key] = value
            elif with_dec and key == "decryption":
                dec = {"seq": int(value)}
                test.setdefault("decryptions", []).append(dec)
            elif with_dec and dec is not None and key == "dresult":
                dec["result"] = value
            elif with_dec and dec is not None and key[:1] == "d" and key[1:] in DEC_HEX:
                dec[key[1:]] = value
            else:
                die("%s: unknown test key %r" % (where, key))
        elif group is not None:
            if key == "source":
                group[key] = tuple(value.split(" | "))
            elif key == "tests":
                group["_count"] = int(value)
            elif key in g_text:
                group[key] = value
            elif key in g_int:
                group[key] = int(value)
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
        back = read_back(have, name, doc["schema"])
        ok = have == data and back == doc
        bad += not ok
        print("%-7s %s/%s: %d tests in %d groups" % ("ok" if ok else "DIFFERS", scheme, out_name(name),
                                                    sum(len(g["tests"]) for g in back["groups"]),
                                                    len(back["groups"])))
    if bad:
        die("%d file(s) differ from the conversion of the pinned JSON files" % bad)
    print("all %d files are the conversion of commit %s" % (len(PINNED), COMMIT))


def cmd_table(srcdir, katdir):
    for want in ("hpke", "ascon"):
        print("\n%s\n" % want)
        print("| File | Upstream file in `testvectors_v1/` | Tests | valid / invalid / acceptable | Groups | Bytes |")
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
            total += len(res)
            print("| `%s` | `%s` | %d | %d / %d / %d | %d | %d |" % (
                out_name(name), name, len(res), res.count("valid"), res.count("invalid"),
                res.count("acceptable"), len(doc["groups"]), len(data)))
            rows.append((name, digest, out_name(name), hashlib.sha256(data).hexdigest()))
        print("\nTotal: %d tests\n" % total)
        print("| Upstream file | SHA-256 of the upstream file | SHA-256 of the converted file |")
        print("|---|---|---|")
        for name, digest, _, mine in rows:
            print("| `%s` | `%s` | `%s` |" % (name, digest, mine))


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
