#!/usr/bin/env python3
"""Compare the export table of the shared C library with the list of public functions.

    check_exports.py [--tool <path>] [--list src/common/nc_exports.txt] <library>

<library> is libnewciphers.dll, libnewciphers.so.<version> or libnewciphers.<version>.dylib of a
build of ALL schemes (the list names every public function; a build with -DNC_ONLY / -DNC_EXCLUDE
exports fewer). The format is read from the file itself; the tool that lists the exports is
taken from --tool, otherwise found on PATH:

  PE/COFF  llvm-readobj --coff-exports, or objdump -p (GNU binutils or llvm-objdump)
  ELF      nm -D --defined-only (llvm-nm or GNU nm)
  Mach-O   nm -gU (llvm-nm or the nm of Xcode)

PE and ELF: the export table must be exactly the list. Mach-O: every listed function must be
exported and every other exported name must start with nc_ (the library is linked without an
export list there, see CMakeLists.txt); the number of these other names is reported.
Exit status: 0 = passed, 1 = failed, 2 = the check could not be made (no tool, unreadable file).
tools/release/check_dist.py runs the same comparison on the release archives.
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LIST = os.path.normpath(os.path.join(HERE, "..", "..", "src", "common", "nc_exports.txt"))
PLAIN_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")
# Symbols that zig's (and Apple's) Mach-O linker puts into the export table of every dylib.
MACHO_LINKER_SYMBOLS = {"_mh_dylib_header", "__dso_handle"}


class CheckError(Exception):
    """The comparison could not be made."""


def read_list(path):
    names = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.fullmatch(r"(nc_[A-Za-z0-9_]+) (nc_[A-Za-z0-9_]+)", line)
            if not m:
                raise CheckError("%s:%d: not '<function> <target>': %r" % (path, n, line[:80]))
            names.append(m.group(1))
    if len(set(names)) != len(names):
        raise CheckError("%s names a function twice" % path)
    if not names:
        raise CheckError("%s names no function" % path)
    return set(names)


def file_format(path):
    with open(path, "rb") as fh:
        data = fh.read(4096)
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return "macho"
    if data[:2] == b"MZ" and len(data) >= 0x40:
        off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[off:off + 4] == b"PE\0\0":
            return "pe"
    raise CheckError("%s is not a 64-bit ELF, Mach-O or PE image" % path)


def find_tool(names):
    for base in names:
        for c in [base] + ["%s-%d" % (base, v) for v in range(30, 13, -1)]:
            p = shutil.which(c)
            if p:
                return p
    return None


def default_tool(fmt):
    if fmt == "pe":
        return find_tool(["llvm-readobj", "llvm-objdump", "objdump"])
    return find_tool(["llvm-nm", "nm"])


def run(tool, args, path):
    """Output of tool run on one file, named "./<name>" in its own directory (no shell; a file
    name can never be read as an option, and no directory name reaches the command line)."""
    directory, name = os.path.split(os.path.abspath(path))
    if not PLAIN_NAME.fullmatch(name):
        raise CheckError("refusing to run %s on a file with the name %r" % (os.path.basename(tool), name))
    cmd = [tool] + list(args) + ["./" + name]
    r = subprocess.run(cmd, cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        raise CheckError("%s failed: %s" % (" ".join(cmd), r.stderr.decode("utf-8", "replace")[:300]))
    return r.stdout.decode("utf-8", "replace")


def exported_names(tool, fmt, path):
    """The names in the export table, as the tool lists them; (names, description of the command)."""
    base = os.path.basename(tool).lower()
    if fmt == "pe":
        if "readobj" in base:
            out = run(tool, ["--coff-exports"], path)
            return set(re.findall(r"^\s*Name: (\S+)", out, re.M)), "llvm-readobj --coff-exports"
        if "objdump" in base:
            out = run(tool, ["-p"], path)
            if "llvm" in base:
                # llvm-objdump -p: "Export Table:" ... "Ordinal      RVA  Name" then one row per export
                m = re.search(r"^Export Table:\n(.*?)(?:\n\n|\Z)", out, re.M | re.S)
                if not m:
                    return set(), "llvm-objdump -p"
                rows = re.findall(r"^\s*\d+\s+0x[0-9a-fA-F]+\s+(\S+)\s*$", m.group(1), re.M)
                return set(rows), "llvm-objdump -p"
            # GNU objdump -p: "[Ordinal/Name Pointer] Table" followed by "\t[   0] name" rows
            # (binutils 2.42 and later: "\t[   0] +base[   1]  0000 name"); the name is the last field.
            names, inside = set(), False
            for line in out.splitlines():
                if "[Ordinal/Name Pointer] Table" in line:
                    inside = True
                    continue
                if inside:
                    if not line.strip():
                        break
                    if re.match(r"^\s*\[\s*\d+\]", line):
                        names.add(line.split()[-1])
            return names, "objdump -p"
        raise CheckError("do not know how %s lists the exports of a PE image" % tool)
    if fmt == "elf":
        out = run(tool, ["-D", "--defined-only", "--format=posix"], path)
        return {line.split()[0] for line in out.splitlines() if line.strip()}, "nm -D --defined-only"
    out = run(tool, ["-gU"], path)
    names = set()
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 3:
            names.add(f[-1][1:] if f[-1].startswith("_") else f[-1])
    return names - MACHO_LINKER_SYMBOLS, "nm -gU"


def compare(fmt, exports, public):
    """(ok, message lines) for an export set against the public functions."""
    missing = sorted(public - exports)
    extra = sorted(exports - public)
    lines = []
    if fmt == "macho":
        foreign = [s for s in extra if not s.startswith("nc_")]
        if missing:
            lines.append("%d public functions are not exported: %s" % (len(missing), " ".join(missing[:20])))
        if foreign:
            lines.append("%d exported names without the nc_ prefix: %s" % (len(foreign), " ".join(foreign[:20])))
        if missing or foreign:
            return False, lines
        return True, ["all %d public functions exported, and %d other nc_* symbols (Mach-O: no export list)"
                      % (len(public), len(extra))]
    if missing:
        lines.append("%d public functions are not exported: %s" % (len(missing), " ".join(missing[:20])))
    if extra:
        lines.append("%d exported names are not public functions: %s" % (len(extra), " ".join(extra[:20])))
    if lines:
        return False, lines
    return True, ["exactly the %d public functions are exported" % len(public)]


def check(path, public, tool=None):
    """(ok, message lines); CheckError if the comparison cannot be made."""
    fmt = file_format(path)
    tool = tool or default_tool(fmt)
    if not tool:
        raise CheckError("no tool found that lists the exports of a %s image (see --help)" % fmt)
    exports, how = exported_names(tool, fmt, path)
    ok, lines = compare(fmt, exports, public)
    return ok, ["%s (%s, %s): %s" % (os.path.basename(path), fmt, how, lines[0])] + lines[1:]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("library")
    ap.add_argument("--list", default=DEFAULT_LIST, help="the export list (default: %(default)s)")
    ap.add_argument("--tool", default=None, help="llvm-readobj, objdump or nm to use (default: found on PATH)")
    a = ap.parse_args(argv)
    try:
        ok, lines = check(a.library, read_list(a.list), a.tool)
    except (CheckError, OSError) as e:
        print("check_exports: error: %s" % e, file=sys.stderr)
        return 2
    for line in lines:
        print("check_exports: %s%s" % ("" if ok else "FAILED: ", line))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
