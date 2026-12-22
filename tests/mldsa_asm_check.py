#!/usr/bin/env python3
"""CTest mldsa_asm_proved: is the assembly in libnc_mldsa.a the machine code upstream proved?

mldsa-native's HOL Light proofs are about the bytes of each assembly routine as upstream's build
assembles them (upstream proofs/hol_light/README.md: "The proofs are about the machine code in
these object files"). Upstream's tool scripts/check-binary (vendored unchanged in
src/mldsa/upstream/scripts/, with the hashes in src/mldsa/upstream/proofs/hol_light/bind.yml)
compares the SHA-256 of every function of an ELF file whose name matches a proved routine with
the hash of the proof's byte list.

This wrapper runs it on the library and additionally requires that EVERY global assembly
routine of the native build (symbols nc_mldsa_nup_*_asm) was compared and matched; check-binary
by itself does not fail for a routine it does not find. It also requires every internal symbol
(nc_mldsa_nup_*_asm, nc_mldsa_nat<set>_*, nc_mldsa_internal_*) to be hidden. ELF only (Linux): readelf reads
nothing else, so the Windows and macOS objects are not covered by this check.

check-binary reads bind.yml with PyYAML. Where PyYAML is not installed (the CI runners), the
child process gets a replacement module "yaml" whose safe_load() accepts exactly the line shapes
of bind.yml (comments, "name:", "  arch: x", "  function: x", "  sha256:", "    const: <64 hex>")
and raises on anything else, so a changed file format fails the test instead of being misread.

Usage: mldsa_asm_check.py <check-binary> <libnc_mldsa.a>
Exit status 0 = every routine matches its proof; 1 = otherwise. Needs Python 3 and readelf
(GNU or LLVM).

Second use, by hand, for the Mach-O and COFF objects that check-binary cannot read:

    mldsa_asm_check.py --object <nc_mldsa_native_asm.S.o|.obj> <bind.yml>

reads the object itself (64-bit Mach-O or COFF, x86-64 or AArch64). A routine's bytes run from
its global symbol nc_mldsa_nup_*_asm (leading underscore on Mach-O) to the next such symbol in
the same section or the end of the section; alignment padding after a routine is allowed for by
also hashing that range shortened by up to 64 bytes. A routine passes if one of these prefixes
has the SHA-256 of a byte list of its proof and its section has no relocation. Not a CTest: it
is not run where the objects are built (Windows, macOS).
"""

import hashlib
import os
import struct
import re
import runpy
import shutil
import subprocess
import sys
import types

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def bind_safe_load(stream):
    """The subset of YAML that bind.yml uses, nothing else."""
    text = stream.read() if hasattr(stream, "read") else stream
    data, entry, hashes = {}, None, None
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        m = re.fullmatch(r"([a-z0-9_]+):", line)
        if m:
            if m.group(1) in data:
                raise ValueError("bind.yml line %d: duplicate entry" % n)
            entry, hashes = {}, None
            data[m.group(1)] = entry
            continue
        m = re.fullmatch(r"  (arch|function): ([a-z0-9_]+)", line)
        if m and entry is not None and m.group(1) not in entry:
            entry[m.group(1)] = m.group(2)
            continue
        if line == "  sha256:" and entry is not None and "sha256" not in entry:
            hashes = entry["sha256"] = {}
            continue
        m = re.fullmatch(r"    ([a-z0-9_]+): ([0-9a-f]{64})", line)
        if m and hashes is not None and m.group(1) not in hashes:
            hashes[m.group(1)] = m.group(2)
            continue
        raise ValueError("bind.yml line %d: not in the expected format: %r" % (n, line))
    for name, e in data.items():
        if set(e) != {"arch", "function", "sha256"} or not e["sha256"]:
            raise ValueError("bind.yml: entry %s is incomplete" % name)
    return data


def run_check_binary(check_binary, lib):
    """Child mode: run upstream's script in this process (with the replacement yaml if needed)."""
    try:
        import yaml  # noqa: F401
    except ImportError:
        sys.modules["yaml"] = types.SimpleNamespace(safe_load=bind_safe_load)
        print("(PyYAML not installed: bind.yml read by the strict parser of tests/mldsa_asm_check.py)")
    sys.argv = [check_binary, lib]
    runpy.run_path(check_binary, run_name="__main__")


def readelf_tool():
    for t in ("readelf", "llvm-readelf"):
        if shutil.which(t):
            return t
    return None


def asm_symbols(readelf, lib):
    """Global symbols of the native build's assembly in the archive."""
    out = subprocess.run([readelf, "-W", "-s", lib], capture_output=True, text=True, check=True).stdout
    syms = set()
    for line in out.splitlines():
        f = line.split()
        # Num: Value Size Type Bind Vis Ndx Name
        if len(f) >= 8 and f[4] == "GLOBAL" and f[6] != "UND" and re.fullmatch(r"nc_mldsa_nup_\w+_asm", f[7]):
            syms.add(f[7])
    return syms


def macho_symbols(d):
    """(name, section index, file offset, section start, section end, relocations) per symbol."""
    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IiiIIIII", d, 0)
    if magic != 0xFEEDFACF:
        raise ValueError("not a 64-bit little-endian Mach-O object")
    off, sects, syms = 32, [], []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", d, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            for k in range(struct.unpack_from("<I", d, off + 64)[0]):
                s = off + 72 + 80 * k
                addr, ssize, soff, _, _, nreloc = struct.unpack_from("<QQIIII", d, s + 32)
                sects.append((addr, ssize, soff, nreloc))
        elif cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms, stroff, _ = struct.unpack_from("<IIII", d, off + 8)
            for k in range(nsyms):
                strx, _, nsect, _, value = struct.unpack_from("<IBBhQ", d, symoff + 16 * k)
                syms.append((d[stroff + strx:d.index(b"\0", stroff + strx)].decode(), nsect, value))
        off += size
    out = []
    for name, nsect, value in syms:
        if nsect:
            addr, ssize, soff, nreloc = sects[nsect - 1]
            out.append((name, nsect, soff + value - addr, soff, soff + ssize, nreloc))
    return out


def coff_symbols(d):
    """The same for a COFF object (x86-64 or AArch64)."""
    _, nsec, _, symptr, nsym, optsize, _ = struct.unpack_from("<HHIIIHH", d, 0)
    sects = []
    for k in range(nsec):
        _, _, rawsize, rawptr, _, _, nreloc, _, _ = struct.unpack_from("<IIIIIIHHI", d, 20 + optsize + 40 * k + 8)
        sects.append((rawsize, rawptr, nreloc))
    strtab, out, k = symptr + 18 * nsym, [], 0
    while k < nsym:
        s = symptr + 18 * k
        raw = d[s:s + 8]
        if raw[:4] == b"\0\0\0\0":
            o = strtab + struct.unpack_from("<I", raw, 4)[0]
            name = d[o:d.index(b"\0", o)].decode()
        else:
            name = raw.rstrip(b"\0").decode()
        value, secno, _, _, naux = struct.unpack_from("<IhHBB", d, s + 8)
        if secno > 0:
            rawsize, rawptr, nreloc = sects[secno - 1]
            out.append((name, secno, rawptr + value, rawptr, rawptr + rawsize, nreloc))
        k += 1 + naux
    return out


def check_object(obj, bind_path):
    bind = bind_safe_load(open(bind_path, encoding="utf-8").read())
    d = open(obj, "rb").read()
    syms = macho_symbols(d) if d[:4] == b"\xcf\xfa\xed\xfe" else coff_symbols(d)
    pat = re.compile(r"_?nc_mldsa_nup_(\w+_asm)$")
    routines = sorted((s for s in syms if pat.match(s[0])), key=lambda s: s[2])
    if not routines:
        print("FAIL: no assembly routine of the native build in %s" % obj)
        return 1
    fails = 0
    for i, (name, sec, start, _, send, nreloc) in enumerate(routines):
        end = next((r[2] for r in routines[i + 1:] if r[1] == sec), send)
        entry = bind.get(pat.match(name).group(1))
        hit = None
        for cut in range(65):
            if entry is None or end - cut <= start:
                break
            h = hashlib.sha256(d[start:end - cut]).hexdigest()
            names = [c for c, v in entry["sha256"].items() if v == h]
            if names:
                hit = (end - cut - start, names[0])
                break
        ok = hit is not None and nreloc == 0
        fails += not ok
        print("%s %s: %s" % ("OK  " if ok else "FAIL", name, "%d bytes = %s" % hit if hit else
                             ("no proof" if entry is None else "no match" if nreloc == 0 else "relocations")))
    print("%d routines, %d failed" % (len(routines), fails))
    return 1 if fails else 0


INTERNAL = re.compile(r"nc_mldsa_(nup_\w+_asm|nat(44|65|87)_\w+|internal_\w+)")


def visibility_errors(readelf, lib):
    """The internal symbols of libnc_mldsa.a (assembly routines, forwarders of the native build,
    test functions) must be hidden, so that a shared library built from the archive does not
    export them; and the assembly object must not name a routine it does not define (a misspelt
    .hidden directive would leave an undefined symbol there)."""
    out = subprocess.run([readelf, "-W", "-s", lib], capture_output=True, text=True, check=True).stdout
    errors, member, hidden = [], "", 0
    for line in out.splitlines():
        if line.startswith("File: "):
            member = line
            continue
        f = line.split()
        if len(f) < 8 or not INTERNAL.fullmatch(f[7]):
            continue
        if f[6] == "UND":
            if "nc_mldsa_native_asm" in member:
                errors.append("undefined in the assembly object: " + f[7])
        elif f[5] != "HIDDEN":
            errors.append("not hidden: %s (%s %s)" % (f[7], f[4], f[5]))
        else:
            hidden += 1
    return errors, hidden


def main(argv):
    if len(argv) == 4 and argv[1] == "--object":
        return check_object(argv[2], argv[3])
    if len(argv) == 4 and argv[1] == "--child":
        run_check_binary(argv[2], argv[3])
        return 0
    if len(argv) != 3:
        sys.exit(__doc__.strip())
    check_binary, lib = argv[1], argv[2]
    readelf = readelf_tool()
    if readelf is None:
        print("FAIL: no readelf on PATH")
        return 1
    want = asm_symbols(readelf, lib)
    if not want:
        print("FAIL: %s contains no assembly routine of the native build" % lib)
        return 1
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env.pop("GITHUB_ACTIONS", None)          # plain text, no colour codes or annotations
    r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--child", check_binary, lib],
                       capture_output=True, env=env)
    text = ANSI.sub("", r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace"))
    print(text.rstrip())
    matched = set()
    for line in text.splitlines():
        m = re.match(r"^✓ .*?: (nc_mldsa_nup_\w+_asm): ", line)
        if m:
            matched.add(m.group(1))
    missing = sorted(want - matched)
    if r.returncode != 0:
        print("FAIL: check-binary exit status %d" % r.returncode)
        return 1
    if missing:
        print("FAIL: no proof matched for %d routine(s): %s" % (len(missing), " ".join(missing)))
        return 1
    print("OK: all %d assembly routines of the native build are byte-identical to the proved code" % len(want))
    errors, hidden = visibility_errors(readelf, lib)
    for e in errors:
        print("FAIL: " + e)
    if errors:
        return 1
    print("OK: %d internal symbols of libnc_mldsa.a hidden (assembly, native forwarders, test functions)" % hidden)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
