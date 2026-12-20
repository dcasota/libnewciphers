#!/usr/bin/env python3
"""CTest mldsa_asm_proved: is the assembly in libnc_mldsa.a the machine code upstream proved?

mldsa-native's HOL Light proofs are about the bytes of each assembly routine as upstream's build
assembles them (src/mldsa/upstream/proofs/hol_light/README.md: "The proofs are about the machine
code in these object files"). Upstream's tool scripts/check-binary (vendored unchanged in
src/mldsa/upstream/scripts/, with the hashes in src/mldsa/upstream/proofs/hol_light/bind.yml)
compares the SHA-256 of every function of an ELF file whose name matches a proved routine with
the hash of the proof's byte list.

This wrapper runs it on the library and additionally requires that EVERY global assembly
routine of the native build (symbols nc_mldsa_nup_*_asm) was compared and matched; check-binary
by itself does not fail for a routine it does not find. ELF only (Linux): readelf reads
nothing else, so the Windows and macOS objects are not covered by this check.

Usage: mldsa_asm_check.py <check-binary> <libnc_mldsa.a>
Exit status 0 = every routine matches its proof; 1 = otherwise. Needs Python 3 with PyYAML
(check-binary reads bind.yml with it) and readelf (GNU or LLVM).
"""

import os
import re
import shutil
import subprocess
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def readelf_tool():
    for t in ("readelf", "llvm-readelf"):
        if shutil.which(t):
            return t
    return None


def asm_symbols(readelf, lib):
    """Global FUNC/NOTYPE symbols of the native build's assembly in the archive."""
    out = subprocess.run([readelf, "-W", "-s", lib], capture_output=True, text=True, check=True).stdout
    syms = set()
    for line in out.splitlines():
        f = line.split()
        # Num: Value Size Type Bind Vis Ndx Name
        if len(f) >= 8 and f[4] == "GLOBAL" and f[6] != "UND" and re.fullmatch(r"nc_mldsa_nup_\w+_asm", f[7]):
            syms.add(f[7])
    return syms


def main(argv):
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
    r = subprocess.run([sys.executable, "-I", check_binary, lib], capture_output=True, env=env)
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
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
