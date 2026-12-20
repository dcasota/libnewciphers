#!/usr/bin/env python3
"""Writes tests/kat/mlkem/hol_light_kernels.txt: the machine code of every assembly kernel of the
native ML-KEM build, as upstream's HOL Light proofs state it.

mlkem-native proves its x86_64 and AArch64 kernels in HOL Light at the level of object code: each
proof fixes the kernel's bytes ("BYTECODE START" ... "BYTECODE END" in
proofs/hol_light/<arch>/proofs/<function>.ml). Upstream's SOUNDNESS.md, section B2 "Reassembly
risk", points out that every build reassembles the .S files and that the result can differ from
the proved bytes. tests/test_mlkem.c therefore compares the code of each kernel in the library it
is linked with against the bytes in the file written here.

The bytes are read from the proof files of an mlkem-native checkout and each list is checked
against the SHA-256 that upstream's proofs/hol_light/bind.yml records for it (the file upstream's
scripts/check-binary uses). On x86_64 the proved code begins with ENDBR64; a build without CET
contains the same code without those 4 bytes (bind.yml lists both hashes, "_mc" and "_tmc"), and
both are checked here and accepted by the test.

Usage (offline; the checkout is data, nothing in it is executed):
    python -I src/mlkem/hol_light_kernels.py <mlkem-native checkout at the pinned tag> \\
        tests/kat/mlkem/hol_light_kernels.txt
"""
import hashlib
import os
import re
import subprocess
import sys

TAG = "v2.1.0"
COMMIT = "4d69d6b0358e678e3a694ea1bb8404a41770f68e"

# The kernels the native build links (nc_mlkem_fips202_backend.h, upstream native/<arch>/meta.h):
# symbol suffix (bind.yml key) -> architecture. AVX-512 and Armv8.4-A SHA3 kernels are not used.
KERNELS = {
    "x86_64": [
        "ntt_avx2_asm", "invntt_avx2_asm", "nttunpack_avx2_asm", "nttfrombytes_avx2_asm",
        "ntttobytes_avx2_asm", "reduce_avx2_asm", "tomont_avx2_asm", "rej_uniform_avx2_asm",
        "poly_mulcache_compute_avx2_asm",
        "polyvec_basemul_acc_montgomery_cached_k2_avx2_asm",
        "polyvec_basemul_acc_montgomery_cached_k3_avx2_asm",
        "polyvec_basemul_acc_montgomery_cached_k4_avx2_asm",
        "poly_compress_d4_avx2_asm", "poly_compress_d5_avx2_asm", "poly_compress_d10_avx2_asm",
        "poly_compress_d11_avx2_asm", "poly_decompress_d4_avx2_asm", "poly_decompress_d5_avx2_asm",
        "poly_decompress_d10_avx2_asm", "poly_decompress_d11_avx2_asm",
        "keccak_f1600_x4_avx2_asm",
    ],
    "aarch64": [
        "ntt_aarch64_asm", "intt_aarch64_asm", "poly_reduce_aarch64_asm", "poly_tomont_aarch64_asm",
        "poly_mulcache_compute_aarch64_asm",
        "polyvec_basemul_acc_montgomery_cached_k2_aarch64_asm",
        "polyvec_basemul_acc_montgomery_cached_k3_aarch64_asm",
        "polyvec_basemul_acc_montgomery_cached_k4_aarch64_asm",
        "poly_tobytes_aarch64_asm", "poly_frombytes_aarch64_asm", "rej_uniform_aarch64_asm",
        "poly_compress_d4_aarch64_asm", "poly_compress_d5_aarch64_asm",
        "poly_compress_d10_aarch64_asm", "poly_compress_d11_aarch64_asm",
        "poly_decompress_d4_aarch64_asm", "poly_decompress_d5_aarch64_asm",
        "poly_decompress_d10_aarch64_asm", "poly_decompress_d11_aarch64_asm",
        "keccak_f1600_x1_scalar_aarch64_asm", "keccak_f1600_x4_v8a_scalar_hybrid_aarch64_asm",
    ],
}
ENDBR64 = bytes([0xF3, 0x0F, 0x1E, 0xFA])


def read_bind(path):
    """bind.yml without a YAML library: entry -> (arch, function, {name: sha256})."""
    out, cur = {}, None
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([a-z0-9_]+):", line)
        if m:
            cur = m.group(1)
            out[cur] = {"arch": None, "function": None, "sha256": {}}
            continue
        m = re.fullmatch(r"  (arch|function): ([a-z0-9_]+)", line)
        if m and cur:
            out[cur][m.group(1)] = m.group(2)
            continue
        m = re.fullmatch(r"    ([a-z0-9_]+): ([0-9a-f]{64})", line)
        if m and cur:
            out[cur]["sha256"][m.group(1)] = m.group(2)
            continue
        if line.strip() != "sha256:":
            sys.exit("bind.yml: line not understood: %r" % line)
    return out


def proof_bytes(path, arch):
    """The proved byte list of a proof file (comments removed; AArch64 lists 32-bit words)."""
    text = open(path, encoding="utf-8").read()
    start, end = text.find("(*** BYTECODE START ***)"), text.find("(*** BYTECODE END ***)")
    if start < 0 or end < start or text.count("BYTECODE START") != 1:
        sys.exit("%s: no single BYTECODE block" % path)
    body = re.sub(r"\(\*.*?\*\)", " ", text[start + len("(*** BYTECODE START ***)"):end], flags=re.S)
    body = body.strip().rstrip(";").rstrip()   # the list ends with "];;"
    if not (body.startswith("[") and body.endswith("]")):
        sys.exit("%s: BYTECODE block is not a list" % path)
    items = [t.strip() for t in body[1:-1].split(";") if t.strip()]
    out = bytearray()
    for t in items:
        if not re.fullmatch(r"0x[0-9a-fA-F]+", t):
            sys.exit("%s: unexpected item %r" % (path, t))
        v = int(t, 16)
        if arch == "x86_64":
            if v > 0xFF:
                sys.exit("%s: byte out of range" % path)
            out.append(v)
        else:
            if v > 0xFFFFFFFF:
                sys.exit("%s: word out of range" % path)
            out += v.to_bytes(4, "little")
    return bytes(out)


def main(up, outfile):
    head = subprocess.run(["git", "-C", up, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != COMMIT:
        sys.exit("%s is at %s, expected %s (%s)" % (up, head or "?", COMMIT, TAG))
    hol = os.path.join(up, "proofs", "hol_light")
    bind_path = os.path.join(hol, "bind.yml")
    bind = read_bind(bind_path)
    lines = []
    for arch in ("x86_64", "aarch64"):
        for k in KERNELS[arch]:
            e = bind.get(k)
            if e is None or e["arch"] != arch:
                sys.exit("bind.yml has no %s entry %s" % (arch, k))
            path = os.path.join(hol, arch, "proofs", e["function"] + ".ml")
            code = proof_bytes(path, arch)
            mc = [h for n, h in e["sha256"].items() if n.endswith("_mc")]
            if len(mc) != 1 or hashlib.sha256(code).hexdigest() != mc[0]:
                sys.exit("%s: bytes do not match bind.yml" % path)
            if arch == "x86_64":
                tmc = [h for n, h in e["sha256"].items() if n.endswith("_tmc")]
                if not code.startswith(ENDBR64) or len(tmc) != 1 or \
                        hashlib.sha256(code[4:]).hexdigest() != tmc[0]:
                    sys.exit("%s: code without ENDBR64 does not match bind.yml" % path)
            lines.append("%s %s %d %s" % (k, arch, len(code), code.hex()))
    bind_sha = hashlib.sha256(open(bind_path, "rb").read()).hexdigest()
    with open(outfile, "w", encoding="ascii", newline="\n") as f:
        f.write("# Machine code of the assembly kernels of the native ML-KEM build, as proved in HOL Light.\n")
        f.write("# Written by src/mlkem/hol_light_kernels.py from mlkem-native %s (commit %s):\n" % (TAG, COMMIT))
        f.write("# the BYTECODE list of proofs/hol_light/<arch>/proofs/<function>.ml, each checked against\n")
        f.write("# proofs/hol_light/bind.yml (SHA-256 %s).\n" % bind_sha)
        f.write("# x86_64 code begins with ENDBR64 (f30f1efa); a build without CET has the same code without it.\n")
        f.write("# Format: <kernel> <architecture> <length> <hex>; the symbol is nc_mlkem_native_<kernel>.\n")
        for line in lines:
            f.write(line + "\n")
    print("%s: %d kernels" % (outfile, len(lines)))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
