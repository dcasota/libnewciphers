# Generates Rijndael (Nb=8, Nk=8) KAT files in the AES-submission ecb_vk/ecb_vt layout
# using Bram Cohen's public-domain rijndael.py (port of the designers' Java reference).
# Usage: python -I src/rijndael256/tools/gen_r256_kat.py   (no arguments; writes tests/kat/rijndael256/)
import sys, os, hashlib, pathlib
TOOLS = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import cohen_rijndael as R
out = str(TOOLS.parents[2] / "tests" / "kat" / "rijndael256")   # fixed output directory
hdr = lambda name, kind: ("\n=========================\n\nFILENAME:  \"%s\"\n\nElectronic Codebook (ECB) Mode\n%s\n\n"
       "Algorithm Name: Rijndael-256 (Nb=8, Nk=8, Nr=14)\nGenerated with: Cohen rijndael.py (PyPI rijndael 0.1.1)\n\nBLOCKSIZE=256\n\n==========\n\nKEYSIZE=256\n\n" % (name, kind))
with open(os.path.join(out, "ecb_vk.txt"), "w", newline="\n") as f:
    f.write(hdr("ecb_vk.txt", "Variable Key Known Answer Tests"))
    f.write("PT=" + "00"*32 + "\n")
    for i in range(256):
        k = bytearray(32); k[i//8] = 0x80 >> (i % 8)
        c = R.rijndael(bytes(k), 32).encrypt(bytes(32))
        assert R.rijndael(bytes(k), 32).decrypt(c) == bytes(32)
        f.write("\nI=%d\nKEY=%s\nCT=%s\n" % (i+1, k.hex(), c.hex()))
    f.write("\n==========\n")
with open(os.path.join(out, "ecb_vt.txt"), "w", newline="\n") as f:
    f.write(hdr("ecb_vt.txt", "Variable Text Known Answer Tests"))
    f.write("KEY=" + "00"*32 + "\n")
    r = R.rijndael(bytes(32), 32)
    for i in range(256):
        p = bytearray(32); p[i//8] = 0x80 >> (i % 8)
        c = r.encrypt(bytes(p))
        f.write("\nI=%d\nPT=%s\nCT=%s\n" % (i+1, p.hex(), c.hex()))
    f.write("\n==========\n")
# Table-style: 64 pseudo-random (SHA-256 derived, reproducible) key/PT pairs
with open(os.path.join(out, "ecb_tbl.txt"), "w", newline="\n") as f:
    f.write(hdr("ecb_tbl.txt", "Tables Known Answer Tests (SHA-256-derived inputs)"))
    for i in range(64):
        k = hashlib.sha256(b"r256-key-%d" % i).digest()
        p = hashlib.sha256(b"r256-pt-%d" % i).digest()
        c = R.rijndael(k, 32).encrypt(p)
        f.write("\nI=%d\nKEY=%s\nPT=%s\nCT=%s\n" % (i+1, k.hex(), p.hex(), c.hex()))
    f.write("\n==========\n")
# Monte-Carlo style chain: 1000 iterations CT_{j+1}=E(K, CT_j) starting PT=0, key=00..1f
k = bytes(range(32)); r = R.rijndael(k, 32); b = bytes(32)
for j in range(1000): b = r.encrypt(b)
print("chain1000", b.hex())
