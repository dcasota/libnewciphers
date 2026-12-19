"""Copy / trim the downloaded CAVP files into tests/kat/hash and tests/kat/kdf.

usage: python -I prep_vectors.py <dl dir> <repo root>
Trimming rules (stated in the README files next to the vectors):
  *LongMsg.rsp       keep the vectors with index 0, 4, 8, ... (every 4th) and the last one
  HMAC.rsp           drop the [L=20] (SHA-1) section
Everything else is copied unchanged (line ends normalised to LF).
"""
import os
import sys

def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base.
    Every file this script reads or writes is named through this function, so that no name
    (from the command line, a directory listing or a vector file) can lead out of the two
    directories given on the command line."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise SystemExit("refusing to use %r: it is outside %r" % (path, base))
    return path


dl, repo = sys.argv[1], sys.argv[2]
hash_out = inside(repo, "tests", "kat", "hash")
kdf_out = inside(repo, "tests", "kat", "kdf")
os.makedirs(hash_out, exist_ok=True)
os.makedirs(kdf_out, exist_ok=True)


def read(path):
    with open(path, "r", encoding="ascii", newline="") as f:
        return f.read().replace("\r\n", "\n")


def write(path, text):
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write(text)
    print("%-40s %8d bytes" % (os.path.basename(path), len(text)))


def trim_long(text):
    """Split into the header (up to the first 'Len =') and records; keep every 4th and the last."""
    blocks = text.split("\n\n")
    out = []
    recs = [i for i, b in enumerate(blocks) if b.lstrip().startswith("Len =")]
    keep = set(recs[::4]) | {recs[-1]}
    note = False
    for i, b in enumerate(blocks):
        if i in recs and i not in keep:
            continue
        if i == recs[0] and not note:
            note = True
        out.append(b)
    head = ("#  libnewciphers: trimmed copy - of the %d vectors of the NIST file, those with index\n"
            "#  0, 4, 8, ... and the last one are kept (%d vectors). Nothing else was changed.\n"
            % (len(recs), len(keep)))
    return head + "\n\n".join(out)


for a in ("SHA224", "SHA256", "SHA384", "SHA512", "SHA512_256"):
    d = ("sha2", "shabytetestvectors")
    write(inside(hash_out, a + "ShortMsg.rsp"), read(inside(dl, *d, a + "ShortMsg.rsp")))
    write(inside(hash_out, a + "Monte.rsp"), read(inside(dl, *d, a + "Monte.rsp")))
    write(inside(hash_out, a + "LongMsg.rsp"), trim_long(read(inside(dl, *d, a + "LongMsg.rsp"))))
for a in ("SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512"):
    write(inside(hash_out, a + "ShortMsg.rsp"), read(inside(dl, "sha3", a + "ShortMsg.rsp")))
    write(inside(hash_out, a + "Monte.rsp"), read(inside(dl, "sha3", a + "Monte.rsp")))
    write(inside(hash_out, a + "LongMsg.rsp"), trim_long(read(inside(dl, "sha3", a + "LongMsg.rsp"))))
for a in ("SHAKE128", "SHAKE256"):
    for k in ("ShortMsg", "Monte", "VariableOut"):
        write(inside(hash_out, a + k + ".rsp"), read(inside(dl, "shake", a + k + ".rsp")))
    write(inside(hash_out, a + "LongMsg.rsp"), trim_long(read(inside(dl, "shake", a + "LongMsg.rsp"))))

# HMAC.rsp without the SHA-1 section
t = read(inside(dl, "hmac", "HMAC.rsp"))
a = t.index("[L=20]")
b = t.index("[L=28]")
t = (t[:a] + "#  libnewciphers: trimmed copy - the section [L=20] (HMAC-SHA-1, %d vectors) was removed.\n"
     "#  Nothing else was changed.\n\n" % t[a:b].count("Count =") + t[b:])
write(inside(kdf_out, "HMAC.rsp"), t)

for f in sorted(os.listdir(inside(dl, "wyc"))):
    write(inside(kdf_out, f), read(inside(dl, "wyc", f)))
