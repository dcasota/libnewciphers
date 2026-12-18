# Independent Python model for libnewciphers' accordion extensions (test-vector generator).
#
#   python -I src/accordion/tools/accordion_model.py
#
# No command-line arguments; all paths are fixed relative to this file:
#   upstream/google-hctr2-python/  google/hctr2 `src/python` (MIT, commit 0b0b5375...), NOT committed:
#                                  copy it there before running
#   ../../rijndael256/tools/       cohen_rijndael.py (Bram Cohen's public-domain Rijndael)
#   ../../../tests/kat/accordion/  reads hctr2_aes*.txt, writes chctr2_aes{128,256}.txt, hctr2_r256.txt
#
# - Block ciphers: AES = aes_fips197.py (independent pure-Python FIPS 197, self-tested against
#   Appendix C); Rijndael-256 = cohen_rijndael.py.  Both are raw single-block functions handed to
#   google's HCTR2/XCTR classes (google's own pycryptodome-based AES wrapper is not used).
# - HCTR2: google/hctr2 reference (ciphers/hctr2.py) used as a black box; first re-derives all
#   committed google vectors (tests/kat/accordion/hctr2_aes*.txt) to validate the set-up.
# - CHCTR2 (Naito, "CHCTR Family for BBBAcc", Alg. 2): C = HCTR2_K2(T, HCTR2_K1(T, M)), key = K1||K2.
# - HCTR2-R256 (experimental): google's HCTR2 class re-instantiated with n = 256: Rijndael-256,
#   POLYVAL-256 over x^256 + x^10 + x^5 + x^2 + 1 built from google's generic GF class
#   (dot = a*b*x^-256), XCTR with 32-byte little-endian counters (google's XCTR class).
import pathlib, random, sys, types

TOOLS = pathlib.Path(__file__).resolve().parent
ROOT = TOOLS.parents[2]
GOOGLE = TOOLS / "upstream" / "google-hctr2-python"
RIJ = ROOT / "src" / "rijndael256" / "tools"
KAT = ROOT / "tests" / "kat" / "accordion"
for p in (GOOGLE, RIJ, TOOLS):
    sys.path.insert(0, str(p))

# google's modules import pycryptodome at module level; only strxor is ever called here.
def _strxor(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))
_m = {n: types.ModuleType(n) for n in ("Cryptodome", "Cryptodome.Cipher", "Cryptodome.Cipher.AES",
                                       "Cryptodome.Util", "Cryptodome.Util.strxor")}
_m["Cryptodome.Util.strxor"].strxor = _strxor
_m["Cryptodome"].Cipher, _m["Cryptodome"].Util = _m["Cryptodome.Cipher"], _m["Cryptodome.Util"]
_m["Cryptodome.Cipher"].AES = _m["Cryptodome.Cipher.AES"]
_m["Cryptodome.Util"].strxor = _m["Cryptodome.Util.strxor"]
sys.modules.update(_m)

import ciphers.hctr2, ciphers.xctr, ciphers.gf, ciphers.polyval
import aes_fips197, cohen_rijndael

class AesBlock:
    def encrypt(self, b, key): return aes_fips197.encrypt_block(key, b)
    def decrypt(self, b, key): return aes_fips197.decrypt_block(key, b)

class R256Block:
    def encrypt(self, b, key): return cohen_rijndael.rijndael(key, 32).encrypt(b)
    def decrypt(self, b, key): return cohen_rijndael.rijndael(key, 32).decrypt(b)

class Polyval256:
    def __init__(self):
        self.gf = ciphers.gf.GF([256, 10, 5, 2, 0])
        x256 = self.gf.from_int(2) ** 256
        self.xinv = x256 ** ((1 << 256) - 2)            # x^-256 mod f
        assert (self.xinv * x256)._value == 1
    def hash(self, key, message):                        # same algorithm as google's Polyval.hash
        assert len(message) % 32 == 0
        hp = self.gf.from_bytes(key, byteorder="little") * self.xinv
        r = self.gf.from_int(0)
        for i in range(0, len(message), 32):
            r += self.gf.from_bytes(message[i:i + 32], byteorder="little")
            r *= hp
        return r.to_bytes(byteorder="little")

class XctrRaw(ciphers.xctr.XCTR):
    def __init__(self, block, keylen, blocklen):
        self._block, self._len = block, {'key': keylen, 'nonce': blocklen}
    def lengths(self): return self._len

class Hctr2Raw(ciphers.hctr2.HCTR2):
    """google's HCTR2 encrypt/decrypt/_hash, with a raw block cipher plugged in."""
    def __init__(self, block, polyval, keylen, blocklen):
        self._block, self._polyval = block, polyval
        self._xctr = XctrRaw(block, keylen, blocklen)
        self._len = {'block': blocklen, 'key': keylen}
    def lengths(self): return self._len

def hctr2_aes(keylen): return Hctr2Raw(AesBlock(), ciphers.polyval.Polyval(), keylen, 16)

def check_google():
    for ks in (128, 192, 256):
        h, n = hctr2_aes(ks // 8), 0
        for line in (KAT / ("hctr2_aes%d.txt" % ks)).read_text().splitlines():
            if line.startswith("#"):
                continue
            k, t, p, c = line.split()
            t = b"" if t == "-" else bytes.fromhex(t)
            k, p, c = bytes.fromhex(k), bytes.fromhex(p), bytes.fromhex(c)
            assert h.encrypt(p, k, t) == c and h.decrypt(c, k, t) == p
            n += 1
        print("google HCTR2-AES%d: %d committed vectors reproduced" % (ks, n))

def chctr2_enc(kl, key, tweak, m):
    h = hctr2_aes(kl)
    return h.encrypt(h.encrypt(m, key[:kl], tweak), key[kl:], tweak)

def chctr2_dec(kl, key, tweak, c):
    h = hctr2_aes(kl)
    return h.decrypt(h.decrypt(c, key[kl:], tweak), key[:kl], tweak)

def gen(name, title, keylen, mlens, tlens, enc, dec, seed, extra_hdr):
    rng = random.Random(seed)
    rb = lambda n: bytes(rng.getrandbits(8) for _ in range(n))
    lines = ["# %s test vectors -- SELF-GENERATED, NON-NIST (no official vectors exist)." % title]
    lines += ["# " + l for l in extra_hdr]
    lines += ["# Generator: python -I src/accordion/tools/accordion_model.py, seed %d." % seed,
              "# One vector per line: key tweak plaintext ciphertext ('-' = empty)"]
    for i, ml in enumerate(mlens):
        for tl in tlens[i % len(tlens):][:2]:
            k, t, p = rb(keylen), rb(tl), rb(ml)
            c = enc(k, t, p)
            assert len(c) == ml and dec(k, t, c) == p
            lines.append("%s %s %s %s" % (k.hex(), t.hex() or "-", p.hex(), c.hex()))
    (KAT / name).write_text("\n".join(lines) + "\n", newline="\n")
    print("%s: %d vectors -> tests/kat/accordion/%s" % (title, len(lines) - len(extra_hdr) - 3, name))

if __name__ == "__main__":
    check_google()
    tl = [0, 1, 15, 16, 17, 32, 47, 64]
    ml = [16, 17, 31, 32, 33, 47, 48, 63, 64, 100, 255, 256, 512, 1000]
    hdr = ["CHCTR2 = HCTR2_K2(T, HCTR2_K1(T, M)) (Naito, CHCTR Family for BBBAcc, Alg. 2); key = K1 || K2.",
           "HCTR2 computed by google/hctr2's python reference (MIT) used as a black box."]
    gen("chctr2_aes128.txt", "CHCTR2-AES-128", 32, ml, tl,
        lambda k, t, p: chctr2_enc(16, k, t, p), lambda k, t, c: chctr2_dec(16, k, t, c), 128, hdr)
    gen("chctr2_aes256.txt", "CHCTR2-AES-256", 64, ml, tl,
        lambda k, t, p: chctr2_enc(32, k, t, p), lambda k, t, c: chctr2_dec(32, k, t, c), 256, hdr)
    h = Hctr2Raw(R256Block(), Polyval256(), 32, 32)
    gen("hctr2_r256.txt", "HCTR2-Rijndael-256 (EXPERIMENTAL, NOT NIST Acc256)", 32,
        [32, 33, 47, 48, 63, 64, 65, 95, 96, 100, 255, 256, 512, 1000], [0, 1, 31, 32, 33, 64, 95],
        lambda k, t, p: h.encrypt(p, k, t), lambda k, t, c: h.decrypt(c, k, t), 2560,
        ["Our generalisation of HCTR2 to n = 256 (see src/accordion/README.md); google/hctr2's HCTR2/XCTR",
         "classes with Rijndael-256 (Bram Cohen's rijndael.py) and POLYVAL-256 over x^256+x^10+x^5+x^2+1."])
