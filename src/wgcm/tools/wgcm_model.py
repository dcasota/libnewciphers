# Independent Python model of the PROVISIONAL wGCM profiles in libnewciphers (NOT NIST-specified,
# NOT NIST test vectors).  Pure integer polynomial arithmetic; a different code path from the C
# (which uses bit-serial masked shift/reduce loops on 64-bit words).
#
# Usage:  python -I wgcm_model.py check                      self-checks (field facts, cross-relations)
#         python -I wgcm_model.py aead  > wgcm_model_vectors.txt
#         python -I wgcm_model.py ns > nath_sarkar_hash_vectors.txt
#             (needs `git clone https://github.com/kn-cs/poly_vs_polyval` checked out at commit
#              c954da3c... into this tools/ directory; fixed location, no path arguments)
#         python -I wgcm_model.py verify                     re-check tests/kat/wgcm/*.txt with the model
#
# Profiles (see src/wgcm/README.md for the source of every convention):
#   WGHASH : f = x^256+x^10+x^5+x^2+1, SP 800-38D GCM bit order (bit 0 = MSB of byte 0 = x^0),
#            Horner Y <- (Y ^ X) * H, length block [bits(A)]_128 BE || [bits(C)]_128 BE.
#   DGGP   : f, little-endian byte orientation (32-byte block = little-endian integer, bit i = x^i),
#            classical reduction, Horner Y <- (Y ^ X) * H, length block LE128(bits(A)) || LE128(bits(C)).
#   AVANZI : p = x^256+x^254+x^251+x^246+1 (= reciprocal of f), little-endian orientation,
#            POLYVAL-style Montgomery product dot(a,b) = a*b*x^-256 mod p, Y <- dot(Y ^ X, H),
#            length block LE128(bits(A)) || LE128(bits(C)).
# Common: Rijndael-256 (256-bit key), H = E_K(0^256), IV 24 bytes, J0 = IV || [1]_64 (big-endian),
# data counter blocks inc64(J0), inc64(inc64(J0)), ...; T = first t bytes of E_K(J0) xor S.
import sys, os, hashlib
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cohen_rijndael as R

F = (1 << 256) | (1 << 10) | (1 << 5) | (1 << 2) | 1
P = (1 << 256) | (1 << 254) | (1 << 251) | (1 << 246) | 1

# ---------------- GF(2)[x] integer arithmetic ----------------
def clmul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a <<= 1; b >>= 1
    return r
def pmod(a, m):
    dm = m.bit_length() - 1
    while a and a.bit_length() - 1 >= dm:
        a ^= m << (a.bit_length() - 1 - dm)
    return a
def pdivmod(a, m):
    q, dm = 0, m.bit_length() - 1
    while a and a.bit_length() - 1 >= dm:
        s = a.bit_length() - 1 - dm; q |= 1 << s; a ^= m << s
    return q, a
def pgcd(a, b):
    while b: a, b = b, pmod(a, b)
    return a
def pinv(a, m):                      # extended Euclid in GF(2)[x]
    r0, r1, s0, s1 = m, a, 0, 1
    while r1:
        q, r = pdivmod(r0, r1)
        r0, r1, s0, s1 = r1, r, s1, s0 ^ clmul(q, s1)
    assert r0 == 1
    return pmod(s0, m)
def ppow(a, e, m):
    r = 1; a = pmod(a, m)
    while e:
        if e & 1: r = pmod(clmul(r, a), m)
        a = pmod(clmul(a, a), m); e >>= 1
    return r
def irreducible(m):                  # Rabin, degree 256 = 2^8: only prime divisor of 256 is 2
    n = m.bit_length() - 1
    return ppow(2, 1 << n, m) == 2 and pgcd(m, ppow(2, 1 << (n // 2), m) ^ 2) == 1
FERMAT_FACTORS = [3, 5, 17, 257, 65537, 641, 6700417, 274177, 67280421310721,
                  59649589127497217, 5704689200685129054721]   # 2^256-1 = F0*F1*...*F7
def primitive(m):
    N = (1 << 256) - 1
    prod = 1
    for q in FERMAT_FACTORS: prod *= q
    assert prod == N
    return irreducible(m) and all(ppow(2, N // q, m) != 1 for q in FERMAT_FACTORS)
def rec(a, d):                       # reciprocal: x^d * a(1/x)
    return int(format(a, '0%db' % (d + 1))[::-1], 2)

XINV256 = pinv(pmod(1 << 256, P), P)  # x^-256 mod p

# ---------------- block <-> field element, per profile ----------------
def blk2el(prof, b):
    if prof == 'WGHASH':
        return int(format(int.from_bytes(b, 'big'), '0256b')[::-1], 2)
    return int.from_bytes(b, 'little')
def el2blk(prof, e):
    if prof == 'WGHASH':
        return int(format(e, '0256b')[::-1], 2).to_bytes(32, 'big')
    return e.to_bytes(32, 'little')
def fmul(prof, a, b):
    if prof == 'AVANZI':
        return pmod(clmul(pmod(clmul(a, b), P), XINV256), P)
    return pmod(clmul(a, b), F)

def whash(prof, H, data):            # raw Horner over whole 32-byte blocks (no padding/length)
    assert len(data) % 32 == 0
    h, y = blk2el(prof, H), 0
    for i in range(0, len(data), 32):
        y = fmul(prof, y ^ blk2el(prof, data[i:i + 32]), h)
    return el2blk(prof, y)

def lenblock(prof, abytes, cbytes):
    if prof == 'WGHASH':
        return (8 * abytes).to_bytes(16, 'big') + (8 * cbytes).to_bytes(16, 'big')
    return (8 * abytes).to_bytes(16, 'little') + (8 * cbytes).to_bytes(16, 'little')

def pad32(x): return x + b'\0' * ((-len(x)) % 32)

def wgcm_encrypt(prof, key, iv, aad, pt, taglen):
    assert len(key) == 32 and len(iv) == 24 and taglen in (16, 24, 32)
    E = R.rijndael(key, 32).encrypt
    H = E(bytes(32))
    J0 = iv + (1).to_bytes(8, 'big')
    ct = b''
    for i in range(0, len(pt), 32):
        cb = iv + (2 + i // 32).to_bytes(8, 'big')
        ct += bytes(a ^ b for a, b in zip(pt[i:i + 32], E(cb)))
    S = whash(prof, H, pad32(aad) + pad32(ct) + lenblock(prof, len(aad), len(ct)))
    return ct, bytes(a ^ b for a, b in zip(E(J0), S))[:taglen]

def ivgen_det(fixed, n):             # deterministic IV: 96-bit fixed field || 96-bit BE invocation counter
    assert len(fixed) == 12
    return fixed + n.to_bytes(12, 'big')

PROFILES = ['WGHASH', 'DGGP', 'AVANZI']

def check():
    assert irreducible(F) and irreducible(P)
    assert rec(F, 256) == P, "p is the reciprocal of f"
    assert primitive(P) and primitive(F)
    q = P ^ (1 << 256)
    assert (clmul(q, q) & ((1 << 256) - 1)) == 1, "Avanzi: p' = p^-1 mod X^256 = X^254+X^251+X^246+1"
    # RFC 8452 Appendix A analogue (Nath-Sarkar Theorem 1) linking WGHASH(f) and AVANZI(p):
    #   POLYVAL_p(H, X1..Xn) = ByteRev(GHASH_f(mulX_GHASH(ByteRev(H)), ByteRev(X1), ..., ByteRev(Xn)))
    rv = lambda b: b[::-1]
    for t in range(4):
        H = hashlib.shake_256(b"H%d" % t).digest(32)
        X = hashlib.shake_256(b"X%d" % t).digest(32 * (t + 1))
        hx = el2blk('WGHASH', fmul('WGHASH', blk2el('WGHASH', rv(H)), 2))   # mulX in GHASH order
        g = whash('WGHASH', hx, b''.join(rv(X[i:i + 32]) for i in range(0, len(X), 32)))
        assert whash('AVANZI', H, X) == rv(g)
    # identity: DGGP and WGHASH share f; WGHASH(H;X) = bitrev-per-byte relation
    br = lambda b: bytes(int(format(c, '08b')[::-1], 2) for c in b)
    H = hashlib.shake_256(b"H").digest(32); X = hashlib.shake_256(b"X").digest(96)
    assert whash('DGGP', H, X) == br(whash('WGHASH', br(H), br(X)))
    print("# checks ok: f, p irreducible and primitive; p = rec(f); Avanzi p' ok;"
          " AVANZI<->WGHASH (RFC 8452 App. A analogue) and DGGP<->WGHASH (bit reflection) relations hold")

def aead_vectors():
    print("# libnewciphers wGCM PROVISIONAL profiles - NOT NIST test vectors (none exist).")
    print("# Generated by src/wgcm/tools/wgcm_model.py (independent Python model, Rijndael-256 = Cohen rijndael.py).")
    print("# profile key iv aad pt ct tag   ('-' = empty)")
    cases = [(0,0,16),(0,0,32),(1,0,32),(0,1,32),(31,13,24),(32,32,16),(33,17,32),(64,0,32),
             (100,45,24),(257,64,32),(1000,100,16),(1024,1,32)]
    h = lambda x: x.hex() or '-'
    for prof in PROFILES:
        for i, (pl, al, tl) in enumerate(cases):
            d = lambda tag, n: (hashlib.shake_256(b"wgcm-%s-%d" % (tag, i)).digest(n) if n else b'')
            key, iv, aad, pt = d(b"key", 32), d(b"iv", 24), d(b"aad", al), d(b"pt", pl)
            ct, T = wgcm_encrypt(prof, key, iv, aad, pt, tl)
            print(prof, h(key), h(iv), h(aad), h(pt), h(ct), h(T))
    # deterministic-IV construction vectors (fixed || BE96 counter), all profiles
    fixed = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaab")
    key = hashlib.shake_256(b"wgcm-det-key").digest(32)
    pt = hashlib.shake_256(b"wgcm-det-pt").digest(40)
    for prof in PROFILES:
        for n in (0, 1, 2):
            iv = ivgen_det(fixed, n)
            ct, T = wgcm_encrypt(prof, key, iv, b'', pt, 32)
            print(prof, h(key), h(iv), '-', h(pt), h(ct), h(T))

TOOLS_DIR = Path(__file__).resolve().parent
KAT_DIR = (TOOLS_DIR / '..' / '..' / '..' / 'tests' / 'kat' / 'wgcm').resolve()
NS_DIR = TOOLS_DIR / 'poly_vs_polyval' / 'test_data'

def _confined(rel_dir, name):
    """Open only fixed file names inside tools/ or tests/kat/wgcm/ (rejects anything that
    resolves elsewhere, e.g. through a symlink)."""
    path = (rel_dir / name).resolve()
    if not (path.is_relative_to(TOOLS_DIR) or path.is_relative_to(KAT_DIR)):
        raise ValueError("refusing path outside tools/ and tests/kat/wgcm/: %s" % path)
    return path

def ns_vectors():
    """Reproduce Nath & Sarkar's published Poly-256 (f) and Polyval-256 (p) vectors
    (github.com/kn-cs/poly_vs_polyval, test_data/*256_verify_*), all lines, then emit a subset
    in our byte convention (field-element integer -> 32 little-endian bytes)."""
    print("# Nath & Sarkar 'Poly Versus Polyval' (arXiv 2610.41565 / ePrint 2026/2707) published vectors,")
    print("# repo https://github.com/kn-cs/poly_vs_polyval commit c954da3ca26176ee3c1a97dd86818933b18cacf9,")
    print("# re-encoded as 32-byte little-endian blocks.  poly256 = Poly over f = x^256+x^10+x^5+x^2+1 (our DGGP")
    print("# profile hash); polyval256 = Polyval over p = x^256+x^254+x^251+x^246+1 (our AVANZI profile hash).")
    print("# Raw Horner over whole blocks (no length block).  Not NIST vectors.")
    for name, prof in (('poly256', 'DGGP'), ('polyval256', 'AVANZI')):
        kf, cf, of = (_confined(NS_DIR, name + s) for s in
                      ('_verify_keyfile.txt', '_verify_test_cases.txt', '_verify_s_outputs.txt'))
        keybits = kf.read_text().strip()
        assert len(keybits) == 256 and set(keybits) <= {'0', '1'}
        H = int(keybits, 2).to_bytes(32, 'little')
        for f in (cf, of, kf):
            print("# sha256(%s) = %s" % (f.name, hashlib.sha256(f.read_bytes()).hexdigest()))
        cases = cf.read_text().split('\n'); outs = of.read_text().split('\n')
        n = 0; keep = {1, 2, 3, 8, 255, 256, 257, 511, 512, 513, 1000, 2047, 2048, 4096, 16384, 65536}
        for line, out in zip(cases, outs):
            if not line.strip(): continue
            hexmsg, bits = line.split()
            blocks = b''.join(int(hexmsg[i:i + 64], 16).to_bytes(32, 'little') for i in range(0, len(hexmsg), 64))
            exp = int(out, 16).to_bytes(32, 'little')
            got = whash(prof, H, blocks)
            assert got == exp, (name, bits)
            n += 1
            if int(bits) in keep:
                print(prof, H.hex(), blocks.hex(), exp.hex(), "# %s msgLen=%s bits" % (name, bits))
        print("# %s: all %d published vectors reproduced by the model" % (name, n))
        sys.stderr.write("%s: %d published vectors reproduced\n" % (name, n))

def verify_kat():
    n = 0
    for line in _confined(KAT_DIR, 'wgcm_model_vectors.txt').read_text().splitlines():
        if line.startswith('#') or not line.strip(): continue
        prof, key, iv, aad, pt, ct, tag = (x if x != '-' else '' for x in line.split()[:7])
        c, t = wgcm_encrypt(prof, bytes.fromhex(key), bytes.fromhex(iv), bytes.fromhex(aad),
                            bytes.fromhex(pt), len(tag) // 2)
        assert (c.hex(), t.hex()) == (ct, tag); n += 1
    for line in _confined(KAT_DIR, 'nath_sarkar_hash_vectors.txt').read_text().splitlines():
        if line.startswith('#') or not line.strip(): continue
        prof, h, blocks, out = line.split()[:4]
        assert whash(prof, bytes.fromhex(h), bytes.fromhex(blocks)).hex() == out; n += 1
    print("# verify: %d KAT lines reproduced by the model" % n)

if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'check'
    if cmd == 'check': check()
    elif cmd == 'aead': check(); aead_vectors()
    elif cmd == 'ns': ns_vectors()
    elif cmd == 'verify': verify_kat()
