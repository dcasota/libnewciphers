# Independent pure-Python AES (FIPS 197) single-block cipher, used only to generate test vectors.
# The S-box is derived from its definition (GF(2^8) inverse + affine map, FIPS 197 Sec. 5.1.1);
# self-test against FIPS 197 Appendix C.1-C.3 on import.  Not constant time; never use for data.

def _xt(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF

def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a, b = _xt(a), b >> 1
    return r

def _make_sbox():
    s = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if _gmul(x, y) == 1)
        b = inv
        for k in (1, 2, 3, 4):
            b ^= ((inv << k) | (inv >> (8 - k))) & 0xFF
        s[x] = b ^ 0x63
    return s

SBOX = _make_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

def expand_key(key):
    nk = len(key) // 4
    assert len(key) in (16, 24, 32)
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xt(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]

def _add(s, k):
    return [a ^ b for a, b in zip(s, k)]

def _shift(s, inv=False):  # state is column-major: s[4*c + r]
    return [s[4 * ((c + (-r if inv else r)) % 4) + r] for c in range(4) for r in range(4)]

def _mix(s, m):
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            out.append(_gmul(m[0], col[r]) ^ _gmul(m[1], col[(r + 1) % 4]) ^
                       _gmul(m[2], col[(r + 2) % 4]) ^ _gmul(m[3], col[(r + 3) % 4]))
    return out

def encrypt_block(key, block):
    rk = expand_key(key)
    s = _add(list(block), rk[0])
    for r in range(1, len(rk)):
        s = _shift([SBOX[b] for b in s])
        if r != len(rk) - 1:
            s = _mix(s, (2, 3, 1, 1))
        s = _add(s, rk[r])
    return bytes(s)

def decrypt_block(key, block):
    rk = expand_key(key)
    s = _add(list(block), rk[-1])
    for r in range(len(rk) - 2, -1, -1):
        s = [INV_SBOX[b] for b in _shift(s, inv=True)]
        s = _add(s, rk[r])
        if r != 0:
            s = _mix(s, (14, 11, 13, 9))
    return bytes(s)

def _selftest():
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    for kl, ct in ((16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
                   (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
                   (32, "8ea2b7ca516745bfeafc49904b496089")):
        key = bytes(range(kl))
        assert encrypt_block(key, pt).hex() == ct, "FIPS 197 App. C, AES-%d" % (8 * kl)
        assert decrypt_block(key, bytes.fromhex(ct)) == pt

_selftest()
