"""The concatenated code of HQC: shortened Reed-Solomon over GF(2^8) (outer code) and
duplicated Reed-Muller RM(1, 7) (inner code). Port of ``gf.c``, ``reed_solomon.c`` and
``reed_muller.c`` of the HQC reference implementation v5.1.1.

GF(2^8) is defined by x^8 + x^4 + x^3 + x + 1 (0x11B) with the generator alpha = 3.
All tables (exp/log, the Reed-Solomon generator polynomial, the powers of alpha used by
the decoder, the Reed-Muller codewords) are computed here, not copied from the C headers.
"""

# ------------------------------------------------------------------------- GF(2^8)
_GF_POLY = 0x11B
_EXP = [0] * 510
_LOG = [0] * 256


def _init_gf():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x ^= x << 1          # multiply by alpha = 3 = x + 1
        if x & 0x100:
            x ^= _GF_POLY
    for i in range(255, 510):
        _EXP[i] = _EXP[i - 255]


_init_gf()


def gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_inverse(a):
    """a^254: the inverse, with 0 -> 0 (as the C code)."""
    if a == 0:
        return 0
    return _EXP[255 - _LOG[a]]


def _alpha_pow(e):
    return _EXP[e % 255]


# ------------------------------------------------------------------- Reed-Solomon
class ReedSolomon:
    """Shortened Reed-Solomon code [n1, k] over GF(2^8) correcting t errors.

    The codeword is ``parity (n1 - k bytes) || message (k bytes)``. Like the C decoder,
    ``decode`` only repairs the k message positions.
    """

    def __init__(self, n1, k, t):
        self.n1 = n1
        self.k = k
        self.t = t
        # generator polynomial: prod_{i=1..2t} (x - alpha^i), lowest coefficient first
        poly = [1]
        for i in range(1, 2 * t + 1):
            a = _alpha_pow(i)
            new = [0] * (len(poly) + 1)
            for j, c in enumerate(poly):
                new[j] ^= gf_mul(c, a)
                new[j + 1] ^= c
            poly = new
        self.gen = poly                               # 2t + 1 coefficients (PARAM_G)
        assert len(poly) == n1 - k + 1
        # alpha^((i + 1) * j), i < 2t, 1 <= j < n1  (alpha_ij_pow in the C header)
        self._syn_log = [[((i + 1) * j) % 255 for j in range(1, n1)] for i in range(2 * t)]
        # beta_i^-j for the message positions: beta_i^-1 = alpha^-(n1 - k + i)
        # (eval_alpha_pow in the C header), stored as logarithms
        self._beta_log = [
            [(-(n1 - k + i) * j) % 255 for j in range(1, t + 1)] for i in range(k)
        ]

    def encode(self, msg: bytes) -> bytes:
        n1, k = self.n1, self.k
        g = self.gen
        npar = n1 - k
        glog = [_LOG[c] if c else -1 for c in g]
        cdw = [0] * npar
        EXP, LOG = _EXP, _LOG
        for i in range(k):
            gate = msg[k - 1 - i] ^ cdw[npar - 1]
            if gate:
                lg = LOG[gate]
                for j in range(npar - 1, 0, -1):
                    cdw[j] = cdw[j - 1] ^ (EXP[lg + glog[j]] if glog[j] >= 0 else 0)
                cdw[0] = EXP[lg + glog[0]] if glog[0] >= 0 else 0
            else:
                cdw[1:] = cdw[:-1]
                cdw[0] = 0
        return bytes(cdw) + bytes(msg)

    def _eval(self, poly, blog):
        """poly[0] + sum_{j>=1} poly[j] * beta^-j, with the logs of beta^-j in ``blog``."""
        EXP, LOG = _EXP, _LOG
        out = poly[0]
        for j in range(1, self.t + 1):
            c = poly[j]
            if c:
                out ^= EXP[LOG[c] + blog[j - 1]]
        return out

    def decode(self, cdw: bytes) -> bytes:
        n1, k, t = self.n1, self.k, self.t
        EXP, LOG = _EXP, _LOG

        # syndromes S_i = sum_j cdw[j] * alpha^((i + 1) j)
        nz = [(j, LOG[c]) for j, c in enumerate(cdw) if c and j]
        syn = []
        for i in range(2 * t):
            row = self._syn_log[i]
            s = cdw[0]
            for j, lc in nz:
                s ^= EXP[lc + row[j - 1]]
            syn.append(s)

        # error locator polynomial sigma (Berlekamp-Massey, as written in the C code)
        sigma = [0] * (t + 1)
        sigma[0] = 1
        deg_sigma = 0
        x_sigma_rho = [0] * (t + 1)
        x_sigma_rho[1] = 1
        deg_sigma_rho = 0
        rho = -1
        d_rho = 1
        d_mu = syn[0]
        for mu in range(2 * t):
            sigma_mu = sigma[:]
            deg_sigma_mu = deg_sigma
            q = gf_mul(d_mu, gf_inverse(d_rho))
            top = min(mu + 1, t)
            if q:
                lq = LOG[q]
                for i in range(1, top + 1):
                    c = x_sigma_rho[i]
                    if c:
                        sigma[i] ^= EXP[lq + LOG[c]]
            deg_x_sigma_rho = mu - rho + deg_sigma_rho
            if d_mu != 0 and deg_sigma_mu < deg_x_sigma_rho:
                deg_sigma = deg_x_sigma_rho
                x_sigma_rho = [x_sigma_rho[0]] + sigma_mu[:t]
                deg_sigma_rho = deg_sigma_mu
                rho = mu
                d_rho = d_mu
            else:
                x_sigma_rho = [x_sigma_rho[0]] + x_sigma_rho[:t]
            if mu + 1 < 2 * t:
                d_mu = syn[mu + 1]
                for i in range(1, top + 1):
                    a = sigma[i]
                    b = syn[mu + 1 - i]
                    if a and b:
                        d_mu ^= EXP[LOG[a] + LOG[b]]

        # error evaluator polynomial z and the odd part of sigma (its formal derivative)
        z = [0] * (t + 1)
        z[0] = 1
        for i in range(t):
            v = syn[i]
            for j in range(i):
                v ^= gf_mul(sigma[j + 1], syn[i - 1 - j])
            z[i + 1] = v ^ sigma[i + 1]
        sigma_odd = [0] * (t + 1)
        for i in range(1, t + 1, 2):
            sigma_odd[i] = sigma[i]

        # correct the message positions
        msg = bytearray(cdw[n1 - k :])
        for i in range(k):
            blog = self._beta_log[i]
            if self._eval(sigma, blog) & 0xFF:
                continue                      # sigma(beta_i^-1) != 0: no error here
            den = self._eval(sigma_odd, blog)
            if den == 0:
                continue
            num = self._eval(z, blog)
            msg[i] ^= gf_mul(num, gf_inverse(den))
        return bytes(msg)


# -------------------------------------------------------------------- Reed-Muller
def _rm_codeword(message):
    """The 128-bit RM(1, 7) codeword of one byte, as 16 bytes (four little-endian words)."""
    def bit0mask(x):
        return 0xFFFFFFFF if x & 1 else 0

    w = bit0mask(message >> 7)
    w ^= bit0mask(message >> 0) & 0x55555555
    w ^= bit0mask(message >> 1) & 0x33333333
    w ^= bit0mask(message >> 2) & 0x0F0F0F0F
    w ^= bit0mask(message >> 3) & 0xFF00FF00
    w ^= bit0mask(message >> 4) & 0xFFFF0000
    u0 = w
    w ^= bit0mask(message >> 5)
    u1 = w
    w ^= bit0mask(message >> 6)
    u3 = w
    w ^= bit0mask(message >> 5)
    u2 = w
    return b"".join(x.to_bytes(4, "little") for x in (u0, u1, u2, u3))


_RM_TABLE = [_rm_codeword(m) for m in range(256)]
# the 8 bits of a byte, most significant first (the decoder's "bit ^ 7" order)
_BITS_MSB = [tuple((b >> (7 - k)) & 1 for k in range(8)) for b in range(256)]


class ReedMuller:
    """RM(1, 7) with every 128-bit codeword repeated ``ceil(n2 / 128)`` times."""

    def __init__(self, n2):
        self.mult = (n2 + 127) // 128
        self.block = 16 * self.mult        # bytes per encoded symbol

    def encode(self, msg: bytes) -> bytes:
        mult = self.mult
        table = _RM_TABLE
        return b"".join([table[b] * mult for b in msg])

    def decode(self, cdw: bytes, nsym: int) -> bytes:
        mult = self.mult
        block = self.block
        bits = _BITS_MSB
        out = bytearray(nsym)
        r64 = range(64)
        for s in range(nsym):
            base = s * block
            # expand and sum the copies: 128 counters
            acc = [0] * 128
            for c in range(mult):
                chunk = cdw[base + 16 * c : base + 16 * c + 16]
                pos = 0
                for byte in chunk:
                    if byte:
                        bt = bits[byte]
                        for k in range(8):
                            acc[pos + k] += bt[k]
                    pos += 8
            # Hadamard transform, 7 passes
            p = acc
            for _ in range(7):
                q = [0] * 128
                for i in r64:
                    a = p[2 * i]
                    b = p[2 * i + 1]
                    q[i] = a + b
                    q[i + 64] = a - b
                p = q
            p[0] -= 64 * mult               # half Hadamard transform
            # peak: the first entry with the largest absolute value
            peak_abs = 0
            peak_val = 0
            peak_pos = 0
            for i in range(128):
                t = p[i]
                a = t if t >= 0 else -t
                if a > peak_abs:
                    peak_abs = a
                    peak_val = t
                    peak_pos = i
            if peak_val > 0:
                peak_pos |= 0x80
            out[s] = peak_pos
        return bytes(out)
