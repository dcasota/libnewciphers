"""The AES / Even-Mansour one-way functions of FAEST, their witness and the
zero-knowledge constraint systems of prover and verifier (``owf.c``,
``aes.c``: ``aes_extend_witness_7``, ``faest_aes_*.c``, ``universal_hashing.c``).

Conventions: bytes are ``bytes``; a "tag"/"key" list holds one GF(2^lambda)
element (an ``int``) per bit, bit ``i`` of byte ``j`` at index ``8*j + i``.
The prover works with polynomials of degree up to 7 in the VOLE variable;
``x[m]`` is the coefficient of degree ``m``.
"""

from ._aes import RCON, Rijndael, expand_key
from ._field import PROOF_FIELDS
from ._params import D_ZK

_XTIME = bytes(((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF for x in range(256))


def _rotr8(x, n):
    return ((x >> n) | (x << (8 - n))) & 0xFF


_INV_AFFINE = bytes(_rotr8(x, 7) ^ _rotr8(x, 5) ^ _rotr8(x, 2) ^ 0x05 for x in range(256))


# ------------------------------------------------------------------ the one-way functions
def _cipher(P, key):
    """The block cipher of the parameter set, keyed with ``key``."""
    nk = P.lam // 32
    return Rijndael(key, nk, P.nst, P.rounds)


def owf(P, key, owf_input):
    """Public-key part: OWF output for the secret ``key`` and the public ``owf_input``."""
    if P.em:
        # Even-Mansour: the public input is the cipher key, the secret is the block
        out = _cipher(P, owf_input).encrypt(key)
        return bytes(a ^ b for a, b in zip(out, key))
    c = _cipher(P, key)
    if P.lam == 128:
        return c.encrypt(owf_input)
    second = bytes([owf_input[0] ^ 1]) + owf_input[1:]
    return c.encrypt(owf_input) + c.encrypt(second)


def extend_witness(P, key, owf_input):
    """``aes_extend_witness_7``: key (schedule) bytes plus every second round state."""
    lam = P.lam
    if P.em:
        key, block = owf_input, key  # cipher key is public, the block is secret
    else:
        block = owf_input
    c = _cipher(P, key)
    nb = P.nst
    beta = (lam + 32 * nb - 1) // (32 * nb)
    out = []
    if not P.em:
        words = b"".join(c.round_keys)
        nk = lam // 32
        out.append(words[:4 * nk])
        ik = nk
        for _ in range(P.ske // 4):
            out.append(words[4 * ik:4 * ik + 4])
            ik += 6 if lam == 192 else 4
    else:
        out.append(block[:P.lb])
    for b in range(beta):
        st = block[:4 * nb]
        if b == 1:
            st = bytes([st[0] ^ 1]) + st[1:]
        st = c.add_round_key(st, 0)
        for rnd in range(1, P.rounds):
            st = c.shift_rows(c.sub_bytes(st))
            if rnd % 2 == 0:
                out.append(st)
            st = c.add_round_key(c.mix_columns(st), rnd)
    w = b"".join(out)
    assert len(w) == P.ell // 8
    return w


# ------------------------------------------------------------------ ZK hashes
class ZkHash7:
    """``zk_hash_*_7``: seven universal hashes, one per polynomial degree 0..6."""

    def __init__(self, F, sd):
        lb = F.nbytes
        self.F = F
        self.r0 = F.load(sd, 0)
        self.r1 = F.load(sd, lb)
        self.mul_s = F.fixed(F.load(sd, 2 * lb))
        self.mul_t = F.fixed(int.from_bytes(sd[3 * lb:3 * lb + 8], "little"), 64)
        self.h0 = [0] * 7
        self.h1 = [0] * 7

    def update(self, v):
        ms = self.mul_s
        mt = self.mul_t
        h0 = self.h0
        h1 = self.h1
        for d in range(7):
            x = h0[d]
            h0[d] = (ms(x) if x else 0) ^ v[d]
            x = h1[d]
            h1[d] = (mt(x) if x else 0) ^ v[d]

    def raise_and_update(self, v1, v2):
        """Absorb the degree-2 constraint ``v1 + v2*X`` raised to degree 6 (times X^5)."""
        ms = self.mul_s
        mt = self.mul_t
        h0 = self.h0
        h1 = self.h1
        for d in range(7):
            x = h0[d]
            if x:
                h0[d] = ms(x)
            x = h1[d]
            if x:
                h1[d] = mt(x)
        h0[5] ^= v1
        h1[5] ^= v1
        h0[6] ^= v2
        h1[6] ^= v2

    def finalize(self, x1):
        mul = self.F.mul
        return [mul(self.r0, self.h0[i]) ^ mul(self.r1, self.h1[i]) ^ x1[i] for i in range(7)]


class ZkHash:
    """``zk_hash_*``: the verifier's single universal hash."""

    def __init__(self, F, sd):
        lb = F.nbytes
        self.F = F
        self.r0 = F.load(sd, 0)
        self.r1 = F.load(sd, lb)
        self.mul_s = F.fixed(F.load(sd, 2 * lb))
        self.mul_t = F.fixed(int.from_bytes(sd[3 * lb:3 * lb + 8], "little"), 64)
        self.h0 = 0
        self.h1 = 0

    def update(self, v):
        self.h0 = self.mul_s(self.h0) ^ v
        self.h1 = self.mul_t(self.h1) ^ v

    def finalize(self, x1):
        mul = self.F.mul
        return mul(self.r0, self.h0) ^ mul(self.r1, self.h1) ^ x1


# ------------------------------------------------------------------ shared helpers
def _conjugates_const(F, state):
    """F256/F2.Conjugates for known bytes: the 8 Frobenius conjugates of every lifted byte."""
    y = []
    sq = F.sq
    bc = F.bc_bits
    for b in state:
        v = bc[b]
        y.append(v)
        for _ in range(7):
            v = sq(v)
            y.append(v)
    return y


def _conjugates(F, tags, nbytes):
    """The same on bit commitments (squaring is linear on the bits)."""
    y = []
    bc = F.byte_combine
    sq_bit = F.sq_bit
    for i in range(nbytes):
        x = tags[8 * i:8 * i + 8]
        y.append(bc(x))
        for _ in range(7):
            x = sq_bit(x)
            y.append(bc(x))
    return y


def _shift_index(nst):
    """Source index for every state byte under ShiftRows."""
    idx = []
    for c in range(nst):
        for r in range(4):
            if nst != 8 or r <= 1:
                idx.append(4 * ((c + r) % nst) + r)
            else:
                idx.append(4 * ((c + r + 1) % nst) + r)
    return idx


def _inv_shift_index(nst):
    idx = []
    for c in range(nst):
        for r in range(4):
            if nst != 8 or r <= 1:
                idx.append(4 * ((c + nst - r) % nst) + r)
            else:
                idx.append(4 * ((c + nst - r - 1) % nst) + r)
    return idx


def _mix_column(F, v, bc2mul):
    """MixColumns on lifted bytes (one list of 4*Nst field elements)."""
    out = []
    for c in range(0, len(v), 4):
        a0, a1, a2, a3 = v[c:c + 4]
        s = a0 ^ a1 ^ a2 ^ a3
        out.append(a0 ^ s ^ bc2mul(a0 ^ a1))
        out.append(a1 ^ s ^ bc2mul(a1 ^ a2))
        out.append(a2 ^ s ^ bc2mul(a2 ^ a3))
        out.append(a3 ^ s ^ bc2mul(a3 ^ a0))
    return out


def _inverse_affine_tags(x):
    """Tags of the inverse S-box affine map of one byte (constant part not included)."""
    return [x[(b - 1) % 8] ^ x[(b - 3) % 8] ^ x[(b - 6) % 8] for b in range(8)]


def _bitwise_mix_column_tags(tags, nst):
    out = []
    for c in range(nst):
        a = tags[32 * c:32 * c + 32]
        b = []
        for r in range(4):
            a7 = a[8 * r + 7]
            b += [a7, a[8 * r] ^ a7, a[8 * r + 1], a[8 * r + 2] ^ a7, a[8 * r + 3] ^ a7,
                  a[8 * r + 4], a[8 * r + 5], a[8 * r + 6]]
        col = [0] * 32
        for i in range(8):
            s = a[i] ^ a[8 + i] ^ a[16 + i] ^ a[24 + i]
            for r in range(4):
                col[8 * r + i] = a[8 * r + i] ^ s ^ b[8 * r + i] ^ b[8 * ((r + 1) % 4) + i]
        out += col
    return out


def _keyexp_forward_tags(lam, rounds, w_tag):
    nk = lam // 32
    y = list(w_tag[:lam])
    i_wd = lam
    for j in range(nk, 4 * (rounds + 1)):
        if j % nk == 0 or (nk > 6 and j % nk == 4):
            y += w_tag[i_wd:i_wd + 32]
            i_wd += 32
        else:
            a = 32 * (j - nk)
            b = 32 * (j - 1)
            y += [y[a + i] ^ y[b + i] for i in range(32)]
    return y


def _xor_list(a, b):
    return [x ^ y for x, y in zip(a, b)]


def _xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# ------------------------------------------------------------------ prover
def _sbox_eval_prover(F, state, state_tag):
    """Degree-7 commitment to the S-box output of every state byte (affine part included)."""
    n = len(state)
    conj = _conjugates_const(F, state)
    conj_tag = _conjugates(F, state_tag, n)
    mul = F.mul
    C = F.c
    cmul = [F.fixed(c) for c in C[:8]]
    out = [[0] * n for _ in range(8)]
    for j in range(n):
        p1 = [[0] * 4 for _ in range(3)]
        f1 = [[0] * 4 for _ in range(2)]
        for i in range(4):
            t0 = conj_tag[8 * j + 2 * i]
            t1 = conj_tag[8 * j + 2 * i + 1]
            v0 = conj[8 * j + 2 * i]
            v1 = conj[8 * j + 2 * i + 1]
            p1[0][i] = mul(t0, t1)
            p1[1][i] = mul(t0, v1) ^ mul(v0, t1)
            p1[2][i] = mul(v0, v1)
            f1[0][i] = cmul[2 * i](t1) ^ cmul[2 * i + 1](t0)
            f1[1][i] = cmul[2 * i](v1) ^ cmul[2 * i + 1](v0)
        p2 = [[0, 0] for _ in range(5)]
        f2 = [[0, 0] for _ in range(4)]
        for i in range(2):
            for m in range(3):
                for k in range(3):
                    p2[m + k][i] ^= mul(p1[m][2 * i], p1[k][2 * i + 1])
            for m in range(2):
                for k in range(3):
                    f2[m + k][i] ^= mul(f1[m][2 * i], p1[k][2 * i + 1]) ^ mul(f1[m][2 * i + 1], p1[k][2 * i])
        res = [0] * 8
        for m in range(4):
            for k in range(5):
                res[m + k] ^= mul(f2[m][0], p2[k][1]) ^ mul(f2[m][1], p2[k][0])
        res[7] ^= C[8]
        for m in range(8):
            out[m][j] = res[m]
    return out


def _inverse_sbox_eval_prover(F, s_dd, s_dd_tag):
    n = len(s_dd)
    s = s_dd.translate(_INV_AFFINE)
    s_tag = []
    for i in range(n):
        s_tag += _inverse_affine_tags(s_dd_tag[8 * i:8 * i + 8])
    conj = _conjugates_const(F, s)
    conj_tag = _conjugates(F, s_tag, n)
    mul = F.mul
    out = [[0] * n for _ in range(8)]
    for j in range(n):
        b = [conj_tag[8 * j + 1], conj[8 * j + 1], 0, 0, 0, 0, 0, 0]
        for i in range(2, 8):
            t = conj_tag[8 * j + i]
            v = conj[8 * j + i]
            nb = [0] * 8
            for m in range(i):
                x = b[m]
                nb[m] ^= mul(x, t)
                nb[m + 1] ^= mul(x, v)
            b = nb
        for m in range(8):
            out[m][j] = b[m]
    return out


def _expkey_constraints_prover(P, F, hasher, w, w_tag):
    lam = P.lam
    nk = lam // 32
    rounds = P.rounds
    ske = P.ske
    iwd_inc = 192 if lam == 192 else 128
    rcon_every = 4 * (lam // 128)
    # key expansion forward
    k = bytearray(w[:lam // 8])
    i_wd = lam
    for j in range(nk, 4 * (rounds + 1)):
        if j % nk == 0 or (nk > 6 and j % nk == 4):
            k += w[i_wd // 8:i_wd // 8 + 4]
            i_wd += 32
        else:
            k += _xor_bytes(k[4 * (j - nk):4 * (j - nk) + 4], k[4 * (j - 1):4 * (j - 1) + 4])
    k = bytes(k)
    k_tag = _keyexp_forward_tags(lam, rounds, w_tag)
    # key expansion backward: inputs of the key-schedule S-boxes
    x = w[lam // 8:]
    x_tag = w_tag[lam:]
    w_flat = bytearray(ske)
    w_flat_tag = []
    iwd = 0
    for j in range(ske):
        xt = x[j] ^ k[(iwd + (j % 4) * 8) // 8]
        base = iwd + (j % 4) * 8
        xt_tag = [x_tag[8 * j + b] ^ k_tag[base + b] for b in range(8)]
        if j % rcon_every == 0:
            xt ^= RCON[j // rcon_every]
        w_flat[j] = _INV_AFFINE[xt]
        w_flat_tag += _inverse_affine_tags(xt_tag)
        if j % 4 == 3:
            iwd += iwd_inc
    mul = F.mul
    sq = F.sq
    bc = F.byte_combine
    bcsq = F.byte_combine_sq
    bcb = F.bc_bits
    iwd = 32 * (nk - 1)
    for j in range(0, ske, 4):
        for r in range(4):
            if lam == 256:
                rp = (r + 1) % 4 if j % 8 == 0 else r
            else:
                rp = (r + 1) % 4
            k_hat = bcb[k[(iwd + 8 * rp) // 8]]
            k_hat_sq = sq(k_hat)
            w_hat = bcb[w_flat[j + r]]
            w_hat_sq = sq(w_hat)
            k_hat_tag = bc(k_tag, iwd + 8 * rp)
            k_hat_tag_sq = bcsq(k_tag, iwd + 8 * rp)
            w_hat_tag = bc(w_flat_tag, 8 * j + 8 * r)
            w_hat_tag_sq = bcsq(w_flat_tag, 8 * j + 8 * r)
            v1 = mul(k_hat_sq, w_hat_tag) ^ k_hat_tag ^ mul(k_hat_tag_sq, w_hat)
            hasher.raise_and_update(mul(k_hat_tag_sq, w_hat_tag), v1)
            v1 = mul(k_hat, w_hat_tag_sq) ^ w_hat_tag ^ mul(k_hat_tag, w_hat_sq)
            hasher.raise_and_update(mul(k_hat_tag, w_hat_tag_sq), v1)
        iwd += iwd_inc
    return k, k_tag


def _enc_constraints_prover(P, F, hasher, owf_in, owf_in_tag, owf_out, owf_out_tag, w, w_tag, k, k_tag):
    nst = P.nst
    nbytes = 4 * nst
    nbits = 8 * nbytes
    half = P.rounds // 2
    shift = _shift_index(nst)
    inv_shift = _inv_shift_index(nst)
    bc2mul = F.fixed(F.bc2)
    bc = F.byte_combine
    bcb = F.bc_bits
    state = _xor_bytes(owf_in, k[:nbytes])
    state_tag = _xor_list(owf_in_tag, k_tag[:nbits])
    for r in range(half):
        deg = _sbox_eval_prover(F, state, state_tag)
        deg = [_mix_column(F, [d[i] for i in shift], bc2mul) for d in deg]
        # AddRoundKey on lifted bytes: the key byte is the degree-1 polynomial tag + value*X
        kb = k[(2 * r + 1) * nbytes:(2 * r + 2) * nbytes]
        kt = k_tag[(2 * r + 1) * nbits:(2 * r + 2) * nbits]
        deg[7] = [deg[7][i] ^ bcb[kb[i]] for i in range(nbytes)]
        deg[6] = [deg[6][i] ^ bc(kt, 8 * i) for i in range(nbytes)]
        if r == half - 1:
            s_tilde = _xor_bytes(owf_out, k[P.rounds * nbytes:(P.rounds + 1) * nbytes])
            s_tilde_tag = _xor_list(owf_out_tag, k_tag[P.rounds * nbits:(P.rounds + 1) * nbits])
        else:
            s_tilde = w[nbytes * r:nbytes * (r + 1)]
            s_tilde_tag = w_tag[nbits * r:nbits * (r + 1)]
        s_dd = bytes(s_tilde[i] for i in inv_shift)
        s_dd_tag = []
        for i in inv_shift:
            s_dd_tag += s_tilde_tag[8 * i:8 * i + 8]
        b = _inverse_sbox_eval_prover(F, s_dd, s_dd_tag)
        for i in range(nbytes):
            hasher.update([b[m][i] ^ deg[m][i] for m in range(7)])
        if r != half - 1:
            # next state = MixColumns(s_tilde) + round key, on bits
            st = bytearray(nbytes)
            for c in range(0, nbytes, 4):
                a0, a1, a2, a3 = s_tilde[c:c + 4]
                s = a0 ^ a1 ^ a2 ^ a3
                st[c] = a0 ^ s ^ _XTIME[a0] ^ _XTIME[a1]
                st[c + 1] = a1 ^ s ^ _XTIME[a1] ^ _XTIME[a2]
                st[c + 2] = a2 ^ s ^ _XTIME[a2] ^ _XTIME[a3]
                st[c + 3] = a3 ^ s ^ _XTIME[a3] ^ _XTIME[a0]
            st_tag = _bitwise_mix_column_tags(s_tilde_tag, nst)
            state = _xor_bytes(st, k[(2 * r + 2) * nbytes:(2 * r + 3) * nbytes])
            state_tag = _xor_list(st_tag, k_tag[(2 * r + 2) * nbits:(2 * r + 3) * nbits])


def prove(P, w, w_tag, u_bar, v_bar, owf_in, owf_out, chall_2):
    """``aes_*_prover``: returns (a0_tilde, [a1..a6]) as field elements."""
    F = PROOF_FIELDS[P.lam]
    ell = P.ell
    hasher = ZkHash7(F, chall_2)
    sq = F.sq
    for i in range(ell):
        t = w_tag[i]
        hasher.raise_and_update(sq(t), t)  # w_i * (1 - w_i) = 0

    # the two top key bits are not both 1
    b0 = w[0] & 1
    b1 = (w[0] >> 1) & 1
    v1 = (w_tag[0] if b1 else 0) ^ (w_tag[1] if b0 else 0)
    hasher.raise_and_update(F.mul(w_tag[0], w_tag[1]), v1)

    bs = 32 * P.nst
    bsb = bs // 8
    beta = (P.lam + bs - 1) // bs
    if P.em:
        nk = P.lam // 32
        rkeys = b"".join(expand_key(owf_in, nk, nk, P.rounds))
        rkeys_tag = [0] * (8 * len(rkeys))
        blk = bytearray(w[:bsb])
        blk_tag = w_tag[:bs]
        out = _xor_bytes(w[:bsb], owf_out)
        out_tag = w_tag[:bs]
    else:
        blk = bytearray(owf_in[:bsb])
        blk_tag = [0] * bs
        out = owf_out[:beta * bsb]
        out_tag = [0] * (beta * bs)
        rkeys, rkeys_tag = _expkey_constraints_prover(P, F, hasher, w, w_tag)
    for b in range(beta):
        if b == 1:
            blk[0] ^= 1
        off = P.lke + b * P.lenc
        _enc_constraints_prover(P, F, hasher, bytes(blk), blk_tag, out[b * bsb:(b + 1) * bsb],
                                out_tag[b * bs:(b + 1) * bs], w[off // 8:], w_tag[off:], rkeys, rkeys_tag)

    x1 = [v_bar[0]]
    for j in range(1, D_ZK - 1):
        x1.append(u_bar[j - 1] ^ v_bar[j])
    x1.append(u_bar[D_ZK - 2])
    a = hasher.finalize(x1)
    return a[0], a[1:]


# ------------------------------------------------------------------ verifier
def _sbox_eval_verifier(F, state_key, delta_i, nbytes):
    ck = _conjugates(F, state_key, nbytes)
    mul = F.mul
    C = F.c
    cmul = [F.fixed(c) for c in C[:8]]
    zeta_delta = mul(C[8], delta_i[7])
    out = []
    for j in range(nbytes):
        p1 = []
        f1 = []
        for i in range(4):
            a = ck[8 * j + 2 * i]
            b = ck[8 * j + 2 * i + 1]
            p1.append(mul(a, b))
            f1.append(cmul[2 * i](b) ^ cmul[2 * i + 1](a))
        p2 = [mul(p1[0], p1[1]), mul(p1[2], p1[3])]
        f2 = [mul(f1[0], p1[1]) ^ mul(f1[1], p1[0]), mul(f1[2], p1[3]) ^ mul(f1[3], p1[2])]
        out.append(mul(f2[0], p2[1]) ^ mul(f2[1], p2[0]) ^ zeta_delta)
    return out


def _inverse_affine_key(x, delta):
    y = _inverse_affine_tags(x)
    y[0] ^= delta
    y[2] ^= delta
    return y


def _inverse_sbox_eval_verifier(F, s_dd_key, delta, nbytes):
    s_key = []
    for i in range(nbytes):
        s_key += _inverse_affine_key(s_dd_key[8 * i:8 * i + 8], delta)
    ck = _conjugates(F, s_key, nbytes)
    mul = F.mul
    out = []
    for j in range(nbytes):
        b = ck[8 * j + 1]
        for i in range(2, 8):
            b = mul(b, ck[8 * j + i])
        out.append(b)
    return out


def _expkey_constraints_verifier(P, F, hasher, w_key, delta_i):
    lam = P.lam
    nk = lam // 32
    ske = P.ske
    iwd_inc = 192 if lam == 192 else 128
    rcon_every = 4 * (lam // 128)
    delta = delta_i[1]
    k_key = _keyexp_forward_tags(lam, P.rounds, w_key)
    x_key = w_key[lam:]
    w_flat_key = []
    iwd = 0
    for j in range(ske):
        base = iwd + (j % 4) * 8
        xt = [x_key[8 * j + b] ^ k_key[base + b] for b in range(8)]
        if j % rcon_every == 0:
            rc = RCON[j // rcon_every]
            for b in range(8):
                if (rc >> b) & 1:
                    xt[b] ^= delta
        w_flat_key += _inverse_affine_key(xt, delta)
        if j % 4 == 3:
            iwd += iwd_inc
    mul = F.mul
    bc = F.byte_combine
    bcsq = F.byte_combine_sq
    mul_d1 = F.fixed(delta)
    mul_d5 = F.fixed(delta_i[5])
    iwd = 32 * (nk - 1)
    for j in range(0, ske, 4):
        for r in range(4):
            if lam == 256:
                rp = (r + 1) % 4 if j % 8 == 0 else r
            else:
                rp = (r + 1) % 4
            k_hat = bc(k_key, iwd + 8 * rp)
            k_hat_sq = bcsq(k_key, iwd + 8 * rp)
            w_hat = bc(w_flat_key, 8 * j + 8 * r)
            w_hat_sq = bcsq(w_flat_key, 8 * j + 8 * r)
            hasher.update(mul_d5(mul(k_hat_sq, w_hat) ^ mul_d1(k_hat)))
            hasher.update(mul_d5(mul(k_hat, w_hat_sq) ^ mul_d1(w_hat)))
        iwd += iwd_inc
    return k_key


def _enc_constraints_verifier(P, F, hasher, in_key, out_key, w_key, rkeys_key, delta_i):
    nst = P.nst
    nbytes = 4 * nst
    nbits = 8 * nbytes
    half = P.rounds // 2
    shift = _shift_index(nst)
    inv_shift = _inv_shift_index(nst)
    bc2mul = F.fixed(F.bc2)
    mul_d6 = F.fixed(delta_i[6])
    bc = F.byte_combine
    state_key = _xor_list(in_key, rkeys_key[:nbits])
    for r in range(half):
        st = _sbox_eval_verifier(F, state_key, delta_i, nbytes)
        st = _mix_column(F, [st[i] for i in shift], bc2mul)
        kt = rkeys_key[(2 * r + 1) * nbits:(2 * r + 2) * nbits]
        st = [st[i] ^ mul_d6(bc(kt, 8 * i)) for i in range(nbytes)]
        if r == half - 1:
            s_tilde = _xor_list(out_key, rkeys_key[P.rounds * nbits:(P.rounds + 1) * nbits])
        else:
            s_tilde = w_key[nbits * r:nbits * (r + 1)]
        s_dd = []
        for i in inv_shift:
            s_dd += s_tilde[8 * i:8 * i + 8]
        b = _inverse_sbox_eval_verifier(F, s_dd, delta_i[1], nbytes)
        for i in range(nbytes):
            hasher.update(b[i] ^ st[i])
        if r != half - 1:
            state_key = _xor_list(_bitwise_mix_column_tags(s_tilde, nst),
                                  rkeys_key[(2 * r + 2) * nbits:(2 * r + 3) * nbits])


def _const_keys(data, nbits, delta):
    """ConstantToVOLE (verifier): key = bit * Delta."""
    return [delta if (data[i >> 3] >> (i & 7)) & 1 else 0 for i in range(nbits)]


def verify_constraints(P, d, q_key, q_bar, owf_in, owf_out, chall_2, delta, a1toi):
    """``aes_*_verifier``: recompute a0_tilde from the verifier's VOLE keys."""
    F = PROOF_FIELDS[P.lam]
    ell = P.ell
    mul = F.mul
    hasher = ZkHash(F, chall_2)
    delta_i = [1, delta]
    for j in range(2, D_ZK + 1):
        if j & 1 == 0:
            delta_i.append(F.sq(delta_i[j // 2]))
        else:
            delta_i.append(mul(delta_i[j - 1], delta))
    q = [q_key[i] ^ delta if (d[i >> 3] >> (i & 7)) & 1 else q_key[i] for i in range(ell)]

    q_star = q_bar[0]
    for j in range(1, D_ZK - 1):
        q_star ^= mul(q_bar[j], delta_i[j])

    mul_d5 = F.fixed(delta_i[5])
    for i in range(ell):
        x = q[i]
        hasher.update(mul_d5(mul(x, x ^ delta)))

    hasher.update(mul_d5(mul(q[0], q[1])))

    bs = 32 * P.nst
    beta = (P.lam + bs - 1) // bs
    if P.em:
        nk = P.lam // 32
        rk = b"".join(expand_key(owf_in, nk, nk, P.rounds))
        rkeys_key = _const_keys(rk, 8 * len(rk), delta)
        in_key = q[:bs]
        out_key = _xor_list(_const_keys(owf_out, bs, delta), q[:bs])
    else:
        in_key = _const_keys(owf_in, bs, delta)
        out_key = _const_keys(owf_out, beta * bs, delta)
        rkeys_key = _expkey_constraints_verifier(P, F, hasher, q, delta_i)
    for b in range(beta):
        if b == 1:
            in_key = list(in_key)
            in_key[0] ^= delta
        off = P.lke + b * P.lenc
        _enc_constraints_verifier(P, F, hasher, in_key, out_key[b * bs:(b + 1) * bs], q[off:], rkeys_key, delta_i)

    q_tilde = hasher.finalize(q_star)
    acc = mul(a1toi[0], delta) ^ q_tilde
    for j in range(2, D_ZK):
        acc ^= mul(a1toi[j - 1], delta_i[j])
    return acc
