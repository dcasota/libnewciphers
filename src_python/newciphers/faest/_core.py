"""FAEST signing and verification (``faest_impl.c``, ``vole.c``, ``bavc.c``,
``random_oracle.c``, ``universal_hashing.c``: ``vole_hash`` / ``leaf_hash``).

Bit strings are Python integers (bit ``i`` of the C byte array is bit ``i`` of
the integer, i.e. little-endian), matrices over GF(2) are lists of such rows.
"""

import hashlib
from functools import reduce
from operator import xor

from . import _owf
from ._aes import prg, prg_lanes
from ._field import LEAF_FIELDS, PROOF_FIELDS
from ._params import D_ZK, IV_SIZE, N_MASK

_TWEAK_OFFSET = 1 << 31
_N_MASK_BYTES = (N_MASK + 7) // 8
_N_MASK_MASK = (1 << N_MASK) - 1


# ------------------------------------------------------------------ random oracles
def _xof(lam):
    return hashlib.shake_128() if lam == 128 else hashlib.shake_256()


def _h(lam, sep, outlen, *parts):
    """SHAKE(parts || domain separator byte)."""
    ctx = _xof(lam)
    for p in parts:
        ctx.update(p)
    ctx.update(bytes([sep]))
    return ctx.digest(outlen)


def _h5(lam, iv, e, value):
    """H5: an N_MASK-bit digest of (iv, gate index, lambda-bit value)."""
    ctx = _xof(lam)
    ctx.update(iv + e.to_bytes(4, "little") + value.to_bytes(lam // 8, "little") + b"\x05")
    return int.from_bytes(ctx.digest(_N_MASK_BYTES), "little") & _N_MASK_MASK


# ------------------------------------------------------------------ GF(2) linear algebra
def _matmul(rows, x):
    """Bit ``i`` of the result is the parity of ``rows[i] & x``."""
    r = 0
    bit = 1
    for t in rows:
        if (x & t).bit_count() & 1:
            r |= bit
        bit <<= 1
    return r


def _transpose(rows, ncols):
    """Columns of a bit matrix: result[c] has bit r equal to bit c of rows[r]."""
    if not rows:
        return [0] * ncols
    fmt = "0%db" % ncols
    mask = (1 << ncols) - 1
    strs = [format(x & mask, fmt)[::-1] for x in reversed(rows)]
    return [int("".join(t), 2) for t in zip(*strs)]


def _poly_reduce(acc, deg, modulus):
    """Reduce a polynomial of degree < 2*deg modulo a polynomial of degree ``deg``."""
    for i in range(2 * deg, deg, -1):
        if (acc >> (i - 1)) & 1:
            acc ^= modulus << (i - deg - 1)
    return acc & ((1 << deg) - 1)


# ------------------------------------------------------------------ BAVC (batch all-but-one vector commitment)
def _pos_in_tree(P, i, j):
    half = 1 << (P.k - 1)
    if j < half:
        return P.L - 1 + P.tau * j + i
    return P.L - 1 + P.tau * half + P.tau1 * (j - half) + i


def _leaf_order(P):
    """Tree positions and PRG tweaks of all leaves, ordered by (tree i, leaf j)."""
    pos = []
    tweaks = []
    L = P.L
    for i in range(P.tau):
        n = 1 << P.depth(i)
        pos += [_pos_in_tree(P, i, j) for j in range(n)]
        tweaks += [i + L - 1] * n
    return pos, tweaks


def _leaf_commit(P, iv, keys, tweaks, uhash):
    """LeafCommit for many keys: returns (seeds, commitments), both concatenated."""
    lb = P.lb
    lam = P.lam
    if P.em:
        return keys, prg_lanes(keys, lb, iv, tweaks, 2 * lb // 16)
    buf = prg_lanes(keys, lb, iv, tweaks, 4 * lb // 16)
    # com = uhash * x0 + x1 in GF(2^(3*lambda)).  uhash is fixed, so the products of
    # uhash with every byte value at every byte position of x0 are tabulated first.
    u = int.from_bytes(uhash, "little")
    base = [0] * 256
    for v in range(1, 256):
        base[v] = (base[v >> 1] << 1) ^ (u if v & 1 else 0)
    tabs = [[x << (8 * i) for x in base] for i in range(lb)]
    red = LEAF_FIELDS[lam].reduce
    fb = int.from_bytes
    n = len(keys) // lb
    step = 4 * lb
    c3 = 3 * lb
    sds = []
    coms = []
    for o in range(0, n * step, step):
        x0b = buf[o:o + lb]
        p = 0
        for t, v in zip(tabs, x0b):
            p ^= t[v]
        sds.append(x0b)
        coms.append((red(p) ^ fb(buf[o + lb:o + step], "little")).to_bytes(c3, "little"))
    return b"".join(sds), b"".join(coms)


def _hash_commitments(P, com_chunks):
    """h = H1(H1(com_0,*) || H1(com_1,*) || ...)."""
    lam = P.lam
    outer = _xof(lam)
    for chunk in com_chunks:
        outer.update(_h(lam, 1, 2 * P.lb, chunk))
    outer.update(b"\x01")
    return outer.digest(2 * P.lb)


def _bavc_commit(P, root_key, iv):
    lb = P.lb
    L = P.L
    nodes = bytearray((2 * L - 1) * lb)
    nodes[:lb] = root_key
    lo, hi = 0, 1
    nblocks = 2 * lb // 16
    while lo < L - 1:
        h = min(hi, L - 1)
        nodes[(2 * lo + 1) * lb:(2 * h + 1) * lb] = prg_lanes(
            bytes(nodes[lo * lb:h * lb]), lb, iv, range(lo, h), nblocks)
        lo, hi = 2 * lo + 1, 2 * hi + 1
    nodes = bytes(nodes)
    pos, tweaks = _leaf_order(P)
    keys = b"".join([nodes[a * lb:(a + 1) * lb] for a in pos])
    uhash = None if P.em else _h(P.lam, 0, 3 * lb, iv)
    sd, com = _leaf_commit(P, iv, keys, tweaks, uhash)
    cs = P.com_size
    chunks = []
    off = 0
    for i in range(P.tau):
        n = 1 << P.depth(i)
        chunks.append(com[off * cs:(off + n) * cs])
        off += n
    return nodes, sd, com, _hash_commitments(P, chunks)


def _decode_chall_3(P, chall):
    """DecodeAllChall_3: the hidden leaf index of every small tree."""
    out = []
    lo = 0
    for i in range(P.tau):
        bits = P.depth(i)
        out.append((chall >> lo) & ((1 << bits) - 1))
        lo += bits
    return out


def _bavc_open(P, nodes, com, i_delta):
    """BAVC.Open; returns the opening or ``None`` if it needs more than T_open nodes."""
    L = P.L
    lb = P.lb
    tau = P.tau
    cs = P.com_size
    s = bytearray(2 * L - 1)
    nh = 0
    for i in range(tau):
        alpha = _pos_in_tree(P, i, i_delta[i])
        s[alpha] = 1
        nh += 1
        while alpha > 0 and not s[(alpha - 1) // 2]:
            alpha = (alpha - 1) // 2
            s[alpha] = 1
            nh += 1
    if nh - 2 * tau + 1 > P.t_open:
        return None
    out = []
    off = 0
    for i in range(tau):
        o = (off + i_delta[i]) * cs
        out.append(com[o:o + cs])
        off += 1 << P.depth(i)
    for i in range(L - 2, -1, -1):
        left = s[2 * i + 1]
        right = s[2 * i + 2]
        s[i] = left | right
        if left ^ right:
            alpha = 2 * i + 1 + left
            out.append(nodes[alpha * lb:(alpha + 1) * lb])
    decom = b"".join(out)
    return decom + bytes(cs * tau + P.t_open * lb - len(decom))


def _bavc_reconstruct(P, decom, i_delta, iv):
    """BAVC.Reconstruct; returns (h, seeds of all unopened leaves) or ``None``."""
    L = P.L
    lb = P.lb
    tau = P.tau
    cs = P.com_size
    node_data = decom[cs * tau:cs * tau + P.t_open * lb]
    s = bytearray(2 * L - 1)
    for i in range(tau):
        s[_pos_in_tree(P, i, i_delta[i])] = 1
    keys = bytearray((2 * L - 1) * lb)
    npos = 0
    end = len(node_data)
    for i in range(L - 2, -1, -1):
        left = s[2 * i + 1]
        right = s[2 * i + 2]
        s[i] = left | right
        if left ^ right:
            if npos == end:
                return None
            alpha = 2 * i + 1 + left
            keys[alpha * lb:(alpha + 1) * lb] = node_data[npos:npos + lb]
            npos += lb
    if any(node_data[npos:]):
        return None
    # expand every subtree whose root is known
    lo, hi = 0, 1
    nblocks = 2 * lb // 16
    while lo < L - 1:
        h = min(hi, L - 1)
        idx = [i for i in range(lo, h) if not s[i]]
        if idx:
            out = prg_lanes(b"".join([bytes(keys[i * lb:(i + 1) * lb]) for i in idx]), lb, iv, idx, nblocks)
            w = 2 * lb
            for n, i in enumerate(idx):
                keys[(2 * i + 1) * lb:(2 * i + 3) * lb] = out[n * w:(n + 1) * w]
        lo, hi = 2 * lo + 1, 2 * hi + 1
    keys = bytes(keys)
    # leaf commitments of everything except the hidden leaves
    pos = []
    tweaks = []
    for i in range(tau):
        for j in range(1 << P.depth(i)):
            if j != i_delta[i]:
                pos.append(_pos_in_tree(P, i, j))
                tweaks.append(i + L - 1)
    uhash = None if P.em else _h(P.lam, 0, 3 * lb, iv)
    sd, com = _leaf_commit(P, iv, b"".join([keys[a * lb:(a + 1) * lb] for a in pos]), tweaks, uhash)
    chunks = []
    off = 0
    for i in range(tau):
        n = 1 << P.depth(i)
        d = i_delta[i]
        chunks.append(com[off * cs:(off + d) * cs] + decom[i * cs:(i + 1) * cs]
                      + com[(off + d) * cs:(off + n - 1) * cs])
        off += n - 1
    return _hash_commitments(P, chunks), sd


# ------------------------------------------------------------------ VOLE
def _expand_seeds(P, iv, sd, tweaks):
    """PRG output (ell_hat bytes, as an integer) of every seed."""
    nbytes = P.ell_hat_bytes
    nblocks = (nbytes + 15) // 16
    buf = prg_lanes(sd, P.lb, iv, tweaks, nblocks)
    step = 16 * nblocks
    fb = int.from_bytes
    return [fb(buf[o:o + nbytes], "little") for o in range(0, len(buf), step)]


def _convert_to_vole(r, depth):
    """ConvertToVOLE on the expanded leaves ``r`` (2**depth integers): returns (u, [v_0..v_{depth-1}])."""
    v = []
    for _ in range(depth):
        odd = r[1::2]
        v.append(reduce(xor, odd))
        r = [a ^ b for a, b in zip(r[0::2], odd)]
    return r[0], v


def _mask_rows(P, T, cols, ell_m):
    """The reduced products r_tilde of one mask (lines 17-18 of VOLECommit / 19 of VOLEReconstruct)."""
    moduli = T["TREE_MODULI"]
    r_tilde = 0
    bit_idx = 0
    v_idx = 0
    for t in range(P.tau):
        deg = P.depth(t)
        m = (1 << deg) - 1
        acc = 0
        for d in range(deg):
            acc ^= ((cols[ell_m + d] >> v_idx) & m) << d
        v_idx += deg
        r_tilde |= _poly_reduce(acc, deg, moduli[t]) << bit_idx
        bit_idx += deg
    return r_tilde


def _vole_commit(P, root_key, iv):
    lam = P.lam
    ell = P.ell
    tau = P.tau
    T = P.tables
    w = P.w_grind
    lw = lam - w
    lam_mask = (1 << lam) - 1
    ell_mask = (1 << ell) - 1

    nodes, sd, com, hcom = _bavc_commit(P, root_key, iv)

    tweaks = []
    for i in range(tau):
        tweaks += [i ^ _TWEAK_OFFSET] * (1 << P.depth(i))
    r = _expand_seeds(P, iv, sd, tweaks)
    ui = []
    V = []
    off = 0
    for i in range(tau):
        n = 1 << P.depth(i)
        u_i, v_i = _convert_to_vole(r[off:off + n], P.depth(i))
        ui.append(u_i)
        V += v_i
        off += n
    del r
    cols = _transpose(V, P.ell_hat)

    u = ui[0] & ell_mask
    c = [(u ^ ui[i]) & ell_mask for i in range(1, tau)]

    u_hi_all = int.from_bytes(prg(root_key, iv, _TWEAK_OFFSET - 1, (N_MASK * w + 7) // 8), "little")
    w_crt = T["W_CRT"]
    m_tree = T["M_TREE"][0]
    u_bar = []
    r_tilde = []
    for m in range(N_MASK):
        ell_m = ell + m * P.depth0
        u_low = 0
        bit_idx = 0
        for t in range(tau):
            depth = P.depth(t)
            u_low |= ((ui[t] >> ell_m) & ((1 << depth) - 1)) << bit_idx
            bit_idx += depth
        u_hi = (u_hi_all >> (m * w)) & ((1 << w) - 1)
        second = 0
        for b in range(w):
            if (u_hi >> b) & 1:
                second ^= m_tree << b
        u_bar.append(_matmul(w_crt, u_low) ^ (second & lam_mask))
        r_tilde.append(_mask_rows(P, T, cols, ell_m))

    # masked multiplication gates
    F_tab = T["F"]
    c_mult = [_matmul(F_tab, x) for x in u_bar]
    v_low = [x & lam_mask for x in V]
    u_lam = u & lam_mask
    v_tilde = []
    diff = []
    for e, g in enumerate(T["G"]):
        acc = 0
        row = 0
        while g:
            if g & 1:
                acc ^= v_low[row]
            g >>= 1
            row += 1
        h0 = _h5(lam, iv, e, acc)
        v_tilde.append(h0)
        diff.append(h0 ^ _h5(lam, iv, e, acc ^ u_lam))
    c_mult = [a ^ b for a, b in zip(c_mult, _transpose(diff, N_MASK))]
    gate_inputs = _transpose(v_tilde, N_MASK)
    w_tree = T["W_TREE"]
    w_gate = T["W_GATE"]
    v_bar = [_matmul(w_tree, r_tilde[m]) ^ _matmul(w_gate, gate_inputs[m]) for m in range(N_MASK)]

    w_crt_lw = w_crt[:lw]
    v_rows = [_matmul(w_crt_lw, cols[i]) for i in range(ell)]
    return (nodes, com, hcom), c, c_mult, u, v_rows, u_bar, v_bar


def _vole_reconstruct(P, iv, chall_3, decom, c, c_mult):
    lam = P.lam
    ell = P.ell
    tau = P.tau
    T = P.tables
    lw = lam - P.w_grind
    lam_mask = (1 << lam) - 1
    w_crt = T["W_CRT"]

    i_delta = _decode_chall_3(P, chall_3)
    chall_low = chall_3 & ((1 << lw) - 1)
    delta = _matmul(w_crt, chall_low)
    rec = _bavc_reconstruct(P, decom, i_delta, iv)
    if rec is None:
        return None
    hcom, sd = rec

    tweaks = []
    for i in range(tau):
        tweaks += [i ^ _TWEAK_OFFSET] * ((1 << P.depth(i)) - 1)
    r = _expand_seeds(P, iv, sd, tweaks)
    Q = []
    off = 0
    for i in range(tau):
        depth = P.depth(i)
        n = 1 << depth
        d = i_delta[i]
        ri = [0] * n
        for j in range(n):
            if j < d:
                ri[j ^ d] = r[off + j]
            elif j > d:
                ri[j ^ d] = r[off + j - 1]
        off += n - 1
        _, q = _convert_to_vole(ri, depth)
        if i:
            ci = c[i - 1]
            q = [x ^ ci if (d >> b) & 1 else x for b, x in enumerate(q)]
        Q += q
    del r
    cols = _transpose(Q, P.ell_hat)

    r_tilde = [_mask_rows(P, T, cols, ell + m * P.depth0) for m in range(N_MASK)]

    c_mult_by_e = _transpose(c_mult, P.n_mult)
    q_low = [x & lam_mask for x in Q]
    q_tilde = []
    for e, g in enumerate(T["G"]):
        gamma = (g & chall_low).bit_count() & 1
        acc = 0
        row = 0
        while g:
            if g & 1:
                acc ^= q_low[row]
            g >>= 1
            row += 1
        h = _h5(lam, iv, e, acc)
        q_tilde.append(h ^ c_mult_by_e[e] if gamma else h)
    gate_inputs = _transpose(q_tilde, N_MASK)
    w_tree = T["W_TREE"]
    w_gate = T["W_GATE"]
    q_bar = [_matmul(w_tree, r_tilde[m]) ^ _matmul(w_gate, gate_inputs[m]) for m in range(N_MASK)]

    w_crt_lw = w_crt[:lw]
    q_rows = [_matmul(w_crt_lw, cols[i]) for i in range(ell)]
    return hcom, q_rows, q_bar, delta


def _vole_hash(P, sd, x):
    """VOLEHash: ``x`` holds ell + D_ZK - 1 + 4 field elements; returns 4 elements."""
    F = PROOF_FIELDS[P.lam]
    lb = P.lb
    ell_prime = P.ell + D_ZK - 1
    muls = [F.fixed(F.load(sd, (4 + i) * lb)) for i in range(4)]
    muls.append(F.fixed(int.from_bytes(sd[8 * lb:8 * lb + 8], "little"), 64))
    ys = []
    for f in muls:
        y = x[0]
        for i in range(1, ell_prime):
            y = (f(y) if y else 0) ^ x[i]
        ys.append(y)
    return [F.mul(F.load(sd, i * lb), ys[0]) ^ ys[i + 1] ^ x[ell_prime + i] for i in range(4)]


# ------------------------------------------------------------------ FAEST
def _layout(P):
    """Byte offsets of the signature fields."""
    lb = P.lb
    o_cmult = (P.tau - 1) * (P.ell // 8)
    o_ut = o_cmult + N_MASK * (P.n_mult // 8)
    o_d = o_ut + 4 * lb
    o_a = o_d + P.ell // 8
    o_decom = o_a + (D_ZK - 1) * lb
    o_ch3 = P.sig_size - 4 - IV_SIZE - lb
    return o_cmult, o_ut, o_d, o_a, o_decom, o_ch3


def sign(P, msg, owf_key, owf_input, owf_output, witness, rho):
    """``faest_sign``."""
    lam = P.lam
    lb = P.lb
    ell = P.ell
    ell_bytes = ell // 8
    F = PROOF_FIELDS[lam]

    mu = _h(lam, 8 + 0, 2 * lb, owf_input, owf_output, msg)
    t = _h(lam, 3, lb + IV_SIZE, owf_key, mu, rho)
    root_key, iv_pre = t[:lb], t[lb:]
    iv = _h(lam, 4, IV_SIZE, iv_pre, mu)

    bavc, c, c_mult, u, v_rows, u_bar, v_bar = _vole_commit(P, root_key, iv)
    c_bytes = b"".join(x.to_bytes(ell_bytes, "little") for x in c)
    c_mult_bytes = b"".join(x.to_bytes(P.n_mult // 8, "little") for x in c_mult)

    chall_1 = _h(lam, 8 + 1, 8 * lb + 8, mu, bavc[2], c_bytes, c_mult_bytes, iv_pre)
    u_tilde = _vole_hash(P, chall_1, [(u >> i) & 1 for i in range(ell)] + u_bar)
    v_tilde = _vole_hash(P, chall_1, v_rows + v_bar)
    u_tilde_bytes = b"".join(F.store(x) for x in u_tilde)

    d = int.from_bytes(witness, "little") ^ u
    d_bytes = d.to_bytes(ell_bytes, "little")
    chall_2 = _h(lam, 8 + 2, 3 * lb + 8, chall_1, u_tilde_bytes, b"".join(F.store(x) for x in v_tilde), d_bytes)

    a0, a1toi = _owf.prove(P, witness, v_rows, u_bar, v_bar, owf_input, owf_output, chall_2)
    a1toi_bytes = b"".join(F.store(x) for x in a1toi)

    ctx = _xof(lam)
    ctx.update(chall_2 + F.store(a0) + a1toi_bytes)
    nodes, com, _ = bavc
    grind_shift = lam - P.w_grind
    ctr = 0
    while True:
        h = ctx.copy()
        h.update(ctr.to_bytes(4, "little") + bytes([8 + 3]))
        chall_3 = h.digest(lb)
        ch = int.from_bytes(chall_3, "little")
        if ch >> grind_shift == 0:
            decom = _bavc_open(P, nodes, com, _decode_chall_3(P, ch))
            if decom is not None:
                break
        ctr = (ctr + 1) & 0xFFFFFFFF
    sig = b"".join((c_bytes, c_mult_bytes, u_tilde_bytes, d_bytes, a1toi_bytes, decom, chall_3, iv_pre,
                    ctr.to_bytes(4, "little")))
    assert len(sig) == P.sig_size
    return sig


def verify(P, msg, sig, owf_input, owf_output):
    """``faest_verify``; returns ``True`` for a valid signature."""
    lam = P.lam
    lb = P.lb
    ell = P.ell
    ell_bytes = ell // 8
    F = PROOF_FIELDS[lam]
    o_cmult, o_ut, o_d, o_a, o_decom, o_ch3 = _layout(P)

    chall_3_bytes = sig[o_ch3:o_ch3 + lb]
    chall_3 = int.from_bytes(chall_3_bytes, "little")
    if chall_3 >> (lam - P.w_grind):
        return False
    iv_pre = sig[o_ch3 + lb:o_ch3 + lb + IV_SIZE]
    ctr_bytes = sig[P.sig_size - 4:]

    mu = _h(lam, 8 + 0, 2 * lb, owf_input, owf_output, msg)
    iv = _h(lam, 4, IV_SIZE, iv_pre, mu)

    c_bytes = sig[:o_cmult]
    c_mult_bytes = sig[o_cmult:o_ut]
    c = [int.from_bytes(c_bytes[i:i + ell_bytes], "little") for i in range(0, o_cmult, ell_bytes)]
    nmb = P.n_mult // 8
    c_mult = [int.from_bytes(c_mult_bytes[i * nmb:(i + 1) * nmb], "little") for i in range(N_MASK)]
    rec = _vole_reconstruct(P, iv, chall_3, sig[o_decom:o_ch3], c, c_mult)
    if rec is None:
        return False
    hcom, q_rows, q_bar, delta = rec

    chall_1 = _h(lam, 8 + 1, 8 * lb + 8, mu, hcom, c_bytes, c_mult_bytes, iv_pre)
    u_tilde_bytes = sig[o_ut:o_d]
    q_tilde = _vole_hash(P, chall_1, q_rows + q_bar)
    dd = [q_tilde[i] ^ F.mul(F.load(u_tilde_bytes, i * lb), delta) for i in range(4)]
    d_bytes = sig[o_d:o_a]
    chall_2 = _h(lam, 8 + 2, 3 * lb + 8, chall_1, u_tilde_bytes, b"".join(F.store(x) for x in dd), d_bytes)

    a1toi_bytes = sig[o_a:o_decom]
    a1toi = [F.load(a1toi_bytes, i * lb) for i in range(D_ZK - 1)]
    a0 = _owf.verify_constraints(P, d_bytes, q_rows, q_bar, owf_input, owf_output, chall_2, delta, a1toi)

    expected = _h(lam, 8 + 3, lb, chall_2, F.store(a0), a1toi_bytes, ctr_bytes)
    return expected == chall_3_bytes
