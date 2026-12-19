"""MQOM v3 (NIST round 3): key generation, signing and verification.

Port of ``../../../src/mqom`` (upstream MQOM v3.0.0, default code paths ``Sign_default`` /
``Verify_default``).  The structure follows the C code:

- ``_expand_equations``   ExpandEquations (expand_mq.c, prg.c)
- ``keypair``             crypto_sign_keypair / KeyGen (keygen.c)
- ``_Ct*`` / ``_Ot*``     the two batch line commitment schemes (blc/, ggm_tree/):
                          Correlated Trees (one small GGM tree per repetition) and
                          One Tree (a single large GGM tree with a bounded opening)
- ``_convert_to_line``    BLC.ConvertToLine / ConvertToLineEval (blc/blc_convert.h)
- ``_sample_challenge``   AES grinding + XOF_6 (sample_challenge_*.h)
- ``sign`` / ``verify``   Sign / Verify (sign.c, crypto_sign.c) with the PIOP of piop/

The outputs are bit-identical to the C library for the same random bytes.  The PIOP is
evaluated through the transposed matrices (x^T A y = (A^T x) . y), which gives the same field
elements as the row-by-row C code but lets whole matrix rows be processed at once.
"""

from functools import lru_cache

from ..common import NcError, ct_eq, randombytes
from . import _fields as F
from . import _sym as S

# single-byte domain separation tags (domain_separation.h)
_DS_SEEDEQ = b"\x00"
_DS_COM2 = b"\x01"
_DS_PRESIGID = b"\x02"
_DS_MSGDIGEST = b"\x03"
_DS_SIGID = b"\x04"
_DS_GRINDING = b"\x05"
_DS_CHALLENGE = b"\x06"
_DS_COM1 = b"\x07"
_DS_GAMMA = b"\x08"

_SEL_BLC_LEFT = 0
_SEL_BLC_RIGHT = 1
_SEL_GGM = 2
_SEL_SEED_EXPAND = 3

_GRIND_BATCH = 2048


class _Params:
    """One MQOM parameter set (the values of ``mqom3_parameters_<name>.h``)."""

    def __init__(self, name, label, sec, base_bits, ext_bits, n, tau, nb_evals_log, w, ot, t_open=0):
        self.name = name
        self.label = label
        self.sec = sec                      # lambda: 128, 192 or 256 (NIST category 1, 3, 5)
        self.sd = sd = sec // 8             # seed, salt and cipher block size in bytes
        self.dg = dg = sec // 4             # digest size in bytes
        self.sym = S.Sym(sd)                # block cipher and XOF of the category
        self.zero_seed = bytes(sd)
        self.base_bits = base_bits          # log2 of the base field size (1 or 4)
        self.ext_bits = ext_bits            # log2 of the extension field size (8 or 16)
        self.mu = ext_bits // base_bits
        self.n = n                          # MQ variables (and equations over the base field)
        self.m_ext = n // self.mu           # equations over the extension field
        self.tau = tau
        self.nb_evals_log = nb_evals_log
        self.nb_evals = 1 << nb_evals_log
        self.eta = sec // ext_bits
        self.w = w
        self.ot = ot
        self.t_open = t_open
        self.ext = F.Gf256 if ext_bits == 8 else F.Gf256to2
        self.x_bytes = n * base_bits // 8                   # serialized witness
        self.y_bytes = self.m_ext * ext_bits // 8
        self.eta_bytes = self.eta * ext_bits // 8           # serialized alpha / u
        self.row_bytes = self.x_bytes + self.eta_bytes      # one expanded leaf
        self.dsb = 3 if ot else 2                           # TweakSalt width
        self.pk_size = 2 * sd + self.y_bytes
        self.sk_size = self.pk_size + self.x_bytes
        if ot:
            self.leaves = tau * self.nb_evals
            self.ggm_h = (self.leaves - 1).bit_length()
            self.nb_deep = 2 * self.leaves - (1 << self.ggm_h)
            self.opening_size = t_open * sd + tau * (dg + self.x_bytes + self.eta_bytes)
        else:
            self.chunk_path = nb_evals_log * sd
            self.pdelta_bytes = self.x_bytes - sd
            self.chunk_size = self.chunk_path + dg + self.pdelta_bytes + self.eta_bytes
            self.opening_size = tau * self.chunk_size
        self.sig_size = dg + sd + 4 + self.opening_size
        # Gray-code folding bucket of every leaf index (fields.h, get_gray_code_bit_position)
        gpos = []
        for i in range(self.nb_evals):
            k = i + 1
            gpos.append((k & -k).bit_length() - 1 if k < self.nb_evals else nb_evals_log - 1)
        self.gpos = gpos


# ----------------------------------------------------------------------------- MQ system
@lru_cache(maxsize=4)
def _expand_equations(p, mseed_eq):
    """ExpandEquations: per equation, the rows of the lower-triangular A_i and the vector b_i."""
    ext = p.ext
    w = ext.nbytes
    n = p.n
    nbytes = (n * (n + 1) // 2 + n) * w
    sd = p.sd
    sym = p.sym
    nblocks = (nbytes + sd - 1) // sd
    counters = b"".join([k.to_bytes(4, "little") + bytes(sd - 4) for k in range(nblocks)])
    eqs = []
    for i in range(p.m_ext):
        seed_eq = sym.xof(_DS_SEEDEQ + mseed_eq + i.to_bytes(2, "little"), sd)
        stream = sym.ecb(seed_eq, counters)
        rows = []
        k = 0
        for j in range(n):
            ln = (j + 1) * w
            rows.append(ext.prep_row(stream[k:k + ln]))
            k += ln
        b = ext.parse(stream[k:k + n * w])
        eqs.append((rows, b))
    return eqs


def _keygen(p, seed_x, mseed_eq):
    ext = p.ext
    xl = F.lift_base(seed_x, p.base_bits, p.n)
    y = []
    for rows, b in _expand_equations(p, mseed_eq):
        sx = ext.combine(rows, xl, p.n)                       # A^T x
        y.append(ext.dot(sx, xl) ^ ext.dot(b, xl))            # x^T A x + b^T x
    pk = mseed_eq + ext.serialize(y)
    return pk, pk + seed_x


# ------------------------------------------------------------------------- line commitment
def _seed_commit(p, key0, key1, seeds):
    """SeedCommit of many seeds: (Enc_k0(s) ^ LinOrtho(s)) || (Enc_k1(s) ^ LinOrtho(s))."""
    sym = p.sym
    lo = sym.lin_ortho(seeds)
    return S.interleave(S.xor_bytes(sym.ecb(key0, seeds), lo),
                        S.xor_bytes(sym.ecb(key1, seeds), lo), p.sd)


def _convert_to_line(p, salt, e, lseed, hidden=None, hidden_com=None):
    """Shared core of BLC.ConvertToLine and BLC.ConvertToLineEval.

    ``lseed``: the 2^d leaf seeds of repetition ``e`` (for the verifier, the hidden one is
    zero).  Returns (ls_com, acc, folds): the leaf commitments, the XOR of all expanded
    leaves and the Gray-code folding buckets, the last two as little-endian integers of
    ``row_bytes`` bytes.
    """
    dsb = p.dsb
    nb = p.nb_evals
    rb = p.row_bytes
    sd = p.sd
    dg = p.dg
    sym = p.sym
    ls_com = _seed_commit(p, S.tweak_salt(salt, _SEL_BLC_LEFT, e, dsb),
                          S.tweak_salt(salt, _SEL_BLC_RIGHT, e, dsb), lseed)
    # SeedExpand: CT rows are seed || (block_1 ^ block_0) || (block_2 ^ block_0) ...,
    # OT rows are (block_0 ^ LinOrtho(seed)) || (block_1 ^ LinOrtho(seed)) ...
    comps = []
    if p.ot:
        mask = int.from_bytes(sym.lin_ortho(lseed), "big")
        first = 0
        todo = rb
    else:
        mask = int.from_bytes(
            sym.ecb(S.tweak_salt(salt, _SEL_SEED_EXPAND, e, dsb), lseed), "big")
        comps.append(lseed)
        first = 1
        todo = rb - sd
    size = len(lseed)
    for t in range((todo + sd - 1) // sd):
        key = S.tweak_salt(salt, _SEL_SEED_EXPAND, e + 64 * (first + t), dsb)
        comps.append((int.from_bytes(sym.ecb(key, lseed), "big") ^ mask).to_bytes(size, "big"))
    rows = bytearray(nb * rb)
    for t, comp in enumerate(comps):
        off = t * sd
        for c in range(min(sd, rb - off)):
            rows[off + c::rb] = comp[c::sd]
    if hidden is not None:
        rows[hidden * rb:(hidden + 1) * rb] = bytes(rb)
        ls_com = ls_com[:hidden * dg] + hidden_com + ls_com[(hidden + 1) * dg:]
    rows = bytes(rows)
    folds = [0] * p.nb_evals_log
    acc = 0
    fb = int.from_bytes
    pos = 0
    for j in p.gpos:
        acc ^= fb(rows[pos:pos + rb], "little")
        folds[j] ^= acc
        pos += rb
    return ls_com, acc, folds


def _fold_to_line(p, folds):
    """sum_j 2^j * fold_j, split into the witness part (lifted) and the mask part."""
    ext = p.ext
    xb = p.x_bytes
    rb = p.row_bytes
    xv = [0] * p.n
    uv = [0] * p.eta
    for j, f in enumerate(folds):
        if not f:
            continue
        data = f.to_bytes(rb, "little")
        c = 1 << j
        xv = F.vec_add(xv, ext.scale(c, F.lift_base(data[:xb], p.base_bits, p.n)))
        uv = F.vec_add(uv, ext.scale(c, ext.parse(data[xb:])))
    return xv, uv


def _hash_com1(p, salt, e, ls_com, delta_x):
    return p.sym.xof(_DS_COM1 + bytes([e]) + salt + ls_com + delta_x, p.dg)


def _line_sign(p, salt, e, lseed, x):
    """ConvertToLine for the signer: returns (ls_com, delta_x, x0, u0, u1)."""
    ls_com, acc, folds = _convert_to_line(p, salt, e, lseed)
    x0, u0 = _fold_to_line(p, folds)
    accb = acc.to_bytes(p.row_bytes, "little")
    u1 = p.ext.parse(accb[p.x_bytes:])
    delta_x = S.xor_bytes(x, accb[:p.x_bytes])
    return ls_com, delta_x, x0, u0, u1


def _line_eval(p, salt, e, lseed, i_star, hidden_com, delta_x):
    """ConvertToLineEval for the verifier: returns (ls_com, x_eval, u_eval)."""
    ext = p.ext
    ls_com, acc, folds = _convert_to_line(p, salt, e, lseed, i_star, hidden_com)
    x_eval, u_eval = _fold_to_line(p, folds)
    r = i_star ^ (i_star >> 1)                 # evaluation point (Gray code)
    accb = acc.to_bytes(p.row_bytes, "little")
    acc_x = S.xor_bytes(accb[:p.x_bytes], delta_x)
    x_eval = F.vec_add(x_eval, ext.scale(r, F.lift_base(acc_x, p.base_bits, p.n)))
    u_eval = F.vec_add(u_eval, ext.scale(r, ext.parse(accb[p.x_bytes:])))
    return ls_com, x_eval, u_eval


# --- Correlated Trees (blc_ct_default.c, ggm_tree_small.c)
def _ct_commit(p, mseed, salt, x):
    sd = p.sd
    sym = p.sym
    delta = x[:sd]
    dsb = p.dsb
    com1 = []
    x0 = []
    u0 = []
    u1 = []
    trees = []
    ls_coms = []
    pdeltas = []
    for e in range(p.tau):
        # small GGM tree: levels[d] holds the nodes 2^d .. 2^(d+1)-1
        left = sym.derive(S.tweak_salt(salt, _SEL_GGM, e, dsb), mseed)
        level = left + S.xor_bytes(left, delta)
        levels = [None, level]
        for j in range(1, p.nb_evals_log):
            left = sym.derive(S.tweak_salt(salt, _SEL_GGM, e + 64 * j, dsb), level)
            level = S.interleave(left, S.xor_bytes(left, level), sd)
            levels.append(level)
        ls_com, delta_x, x0_e, u0_e, u1_e = _line_sign(p, salt, e, level, x)
        pdelta = delta_x[sd:]
        com1.append(_hash_com1(p, salt, e, ls_com, pdelta))
        x0.append(x0_e)
        u0.append(u0_e)
        u1.append(u1_e)
        trees.append(levels)
        ls_coms.append(ls_com)
        pdeltas.append(pdelta)
    return com1, (trees, ls_coms, pdeltas), x0, u0, u1


def _ct_open(p, key, i_star, alpha1):
    trees, ls_coms, pdeltas = key
    ext = p.ext
    sd = p.sd
    dg = p.dg
    out = []
    for e in range(p.tau):
        i = p.nb_evals + i_star[e]
        levels = trees[e]
        for d in range(p.nb_evals_log, 0, -1):
            k = (i ^ 1) - (1 << d)
            out.append(levels[d][k * sd:(k + 1) * sd])
            i >>= 1
        out.append(ls_coms[e][i_star[e] * dg:(i_star[e] + 1) * dg])
        out.append(pdeltas[e])
        out.append(ext.serialize(alpha1[e]))
    return b"".join(out)


def _ct_eval(p, salt, opening, i_star):
    ext = p.ext
    dsb = p.dsb
    sd = p.sd
    dg = p.dg
    sym = p.sym
    zero_seed = p.zero_seed
    logn = p.nb_evals_log
    com1 = []
    x_eval = []
    u_eval = []
    alpha1 = []
    for e in range(p.tau):
        chunk = opening[e * p.chunk_size:(e + 1) * p.chunk_size]
        path = chunk[:p.chunk_path]
        off = p.chunk_path
        hidden_com = chunk[off:off + dg]
        off += dg
        pdelta = chunk[off:off + p.pdelta_bytes]
        off += p.pdelta_bytes
        alpha1.append(ext.parse(chunk[off:]))
        ist = i_star[e]
        # SmallGGMTree_PartiallyExpand: path[j] is the sibling of the hidden leaf's ancestor
        # at depth logn - j.  The ancestor itself (the "hole") is unknown at every level; its
        # slot carries meaningless bytes that never reach a revealed leaf.
        hole = (p.nb_evals + ist) >> (logn - 1)                # node index at depth 1
        sib = path[(logn - 1) * sd:logn * sd]
        level = sib + zero_seed if hole & 1 else zero_seed + sib
        for j in range(1, logn):
            left = sym.derive(S.tweak_salt(salt, _SEL_GGM, e + 64 * j, dsb), level)
            level = bytearray(S.interleave(left, S.xor_bytes(left, level), sd))
            d = j + 1
            hole = (p.nb_evals + ist) >> (logn - d)
            k = (hole ^ 1) - (1 << d)
            level[k * sd:(k + 1) * sd] = path[(logn - d) * sd:(logn - d + 1) * sd]
            level = bytes(level)
        lseed = level[:ist * sd] + zero_seed + level[(ist + 1) * sd:]
        delta_x = zero_seed + pdelta
        ls_com, xe, ue = _line_eval(p, salt, e, lseed, ist, hidden_com, delta_x)
        com1.append(_hash_com1(p, salt, e, ls_com, pdelta))
        x_eval.append(xe)
        u_eval.append(ue)
    return com1, x_eval, u_eval, alpha1


# --- One Tree (blc_ot_default.c, ggm_tree_large_*.c)
def _ot_leaf_position(p, i):
    """Tree index of logical leaf ``i`` (deep leaves first, then the shallow ones)."""
    return (1 << p.ggm_h) + i - (0 if i < p.nb_deep else p.leaves)


def _ot_hidden_nodes(p, i_star):
    """GetSensitiveNodeIndexes: every node on a path from the root to a hidden leaf."""
    hidden = set()
    for e in range(p.tau):
        k = _ot_leaf_position(p, p.tau * i_star[e] + e)
        while k and k not in hidden:
            hidden.add(k)
            k >>= 1
    return hidden


def _ot_is_valid_challenge(p, i_star):
    return len(_ot_hidden_nodes(p, i_star)) - 2 * p.tau + 1 <= p.t_open


def _ot_path_nodes(p, hidden):
    """GetNodeIndexesInPath: the revealed nodes, in the order they are serialised."""
    size = len(hidden) - 2 * p.tau + 1
    if size > p.t_open:
        return None
    leaves = p.leaves
    out = []
    stack = [1]
    while stack:
        k = stack.pop()
        if k not in hidden:
            if size < p.t_open and k < leaves:
                size += 1                       # expand this non-hidden internal node
            else:
                if len(out) >= p.t_open:
                    return None
                out.append(k)
                continue
        if k < leaves:
            stack.append(2 * k + 1)
            stack.append(2 * k)
    return out


def _ot_ggm_keys(p, salt, nodes):
    dsb = p.dsb
    head = salt[:p.sd - dsb]
    return b"".join([head + (_SEL_GGM + 4 * k).to_bytes(dsb, "little") for k in nodes])


def _ot_leaves_by_repetition(p, node):
    """lseed_e[i] = leaf tau*i + e, for every repetition e (node: all tree nodes, one seed each)."""
    sd = p.sd
    two_h = 1 << p.ggm_h
    # logical order: deep leaves (tree indices 2^h ..), then shallow ones (tree indices M ..)
    lseed_all = node[two_h * sd:] + node[p.leaves * sd:two_h * sd]
    tau = p.tau
    step = tau * sd
    out = []
    for e in range(tau):
        buf = bytearray(p.nb_evals * sd)
        for c in range(sd):
            buf[c::sd] = lseed_all[e * sd + c::step]
        out.append(bytes(buf))
    return out


def _ot_commit(p, mseed, salt, x):
    leaves = p.leaves
    sd = p.sd
    sym = p.sym
    node = bytearray(2 * leaves * sd)
    node[sd:2 * sd] = mseed
    a = 1
    while a < leaves:                            # one tree level per iteration
        b = min(2 * a, leaves)
        parents = bytes(node[a * sd:b * sd])
        left = sym.derive_multi(_ot_ggm_keys(p, salt, range(a, b)), parents)
        node[2 * a * sd:2 * b * sd] = S.interleave(left, S.xor_bytes(left, parents), sd)
        a *= 2
    node = bytes(node)
    com1 = []
    x0 = []
    u0 = []
    u1 = []
    ls_coms = []
    deltas = []
    for e, lseed in enumerate(_ot_leaves_by_repetition(p, node)):
        ls_com, delta_x, x0_e, u0_e, u1_e = _line_sign(p, salt, e, lseed, x)
        com1.append(_hash_com1(p, salt, e, ls_com, delta_x))
        x0.append(x0_e)
        u0.append(u0_e)
        u1.append(u1_e)
        ls_coms.append(ls_com)
        deltas.append(delta_x)
    return com1, (node, ls_coms, deltas), x0, u0, u1


def _ot_open(p, key, i_star, alpha1):
    node, ls_coms, deltas = key
    ext = p.ext
    sd = p.sd
    dg = p.dg
    path_nodes = _ot_path_nodes(p, _ot_hidden_nodes(p, i_star))
    if path_nodes is None or len(path_nodes) != p.t_open:
        raise NcError("mqom: internal error, invalid OT opening set")
    out = [node[k * sd:(k + 1) * sd] for k in path_nodes]
    out += [ls_coms[e][i_star[e] * dg:(i_star[e] + 1) * dg] for e in range(p.tau)]
    out += deltas
    out += [ext.serialize(a) for a in alpha1]
    return b"".join(out)


def _ot_eval(p, salt, opening, i_star):
    ext = p.ext
    tau = p.tau
    leaves = p.leaves
    sd = p.sd
    dg = p.dg
    sym = p.sym
    path = opening[:p.t_open * sd]
    off = p.t_open * sd
    hidden_coms = opening[off:off + tau * dg]
    off += tau * dg
    delta_all = opening[off:off + tau * p.x_bytes]
    off += tau * p.x_bytes
    alpha_all = opening[off:]
    # LargeGGMTree_PartiallyExpand: revealed nodes are read from the path, everything
    # below them is derived; hidden leaves stay zero.
    path_nodes = _ot_path_nodes(p, _ot_hidden_nodes(p, i_star))
    if path_nodes is None or len(path_nodes) != p.t_open:
        return None                              # as LargeGGMTree_PartiallyExpand in C
    node = bytearray(2 * leaves * sd)
    by_level = {}
    for idx, k in enumerate(path_nodes):
        node[k * sd:(k + 1) * sd] = path[idx * sd:(idx + 1) * sd]
        if k < leaves:
            by_level.setdefault(k.bit_length(), []).append(k)
    frontier = []
    for bl in range(1, p.ggm_h + 1):             # bl = bit length of the node indices
        frontier = sorted(frontier + by_level.get(bl, []))
        if not frontier:
            continue
        parents = b"".join([node[k * sd:(k + 1) * sd] for k in frontier])
        left = sym.derive_multi(_ot_ggm_keys(p, salt, frontier), parents)
        right = S.xor_bytes(left, parents)
        nxt = []
        pos = 0
        for k in frontier:
            node[2 * k * sd:(2 * k + 1) * sd] = left[pos:pos + sd]
            node[(2 * k + 1) * sd:(2 * k + 2) * sd] = right[pos:pos + sd]
            pos += sd
            if 2 * k < leaves:
                nxt.append(2 * k)
            if 2 * k + 1 < leaves:
                nxt.append(2 * k + 1)
        frontier = nxt
    com1 = []
    x_eval = []
    u_eval = []
    alpha1 = []
    xb = p.x_bytes
    eb = p.eta_bytes
    for e, lseed in enumerate(_ot_leaves_by_repetition(p, bytes(node))):
        delta_x = delta_all[e * xb:(e + 1) * xb]
        ls_com, xe, ue = _line_eval(p, salt, e, lseed, i_star[e],
                                    hidden_coms[e * dg:(e + 1) * dg], delta_x)
        com1.append(_hash_com1(p, salt, e, ls_com, delta_x))
        x_eval.append(xe)
        u_eval.append(ue)
        alpha1.append(ext.parse(alpha_all[e * eb:(e + 1) * eb]))
    return com1, x_eval, u_eval, alpha1


# ------------------------------------------------------------------------------ challenge
def _grinding_material(p, sig_id):
    """XOF_5(sig_id) = g0 | g1 | k0 | k1, with the 2-bit selectors written into the keys."""
    sd = p.sd
    g = sd - 4
    buf = p.sym.xof(_DS_GRINDING + sig_id, 2 * g + 2 * sd)
    k0 = bytearray(buf[2 * g:2 * g + sd])
    k1 = bytearray(buf[2 * g + sd:])
    k0[-1] = (k0[-1] & 0x3F) | 0x80
    k1[-1] = (k1[-1] & 0x3F) | 0xC0
    return buf[:g], buf[g:2 * g], bytes(k0), bytes(k1)


def _i_star_from(p, sig_id, nonce, ct0, ct1):
    tmp = p.sym.xof(_DS_CHALLENGE + sig_id + nonce + ct0 + ct1, 2 * p.tau)
    mask = p.nb_evals - 1
    return [(tmp[2 * e] | (tmp[2 * e + 1] << 8)) & mask for e in range(p.tau)]


def _derive_challenge(p, sig_id, nonce):
    """DeriveChallenge (verifier): the challenge of one nonce, or None if it is rejected."""
    g0, g1, k0, k1 = _grinding_material(p, sig_id)
    ct0 = p.sym.ecb(k0, g0 + nonce)
    ct1 = p.sym.ecb(k1, g1 + nonce)
    trunc = (int.from_bytes(ct0[:4], "little") ^ int.from_bytes(ct1[:4], "little"))
    if trunc & ((1 << (p.w - 1)) - 1):
        return None
    i_star = _i_star_from(p, sig_id, nonce, ct0, ct1)
    if p.ot and not _ot_is_valid_challenge(p, i_star):
        return None
    return i_star


def _sample_challenge(p, sig_id):
    """SampleChallenge (signer): the smallest 32-bit nonce with a valid challenge."""
    g0, g1, k0, k1 = _grinding_material(p, sig_id)
    sd = p.sd
    sym = p.sym
    wbits = p.w - 1
    full, rem = divmod(wbits, 8)
    # per byte position of c0 ^ c1: a table mapping the byte to 0 iff its checked bits are 0
    tables = [None] * full
    if rem:
        tables.append(bytes([v & ((1 << rem) - 1) for v in range(256)]))
    fb = int.from_bytes
    start = 0
    while start < (1 << 32):
        stop = min(start + _GRIND_BATCH, 1 << 32)
        nonces = [i.to_bytes(4, "little") for i in range(start, stop)]
        c0 = sym.ecb(k0, b"".join([g0 + v for v in nonces]))
        c1 = sym.ecb(k1, b"".join([g1 + v for v in nonces]))
        x = (fb(c0, "big") ^ fb(c1, "big")).to_bytes(len(c0), "big")
        # candidates: the first w-1 bits (little-endian bit order) of c0 ^ c1 are zero
        cand = range(stop - start)
        for b, table in enumerate(tables):
            col = x[b::sd]
            if table is not None:
                col = col.translate(table)
            if b == 0:
                cand = []
                pos = col.find(0)
                while pos >= 0:
                    cand.append(pos)
                    pos = col.find(0, pos + 1)
            else:
                cand = [i for i in cand if col[i] == 0]
            if not cand:
                break
        for i in cand:
            nonce = nonces[i]
            i_star = _i_star_from(p, sig_id, nonce, c0[i * sd:(i + 1) * sd],
                                  c1[i * sd:(i + 1) * sd])
            if not p.ot or _ot_is_valid_challenge(p, i_star):
                return i_star, nonce
        start = stop
    raise NcError("mqom: grinding failed")


# -------------------------------------------------------------------------------- PIOP
def _gamma(p, com):
    ext = p.ext
    row = p.y_bytes
    stream = p.sym.xof(_DS_GAMMA + com, p.eta * row)
    return [ext.parse(stream[i * row:(i + 1) * row]) for i in range(p.eta)]


def _compute_p_alpha(p, com1, x0, u0, u1, xl, mseed_eq):
    """ComputePAlpha: alpha0, alpha1 for every repetition."""
    ext = p.ext
    n = p.n
    dot = ext.dot
    eqs = _expand_equations(p, mseed_eq)
    # t1_i = A_i^T x + b_i does not depend on the repetition
    t1 = [F.vec_add(ext.combine(rows, xl, n), b) for rows, b in eqs]
    alpha0 = []
    alpha1 = []
    for e in range(p.tau):
        x0e = x0[e]
        z0 = []
        z1 = []
        for (rows, _b), t1i in zip(eqs, t1):
            s0 = ext.combine(rows, x0e, n)                    # A_i^T x0
            z0.append(dot(s0, x0e))                           # x0^T A_i x0
            z1.append(dot(s0, xl) ^ dot(t1i, x0e))            # x0^T A_i x + x^T A_i x0 + b_i^T x0
        gamma = _gamma(p, com1[e])
        alpha0.append([dot(g, z0) ^ u for g, u in zip(gamma, u0[e])])
        alpha1.append([dot(g, z1) ^ u for g, u in zip(gamma, u1[e])])
    return alpha0, alpha1


def _recompute_p_alpha(p, com1, alpha1, i_star, x_eval, u_eval, mseed_eq, y):
    """RecomputePAlpha: alpha0 for every repetition, from the opened evaluations."""
    ext = p.ext
    n = p.n
    dot = ext.dot
    mul = ext.mul
    eqs = _expand_equations(p, mseed_eq)
    alpha0 = []
    for e in range(p.tau):
        r = i_star[e] ^ (i_star[e] >> 1)
        r2 = mul(r, r)
        vx = x_eval[e]
        vz = []
        for (rows, b), yi in zip(eqs, y):
            s = ext.combine(rows, vx, n)
            vz.append(dot(s, vx) ^ mul(r, dot(b, vx)) ^ mul(r2, yi))
        gamma = _gamma(p, com1[e])
        alpha0.append([dot(g, vz) ^ u ^ mul(r, a)
                       for g, u, a in zip(gamma, u_eval[e], alpha1[e])])
    return alpha0


def _fiat_shamir(p, pk, msg_hash, com1, alpha0, alpha1):
    ext = p.ext
    pairs = b"".join([ext.serialize(a0) + ext.serialize(a1) for a0, a1 in zip(alpha0, alpha1)])
    xof = p.sym.xof
    com2 = xof(_DS_COM2 + pairs, p.dg)
    presig_id = xof(_DS_PRESIGID + pk + b"".join(com1) + com2, p.dg)
    return xof(_DS_SIGID + presig_id + msg_hash, p.dg)


# --------------------------------------------------------------------------- public API
def _as_bytes(value, what):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("mqom: %s must be bytes" % what)
    return bytes(value)


class Mqom:
    """One MQOM parameter set: ``keypair()``, ``sign(msg, sk)``, ``verify(sig, msg, pk)``."""

    def __init__(self, params):
        self._p = params
        self.name = params.name
        self.label = params.label
        self.PUBLICKEYBYTES = params.pk_size
        self.SECRETKEYBYTES = params.sk_size
        self.BYTES = params.sig_size

    def __repr__(self):
        return "<newciphers.mqom.%s (%s)>" % (self.name, self.label)

    def keypair(self):
        """Generate a key pair: returns ``(pk, sk)``."""
        p = self._p
        seed_x = randombytes(p.x_bytes)
        mseed_eq = randombytes(2 * p.sd)
        return _keygen(p, seed_x, mseed_eq)

    def sign(self, msg, sk):
        """Sign ``msg`` with the secret key ``sk``: returns the detached signature."""
        p = self._p
        msg = _as_bytes(msg, "the message")
        sk = _as_bytes(sk, "the secret key")
        if len(sk) != p.sk_size:
            raise NcError("mqom: the secret key must be %d bytes" % p.sk_size)
        mseed = randombytes(p.sd)
        salt = randombytes(p.sd)
        return self._sign(sk, msg, salt, mseed)

    def _sign(self, sk, msg, salt, mseed):
        p = self._p
        pk = sk[:p.pk_size]
        x = sk[p.pk_size:]
        xl = F.lift_base(x, p.base_bits, p.n)
        msg_hash = p.sym.xof(_DS_MSGDIGEST + msg, p.dg)
        commit = _ot_commit if p.ot else _ct_commit
        com1, key, x0, u0, u1 = commit(p, mseed, salt, x)
        alpha0, alpha1 = _compute_p_alpha(p, com1, x0, u0, u1, xl, pk[:2 * p.sd])
        sig_id = _fiat_shamir(p, pk, msg_hash, com1, alpha0, alpha1)
        i_star, nonce = _sample_challenge(p, sig_id)
        opening = (_ot_open if p.ot else _ct_open)(p, key, i_star, alpha1)
        sig = sig_id + salt + nonce + opening
        if len(sig) != p.sig_size:
            raise NcError("mqom: internal error, wrong signature size")
        return sig

    def verify(self, sig, msg, pk):
        """Return True if ``sig`` is a valid signature of ``msg`` under ``pk``, else False.

        A signature of the wrong length is simply invalid (``False``), as in the C library.
        Wrong argument types and a public key of the wrong length raise ``NcError``.
        """
        p = self._p
        sig = _as_bytes(sig, "the signature")
        msg = _as_bytes(msg, "the message")
        pk = _as_bytes(pk, "the public key")
        if len(pk) != p.pk_size:
            raise NcError("mqom: the public key must be %d bytes" % p.pk_size)
        if len(sig) != p.sig_size:
            return False
        sd = p.sd
        dg = p.dg
        mseed_eq = pk[:2 * sd]
        y = p.ext.parse(pk[2 * sd:])
        sig_id = sig[:dg]
        salt = sig[dg:dg + sd]
        nonce = sig[dg + sd:dg + sd + 4]
        opening = sig[dg + sd + 4:]
        msg_hash = p.sym.xof(_DS_MSGDIGEST + msg, dg)
        i_star = _derive_challenge(p, sig_id, nonce)
        if i_star is None:
            return False
        res = (_ot_eval if p.ot else _ct_eval)(p, salt, opening, i_star)
        if res is None:
            return False
        com1, x_eval, u_eval, alpha1 = res
        alpha0 = _recompute_p_alpha(p, com1, alpha1, i_star, x_eval, u_eval, mseed_eq, y)
        return ct_eq(sig_id, _fiat_shamir(p, pk, msg_hash, com1, alpha0, alpha1))


# All 18 instances of the specification (values of mqom3_parameters_<name>.h):
#            name                   label                     sec base ext  n  tau logN w  ot  T_open
_SETS = (
    _Params("cat1_gf16_fast_ct", "MQOM3-L1-gf16-fast-ct", 128, 4, 8, 64, 17, 8, 9, False),
    _Params("cat1_gf16_fast_ot", "MQOM3-L1-gf16-fast-ot", 128, 4, 8, 64, 17, 8, 9, True, 119),
    _Params("cat1_gf16_short_ct", "MQOM3-L1-gf16-short-ct", 128, 4, 16, 64, 12, 11, 8, False),
    _Params("cat1_gf16_short_ot", "MQOM3-L1-gf16-short-ot", 128, 4, 16, 64, 12, 11, 8, True, 120),
    _Params("cat1_gf2_shorter_ct", "MQOM3-L1-gf2-shorter-ct", 128, 1, 16, 160, 10, 12, 18, False),
    _Params("cat1_gf2_shorter_ot", "MQOM3-L1-gf2-shorter-ot", 128, 1, 16, 160, 10, 13, 8, True, 110),
    _Params("cat3_gf16_fast_ct", "MQOM3-L3-gf16-fast-ct", 192, 4, 8, 96, 26, 8, 10, False),
    _Params("cat3_gf16_fast_ot", "MQOM3-L3-gf16-fast-ot", 192, 4, 8, 96, 26, 8, 10, True, 186),
    _Params("cat3_gf16_short_ct", "MQOM3-L3-gf16-short-ct", 192, 4, 16, 96, 18, 11, 12, False),
    _Params("cat3_gf16_short_ot", "MQOM3-L3-gf16-short-ot", 192, 4, 16, 96, 19, 11, 2, True, 175),
    _Params("cat3_gf2_shorter_ct", "MQOM3-L3-gf2-shorter-ct", 192, 1, 16, 240, 16, 12, 16, False),
    _Params("cat3_gf2_shorter_ot", "MQOM3-L3-gf2-shorter-ot", 192, 1, 16, 240, 17, 12, 5, True, 170),
    _Params("cat5_gf16_fast_ct", "MQOM3-L5-gf16-fast-ct", 256, 4, 8, 128, 35, 8, 11, False),
    _Params("cat5_gf16_fast_ot", "MQOM3-L5-gf16-fast-ot", 256, 4, 8, 128, 36, 8, 4, True, 235),
    _Params("cat5_gf16_short_ct", "MQOM3-L5-gf16-short-ct", 256, 4, 16, 128, 25, 11, 6, False),
    _Params("cat5_gf16_short_ot", "MQOM3-L5-gf16-short-ot", 256, 4, 16, 128, 25, 11, 6, True, 238),
    _Params("cat5_gf2_shorter_ct", "MQOM3-L5-gf2-shorter-ct", 256, 1, 16, 320, 22, 12, 14, False),
    _Params("cat5_gf2_shorter_ot", "MQOM3-L5-gf2-shorter-ot", 256, 1, 16, 320, 22, 12, 14, True, 241),
)

PARAMETER_SETS = {p.name: Mqom(p) for p in _SETS}
