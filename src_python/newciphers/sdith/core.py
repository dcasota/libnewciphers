"""SDitH round 3 (v3.0.0, VOLE-in-the-head): key generation, signing, verification.

A port of ``src/sdith/upstream/src`` (reference path) and ``src/sdith/nc_sdith.c``.
The C code works on byte buffers with scratch space; this port keeps the same data and
the same order of operations but uses Python integers:

- a bit vector is an integer (bit i of the C little-endian buffer = bit i of the integer),
- an element of GF(2^lambda) is an integer below 2^lambda,
- a degree-d "VOLE polynomial" is a list of d + 1 field elements (constant term first).

Where the C code loops over GGM nodes one by one, the port expands a whole tree level in
one batched cipher call (see ``rijndael.py``); the results are byte-identical.
"""

import hashlib
import math

from ..common import NcError, ct_eq, randombytes
from .gf import GF
from .rijndael import AES128, RIJNDAEL256, low_bytes, ones

__all__ = ["ParameterSet"]

HASH_BAVC_PREFIX = b"\x01"
HASH_AUX_PREFIX = b"\x02"
HASH_LINES_PREFIX = b"\x03"
HASH_PIOP_PREFIX = b"\x04"
PROOFOW_H0_PREFIX = b"\x05"
PROOFOW_H1_PREFIX = b"\x06"
PROOFOW_CTR_BYTES = 4
GGM_TWEAK_BITS = 24
VOLE_RNG_REPET_SHIFT = 16
CCHK_EXTRA_ROWS = 16  # consistency check: lambda + 16 rows
_POW_CHUNK = 512  # counters tried per batch by the cipher proof of work

_fb = int.from_bytes


def _ceil_log2(x):
    return (x - 1).bit_length() if x > 1 else 0


def _sibling_nodes(hidden_sorted):
    """Nodes whose seeds open everything but the hidden leaves, in decreasing order.

    Same walk as ``estimate_topen`` / ``verifier_open_midsize_grey_vole_from_seeds_bfs_ref``:
    the hidden nodes are processed from the largest index down, pairs of hidden siblings
    merge into their parent, a lone hidden node reveals its sibling.
    """
    queue = list(reversed(hidden_sorted))
    start = 0
    siblings = []
    while len(queue) - start >= 2:
        first = queue[start]
        if first ^ queue[start + 1] == 1:
            start += 2
        else:
            siblings.append(first ^ 1)
            start += 1
        queue.append(first >> 1)
    node = queue[start]
    while node != 1:
        siblings.append(node ^ 1)
        node >>= 1
    return siblings


def _transpose(rows, offset, count, elem_bytes):
    """Elements e[0..count): bit r of e[i] is bit (offset + i) of rows[r]."""
    if not count:
        return []
    fmt = "0%db" % count
    mask = (1 << count) - 1
    zero = _fb(b"0" * count, "big")
    out = bytearray(count * elem_bytes)
    for g in range(0, len(rows), 8):
        acc = 0
        for k, row in enumerate(rows[g : g + 8]):
            seg = (row >> offset) & mask
            if seg:
                acc |= (_fb(format(seg, fmt).encode("ascii"), "big") ^ zero) << k
        if acc:
            # byte (count - 1 - i) of the big-endian string belongs to element i
            out[g >> 3 :: elem_bytes] = acc.to_bytes(count, "big")[::-1]
    return [_fb(out[i : i + elem_bytes], "little") for i in range(0, count * elem_bytes, elem_bytes)]


class ParameterSet:
    """One SDitH parameter set: ``keypair()``, ``sign(msg, sk)``, ``verify(sig, msg, pk)``."""

    def __init__(self, name, lam, kappa, tau, target_topen, proofow_w, rsd_w, rsd_n, mux_arities, cipherpow):
        self.name = name
        self.lam = lam
        self.lb = lb = lam // 8
        self.kappa = kappa
        self.tau = tau
        self.target_topen = target_topen
        self.proofow_w = proofow_w
        self.rsd_w = rsd_w
        self.rsd_n = rsd_n
        self.arities = tuple(mux_arities)
        self.cipherpow = cipherpow

        self.gf = GF(lam)
        self.cipher = AES128 if lam == 128 else RIJNDAEL256
        self.blk = self.cipher.block_bytes
        self._shake = hashlib.shake_128 if lam == 128 else hashlib.shake_256

        if rsd_n % rsd_w:
            raise ValueError("rsd_n must be a multiple of rsd_w")
        self.npw = rsd_n // rsd_w
        # compute_rsd_codim: smallest multiple of 8 with density below 1/100
        min_codim = math.ceil(rsd_w * math.log2(self.npw) + 6.64385618977)
        self.codim = (min_codim + 7) & ~7
        self.codim_bytes = self.codim // 8
        self.codim_limbs = (self.codim + lam - 1) // lam
        self.mux_depth = len(self.arities)
        self.mux_inputs = sum(a - 1 for a in self.arities)
        self.degree = max(self.mux_depth, 2)
        self.num_in = self.mux_inputs * rsd_w
        self.num_in_bytes = (self.num_in + 7) // 8
        self.num_cchk = lam + CCHK_EXTRA_ROWS
        self.num_cz = lam * (self.degree - 1)
        real_l = self.num_in + self.num_cchk + self.num_cz
        self.L = (real_l + 7) & ~7
        self.Lbyte = self.L // 8
        self.cchk_ncols = self.L - self.num_cchk
        self.in_off = self.num_cchk
        self.cz_off = self.num_cchk + ((self.num_in + 7) & ~7)
        self.kt = kappa * tau
        self.delta0_bytes = (self.kt + 7) // 8
        self.nleaves = 1 << kappa
        self.total_leaves = tau << kappa
        self.enc_sol_bytes = (rsd_w * self.mux_inputs + 7) // 8
        if lam < self.kt or sum(32 for a in self.arities if a > 2) > lam:
            raise ValueError("bad parameter set")
        if _ceil_log2(tau) + kappa + 2 > GGM_TWEAK_BITS:
            raise ValueError("GGM tree too deep")
        shape = self.npw
        for a in self.arities:
            shape = (shape + a - 1) // a
        if shape != 1:
            raise ValueError("mux arities too small")

        self.PUBLICKEYBYTES = lb + self.codim_bytes
        self.SECRETKEYBYTES = lb + self.codim_bytes + self.enc_sol_bytes
        self.BYTES = (
            lb
            + target_topen * lb
            + tau * 2 * lb
            + self.Lbyte * (tau - 1)
            + self.num_cchk // 8
            + self.num_in_bytes
            + (self.degree - 1) * lb
            + 2 * lb
            + PROOFOW_CTR_BYTES
        )
        # position of the VOLE row that leaf l is added to (Gray code walk)
        self._loc = [((l + 1) & -(l + 1)).bit_length() - 1 for l in range(self.nleaves - 1)] + [kappa - 1]

    def __repr__(self):
        return "<SDitH %s>" % self.name

    # ------------------------------------------------------------------ helpers
    def _xof(self, n, *parts):
        h = self._shake()
        for p in parts:
            h.update(p)
        return h.digest(n)

    def _pad_key(self, key):
        """A lambda-bit seed as a cipher key (category 3: k || 0^64)."""
        return bytes(key) + bytes(self.cipher.key_bytes - len(key))

    def _keystream_vecs(self, key, counters):
        """Byte-sliced little-endian CTR keystream of one key over ``counters`` (a range)."""
        n = len(counters)
        rks = self.cipher.key_schedule_single(self._pad_key(key), n)
        return self.cipher.ctr_blocks(rks, n, bytes(self.blk), counters)

    def _tweaked_salts(self, salt):
        """compute_tweaked_salts: (ggm salt, vole salt), padded to one cipher block."""
        g = bytearray(salt)
        v = bytearray(salt)
        g[0] = g[1] = g[2] = 0
        v[0] = v[1] = v[2] = 0
        if self.cipherpow:
            g[-1] = (g[-1] & 0x3F) | 0x40  # prefix "01"
            v[-1] &= 0x3F  # prefix "00"
        else:
            g[-1] |= 0x80  # prefix "1"
            v[-1] &= 0x7F  # prefix "0"
        pad = bytes(self.blk - self.lb)
        return bytes(g) + pad, bytes(v) + pad

    # --------------------------------------------------------------- RSD instance
    def _matrix_rows(self, pk_seed, first_row, nrows):
        """Rows of the random block of H, byte-sliced: result[p][k] = byte p of row first_row + k."""
        bpr = (self.codim + 8 * self.blk - 1) // (8 * self.blk)
        vecs = self._keystream_vecs(pk_seed, range(first_row * bpr, (first_row + nrows) * bpr))
        blk = self.blk
        return [vecs[p % blk][p // blk :: bpr] for p in range(self.codim_bytes)]

    def _pk_times_chall(self, pk_seed, y, chall_a):
        """rsd_public_key_times_challenge_ref: (chall_a . H as rsd_n elements, <y, chall_a>)."""
        gf = self.gf
        lam, lb = self.lam, self.lb
        codim = self.codim
        # identity block: element (limb * lambda + j) is chall_a[limb] * X^j
        basis = []
        s = codim
        for limb in range(self.codim_limbs):
            e = chall_a[limb]
            cnt = min(lam, s)
            for _ in range(cnt):
                basis.append(e)
                e = gf.mulx(e)
            s -= cnt
        y_int = _fb(y, "little")
        a_y = 0
        mask = gf.mask
        for limb in range(self.codim_limbs):
            a_y ^= gf.mul((y_int >> (lam * limb)) & mask, chall_a[limb])
        # random block: <row, chall_a> is linear in the row bits; evaluate it with one
        # table per row byte, through bytes.translate over all rows at once
        n_rows = self.rsd_n - codim
        rows = self._matrix_rows(pk_seed, 0, n_rows)
        acc = [0] * lb
        for p in range(self.codim_bytes):
            tab = [0] * 256
            for bit in range(8):
                e = basis[8 * p + bit]
                step = 1 << bit
                for v in range(step, 256, 2 * step):
                    for k in range(step):
                        tab[v + k] = tab[v + k - step] ^ e
            flat = b"".join([x.to_bytes(lb, "little") for x in tab])
            vec = rows[p]
            for o in range(lb):
                acc[o] ^= _fb(vec.translate(flat[o::lb]), "little")
        out = bytearray(n_rows * lb)
        for o in range(lb):
            out[o::lb] = acc[o].to_bytes(n_rows, "little")
        basis.extend(_fb(out[i : i + lb], "little") for i in range(0, n_rows * lb, lb))
        return basis, a_y

    def keypair(self):
        """Generate a key pair; returns ``(pk, sk)``."""
        lb = self.lb
        entropy = randombytes(2 * lb)
        pk_seed, sk_seed = entropy[:lb], entropy[lb:]
        npw, rsd_w, codim = self.npw, self.rsd_w, self.codim
        # solution positions: rejection sampling on the CTR keystream of the secret seed
        npw_max = 0xFFFFFFFF - (0xFFFFFFFF % npw)
        solution = []
        next_block = 0
        blk = self.blk
        while len(solution) < rsd_w:
            nblocks = 4 * ((4 * (rsd_w - len(solution)) + 4 * blk - 1) // (4 * blk))
            vecs = self._keystream_vecs(sk_seed, range(next_block, next_block + nblocks))
            next_block += nblocks
            stream = bytearray(nblocks * blk)
            for j in range(blk):
                stream[j::blk] = vecs[j]
            for off in range(0, len(stream), 4):
                pos = _fb(stream[off : off + 4], "little")
                if pos < npw_max:
                    solution.append(pos % npw)
                    if len(solution) == rsd_w:
                        break
        # syndrome y = H . x  (H = identity block | random block, drawn from pk_seed)
        y = 0
        for i, s in enumerate(solution):
            real_index = i * npw + s
            if real_index < codim:
                y ^= 1 << real_index
            else:
                row = self._matrix_rows(pk_seed, real_index - codim, 1)
                y ^= _fb(b"".join(row), "little")
        y_bytes = y.to_bytes(self.codim_bytes, "little")
        # unary (one-hot minus one) encoding of the solution, one field per mux level
        enc = 0
        bitpos = 0
        for s in solution:
            for a in self.arities:
                s, digit = divmod(s, a)
                enc |= ((1 << digit) >> 1) << bitpos
                bitpos += a - 1
        pk = pk_seed + y_bytes
        sk = pk + enc.to_bytes(self.enc_sol_bytes, "little")
        return pk, sk

    # ------------------------------------------------------------------- GGM tree
    def _expand_tree(self, ggm_salt, root, patches=None):
        """Expand the GGM tree level by level.

        Returns ``levels``: ``levels[d][j]`` holds byte j of the seeds of the nodes
        ``2^d, 2^d + 1, ...`` (heap numbering, root = 1; the leaves are the nodes
        ``total_leaves .. 2 * total_leaves - 1``). ``patches`` maps a node index to a seed
        that replaces the derived one (verifier: the sibling path).
        """
        cipher = self.cipher
        lb, blk = self.lb, self.blk
        tl = self.total_leaves
        levels = [[bytearray([b]) for b in root]]
        by_level = {}
        if patches:
            for node, seed in patches.items():
                by_level.setdefault(node.bit_length() - 1, []).append((node, seed))
        d = 0
        while (1 << d) < tl:
            lo = 1 << d
            n = min(lo, tl - lo)  # internal nodes of this level
            kv = [_fb(v[:n], "little") for v in levels[d]] + [0] * (blk - lb)
            rks = cipher.key_schedule(kv, n)
            left = cipher.ctr_blocks(rks, n, ggm_salt, range(2 * lo, 2 * lo + 2 * n, 2))
            right = cipher.ctr_blocks(rks, n, ggm_salt, range(2 * lo + 1, 2 * lo + 2 * n, 2))
            children = []
            for j in range(lb):
                c = bytearray(2 * n)
                c[0::2] = left[j]
                c[1::2] = right[j]
                children.append(c)
            for node, seed in by_level.get(d + 1, ()):
                idx = node - 2 * lo
                for j in range(lb):
                    children[j][idx] = seed[j]
            levels.append(children)
            d += 1
        return levels

    def _node_seed(self, levels, node):
        d = node.bit_length() - 1
        idx = node - (1 << d)
        return bytes(v[idx] for v in levels[d])

    def _expand_leaves(self, levels, ggm_salt, vole_salt):
        """Commitments and VOLE randomness of all leaves.

        Returns ``(cm, vole)``: ``cm[j][k]`` is byte j of the commitment of leaf k
        (2 * lambda_bytes vectors) and ``vole[p][k]`` byte p of its VOLE string (Lbyte
        vectors). Leaf k is node ``total_leaves + k``.
        """
        cipher = self.cipher
        lb, blk = self.lb, self.blk
        tl = self.total_leaves
        n = tl
        keys = []
        for j in range(lb):
            parts = []
            for d, lvl in enumerate(levels):
                lo = 1 << d
                if lo + len(lvl[j]) > tl:
                    parts.append(lvl[j][max(tl - lo, 0) :])
            keys.append(_fb(b"".join(parts), "little"))
        keys += [0] * (blk - lb)
        rks = cipher.key_schedule(keys, n)
        # commitment: two blocks, tweak (node << 1) and (node << 1) + 1
        left = cipher.ctr_blocks(rks, n, ggm_salt, range(2 * tl, 4 * tl, 2))
        right = cipher.ctr_blocks(rks, n, ggm_salt, range(2 * tl + 1, 4 * tl, 2))
        cm = left[:lb] + right[:lb]
        # vole rng: CTR stream, tweak (repetition << 16) + block counter
        one = ones(n)
        reps = _fb(bytes(range(self.tau)) * self.nleaves, "little")
        vole = []
        nblocks = (self.Lbyte + blk - 1) // blk
        for b in range(nblocks):
            st = [b * one, 0, reps | (vole_salt[2] * one)]
            st += [vole_salt[j] * one for j in range(3, blk)]
            out = cipher.encrypt(st, rks, n)
            for j in range(blk):
                if len(vole) < self.Lbyte:
                    vole.append(out[j].to_bytes(n, "little"))
        return cm, vole

    def _commit_hash(self, salt, cm, hidden=None):
        """Hash of all leaf commitments (per repetition, then together)."""
        lb, tau, tl = self.lb, self.tau, self.total_leaves
        cb = 2 * lb
        sub = []
        for i in range(tau):
            data = bytearray(self.nleaves * cb)
            for j in range(cb):
                data[j::cb] = cm[j][i:tl:tau]
            if hidden is not None:
                l, commit = hidden[i]
                data[l * cb : (l + 1) * cb] = commit
            sub.append(self._xof(cb, HASH_BAVC_PREFIX, data))
        return self._xof(cb, HASH_BAVC_PREFIX, salt, b"".join(sub))

    def _vole_matrix(self, vole, i):
        """The VOLE strings of repetition i, one after the other (leaf order)."""
        lbyte, tl, tau = self.Lbyte, self.total_leaves, self.tau
        m = bytearray(self.nleaves * lbyte)
        for p in range(lbyte):
            m[p::lbyte] = vole[p][i:tl:tau]
        return memoryview(m)

    # ------------------------------------------------------------- proof of work
    def _hidden_leaves(self, delta0):
        kappa, tau = self.kappa, self.tau
        km = (1 << kappa) - 1
        tl = self.total_leaves
        return sorted(((delta0 >> (k * kappa)) & km) * tau + k + tl for k in range(tau))

    def _pow_cipher_setup(self, h_piop):
        blk = self.blk
        x = bytearray(self._xof(4 * blk, PROOFOW_H0_PREFIX, h_piop))
        x[blk - 1] |= 0x80  # msb of p0
        x[2 * blk - 1] |= 0x80  # msb of p1
        x[2 * blk] &= 0xFE  # lsb of k0
        x[3 * blk] |= 0x01  # lsb of k1
        return bytes(x[:blk]), bytes(x[blk : 2 * blk]), bytes(x[2 * blk : 3 * blk]), bytes(x[3 * blk :])

    def _pow_cipher_blocks(self, setup, counters):
        """c0 || c1 for every counter of the range, plus the positions passing the w-bit test."""
        p0, p1, k0, k1 = setup
        cipher = self.cipher
        blk = self.blk
        n = len(counters)
        outs = []
        for p, k in ((p0, k0), (p1, k1)):
            rks = cipher.key_schedule_single(k, n)
            const = bytes(4) + p[4:]  # the low 32 bits of the plaintext are the counter
            outs.append(cipher.ctr_blocks(rks, n, const, counters))
        mask_w = (1 << (self.proofow_w - 1)) - 1
        diff = 0
        for j in range(8):
            m = (mask_w >> (8 * j)) & 0xFF
            if m:
                d = (_fb(outs[0][j], "little") ^ _fb(outs[1][j], "little")) & (m * ones(n))
                diff |= d
        diff = diff.to_bytes(n, "little")
        hits = []
        pos = diff.find(0)
        while pos >= 0:
            hits.append(pos)
            pos = diff.find(0, pos + 1)

        def blocks(pos):
            return bytes(v[pos] for v in outs[0]) + bytes(v[pos] for v in outs[1])

        return hits, blocks

    def _pow_candidates(self, h_piop, start=0):
        """Yield (counter, delta0) for the counters >= start that pass the proof of work."""
        kt, w = self.kt, self.proofow_w
        d0b = self.delta0_bytes
        if not self.cipherpow:
            nbytes = (kt + w + 7) // 8
            wmask = (1 << w) - 1
            d0mask = (1 << (8 * d0b)) - 1
            base = self._shake(h_piop)
            for ctr in range(start, 1 << 32):
                h = base.copy()
                h.update(ctr.to_bytes(4, "little"))
                x = _fb(h.digest(nbytes), "little")
                if not (x >> kt) & wmask:
                    yield ctr, x & d0mask
        else:
            setup = self._pow_cipher_setup(h_piop)
            ctr = start
            while ctr < (1 << 32):
                n = min(_POW_CHUNK, (1 << 32) - ctr)
                hits, blocks = self._pow_cipher_blocks(setup, range(ctr, ctr + n))
                for pos in hits:
                    c = ctr + pos
                    d = self._xof(d0b, PROOFOW_H1_PREFIX, h_piop, c.to_bytes(4, "little"), blocks(pos))
                    yield c, _fb(d, "little")
                ctr += n

    def _pow_verify(self, h_piop, ctr):
        """delta0 for the given counter, or None if the counter fails the proof of work."""
        kt, w = self.kt, self.proofow_w
        d0b = self.delta0_bytes
        if not self.cipherpow:
            x = _fb(self._xof((kt + w + 7) // 8, h_piop, ctr.to_bytes(4, "little")), "little")
            if (x >> kt) & ((1 << w) - 1):
                return None
            return x & ((1 << (8 * d0b)) - 1)
        setup = self._pow_cipher_setup(h_piop)
        hits, blocks = self._pow_cipher_blocks(setup, range(ctr, ctr + 1))
        if not hits:
            return None
        return _fb(self._xof(d0b, PROOFOW_H1_PREFIX, h_piop, ctr.to_bytes(4, "little"), blocks(0)), "little")

    # ---------------------------------------------------------- consistency check
    def _cchk_matrix(self, hash_aux):
        nrows = self.num_cchk
        col_bytes = self.cchk_ncols // 8  # ncols is a multiple of 8: no masking needed
        raw = self._xof(nrows * col_bytes, hash_aux)
        return [_fb(raw[i : i + col_bytes], "little") for i in range(0, nrows * col_bytes, col_bytes)]

    def _cchk_rows(self, matrix, rows):
        """Apply the check [I | M] to bit rows: result[r] has bit i = row_i-th check of rows[r]."""
        nrows = self.num_cchk
        low = (1 << nrows) - 1
        out = []
        for row in rows:
            hi = row >> nrows
            acc = 0
            if hi:
                bit = 1
                for m in matrix:
                    if (m & hi).bit_count() & 1:
                        acc |= bit
                    bit <<= 1
            out.append(acc ^ (row & low))
        return out

    # ----------------------------------------------------------------- mux circuit
    def _mux_ctrl_prover(self, cc, k):
        """Extended control vectors of a mux with k inputs (constant terms, prepared X terms)."""
        gf = self.gf
        c0 = [1] + [c[0] for c in cc[: k - 1]]
        c1 = [0] + [c[1] for c in cc[: k - 1]]
        for i in range(1, k):
            c0[0] ^= c0[i]
            c1[0] ^= c1[i]
        return c0, [gf.pre(x) for x in c1]

    def _prover_unitary(self, cc, coeff):
        """prover_cst_check_unitary_gate_ct_ref on len(cc) control bits (degree-2 result)."""
        gf = self.gf
        a = len(cc)
        c0 = [c[0] for c in cc]
        c1 = [c[1] for c in cc]
        t1 = (gf.echelon(1, c0), gf.echelon(1, c1))
        t2 = (gf.echelon(a, c0[: a - 1]), gf.echelon(a, c1[: a - 1]))
        r = [
            gf.mul(t1[0], t2[0]),
            gf.mul(t1[0], t2[1]) ^ gf.mul(t1[1], t2[0]),
            gf.mul(t1[1], t2[1]),
        ]
        r[0] ^= gf.echelon(a + 1, c0[: a - 1])
        r[1] ^= gf.echelon(a + 1, c1[: a - 1])
        pc = gf.pre(coeff)
        return [gf.mul_pre(x, pc) for x in r]

    def _prover_mux(self, c, a, chall_c):
        """prover_cst_mux_circuit_ct_ref: polynomial of degree mux_depth (list of coefficients)."""
        gf = self.gf
        red, spread, clmul_pre = gf.red, gf.spread, gf.clmul_pre
        depth = self.mux_depth
        res = [0] * (depth + 1)
        cur = [(x,) for x in a]
        c_pos = 0
        unary = None
        for d, ar in enumerate(self.arities):
            cc = c[c_pos : c_pos + ar - 1]
            if ar > 2:
                unary = chall_c if unary is None else gf.mul(unary, 1 << 32)
                un = self._prover_unitary(cc, unary)
                res[0] ^= un[0]
                res[1] ^= un[1]
                res[2] ^= un[2]
            n_in = len(cur)
            full = self._mux_ctrl_prover(cc, ar)
            out = []
            for j in range(0, n_in, ar):
                ins = cur[j : j + ar]
                k = len(ins)
                c0, c1 = full if k == ar else self._mux_ctrl_prover(cc, k)
                lo = [0] * (d + 2)  # sum_i c0[i] . a[i]   (bit select)
                hi = [0] * (d + 2)  # sum_i c1[i] . a[i]   (carry-less, reduced at the end)
                for i in range(k):
                    ai = ins[i]
                    if c0[i]:
                        for jj in range(d + 1):
                            lo[jj] ^= ai[jj]
                    p1 = c1[i]
                    for jj in range(d + 1):
                        x = ai[jj]
                        if x:
                            hi[jj + 1] ^= clmul_pre(spread(x), p1)
                out.append(tuple(lo[jj] ^ red(hi[jj]) for jj in range(d + 2)))
            if d == depth - 1:
                for k in range(d + 2):
                    res[k] ^= out[0][k]
            cur = out
            c_pos += ar - 1
        return res

    def _verifier_mux(self, c, a, chall_c):
        """verifier_cst_mux_circuit_ref: one field element."""
        gf = self.gf
        red, spread, clmul_pre = gf.red, gf.spread, gf.clmul_pre
        depth = self.mux_depth
        res = 0
        cur = a
        c_pos = 0
        unary = None
        for d, ar in enumerate(self.arities):
            cc = c[c_pos : c_pos + ar - 1]
            if ar > 2:
                unary = chall_c if unary is None else gf.mul(unary, 1 << 32)
                k = ar - 1
                t = gf.mul(gf.echelon(1, cc), gf.echelon(k, cc[: k - 1]))
                t ^= gf.echelon(k + 1, cc[: k - 1])
                res ^= gf.mul(t, unary)
            n_in = len(cur)

            def ctrl(k):
                first = 1
                for x in cc[: k - 1]:
                    first ^= x
                return [gf.pre(first)] + [gf.pre(x) for x in cc[: k - 1]]

            full = ctrl(ar)
            out = []
            for j in range(0, n_in, ar):
                ins = cur[j : j + ar]
                k = len(ins)
                ct = full if k == ar else ctrl(k)
                acc = 0
                for i in range(k):
                    x = ins[i]
                    if x:
                        acc ^= clmul_pre(spread(x), ct[i])
                out.append(red(acc))
            if d == depth - 1:
                res ^= out[0]
            cur = out
            c_pos += ar - 1
        return res

    def _challenges(self, hash_lines):
        lb = self.lb
        raw = self._xof(lb * (self.codim_limbs + self.rsd_w), hash_lines)
        vals = [_fb(raw[i : i + lb], "little") for i in range(0, len(raw), lb)]
        return vals[: self.codim_limbs], vals[self.codim_limbs :]

    def _cz_elements(self, rows):
        """sum_pow2 of the check-zero part: degree - 1 field elements from the bit rows."""
        gf = self.gf
        lam = self.lam
        out = []
        for i in range(self.degree - 1):
            off = self.cz_off + lam * i
            acc = 0
            for r, row in enumerate(rows):
                acc ^= ((row >> off) & gf.mask) << r
            out.append(gf.red(acc))
        return out

    # ------------------------------------------------------------------------ sign
    def sign(self, msg, sk):
        """Sign ``msg`` with the secret key ``sk``; returns the detached signature."""
        sk = bytes(sk)
        msg = bytes(msg)
        if len(sk) != self.SECRETKEYBYTES:
            raise NcError("sdith %s: wrong secret key length" % self.name)
        gf = self.gf
        lam, lb = self.lam, self.lb
        kappa, tau = self.kappa, self.tau
        lbyte = self.Lbyte
        pk_seed = sk[:lb]
        pk_y = sk[lb : lb + self.codim_bytes]
        enc_sol = _fb(sk[lb + self.codim_bytes :], "little")

        entropy = randombytes(2 * lb)
        salt, root = entropy[:lb], entropy[lb:]

        # ---- phase 0: GGM tree, commitments and VOLE pairs
        ggm_salt, vole_salt = self._tweaked_salts(salt)
        levels = self._expand_tree(ggm_salt, root)
        cm, vole = self._expand_leaves(levels, ggm_salt, vole_salt)
        hash_com = self._commit_hash(salt, cm)
        loc = self._loc
        us = []
        rows = []  # rows[i * kappa + j]: bit row j of repetition i
        for i in range(tau):
            m = self._vole_matrix(vole, i)
            u = 0
            v = [0] * kappa
            for l in range(self.nleaves):
                u ^= _fb(m[l * lbyte : (l + 1) * lbyte], "little")
                v[loc[l]] ^= u
            us.append(u)
            rows.extend(v)
        del vole
        u0 = us[0]
        corr = b"".join([(us[i] ^ u0).to_bytes(lbyte, "little") for i in range(1, tau)])

        hash_aux = self._xof(2 * lb, HASH_AUX_PREFIX, hash_com, corr)

        # ---- VOLE consistency check
        matrix = self._cchk_matrix(hash_aux)
        cchk_u = self._cchk_rows(matrix, [u0])[0].to_bytes(self.num_cchk // 8, "little")
        cchk_v = _transpose(self._cchk_rows(matrix, rows), 0, self.num_cchk, lb)
        cchk_v_bytes = b"".join([x.to_bytes(lb, "little") for x in cchk_v])

        # ---- phase 1: witness and masking polynomials
        e = self._cz_elements(rows)
        mask = gf.mask
        # (v_i, u_i) pairs -> one degree-(d-1) polynomial, then mirrored (std -> cst)
        f = []
        for i in range(self.degree - 1):
            f.append(e[i])
            f.append((u0 >> (self.cz_off + lam * i)) & mask)
        g = [f[0]] + [f[2 * i] ^ f[2 * i - 1] for i in range(1, self.degree - 1)] + [f[-1]]
        rvp_cz = g[::-1]

        num_in = self.num_in
        in_mask = (1 << num_in) - 1
        in_pub = (((u0 >> self.in_off) ^ enc_sol) & in_mask).to_bytes(self.num_in_bytes, "little")
        in_v = _transpose(rows, self.in_off, num_in, lb)
        inputs = [((enc_sol >> i) & 1, in_v[i]) for i in range(num_in)]

        hash_lines = self._xof(2 * lb, HASH_LINES_PREFIX, hash_aux, cchk_u, cchk_v_bytes, in_pub)

        # ---- PIOP (prover side)
        chall_a, chall_unitary = self._challenges(hash_lines)
        a_h, a_y = self._pk_times_chall(pk_seed, pk_y, chall_a)
        res = [a_y] + [0] * self.degree
        npw, mi = self.npw, self.mux_inputs
        for i in range(self.rsd_w):
            mux = self._prover_mux(inputs[mi * i : mi * (i + 1)], a_h[npw * i : npw * (i + 1)], chall_unitary[i])
            for k in range(len(mux)):
                res[k] ^= mux[k]
        cz_full = [rvp_cz[i] ^ res[i + 1] for i in range(self.degree)]
        cz_full_bytes = b"".join([x.to_bytes(lb, "little") for x in cz_full])

        hash_piop = self._xof(2 * lb, HASH_PIOP_PREFIX, pk_seed, pk_y, hash_lines, cz_full_bytes, msg)

        # ---- proof of work: a counter whose delta0 opens at most target_topen nodes
        kt_mask = (1 << self.kt) - 1
        for ctr, delta0 in self._pow_candidates(hash_piop):
            if not delta0 & kt_mask:
                continue
            hidden = self._hidden_leaves(delta0)
            siblings = _sibling_nodes(hidden)
            if len(siblings) <= self.target_topen:
                break
        else:
            raise NcError("sdith %s: proof of work failed" % self.name)

        # ---- opening: sibling seeds (decreasing node index) and hidden leaf commitments
        path = b"".join([self._node_seed(levels, s) for s in siblings])
        path += bytes((self.target_topen - len(siblings)) * lb)
        tl = self.total_leaves
        hidden_cm = b"".join([bytes(v[h - tl] for v in cm) for h in hidden])

        sig = b"".join(
            [
                salt,
                path,
                hidden_cm,
                corr,
                cchk_u,
                in_pub,
                cz_full_bytes[lb:],
                hash_piop,
                ctr.to_bytes(PROOFOW_CTR_BYTES, "little"),
            ]
        )
        assert len(sig) == self.BYTES
        return sig

    # ---------------------------------------------------------------------- verify
    def verify(self, sig, msg, pk):
        """Return True if ``sig`` is a valid signature of ``msg`` under ``pk``.

        A signature of the wrong length is invalid (False), as in the C library; a public
        key of the wrong length raises ``NcError``.
        """
        sig = bytes(sig)
        msg = bytes(msg)
        pk = bytes(pk)
        if len(pk) != self.PUBLICKEYBYTES:
            raise NcError("sdith %s: wrong public key length" % self.name)
        if len(sig) != self.BYTES:
            return False  # a signature of the wrong length is simply invalid, as in C
        gf = self.gf
        lam, lb = self.lam, self.lb
        kappa, tau = self.kappa, self.tau
        lbyte = self.Lbyte
        tl = self.total_leaves
        pk_seed = pk[:lb]
        pk_y = pk[lb:]

        # ---- split the signature
        pos = 0

        def take(n):
            nonlocal pos
            pos += n
            return sig[pos - n : pos]

        salt = take(lb)
        path = take(self.target_topen * lb)
        hidden_cm = take(tau * 2 * lb)
        corr = take(lbyte * (tau - 1))
        cchk_u = take(self.num_cchk // 8)
        in_pub = take(self.num_in_bytes)
        cz_pub = take((self.degree - 1) * lb)
        hash_piop = take(2 * lb)
        ctr = _fb(take(PROOFOW_CTR_BYTES), "little")

        num_in = self.num_in
        in_pub_int = _fb(in_pub, "little")
        if in_pub_int >> num_in:
            return False

        # ---- recompute the evaluation point
        delta0 = self._pow_verify(hash_piop, ctr)
        if delta0 is None or not delta0 & ((1 << self.kt) - 1):
            return False
        hidden = self._hidden_leaves(delta0)
        siblings = _sibling_nodes(hidden)
        topen = len(siblings)
        if topen > self.target_topen:
            return False
        if any(path[topen * lb :]):
            return False
        km = (1 << kappa) - 1
        delta1 = 0
        for i in range(tau):
            p = (delta0 >> (i * kappa)) & km
            delta1 |= (p ^ (p >> 1)) << (i * kappa)
        delta2 = gf.inv(delta1)

        # ---- reopen the GGM tree and rebuild the VOLE rows at delta1
        ggm_salt, vole_salt = self._tweaked_salts(salt)
        patches = {s: path[k * lb : (k + 1) * lb] for k, s in enumerate(siblings)}
        levels = self._expand_tree(ggm_salt, bytes(lb), patches)
        cm, vole = self._expand_leaves(levels, ggm_salt, vole_salt)
        hidden_of = {}
        for k, h in enumerate(hidden):
            leaf = h - tl
            hidden_of[leaf % tau] = (leaf // tau, hidden_cm[k * 2 * lb : (k + 1) * 2 * lb])
        if len(hidden_of) != tau:
            return False
        hash_com = self._commit_hash(salt, cm, hidden_of)
        loc = self._loc
        rows = []
        for i in range(tau):
            m = self._vole_matrix(vole, i)
            s = _fb(corr[(i - 1) * lbyte : i * lbyte], "little") if i else 0
            q = [0] * kappa
            hidden_l = hidden_of[i][0]
            for l in range(self.nleaves):
                if l != hidden_l:
                    s ^= _fb(m[l * lbyte : (l + 1) * lbyte], "little")
                q[loc[l]] ^= s
            d = (delta1 >> (i * kappa)) & km
            for j in range(kappa):
                if (d >> j) & 1:
                    q[j] ^= s
            rows.extend(q)
        del vole

        hash_aux = self._xof(2 * lb, HASH_AUX_PREFIX, hash_com, corr)

        # ---- VOLE consistency check
        matrix = self._cchk_matrix(hash_aux)
        cchk_v = _transpose(self._cchk_rows(matrix, rows), 0, self.num_cchk, lb)
        cu = _fb(cchk_u, "little")
        for i in range(self.num_cchk):
            if (cu >> i) & 1:
                cchk_v[i] ^= delta1
        cchk_v_bytes = b"".join([x.to_bytes(lb, "little") for x in cchk_v])

        hash_lines = self._xof(2 * lb, HASH_LINES_PREFIX, hash_aux, cchk_u, cchk_v_bytes, in_pub)

        # ---- PIOP (verifier side), everything evaluated at delta2 = 1 / delta1
        e = self._cz_elements(rows)
        pd1 = gf.pre(delta1)
        pd2 = gf.pre(delta2)
        q_cz = e[-1]
        for i in range(self.degree - 3, -1, -1):
            q_cz = gf.mul_pre(q_cz, pd1) ^ e[i]
        q_cz = gf.mul(q_cz, gf.pow(delta2, self.degree - 1))

        in_q = _transpose(rows, self.in_off, num_in, lb)
        inputs = [gf.mul_pre(in_q[i], pd2) ^ ((in_pub_int >> i) & 1) for i in range(num_in)]

        chall_a, chall_unitary = self._challenges(hash_lines)
        a_h, a_y = self._pk_times_chall(pk_seed, pk_y, chall_a)
        res = a_y
        npw, mi = self.npw, self.mux_inputs
        for i in range(self.rsd_w):
            res ^= self._verifier_mux(inputs[mi * i : mi * (i + 1)], a_h[npw * i : npw * (i + 1)], chall_unitary[i])

        # ---- check-zero: rebuild alpha_1 and compare the Fiat-Shamir hash
        alphas = [_fb(cz_pub[i * lb : (i + 1) * lb], "little") for i in range(self.degree - 1)]
        partial = alphas[-1]
        for i in range(self.degree - 3, -1, -1):
            partial = gf.mul_pre(partial, pd2) ^ alphas[i]
        partial = gf.mul_pre(partial, pd2) ^ q_cz ^ gf.mul_pre(res, pd1)
        cz_full_bytes = partial.to_bytes(lb, "little") + cz_pub
        expected = self._xof(2 * lb, HASH_PIOP_PREFIX, pk_seed, pk_y, hash_lines, cz_full_bytes, msg)
        return ct_eq(expected, hash_piop)
