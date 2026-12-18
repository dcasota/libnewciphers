"""FAEST parameter sets (``parameters.h`` / ``instances.c``) and their lookup tables."""

import base64
import zlib

from ._tables import TABLES

N_MASK = 10
D_ZK = 7
IV_SIZE = 16

_TABLE_NAMES = ("F", "G", "W_TREE", "W_GATE", "W_CRT", "TREE_MODULI", "M_TREE")
_table_cache = {}


def decode_tables(blob):
    """Undo ``_gen_tables.pack_tables``: {name: list of rows, each row an integer bit-vector}."""
    raw = zlib.decompress(base64.b64decode(blob))
    out = {}
    pos = 0
    for name in _TABLE_NAMES:
        rows = int.from_bytes(raw[pos:pos + 4], "little")
        words = int.from_bytes(raw[pos + 4:pos + 8], "little")
        pos += 8
        step = 8 * words
        out[name] = [int.from_bytes(raw[pos + i * step:pos + (i + 1) * step], "little") for i in range(rows)]
        pos += rows * step
    if pos != len(raw):
        raise ValueError("corrupt FAEST table blob")
    return out


def load_tables(name):
    t = _table_cache.get(name)
    if t is None:
        t = _table_cache[name] = decode_tables("".join(TABLES[name]))
    return t


class Params:
    def __init__(self, name, lam, tau, w_grind, t_open, ell, nst, ske, rounds, lke, lenc,
                 sig_size, owf_in, owf_out, n_mult, tables):
        self.name = name
        self.lam = lam
        self.lb = lam // 8
        self.tau = tau
        self.w_grind = w_grind
        self.t_open = t_open
        self.ell = ell
        self.k = (lam - w_grind) // tau + 1
        self.tau1 = (lam - w_grind) % tau
        self.tau0 = tau - self.tau1
        self.L = self.tau1 * (1 << self.k) + self.tau0 * (1 << (self.k - 1))
        self.nst = nst
        self.ske = ske
        self.rounds = rounds
        self.lke = lke
        self.lenc = lenc
        self.sig_size = sig_size
        self.owf_in = owf_in
        self.owf_out = owf_out
        self.n_mult = n_mult
        self.table_set = tables
        self.em = ske == 0
        self.pk_size = owf_in + owf_out
        self.sk_size = owf_in + lam // 8
        self.com_size = (2 if self.em else 3) * self.lb
        self.depth0 = self.depth(0)
        self.ell_hat = ell + N_MASK * self.depth0
        self.ell_hat_bytes = (self.ell_hat + 7) // 8

    def depth(self, i):
        """Depth of the i-th small VOLE tree (BAVC max node depth)."""
        return self.k if i < self.tau1 else self.k - 1

    @property
    def tables(self):
        return load_tables(self.table_set)


#                 name      lam tau  w  Topen ell  Nst Ske  R  Lke  Lenc  sig   in out nmult tables
_DEFS = (
    Params("128s",    128, 11,  7, 102,  960, 4, 40, 10, 448,  512,  4066, 16, 16, 312, "128s"),
    Params("128f",    128, 17,  8, 108,  960, 4, 40, 10, 448,  512,  5170, 16, 16, 312, "128f"),
    Params("192s",    192, 16, 12, 162, 1728, 4, 32, 12, 448,  640,  9410, 16, 32, 504, "192s"),
    Params("192f",    192, 24,  8, 163, 1728, 4, 32, 12, 448,  640, 11738, 16, 32, 504, "192f"),
    Params("256s",    256, 22,  6, 225, 2208, 4, 52, 14, 672,  768, 16626, 16, 32, 696, "256s"),
    Params("256f",    256, 33,  8, 229, 2208, 4, 52, 14, 672,  768, 20856, 16, 32, 704, "256f"),
    Params("em_128s", 128, 11,  7, 103,  640, 4,  0, 10, 128,  512,  3466, 16, 16, 312, "128s"),
    Params("em_128f", 128, 17,  8, 105,  640, 4,  0, 10, 128,  512,  4170, 16, 16, 312, "128f"),
    Params("em_192s", 192, 16,  8, 162, 1152, 6,  0, 12, 192,  960,  7874, 24, 24, 504, "em_192s"),
    Params("em_192f", 192, 25,  8, 171, 1152, 6,  0, 12, 192,  960,  9818, 24, 24, 504, "em_192f"),
    Params("em_256s", 256, 22,  6, 218, 1792, 8,  0, 14, 256, 1536, 14554, 32, 32, 696, "256s"),
    Params("em_256f", 256, 33,  8, 229, 1792, 8,  0, 14, 256, 1536, 18084, 32, 32, 704, "256f"),
)

PARAMS = {p.name: p for p in _DEFS}
