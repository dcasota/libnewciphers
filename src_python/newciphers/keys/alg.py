"""Algorithm identifiers: one stable number per KEM and signature parameter set of the library
(the same numbers as ``nc_keys_alg`` in C), with name, object identifier and key lengths.
The table itself is generated (``src/keys/tools/gen_algs.py``)."""

import enum
from collections import namedtuple

from ._alg_table import ALG_TABLE

# kinds
KEM, SIG, DH = "KEM", "SIG", "DH"
# private-key formats inside PKCS#8
SKFMT_NONE, SKFMT_SEED_CHOICE, SKFMT_RAW, SKFMT_CURVE = "NONE", "SEED_CHOICE", "RAW", "CURVE"

Alg = enum.IntEnum("Alg", [(row[1].upper(), row[0]) for row in ALG_TABLE])
Alg.__doc__ = "Stable algorithm identifiers, e.g. ``Alg.MLKEM_768 == 0x0102``."

AlgInfo = namedtuple(
    "AlgInfo", "alg name std_name kind sk_format oid_text oid pk_len sk_len seed_len"
)
AlgInfo.__doc__ = """One row of the algorithm table.

name       library name = C function prefix without ``nc_`` (``"mlkem_768"``)
std_name   name used by the standard (``"ML-KEM-768"``) or None
kind       "KEM", "SIG" or "DH"
sk_format  "NONE" (no standard encoding), "SEED_CHOICE" (ML-KEM, ML-DSA), "RAW" (SLH-DSA), "CURVE" (X25519, Ed25519)
oid_text   dotted decimal or None;  oid: DER content octets or None
pk_len, sk_len  key lengths (sk_len: the library's format; ML-KEM / ML-DSA: the expanded key)
seed_len   length of the seed form of the private key, 0 if there is none
"""

ALGS = tuple(AlgInfo(Alg(row[0]), *row[1:]) for row in ALG_TABLE)
_BY_ID = {a.alg: a for a in ALGS}
_BY_NAME = {}
for _a in ALGS:
    _BY_NAME[_a.name] = _a
    if _a.std_name:
        _BY_NAME[_a.std_name] = _a
_BY_OID = {a.oid: a for a in ALGS if a.oid}


def alg_info(alg):
    """Table row of an algorithm (``Alg`` or its number); None if unknown."""
    try:
        return _BY_ID.get(Alg(alg))
    except ValueError:
        return None


def alg_from_name(name):
    """By library name (``"mlkem_768"``) or standard name (``"ML-KEM-768"``); None if unknown."""
    a = _BY_NAME.get(name)
    return a.alg if a else None


def alg_from_oid(oid):
    """By the DER content octets of an object identifier; None if unknown."""
    a = _BY_OID.get(bytes(oid))
    return a.alg if a else None
