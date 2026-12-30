"""LMS and HSS signature verification (RFC 8554, NIST SP 800-208); port of ``src/lms/nc_lms.c``.

Verification only: no key generation, no signing, no private keys (see ``include/nc_lms.h``
for why). Every input is public, so this code does not try to be constant-time.

Parameter sets (typecodes of the IANA registry "Leighton-Micali Signatures (LMS)"):
    LM-OTS  1..4   LMOTS_SHA256_N32_W1/2/4/8         RFC 8554 Section 4.1
            5..8   LMOTS_SHA256_N24_W1/2/4/8         SP 800-208 Section 4.2
            9..12  LMOTS_SHAKE_N32_W1/2/4/8          SP 800-208 Section 4.3
            13..16 LMOTS_SHAKE_N24_W1/2/4/8          SP 800-208 Section 4.4
    LMS     5..9   LMS_SHA256_M32_H5/10/15/20/25     RFC 8554 Section 5.1
            10..14 LMS_SHA256_M24_H5/.../H25         SP 800-208 Section 4.2
            15..19 LMS_SHAKE_M32_H5/.../H25          SP 800-208 Section 4.3
            20..24 LMS_SHAKE_M24_H5/.../H25          SP 800-208 Section 4.4

Rules beyond the algorithms of RFC 8554 (the same in C and Rust):
- the LM-OTS type of an LMS public key must use the same hash function (SHA-256, SHA-256/192,
  SHAKE256/256 or SHAKE256/192) as its LMS type (SP 800-208 Section 4);
- every level of an HSS key uses the hash function of the top level (SP 800-208 Section 4);
- the number of HSS levels is 1 to 8 (RFC 8554 Section 6.1);
- no byte may follow a signature or a public key: lengths must be exact.
"""

import hashlib

from ..common import NcError

D_PBLC = b"\x80\x80"
D_MESG = b"\x81\x81"
D_LEAF = b"\x82\x82"
D_INTR = b"\x83\x83"

HSS_MAX_LEVELS = 8

# hash families: 0 SHA-256, 1 SHA-256/192, 2 SHAKE256/256, 3 SHAKE256/192 -> (name, n)
_FAMILIES = (("sha256", 32), ("sha256", 24), ("shake256", 32), ("shake256", 24))

# LM-OTS typecode -> (family, n, w, p, ls): RFC 8554 Table 1 and SP 800-208 Tables 2, 4, 6
LMOTS_TYPES = {}
# LMS typecode -> (family, m, h): RFC 8554 Table 2 and SP 800-208 Tables 3, 5, 7
LMS_TYPES = {}
_OTS_PL = {32: ((265, 7), (133, 6), (67, 4), (34, 0)), 24: ((200, 8), (101, 6), (51, 4), (26, 0))}
for _f, (_name, _n) in enumerate(_FAMILIES):
    for _j, _w in enumerate((1, 2, 4, 8)):
        _p, _ls = _OTS_PL[_n][_j]
        LMOTS_TYPES[1 + 4 * _f + _j] = (_f, _n, _w, _p, _ls)
    for _j, _h in enumerate((5, 10, 15, 20, 25)):
        LMS_TYPES[5 + 5 * _f + _j] = (_f, _n, _h)
del _f, _name, _n, _j, _w, _p, _ls, _h

BYTES = 4 + (4 + 32 * (265 + 1)) + 4 + 25 * 32     # largest LMS signature: 9324
PUBKEY_MAXBYTES = 24 + 32                          # largest LMS public key: 56
HSS_BYTES = 4 + (HSS_MAX_LEVELS - 1) * (BYTES + PUBKEY_MAXBYTES) + BYTES   # 74988
HSS_PUBKEY_MAXBYTES = 4 + PUBKEY_MAXBYTES          # 60


def _as_bytes(name, value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("%s must be bytes" % name)
    return bytes(value)


def _u32(b, off):
    return int.from_bytes(b[off:off + 4], "big")


def _hash(family, data):
    name, n = _FAMILIES[family]
    if name == "sha256":
        return hashlib.sha256(data).digest()[:n]
    return hashlib.shake_256(data).digest(n)


def _coef(s, i, w):
    """coef(S, i, w) of RFC 8554 Section 3.1.3."""
    return ((1 << w) - 1) & (s[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))


def _ots_candidate(ots_sig, ident, q, msg):
    """Algorithm 4b: the candidate LM-OTS public key, or None. ots_sig is exactly the
    LM-OTS signature (its length was checked by the caller)."""
    family, n, w, p, ls = LMOTS_TYPES[_u32(ots_sig, 0)]
    c = ots_sig[4:4 + n]
    prefix = ident + q.to_bytes(4, "big")
    qh = _hash(family, prefix + D_MESG + c + msg)
    # checksum (Algorithm 2), appended to Q
    total = 0
    for i in range(n * 8 // w):
        total += (1 << w) - 1 - _coef(qh, i, w)
    qc = qh + ((total << ls) & 0xFFFF).to_bytes(2, "big")
    z = []
    top = (1 << w) - 1
    for i in range(p):
        a = _coef(qc, i, w)
        tmp = ots_sig[4 + n * (i + 1):4 + n * (i + 2)]
        ib = i.to_bytes(2, "big")
        for j in range(a, top):
            tmp = _hash(family, prefix + ib + bytes((j,)) + tmp)
        z.append(tmp)
    return _hash(family, prefix + D_PBLC + b"".join(z))


def _lms_pub_len(pk, off):
    """Length of the LMS public key that starts at pk[off], or 0 (unknown type, too short,
    or an LM-OTS type of another hash function)."""
    if len(pk) - off < 8:
        return 0
    lt, ot = LMS_TYPES.get(_u32(pk, off)), LMOTS_TYPES.get(_u32(pk, off + 4))
    if lt is None or ot is None or lt[0] != ot[0]:
        return 0
    n = 24 + lt[1]
    return n if len(pk) - off >= n else 0


def _lms_sig_len(sig, off):
    """Length of the LMS signature that starts at sig[off], or 0 if it cannot be one."""
    if len(sig) - off < 8:
        return 0
    ot = LMOTS_TYPES.get(_u32(sig, off + 4))
    if ot is None:
        return 0
    at = off + 8 + ot[1] * (ot[3] + 1)
    if len(sig) - at < 4:
        return 0
    lt = LMS_TYPES.get(_u32(sig, at))
    if lt is None:
        return 0
    n = at + 4 + lt[2] * lt[1] - off
    return n if len(sig) - off >= n else 0


def _lms_verify(sig, msg, pk):
    """Algorithm 6 with 6a; sig and pk are exactly one LMS signature and one LMS public key
    (as told by _lms_sig_len / _lms_pub_len)."""
    pub_type, pub_ots = _u32(pk, 0), _u32(pk, 4)
    family, m, h = LMS_TYPES[pub_type]
    if _u32(sig, 4) != pub_ots:
        return False
    n, p = LMOTS_TYPES[pub_ots][1], LMOTS_TYPES[pub_ots][3]
    at = 8 + n * (p + 1)
    if _u32(sig, at) != pub_type or len(sig) != at + 4 + h * m:
        return False
    q = _u32(sig, 0)
    if q >= (1 << h):
        return False
    ident = pk[8:24]
    kc = _ots_candidate(sig[4:at], ident, q, msg)
    node = (1 << h) + q
    tmp = _hash(family, ident + node.to_bytes(4, "big") + D_LEAF + kc)
    path = sig[at + 4:]
    for i in range(h):
        sib = path[i * m:(i + 1) * m]
        parent = (node >> 1).to_bytes(4, "big")
        if node & 1:
            tmp = _hash(family, ident + parent + D_INTR + sib + tmp)
        else:
            tmp = _hash(family, ident + parent + D_INTR + tmp + sib)
        node >>= 1
    return tmp == pk[24:24 + m]


def lms_verify(sig, msg, pk):
    """Verify one LMS signature (RFC 8554 Section 5.4.2) of msg under the LMS public key pk
    (Section 5.3: u32 type || u32 otstype || I || T[1]). True if valid."""
    sig, msg, pk = _as_bytes("sig", sig), _as_bytes("msg", msg), _as_bytes("pk", pk)
    plen = _lms_pub_len(pk, 0)
    if plen == 0 or plen != len(pk):
        return False
    slen = _lms_sig_len(sig, 0)
    if slen == 0 or slen != len(sig):
        return False
    return _lms_verify(sig, msg, pk)


def lms_hss_verify(sig, msg, pk):
    """Verify an HSS signature (RFC 8554 Section 6.3) of msg under the HSS public key pk
    (Section 6.2: u32 L || LMS public key). True if valid. The whole signature is parsed
    before the first hash is computed (as in the C code)."""
    sig, msg, pk = _as_bytes("sig", sig), _as_bytes("msg", msg), _as_bytes("pk", pk)
    if len(pk) < 4:
        return False
    levels = _u32(pk, 0)
    if not 1 <= levels <= HSS_MAX_LEVELS:
        return False
    plen = _lms_pub_len(pk, 4)
    if plen == 0 or 4 + plen != len(pk):
        return False
    family = LMS_TYPES[_u32(pk, 4)][0]
    if len(sig) < 4 or _u32(sig, 0) + 1 != levels:
        return False
    parts = []          # (LMS signature, signed public key or None)
    off = 4
    for level in range(levels):
        slen = _lms_sig_len(sig, off)
        if slen == 0:
            return False
        lsig = sig[off:off + slen]
        off += slen
        if level + 1 == levels:
            parts.append((lsig, None))
            break
        plen = _lms_pub_len(sig, off)
        if plen == 0:
            return False
        lpub = sig[off:off + plen]
        off += plen
        if LMS_TYPES[_u32(lpub, 0)][0] != family:
            return False
        parts.append((lsig, lpub))
    if off != len(sig):
        return False
    key = pk[4:]
    for lsig, lpub in parts[:-1]:
        if not _lms_verify(lsig, lpub, key):
            return False
        key = lpub
    return _lms_verify(parts[-1][0], msg, key)
