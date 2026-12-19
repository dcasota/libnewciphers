"""Minimal strict DER reader and writer (ITU-T X.690, DER subset): single-octet tags, definite
lengths up to 2^32-1, canonical encoding enforced. No general ASN.1 library.

The reader handles untrusted input: every length is checked against the remaining input before
it is used, there is no recursion (``check_tree`` keeps an explicit stack with a fixed bound)
and every loop consumes input. Malformed input raises ``KeysError("format")``."""

from .errors import KeysError

BOOLEAN, INTEGER, BIT_STRING, OCTET_STRING, NULL, OID = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
SEQUENCE, SET = 0x30, 0x31
MAX_DEPTH = 16


def ctx(n):
    """Context tag [n], primitive (IMPLICIT tagging of a primitive type)."""
    return 0x80 | n


def ctx_cons(n):
    """Context tag [n], constructed."""
    return 0xA0 | n


def _bad(what):
    return KeysError("format", "malformed DER: " + what)


class Reader:
    """Reads consecutive DER elements from a bytes object."""

    def __init__(self, buf):
        self.buf = bytes(buf)
        self.pos = 0

    def at_end(self):
        return self.pos == len(self.buf)

    def read(self):
        """Next element as ``(tag, content)``. Rejects multi-octet tags, the indefinite form,
        non-minimal lengths and lengths beyond the end of the input."""
        buf, pos = self.buf, self.pos
        rest = len(buf) - pos
        if rest < 2:
            raise _bad("truncated header")
        tag = buf[pos]
        if tag & 0x1F == 0x1F:
            raise _bad("multi-octet tag")
        b = buf[pos + 1]
        hdr = 2
        if b < 0x80:
            n = b
        else:
            nlen = b & 0x7F
            if nlen == 0 or nlen > 4 or rest - 2 < nlen:
                raise _bad("indefinite or oversized length")
            if buf[pos + 2] == 0:
                raise _bad("length not minimal")
            n = int.from_bytes(buf[pos + 2:pos + 2 + nlen], "big")
            if n < 0x80:
                raise _bad("length not minimal")
            hdr += nlen
        if n > rest - hdr:
            raise _bad("content beyond the end of the input")
        self.pos = pos + hdr + n
        return tag, buf[pos + hdr:pos + hdr + n]

    def expect(self, tag):
        """Next element, which must have this tag; returns its content."""
        save = self.pos
        t, v = self.read()
        if t != tag:
            self.pos = save
            raise _bad("unexpected tag 0x%02x" % t)
        return v


def get_uint(val):
    """INTEGER content: minimal two's complement, value 0 .. 2^31-1."""
    if len(val) == 0 or len(val) > 4 or val[0] & 0x80:
        raise _bad("INTEGER")
    if len(val) > 1 and val[0] == 0 and not val[1] & 0x80:
        raise _bad("INTEGER not minimal")
    return int.from_bytes(val, "big")


def check_oid(val):
    """OBJECT IDENTIFIER content: non-empty, every subidentifier minimal and complete."""
    if len(val) == 0:
        raise _bad("empty OID")
    start = True
    for b in val:
        if start and b == 0x80:
            raise _bad("OID subidentifier not minimal")
        start = not b & 0x80
    if not start:
        raise _bad("OID incomplete")


def get_bits(val):
    """BIT STRING content -> ``(data octets, unused bits)``; unused bits 0..7 and zero."""
    if len(val) == 0:
        raise _bad("empty BIT STRING")
    u, data = val[0], val[1:]
    if u > 7 or (len(data) == 0 and u != 0):
        raise _bad("BIT STRING unused bits")
    if u != 0 and data[-1] & ((1 << u) - 1):
        raise _bad("BIT STRING unused bits not zero")
    return data, u


def _check_primitive(tag, val):
    cls, num, cons = tag & 0xC0, tag & 0x1F, bool(tag & 0x20)
    if cls != 0:
        return  # context / application / private: opaque when primitive
    if num == 0:
        raise _bad("end-of-contents")
    if num in (16, 17, 8, 11):  # SEQUENCE, SET, EXTERNAL, EMBEDDED PDV
        if not cons:
            raise _bad("primitive SEQUENCE/SET")
        return
    if cons:
        raise _bad("constructed encoding of a primitive type")
    if num == 1:
        if len(val) != 1 or val[0] not in (0x00, 0xFF):
            raise _bad("BOOLEAN")
    elif num in (2, 10):
        if len(val) == 0 or (len(val) > 1 and ((val[0] == 0x00 and not val[1] & 0x80)
                                               or (val[0] == 0xFF and val[1] & 0x80))):
            raise _bad("INTEGER")
    elif num == 3:
        get_bits(val)
    elif num == 5:
        if len(val) != 0:
            raise _bad("NULL")
    elif num == 6:
        check_oid(val)


def check_tree(buf):
    """Check that buf is a sequence of well-formed DER elements, descending into constructed
    ones (iteratively; at most MAX_DEPTH levels). Does not check the ordering of SET OF."""
    r = Reader(buf)
    end = [len(r.buf)]
    while True:
        while len(end) > 1 and r.pos == end[-1]:
            end.pop()
        if len(end) == 1 and r.at_end():
            return
        tag, val = r.read()
        if r.pos > end[-1]:
            raise _bad("child longer than its parent")
        _check_primitive(tag, val)
        if tag & 0x20:
            if len(end) - 1 == MAX_DEPTH:
                raise _bad("nesting too deep")
            end.append(r.pos)
            r.pos -= len(val)


def header(tag, content_len):
    """Tag and length octets."""
    if tag & 0x1F == 0x1F or content_len > 0xFFFFFFFF:
        raise KeysError("arg", "cannot encode")
    if content_len < 0x80:
        return bytes([tag, content_len])
    l = content_len.to_bytes((content_len.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(l)]) + l


def tlv(tag, content):
    """One complete element."""
    return header(tag, len(content)) + bytes(content)
