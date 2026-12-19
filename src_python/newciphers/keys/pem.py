"""PEM textual encoding (RFC 7468).

The pure-Python port uses the standard ``base64`` module, which is NOT constant time (and
Python is not either): this code is for study, testing and interoperability. PEM files with
private keys belong to the C library (``nc_keys_pem_encode`` / ``nc_keys_pem_decode``), whose
base64 code maps characters by arithmetic and masks.

The accepted grammar is the one of the C library: exactly one block with exactly the expected
label; white space (SP, HT, CR, LF) before the BEGIN line, after the END line and between
base64 characters; any line length. Rejected: other text outside the block, headers, characters
outside the base64 alphabet, missing or misplaced padding, non-zero unused bits in the last
group, empty content."""

import base64

from .errors import KeysError

PUBLIC = "PUBLIC KEY"            # SubjectPublicKeyInfo
PRIVATE = "PRIVATE KEY"          # unencrypted PKCS#8 / OneAsymmetricKey
RAW_PUBLIC = "NEWCIPHERS RAW PUBLIC KEY"    # the library's own raw container (NOT a standard)
RAW_PRIVATE = "NEWCIPHERS RAW PRIVATE KEY"  # the library's own raw container (NOT a standard)

_ALPHABET = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
_SPACE = frozenset(b" \t\r\n")


def _label(label):
    """RFC 7468 label grammar (the empty label is not accepted), at most 64 characters."""
    if not isinstance(label, str) or not 0 < len(label) <= 64:
        raise KeysError("arg", "invalid PEM label")
    sep = True
    for ch in label:
        if ch in " -":
            if sep:
                raise KeysError("arg", "invalid PEM label")
            sep = True
        elif 0x21 <= ord(ch) <= 0x7E:
            sep = False
        else:
            raise KeysError("arg", "invalid PEM label")
    if sep:
        raise KeysError("arg", "invalid PEM label")
    return label.encode("ascii")


def encode(label, der):
    """PEM text (bytes) in the strict form of RFC 7468: 64-character lines, LF, final LF."""
    lab = _label(label)
    der = bytes(der)
    if len(der) == 0:
        raise KeysError("arg", "nothing to encode")
    b64 = base64.b64encode(der)
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return b"-----BEGIN " + lab + b"-----\n" + b"\n".join(lines) + b"\n-----END " + lab + b"-----\n"


def decode(label, pem):
    """DER octets of the single PEM block with this label; ``KeysError("format")`` otherwise."""
    lab = _label(label)
    if isinstance(pem, str):
        try:
            pem = pem.encode("ascii")
        except UnicodeEncodeError:
            raise KeysError("format", "malformed PEM: non-ASCII text") from None
    pem = bytes(pem)
    bad = KeysError("format", "malformed PEM")
    n, pos = len(pem), 0
    while pos < n and pem[pos] in _SPACE:
        pos += 1
    begin = b"-----BEGIN " + lab + b"-----"
    if not pem.startswith(begin, pos):
        raise bad
    pos += len(begin)
    while pos < n and pem[pos] in b" \t":
        pos += 1
    if pos >= n or pem[pos] not in b"\r\n":
        raise bad
    data = bytearray()
    npad = 0
    while True:
        if pos >= n:
            raise bad  # no END line
        c = pem[pos]
        if c == 0x2D:  # '-'
            break
        if c in _SPACE:
            pass
        elif c in _ALPHABET and npad == 0:
            data.append(c)
        elif c == 0x3D and npad < 2:  # '='
            npad += 1
        else:
            raise bad
        pos += 1
    end = b"-----END " + lab + b"-----"
    if not pem.startswith(end, pos):
        raise bad
    pos += len(end)
    while pos < n and pem[pos] in _SPACE:
        pos += 1
    if pos != n:
        raise bad  # text after the block
    nd = len(data)
    if nd == 0 or nd % 4 == 1 or npad != (4 - nd % 4) % 4:
        raise bad
    text = bytes(data) + b"=" * npad
    out = base64.b64decode(text, validate=True)
    if base64.b64encode(out) != text:
        raise bad  # unused bits of the last group not zero
    return out
