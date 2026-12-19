#!/usr/bin/env python3
"""Generate the SELF-MADE cross-language vectors of the wrapped-key container and of the key
hierarchy: tests/kat/keys/envelope/vectors.txt .

Usage (from src_python, pure backend):
    NEWCIPHERS_BACKEND=pure python ../src/keys/tools/gen_envelope_vectors.py

The container is a format of this library; no independent implementation exists, so these
vectors come from the Python port of this library itself (fixed seed, deterministic). They prove
that the C, Rust and Python code agree with each other, NOT that the format is right by any
outside measure. The layers below (AES-KWP, HPKE, HKDF) have their own standard vectors.

Records are separated by blank lines; every value is hex unless noted.
  Kind = wrap      a container: all inputs, the octets the RNG returned while wrapping (Rng),
                   and the container. Every language must (a) unwrap it to Key and (b) produce
                   the identical container when its RNG returns Rng.
  Kind = negative  a mutated container; unwrapping it with the secrets of the record named by
                   Base must fail with Expect (auth, format or unsupported).
  Kind = derive    key hierarchy: inputs, the info octets and the derived key.
"""
import os
import random
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "src_python"))

from newciphers import hpke, keys  # noqa: E402
from newciphers.common import set_randombytes_hook  # noqa: E402
from newciphers.keys import envelope as env  # noqa: E402
from newciphers.keys import hierarchy, pem  # noqa: E402

rng = random.Random(20261220)
OUT = []


def rb(n):
    return bytes(rng.randrange(256) for _ in range(n))


def rec(**fields):
    lines = []
    for k, v in fields.items():
        if isinstance(v, (bytes, bytearray)):
            v = bytes(v).hex()
        lines.append("%s = %s" % (k, v))
    OUT.append("\n".join(lines))


def kat_der(name):
    path = os.path.join(ROOT, "tests", "kat", "keys", *name.split("/"))
    with open(path, "rb") as f:
        return pem.decode(pem.PRIVATE, f.read())


WRAPS = {}


def wrap_vector(name, method, suite, key, key_alg=0, key_form=env.FORM_OPAQUE, key_id=b"", kek_id=b"", psk=False):
    kek = pk = sk = psk_v = psk_id = b""
    if method == env.METHOD_KWP:
        kek = rb(32)
        to = env.WrapTo.with_kek(kek, kek_id)
        with_ = env.UnwrapWith(kek=kek)
    else:
        pk, sk = hpke.hpke_derive_key_pair(suite.kem, rb(64))
        if psk:
            psk_v, psk_id = rb(32), b"psk " + name.encode()
        to = env.WrapTo.recipient(pk, suite, psk_v or None, psk_id or None, kek_id)
        with_ = env.UnwrapWith(sk=sk, psk=psk_v or None, psk_id=psk_id or None)
    drawn = []

    def hook(n):
        b = rb(n)
        drawn.append(b)
        return b

    set_randombytes_hook(hook)
    try:
        container = env.wrap(to, key, key_alg, key_form, key_id)
    finally:
        set_randombytes_hook(None)
    back, info = env.unwrap(with_, container)
    assert back == key and info.key_id == key_id and info.kek_id == kek_id
    s = suite or env.Suite(0, 0, 0)
    rec(Kind="wrap", Name=name, Method=method, Kem="%04x" % s.kem, Kdf="%04x" % s.kdf, Aead="%04x" % s.aead,
        KeyAlg="%04x" % int(key_alg), KeyForm=key_form, KeyId=key_id, KekId=kek_id, Kek=kek, Pk=pk, Sk=sk,
        Psk=psk_v, PskId=psk_id, Key=key, Rng=b"".join(drawn), Container=container)
    WRAPS[name] = (container, with_, info)
    return container


def negative(name, base, container, expect):
    try:
        env.unwrap(WRAPS[base][1], container)
    except keys.KeysError as e:
        assert e.code == expect, (name, e.code, expect)
    else:
        raise AssertionError(name + ": accepted")
    rec(Kind="negative", Name=name, Base=base, Expect=expect, Container=container)


def main():
    A = keys.Alg
    p8_mlkem = kat_der("rfc9935/mlkem_768_seed.pem")
    p8_mldsa = kat_der("rfc9881/mldsa_65_both.pem")
    p8_slh = kat_der("rfc9909/slhdsa_sha2_128s_priv.pem")
    raw_hqc = keys.raw_encode(A.HQC_1, True, rb(32))
    K, B, P = env.METHOD_KWP, env.METHOD_HPKE_BASE, env.METHOD_HPKE_PSK
    D, M, P384, X = env.SUITE_DEFAULT, env.SUITE_MLKEM1024, env.SUITE_CLASSICAL_P384, env.SUITE_CLASSICAL_X25519

    wrap_vector("kwp-opaque-32", K, None, rb(32), key_id=b"data-key-0001", kek_id=b"kek-2026")
    wrap_vector("kwp-opaque-1", K, None, rb(1))
    wrap_vector("kwp-opaque-33", K, None, rb(33), key_id=b"k")
    wrap_vector("kwp-opaque-32-other-id", K, None, rb(32), key_id=b"data-key-0002", kek_id=b"kek-2026")
    wrap_vector("kwp-pkcs8-mlkem768", K, None, p8_mlkem, A.MLKEM_768, env.FORM_PKCS8, b"mlkem-key", b"kek-2026")
    wrap_vector("kwp-pkcs8-mldsa65", K, None, p8_mldsa, A.MLDSA_65, env.FORM_PKCS8, b"signing-key")
    wrap_vector("kwp-raw-hqc1", K, None, raw_hqc, A.HQC_1, env.FORM_RAW, b"hqc")
    wrap_vector("hpke-default-opaque-32", B, D, rb(32), key_id=b"ab", kek_id=b"cd")
    wrap_vector("hpke-default-pkcs8-mlkem768", B, D, p8_mlkem, A.MLKEM_768, env.FORM_PKCS8, b"mlkem-key", b"recipient-1")
    wrap_vector("hpke-default-psk-opaque-64", P, D, rb(64), key_id=b"psk-bound", kek_id=b"recipient-1", psk=True)
    wrap_vector("hpke-mlkem1024-opaque-32", B, M, rb(32), key_id=b"top", kek_id=b"recipient-2")
    wrap_vector("hpke-mlkem1024-pkcs8-slhdsa", B, M, p8_slh, A.SLHDSA_SHA2_128S, env.FORM_PKCS8, b"slh")
    wrap_vector("hpke-p384-opaque-32", B, P384, rb(32), key_id=b"classical")
    wrap_vector("hpke-p384-psk-raw-hqc1", P, P384, raw_hqc, A.HQC_1, env.FORM_RAW, b"hqc", b"r", psk=True)
    wrap_vector("hpke-x25519-opaque-16", B, X, rb(16))
    wrap_vector("hpke-mlkem768-shake256-chacha-opaque-32", B, env.Suite(0x0041, 0x0011, 0x0003), rb(32), key_id=b"one-stage")
    wrap_vector("hpke-p256-sha256-aes128-opaque-32", B, env.Suite(0x0010, 0x0001, 0x0001), rb(32))

    def mut(c, off, val=None, xor=None):
        b = bytearray(c)
        b[off] = val if val is not None else b[off] ^ xor
        return bytes(b)

    # ---- negative vectors: downgrade, substitution, truncation ----
    c, _, i = WRAPS["hpke-default-opaque-32"]
    hl = len(i.header)
    negative("hpke-version-2", "hpke-default-opaque-32", mut(c, 4, 2), "unsupported")
    negative("hpke-magic", "hpke-default-opaque-32", mut(c, 0, xor=1), "format")
    negative("hpke-reserved-nonzero", "hpke-default-opaque-32", mut(c, 15, 1), "format")
    negative("hpke-method-to-kwp", "hpke-default-opaque-32", mut(c, 5, 1), "format")
    negative("hpke-method-base-to-psk", "hpke-default-opaque-32", mut(c, 5, 3), "auth")
    negative("hpke-kdf-sha384-to-sha256", "hpke-default-opaque-32", mut(c, 9, 1), "auth")
    negative("hpke-kdf-sha384-to-sha512", "hpke-default-opaque-32", mut(c, 9, 3), "auth")
    negative("hpke-aead-aes256-to-chacha", "hpke-default-opaque-32", mut(c, 11, 3), "auth")
    negative("hpke-aead-aes256-to-aes128", "hpke-default-opaque-32", mut(c, 11, 1), "auth")
    negative("hpke-aead-export-only", "hpke-default-opaque-32", mut(mut(c, 10, 0xFF), 11, 0xFF), "unsupported")
    negative("hpke-kem-unknown", "hpke-default-opaque-32", mut(c, 7, 0x7B), "unsupported")
    negative("hpke-kem-xwing-to-mlkem768", "hpke-default-opaque-32", mut(mut(c, 6, 0x00), 7, 0x41), "format")
    negative("hpke-key-alg-set-for-opaque", "hpke-default-opaque-32", mut(c, 13, 1), "format")
    negative("hpke-form-opaque-to-raw-with-alg", "hpke-default-opaque-32", mut(mut(mut(c, 12, 0x10), 13, 1), 14, 2), "auth")
    negative("hpke-key-id-bit", "hpke-default-opaque-32", mut(c, 24, xor=1), "auth")
    negative("hpke-kek-id-bit", "hpke-default-opaque-32", mut(c, 26, xor=0x80), "auth")
    negative("hpke-id-boundary-moved", "hpke-default-opaque-32", mut(mut(c, 16, 3), 17, 1), "auth")
    negative("hpke-id-boundary-moved-2", "hpke-default-opaque-32", mut(mut(c, 16, 0), 17, 4), "auth")
    negative("hpke-enc-bit", "hpke-default-opaque-32", mut(c, hl + 5, xor=1), "auth")
    negative("hpke-enc-last-bit", "hpke-default-opaque-32", mut(c, hl + len(i.enc) - 1, xor=0x40), "auth")
    negative("hpke-ct-first-bit", "hpke-default-opaque-32", mut(c, hl + len(i.enc), xor=1), "auth")
    negative("hpke-tag-last-bit", "hpke-default-opaque-32", mut(c, len(c) - 1, xor=1), "auth")
    negative("hpke-truncated-1", "hpke-default-opaque-32", c[:-1], "format")
    negative("hpke-truncated-header", "hpke-default-opaque-32", c[:23], "format")
    negative("hpke-truncated-to-header", "hpke-default-opaque-32", c[:hl], "format")
    negative("hpke-extended-1", "hpke-default-opaque-32", c + b"\x00", "format")
    negative("hpke-ct-len-minus-1", "hpke-default-opaque-32", mut(c, 23, c[23] - 1), "format")
    negative("hpke-ct-len-consistent-truncation", "hpke-default-opaque-32", mut(c, 23, c[23] - 1)[:-1], "auth")
    negative("hpke-enc-len-plus-1", "hpke-default-opaque-32", mut(c, 19, (c[19] + 1) & 0xFF), "format")
    negative("hpke-empty", "hpke-default-opaque-32", b"", "format")
    # a container made for somebody else / another key under the same header sizes
    c2 = WRAPS["hpke-mlkem1024-opaque-32"][0]
    negative("hpke-other-recipient-container", "hpke-default-opaque-32", c2, "auth")
    # PSK container read without the PSK and the other way round is covered in the tests;
    # here: a PSK container relabelled as Base
    cp, _, ip = WRAPS["hpke-default-psk-opaque-64"]
    negative("hpke-psk-relabelled-base", "hpke-default-psk-opaque-64", mut(cp, 5, 2), "auth")
    negative("hpke-psk-tag-bit", "hpke-default-psk-opaque-64", mut(cp, len(cp) - 1, xor=2), "auth")
    # PKCS#8 payload relabelled as another algorithm (ML-KEM-768 -> ML-KEM-1024)
    cq = WRAPS["hpke-default-pkcs8-mlkem768"][0]
    negative("hpke-pkcs8-alg-768-to-1024", "hpke-default-pkcs8-mlkem768", mut(cq, 13, 3), "auth")
    negative("hpke-pkcs8-form-to-raw", "hpke-default-pkcs8-mlkem768", mut(cq, 14, 2), "auth")

    k, _, ik = WRAPS["kwp-opaque-32"]
    kh = len(ik.header)
    negative("kwp-version-0", "kwp-opaque-32", mut(k, 4, 0), "unsupported")
    negative("kwp-key-id-bit", "kwp-opaque-32", mut(k, 24, xor=1), "auth")
    negative("kwp-kek-id-bit", "kwp-opaque-32", mut(k, kh - 1, xor=1), "auth")
    negative("kwp-id-boundary-moved", "kwp-opaque-32", mut(mut(k, 16, k[16] + 1), 17, k[17] - 1), "auth")
    negative("kwp-suite-field-nonzero", "kwp-opaque-32", mut(k, 11, 2), "format")
    negative("kwp-method-to-hpke", "kwp-opaque-32", mut(k, 5, 2), "unsupported")
    negative("kwp-form-opaque-to-raw-with-alg", "kwp-opaque-32", mut(mut(mut(k, 12, 0x10), 13, 1), 14, 2), "auth")
    negative("kwp-ct-first-bit", "kwp-opaque-32", mut(k, kh, xor=1), "auth")
    negative("kwp-ct-last-bit", "kwp-opaque-32", mut(k, len(k) - 1, xor=1), "auth")
    negative("kwp-truncated-8", "kwp-opaque-32", k[:-8], "format")
    negative("kwp-ct-len-consistent-truncation", "kwp-opaque-32", mut(k, 23, k[23] - 8)[:-8], "auth")
    negative("kwp-ct-len-not-multiple-of-8", "kwp-opaque-32", mut(k, 23, k[23] + 1) + b"\x00", "format")
    negative("kwp-extended-8", "kwp-opaque-32", k + bytes(8), "format")
    negative("kwp-enc-len-nonzero", "kwp-opaque-32", mut(k, 19, 1) + b"\x00", "format")
    # substitution: the header of one container with the ciphertext of another (same KEK would
    # be needed for a real attack; with it, the binding hash catches the swap)
    k2, _, ik2 = WRAPS["kwp-opaque-32-other-id"]
    assert len(ik2.header) == kh and len(k2) == len(k)
    negative("kwp-ciphertext-of-other-container", "kwp-opaque-32", k[:kh] + k2[kh:], "auth")
    negative("kwp-other-kek-container", "kwp-opaque-32", k2, "auth")
    kq = WRAPS["kwp-pkcs8-mlkem768"][0]
    negative("kwp-pkcs8-alg-768-to-512", "kwp-pkcs8-mlkem768", mut(kq, 13, 1), "auth")

    # ---- key hierarchy ----
    master = rb(32)
    for name, h, m, purpose, key_id, epoch, outlen in (
            ("derive-default", 3, master, b"aead-key", b"tenant-17", 0, 32),
            ("derive-epoch-1", 3, master, b"aead-key", b"tenant-17", 1, 32),
            ("derive-other-id", 3, master, b"aead-key", b"tenant-18", 0, 32),
            ("derive-other-purpose", 3, master, b"mac-key", b"tenant-17", 0, 32),
            ("derive-outlen-64", 3, master, b"aead-key", b"tenant-17", 0, 64),
            ("derive-no-id", 3, master, b"kek", b"", 0, 32),
            ("derive-sha256", 2, master, b"aead-key", b"tenant-17", 0, 32),
            ("derive-sha512-max-epoch", 4, rb(64), b"x", bytes(range(255)), (1 << 64) - 1, 200),
            ("derive-long-purpose-1-byte", 3, rb(48), b"p" * 255, b"", 0x0102030405060708, 1),
            ("derive-boundary-a", 3, master, b"ab", b"c", 0, 32),
            ("derive-boundary-b", 3, master, b"a", b"bc", 0, 32)):
        rec(Kind="derive", Name=name, Hash=h, Master=m, Purpose=purpose, KeyId=key_id, Epoch=epoch, OutLen=outlen,
            Info=hierarchy.derive_info(purpose, key_id, epoch, outlen),
            Out=hierarchy.derive(m, purpose, key_id, epoch, outlen, h))

    dst = os.path.join(ROOT, "tests", "kat", "keys", "envelope")
    os.makedirs(dst, exist_ok=True)
    head = ("# SELF-GENERATED by src/keys/tools/gen_envelope_vectors.py with the Python port of libnewciphers\n"
            "# (fixed seed). Cross-language agreement vectors of the wrapped-key container (format\n"
            "# version 1) and of the key hierarchy. No independent implementation reads this format.\n"
            "# The HPKE suites with ML-KEM or a hybrid KEM follow Internet-Drafts (PROVISIONAL).\n\n")
    with open(os.path.join(dst, "vectors.txt"), "w", encoding="ascii", newline="\n") as f:
        f.write(head + "\n\n".join(OUT) + "\n")
    print("%d records" % len(OUT))


if __name__ == "__main__":
    main()
