#!/usr/bin/env python3
"""Write the SELF-MADE vectors of tests/kat/keys/: malformed DER / PEM (negative/) and unusual
but valid PEM layouts (variant/).

Usage:  python make_negative_vectors.py <tests/kat/keys>

These files come from no standard. Each is a mutation of an RFC example key that is already
in tests/kat/keys/ (RFC 9935 ML-KEM-512 seed key and public key, RFC 9909 SLH-DSA key, RFC 8410
Ed25519 key); the manifest negative.txt says what was changed and which error is expected.
The script has its own few lines of DER and base64 handling and uses nothing of the library.
"""
import base64
import os
import sys

OUT = []  # manifest lines


def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    l = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(l)]) + l + content


def pem(label, der, width=64, eol="\n"):
    b = base64.b64encode(der).decode()
    lines = [b[i:i + width] for i in range(0, len(b), width)] if width else [b]
    return "-----BEGIN %s-----%s%s%s-----END %s-----%s" % (label, eol, eol.join(lines), eol, label, eol)


def inside(base, *parts):
    """Path of base/parts... with links and '..' resolved; stops if it is not inside base.
    Every file this script reads or writes is named through this function, so that no name
    (from the command line, a directory listing or a vector file) can lead out of the
    directories given on the command line."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise SystemExit("refusing to use %r: it is outside %r" % (path, base))
    return path


def read_der(root, name):
    with open(inside(root, name), encoding="ascii") as f:
        lines = f.read().split("\n")
    body = "".join(l.strip() for l in lines if not l.startswith("-----"))
    return base64.b64decode(body, validate=True)


def main():
    root = sys.argv[1]

    def emit(name, text, kind, alg, form, expect, note, sub="negative"):
        path = inside(root, sub, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:  # binary: some files hold octets outside ASCII on purpose
            f.write(text.encode("latin-1"))
        OUT.append("%s/%s %s %s %s %s - # %s" % (sub, name, kind, alg, form, expect, note))

    def neg_priv(name, der, expect, note, alg="-", form="-"):
        emit(name, pem("PRIVATE KEY", der), "priv", alg, form, expect, note)

    def neg_pub(name, der, expect, note):
        emit(name, pem("PUBLIC KEY", der), "pub", "-", "-", expect, note)

    seed_der = read_der(root, "rfc9935/mlkem_512_seed.pem")
    pub_der = read_der(root, "rfc9935/mlkem_512_pub.pem")
    slh_priv = read_der(root, "rfc9909/slhdsa_sha2_128s_priv.pem")
    slh_pub = read_der(root, "rfc9909/slhdsa_sha2_128s_pub.pem")
    ed_priv = read_der(root, "rfc8410/ed25519_priv.pem")

    # pieces of the ML-KEM-512 seed key: 30 54 | 02 01 00 | 30 0b 06 09 <oid> | 04 42 80 40 <seed>
    assert seed_der[:2] == b"\x30\x54" and len(seed_der) == 86
    ver, algid, priv = seed_der[2:5], seed_der[5:18], seed_der[18:]
    oid = algid[2:]  # the complete element 06 09 <9 octets>
    seed = priv[4:]
    assert ver == b"\x02\x01\x00" and algid[:4] == b"\x30\x0b\x06\x09" and priv[:4] == b"\x04\x42\x80\x40"
    assert len(seed) == 64
    mlkem_pk = pub_der[-800:]
    SEQ, INT, BITS, OCT, NULL, OID = 0x30, 0x02, 0x03, 0x04, 0x05, 0x06

    def p8(version=ver, alg=algid, inner=priv[2:], extra=b""):
        return tlv(SEQ, version + alg + tlv(OCT, inner) + extra)

    # sanity: the builder reproduces the RFC key
    assert p8() == seed_der

    # ---- malformed DER, private keys ----
    neg_priv("der_trailing_byte.pem", seed_der + b"\x00", "format", "one octet after the outer SEQUENCE")
    neg_priv("der_trailing_in_seq.pem", tlv(SEQ, seed_der[2:] + b"\x05\x00"), "format",
             "an extra NULL element at the end of OneAsymmetricKey")
    neg_priv("der_truncated.pem", seed_der[:-1], "format", "last octet removed (length runs past the end)")
    neg_priv("der_outer_len_short.pem", b"\x30\x53" + seed_der[2:], "format", "outer length one too small")
    neg_priv("der_len_not_minimal.pem", b"\x30\x81\x54" + seed_der[2:], "format",
             "outer length in long form (81 54) although it fits the short form")
    neg_priv("der_len_leading_zero.pem", b"\x30\x82\x00\x54" + seed_der[2:], "format",
             "outer length with a leading zero octet (82 00 54)")
    neg_priv("der_indefinite.pem", b"\x30\x80" + seed_der[2:] + b"\x00\x00", "format",
             "indefinite length (BER) on the outer SEQUENCE")
    neg_priv("der_len_5_octets.pem", b"\x30\x85\x00\x00\x00\x00\x54" + seed_der[2:], "format",
             "length of length = 5")
    neg_priv("der_multi_octet_tag.pem", b"\x1f\x30\x54" + seed_der[2:], "format", "multi-octet tag")
    neg_priv("der_empty_input_seq.pem", b"\x30\x00", "format", "empty SEQUENCE")
    neg_priv("p8_version_2.pem", p8(version=b"\x02\x01\x02"), "format", "version 2")
    neg_priv("p8_version_not_minimal.pem", p8(version=b"\x02\x02\x00\x00"), "format",
             "version encoded as 02 02 00 00")
    neg_priv("p8_version_negative.pem", p8(version=b"\x02\x01\xff"), "format", "version -1")
    neg_priv("p8_version_empty.pem", p8(version=b"\x02\x00"), "format", "INTEGER without content")
    neg_priv("p8_version_wrong_type.pem", p8(version=b"\x04\x01\x00"), "format", "version is an OCTET STRING")
    neg_priv("p8_params_null.pem", p8(alg=tlv(SEQ, oid + b"\x05\x00")), "format",
             "AlgorithmIdentifier with NULL parameters (RFC 9935: MUST be absent)")
    neg_priv("p8_params_two.pem", p8(alg=tlv(SEQ, oid + b"\x05\x00\x05\x00")), "format",
             "two elements after the OID in AlgorithmIdentifier")
    neg_priv("p8_oid_unknown.pem", p8(alg=tlv(SEQ, oid[:-1] + b"\x09")), "unsupported",
             "OID 2.16.840.1.101.3.4.4.9 (not assigned to an algorithm of this library)")
    neg_priv("p8_oid_not_minimal.pem", p8(alg=tlv(SEQ, tlv(OID, b"\x80" + oid[2:]))), "format",
             "OID whose first subidentifier starts with 0x80")
    neg_priv("p8_oid_incomplete.pem", p8(alg=tlv(SEQ, tlv(OID, oid[2:-1] + b"\x81"))), "format",
             "OID whose last octet has the continuation bit set")
    neg_priv("p8_oid_empty.pem", p8(alg=tlv(SEQ, tlv(OID, b""))), "format", "empty OID")
    neg_priv("p8_alg_not_sequence.pem", p8(alg=oid), "format", "privateKeyAlgorithm is a bare OID")
    neg_priv("p8_private_is_bitstring.pem", tlv(SEQ, ver + algid + tlv(BITS, b"\x00" + priv[2:])), "format",
             "privateKey is a BIT STRING")
    neg_priv("p8_unknown_field.pem", p8(extra=tlv(0x82, b"\x00")), "format", "unknown context tag [2] after privateKey")
    neg_priv("p8_v1_with_public.pem", p8(extra=tlv(0x81, b"\x00" + mlkem_pk)), "format",
             "publicKey present but version 0 (RFC 5958: v2 required)")
    neg_priv("p8_v2_without_public.pem", p8(version=b"\x02\x01\x01"), "format",
             "version 1 but no publicKey")
    neg_priv("p8_public_unused_bits.pem", p8(version=b"\x02\x01\x01", extra=tlv(0x81, b"\x01" + mlkem_pk[:-1] + b"\x00")),
             "format", "publicKey BIT STRING with 1 unused bit")
    neg_priv("p8_public_short.pem", p8(version=b"\x02\x01\x01", extra=tlv(0x81, b"\x00" + mlkem_pk[:-1])),
             "length", "publicKey one octet short")
    neg_priv("p8_public_explicit.pem", p8(version=b"\x02\x01\x01", extra=tlv(0xa1, tlv(BITS, b"\x00" + mlkem_pk))),
             "format", "publicKey with an EXPLICIT tag (A1 { BIT STRING })")
    neg_priv("p8_public_then_attributes.pem",
             p8(version=b"\x02\x01\x01", extra=tlv(0x81, b"\x00" + mlkem_pk) + tlv(0xa0, b"")), "format",
             "attributes after publicKey (wrong order)")
    neg_priv("p8_attributes_bad_der.pem", p8(extra=tlv(0xa0, b"\x30\x05\x02\x01")), "format",
             "attributes whose content is not well-formed DER")
    deep = b""
    for _ in range(40):
        deep = tlv(SEQ, deep)
    neg_priv("p8_attributes_deep.pem", p8(extra=tlv(0xa0, deep)), "format",
             "attributes nested 40 levels deep (bound: 16)")
    # ---- private-key CHOICE of RFC 9935 ----
    neg_priv("mlkem_seed_63.pem", p8(inner=tlv(0x80, seed[:-1])), "length", "seed [0] with 63 octets")
    neg_priv("mlkem_seed_65.pem", p8(inner=tlv(0x80, seed + b"\x00")), "length", "seed [0] with 65 octets")
    neg_priv("mlkem_seed_as_octet_string.pem", p8(inner=tlv(OCT, seed)), "length",
             "64 octets tagged OCTET STRING: that is the expandedKey alternative, which needs 1632")
    neg_priv("mlkem_seed_constructed_tag.pem", p8(inner=tlv(0xa0, seed)), "format", "seed tagged A0 (constructed [0])")
    neg_priv("mlkem_choice_tag_1.pem", p8(inner=tlv(0x81, seed)), "format", "context tag [1] instead of [0]")
    neg_priv("mlkem_choice_trailing.pem", p8(inner=tlv(0x80, seed) + b"\x05\x00"), "format",
             "second element after the CHOICE inside privateKey")
    neg_priv("mlkem_choice_empty.pem", p8(inner=b""), "format", "empty privateKey OCTET STRING")
    neg_priv("mlkem_bare_seed.pem", p8(inner=b"\x00" * 64), "format", "privateKey is 64 zero octets without any tag")
    exp = bytes(1632)
    neg_priv("mlkem_both_swapped.pem", p8(inner=tlv(SEQ, tlv(OCT, exp) + tlv(OCT, seed))), "length",
             "both: expandedKey and seed in the wrong order")
    neg_priv("mlkem_both_three.pem", p8(inner=tlv(SEQ, tlv(OCT, seed) + tlv(OCT, exp) + tlv(OCT, b""))), "format",
             "both: a third element")
    neg_priv("mlkem_both_seed_only.pem", p8(inner=tlv(SEQ, tlv(OCT, seed))), "format", "both: expandedKey missing")
    neg_priv("mlkem_both_tagged_seed.pem", p8(inner=tlv(SEQ, tlv(0x80, seed) + tlv(OCT, exp))), "format",
             "both: seed carries the [0] tag (inside 'both' it is a plain OCTET STRING)")
    neg_priv("mlkem_expanded_short.pem", p8(inner=tlv(OCT, exp[:-1])), "length", "expandedKey with 1631 octets")
    # ---- SLH-DSA (RFC 9909) and X25519 (RFC 8410) ----
    neg_priv("slhdsa_key_short.pem", tlv(SEQ, slh_priv[2:18] + tlv(OCT, slh_priv[20:-1])), "length",
             "SLH-DSA-SHA2-128s private key with 63 octets")
    neg_priv("slhdsa_key_wrapped.pem", tlv(SEQ, slh_priv[2:18] + tlv(OCT, tlv(OCT, slh_priv[20:]))), "length",
             "SLH-DSA private key wrapped in a second OCTET STRING (RFC 9909: no wrapping)")
    x_alg = bytes.fromhex("300506032b656e")
    raw32 = ed_priv[-32:]
    neg_priv("x25519_key_unwrapped.pem", tlv(SEQ, ver + x_alg + tlv(OCT, raw32)), "format",
             "X25519 private key without the inner CurvePrivateKey OCTET STRING")
    neg_priv("x25519_key_31.pem", tlv(SEQ, ver + x_alg + tlv(OCT, tlv(OCT, raw32[:-1]))), "length",
             "X25519 CurvePrivateKey with 31 octets")
    neg_priv("x25519_params_null.pem", tlv(SEQ, ver + tlv(SEQ, bytes.fromhex("06032b656e0500")) + tlv(OCT, tlv(OCT, raw32))),
             "format", "X25519 with NULL parameters (RFC 8410: MUST be absent)")

    # ---- malformed SubjectPublicKeyInfo ----
    assert pub_der[:4] == b"\x30\x82\x03\x32" and pub_der[17:22] == b"\x03\x82\x03\x21\x00"
    neg_pub("spki_trailing_byte.pem", pub_der + b"\x00", "format", "one octet after the SEQUENCE")
    neg_pub("spki_truncated.pem", pub_der[:-1], "format", "last octet removed")
    neg_pub("spki_key_short.pem", tlv(SEQ, algid + tlv(BITS, b"\x00" + mlkem_pk[:-1])), "length",
            "ML-KEM-512 public key with 799 octets")
    neg_pub("spki_unused_bits.pem", tlv(SEQ, algid + tlv(BITS, b"\x04" + mlkem_pk[:-1] + b"\x00")), "format",
            "BIT STRING with 4 unused bits")
    neg_pub("spki_unused_bits_8.pem", tlv(SEQ, algid + tlv(BITS, b"\x08" + mlkem_pk)), "format",
            "BIT STRING with unused-bits octet 8")
    neg_pub("spki_bits_empty.pem", tlv(SEQ, algid + tlv(BITS, b"")), "format", "BIT STRING without content")
    neg_pub("spki_octet_string.pem", tlv(SEQ, algid + tlv(OCT, mlkem_pk)), "format",
            "public key in an OCTET STRING (the early-draft mistake RFC 8410 appendix A mentions)")
    neg_pub("spki_params_null.pem", tlv(SEQ, tlv(SEQ, oid + b"\x05\x00") + tlv(BITS, b"\x00" + mlkem_pk)), "format",
            "NULL parameters")
    neg_pub("spki_extra_field.pem", tlv(SEQ, algid + tlv(BITS, b"\x00" + mlkem_pk) + b"\x05\x00"), "format",
            "third element in SubjectPublicKeyInfo")
    neg_pub("spki_oid_unknown.pem", tlv(SEQ, tlv(SEQ, oid[:-1] + b"\x09") + tlv(BITS, b"\x00" + mlkem_pk)),
            "unsupported", "unknown OID")
    neg_pub("spki_is_private_key.pem", seed_der, "format", "a PKCS#8 structure under the PUBLIC KEY label")
    neg_pub("spki_slhdsa_key_long.pem", tlv(SEQ, slh_pub[2:15] + tlv(BITS, b"\x00" + slh_pub[-32:] + b"\x00")), "length",
            "SLH-DSA-SHA2-128s public key with 33 octets")

    # ---- malformed PEM (the DER inside is the valid RFC 9935 seed key) ----
    good = pem("PRIVATE KEY", seed_der)
    lines = good.split("\n")  # BEGIN, 2 base64 lines, END, ""
    assert len(lines) == 5 and lines[2].endswith("=")

    def neg_pem(name, text, note, kind="priv"):
        emit(name, text, kind, "-", "-", "pem", note)

    neg_pem("pem_wrong_label.pem", good.replace("PRIVATE KEY", "RSA PRIVATE KEY"), "label RSA PRIVATE KEY")
    neg_pem("pem_public_label.pem", good.replace("PRIVATE KEY", "PUBLIC KEY"),
            "label PUBLIC KEY where PRIVATE KEY is expected")
    neg_pem("pem_label_mismatch.pem", good.replace("END PRIVATE", "END PUBLIC"), "BEGIN and END labels differ")
    neg_pem("pem_four_dashes.pem", good.replace("-----BEGIN", "----BEGIN"), "BEGIN line with four dashes")
    neg_pem("pem_end_six_dashes.pem", good.rstrip("\n") + "-\n", "END line with six trailing dashes")
    neg_pem("pem_no_end.pem", "\n".join(lines[:3]) + "\n", "END line missing")
    neg_pem("pem_no_begin.pem", "\n".join(lines[1:]), "BEGIN line missing")
    neg_pem("pem_empty_body.pem", lines[0] + "\n" + lines[3] + "\n", "no base64 content")
    neg_pem("pem_bad_char.pem", good.replace(lines[1], lines[1][:10] + "*" + lines[1][11:]), "'*' in the base64 text")
    neg_pem("pem_urlsafe_char.pem", good.replace(lines[1], lines[1][:10] + "_" + lines[1][11:]),
            "'_' (URL-safe alphabet) in the base64 text")
    neg_pem("pem_high_bit_char.pem", good.replace(lines[1], lines[1][:10] + "\xc1" + lines[1][11:]),
            "octet 0xC1 in the base64 text")
    neg_pem("pem_no_padding.pem", good.replace(lines[2], lines[2][:-1]), "padding '=' removed")
    neg_pem("pem_extra_padding.pem", good.replace(lines[2], lines[2] + "="), "one '=' too many")
    neg_pem("pem_three_padding.pem", good.replace(lines[2], lines[2][:-2] + "==="), "three '='")
    neg_pem("pem_padding_inside.pem", good.replace(lines[1], lines[1][:20] + "=" + lines[1][21:]), "'=' in the middle")
    neg_pem("pem_data_after_padding.pem", good.replace(lines[2], lines[2] + "AAAA"), "base64 characters after '='")
    last = lines[2]
    assert last[-2] == "8"  # '8' = 111100: flip one of the two unused bits -> '9' = 111101
    neg_pem("pem_noncanonical_bits.pem", good.replace(last, last[:-2] + "9="),
            "unused bits of the last base64 group not zero")
    neg_pem("pem_text_before.pem", "Private key of the example\n" + good, "explanatory text before the BEGIN line")
    neg_pem("pem_text_after.pem", good + "end of key\n", "text after the END line")
    neg_pem("pem_two_blocks.pem", good + good, "two PEM blocks")
    neg_pem("pem_header.pem", lines[0] + "\nProc-Type: 4,ENCRYPTED\n\n" + "\n".join(lines[1:]),
            "RFC 1421 header inside the block")
    neg_pem("pem_begin_no_eol.pem", lines[0] + lines[1] + "\n" + "\n".join(lines[2:]),
            "no line end after the BEGIN line")
    neg_pem("pem_nul_inside.pem", good.replace(lines[1], lines[1][:10] + "\x00" + lines[1][11:]), "NUL octet in the base64 text")
    neg_pem("pem_empty_file.pem", "", "empty file")
    neg_pem("pem_only_begin.pem", lines[0] + "\n", "only the BEGIN line")
    neg_pem("pem_lowercase_begin.pem", good.replace("BEGIN", "begin"), "lower-case boundary")

    # ---- valid PEM in unusual layouts (must be accepted) ----
    def var(name, text, note):
        emit(name, text, "priv", "mlkem_512", "seed", "ok", note, sub="variant")

    var("pem_crlf.pem", pem("PRIVATE KEY", seed_der, eol="\r\n"), "CRLF line ends")
    var("pem_cr.pem", pem("PRIVATE KEY", seed_der, eol="\r"), "CR line ends")
    var("pem_one_line.pem", pem("PRIVATE KEY", seed_der, width=0), "base64 on one line")
    var("pem_width_76.pem", pem("PRIVATE KEY", seed_der, width=76), "76-character lines")
    var("pem_width_1.pem", pem("PRIVATE KEY", seed_der, width=1), "one character per line")
    var("pem_trailing_space.pem", "\n".join(l + " \t" for l in lines[:4]) + "\n", "white space at the line ends")
    var("pem_blank_lines.pem", "\n\n  " + lines[0] + "\n\n" + lines[1] + "\n\n" + lines[2] + "\n\n" + lines[3] + "\n\n\n",
        "blank lines and leading white space")
    var("pem_no_final_eol.pem", good.rstrip("\n"), "no line end after the END line")
    var("pem_padding_own_line.pem", good.replace(lines[2], lines[2][:-1] + "\n="),
        "'=' on a line of its own (RFC 7468 figure 1: 'not good, but valid')")

    with open(inside(root, "negative.txt"), "w", encoding="ascii", newline="\n") as f:
        f.write("# file kind alg form expect pair # what was changed\n"
                "# SELF-MADE by src/keys/tools/make_negative_vectors.py (not from a standard)\n"
                + "\n".join(OUT) + "\n")
    print("%d files" % len(OUT))


if __name__ == "__main__":
    main()
