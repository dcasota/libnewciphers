#!/usr/bin/env python3
"""Create interoperability samples between newciphers.hybrid (pure Python port) and OpenSSL for
the TLS 1.3 hybrid groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024.

OpenSSL (3.5 or newer) is called through ctypes on its libcrypto shared library: the command
line tool cannot be used, because OpenSSL has no encoders / decoders for the hybrid keys
("openssl genpkey -algorithm X25519MLKEM768" fails with "No encoders were found").

Usage (from the repository root, any platform):
    python tests/kat/hybrid/tools/gen_openssl_interop.py <path to libcrypto> [records per kind]
The records are written to standard output.

Two kinds of record, both with an expected value that OpenSSL computed:

  kind = openssl_encaps
      keypair_coins   random input of OUR keypair_derand (ML-KEM d || z || ECDH private key)
      client_share    OUR client key share for these coins
      server_share    OpenSSL's EVP_PKEY_encapsulate() against that client share
      ss              OpenSSL's shared secret
      -> checks our key-share layout and our decaps against OpenSSL's server side.

  kind = openssl_decaps
      client_share    OpenSSL's key share (EVP_PKEY_generate, "encoded-pub-key")
      encaps_coins    random input of OUR encaps_derand (ML-KEM m || ECDH private key)
      server_share    OUR server key share for that client share and these coins
      ss              OpenSSL's EVP_PKEY_decapsulate() of OUR server share
      -> checks our encaps (server share layout, shared-secret order) against OpenSSL's
         client side. server_share is our own output; ss is OpenSSL's.

The coins come from os.urandom. This script is a generator of test data, not a test.
"""

import ctypes as C
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "src_python"))
os.environ.setdefault("NEWCIPHERS_BACKEND", "pure")

from newciphers import hybrid  # noqa: E402
from newciphers.common import NcError  # noqa: E402

GROUPS = [
    ("X25519MLKEM768", hybrid.x25519mlkem768),
    ("SecP256r1MLKEM768", hybrid.secp256r1mlkem768),
    ("SecP384r1MLKEM1024", hybrid.secp384r1mlkem1024),
]


class OsslParam(C.Structure):
    _fields_ = [
        ("key", C.c_char_p),
        ("data_type", C.c_uint),
        ("data", C.c_void_p),
        ("data_size", C.c_size_t),
        ("return_size", C.c_size_t),
    ]


OSSL_PARAM_OCTET_STRING = 5
EVP_PKEY_PUBLIC_KEY = 0x86  # OSSL_KEYMGMT_SELECT_ALL_PARAMETERS | OSSL_KEYMGMT_SELECT_PUBLIC_KEY


def load(path):
    lib = C.CDLL(path)
    vp, cp, sz = C.c_void_p, C.c_char_p, C.c_size_t
    psz, pvp = C.POINTER(C.c_size_t), C.POINTER(C.c_void_p)
    sigs = {
        "OpenSSL_version": (cp, [C.c_int]),
        "EVP_PKEY_CTX_new_from_name": (vp, [vp, cp, cp]),
        "EVP_PKEY_CTX_new_from_pkey": (vp, [vp, vp, cp]),
        "EVP_PKEY_CTX_free": (None, [vp]),
        "EVP_PKEY_free": (None, [vp]),
        "EVP_PKEY_keygen_init": (C.c_int, [vp]),
        "EVP_PKEY_generate": (C.c_int, [vp, pvp]),
        "EVP_PKEY_fromdata_init": (C.c_int, [vp]),
        "EVP_PKEY_fromdata": (C.c_int, [vp, pvp, C.c_int, C.POINTER(OsslParam)]),
        "EVP_PKEY_get_octet_string_param": (C.c_int, [vp, cp, C.c_char_p, sz, psz]),
        "EVP_PKEY_encapsulate_init": (C.c_int, [vp, vp]),
        "EVP_PKEY_encapsulate": (C.c_int, [vp, C.c_char_p, psz, C.c_char_p, psz]),
        "EVP_PKEY_decapsulate_init": (C.c_int, [vp, vp]),
        "EVP_PKEY_decapsulate": (C.c_int, [vp, C.c_char_p, psz, C.c_char_p, sz]),
    }
    for name, (res, args) in sigs.items():
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = res, args
    return lib


def ok(cond, what):
    if not cond:
        raise SystemExit("OpenSSL call failed: " + what)


def ossl_keygen(lib, name):
    ctx = lib.EVP_PKEY_CTX_new_from_name(None, name.encode(), None)
    ok(ctx, "EVP_PKEY_CTX_new_from_name " + name)
    ok(lib.EVP_PKEY_keygen_init(ctx) == 1, "keygen_init")
    pkey = C.c_void_p()
    ok(lib.EVP_PKEY_generate(ctx, C.byref(pkey)) == 1, "generate")
    lib.EVP_PKEY_CTX_free(ctx)
    buf = C.create_string_buffer(4096)
    n = C.c_size_t()
    ok(lib.EVP_PKEY_get_octet_string_param(pkey, b"encoded-pub-key", buf, 4096, C.byref(n)) == 1, "get pub")
    return pkey, buf.raw[: n.value]


def ossl_import_public(lib, name, pub):
    ctx = lib.EVP_PKEY_CTX_new_from_name(None, name.encode(), None)
    ok(ctx, "EVP_PKEY_CTX_new_from_name " + name)
    ok(lib.EVP_PKEY_fromdata_init(ctx) == 1, "fromdata_init")
    data = C.create_string_buffer(pub, len(pub))
    params = (OsslParam * 2)()
    params[0] = OsslParam(b"pub", OSSL_PARAM_OCTET_STRING, C.cast(data, C.c_void_p), len(pub), 0)
    params[1] = OsslParam(None, 0, None, 0, 0)
    pkey = C.c_void_p()
    ok(lib.EVP_PKEY_fromdata(ctx, C.byref(pkey), EVP_PKEY_PUBLIC_KEY, params) == 1, "fromdata (public key)")
    lib.EVP_PKEY_CTX_free(ctx)
    return pkey


def ossl_encaps(lib, pkey):
    ctx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
    ok(ctx, "CTX_new_from_pkey")
    ok(lib.EVP_PKEY_encapsulate_init(ctx, None) == 1, "encapsulate_init")
    ct, ss = C.create_string_buffer(4096), C.create_string_buffer(256)
    ctl, ssl = C.c_size_t(4096), C.c_size_t(256)
    ok(lib.EVP_PKEY_encapsulate(ctx, ct, C.byref(ctl), ss, C.byref(ssl)) == 1, "encapsulate")
    lib.EVP_PKEY_CTX_free(ctx)
    return ct.raw[: ctl.value], ss.raw[: ssl.value]


def ossl_decaps(lib, pkey, ct):
    ctx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
    ok(ctx, "CTX_new_from_pkey")
    ok(lib.EVP_PKEY_decapsulate_init(ctx, None) == 1, "decapsulate_init")
    ss = C.create_string_buffer(256)
    ssl = C.c_size_t(256)
    ok(lib.EVP_PKEY_decapsulate(ctx, ss, C.byref(ssl), ct, len(ct)) == 1, "decapsulate")
    lib.EVP_PKEY_CTX_free(ctx)
    return ss.raw[: ssl.value]


def main():
    lib = load(sys.argv[1])
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    version = lib.OpenSSL_version(0).decode()
    out = []
    for name, grp in GROUPS:
        for _ in range(count):
            while True:
                coins = os.urandom(grp.KEYPAIR_SEEDBYTES)
                try:
                    share, sk = grp.keypair_derand(coins)
                    break
                except NcError:  # ECDH scalar outside [1, n-1]: draw again
                    pass
            pkey = ossl_import_public(lib, name, share)
            server_share, ss = ossl_encaps(lib, pkey)
            lib.EVP_PKEY_free(pkey)
            if grp.decaps(server_share, sk) != ss:
                raise SystemExit("%s: our decaps disagrees with OpenSSL's encapsulation" % name)
            out += ["group = " + name, "kind = openssl_encaps", "openssl = " + version,
                    "keypair_coins = " + coins.hex(), "client_share = " + share.hex(),
                    "server_share = " + server_share.hex(), "ss = " + ss.hex(), ""]
        for _ in range(count):
            pkey, share = ossl_keygen(lib, name)
            while True:
                coins = os.urandom(grp.ENCAPS_SEEDBYTES)
                try:
                    server_share, ours = grp.encaps_derand(share, coins)
                    break
                except NcError:
                    pass
            ss = ossl_decaps(lib, pkey, server_share)
            lib.EVP_PKEY_free(pkey)
            if ours != ss:
                raise SystemExit("%s: OpenSSL's decapsulation disagrees with our encaps" % name)
            out += ["group = " + name, "kind = openssl_decaps", "openssl = " + version,
                    "client_share = " + share.hex(), "encaps_coins = " + coins.hex(),
                    "server_share = " + server_share.hex(), "ss = " + ss.hex(), ""]
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
