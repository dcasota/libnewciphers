#!/usr/bin/env python3
"""nc_keytool: inspect, wrap, unwrap and re-wrap key files with the wrapped-key container of
libnewciphers (``newciphers.keys.envelope``), and derive subkeys (``newciphers.keys.hierarchy``).

Python standard library + the ``newciphers`` package; no other program is started. The pure
backend works (``NEWCIPHERS_BACKEND=pure``).

    nc_keytool.py inspect  CONTAINER
    nc_keytool.py wrap     --in KEYFILE --out CONTAINER (--kek FILE | --recipient FILE [--psk FILE --psk-id TEXT])
                           [--suite NAME] [--form opaque|pkcs8|raw] [--alg NAME] [--key-id TEXT] [--kek-id TEXT] [--pem]
    nc_keytool.py unwrap   --in CONTAINER --out KEYFILE (--kek FILE | --private FILE [--psk FILE --psk-id TEXT])
    nc_keytool.py rewrap   --in CONTAINER --out CONTAINER (--kek FILE | --private FILE [--psk ...])
                           (--to-kek FILE | --to-recipient FILE [--to-psk FILE --to-psk-id TEXT]) [--to-suite NAME]
                           [--to-kek-id TEXT] [--pem]
    nc_keytool.py derive   --master FILE --purpose TEXT [--key-id TEXT] [--epoch N] [--len N] [--hash sha256|sha384|sha512] --out FILE

Files. A KEK, PSK, master key, HPKE public key and HPKE private key are files with the raw
octets (HPKE formats of ``newciphers.hpke``: for ML-KEM the private key is the 64-byte seed).
A container is read as binary or as PEM (``-----BEGIN NEWCIPHERS WRAPPED KEY-----``).
``--form pkcs8`` takes a PKCS#8 private key as DER or as PEM (``PRIVATE KEY``).

Suites (``--suite`` / ``--to-suite``, for ``--recipient`` / ``--to-recipient``):
    default          the strongest suite of ``newciphers.keys.envelope``; at present mlkem1024-p384.
                     "default" may name another suite in a later revision: name the suite in
                     anything that is stored or scripted.
    mlkem1024-p384   MLKEM1024-P384 (0x0051) + HKDF-SHA384 + AES-256-GCM   hybrid, PROVISIONAL
    xwing            MLKEM768-X25519 (X-Wing, 0x647a) + HKDF-SHA384 + AES-256-GCM   hybrid,
                     PROVISIONAL; the default of earlier revisions. It is a suite of its own, not
                     a synonym of "default": a recipient key made for X-Wing needs ``--suite xwing``.
    mlkem1024        ML-KEM-1024 (0x0042) + HKDF-SHA384 + AES-256-GCM   post-quantum only, PROVISIONAL
    p384, x25519     RFC 9180, final standards, NOT post-quantum
    KEM,KDF,AEAD     three hexadecimal identifiers, for example 0051,0002,0002
Unwrapping needs no suite: the container records it. For keys that must stay secret for a long
time, ``--kek`` (AES-256-KWP) is the only method here that is a final standard and quantum-safe.

Every path must lie inside the working directory (or the directory given with ``--base-dir``);
output files are created with mode 0600 where the system supports it and are never overwritten
unless ``--force`` is given. With ``--force`` an existing file is truncated; a file that receives
a secret (``unwrap``, ``derive``) is then set to mode 0600 before anything is written to it,
whatever mode it had. On Windows the mode has no effect: the file gets the access control list
its directory hands down. ``inspect`` needs no key and prints no secret; nothing it prints is
authenticated. The post-quantum and hybrid HPKE suites are PROVISIONAL (Internet-Drafts).

This tool runs the pure-Python or the native backend of ``newciphers`` in an ordinary process:
keys pass through process memory and through files. It is a convenience for tests, migrations
and inspection, not a key-management system.
"""
import argparse
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(_HERE, "..", "..", "src_python")))

from newciphers import keys  # noqa: E402
from newciphers.common import NcError  # noqa: E402
from newciphers.keys import envelope as env  # noqa: E402
from newciphers.keys import hierarchy, pem  # noqa: E402

MAX_FILEBYTES = 64 * 1024 * 1024  # larger than any container (16 MiB key) in PEM form

SUITES = {
    "default": env.SUITE_DEFAULT,                  # follows the library; at present mlkem1024-p384
    "mlkem1024-p384": env.SUITE_MLKEM1024_P384,
    "xwing": env.SUITE_XWING,                      # a suite of its own, not a synonym of "default"
    "mlkem1024": env.SUITE_MLKEM1024,
    "p384": env.SUITE_CLASSICAL_P384,
    "x25519": env.SUITE_CLASSICAL_X25519,
}
KEM_NAMES = {0x0010: "DHKEM(P-256, HKDF-SHA256)", 0x0011: "DHKEM(P-384, HKDF-SHA384)",
             0x0012: "DHKEM(P-521, HKDF-SHA512)", 0x0020: "DHKEM(X25519, HKDF-SHA256)",
             0x0040: "ML-KEM-512", 0x0041: "ML-KEM-768", 0x0042: "ML-KEM-1024",
             0x0050: "MLKEM768-P256", 0x0051: "MLKEM1024-P384", 0x647A: "MLKEM768-X25519 (X-Wing)"}
KDF_NAMES = {1: "HKDF-SHA256", 2: "HKDF-SHA384", 3: "HKDF-SHA512", 0x10: "SHAKE128", 0x11: "SHAKE256",
             0x12: "TurboSHAKE128", 0x13: "TurboSHAKE256"}
AEAD_NAMES = {1: "AES-128-GCM", 2: "AES-256-GCM", 3: "ChaCha20Poly1305"}
METHODS = {env.METHOD_KWP: "AES-256-KWP (SP 800-38F), header bound with SHA-384",
           env.METHOD_HPKE_BASE: "HPKE Base mode", env.METHOD_HPKE_PSK: "HPKE PSK mode"}
SUITE_HELP = ("HPKE suite for a recipient key: default (at present mlkem1024-p384), mlkem1024-p384, xwing "
              "(X-Wing; not a synonym of default), mlkem1024 (these are PROVISIONAL), p384, x25519 "
              "(RFC 9180, not post-quantum), or KEM,KDF,AEAD in hex")
FORMS = {"opaque": env.FORM_OPAQUE, "pkcs8": env.FORM_PKCS8, "raw": env.FORM_RAW}
HASHES = {"sha256": hierarchy.SHA256, "sha384": hierarchy.SHA384, "sha512": hierarchy.SHA512}


class ToolError(Exception):
    pass


class Files:
    """File access confined to one directory tree."""

    def __init__(self, base, force):
        self.base = os.path.realpath(base)
        self.force = force
        if not os.path.isdir(self.base):
            raise ToolError("base directory does not exist")

    def _confine(self, name):
        if not isinstance(name, str) or not name or "\x00" in name:
            raise ToolError("invalid file name")
        path = os.path.realpath(os.path.join(self.base, name))
        # the resolved path (symbolic links followed) must stay inside the base directory
        if os.path.commonpath([self.base, path]) != self.base or path == self.base:
            raise ToolError("path outside the base directory: %s" % name)
        return path

    def read(self, name):
        path = self._confine(name)
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_FILEBYTES + 1)
        except OSError as e:
            raise ToolError("cannot read %s: %s" % (name, e.strerror)) from None
        if len(data) > MAX_FILEBYTES:
            raise ToolError("%s is too large" % name)
        return data

    def write(self, name, data, secret):
        path = self._confine(name)
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if self.force else os.O_EXCL) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags, 0o600 if secret else 0o644)
        except FileExistsError:
            raise ToolError("%s exists (use --force to overwrite)" % name) from None
        except OSError as e:
            raise ToolError("cannot write %s: %s" % (name, e.strerror)) from None
        with os.fdopen(fd, "wb") as f:
            if secret and hasattr(os, "fchmod"):
                # --force on an existing file: O_CREAT does not touch its mode, so a secret could
                # land in a file that others may read. Restrict it before the first octet is
                # written. (No os.fchmod on Windows, where the mode means nothing anyway.)
                try:
                    os.fchmod(fd, 0o600)
                except OSError as e:
                    raise ToolError("cannot restrict the mode of %s: %s" % (name, e.strerror)) from None
            f.write(data)


def text_id(s):
    b = (s or "").encode("utf-8")
    if len(b) > env.MAX_IDBYTES:
        raise ToolError("identifier longer than 255 bytes")
    return b


def show_id(b):
    try:
        t = b.decode("utf-8")
        if t.isprintable():
            return '"%s"' % t
    except UnicodeDecodeError:
        pass
    return "0x" + b.hex()


def read_container(files, name):
    data = files.read(name)
    if data.lstrip()[:11] == b"-----BEGIN ":
        return env.from_pem(data)
    return data


def suite_of(name):
    if name in SUITES:
        return SUITES[name]
    parts = name.split(",")
    try:
        if len(parts) != 3:
            raise ValueError
        return env.Suite(*(int(p, 16) for p in parts))
    except ValueError:
        raise ToolError("suite: one of %s, or KEM,KDF,AEAD as hex (0051,0002,0002)" % ", ".join(sorted(SUITES))) from None


def unwrap_with(files, a):
    if a.kek and a.private:
        raise ToolError("give either --kek or --private")
    if a.kek:
        return env.UnwrapWith(kek=files.read(a.kek))
    if not a.private:
        raise ToolError("--kek or --private is needed")
    if bool(a.psk) != (a.psk_id is not None):
        raise ToolError("--psk and --psk-id belong together")
    return env.UnwrapWith(sk=files.read(a.private), psk=files.read(a.psk) if a.psk else None,
                          psk_id=a.psk_id.encode("utf-8") if a.psk else None)


def wrap_to(files, kek, recipient, psk, psk_id, suite, kek_id):
    if bool(kek) == bool(recipient):
        raise ToolError("give exactly one of a KEK file and a recipient public key file")
    if kek:
        return env.WrapTo.with_kek(files.read(kek), text_id(kek_id))
    if bool(psk) != (psk_id is not None):
        raise ToolError("the PSK file and the PSK identifier belong together")
    return env.WrapTo.recipient(files.read(recipient), suite_of(suite), files.read(psk) if psk else None,
                                psk_id.encode("utf-8") if psk else None, text_id(kek_id))


def describe(info, total):
    a = keys.alg_info(info.key_alg) if info.key_alg else None
    lines = ["wrapped-key container of libnewciphers, format version %d, %d bytes" % (info.version, total),
             "method:        %s" % METHODS[info.method]]
    if info.suite is not None:
        from newciphers import hpke
        s = info.suite
        lines.append("HPKE suite:    %s (0x%04x) + %s (0x%04x) + %s (0x%04x)" % (
            KEM_NAMES.get(s.kem, "?"), s.kem, KDF_NAMES.get(s.kdf, "?"), s.kdf, AEAD_NAMES.get(s.aead, "?"), s.aead))
        if hpke.hpke_suite_is_provisional(hpke.HpkeSuite(*s)):
            lines.append("               PROVISIONAL: this suite follows Internet-Drafts, not a final standard")
        else:
            lines.append("               RFC 9180; not post-quantum")
    form = {env.FORM_OPAQUE: "opaque octets (symmetric key)", env.FORM_PKCS8: "PKCS#8 private key",
            env.FORM_RAW: "raw key container of this library"}[info.key_form]
    lines.append("wrapped key:   %s%s" % (form, ", %s (0x%04x)" % (a.std_name or a.name, info.key_alg) if a else ""))
    if info.method == env.METHOD_KWP:
        lo, hi = len(info.ct) - 8 - env.BINDBYTES - 7, len(info.ct) - 8 - env.BINDBYTES
        lines.append("key length:    %d .. %d bytes (padded)" % (max(lo, 1), hi))
    else:
        lines.append("key length:    %d bytes" % (len(info.ct) - 16))
    lines.append("key id:        %s" % (show_id(info.key_id) if info.key_id else "(none)"))
    lines.append("KEK / recipient id: %s" % (show_id(info.kek_id) if info.kek_id else "(none)"))
    lines.append("enc:           %d bytes, ciphertext: %d bytes" % (len(info.enc), len(info.ct)))
    lines.append("Nothing above is authenticated until the container has been unwrapped.")
    return "\n".join(lines)


def cmd_inspect(files, a):
    data = read_container(files, a.container)
    print(describe(env.wrapped_parse(data), len(data)))


def cmd_wrap(files, a):
    key = files.read(a.infile)
    form = FORMS[a.form]
    alg = 0
    if form == env.FORM_PKCS8:
        if key.lstrip()[:11] == b"-----BEGIN ":
            key = pem.decode(pem.PRIVATE, key)
        alg = keys.pkcs8_decode(key).alg
    elif form == env.FORM_RAW:
        alg = keys.raw_decode(key)[0]
    if a.alg:
        want = keys.alg_from_name(a.alg)
        if want is None or form == env.FORM_OPAQUE or want != alg:
            raise ToolError("--alg does not fit the key file")
    to = wrap_to(files, a.kek, a.recipient, a.psk, a.psk_id, a.suite, a.kek_id)
    out = env.wrap(to, key, alg, form, text_id(a.key_id))
    files.write(a.outfile, env.to_pem(out) if a.pem else out, False)
    print("wrapped %d bytes -> %s (%d bytes)" % (len(key), a.outfile, len(out)))


def cmd_unwrap(files, a):
    key, info = env.unwrap(unwrap_with(files, a), read_container(files, a.infile))
    files.write(a.outfile, key, True)
    print("unwrapped -> %s (%d bytes); key id %s" % (a.outfile, len(key), show_id(info.key_id) if info.key_id else "(none)"))


def cmd_rewrap(files, a):
    to = wrap_to(files, a.to_kek, a.to_recipient, a.to_psk, a.to_psk_id, a.to_suite, a.to_kek_id)
    out = env.rewrap(unwrap_with(files, a), to, read_container(files, a.infile))
    files.write(a.outfile, env.to_pem(out) if a.pem else out, False)
    print("re-wrapped -> %s (%d bytes)" % (a.outfile, len(out)))


def cmd_derive(files, a):
    if not 0 <= a.epoch < 1 << 64:
        raise ToolError("--epoch out of range")
    out = hierarchy.derive(files.read(a.master), a.purpose, text_id(a.key_id), a.epoch, a.len, HASHES[a.hash])
    files.write(a.outfile, out, True)
    print("derived %d bytes -> %s" % (len(out), a.outfile))


def parser():
    p = argparse.ArgumentParser(prog="nc_keytool.py", description="wrapped-key containers of libnewciphers")
    p.add_argument("--base-dir", default=".", help="all files must lie inside this directory (default: .)")
    p.add_argument("--force", action="store_true", help="overwrite existing output files")
    sub = p.add_subparsers(dest="cmd", required=True)

    def unwrap_args(s):
        s.add_argument("--kek", help="file with the 32-byte key-encryption key")
        s.add_argument("--private", help="file with the HPKE private key")
        s.add_argument("--psk", help="file with the pre-shared key (PSK mode)")
        s.add_argument("--psk-id", help="name of the pre-shared key")

    s = sub.add_parser("inspect", help="show the header of a container (no key needed, no secrets shown)")
    s.add_argument("container")
    s.set_defaults(fn=cmd_inspect)

    s = sub.add_parser("wrap", help="wrap a key file")
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out", dest="outfile", required=True)
    s.add_argument("--kek", help="file with the 32-byte key-encryption key (AES-256-KWP)")
    s.add_argument("--recipient", help="file with the recipient's HPKE public key")
    s.add_argument("--psk")
    s.add_argument("--psk-id")
    s.add_argument("--suite", default="default", help=SUITE_HELP)
    s.add_argument("--form", choices=sorted(FORMS), default="opaque")
    s.add_argument("--alg", help="expected algorithm of a pkcs8 / raw key (checked against the file)")
    s.add_argument("--key-id", default="")
    s.add_argument("--kek-id", default="")
    s.add_argument("--pem", action="store_true", help="write PEM (label NEWCIPHERS WRAPPED KEY)")
    s.set_defaults(fn=cmd_wrap)

    s = sub.add_parser("unwrap", help="unwrap a container to a key file")
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out", dest="outfile", required=True)
    unwrap_args(s)
    s.set_defaults(fn=cmd_unwrap)

    s = sub.add_parser("rewrap", help="move a wrapped key to a new KEK or recipient")
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out", dest="outfile", required=True)
    unwrap_args(s)
    s.add_argument("--to-kek")
    s.add_argument("--to-recipient")
    s.add_argument("--to-psk")
    s.add_argument("--to-psk-id")
    s.add_argument("--to-suite", default="default", help=SUITE_HELP)
    s.add_argument("--to-kek-id", default="")
    s.add_argument("--pem", action="store_true")
    s.set_defaults(fn=cmd_rewrap)

    s = sub.add_parser("derive", help="derive a subkey from a master key (HKDF, structured info)")
    s.add_argument("--master", required=True, help="file with the master key (32..1024 random bytes; NOT a password)")
    s.add_argument("--purpose", required=True)
    s.add_argument("--key-id", default="")
    s.add_argument("--epoch", type=int, default=0)
    s.add_argument("--len", type=int, default=32)
    s.add_argument("--hash", choices=sorted(HASHES), default="sha384")
    s.add_argument("--out", dest="outfile", required=True)
    s.set_defaults(fn=cmd_derive)
    return p


def main(argv=None):
    a = parser().parse_args(argv)
    try:
        a.fn(Files(a.base_dir, a.force), a)
    except ToolError as e:
        print("nc_keytool: %s" % e, file=sys.stderr)
        return 2
    except keys.KeysError as e:
        if e.code == "auth":
            print("nc_keytool: wrong key, or the container was modified", file=sys.stderr)
        else:
            print("nc_keytool: %s (%s)" % (e, e.code), file=sys.stderr)
        return 1
    except NcError as e:
        print("nc_keytool: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
