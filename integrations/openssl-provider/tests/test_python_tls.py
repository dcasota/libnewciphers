#!/usr/bin/env python3
"""ncprovider tests - TLS 1.3 with a hybrid post-quantum group from Python's standard ssl module.

Python's ssl module rides on the OpenSSL it was built with, so the provider reaches it the same
way it reaches any OpenSSL application: through the OpenSSL configuration file. Two facts of
Python decide how (both are checked and printed by this script):

  * Up to and including Python 3.14 there is no API to choose a TLS group:
    SSLContext.set_groups() does not exist, and SSLContext.set_ecdh_curve() takes only names of
    elliptic curves ("X25519MLKEM768" -> ValueError). The group list therefore comes from the
    configuration file ([system_default_sect] Groups = ...), which OpenSSL applies to every
    SSL_CTX, including the ones the ssl module makes.
  * The configuration is read once per process (environment variable OPENSSL_CONF), so server
    and client run as separate processes here, each with its own configuration.

What is run (standard library only; the "openssl" command is used once to make a certificate):
  a) stock OpenSSL on both sides, group X25519MLKEM768            (needs OpenSSL >= 3.5)
  b) one side with ncprovider supplying the group, the other side stock, both role assignments
     (needs --module; with OpenSSL < 3.5 both sides use ncprovider)
  c) control: a client restricted to X25519 against a server restricted to X25519MLKEM768 must
     fail, which shows that the Groups line is in force and that success in a) and b) means
     the hybrid group was negotiated (Python <= 3.14 cannot report the group itself).
In b) the provider's operation counters, read through ctypes from the libcrypto the ssl module
uses, show that this library's implementation did the key exchange.

usage: test_python_tls.py [--module /path/to/ncprovider.so] [--openssl openssl]
                           [--built-for <OpenSSL version the module was built for>]
                           [--openssl-libdir <library directory of that openssl command>]
"""
import ctypes
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile

GROUP = "X25519MLKEM768"


# ---- child processes --------------------------------------------------------------------------

def provider_counters():
    """Operation counters of ncprovider in this process, or None if it is not loaded."""
    path = None
    try:
        with open("/proc/self/maps") as maps:
            for line in maps:
                if "libcrypto" in line:
                    path = line.split()[-1]
                    break
    except OSError:
        pass
    if path is None:
        return None
    try:
        lib = ctypes.CDLL(path)

        class OsslParam(ctypes.Structure):
            _fields_ = [("key", ctypes.c_char_p), ("data_type", ctypes.c_uint),
                        ("data", ctypes.c_void_p), ("data_size", ctypes.c_size_t),
                        ("return_size", ctypes.c_size_t)]

        lib.OSSL_PROVIDER_available.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        if not lib.OSSL_PROVIDER_available(None, b"ncprovider"):
            return None
        lib.OSSL_PROVIDER_load.restype = ctypes.c_void_p
        lib.OSSL_PROVIDER_load.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.OSSL_PROVIDER_get_params.argtypes = [ctypes.c_void_p, ctypes.POINTER(OsslParam)]
        lib.OSSL_PROVIDER_unload.argtypes = [ctypes.c_void_p]
        prov = lib.OSSL_PROVIDER_load(None, b"ncprovider")
        if not prov:
            return None
        names = ["nc-keygen-count", "nc-encaps-count", "nc-decaps-count"]
        values = [ctypes.c_int(-1) for _ in names]
        params = (OsslParam * (len(names) + 1))()
        for i, name in enumerate(names):
            params[i].key = name.encode()
            params[i].data_type = 1  # OSSL_PARAM_INTEGER
            params[i].data = ctypes.cast(ctypes.pointer(values[i]), ctypes.c_void_p)
            params[i].data_size = ctypes.sizeof(ctypes.c_int)
        ok = lib.OSSL_PROVIDER_get_params(prov, params)
        lib.OSSL_PROVIDER_unload(prov)
        if not ok:
            return None
        return {n: v.value for n, v in zip(names, values)}
    except (OSError, AttributeError):
        return None


def child_server(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    result = {"role": "server", "ok": False}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(20)
        print(listener.getsockname()[1], flush=True)
        try:
            conn, _ = listener.accept()
            conn.settimeout(20)
            with ctx.wrap_socket(conn, server_side=True) as tls:
                data = tls.recv(16)
                tls.sendall(b"pong")
                result.update(ok=(data == b"ping"), version=tls.version(), cipher=tls.cipher()[0])
        except (ssl.SSLError, OSError) as exc:
            result["error"] = str(exc)
    result["counters"] = provider_counters()
    print(json.dumps(result), flush=True)


def child_client(cert, port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cert)
    result = {"role": "client", "ok": False}
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=20) as sock:
            with ctx.wrap_socket(sock, server_hostname="localhost") as tls:
                tls.sendall(b"ping")
                data = tls.recv(16)
                result.update(ok=(data == b"pong"), version=tls.version(), cipher=tls.cipher()[0])
    except (ssl.SSLError, OSError) as exc:
        result["error"] = str(exc)
    result["counters"] = provider_counters()
    print(json.dumps(result), flush=True)


# ---- orchestration ----------------------------------------------------------------------------

def write_conf(path, module, groups):
    lines = ["openssl_conf = openssl_init", "[openssl_init]", "providers = provider_sect",
             "ssl_conf = ssl_sect"]
    if module:
        lines.append("alg_section = evp_properties")
    lines += ["[provider_sect]", "default = default_sect"]
    if module:
        lines.append("ncprovider = ncprovider_sect")
    lines += ["[default_sect]", "activate = 1"]
    if module:
        lines += ["[ncprovider_sect]", "activate = 1", "module = " + module.replace("\\", "/"),
                  "overlap = on",
                  "[evp_properties]", "default_properties = ?provider=ncprovider"]
    lines += ["[ssl_sect]", "system_default = system_default_sect", "[system_default_sect]",
              "Groups = " + groups, "MinProtocol = TLSv1.3",
              "[req]", "distinguished_name = dn", "prompt = no", "x509_extensions = ext",
              "[dn]", "CN = localhost", "[ext]", "subjectAltName = DNS:localhost"]
    with open(path, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def run_pair(server_conf, client_conf, cert, key):
    me = os.path.abspath(__file__)
    senv = dict(os.environ, OPENSSL_CONF=server_conf)
    cenv = dict(os.environ, OPENSSL_CONF=client_conf)
    server = subprocess.Popen([sys.executable, me, "--child-server", cert, key], env=senv,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        port = server.stdout.readline().strip()
        if not port.isdigit():
            server.kill()
            return ({"ok": False, "error": "server did not start: " + server.stderr.read()[-300:]},
                    {"ok": False})
        client = subprocess.run([sys.executable, me, "--child-client", cert, port], env=cenv,
                                capture_output=True, text=True, timeout=60)
        sout, _ = server.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        server.kill()
        return {"ok": False, "error": "timeout"}, {"ok": False, "error": "timeout"}

    def parse(text):
        for line in reversed(text.strip().splitlines()):
            if line.startswith("{"):
                return json.loads(line)
        return {"ok": False, "error": "no result: " + text[-300:]}
    return parse(sout), parse(client.stdout)


def main(argv):
    module = None
    built_for = None
    libdir = None
    openssl = "openssl"
    i = 1
    while i < len(argv):
        if argv[i] == "--module" and i + 1 < len(argv):
            module = os.path.abspath(argv[i + 1])
            i += 2
        elif argv[i] == "--openssl" and i + 1 < len(argv):
            openssl = argv[i + 1]
            i += 2
        elif argv[i] == "--openssl-libdir" and i + 1 < len(argv):
            libdir = argv[i + 1]
            i += 2
        elif argv[i] == "--built-for" and i + 1 < len(argv):
            built_for = argv[i + 1]
            i += 2
        else:
            print(__doc__)
            return 2
    fails = skips = 0
    module_skipped = False

    def report(name, good, detail=""):
        nonlocal fails
        if not good:
            fails += 1
        print("%-4s %s%s" % ("ok" if good else "FAIL", name, (" (" + detail + ")") if detail else ""))

    def skip(msg):
        nonlocal skips
        skips += 1
        print("SKIP: " + msg)

    print("Python %s, ssl module linked to %s" % (sys.version.split()[0], ssl.OPENSSL_VERSION))
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    has_set_groups = hasattr(probe, "set_groups")
    try:
        probe.set_ecdh_curve(GROUP)
        curve_api = "accepted"
    except (ValueError, ssl.SSLError) as exc:
        curve_api = "rejected: %s" % exc
    print("info: SSLContext.set_groups available: %s; SSLContext.set_ecdh_curve(%r) %s"
          % (has_set_groups, GROUP, curve_api))
    print("info: group selection in this test: OPENSSL_CONF, [system_default_sect] Groups = " + GROUP)
    native = ssl.OPENSSL_VERSION_INFO >= (3, 5)
    if module and built_for:
        # A provider module must be loaded by the libcrypto (same major.minor) it was built for.
        want = tuple(int(x) for x in built_for.split(".")[:2])
        if want != tuple(ssl.OPENSSL_VERSION_INFO[:2]):
            print("SKIP: the module was built for OpenSSL %s but this Python's ssl module uses %s; "
                  "the ncprovider part is not run" % (built_for, ssl.OPENSSL_VERSION))
            skips += 1
            module = None
            module_skipped = True
    # The openssl command as the absolute path of an existing executable file; it is started
    # directly with a fixed argument list (no shell).
    found = shutil.which(openssl)
    if found is None or not os.path.isfile(found) or not os.access(found, os.X_OK):
        print("SKIP: the openssl command (%s) is needed to make the test certificate" % openssl)
        return 0
    openssl = os.path.abspath(found)

    with tempfile.TemporaryDirectory() as tmp:
        stock = os.path.join(tmp, "stock.cnf")
        nc = os.path.join(tmp, "nc.cnf")
        classic = os.path.join(tmp, "classic.cnf")
        cert = os.path.join(tmp, "cert.pem")
        key = os.path.join(tmp, "key.pem")
        write_conf(stock, None, GROUP)
        write_conf(classic, None, "X25519")
        if module:
            write_conf(nc, module, GROUP)
        # the openssl command may be a private build that needs its own library directory;
        # this must not leak into the Python processes, which keep their own OpenSSL
        tool_env = dict(os.environ, OPENSSL_CONF=classic)
        if libdir:
            tool_env["LD_LIBRARY_PATH"] = libdir + os.pathsep + os.environ.get("LD_LIBRARY_PATH", "")
        made = subprocess.run([openssl, "req", "-x509", "-new", "-config", classic, "-newkey", "ec",
                               "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key,
                               "-out", cert, "-days", "2"],
                              env=tool_env, capture_output=True, text=True)
        if made.returncode != 0:
            print("FAIL cannot make the test certificate: " + made.stderr[-300:])
            return 1

        def detail(s, c):
            return "%s %s%s" % (c.get("version"), c.get("cipher"),
                                "".join("; %s counters %s" % (r["role"], r["counters"])
                                        for r in (s, c) if r.get("counters")))

        # a) stock OpenSSL on both sides
        if native:
            s, c = run_pair(stock, stock, cert, key)
            report("stock OpenSSL <-> stock OpenSSL, group %s" % GROUP,
                   s["ok"] and c["ok"] and c.get("version") == "TLSv1.3"
                   and s.get("counters") is None and c.get("counters") is None,
                   detail(s, c) if c["ok"] else str((s.get("error"), c.get("error"))))
            # c) control
            s, c = run_pair(stock, classic, cert, key)
            report("control: client restricted to X25519 is refused by a %s-only server" % GROUP,
                   not s["ok"] and not c["ok"], str(c.get("error"))[:70])
        else:
            skip("stock X25519MLKEM768 needs an ssl module linked to OpenSSL >= 3.5 (this is %s)"
                 % ssl.OPENSSL_VERSION)

        # b) ncprovider supplies the group
        if module is None:
            if not module_skipped:
                skip("no --module given: the ncprovider part was not run")
        elif not os.path.exists(module):
            report("module %s exists" % module, False)
        else:
            def nc_server_ok(r):
                k = r.get("counters")
                return r["ok"] and k is not None and k["nc-encaps-count"] == 1

            def nc_client_ok(r):
                k = r.get("counters")
                return (r["ok"] and k is not None and k["nc-keygen-count"] >= 1
                        and k["nc-decaps-count"] == 1)
            if native:
                s, c = run_pair(nc, stock, cert, key)
                report("server: ncprovider, client: stock OpenSSL, group %s" % GROUP,
                       nc_server_ok(s) and c["ok"] and c.get("counters") is None,
                       detail(s, c) if c["ok"] else str((s.get("error"), c.get("error"))))
                s, c = run_pair(stock, nc, cert, key)
                report("server: stock OpenSSL, client: ncprovider, group %s" % GROUP,
                       s["ok"] and s.get("counters") is None and nc_client_ok(c),
                       detail(s, c) if c["ok"] else str((s.get("error"), c.get("error"))))
            else:
                skip("ncprovider against stock X25519MLKEM768 needs OpenSSL >= 3.5")
            s, c = run_pair(nc, nc, cert, key)
            report("server: ncprovider, client: ncprovider, group %s" % GROUP,
                   nc_server_ok(s) and nc_client_ok(c),
                   detail(s, c) if c["ok"] else str((s.get("error"), c.get("error"))))
            s, c = run_pair(nc, classic, cert, key)
            report("control: client restricted to X25519 is refused by the ncprovider server",
                   not s["ok"] and not c["ok"], str(c.get("error"))[:70])
    print("test_python_tls: %d failed, %d skipped parts" % (fails, skips))
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "--child-server":
        child_server(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 4 and sys.argv[1] == "--child-client":
        child_client(sys.argv[2], sys.argv[3])
    else:
        sys.exit(main(sys.argv))
