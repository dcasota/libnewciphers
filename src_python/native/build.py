#!/usr/bin/env python3
"""Build the shared library behind ``newciphers`` (the native, constant-time backend).

    python build.py --build-dir <dir> [--install]

Steps (each one is an ordinary command that is printed before it runs):

1. ``gen_bindings.py``: derive ``newciphers/_native/_spec.py`` and ``nc_native_exports.c`` from
   ``include/nc_*.h``;
2. configure the top-level libnewciphers CMake project with ``inject.cmake`` (tests off);
3. build the target ``newciphers_native`` (all scheme libraries, compiled by the library's own
   build files with the flags of the normal build, linked into one shared library).

Result: ``<dir>/newciphers_native.dll`` (Windows), ``.so`` (Linux) or ``.dylib`` (macOS).
The package finds it through the environment variable ``NEWCIPHERS_NATIVE_LIB`` (full path), or,
after ``--install``, in ``newciphers/_native/lib/`` (never commit that file).

Needs: Python 3.11+, CMake 3.19+, a C11 compiler (GCC or clang; MinGW-w64 on Windows), Ninja or
Make. The build directory should be outside a synchronised folder and, with MinGW, its path
should be plain ASCII.
"""

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
PKG_LIB_DIR = os.path.normpath(os.path.join(HERE, "..", "newciphers", "_native", "lib"))


def lib_name(target_system=None):
    """File name of the library. target_system is the CMake system name of the platform the
    library is built FOR (Windows, Darwin, Linux); None means the machine this script runs on."""
    if target_system is None:
        target_system = lib_name_system()
    if target_system == "Windows":
        return "newciphers_native.dll"
    if target_system == "Darwin":
        return "newciphers_native.dylib"
    return "newciphers_native.so"


def lib_name_system():
    return {"win32": "Windows", "darwin": "Darwin"}.get(sys.platform, "Linux")


def run(cmd, **kw):
    print("+ " + " ".join('"%s"' % c if " " in c else c for c in cmd), flush=True)
    r = subprocess.run(cmd, **kw)
    if r.returncode != 0:
        sys.exit("build.py: command failed with exit code %d" % r.returncode)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build-dir", required=True, help="where to build (outside the repository)")
    ap.add_argument("--source-dir", default=REPO, help="libnewciphers checkout (default: this one)")
    ap.add_argument("--jobs", "-j", type=int, default=2, help="parallel compile jobs (default 2)")
    ap.add_argument("--generator", "-G", default=None, help="CMake generator (default: Ninja if installed)")
    ap.add_argument("--cc", default=None, help="C compiler (default: $CC or what CMake finds)")
    # Cross-compilation (tools/release/build.sh): the toolchain file selects compiler and target.
    # --cc is then still the HOST-runnable compiler driver that gen_bindings.py uses as a
    # preprocessor ("cc -E"); it is not passed to CMake, the toolchain file names the compiler.
    ap.add_argument("--toolchain", default=None, help="CMake toolchain file (cross-compilation)")
    ap.add_argument("--cmake-arg", action="append", default=[], metavar="ARG",
                    help="extra argument for the CMake configure step (repeatable), e.g. --cmake-arg=-DNAME=VALUE")
    ap.add_argument("--target-system", choices=("Windows", "Darwin", "Linux"), default=None,
                    help="system the library is built for, if not this machine (decides .dll / .dylib / .so)")
    ap.add_argument("--install", action="store_true",
                    help="copy the library into newciphers/_native/lib/ so that no environment variable is needed")
    ap.add_argument("--no-spec", action="store_true",
                    help="do not rewrite newciphers/_native/_spec.py (fails if it is out of date)")
    a = ap.parse_args(argv)
    if a.install and a.target_system and a.target_system != lib_name_system():
        sys.exit("build.py: --install copies the library into this checkout; it makes no sense for another system")

    build = os.path.abspath(a.build_dir)
    src = os.path.abspath(a.source_dir)
    os.makedirs(build, exist_ok=True)
    exports_c = os.path.join(build, "gen", "nc_native_exports.c")

    gen = [sys.executable, os.path.join(HERE, "gen_bindings.py"), "--include-dir", os.path.join(src, "include"),
           "--c-out", exports_c]
    if a.cc:
        gen += ["--cc", a.cc]
    if a.no_spec:
        run(gen + ["--check"])
        run(gen + ["--py-out", os.path.join(build, "gen", "_spec.py")])
    else:
        run(gen)

    generator = a.generator or ("Ninja" if shutil.which("ninja") else None)
    cfg = ["cmake", "-S", src, "-B", build, "-DCMAKE_BUILD_TYPE=Release", "-DNC_BUILD_TESTS=OFF",
           "-DNC_INSTALL=OFF", "-DNC_BUILD_SHARED=OFF",
           "-DCMAKE_PROJECT_libnewciphers_INCLUDE=" + os.path.join(HERE, "inject.cmake").replace("\\", "/"),
           "-DNC_NATIVE_EXPORTS_C=" + exports_c.replace("\\", "/")]
    if generator:
        cfg += ["-G", generator]
    if a.toolchain:
        cfg += ["-DCMAKE_TOOLCHAIN_FILE=" + os.path.abspath(a.toolchain).replace("\\", "/")]
    elif a.cc:
        cfg += ["-DCMAKE_C_COMPILER=" + a.cc]
    cfg += a.cmake_arg
    run(cfg)
    run(["cmake", "--build", build, "--target", "newciphers_native", "--parallel", str(max(1, a.jobs))])

    lib = os.path.join(build, lib_name(a.target_system))
    if not os.path.isfile(lib):
        sys.exit("build.py: the build finished but %s does not exist" % lib)
    print("\nbuilt: %s" % lib)
    # The library contains third-party scheme code: its licences always travel with it.
    n = copy_licenses(src, os.path.join(build, "licenses"))
    print("licences: %d files in %s" % (n, os.path.join(build, "licenses")))
    if a.install:
        os.makedirs(PKG_LIB_DIR, exist_ok=True)
        dst = os.path.join(PKG_LIB_DIR, lib_name(a.target_system))
        shutil.copy2(lib, dst)
        copy_licenses(src, os.path.join(PKG_LIB_DIR, "licenses"))
        print("installed: %s and licenses/ (build products: do not commit them)" % dst)
    else:
        print("use it:  set NEWCIPHERS_NATIVE_LIB=%s   (or run build.py again with --install)" % lib)
    return 0


LICENSE_PREFIXES = ("LICENSE", "LICENCE", "NOTICE", "COPYING", "AUTHORS", "COPYRIGHT")
# Schemes written for libnewciphers: covered by the root LICENSE, no upstream licence needed.
OWN_CODE_SCHEMES = ("common", "rijndael256", "wgcm", "accordion", "hash", "kdf", "aead", "hybrid", "hpke", "keys", "lms")


def copy_licenses(src, dst):
    """Copies the MIT licence of libnewciphers and every licence / notice / authors file of the
    third-party scheme code under src/<scheme>/ into dst (replacing it). The shared library
    links every scheme, so all of them are needed. Returns the number of files; stops if a
    scheme with third-party code has no licence file."""
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.makedirs(dst)
    for name in ("LICENSE", "LIMITATIONS.md"):
        shutil.copy2(os.path.join(src, name), os.path.join(dst, name))
    count = 2
    index = ["Licences of the newciphers native library", "",
             "LICENSE            MIT licence of the code written for libnewciphers",
             "LIMITATIONS.md     verification status and known limitations", "",
             "Third-party code in the library, one directory per scheme under third_party/.", ""]
    schemes_dir = os.path.join(src, "src")
    for scheme in sorted(os.listdir(schemes_dir)):
        root = os.path.join(schemes_dir, scheme)
        if not os.path.isdir(root):
            continue
        found = []
        for d, _dirs, files in os.walk(root):
            for f in sorted(files):
                if f.upper().startswith(LICENSE_PREFIXES):
                    found.append(os.path.relpath(os.path.join(d, f), root))
        if not found and scheme not in OWN_CODE_SCHEMES:
            sys.exit("build.py: src/%s contains third-party code but no licence file" % scheme)
        index.append(scheme)
        if not found:
            index.append("    written for libnewciphers, see LICENSE")
        for rel in sorted(found):
            target = os.path.join(dst, "third_party", scheme, rel)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(os.path.join(root, rel), target)
            index.append("    third_party/%s/%s" % (scheme, rel.replace(os.sep, "/")))
            count += 1
    with open(os.path.join(dst, "THIRD_PARTY_LICENSES.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(index) + "\n")
    return count + 1


if __name__ == "__main__":
    sys.exit(main())
