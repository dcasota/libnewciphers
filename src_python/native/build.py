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


def lib_name():
    if sys.platform == "win32":
        return "newciphers_native.dll"
    if sys.platform == "darwin":
        return "newciphers_native.dylib"
    return "newciphers_native.so"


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
    ap.add_argument("--install", action="store_true",
                    help="copy the library into newciphers/_native/lib/ so that no environment variable is needed")
    ap.add_argument("--no-spec", action="store_true",
                    help="do not rewrite newciphers/_native/_spec.py (fails if it is out of date)")
    a = ap.parse_args(argv)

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
    if a.cc:
        cfg += ["-DCMAKE_C_COMPILER=" + a.cc]
    run(cfg)
    run(["cmake", "--build", build, "--target", "newciphers_native", "--parallel", str(max(1, a.jobs))])

    lib = os.path.join(build, lib_name())
    if not os.path.isfile(lib):
        sys.exit("build.py: the build finished but %s does not exist" % lib)
    print("\nbuilt: %s" % lib)
    if a.install:
        os.makedirs(PKG_LIB_DIR, exist_ok=True)
        dst = os.path.join(PKG_LIB_DIR, lib_name())
        shutil.copy2(lib, dst)
        print("installed: %s (a build product: do not commit it)" % dst)
    else:
        print("use it:  set NEWCIPHERS_NATIVE_LIB=%s   (or run build.py again with --install)" % lib)
    return 0


if __name__ == "__main__":
    sys.exit(main())
