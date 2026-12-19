#!/usr/bin/env python3
"""Run the unittest suites of ``src_python/tests`` with a chosen backend.

    python native/run_suite.py --backend native+reference                 # whole suite
    python native/run_suite.py --backend native+reference tests.test_mlkem tests.test_native_cross
    python native/run_suite.py --backend pure -p "test_native_*.py"

The script wires every scheme package to ``newciphers.backend`` before the tests are imported and
selects the backend for the whole process; it prints what it did. Use ``native+reference`` for the
existing suites: they also exercise a few pure-only test hooks (FAEST ``sign_with_randomness``,
QR-UOV ``spec_compat=True``), which the strict mode ``native`` refuses by design.

Run it from ``src_python`` (the tests locate the known-answer files relative to themselves).
"""

import argparse
import os
import sys
import unittest
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
SRC_PYTHON = os.path.dirname(HERE)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", required=True, choices=("native", "native+reference", "pure"))
    ap.add_argument("--lib", default=None, help="path of newciphers_native (default: NEWCIPHERS_NATIVE_LIB "
                                                "or newciphers/_native/lib/)")
    ap.add_argument("-p", "--pattern", default="test*.py", help="file pattern for discovery")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-f", "--failfast", action="store_true")
    ap.add_argument("names", nargs="*", help="test modules / classes / methods (default: discover tests/)")
    a = ap.parse_args(argv)

    os.chdir(SRC_PYTHON)
    sys.path.insert(0, SRC_PYTHON)
    from newciphers import backend

    if a.lib:
        backend.load_native(a.lib)
    wired = backend.wire_all()
    backend.select(a.backend)
    i = backend.info()
    print("backend: %s | library: %s | API hash: %s | native operations wired: %d"
          % (i["mode"], i["library_path"], (i["library_api_hash"] or "-")[:16],
             sum(len(v["native"]) for v in wired.values())), flush=True)

    # the pure-only test hooks announce themselves once each; keep the test log readable
    warnings.simplefilter("default", backend.ReferenceBackendWarning)
    loader = unittest.TestLoader()
    if a.names:
        suite = loader.loadTestsFromNames(a.names)
    else:
        suite = loader.discover("tests", pattern=a.pattern, top_level_dir=SRC_PYTHON)
    result = unittest.TextTestRunner(verbosity=2 if a.verbose else 1, failfast=a.failfast).run(suite)
    print("backend at exit: %s" % backend.current())
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
