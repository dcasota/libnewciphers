#!/usr/bin/env python3
"""Runs the C test suite of a libnewciphers build tree outside ctest.

The list of tests, their commands, working directories and time limits is read from the build
tree itself (``ctest --show-only=json-v1``), so a test added to a CMakeLists.txt is picked up
without any change here. Three uses:

1. Tests under a user-mode emulator (linux-arm64 with qemu). ctest cannot scale the time limits
   of the tests, this script can, and it can be interrupted and resumed::

       run_tests.py --build-dir <build> --timeout-scale 30 --jobs 4 [--resume] [--filter PATTERNS]

   ``--filter`` takes shell-style patterns for whole test names (``*``, ``?``, ``[seq]``),
   separated by commas; a pattern with a leading ``!`` excludes: ``--filter 'ml*,hqc'`` runs
   those, ``--filter '!faest'`` runs everything but faest. (It is not a regular expression.)

2. Tests of a cross-built tree on ANOTHER machine (windows-x86_64 built on Linux, run on
   Windows). On the build machine, collect the executables and the test list::

       run_tests.py --build-dir <build> --export <bundle dir> [--extra ct_dudect]

   then, on the machine that can execute them, with a checkout of the same source tree
   (the tests read their known-answer files from ``tests/kat/<scheme>/``)::

       python run_tests.py --bundle <bundle dir> --source-dir <checkout> [--resume] [--jobs N]

3. Re-running the complete suite of an existing native build with per-test logs (``--build-dir``).

Every test writes ``<results>/<name>.log``; ``<results>/results.json`` holds status, exit code
and run time of each test and is what ``--resume`` reads (tests that passed are not run again).
Exit status: 0 if every selected test passed, 1 otherwise. Needs Python 3.8+ and, for
``--build-dir``, ctest 3.14+.
"""

import argparse
import concurrent.futures
import fnmatch
import json
import os
import shutil
import subprocess
import sys
import threading
import time

DEFAULT_TIMEOUT = 1500.0  # ctest's default time limit for a test without a TIMEOUT property


def load_ctest(build_dir):
    """Returns (tests, source_dir); tests = [{name, command, workdir, timeout}], paths absolute."""
    r = subprocess.run(["ctest", "--show-only=json-v1"], cwd=build_dir, stdout=subprocess.PIPE, check=True)
    info = json.loads(r.stdout.decode("utf-8"))
    tests = []
    for t in info.get("tests", []):
        if "command" not in t:
            sys.exit("run_tests.py: test '%s' has no command (was its executable not built?)" % t.get("name"))
        props = {p["name"]: p["value"] for p in t.get("properties", [])}
        # A test passes here when its exit code is 0. SKIP_RETURN_CODE is recorded as "skipped",
        # which is not "passed": the release needs every test to run. Other properties that
        # change what "passed" means or how the test must be started are not implemented: stop
        # instead of misjudging a test.
        unknown = sorted(set(props) - {"WORKING_DIRECTORY", "TIMEOUT", "LABELS", "_BACKTRACE_TRIPLES",
                                       "SKIP_RETURN_CODE"})
        if unknown:
            sys.exit("run_tests.py: test '%s' uses ctest properties this script does not implement: %s"
                     % (t["name"], ", ".join(unknown)))
        tests.append({"name": t["name"], "command": list(t["command"]),
                      "workdir": props.get("WORKING_DIRECTORY") or build_dir,
                      "timeout": float(props.get("TIMEOUT", DEFAULT_TIMEOUT)),
                      "skip_code": int(props["SKIP_RETURN_CODE"]) if "SKIP_RETURN_CODE" in props else None})
    source_dir = None
    cache = inside(build_dir, "CMakeCache.txt")
    with open(cache, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("CMAKE_HOME_DIRECTORY:INTERNAL="):
                source_dir = line.split("=", 1)[1].strip()
    return tests, source_dir


def inside(base, *parts):
    """Path of base/parts... with symbolic links and '..' resolved; ValueError if it is not
    inside base. The directories named on the command line are the operator's choice; every
    path below them is built with this, because the names come from the build tree, from test
    names and from a manifest.json that was written on another machine."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise ValueError("refusing to use %s: it is outside %s" % (path, base))
    return path


def rel_inside(path, root):
    """The path relative to root with '/' as separator if it is inside root, else None."""
    try:
        path, root = os.path.realpath(path), os.path.realpath(root)
        if os.path.commonpath([root, path]) != root:
            return None
    except ValueError:      # e.g. different drives
        return None
    return os.path.relpath(path, root).replace(os.sep, "/")


def name_filter(spec):
    """The test selection of --filter as a function name -> bool. The specification is a list
    of shell-style patterns separated by commas (fnmatch: '*', '?', '[seq]', '[!seq]'; the whole
    name must match, case matters). A pattern with a leading '!' excludes. A test is selected if
    it matches one of the including patterns (or there is none) and no excluding pattern."""
    include, exclude = [], []
    for pat in spec.split(","):
        pat = pat.strip()
        if pat in ("", "!"):
            sys.exit("run_tests.py: --filter: empty pattern in '%s'" % spec)
        (exclude if pat.startswith("!") else include).append(pat[1:] if pat.startswith("!") else pat)

    def selected(name):
        if any(fnmatch.fnmatchcase(name, pat) for pat in exclude):
            return False
        return not include or any(fnmatch.fnmatchcase(name, pat) for pat in include)
    return selected


def export_bundle(build_dir, bundle, extra):
    """Copies the test executables (and the shared libraries they load) into bundle/bin and writes
    bundle/manifest.json with commands relative to the bundle and working directories relative to
    the source tree."""
    tests, source_dir = load_ctest(build_dir)
    if not source_dir:
        sys.exit("run_tests.py: cannot find the source directory in CMakeCache.txt")
    bindir = inside(bundle, "bin")
    os.makedirs(bindir, exist_ok=True)
    manifest = {"tests": [], "extra": []}
    copied = {}

    def take(rel):
        """Copies the file build_dir/rel into bundle/bin."""
        path = inside(build_dir, *rel.split("/"))
        name = os.path.basename(path)
        if copied.setdefault(name, path) != path:
            sys.exit("run_tests.py: two different executables are both called %s" % name)
        shutil.copy2(path, inside(bindir, name))
        return "bin/" + name

    for t in tests:
        exe = rel_inside(t["command"][0], build_dir)
        if exe is None:
            sys.exit("run_tests.py: test '%s' does not start with an executable of the build tree "
                     "(configure without an emulator for --export): %s" % (t["name"], t["command"][0]))
        rel = rel_inside(t["workdir"], source_dir)
        if rel is not None:
            wd = {"base": "source", "path": rel}
        else:
            wd = {"base": "bundle", "path": "bin"}
        manifest["tests"].append({"name": t["name"], "exe": take(exe), "args": t["command"][1:],
                                  "workdir": wd, "timeout": t["timeout"], "skip_code": t["skip_code"]})
    # shared libraries next to the executables (Windows looks there first)
    for root, _dirs, files in os.walk(build_dir):
        if rel_inside(root, bindir) is not None:
            continue
        for f in files:
            if f.lower().endswith(".dll"):
                rel = rel_inside(os.path.join(root, f), build_dir)
                if rel is None:
                    sys.exit("run_tests.py: %s leads out of the build tree" % os.path.join(root, f))
                shutil.copy2(inside(build_dir, *rel.split("/")), inside(bindir, f))
    for name in extra:
        found = [n for n in (name, name + ".exe") if rel_inside(os.path.join(build_dir, n), build_dir) is not None
                 and os.path.isfile(inside(build_dir, n))]
        if not found:
            sys.exit("run_tests.py: --extra %s: no such executable in %s" % (name, build_dir))
        manifest["extra"].append(take(found[0].replace(os.sep, "/")))
    with open(inside(bundle, "manifest.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(manifest, fh, indent=1)
    print("exported %d tests (%d executables) to %s" % (len(manifest["tests"]), len(copied), bundle))


def load_bundle(bundle, source_dir):
    """The tests of a bundle. manifest.json was written on another machine: its file names are
    relative, and the executable must lie inside the bundle and the working directory inside
    the bundle or the source tree; anything else stops the run."""
    with open(inside(bundle, "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    tests = []
    try:
        for t in manifest["tests"]:
            name, args, where = t["name"], t["args"], t["workdir"]
            skip_code = t.get("skip_code")
            if not (skip_code is None or (isinstance(skip_code, int) and not isinstance(skip_code, bool))):
                raise ValueError("test '%s': skip_code is not an integer" % name)
            if not (isinstance(name, str) and isinstance(t["exe"], str) and isinstance(where["path"], str)
                    and isinstance(args, list) and all(isinstance(x, str) for x in args)
                    and where["base"] in ("source", "bundle")):
                raise ValueError("an entry of the test list has the wrong form")
            try:
                for rel in (where["path"], t["exe"]):
                    # what export_bundle() writes: relative, '/' as separator, no '..'
                    if rel.startswith("/") or "\\" in rel or ":" in rel or "\0" in rel or ".." in rel.split("/"):
                        raise ValueError("'%s' is not a relative path below the bundle or the source tree" % rel)
                wd = inside(source_dir if where["base"] == "source" else bundle, *where["path"].split("/"))
                exe = inside(bundle, *t["exe"].split("/"))
            except ValueError as e:
                raise ValueError("test '%s': %s" % (name, e)) from None
            if not os.path.isdir(wd):
                sys.exit("run_tests.py: working directory of test '%s' does not exist: %s" % (name, wd))
            tests.append({"name": name, "command": [exe] + args, "workdir": wd, "timeout": float(t["timeout"]),
                          "skip_code": skip_code})
    except (KeyError, TypeError, ValueError) as e:
        sys.exit("run_tests.py: manifest.json of the bundle is not usable: %s" % e)
    return tests


def run_all(tests, results_dir, jobs, scale, resume, pattern):
    os.makedirs(results_dir, exist_ok=True)
    results_file = inside(results_dir, "results.json")
    results = {}
    if resume and os.path.isfile(results_file):
        with open(results_file, encoding="utf-8") as fh:
            results = json.load(fh)
        if not (isinstance(results, dict) and all(isinstance(v, dict) for v in results.values())):
            sys.exit("run_tests.py: %s is not a result file of this script" % results_file)
    if pattern:
        wanted = name_filter(pattern)
        selected = [t for t in tests if wanted(t["name"])]
    else:
        selected = list(tests)
    if not selected:
        sys.exit("run_tests.py: no test selected" + (" by --filter '%s' (shell-style patterns such as 'ml*,hqc' "
                                                     "or '!faest', not a regular expression)" % pattern if pattern else ""))
    # the log file of a test is named after the test; the name must not lead out of the results
    logs = {}
    for t in selected:
        try:
            logs[t["name"]] = inside(results_dir, t["name"] + ".log")
        except ValueError:
            sys.exit("run_tests.py: test name '%s' cannot be used as the name of a log file" % t["name"])
    todo = [t for t in selected if not (resume and results.get(t["name"], {}).get("status") == "passed")]
    print("%d tests in the build, %d selected, %d to run (%d already passed), %d at a time, time limits x%g"
          % (len(tests), len(selected), len(todo), len(selected) - len(todo), jobs, scale), flush=True)
    lock = threading.Lock()

    def save():
        tmp = inside(results_dir, "results.json.tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(results, fh, indent=1, sort_keys=True)
        os.replace(tmp, results_file)

    def one(t):
        log = logs[t["name"]]
        limit = t["timeout"] * scale
        start = time.time()
        status, rc = "failed", None
        with open(log, "wb") as out:
            out.write(("# %s\n# cwd: %s\n# time limit: %.0f s\n" % (" ".join(t["command"]), t["workdir"], limit)).encode("utf-8"))
            out.flush()
            try:
                p = subprocess.run(t["command"], cwd=t["workdir"], stdin=subprocess.DEVNULL,
                                   stdout=out, stderr=subprocess.STDOUT, timeout=limit)
                rc = p.returncode
                if rc == 0:
                    status = "passed"
                elif t["skip_code"] is not None and rc == t["skip_code"]:
                    status = "skipped"
                else:
                    status = "failed"
            except subprocess.TimeoutExpired:
                status = "timeout"
            except OSError as e:
                out.write(("\n# could not start: %s\n" % e).encode("utf-8"))
                status = "not started"
        secs = time.time() - start
        with lock:
            results[t["name"]] = {"status": status, "exit_code": rc, "seconds": round(secs, 1),
                                  "time_limit": limit, "finished": time.strftime("%Y-%m-%d %H:%M:%S")}
            save()
            print("%-12s %-28s %8.1f s" % (status.upper(), t["name"], secs), flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        list(pool.map(one, todo))
    bad = [t["name"] for t in selected if results.get(t["name"], {}).get("status") != "passed"]
    total = sum(results[t["name"]]["seconds"] for t in selected if t["name"] in results)
    print("\n%d of %d selected tests passed (sum of run times %.0f s); logs: %s"
          % (len(selected) - len(bad), len(selected), total, results_dir))
    if len(selected) != len(tests):
        print("NOTE: %d tests of the build were NOT selected; this was not the complete suite" % (len(tests) - len(selected)))
    if bad:
        print("NOT PASSED: " + " ".join(bad))
    return 1 if bad else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build-dir", help="configured and built CMake build tree")
    ap.add_argument("--export", metavar="DIR", help="with --build-dir: write a test bundle instead of running")
    ap.add_argument("--extra", action="append", default=[], metavar="NAME",
                    help="with --export: also copy this executable of the build tree (e.g. ct_dudect)")
    ap.add_argument("--bundle", metavar="DIR", help="run the tests of a bundle written by --export")
    ap.add_argument("--source-dir", help="with --bundle: checkout of the source tree the bundle was built from")
    ap.add_argument("--results", metavar="DIR", help="logs and results.json (default: <build or bundle>/release-tests)")
    ap.add_argument("--jobs", "-j", type=int, default=1)
    ap.add_argument("--timeout-scale", type=float, default=1.0, help="factor on every test's time limit")
    ap.add_argument("--filter", default=None, metavar="PATTERNS",
                    help="run only the tests whose name matches: shell-style patterns ('*', '?', '[seq]') "
                         "separated by commas, a leading '!' excludes; e.g. 'ml*,hqc' or '!faest'")
    ap.add_argument("--resume", action="store_true", help="skip tests that passed in an earlier run")
    ap.add_argument("--list", action="store_true", help="print the tests and stop")
    a = ap.parse_args(argv)

    if bool(a.build_dir) == bool(a.bundle):
        ap.error("give exactly one of --build-dir and --bundle")
    # The directories given here are the operator's choice (links resolved once); every path
    # below them is built with inside().
    if a.build_dir:
        build = os.path.realpath(a.build_dir)
        if a.export:
            export_bundle(build, os.path.realpath(a.export), a.extra)
            return 0
        tests, _src = load_ctest(build)
        base = build
    else:
        if not a.source_dir:
            ap.error("--bundle needs --source-dir")
        base = os.path.realpath(a.bundle)
        tests = load_bundle(base, os.path.realpath(a.source_dir))
    if a.list:
        for t in tests:
            print("%-28s limit %6.0f s  cwd %s" % (t["name"], t["timeout"], t["workdir"]))
        return 0
    return run_all(tests, os.path.realpath(a.results) if a.results else inside(base, "release-tests"),
                   a.jobs, a.timeout_scale, a.resume, a.filter)


if __name__ == "__main__":
    sys.exit(main())
