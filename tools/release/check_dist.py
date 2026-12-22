#!/usr/bin/env python3
"""Static checks of the release archives of one platform. Nothing is executed, so this works
for every platform on every machine; it is what "built but never run" still guarantees.

    check_dist.py --dist <dir> --version 0.1.0 --platform macos-arm64 [--work <dir>] [--require-tools]

The archives are unpacked member by member into <work>/tgz, <work>/zip and <work>/native. An
archive with a member or a link that would land outside its directory (absolute name, "..",
a link leading elsewhere), or with anything but files, directories and links, fails the check.

Always checked (pure Python):
  * the three archives exist; .tar.gz and .zip of the C libraries hold the same files;
  * layout: headers, one static library per scheme (plus libnc_<scheme>_<part>.a libraries of a
    scheme that has a header, and nothing else), the shared library under the name the
    platform expects, the CMake package, the licence directory with every file its index lists;
  * the CMake package is relocatable (no absolute path) and every library file it names exists;
  * every object in every static library and every shared library has the file format and the
    CPU architecture of the platform (ELF / PE-COFF / Mach-O headers are read directly);
  * macOS libraries: see below.

The export table of the C shared library is compared with src/common/nc_exports.txt, the list of
public functions (tools/release/check_exports.py): exactly that list on Windows and Linux; on
macOS every listed function and nothing outside nc_* (the dylib has no export list, see
CMakeLists.txt). It needs one tool that lists exports (llvm-readobj or objdump for PE, nm or
llvm-nm for ELF and Mach-O, so the nm of Xcode suffices on macOS). Without one the check is
reported as skipped, or fails with --require-export-check.

Checked when the LLVM binutils are on PATH (llvm-nm, llvm-readobj, llvm-objdump, any version
suffix; "zig" ships none of them). Without them these checks are reported as skipped, or fail
with --require-tools:
  * the Python library exports only its three nc_native_* functions (macOS: and nc_* symbols);
  * no external symbol of a static library lacks the nc_ prefix;
  * dynamic dependencies are the system C library only (Linux: libc/libm and the loader, with
    no glibc symbol version above the 2.28 target; Windows: system DLLs; macOS: libSystem);

macOS libraries are also checked without tools: install name @rpath/..., current and
compatibility version, libSystem as the only dependency, no run path of the build machine,
deployment target 11.0, and the presence of a code signature on arm64, where the kernel refuses
unsigned code (zig's linker writes an ad-hoc signature; its validity is not checked here).
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_exports  # noqa: E402

GLIBC_TARGET = (2, 28)

PLATFORMS = {
    # platform: (format, machine id, shared library of the C archive, import library, python library)
    "linux-x86_64": ("elf", 62, "lib/libnewciphers.so.{ver}", None, "newciphers_native.so"),
    "linux-arm64": ("elf", 183, "lib/libnewciphers.so.{ver}", None, "newciphers_native.so"),
    "windows-x86_64": ("pe", 0x8664, "bin/libnewciphers.dll", "lib/libnewciphers.dll.a", "newciphers_native.dll"),
    "windows-arm64": ("pe", 0xAA64, "bin/libnewciphers.dll", "lib/libnewciphers.dll.a", "newciphers_native.dll"),
    "macos-x86_64": ("macho", 0x01000007, "lib/libnewciphers.{ver}.dylib", None, "newciphers_native.dylib"),
    "macos-arm64": ("macho", 0x0100000C, "lib/libnewciphers.{ver}.dylib", None, "newciphers_native.dylib"),
}
NATIVE_EXPORTS = {"nc_native_functions", "nc_native_constants", "nc_native_api_hash"}

errors = []
notes = []


def err(msg):
    errors.append(msg)
    print("  ERROR: " + msg)


def ok(msg):
    print("  ok: " + msg)


def note(msg):
    notes.append(msg)
    print("  NOTE: " + msg)


# ---------------------------------------------------------------- confined paths

def inside(base, *parts):
    """Path of base/parts... with symbolic links and '..' resolved; ValueError if it is not
    inside base. Every path below --dist and --work is built with this: the names come from
    archives, from files inside them and from the command line."""
    base = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, path]) != base:
        raise ValueError("refusing to use %s: it is outside %s" % (path, base))
    return path


def is_file(base, *parts):
    try:
        return os.path.isfile(inside(base, *parts))
    except ValueError:
        return False


def exists(base, *parts):
    try:
        return os.path.exists(inside(base, *parts))
    except ValueError:
        return False


# ---------------------------------------------------------------- object file headers

def object_kind(data):
    """(format, machine) of an object file / shared library / executable image, or (None, None)."""
    if data[:4] == b"\x7fELF" and len(data) >= 20:
        return "elf", struct.unpack_from("<H", data, 18)[0]
    if data[:4] == b"\xcf\xfa\xed\xfe" and len(data) >= 8:
        return "macho", struct.unpack_from("<I", data, 4)[0]
    if data[:2] == b"MZ" and len(data) >= 0x40:
        off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[off:off + 4] == b"PE\0\0":
            return "pe", struct.unpack_from("<H", data, off + 4)[0]
        return None, None
    if len(data) >= 20:
        # COFF object: no magic, the file starts with the machine field. Import-library members
        # use the "short import" header: 0x0000, 0xFFFF, version, machine.
        m = struct.unpack_from("<H", data, 0)[0]
        if m == 0 and struct.unpack_from("<H", data, 2)[0] == 0xFFFF:
            return "pe", struct.unpack_from("<H", data, 6)[0]
        if m in (0x8664, 0xAA64, 0x14C, 0x1C4):
            return "pe", m
    return None, None


def macho_info(path):
    """Load commands of a 64-bit little-endian Mach-O file that matter for a release."""
    with open(path, "rb") as fh:
        data = fh.read()
    ncmds = struct.unpack_from("<I", data, 16)[0]
    info = {"id": None, "current": None, "compat": None, "dylibs": [], "signed": False, "minos": None, "rpaths": []}
    ver = lambda v: "%d.%d.%d" % (v >> 16, (v >> 8) & 0xFF, v & 0xFF)
    pos = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, pos)
        cmd &= 0x7FFFFFFF                                 # LC_REQ_DYLD bit
        if cmd in (0x0C, 0x0D, 0x18, 0x1F):               # LOAD_DYLIB, ID_DYLIB, LOAD_WEAK, REEXPORT
            off, _ts, cur, compat = struct.unpack_from("<IIII", data, pos + 8)
            name = data[pos + off:pos + size].split(b"\0", 1)[0].decode("utf-8", "replace")
            if cmd == 0x0D:
                info["id"], info["current"], info["compat"] = name, ver(cur), ver(compat)
            else:
                info["dylibs"].append(name)
        elif cmd == 0x1C:                                 # LC_RPATH
            off = struct.unpack_from("<I", data, pos + 8)[0]
            info["rpaths"].append(data[pos + off:pos + size].split(b"\0", 1)[0].decode("utf-8", "replace"))
        elif cmd == 0x1D:                                 # LC_CODE_SIGNATURE
            info["signed"] = True
        elif cmd == 0x32:                                 # LC_BUILD_VERSION
            info["minos"] = ver(struct.unpack_from("<I", data, pos + 12)[0])
        elif cmd == 0x24 and info["minos"] is None:       # LC_VERSION_MIN_MACOSX
            info["minos"] = ver(struct.unpack_from("<I", data, pos + 8)[0])
        pos += size
    return info


def ar_members(path):
    """Yields (name, data) of the object members of a static library (GNU / BSD / COFF variants)."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:8] != b"!<arch>\n":
        raise ValueError("not an ar archive")
    pos = 8
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode("latin-1").rstrip()
        size = int(hdr[48:58].decode("ascii").strip())
        body = pos + 60
        payload = data[body:body + size]
        if name.startswith("#1/"):                      # BSD long name stored in front of the member
            n = int(name[3:])
            name = payload[:n].rstrip(b"\0").decode("latin-1")
            payload = payload[n:]
        pos = body + size + (size & 1)
        if name in ("/", "//", "/SYM64/") or name.startswith("__.SYMDEF"):
            continue                                    # symbol tables and the long-name table
        yield name, payload


# ---------------------------------------------------------------- LLVM tools (optional)

def find_tool(base):
    cands = [base] + ["%s-%d" % (base, v) for v in range(30, 13, -1)]
    for c in cands:
        p = shutil.which(c)
        if p:
            return p
    return None


PLAIN_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")


def tool_out(tool, args, path):
    """Output of an LLVM tool run on one file. No shell is involved. The file is named as
    "./<name>" relative to its own directory, which is the working directory of the tool, and
    the name must be a plain one: a file name that comes out of an archive can then never be
    read as an option of the tool, and no directory name reaches its command line."""
    directory, name = os.path.split(path)
    if not PLAIN_NAME.fullmatch(name):
        raise RuntimeError("refusing to run %s on a file with the name %r" % (os.path.basename(tool), name))
    cmd = [tool] + list(args) + ["./" + name]
    r = subprocess.run(cmd, cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        raise RuntimeError("%s failed: %s" % (" ".join(cmd), r.stderr.decode("utf-8", "replace")[:300]))
    return r.stdout.decode("utf-8", "replace")


def strip_us(sym, fmt):
    return sym[1:] if fmt == "macho" and sym.startswith("_") else sym


def exported_symbols(tools, fmt, path):
    if fmt == "pe":
        out = tool_out(tools["readobj"], ["--coff-exports"], path)
        return set(re.findall(r"^\s*Name: (\S+)", out, re.M))
    if fmt == "macho":
        out = tool_out(tools["objdump"], ["--macho", "--exports-trie"], path)
        syms = {strip_us(m, fmt) for m in re.findall(r"^0x[0-9A-Fa-f]+\s+(\S+)", out, re.M)}
        # zig's linker puts these two linker-defined symbols into the export table of every dylib
        return syms - {"_mh_dylib_header", "__dso_handle"}
    out = tool_out(tools["nm"], ["-D", "--defined-only", "--format=posix"], path)
    return {strip_us(line.split()[0], fmt) for line in out.splitlines() if line.strip()}


def needed_libs(tools, fmt, path):
    if fmt == "elf":
        out = tool_out(tools["readobj"], ["--needed-libs"], path)
        m = re.search(r"NeededLibraries \[(.*?)\]", out, re.S)
        return sorted(x.strip() for x in m.group(1).split("\n") if x.strip()) if m else []
    if fmt == "pe":
        out = tool_out(tools["objdump"], ["-p"], path)
        return sorted(set(re.findall(r"DLL Name: (\S+)", out)))
    return sorted(macho_info(path)["dylibs"])


def dependency_ok(fmt, name, arch_machine):
    n = name.lower()
    if fmt == "elf":
        return bool(re.fullmatch(r"lib(c|m|pthread|dl|rt)\.so\.\d+|ld-linux-(x86-64|aarch64)\.so\.\d+", n))
    if fmt == "pe":
        return bool(re.fullmatch(r"kernel32\.dll|ntdll\.dll|bcrypt\.dll|advapi32\.dll|api-ms-win-crt-[a-z0-9-]+\.dll|ucrtbase\.dll", n))
    return n == "/usr/lib/libsystem.b.dylib"


def check_macho(machine, path, label, own_id, version):
    """Install name, versions, dependencies, deployment target and signature of a dylib."""
    info = macho_info(path)
    if info["id"] != own_id:
        err("%s: install name is %s, expected %s" % (label, info["id"], own_id))
    else:
        ok("%s: install name %s" % (label, info["id"]))
    if version:
        want = (version, "%s.0.0" % version.split(".")[0])
        if (info["current"], info["compat"]) != want:
            err("%s: current/compatibility version %s/%s, expected %s/%s" % ((label, info["current"], info["compat"]) + want))
        else:
            ok("%s: current version %s, compatibility version %s" % (label, info["current"], info["compat"]))
    bad = [d for d in info["dylibs"] if d != "/usr/lib/libSystem.B.dylib"]
    if bad or not info["dylibs"]:
        err("%s depends on %s" % (label, " ".join(bad) or "nothing"))
    else:
        ok("%s depends on: %s" % (label, " ".join(info["dylibs"])))
    if info["rpaths"]:
        err("%s carries run paths of the build machine: %s" % (label, " ".join(info["rpaths"])))
    if info["minos"] != "11.0.0":
        err("%s: minimum macOS is %s, expected 11.0.0" % (label, info["minos"]))
    else:
        ok("%s: minimum macOS 11.0" % label)
    if machine == 0x0100000C and not info["signed"]:
        err("%s: no code signature; arm64 macOS refuses to load unsigned code" % label)
    else:
        ok("%s: code signature %s" % (label, "present (ad-hoc, written by the linker; presence checked, not validity)"
                                      if info["signed"] else "absent (allowed on x86_64)"))


def check_public_exports(path, label, public, required):
    """The export table of the C shared library against the public functions (check_exports.py)."""
    try:
        good, lines = check_exports.check(path, public)
    except check_exports.CheckError as e:
        msg = "%s: export table NOT checked: %s" % (label, e)
        if required:
            err(msg)
        else:
            note(msg)
        return
    for line in lines:
        (ok if good else err)(line)


def check_shared(tools, fmt, machine, path, label, own_id, expect_exports=None, version=None, public=None):
    with open(path, "rb") as fh:
        kind = object_kind(fh.read(4096))
    if kind != (fmt, machine):
        err("%s: is %s/%s, expected %s/%#x" % (label, kind[0], kind[1] if kind[1] is None else hex(kind[1]), fmt, machine))
        return
    ok("%s: %s image for machine %#x" % (label, fmt, machine))
    if fmt == "macho":
        check_macho(machine, path, label, own_id, version)
    if public is not None:
        check_public_exports(path, label, public["names"], public["required"])
    if not tools:
        return
    # The C library's export table is compared by check_public_exports() above; this is the
    # Python library's.
    syms = exported_symbols(tools, fmt, path) if expect_exports is not None else None
    if expect_exports is not None and fmt == "macho":
        # zig's Mach-O linker cannot restrict the export table (src_python/native/native.cmake)
        extra = sorted(s for s in syms - expect_exports if not s.startswith("nc_"))
        if not expect_exports <= syms or extra:
            err("%s: exports must be the three nc_native_* symbols and nc_* only; missing %s, foreign %s"
                % (label, sorted(expect_exports - syms), extra[:8]))
        else:
            ok("%s exports %s and %d other nc_* symbols" % (label, ", ".join(sorted(expect_exports)), len(syms) - len(expect_exports)))
    elif expect_exports is not None:
        if syms != expect_exports:
            err("%s exports %s, expected exactly %s" % (label, sorted(syms)[:8], sorted(expect_exports)))
        else:
            ok("%s exports exactly %s" % (label, ", ".join(sorted(syms))))
    if fmt != "macho":
        deps = needed_libs(tools, fmt, path)
        bad = [d for d in deps if not dependency_ok(fmt, d, machine)]
        if bad:
            err("%s depends on %s" % (label, " ".join(bad)))
        else:
            ok("%s depends on: %s" % (label, " ".join(deps) or "(nothing)"))
    if fmt == "elf":
        out = tool_out(tools["objdump"], ["-T"], path)
        vers = sorted({tuple(int(x) for x in v.split(".")) for v in re.findall(r"GLIBC_(\d+(?:\.\d+)+)", out)})
        if vers and vers[-1] > GLIBC_TARGET:
            err("%s needs glibc %s, above the target %s" % (label, ".".join(map(str, vers[-1])), ".".join(map(str, GLIBC_TARGET))))
        else:
            ok("%s: newest glibc symbol version it needs is %s (target %s)" % (
                label, ".".join(map(str, vers[-1])) if vers else "none", ".".join(map(str, GLIBC_TARGET))))


# ---------------------------------------------------------------- archives

def member_path(archive, dest, name, is_dir=False):
    """Where the archive member 'name' goes below dest; ValueError for a name that is absolute,
    has a '..' or (after following the links already unpacked) leaves dest."""
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if name.startswith("/") or "\\" in name or ":" in name or "\0" in name or ".." in parts \
            or (not parts and not is_dir):
        raise ValueError("unsafe path in %s: %r" % (os.path.basename(archive), name))
    try:
        return inside(dest, *parts)
    except ValueError:
        raise ValueError("unsafe path in %s: %r leaves the directory it is unpacked into"
                         % (os.path.basename(archive), name)) from None


def write_member(src, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with src, open(path, "wb") as out:
        shutil.copyfileobj(src, out)


def unpack(archive, dest):
    """Unpacks a .zip or .tar.gz into the (emptied) directory dest and returns the names of its
    non-directory members. Each member is written by this function to a path that member_path()
    has confined to dest; extractall() is not used. Regular files, directories and links are
    accepted; a link must be relative and lead to a place inside dest."""
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    names = []
    if archive.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                path = member_path(archive, dest, info.filename, info.filename.endswith("/"))
                if info.filename.endswith("/"):
                    os.makedirs(path, exist_ok=True)
                    continue
                # a zip written on Unix can mark a member as a symbolic link; like extractall()
                # this writes the member as a regular file holding the link text
                write_member(z.open(info), path)
                names.append(info.filename)
        return sorted(names)
    with tarfile.open(archive) as t:
        for m in t.getmembers():
            path = member_path(archive, dest, m.name, m.isdir())
            if m.isdir():
                os.makedirs(path, exist_ok=True)
                continue
            names.append(m.name)
            if m.isreg() or m.islnk():      # extractfile() of a hard link gives the file it names
                src = t.extractfile(m)
                if src is None:
                    raise ValueError("%s: cannot read member %r" % (os.path.basename(archive), m.name))
                write_member(src, path)
            elif m.issym():
                link = m.linkname
                if link.startswith("/") or "\\" in link or ":" in link or "\0" in link:
                    raise ValueError("unsafe link in %s: %r -> %r" % (os.path.basename(archive), m.name, link))
                try:
                    inside(dest, *(m.name.split("/")[:-1] + link.split("/")))
                except ValueError:
                    raise ValueError("unsafe link in %s: %r -> %r leaves the directory it is unpacked into"
                                     % (os.path.basename(archive), m.name, link)) from None
                os.makedirs(os.path.dirname(path), exist_ok=True)
                try:
                    os.symlink(link, path)
                except (OSError, NotImplementedError, AttributeError):
                    # no symbolic links here (Windows without the privilege): write a copy of
                    # the file the link names, as tarfile itself does
                    try:
                        target = t.getmember("/".join(m.name.split("/")[:-1] + [link]))
                        src = t.extractfile(target)
                    except KeyError:
                        src = None
                    if src is None:
                        raise ValueError("%s: link %r -> %r names no file of the archive"
                                         % (os.path.basename(archive), m.name, link)) from None
                    write_member(src, path)
            else:
                raise ValueError("%s: member %r is neither a file, a directory nor a link"
                                 % (os.path.basename(archive), m.name))
    return sorted(names)


def check_license_dir(root, label):
    for f in ("LICENSE", "LIMITATIONS.md", "THIRD_PARTY_LICENSES.txt"):
        if not is_file(root, f):
            err("%s: %s is missing" % (label, f))
            return
    listed = []
    with open(inside(root, "THIRD_PARTY_LICENSES.txt"), encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s.startswith("third_party/"):
                listed.append(s)
    # the listed names are text from the archive: a name that leads out of it counts as missing
    missing = [p for p in listed if not is_file(root, *p.split("/"))]
    if missing:
        err("%s: listed in THIRD_PARTY_LICENSES.txt but not in the archive: %s" % (label, " ".join(missing[:5])))
    elif not listed:
        err("%s: THIRD_PARTY_LICENSES.txt lists no third-party licence" % label)
    else:
        ok("%s: LICENSE, LIMITATIONS.md and all %d third-party licence files of the index" % (label, len(listed)))


def check_c_archive(tools, platform, ver, top, names_tgz, names_zip, public=None):
    fmt, machine, shared_rel, implib_rel, _ = PLATFORMS[platform]
    major = ver.split(".")[0]
    # zip cannot hold symbolic links portably: compare the regular files only
    real = lambda root, names: sorted(n for n in names if not os.path.islink(os.path.join(root, n)))
    if set(names_tgz) != set(names_zip):
        only = sorted(set(names_tgz) ^ set(names_zip))
        err(".tar.gz and .zip differ in %d entries: %s" % (len(only), " ".join(only[:5])))
    else:
        ok(".tar.gz and .zip hold the same %d entries" % len(names_tgz))
    del real

    inc = inside(top, "include")
    headers = sorted(f for f in os.listdir(inc)) if os.path.isdir(inc) else []
    if "nc_common.h" not in headers:
        err("include/nc_common.h is missing")
    schemes = [h[3:-2] for h in headers if h.startswith("nc_") and h.endswith(".h") and h != "nc_common.h"]
    ok("headers: nc_common.h and %d scheme headers" % len(schemes))

    lib = inside(top, "lib")
    static = sorted(f for f in os.listdir(lib) if f.startswith("libnc_") and f.endswith(".a"))
    want = sorted("libnc_%s.a" % s for s in schemes + ["common"])
    # One library per header is required. A scheme may ship further libraries of its own, named
    # libnc_<scheme>_<part>.a (nc_keys: libnc_keys_envelope.a, libnc_keys_mlkem.a, ...); any
    # other library without a header is an error.
    missing = sorted(set(want) - set(static))
    extra = sorted(set(static) - set(want))
    foreign = [a for a in extra if not any(a.startswith("libnc_%s_" % s) for s in schemes)]
    if missing or foreign:
        err("static libraries do not match the headers: missing %s, without a header %s" % (missing, foreign))
    elif extra:
        ok("additional libraries of a scheme with a header: %s" % " ".join(extra))
    n_obj = 0
    for a in static:
        try:
            for name, data in ar_members(inside(lib, a)):
                n_obj += 1
                kind = object_kind(data)
                if kind != (fmt, machine):
                    err("%s(%s): is %s/%s, expected %s/%#x" % (a, name, kind[0], kind[1], fmt, machine))
                    break
        except (ValueError, OSError) as e:
            err("%s: %s" % (a, e))
    ok("%d static libraries, %d objects, all %s for machine %#x" % (len(static), n_obj, fmt, machine))

    shared = inside(top, *shared_rel.format(ver=ver).split("/"))
    if not os.path.isfile(shared):
        err("shared library %s is missing" % shared_rel.format(ver=ver))
    else:
        own = {"elf": None, "pe": None, "macho": "@rpath/libnewciphers.%s.dylib" % major}[fmt]
        check_shared(tools, fmt, machine, shared, os.path.basename(shared), own, version=ver, public=public)
    if implib_rel:
        p = inside(top, *implib_rel.split("/"))
        if not os.path.isfile(p):
            err("import library %s is missing" % implib_rel)
        else:
            members = list(ar_members(p))
            bad = [n for n, d in members if object_kind(d) != (fmt, machine)]
            if bad or not members:
                err("import library %s: %d of %d members are not %s/%#x" % (implib_rel, len(bad), len(members), fmt, machine))
            else:
                ok("import library %s: %d members for machine %#x" % (implib_rel, len(members), machine))
    if fmt == "elf":
        for link in ("libnewciphers.so", "libnewciphers.so.%s" % major):
            if not exists(lib, link):
                err("lib/%s is missing (in the .tar.gz it is a symbolic link)" % link)
    if fmt == "macho":
        for link in ("libnewciphers.dylib", "libnewciphers.%s.dylib" % major):
            if not exists(lib, link):
                err("lib/%s is missing" % link)

    if tools:
        bad_total = 0
        for a in static:
            out = tool_out(tools["nm"], ["-g", "--defined-only", "--format=posix"], inside(lib, a))
            syms = set()
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and len(parts[1]) == 1 and not line.endswith(":"):
                    syms.add(strip_us(parts[0], fmt))
            # ".refptr.<symbol>" (Windows, clang and GCC): the compiler's indirection cell for a
            # data symbol of another object; it carries the name of that symbol.
            bad = sorted(s for s in syms if not (s[8:] if s.startswith(".refptr.") else s).startswith("nc_"))
            if bad:
                bad_total += len(bad)
                err("%s defines external symbols without the nc_ prefix: %s" % (a, " ".join(bad[:6])))
        if not bad_total:
            ok("every external symbol of the static libraries starts with nc_")

    # CMake package
    cm = inside(lib, "cmake", "newciphers")
    need = ["newciphersConfig.cmake", "newciphersConfigVersion.cmake", "newciphersTargets.cmake", "newciphersTargets-release.cmake"]
    missing = [f for f in need if not is_file(cm, f)]
    if missing:
        err("CMake package files missing: %s" % " ".join(missing))
        return
    named = n_abs = 0
    for f in sorted(os.listdir(cm)):
        with open(inside(cm, f), encoding="utf-8") as fh:
            text = fh.read()
        for m in re.finditer(r'"((?:[A-Za-z]:)?/[^"$]*)"', text):
            if m.group(1) == "/":       # CMake's own test whether the prefix is the root directory
                continue
            n_abs += 1
            err("lib/cmake/newciphers/%s contains the absolute path %s" % (f, m.group(1)))
        for m in re.finditer(r"\$\{_IMPORT_PREFIX\}/([^\";$)]+)", text):
            rel = m.group(1)
            if rel in ("include",):
                continue
            named += 1
            if not exists(top, *rel.split("/")):    # also when the name leads out of the archive
                err("lib/cmake/newciphers/%s names %s, which is not in the archive" % (f, rel))
    if not n_abs:
        ok("CMake package: no absolute path; %d library references, each checked against the archive" % named)
    check_license_dir(inside(top, "share", "licenses", "newciphers"), "share/licenses/newciphers")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dist", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--platform", required=True, choices=sorted(PLATFORMS))
    ap.add_argument("--work", default=None, help="scratch directory for unpacking (default: <dist>/.check-<platform>); its subdirectories "
                         "tgz, zip and native are replaced and, without --keep, removed at the end")
    ap.add_argument("--keep", action="store_true", help="keep the unpacked archives")
    ap.add_argument("--require-tools", action="store_true", help="fail if the LLVM binutils are not available")
    ap.add_argument("--require-export-check", action="store_true",
                    help="fail if the export table of the C shared library cannot be listed")
    ap.add_argument("--exports-list", default=check_exports.DEFAULT_LIST,
                    help="the public functions (default: %(default)s)")
    a = ap.parse_args(argv)

    p, ver = a.platform, a.version
    fmt, machine, _shared, _implib, pylib = PLATFORMS[p]
    if not PLAIN_NAME.fullmatch(ver) or ".." in ver:    # it becomes a part of file names
        ap.error("--version: not a version number: %r" % ver)
    # --dist and --work are the operator's choice; everything below them goes through inside()
    dist = os.path.realpath(a.dist)
    work = os.path.realpath(a.work) if a.work else inside(dist, ".check-" + p)
    tools = {"nm": find_tool("llvm-nm"), "readobj": find_tool("llvm-readobj"), "objdump": find_tool("llvm-objdump")}
    print("check_dist: %s %s" % (p, ver))
    try:
        public = {"names": check_exports.read_list(a.exports_list), "required": a.require_export_check}
    except (check_exports.CheckError, OSError) as e:
        err("export list: %s" % e)
        return 1
    if not all(tools.values()):
        msg = "llvm-nm / llvm-readobj / llvm-objdump not all found: symbol, dependency and signature checks SKIPPED"
        if a.require_tools:
            err(msg)
        else:
            note(msg)
        tools = None

    base = "libnewciphers-%s-%s" % (ver, p)
    try:
        tgz, zp = inside(dist, base + ".tar.gz"), inside(dist, base + ".zip")
        nat = inside(dist, "newciphers_native-%s-%s.zip" % (ver, p))
    except ValueError as e:     # an archive name that is a link out of --dist
        err(str(e))
        return 1
    for f in (tgz, zp, nat):
        if not os.path.isfile(f):
            err("%s is missing" % f)
    if errors and not all(os.path.isfile(f) for f in (tgz, zp, nat)):
        return 1

    # the three directories this run creates in --work, and the only ones it removes again
    subdirs = [inside(work, d) for d in ("tgz", "zip", "native")]
    try:
        names_tgz = unpack(tgz, subdirs[0])
        names_zip = unpack(zp, subdirs[1])
        for label, root in (("tar.gz", "tgz"), ("zip", "zip")):
            print(" %s.%s" % (base, label))
            top = inside(work, root, base)
            if not os.path.isdir(top):
                err("the archive does not unpack into the single directory %s/" % base)
                continue
            first = label == "tar.gz"   # the zip holds the same files (compared above)
            check_c_archive(tools if first else None, p, ver, top, names_tgz, names_zip, public if first else None)

        print(" " + os.path.basename(nat))
        unpack(nat, subdirs[2])
        ntop = inside(work, "native", "newciphers_native-%s-%s" % (ver, p))
        lib = inside(ntop, pylib)
        if not os.path.isfile(lib):
            err("%s is missing in the archive" % pylib)
        else:
            check_shared(tools, fmt, machine, lib, pylib, "@rpath/" + pylib, NATIVE_EXPORTS)
        check_license_dir(inside(ntop, "licenses"), "licenses")
    except ValueError as e:     # an archive member, a link or a name that leads out of --work
        err(str(e))

    if not a.keep:
        for d in subdirs:
            shutil.rmtree(d, ignore_errors=True)
        try:
            os.rmdir(work)      # only if nothing else is in it
        except OSError:
            pass
    print("check_dist: %s: %s" % (p, "FAILED, %d errors" % len(errors) if errors else "all checks passed"
                                  + (" (%d skipped, see NOTE)" % len(notes) if notes else "")))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
