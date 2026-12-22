#!/usr/bin/env python3
"""Machine-code audit of the hardware SHA-256 compression (ctest hash_hw_disasm).

Disassembles the function sha256_hw_blocks (src/hash/nc_hash_sha256_hw.h) in the built library
and checks the two properties that make it constant time by construction:

  1. no conditional branch, conditional select or conditional move whose condition depends on
     data loaded from memory;
  2. no memory access whose address depends on data loaded from memory.

"Data" is anything read from memory into a general-purpose register (except a stack slot that
only ever received public values, and the stack-protector canary read through fs / gs), and
anything moved from a vector register into a general-purpose register. The analysis follows
values through general-purpose registers and stack slots to a fixed point over all instructions
of the function, ignoring their order, so a value counts as data if any path could make it data.
The function arguments (state pointer, input pointer, block count), constants and addresses of
the code's own tables are public. A conditional branch is checked through the instruction that
set the flags before it (x86-64, AArch64 b.cond / csel / ccmp) or through the register it tests
(AArch64 cbz / cbnz / tbz / tbnz). With these rules the only branches the compiled code may
contain are those on the public block count and on the pointers, and the only addresses are a
public base plus a constant or a public counter.

Fail-closed: an instruction that writes a general-purpose register and is not in the list of
instructions this program understands, an indirect branch or call, a call to anything but the
stack-protector failure handler, or a missing function is an error. What the check cannot see:
the timing of the instructions themselves (it reads the code the processor runs, not how long
each instruction takes; docs/CT_EVIDENCE.md, section 11).

A second mode (ctest slhdsa_hw_disasm) checks that a library contains no SHA-256 instruction at
all: the SHA-256 code of slhdsa-c (src/slhdsa/upstream/sha2_256.c) calls the hardware compression
of nc_hash through nc_hash_internal_sha256_hw_compress(), so the only hardware compression it runs
is the audited sha256_hw_blocks in libnc_hash.a. The check fails if any SHA256RNDS2 / SHA256MSG1 /
SHA256MSG2 / SHA256H / SHA256H2 / SHA256SU0 / SHA256SU1 occurs anywhere in the file, if the
disassembler fails or leaves an instruction undecoded, or if the named function (which proves
that the right file was read and decoded) is missing or empty.

Usage:
  disasm_audit.py <objdump> <library or object>   audit sha256_hw_blocks in the file
  disasm_audit.py --absent <function> <objdump> <library or object>
                                                   no SHA-256 instruction anywhere in the file;
                                                   <function> must be found in it
  disasm_audit.py --self-test                      the analysis on built-in examples, including
                                                   negative controls that must be rejected
Exit status 0 = the function was found on x86-64 or AArch64 and passed (--absent: the function
was found and no SHA-256 instruction exists in the file); 1 = otherwise.
Runs the self-test before every audit. Python 3, no third-party modules; GNU objdump or
llvm-objdump.
"""

import re
import subprocess
import sys

FUNCTION = "sha256_hw_blocks"

# ---------------------------------------------------------------------------------------------
# x86-64 (Intel syntax: destination first)
# ---------------------------------------------------------------------------------------------
X86_GPR = {}
for full, names in {
    "rax": "rax eax ax al ah", "rbx": "rbx ebx bx bl bh", "rcx": "rcx ecx cx cl ch",
    "rdx": "rdx edx dx dl dh", "rsi": "rsi esi si sil", "rdi": "rdi edi di dil",
    "rbp": "rbp ebp bp bpl", "rsp": "rsp esp sp spl",
}.items():
    for n in names.split():
        X86_GPR[n] = full
for i in range(8, 16):
    for suffix in ("", "d", "w", "b"):
        X86_GPR["r%d%s" % (i, suffix)] = "r%d" % i
X86_VEC = re.compile(r"^[xyz]?mm\d+$|^k\d$")
X86_STACK = {"rsp", "rbp"}
# Writes its first operand from its sources, sets no condition it is tested on by itself.
X86_GPR_WRITERS = {
    "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "add", "sub", "adc", "sbb", "inc",
    "dec", "neg", "not", "and", "or", "xor", "shl", "shr", "sar", "rol", "ror", "imul", "pop",
    "movd", "movq", "pextrd", "pextrq", "pextrw", "pextrb", "pmovmskb", "movmskps", "movmskpd",
    "vmovd", "vmovq", "vpextrd", "vpextrq", "vpmovmskb",
}
X86_FLAG_SETTERS = {
    "cmp", "test", "add", "sub", "adc", "sbb", "inc", "dec", "neg", "and", "or", "xor", "shl",
    "shr", "sar", "rol", "ror", "imul", "bt", "ptest", "vptest", "comiss", "comisd", "ucomiss",
    "ucomisd",
}
X86_NO_GPR_EFFECT = {"cmp", "test", "bt", "push", "ret", "nop", "endbr64", "int3", "ud2", "leave",
                     "jmp", "call", "xchg"}
X86_CC = "o no b nb c nc ae nae z nz e ne be nbe a na s ns p np pe po l nl ge nge le nle g ng"
X86_JCC = {"j" + c for c in X86_CC.split()} | {"jrcxz", "jecxz", "loop", "loope", "loopne"}
X86_CMOV = {"cmov" + c for c in X86_CC.split()}
# Instructions with an implicit general-purpose register operand. Sign extension inside rax
# (cdqe, cwde, cbw) keeps the register's status; cdq / cqo / cwd copy the status of rax to rdx.
# Every other instruction that reads or writes general-purpose registers implicitly (mul, div,
# string instructions, xlat, cpuid, rdtsc, ...) is not understood and fails the audit.
X86_SIGN_IN_RAX = {"cdqe", "cwde", "cbw"}
X86_SIGN_TO_RDX = {"cdq", "cqo", "cwd"}
X86_IMPLICIT = {"mul", "div", "idiv", "xlat", "xlatb", "lods", "lodsb", "lodsw", "lodsd", "lodsq",
                "stos", "stosb", "stosw", "stosd", "stosq", "movs", "movsb", "movsw", "movsq",
                "scas", "scasb", "scasw", "scasd", "scasq", "cmps", "cmpsb", "cmpsw", "cmpsd",
                "cmpsq", "cpuid", "rdtsc", "rdtscp", "rdrand", "rdseed", "rdpid", "xgetbv",
                "lahf", "sahf", "pushf", "popf", "pushfq", "popfq", "cmpxchg", "cmpxchg8b",
                "cmpxchg16b", "xadd", "enter", "syscall", "sysenter", "int", "loop", "loope",
                "loopne", "jrcxz", "jecxz"}
X86_SETCC = {"set" + c for c in X86_CC.split()}
STACK_CHK = re.compile(r"__stack_chk_fail|__security_check_cookie")


def x86_split_operands(text):
    """Operands separated by top-level commas (brackets never contain a comma in Intel syntax)."""
    ops, depth, cur = [], 0, ""
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            ops.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        ops.append(cur.strip())
    return ops


def x86_regs(text):
    return [X86_GPR[t] for t in re.findall(r"[a-z0-9]+", text) if t in X86_GPR]


class X86:
    name = "x86-64"

    @staticmethod
    def decode(mnem, ops_text):
        """-> (mnemonic, operand list)"""
        mnem = mnem.lower()
        for prefix in ("rep ", "repz ", "repnz ", "lock ", "notrack ", "bnd ", "data16 ", "cs ", "ds "):
            while mnem.startswith(prefix):
                mnem = mnem[len(prefix):]
        return mnem, x86_split_operands(ops_text.lower())

    @staticmethod
    def mem(op):
        """None for a register / immediate operand, else (registers in the address, segment,
        stack-slot key or None)."""
        m = re.search(r"\[([^\]]*)\]", op)
        if not m:
            return None
        inner = m.group(1).replace(" ", "")
        regs = x86_regs(inner)
        seg = re.search(r"\b([fg]s):", op) is not None
        slot = None
        if regs and set(regs) <= X86_STACK and len(regs) == 1 and "*" not in inner:
            slot = inner
        return regs, seg, slot


def audit_x86(insns):
    errors = []
    tainted, slots = set(), {}       # tainted GPRs; stack slot -> tainted?
    parsed = [(addr, *X86.decode(m, o)) for addr, m, o in insns]
    changed = True
    while changed:                   # fixed point over all instructions, order ignored
        changed = False
        for addr, mnem, ops in parsed:
            if mnem in X86_SIGN_TO_RDX and "rax" in tainted and "rdx" not in tainted:
                tainted.add("rdx")
                changed = True
            if mnem == "xchg" and len(ops) == 2:
                both = [X86_GPR[o.strip()] for o in ops if o.strip() in X86_GPR]
                if any(X86.mem(o) is not None for o in ops) or (set(both) & tainted and not set(both) <= tainted):
                    for r in both:
                        if r not in tainted:
                            tainted.add(r)
                            changed = True
            if not ops or mnem in X86_NO_GPR_EFFECT and mnem not in ("xchg", "push"):
                continue
            dst = ops[0]
            srcs = ops[1:] if mnem not in ("add", "sub", "adc", "sbb", "and", "or", "xor", "imul",
                                           "shl", "shr", "sar", "rol", "ror") else ops
            def src_tainted():
                for s in srcs:
                    m = X86.mem(s)
                    if m is not None:
                        regs, seg, slot = m
                        if mnem == "lea":
                            if any(r in tainted for r in regs):
                                return True
                            continue
                        if seg:
                            continue
                        if slot is not None:
                            if slots.get(slot, False):
                                return True
                            continue
                        return True                       # loaded from memory: data
                    if X86_VEC.match(s.strip()):
                        return True                       # vector register: data
                    if any(r in tainted for r in x86_regs(s)):
                        return True
                return False
            if mnem == "push" or mnem == "pop":
                continue                                  # saved / restored callee registers
            dm = X86.mem(dst)
            if dm is not None:                            # a store
                regs, seg, slot = dm
                if slot is not None:
                    t = any(X86_VEC.match(s.strip()) or any(r in tainted for r in x86_regs(s))
                            for s in ops[1:])
                    if t and not slots.get(slot, False):
                        slots[slot] = True
                        changed = True
                continue
            dregs = x86_regs(dst)
            if dregs and dst.strip() in X86_GPR:
                if mnem == "xor" and len(ops) == 2 and ops[0] == ops[1]:
                    continue                              # zeroing idiom
                if src_tainted() and X86_GPR[dst.strip()] not in tainted:
                    tainted.add(X86_GPR[dst.strip()])
                    changed = True
    last_flags = None
    for addr, mnem, ops in parsed:
        for op in ops:
            m = X86.mem(op)
            if m is not None and mnem not in ("lea", "nop") and any(r in tainted for r in m[0]):
                errors.append("%s: address depends on loaded data: %s %s" % (addr, mnem, ", ".join(ops)))
        if mnem in X86_IMPLICIT or (mnem == "imul" and len(ops) == 1):
            errors.append("%s: instruction with implicit register operands, not understood by this "
                          "check: %s %s" % (addr, mnem, ", ".join(ops)))
        if ops and ops[0].strip() in X86_GPR and mnem not in X86_GPR_WRITERS | X86_NO_GPR_EFFECT \
                and mnem not in X86_CMOV | X86_SETCC:
            errors.append("%s: instruction not understood by this check writes a general-purpose "
                          "register: %s %s" % (addr, mnem, ", ".join(ops)))
        if mnem in X86_JCC or mnem in X86_CMOV or mnem in X86_SETCC:
            if last_flags is None:
                errors.append("%s: %s without a flag-setting instruction before it" % (addr, mnem))
            else:
                fa, fm, fo = last_flags
                bad = fm in ("ptest", "vptest") or fm.startswith(("comis", "ucomis"))
                for op in fo:
                    if X86.mem(op) is not None and not X86.mem(op)[1]:
                        regs, seg, slot = X86.mem(op)
                        if slot is None or slots.get(slot, False):
                            bad = True
                    if X86_VEC.match(op.strip()) or any(r in tainted for r in x86_regs(op)):
                        bad = True
                if bad:
                    errors.append("%s: %s depends on loaded data (flags from %s: %s %s)"
                                  % (addr, mnem, fa, fm, ", ".join(fo)))
        if mnem == "call" or mnem == "jmp":
            target = ops[0].strip() if ops else ""
            if X86.mem(target) is not None or target in X86_GPR:
                errors.append("%s: indirect %s: %s" % (addr, mnem, target))
            if mnem == "call" and not STACK_CHK.search(target):
                errors.append("%s: call to anything but the stack-protector handler: %s" % (addr, target))
        if mnem in X86_FLAG_SETTERS:
            last_flags = (addr, mnem, ops)
    return errors


# ---------------------------------------------------------------------------------------------
# AArch64
# ---------------------------------------------------------------------------------------------
A64_GPR = re.compile(r"^(x([0-9]|[12][0-9]|30)|w([0-9]|[12][0-9]|30)|sp|wsp|xzr|wzr|lr|fp)$")
A64_VEC = re.compile(r"^(v\d+(\.\w+)?(\[\d+\])?|[qdshb]\d+)$")
A64_STORE = re.compile(r"^(st[rpu]|stur|stlr|stnp)")
A64_LOAD = re.compile(r"^(ldr|ldp|ldur|ldnp|ldar|ldxr|ldaxr|ldrs|ldurs|ldpsw)")
A64_GPR_WRITERS = {
    "mov", "movz", "movk", "movn", "add", "adds", "sub", "subs", "and", "ands", "orr", "eor",
    "bic", "orn", "eon", "lsl", "lsr", "asr", "ror", "adrp", "adr", "mul", "madd", "msub", "neg",
    "negs", "mvn", "ubfx", "sbfx", "ubfiz", "bfi", "bfxil", "sxtw", "uxtw", "sxtb", "uxtb", "sxth",
    "uxth", "umov", "smov", "fmov", "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc",
    "cinv", "cneg",
}
A64_FLAG_SETTERS = {"cmp", "cmn", "subs", "adds", "tst", "ands", "ccmp", "ccmn", "negs", "fcmp", "fccmp"}
A64_CSEL = {"csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "ccmp", "ccmn"}
A64_REG_BRANCH = {"cbz", "cbnz", "tbz", "tbnz"}


def a64_norm(r):
    r = r.strip().lower()
    if r in ("sp", "wsp"):
        return "sp"
    if r in ("xzr", "wzr"):
        return None
    if r == "lr":
        return "x30"
    if r == "fp":
        return "x29"
    if re.match(r"^[xw]\d+$", r):
        return "x" + r[1:]
    return None


def a64_split(text):
    ops, depth, cur = [], 0, ""
    for ch in text:
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            ops.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        ops.append(cur.strip())
    return ops


def a64_mem(ops):
    """(registers of the address, stack-slot key or None) of the memory operand, or None."""
    for op in ops:
        m = re.match(r"^\[([^\]]*)\]!?$", op.strip())
        if m:
            parts = [p.strip() for p in m.group(1).split(",")]
            regs = [a64_norm(p) for p in parts if A64_GPR.match(p.strip().lower())]
            regs = [r for r in regs if r]
            slot = m.group(1).replace(" ", "") if regs == ["sp"] and len(parts) <= 2 else None
            return regs, slot
    return None


def audit_a64(insns):
    errors = []
    tainted, slots = set(), {}
    parsed = []
    for addr, mnem, ops_text in insns:
        ops_text = re.sub(r"\s*//.*$", "", ops_text)
        mnem = re.sub(r"^(?!b\.)([a-z0-9]+)\.(\d*[bhsdq])$", r"\1", mnem.lower())   # Apple syntax: sha256h.4s
        parsed.append((addr, mnem.lower(), a64_split(ops_text.lower())))
    changed = True
    while changed:
        changed = False
        for addr, mnem, ops in parsed:
            if not ops:
                continue
            mem = a64_mem(ops)
            if A64_STORE.match(mnem) and mem is not None:
                regs, slot = mem
                if slot is not None:
                    data = [o for o in ops if not o.startswith("[") and not o.startswith("#")]
                    t = any(A64_VEC.match(o) or a64_norm(o) in tainted for o in data)
                    if t and not slots.get(slot, False):
                        slots[slot] = True
                        changed = True
                continue
            if A64_LOAD.match(mnem) and mem is not None:
                regs, slot = mem
                t = not (slot is not None and not slots.get(slot, False))
                for o in ops:
                    if o.startswith("["):
                        break
                    r = a64_norm(o)
                    if r and t and r not in tainted:
                        tainted.add(r)
                        changed = True
                continue
            if mnem in A64_FLAG_SETTERS and mnem in ("cmp", "cmn", "tst", "ccmp", "ccmn", "fcmp", "fccmp"):
                continue
            dst = a64_norm(ops[0]) if A64_GPR.match(ops[0]) else None
            if dst is None:
                continue
            srcs = ops[1:]
            t = any(A64_VEC.match(s) or a64_norm(s) in tainted for s in srcs
                    if A64_GPR.match(s) or A64_VEC.match(s))
            if t and dst not in tainted:
                tainted.add(dst)
                changed = True
    last_flags = None
    for addr, mnem, ops in parsed:
        mem = a64_mem(ops)
        if mem is not None and any(r in tainted for r in mem[0]):
            errors.append("%s: address depends on loaded data: %s %s" % (addr, mnem, ", ".join(ops)))
        writes_gpr = ops and A64_GPR.match(ops[0]) and a64_norm(ops[0]) is not None \
            and not A64_STORE.match(mnem) and mnem not in A64_REG_BRANCH \
        and mnem not in ("br", "blr", "braa", "brab", "blraa", "blrab", "ret")
        if writes_gpr and not A64_LOAD.match(mnem) and mnem not in A64_GPR_WRITERS \
                and mnem not in A64_FLAG_SETTERS:
            errors.append("%s: instruction not understood by this check writes a general-purpose "
                          "register: %s %s" % (addr, mnem, ", ".join(ops)))
        if mnem in A64_REG_BRANCH:
            if a64_norm(ops[0]) in tainted:
                errors.append("%s: %s on loaded data: %s" % (addr, mnem, ", ".join(ops)))
        if mnem.startswith("b.") or mnem in A64_CSEL:
            if last_flags is None:
                errors.append("%s: %s without a flag-setting instruction before it" % (addr, mnem))
            else:
                fa, fm, fo = last_flags
                if fm.startswith("fc") or any(A64_VEC.match(o) or a64_norm(o) in tainted for o in fo
                                              if A64_GPR.match(o) or A64_VEC.match(o)):
                    errors.append("%s: %s depends on loaded data (flags from %s: %s %s)"
                                  % (addr, mnem, fa, fm, ", ".join(fo)))
        if mnem in ("br", "blr", "braa", "brab", "blraa", "blrab"):
            errors.append("%s: indirect branch: %s %s" % (addr, mnem, ", ".join(ops)))
        if mnem == "bl" and not STACK_CHK.search(" ".join(ops)):
            errors.append("%s: call to anything but the stack-protector handler: %s" % (addr, ", ".join(ops)))
        if mnem in A64_FLAG_SETTERS:
            last_flags = (addr, mnem, ops)
    return errors


# ---------------------------------------------------------------------------------------------
# objdump output
# ---------------------------------------------------------------------------------------------

MEMBER = re.compile(r"^(\S.*?):\s+file format\s")


def symbol_addresses(text, name):
    """{object member: set of addresses} of the symbol `name` (or _name) in `objdump -t` output.
    Needed where the disassembler labels a function by another symbol at the same address
    (llvm-objdump names a Mach-O function at section offset 0 after the label ltmp0)."""
    out, member = {}, ""
    for line in text.splitlines():
        m = MEMBER.match(line)
        if m:
            member = m.group(1)
            continue
        toks = line.split()
        if not toks or toks[-1] not in (name, "_" + name):
            continue
        addr = None
        for t in toks:
            if re.fullmatch(r"0x[0-9a-fA-F]+|[0-9a-fA-F]{8,16}", t):
                addr = int(t, 16)
                break
        if addr is not None:
            out.setdefault(member, set()).add(addr)
    return out


def parse_function(text, name, addrs=None):
    """All instructions of every copy of `name` (one per object that defines it):
    a list of lists of (address, mnemonic, operands). A function starts at a label line with its
    name, or with any name at an address `addrs` gives for the current object member."""
    funcs, cur, member = [], None, ""
    header = re.compile(r"^[0-9a-f]+ <_?%s>:\s*$" % re.escape(name))
    anyhdr = re.compile(r"^([0-9a-f]+) <[^>]*>:\s*$")
    for raw in text.splitlines():
        line = raw.rstrip()
        mm = MEMBER.match(line)
        if mm:
            member, cur = mm.group(1), None
            continue
        ah = anyhdr.match(line)
        if header.match(line) or (ah and addrs and int(ah.group(1), 16) in addrs.get(member, ())):
            cur = []
            funcs.append(cur)
            continue
        if cur is None:
            continue
        if re.match(r"^[0-9a-f]+ <.*>:\s*$", line) or line.startswith("Disassembly of section"):
            cur = None
            continue
        m = re.match(r"^\s*([0-9a-f]+):\s+(.*)$", line)
        if not m:
            continue
        body = m.group(2)
        body = re.sub(r"\s+#\s.*$|\s*//.*$|\s+;.*$", "", body).strip()
        body = re.sub(r"\s*<[^>]*>", "", body)
        if not body or body.startswith("(bad)") or body.startswith(".word") or body == "...":
            if body.startswith("(bad)") or body.startswith(".word"):
                cur.append((m.group(1), "(bad)", body))
            continue
        parts = body.split(None, 1)
        mnem = parts[0]
        ops = parts[1] if len(parts) > 1 else ""
        # x86 prefixes printed as separate words
        while mnem in ("rep", "repz", "repnz", "lock", "notrack", "bnd", "data16", "cs", "ds") and ops:
            parts = ops.split(None, 1)
            mnem = mnem + " " + parts[0]
            ops = parts[1] if len(parts) > 1 else ""
        cur.append((m.group(1), mnem, ops))
    return [f for f in funcs if f]


def arch_of(insns):
    mn = {m.split()[-1].lower() for _, m, _ in insns}
    if mn & {"sha256rnds2", "vsha256rnds2"}:
        return "x86"
    if "sha256h" in mn or "sha256h.4s" in mn:
        return "a64"
    return None


def audit(insns):
    a = arch_of(insns)
    if a is None:
        return None, ["neither SHA256RNDS2 nor SHA256H found: not the hardware compression"]
    bad = [i for i in insns if i[1] == "(bad)"]
    if bad:
        return a, ["%s: the disassembler could not decode an instruction" % bad[0][0]]
    return a, (audit_x86(insns) if a == "x86" else audit_a64(insns))


# ---------------------------------------------------------------------------------------------
# self-test: the analysis must accept the clean examples and reject every negative control
# ---------------------------------------------------------------------------------------------
def _ins(lines):
    out = []
    for i, l in enumerate(lines):
        p = l.split(None, 1)
        out.append(("%x" % (4 * i), p[0], p[1] if len(p) > 1 else ""))
    return out


X86_CLEAN = [
    "movdqu xmm0,XMMWORD PTR [rdi]", "movdqu xmm1,XMMWORD PTR [rdi+0x10]", "test rdx,rdx",
    "je 40", "lea rax,[rip+0x0]", "movdqu xmm3,XMMWORD PTR [rsi]", "pshufb xmm3,xmm7",
    "paddd xmm3,XMMWORD PTR [rax+0x10]", "sha256rnds2 xmm1,xmm0,xmm0", "sha256msg1 xmm3,xmm4",
    "add rsi,0x40", "sub rdx,0x1", "jne 14", "movdqu XMMWORD PTR [rdi],xmm0",
    "mov QWORD PTR [rsp+0x8],rdx", "mov rcx,QWORD PTR [rsp+0x8]", "cmp rcx,rsi", "ja 14", "ret",
]
X86_BAD = {
    "data-dependent branch": ["sha256rnds2 xmm1,xmm0,xmm0", "movd eax,xmm1", "test eax,eax", "je 0", "ret"],
    "data-dependent address": ["sha256rnds2 xmm1,xmm0,xmm0", "mov eax,DWORD PTR [rsi]", "and eax,0xff",
                               "movdqu xmm2,XMMWORD PTR [rdx+rax*4]", "ret"],
    "data through the stack": ["sha256rnds2 xmm1,xmm0,xmm0", "movq QWORD PTR [rsp+0x10],xmm1",
                               "mov rax,QWORD PTR [rsp+0x10]", "cmp rax,0x3", "jb 0", "ret"],
    "branch on a vector test": ["sha256rnds2 xmm1,xmm0,xmm0", "ptest xmm1,xmm1", "jne 0", "ret"],
    "conditional move on data": ["sha256rnds2 xmm1,xmm0,xmm0", "mov eax,DWORD PTR [rsi]",
                                 "cmp eax,0x1", "cmove rdx,rcx", "ret"],
    "indirect call": ["sha256rnds2 xmm1,xmm0,xmm0", "call rax", "ret"],
}
A64_CLEAN = [
    "ldr q0, [x0]", "ldr q1, [x0, #16]", "cbz x2, 40", "adrp x3, 0", "add x3, x3, #0x0",
    "ld1 {v4.16b-v7.16b}, [x1], #64", "rev32 v4.16b, v4.16b", "ldr q16, [x3, #16]",
    "add v16.4s, v4.4s, v16.4s", "sha256h q0, q1, v16.4s", "sha256su0 v4.4s, v5.4s",
    "subs x2, x2, #0x1", "b.ne 14", "str q0, [x0]", "str x2, [sp, #8]", "ldr x5, [sp, #8]",
    "cmp x5, x1", "b.hi 14", "ret",
]
A64_BAD = {
    "data-dependent branch": ["sha256h q0, q1, v16.4s", "umov w4, v0.s[0]", "cbz w4, 0", "ret"],
    "data-dependent address": ["sha256h q0, q1, v16.4s", "ldrb w4, [x1]", "ldr q2, [x3, x4, lsl #4]", "ret"],
    "data through the stack": ["sha256h q0, q1, v16.4s", "str s0, [sp, #12]", "ldr w5, [sp, #12]",
                               "cmp w5, #0x3", "b.lo 0", "ret"],
    "conditional select on data": ["sha256h q0, q1, v16.4s", "ldr w4, [x1]", "cmp w4, #0x1",
                                   "csel x2, x2, x3, eq", "ret"],
    "indirect branch": ["sha256h q0, q1, v16.4s", "br x16", "ret"],
}


# Mnemonics of the SHA-256 instructions (x86-64 SHA-NI, also VEX-encoded; AArch64 FEAT_SHA256),
# as GNU objdump and llvm-objdump print them (AArch64 objdump may add an arrangement suffix).
SHA256_MNEMONIC = re.compile(r"^v?sha256(rnds2|msg1|msg2|h2?|su0|su1)(\.\w+)?$")


def sha256_lines(text):
    """(address, instruction) of every SHA-256 instruction in an objdump -d listing."""
    out = []
    for raw in text.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+(.*)$", raw.rstrip())
        if not m:
            continue
        body = re.sub(r"\s+#\s.*$|\s*//.*$|\s+;.*$", "", m.group(2)).strip()
        toks = body.split()
        if toks and SHA256_MNEMONIC.match(toks[0].lower()):
            out.append((m.group(1), body))
    return out


def undecoded_lines(text):
    """Lines where the disassembler could not decode an instruction."""
    return [l.strip() for l in text.splitlines()
            if re.match(r"^\s*[0-9a-f]+:\s", l) and ("(bad)" in l or "<unknown>" in l)]


ABSENT_WITH = ["  10:\tsha256rnds2 xmm1,xmm0,xmm0", "  4c:\tsha256h\tq0, q1, v16.4s",
               "  50:\tsha256su1 v4.4s, v6.4s, v7.4s", "  54:\tsha256h2.4s q1, q2, v3.4s",
               "  58:\tvsha256rnds2 xmm1, xmm2", "  5c:\tsha256msg2 %xmm3,%xmm4"]
ABSENT_WITHOUT = ["  10:\tmov eax,DWORD PTR [rsi]", "  14:\tcall 0 <nc_hash_internal_sha256_hw_compress>",
                  "  18:\tbl 0 <nc_hash_internal_sha256_hw_compress>", "  1c:\trev w1, w1",
                  "  20:\tadd w0, w0, w1  // sha256h"]


def self_test():
    ok = True
    for l in ABSENT_WITH:
        if len(sha256_lines(l)) != 1:
            print("self-test FAILED: SHA-256 instruction not recognised: %r" % l)
            ok = False
    for l in ABSENT_WITHOUT:
        if sha256_lines(l):
            print("self-test FAILED: taken for a SHA-256 instruction: %r" % l)
            ok = False
    for arch, clean, bad in (("x86-64", X86_CLEAN, X86_BAD), ("AArch64", A64_CLEAN, A64_BAD)):
        a, errs = audit(_ins(clean))
        if errs:
            print("self-test FAILED: clean %s example rejected: %s" % (arch, errs))
            ok = False
        for what, lines in bad.items():
            a, errs = audit(_ins(lines))
            if not errs:
                print("self-test FAILED: %s negative control '%s' accepted" % (arch, what))
                ok = False
    print("self-test: %s (%d clean examples accepted, %d negative controls rejected)"
          % ("passed" if ok else "FAILED", 2, len(X86_BAD) + len(A64_BAD)) if ok else "self-test: FAILED")
    return ok


def disassemble(objdump, path):
    """objdump -d of the file (Intel syntax on x86-64), or None after printing why not."""
    base = [objdump, "-d", "--no-show-raw-insn"]
    out = subprocess.run(base + [path], capture_output=True, text=True, errors="replace")
    text = out.stdout
    if out.returncode == 0 and re.search(r"\b(sha256rnds2|sha256msg[12])\b", text):
        out = subprocess.run(base + ["-M", "intel", path], capture_output=True, text=True, errors="replace")
        text = out.stdout
    if out.returncode != 0:
        print("%s failed (exit %d): %s" % (objdump, out.returncode, out.stderr.strip()[:500]))
        return None
    return text


def find_function(objdump, path, text, name):
    funcs = parse_function(text, name)
    if not funcs:
        sym = subprocess.run([objdump, "-t", path], capture_output=True, text=True, errors="replace")
        funcs = parse_function(text, name, symbol_addresses(sym.stdout, name))
    return funcs


def main_absent(name, objdump, path):
    text = disassemble(objdump, path)
    if text is None:
        return 1
    funcs = find_function(objdump, path, text, name)
    if not funcs:
        print("FAIL: function %s not found in %s (wrong file, or the disassembler did not decode it)" % (name, path))
        return 1
    bad = undecoded_lines(text)
    found = sha256_lines(text)
    print("%s: %d instructions in %d copies; %d instructions in the file" %
          (name, sum(len(f) for f in funcs), len(funcs),
           sum(1 for l in text.splitlines() if re.match(r"^\s*[0-9a-f]+:\s+\S", l))))
    for addr, ins in found[:20]:
        print("  FAIL: SHA-256 instruction at %s: %s" % (addr, ins))
    for l in bad[:20]:
        print("  FAIL: not decoded: %s" % l)
    if found or bad:
        print("disasm check: FAILED")
        return 1
    print("disasm check: passed (no SHA-256 instruction in the file: its SHA-256 compression is not done here)")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return 0 if self_test() else 1
    if len(argv) == 5 and argv[1] == "--absent":
        if not self_test():
            return 1
        return main_absent(argv[2], argv[3], argv[4])
    if len(argv) != 3:
        print(__doc__.split("Usage:")[1].split("Exit status")[0])
        return 1
    if not self_test():
        return 1
    objdump, path = argv[1], argv[2]
    text = disassemble(objdump, path)                # x86-64: in Intel syntax
    if text is None:
        return 1
    funcs = find_function(objdump, path, text, FUNCTION)
    if not funcs:
        print("FAIL: function %s not found in %s" % (FUNCTION, path))
        return 1
    failed = False
    for f in funcs:
        a, errs = audit(f)
        n_cond = sum(1 for _, m, _ in f if re.match(r"^(j(?!mp)\w+|b\.\w+|cbn?z|tbn?z)$", m.split()[-1].lower()))
        print("%s: %s, %d instructions, %d conditional branches" %
              (FUNCTION, {"x86": "x86-64", "a64": "AArch64"}.get(a, "unknown"), len(f), n_cond))
        for e in errs:
            print("  FAIL: " + e)
            failed = True
    if failed:
        print("disasm audit: FAILED")
        return 1
    print("disasm audit: passed (no branch and no address depends on loaded data)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
