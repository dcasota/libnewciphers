#!/usr/bin/env python3
"""Generate the misuse case table of one module from its recipe and the boundary rules.

    python -I .claude/skills/api-misuse-and-parity/scripts/misuse_cases.py --module hpke --out DIR
           [--root CHECKOUT] [--function REGEX]

Writes DIR/cases.txt (the shared case table, format below) and DIR/cases-summary.json. The
rules are those of reference/boundary-rules.md, applied to every input of every baseline call
of scripts/recipes/<module>.py:

  baseline          the valid call itself                                   accept
  empty             a non-empty input as b"" (pointer not NULL, length 0)    reject if a minimum
                                                                             or exact length is
                                                                             stated, or the input
                                                                             is secret; else any
  null-empty        NULL, length 0                                          same as "empty"
  null-length       NULL with the baseline length (C only)                  reject
  exact-1 / +1      one byte shorter / longer than a stated exact length    reject
  min-1 / min       one below / at a stated minimum                         reject / accept
  max / max+1       at / one above a stated maximum (up to 1 MiB)           accept / reject
  longer            one byte longer, no stated limit                        any
  zero / ff         all-zero / all-0xFF value of a key or enc input         the recipe's verdict
  flip-first/last   one bit changed in an authenticated input               reject
  id                every identifier outside the table of valid values      reject (lookups: any)
  size-max/max+1    a size_t argument at / above its stated maximum         accept / reject
  alias             output buffer = input buffer where the header allows it same output (C only)
  state:*, reuse:*  sequences of the recipe (cleared, wrong role, twice)    the recipe's verdict

Expectations come only from a sentence of the tree (header or README, cited as file:line). A
rule whose sentence the tree does not contain is dropped and listed in the summary. "any" means
no stated rule: the case is compared across C, Rust and Python only.

Case table: blocks of "key = value" lines separated by an empty line, as the vector files of
tests/kat/ are. Values: int:<n>, hex:<hex> (hex: alone is empty), null:<length>,
ref:<step>.<output>, and a structure as one line per field (arg.<step>.<param>.<field>).

Needs Python 3.8 or newer; imports the pure-Python package of the checkout (src_python).
"""

import argparse
import hashlib
import importlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import api_surface  # noqa: E402
from recipes import Expect, Null, Ref, make_cite  # noqa: E402

MAX_PROBE = 1 << 20     # longest input a case builds (a stated maximum above is not probed)


class CaseError(Exception):
    pass


def load_recipe(module):
    try:
        return importlib.import_module("recipes." + module)
    except ImportError as e:
        raise CaseError("no recipe for %s (scripts/recipes/%s.py): %s; start from reference/recipe-template.py"
                        % (module, module, e))


def import_pure(root):
    os.environ["NEWCIPHERS_BACKEND"] = "pure"
    sys.path.insert(0, os.path.join(root, "src_python"))
    import newciphers  # noqa: F401
    return newciphers


def spec_params(surface, function):
    for f in surface["functions"]:
        if f["c"] == function:
            return f
    raise CaseError("the recipe names %s, which is not a public C function" % function)


def is_secret(recipe, function, param):
    s = recipe.SECRET
    return param in s or ("%s:%s" % (function, param)) in s


def encode_value(v):
    if isinstance(v, bool):
        return "int:%d" % int(v)
    if isinstance(v, int):
        return "int:%d" % v
    if isinstance(v, (bytes, bytearray)):
        return "hex:" + bytes(v).hex()
    if isinstance(v, Null):
        return "null:%d" % v.length
    if isinstance(v, Ref):
        return "ref:%d.%s" % (v.step, v.name)
    raise CaseError("cannot encode %r" % (v,))


class Writer:
    def __init__(self):
        self.cases = []
        self.seen = set()

    def add(self, function_steps, rule, variant, expect, target=None, vtag=None, origin=None, alias=None,
            sized=None):
        """function_steps: [(function, args)], the last is the target call. A case whose calls
        are those of an earlier case is not written again."""
        if expect is None:
            return
        key = repr((rule if rule in ("alias",) else "", alias,
                    [(f, sorted((k, repr(v)) for k, v in a.items())) for f, a in function_steps]))
        if key in self.seen:
            return
        self.seen.add(key)
        self.cases.append({"id": len(self.cases), "rule": rule, "variant": variant, "target": target,
                           "expect": expect.verdict, "why": expect.why, "vtag": vtag, "alias": alias,
                           "sized": ",".join(sized) if sized else None,
                           "steps": [(f, dict(a)) for f, a in function_steps], "origin": origin})

    def text(self):
        out = []
        for c in self.cases:
            out.append("case = %d" % c["id"])
            for k in ("rule", "variant", "target", "expect", "why", "vtag", "alias", "sized"):
                if c[k] is not None:
                    out.append("%s = %s" % (k, c[k]))
            out.append("steps = %d" % len(c["steps"]))
            for n, (f, args) in enumerate(c["steps"]):
                out.append("call.%d = %s" % (n, f))
                for k in sorted(args):
                    v = args[k]
                    if isinstance(v, dict):
                        for fk in sorted(v):
                            out.append("arg.%d.%s.%s = %s" % (n, k, fk, encode_value(v[fk])))
                    else:
                        out.append("arg.%d.%s = %s" % (n, k, encode_value(v)))
            out.append("")
        return "\n".join(out)


def _mentions(expr, name):
    if isinstance(expr, (list, tuple)):
        if len(expr) == 2 and expr[0] == "len" and expr[1] == name:
            return True
        return any(_mentions(e, name) for e in expr)
    return False


def sized_by(fn, target):
    """The outputs whose length the _spec computes from the input target: when target is the
    invalid input (NULL with a length), the length bounding a wipe of these is not trusted."""
    if target is None:
        return []
    return [p[1] for p in fn["params"] if p[0] in ("out", "outval") and _mentions(p[2], target)]


def vtag_of(recipe, call, param, value):
    """Tag of a mutated value: equal for the same bytes in the same domain (the recipe's
    value_domain: for example the KEM and the key kind) in any function; None = not compared."""
    dom = recipe.value_domain(call, param) if hasattr(recipe, "value_domain") else None
    if dom is None:
        return None
    return "%s:%s" % (dom, hashlib.sha256(value).hexdigest()[:16])


def generate(root, module, function_re=None):
    surface = api_surface.build(root, api_surface.load_name_map(api_surface.DEFAULT_NAME_MAP), [module])
    nc = import_pure(root)
    recipe = load_recipe(module)
    cite = make_cite(root)
    base = recipe.baselines(nc, cite)
    if function_re:
        base = [b for b in base if re.fullmatch(function_re, b.function)]
    w = Writer()
    notes = []
    covered = set()
    zero = getattr(recipe, "ZERO_ON_ERROR", None)
    id_done = set()     # identifiers are probed on the first baseline of a function only

    for b in base:
        b.cite = cite
        fn = spec_params(surface, b.function)
        covered.add(b.function)
        for f, _ in b.setup:
            spec_params(surface, f)
        params = {p[1]: p for p in fn["params"]}
        unknown = set(b.args) - set(params)
        if unknown:
            raise CaseError("%s: recipe gives unknown parameter(s) %s" % (b.function, ", ".join(sorted(unknown))))
        steps = list(b.setup)

        def emit(args, rule, expect, target=None, vtag=None, alias=None):
            w.add(steps + [(b.function, args)], rule, b.variant, expect, target, vtag, origin=b.function,
                  alias=alias, sized=sized_by(fn, target) if rule == "null-length" else None)

        emit(b.args, "baseline", Expect("accept", "a valid call (recipe baseline)"))
        lims = {k: v for k, v in recipe.limits(b, nc).items() if v.why is not None}
        lims.update({k: v for k, v in getattr(recipe, "size_limits", lambda c, n: {})(b, nc).items()
                     if v.why is not None})
        for pname, value in sorted(b.args.items()):
            role = params[pname][0]
            lim = lims.get(pname)
            if role in ("in", "cstr") and isinstance(value, (bytes, bytearray)):
                value = bytes(value)
                secret = is_secret(recipe, b.function, pname)
                if value:
                    if lim is not None and ((lim.min or 0) > 0 or (lim.exact or 0) > 0):
                        ex = Expect("reject", lim.why)
                    elif secret:
                        ex = Expect("reject", "rule (c) of reference/boundary-rules.md: an empty secret "
                                              "input (README or header: %s is secret)" % pname)
                    else:
                        ex = Expect("any", "no stated minimum")
                    emit(dict(b.args, **{pname: b""}), "empty", ex, pname)
                    emit(dict(b.args, **{pname: Null(0)}), "null-empty", ex, pname)
                    emit(dict(b.args, **{pname: Null(len(value))}), "null-length",
                         Expect("reject", "a NULL pointer with a non-zero length (reference/boundary-rules.md)"),
                         pname)
                if not value:
                    lim = None      # an empty baseline means "absent here" (Base mode: no psk)
                auth = any(re.fullmatch(rx, b.function) and pname in pl
                           for rx, pl in getattr(recipe, "AUTHENTICATED", {}).items())
                # another length of an authenticated input is another message: a stated limit
                # says it passes the length check, not that it authenticates
                ok = Expect("any", "a stated limit; the input is authenticated, so only compared") \
                    if auth and lim is not None else (Expect("accept", lim.why) if lim is not None else None)
                if lim is not None and lim.exact is not None:
                    for d, r in ((-1, "exact-1"), (1, "exact+1")):
                        n = lim.exact + d
                        if 0 <= n <= MAX_PROBE and n != len(value):
                            emit(dict(b.args, **{pname: _resize(value, n)}), r, Expect("reject", lim.why), pname)
                if lim is not None and lim.min is not None:
                    if lim.min >= 1:
                        emit(dict(b.args, **{pname: _resize(value, lim.min - 1)}), "min-1",
                             Expect("reject", lim.why), pname)
                    emit(dict(b.args, **{pname: _resize(value, lim.min)}), "min", ok, pname)
                if lim is not None and lim.max is not None and lim.max + 1 <= MAX_PROBE:
                    emit(dict(b.args, **{pname: _resize(value, lim.max)}), "max", ok, pname)
                    emit(dict(b.args, **{pname: _resize(value, lim.max + 1)}), "max+1",
                         Expect("reject", lim.why), pname)
                elif lim is not None and lim.max is not None:
                    notes.append("%s(%s): maximum %d not probed (above %d bytes)" % (b.function, pname, lim.max,
                                                                                      MAX_PROBE))
                if lim is None and value:
                    emit(dict(b.args, **{pname: value + b"\x00"}), "longer", Expect("any", "no stated limit"),
                         pname)
                if value and hasattr(recipe, "content_expect"):
                    for kind, fill in (("zero", 0), ("ff", 0xFF)):
                        ex = recipe.content_expect(b, pname, kind, nc)
                        if ex is not None and ex.why is None:
                            # the sentence is not in this tree: still probed, so that the
                            # validator cross-check (VALIDATORS) sees the value
                            ex = Expect("any", "no rule stated in this tree; compared only")
                        if ex is not None:
                            v = bytes([fill]) * len(value)
                            emit(dict(b.args, **{pname: v}), kind, ex, pname, vtag_of(recipe, b, pname, v))
                for rx, plist in getattr(recipe, "AUTHENTICATED", {}).items():
                    if re.fullmatch(rx, b.function) and pname in plist and value:
                        why = recipe.authenticated_why(b)
                        if why is None:
                            continue
                        for r, pos in (("flip-first", 0), ("flip-last", len(value) - 1)):
                            v = bytearray(value)
                            v[pos] ^= 1
                            emit(dict(b.args, **{pname: bytes(v)}), r, Expect("reject", why), pname)
            elif role in ("uint", "int") and pname in recipe.IDS and (b.function, pname) not in id_done:
                id_done.add((b.function, pname))
                for bad in _bad_ids(recipe.IDS[pname], params[pname]):
                    ex = Expect("any", "lookup of an unknown identifier: compared only") \
                        if fn["policy"] in ("size", "flag", "value") else \
                        Expect("reject", "identifier outside %s (reference/boundary-rules.md, rule id)"
                               % _short(recipe.IDS[pname]))
                    emit(dict(b.args, **{pname: bad}), "id", ex, pname)
            elif role == "struct" and isinstance(value, dict):
                for field in sorted(value):
                    key = "%s.%s" % (pname, field)
                    if key in recipe.IDS and (b.function, key) not in id_done:
                        id_done.add((b.function, key))
                        for bad in _bad_ids(recipe.IDS[key], ("uint", field, "uint16_t")):
                            ex = Expect("any", "lookup of an unknown identifier: compared only") \
                                if fn["policy"] in ("size", "flag", "value") else \
                                Expect("reject", "identifier outside %s (reference/boundary-rules.md, rule id)"
                                       % _short(recipe.IDS[key]))
                            emit(dict(b.args, **{pname: dict(value, **{field: bad})}), "id", ex, key)
            if role == "struct" and not isinstance(value, Null):
                ok = getattr(recipe, "NULL_OK", {}).get((b.function, pname))
                ex = Expect("accept", cite(*ok)) if ok else \
                    Expect("reject", "a NULL structure pointer (C only; reference/boundary-rules.md, rule null-struct)")
                if ex.why is not None:
                    emit(dict(b.args, **{pname: Null(0)}), "null-struct", ex, pname)
            if role == "size" and lim is not None and lim.max is not None:
                emit(dict(b.args, **{pname: lim.max}), "size-max", Expect("accept", lim.why), pname)
                emit(dict(b.args, **{pname: lim.max + 1}), "size-max+1", Expect("reject", lim.why), pname)
        for out_name, in_name in getattr(recipe, "ALIASES", {}).get(b.function, []):
            emit(b.args, "alias",
                 Expect("same", "in-place use allowed by the header (reference/boundary-rules.md, rule alias)"),
                 out_name, alias="%s=%s" % (out_name, in_name))

    for c in getattr(recipe, "extra_cases", lambda nc, cite, base: [])(nc, cite, base):
        if function_re and not re.fullmatch(function_re, c.steps[-1][0]):
            continue
        for f, _ in c.steps:
            spec_params(surface, f)
        if c.expect.why is not None:
            w.add(c.steps, c.rule, c.variant, c.expect, c.target, origin=c.steps[-1][0])

    module_fns = sorted(f["c"] for f in surface["functions"] if f["scheme"] == module)
    summary = {
        "module": module, "cases": len(w.cases), "api_hash": surface["api_hash"],
        "functions_with_cases": sorted(covered), "functions_without_cases": sorted(set(module_fns) - covered),
        "not_stated_in_tree": sorted(set(cite.missing)), "notes": notes,
        "zero_on_error": None if zero is None or zero.why is None else {"why": zero.why},
        "documented": documented(recipe, cite),
        "error_codes": getattr(recipe, "ERROR_CODES", "verdict"),
        "randomized": getattr(recipe, "RANDOMIZED", ""),
        "validators": getattr(recipe, "VALIDATORS", []),
        "rules": _count(w.cases),
    }
    return w, summary


def documented(recipe, cite):
    """The recipe's DOCUMENTED exemptions whose sentence is in this tree: compare lists the
    findings they match apart, as documented behaviour, and not as findings."""
    out = []
    for kind, fn_re, rule, target, (path, text) in getattr(recipe, "DOCUMENTED", []):
        why = cite(path, text)
        if why is not None:
            out.append({"kind": kind, "function": fn_re, "rule": rule, "target": target, "why": why})
    return out


def _resize(value, n):
    """value cut or extended (by repeating it) to n bytes; n = 0 gives b""."""
    if n <= len(value):
        return value[:n]
    rep = value if value else b"\x5a"
    return (rep * (n // len(rep) + 1))[:n]


def _bad_ids(valid, param):
    ctype = param[2] if param[0] == "uint" else "int"
    top = {"uint8_t": 0xFF, "uint16_t": 0xFFFF, "uint32_t": 0xFFFFFFFF, "unsigned": 0xFFFFFFFF,
           "uint64_t": (1 << 64) - 1, "int": (1 << 31) - 1}[ctype]
    low = 0 if ctype != "int" else -1
    cands = [low, 0, max(valid) + 1, min(valid) - 1, top]
    if ctype == "int":
        cands.append(256)
    out = []
    for c in cands:
        if c not in valid and c not in out and (low <= c <= top):
            out.append(c)
    return out


def _short(values):
    return "{%s}" % ", ".join("0x%x" % v if v > 9 else str(v) for v in values)


def _count(cases):
    out = {}
    for c in cases:
        out[c["rule"].split(":")[0]] = out.get(c["rule"].split(":")[0], 0) + 1
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--module", required=True)
    ap.add_argument("--out", required=True, help="directory for cases.txt and cases-summary.json")
    ap.add_argument("--root", help="checkout to read (default: the one this skill is in)")
    ap.add_argument("--function", help="only baselines of functions matching this regular expression")
    args = ap.parse_args(argv)
    root = os.path.realpath(args.root) if args.root else api_surface.repo_root()
    try:
        w, summary = generate(root, args.module, args.function)
    except (CaseError, api_surface.SurfaceError) as e:
        print("misuse_cases: error: %s" % e, file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "cases.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# misuse cases of %s, generated by .claude/skills/api-misuse-and-parity/scripts/misuse_cases.py\n"
                "# from %s (API hash %s). Format: see the docstring of that script.\n\n"
                % (args.module, "this checkout" if not args.root else "the checkout given by --root",
                   summary["api_hash"][:16]))
        f.write(w.text())
    with open(os.path.join(args.out, "cases-summary.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(summary, f, indent=1, sort_keys=True)
        f.write("\n")
    print("%d cases for %d functions (%s); %d functions without cases; %d recipe sentences not in this tree"
          % (summary["cases"], len(summary["functions_with_cases"]),
             ", ".join("%s %d" % kv for kv in sorted(summary["rules"].items())),
             len(summary["functions_without_cases"]), len(summary["not_stated_in_tree"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
