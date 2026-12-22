"""Misuse harness, Python side (template of the skill api-misuse-and-parity).

misuse_harness.py emit copies this file next to map.json (C function -> public Python name,
C parameter roles). The harness is generic: it calls the Python counterpart with the C inputs
matched by name (same name, snake_case, the aliases below), the rest in C order, and maps the
results onto the C outputs in C order. The backend is the one NEWCIPHERS_BACKEND selects
("pure" or "native"; NEWCIPHERS_NATIVE_LIB names the library for "native").

    python -I harness.py map.json cases.txt [first case id]

Output, one line per case:  case=<id> steps=<v0>,<v1>,... out.<name>=<hex>
A verdict is ok, err:<code> (the .code of the library's exception, or NcError), err:py-<Type>
(an exception that is not the library's: counted as a refusal and listed by compare),
value:<n> or na:<reason>.
"""

import inspect
import json
import os
import re
import sys

ALIASES = {"in": ("input", "data"), "m": ("msg", "message"), "hashalg": ("alg",)}
INPUT_ROLES = ("in", "cstr", "pin", "int", "uint", "size")


def snake(name):
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


def load(map_path):
    with open(map_path, encoding="utf-8") as f:
        m = json.load(f)
    sys.path.insert(0, os.path.join(m["root"], "src_python"))
    import importlib
    from newciphers.common.errors import NcError
    from newciphers._native import _schemes
    sys.path.insert(0, os.path.join(m["root"], ".claude", "skills", "api-misuse-and-parity", "scripts"))
    return m, importlib, NcError, _schemes


def read_cases(path, first):
    cur = {}
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n") + [""]
    for line in lines:
        line = line.strip()
        if not line:
            if cur and int(cur["case"]) >= first:
                yield cur
            cur = {}
            continue
        if line.startswith("#"):
            continue
        k, _, v = line.partition(" = ")
        cur[k.strip()] = v.strip()


def value(text, handles):
    if text.startswith("int:"):
        return int(text[4:])
    if text.startswith("hex:"):
        return bytes.fromhex(text[4:])
    if text.startswith("null:"):
        return ("null", int(text[5:]))
    if text.startswith("ref:"):
        st, _, name = text[4:].partition(".")
        return handles.get((int(st), name), ("missing-ref",))
    return ("bad", text)


class NA(Exception):
    pass


def resolve(module_obj, scheme, qual, schemes):
    parts = qual.split(".")
    if parts[0] == scheme and len(parts) == 3:
        obj = schemes._find_parameter_set(module_obj, scheme, parts[1])
        return getattr(obj, parts[2])
    obj = module_obj
    for p in parts[1:] if parts[0] == scheme else parts:
        obj = getattr(obj, p)
    return obj


STRUCTS = {"nc_hpke_suite": ("newciphers.hpke", "HpkeSuite")}


def call_one(entry, case, step, handles, ctx):
    importlib, schemes = ctx["importlib"], ctx["schemes"]
    mod = importlib.import_module("newciphers." + entry["scheme"])
    fn = resolve(mod, entry["scheme"], entry["python"], schemes)
    try:
        sig = inspect.signature(getattr(fn, "__wrapped__", fn))
        pnames = [n for n in sig.parameters if n != "self"]
    except (TypeError, ValueError):
        raise NA("no-signature")
    prefix = "arg.%d." % step
    given = {k[len(prefix):]: v for k, v in case.items() if k.startswith(prefix)}
    c_in, struct_out = [], []
    for p in entry["params"]:
        role, name = p[0], p[1]
        if role in INPUT_ROLES:
            c_in.append(name)
        elif role == "struct":
            if p[3] or name in given or any(k.startswith(name + ".") for k in given):
                c_in.append(name)
            else:
                struct_out.append(name)
    left_c, mapping = list(c_in), {}
    for o in pnames:
        c = [x for x in left_c if o == x or o == snake(x) or o in ALIASES.get(x, ())]
        if c:
            mapping[o] = c[0]
            left_c.remove(c[0])
    for o in [o for o in pnames if o not in mapping]:
        if left_c:
            mapping[o] = left_c.pop(0)
    kwargs = {}
    for o in pnames:
        c = mapping.get(o)
        if c is None:
            continue
        role = next(p for p in entry["params"] if p[1] == c)
        if role[0] == "struct" and role[3] and not given.get(c, "").startswith("ref:"):
            if c in given and given[c].startswith("null:"):
                raise NA("null")        # None is not a NULL pointer
            fields = {k[len(c) + 1:]: int(v[4:]) for k, v in given.items() if k.startswith(c + ".")}
            modname, cls = STRUCTS.get(role[2], (None, None))
            if cls is None:
                raise NA("no-struct-adapter")
            kwargs[o] = getattr(importlib.import_module(modname), cls)(**fields)
            continue
        if c not in given:
            continue
        v = value(given[c], handles)
        if isinstance(v, tuple):
            # NULL, 0 is None only where the C parameter may be NULL (_spec "nullable"): the
            # Python API has no NULL pointer otherwise
            if v[0] == "null" and v[1] == 0 and role[0] == "in" and role[3]:
                v = None
            elif v[0] == "null" and v[1] == 0 and role[0] == "struct" \
                    and sig.parameters[o].default is not inspect.Parameter.empty:
                continue        # an optional structure (a trace): the Python default is "none"
            elif v[0] == "null":
                raise NA("null")
            else:
                raise NA(v[0])
        kwargs[o] = v
    if len(left_c) and any(c in given for c in left_c):
        raise NA("unmapped-input")
    return fn(**kwargs), struct_out


def outputs_of(result, entry, struct_out):
    byte_outs = [p[1] for p in entry["params"] if p[0] in ("out", "outval")]
    items = list(result) if isinstance(result, tuple) else [result]
    outs, handles = {}, {}
    for it in items:
        if isinstance(it, (bytes, bytearray)):
            if byte_outs:
                outs[byte_outs.pop(0)] = bytes(it)
        elif isinstance(it, (bool, int)) or it is None:
            pass
        elif struct_out:
            handles[struct_out.pop(0)] = it
    return outs, handles


def main(argv):
    m, importlib, NcError, schemes = load(argv[1])
    ctx = {"importlib": importlib, "schemes": schemes}
    first = int(argv[3]) if len(argv) > 3 else 0
    for case in read_cases(argv[2], first):
        cid = int(case["case"])
        print("begin %d" % cid, flush=True)
        handles, verdicts, last_out = {}, [], {}
        for step in range(int(case["steps"])):
            fname = case.get("call.%d" % step)
            entry = m["functions"].get(fname)
            last_out = {}
            if entry is None:
                verdicts.append("na:no-adapter")
                break
            try:
                result, struct_out = call_one(entry, case, step, handles, ctx)
                policy = entry["policy"]
                if policy == "bool" and result is False:
                    verdicts.append("err:false")
                elif policy in ("flag", "size", "value"):
                    verdicts.append("value:%d" % int(result))
                else:
                    verdicts.append("ok")
                    outs, hs = outputs_of(result, entry, struct_out)
                    last_out = outs
                    for k, v in hs.items():
                        handles[(step, k)] = v
            except NA as e:
                verdicts.append("na:%s" % e)
                break
            except NcError as e:
                code = getattr(e, "code", None)
                verdicts.append("err:%s" % (code if isinstance(code, int) else "NcError"))
            except Exception as e:  # noqa: BLE001 - every other exception is reported, not hidden
                verdicts.append("err:py-%s" % type(e).__name__)
        line = "case=%d steps=%s" % (cid, ",".join(verdicts))
        if verdicts and (verdicts[-1] == "ok"):
            line += "".join(" out.%s=%s" % (k, v.hex()) for k, v in last_out.items())
        print(line, flush=True)
    print("end", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
