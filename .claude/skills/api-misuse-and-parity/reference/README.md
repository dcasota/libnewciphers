# Reference files of api-misuse-and-parity

| File | Written by | Content |
|---|---|---|
| `name-map.json` | hand, reviewed like code | the exceptions to the name rule of `scripts/api_surface.py`, each with its reason |
| `boundary-rules.md` | hand | the rules that turn a valid call into misuse cases, and what each finding means |

The per-module knowledge (valid calls, stated limits, matrix rows) is in
`scripts/recipes/<module>.py`; the interface of a recipe is the docstring of
`scripts/recipes/__init__.py`.

## `name-map.json`

| Field | Meaning |
|---|---|
| `common` | the `nc_common.h` functions bound by hand in `src_python/newciphers/_native/_lib.py` (no `_spec.py` entry): `policy` and `params` (the C return policy and parameter roles, as in `_spec.py`), `reason` |
| `rust` | C function → `{"path": "<Type>::<method>" or "<module>::<fn>"}` where the Rust name does not follow the rule (`nc_hash_init` → `Hash::new`) |
| `rust_absent` | C function → reason it has no Rust counterpart (the reason names the Rust replacement: `Clone`, `Drop`, a type that makes the call impossible) |
| `rust_only` | regular expression over `crate::path` → reason a public Rust function has no C counterpart (in-place variants, trait methods, constructors) |
| `python_absent` | C function → reason it has no Python counterpart |
| `python_only` | regular expression over the Python name → reason |

The name rule: `nc_<scheme>_<ps>_<method>` is `<scheme>_<ps>::<method>`, `<scheme><ps>::<method>`
or `<ps>::<method>` in crate `nc_<scheme>`; without a parameter set `<method>`,
`<scheme>_<method>` or `<a>::<b>` for a split of the method name. Python follows the wiring of
the native backend (`newciphers.backend.wire_all()`), which already maps every C function.

An entry is a decision: the reason must say why the difference is right, and cite the place
(README, header, port document) where that is written. `api_surface.py --check` fails on an
entry that names a function that does not exist.

## Case table (`cases.txt`)

Written by `scripts/misuse_cases.py`, read by the three harnesses. Blocks separated by an
empty line:

```
case = 17
rule = exact-1
variant = kem=0x0020
target = sk
expect = reject
why = include/nc_hpke.h:151
steps = 1
call.0 = nc_hpke_public_from_private
arg.0.kem = int:32
arg.0.sk = hex:...
```

Values: `int:<n>`, `hex:<bytes>`, `null:<length>` (a NULL pointer), `ref:<step>.<name>` (the
output `name` of an earlier step, a context). A structure argument is given field by field
(`arg.0.suite.kem`). Optional keys: `vtag` (the value's domain and hash, for the validator
cross-check), `alias` (`out=in`), `sized` (outputs whose length follows the target).
`cases-summary.json` holds the module-wide settings of the recipe and the sentences the tree
does not contain.

## Results (`results-<lang>.txt`)

One line per case: `case=<id> steps=<v0>,<v1>,... [out.<name>=<hex>] [state.<name>=<state>]`.
A verdict is `ok`, `err:<code>`, `value:<n>`, `na:<reason>` or `crash:exit<status>`. The C harness
adds the state of every output after a failed call (`zero`, `untouched`, `dirty`, `overflow`).
Each harness prints `begin <id>` before a case, so that `misuse_harness.py run` restarts it
after a crash at the next case and records `crash` for the one that stopped it.

## Review (`review.md`, `review.json`)

Written by `scripts/matrix_review.py` from the run results and the conformance matrix
`docs/conformance/<module>.md` of the skill spec-conformance-audit (read only; its stable
columns are checked). Per row with a limit: the status the matrix gives in each language, the
status the run observes, and the count of cases for and against the row.
