---
name: api-misuse-and-parity
description: Find API misuse gaps and C/Rust/Python differences in libnewciphers - map the public API of the three languages onto each other (761 exported C functions), generate misuse cases from stated limits (lengths, NULL and empty inputs, aliasing, reuse and state, error codes, zeroisation on error), run them in C, Rust and Python and compare, and hold the result against the conformance matrix docs/conformance/<module>.md. Use when a function is added, renamed or removed in one language, when a length check, an error path or a header limit changes, when reviewing a port, before a release, or when the API surface check of tools/ci/check-tree.sh fails.
---

# API misuse and parity

The deterministic parts are scripts; the judgement (is a finding a bug, a documentation gap
or a decision?) is yours. The scripts never invent an expectation: a case expects `reject` or
`accept` only where a sentence of the tree says so (cited as `path:line`) or a general rule of
`reference/boundary-rules.md` applies; everything else is only compared across the languages.

All commands run from the repository root, with Python 3.8 or newer (`python3`, `python` or
`py -3`) and always with `-I`. `${CLAUDE_SKILL_DIR}` is `.claude/skills/api-misuse-and-parity`.
Outputs of steps 2 to 5 go to a directory outside the tree (`--out`); nothing is written into
the checkout.

## 1. Check the API surface

```
python -I ${CLAUDE_SKILL_DIR}/scripts/api_surface.py --check
```

Exit status 0: every function of `src/common/nc_exports.txt` has a Rust and a Python
counterpart, every public Rust and Python function a C one, or `reference/name-map.json`
explains the difference with a reason. This is check 6 of `tools/ci/check-tree.sh`. Without
`--check` it writes the whole mapping as Markdown (`--format json` with the parameter roles
and signatures; `--module hpke` for one scheme; `--root DIR` for another checkout).

The C side is not parsed again: the export list and `_spec.py` come from the one parse of
`gen_bindings.py` (CI proves they are current). The Python side is the native backend's own
wiring. The Rust side is a small lexer over `src_rust` (how, in the script's docstring).

When it fails:

| Message | Meaning | What to do |
|---|---|---|
| `no-rust` / `no-python` | a C function was added or renamed and one port lacks it | add the port function (preferred); only if the difference is right, add a `rust_absent` / `python_absent` entry whose reason cites where that is written |
| `rust-only` / `python-only` | a public port function has no C function | make it private, add the C function, or add a `rust_only` / `python_only` pattern with the reason (in-place variant, trait method) |
| `name-map` | an entry names something that no longer exists | delete or fix the entry |
| `exports` | `nc_exports.txt` and `_spec.py` disagree | run `python src_python/native/gen_bindings.py` and commit both |
| `rust-scan` | the Rust lexer could not resolve a module (`#[path]`, `include!`, a macro) | extend the scanner in `api_surface.py`; do not add exceptions for what it missed |

Never widen a pattern to make the check pass: an entry hides the function from every later run.

## 2. Generate the misuse cases (run mode)

```
python -I ${CLAUDE_SKILL_DIR}/scripts/misuse_cases.py --module hpke --out DIR
```

A recipe (`scripts/recipes/<module>.py`; recipes exist for `hpke` and `mldsa`) gives valid
baseline calls, computed with the pure-Python port, and the limits the header and README state.
The generator applies the boundary rules to every baseline and writes `DIR/cases.txt` and
`DIR/cases-summary.json`. It prints the count per rule, the functions without cases, and every
recipe sentence the tree does not contain: in an older tree that limit is dropped, not guessed.

A module without a recipe: write one. Copy `recipes/mldsa.py` (the smaller one); the interface
is the docstring of `recipes/__init__.py`. Every `Limit` and every `Expect` other than `any`
cites a sentence with `cite(path, text)`; if you cannot find the sentence, the limit is not
stated and the case stays `any` (and the missing sentence may be your first finding).

## 3. Build and run the harnesses

```
python -I ${CLAUDE_SKILL_DIR}/scripts/misuse_harness.py emit --module hpke --out DIR
python -I ${CLAUDE_SKILL_DIR}/scripts/misuse_harness.py run --out DIR
```

`emit` writes three harnesses from `templates/`: C (`DIR/c`, CMake with
`add_subdirectory` of the checkout and only the module's targets; the adapter of every function
is generated from the `_spec.py` roles), Rust (`DIR/rust`, a crate with a path dependency on
`src_rust/nc_<module>`; adapters generated from the Rust signatures) and Python (`DIR/python`,
generic, driven by the parameter names). It prints how many functions each harness adapts; a
function without an adapter is listed and its cases give `na:no-adapter`.

`run` builds with at most 2 parallel jobs (`--jobs`) and runs C, Rust and the pure-Python
backend (`--lang c,rust,python-pure,python-native`; `python-native` needs `--native-lib` with
a built `newciphers_native` library). A harness that dies is restarted after the case it died
in, and that case is recorded as a crash. A build takes a few minutes per language for a large
module; on a slow machine, run one language at a time with `--lang`.

## 4. Compare

```
python -I ${CLAUDE_SKILL_DIR}/scripts/misuse_harness.py compare --out DIR
```

Writes `DIR/report.md` and `DIR/report.json`. **Harness errors first**: a baseline refused in
any language means the recipe or an adapter is wrong, and the findings below it are not
reliable. Fix the recipe or the generator, never the expectation.

The finding kinds, from the most serious:

| Kind | Meaning |
|---|---|
| `crash`, `out-of-bounds-write` | the process died, or a C call wrote past its buffer (guard bytes) |
| `empty-secret-accepted` | an empty secret (ikm, key, PSK, seed) was accepted (rule c) |
| `modified-input-accepted` | a one-bit change of an authenticated input was accepted |
| `limit-not-enforced` | a case the cited sentence says must fail succeeded |
| `validation-inconsistent` | a value the module's own validator refuses is accepted by another function of the same language |
| `state-accepted` | a call on a wrong, failed or cleared context succeeded |
| `output-not-cleared` | a failed C call left its output written, or untouched where the module states every output is zeroed |
| `verdict-differs`, `error-code-differs`, `output-differs`, `alias-output-differs` | the languages disagree |
| `valid-input-refused` | a case the cited sentence says must succeed failed |

`report.md` lists behaviour the recipe's `DOCUMENTED` entries name apart, with the sentence that
states it. For each finding: read the cited sentence and the code in each language, then decide
which side is wrong. The sentence can be the stale part.

## 5. Review mode: hold the run against the conformance matrix

```
python -I ${CLAUDE_SKILL_DIR}/scripts/matrix_review.py --module hpke --out DIR
```

Reads `docs/conformance/<module>.md` (the matrix of the skill spec-conformance-audit; read,
never written; `--matrix-git <ref>` reads it from a branch that is not merged yet, `--matrix`
from a file). Exit status 3 says the module has no matrix yet: the review is not possible, run
mode is unaffected. A matrix whose requirements header is not the stable one
(`ID | Section | Level | Party | Requirement | Limit | C | Rust | Python | Verdict`) is an error.

For every row with a limit and a status `enforced`, `not enforced` or `deviates`, the recipe's
`MATRIX` names the cases that probe it, and the review compares the status of each language
cell with what the run observed. It writes `DIR/review.md` and `DIR/review.json`:

| Result | What to do |
|---|---|
| `matrix-differs` | the matrix says `enforced` and the run accepts (or the reverse): either the code regressed or the matrix cell is stale. Report it with the case ids; a stale cell goes to the owner of the matrix |
| `unmapped` | a row has a limit the recipe does not probe: add a `MATRIX` entry (and the cases), or `("untestable", reason)` when no black-box call can reach it (a 2^61-byte limit, a counter at 2^64) |
| `no-case` | the recipe maps the row but no case matched: a limit the tree does not state, or a wrong regex |

## 6. Against an older commit

To show that the skill finds a problem that was fixed later, run steps 2 to 5 with
`--root <worktree>` on a separate worktree at the commit before the fix
(`git worktree add --detach <dir> <commit>`; remove it afterwards). The surface script falls
back to `_spec.py` when the tree predates `nc_exports.txt`. Sentences the old tree lacks are
listed and their rules dropped; rule (c) and the validator cross-check need no sentence.

## 7. Report

Per finding: kind, function, languages, the case id and its inputs (from `cases.txt`), the
cited sentence, and your judgement (bug, documentation gap, or decision to record). Change
library code only when asked; a fix must keep C, Rust and Python the same and add the case as a
test in each language.

## Limits

- Only what a call can express is probed. Rust and Python cannot pass NULL, a wrong buffer
  capacity or an aliased buffer; those cases are `na` there and are C-only by design.
- An `any` case is compared, not judged: three languages that agree on the wrong answer are
  only found where a sentence or a general rule states the right one.
- Expectations come from the tree's own sentences. A limit that is stated nowhere is not
  enforced by this skill; the review mode adds the specification's limits through the matrix.
- Constant time, side channels, concurrency and the randomness source are not tested here
  (`docs/CT_EVIDENCE.md`). Outputs under random inputs (keypair, hedged signing) are compared
  by verdict only.
- The generated harnesses and results are not tests of the repository. Turning a finding into
  a permanent test is a change of the test suites in all three languages.
