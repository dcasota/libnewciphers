# Checks on pull requests

Every pull request is checked by the workflow `.github/workflows/ci.yml` before it can be
merged. The workflow is organised by component: each job says in its name which part of the
repository it covers, a job runs only when its component is affected by the change, and one
last job, **PR CI result**, gives the verdict.

The workflow builds and publishes nothing. Releases are made by `release.yml`, see
[`RELEASING.md`](RELEASING.md).

## Contents

- [When it runs](#when-it-runs)
- [The jobs](#the-jobs)
- [Which change runs which job](#which-change-runs-which-job)
- [Which pull requests can go through together](#which-pull-requests-can-go-through-together)
- [What each job covers and does not cover](#what-each-job-covers-and-does-not-cover)
- [What no job covers](#what-no-job-covers)
- [The workflow integration-hardening](#the-workflow-integration-hardening)
- [The workflow ct-binsec](#the-workflow-ct-binsec)
- [The workflow tpm-seal](#the-workflow-tpm-seal)
- [The workflow interop-openhitls](#the-workflow-interop-openhitls)
- [Known defects found by this workflow](#known-defects-found-by-this-workflow)
- [Measured run](#measured-run)
- [Security of the workflow](#security-of-the-workflow)
- [Repository settings](#repository-settings)
- [Decisions and rejected alternatives](#decisions-and-rejected-alternatives)
- [Maintenance](#maintenance)

## When it runs

| Event | What runs |
|---|---|
| `pull_request` (opened, new commits, reopened) | The jobs of the components the pull request changes, and always `changes`, `Static hygiene` and `PR CI result` |
| `push` to `main` | Everything. It checks the merged state and writes the cache of the OpenSSL builds where every pull request can read it |
| *Run workflow* by hand (`workflow_dispatch`) | Everything, on the chosen branch |

A new push to a pull request cancels the run of the previous push. Runs on `main` are never
cancelled.

GitHub starts no run for a pull request that has a merge conflict with its target branch.

There is no `merge_group` trigger, because the repository has no merge queue and a trigger
that cannot be exercised is not shipped. **If a merge queue is ever enabled, add
`merge_group:` to the `on:` block first:** without it the required check is never reported
for the queue and nothing can be merged (GitHub Docs, "Troubleshooting required status
checks"). The job `changes` already treats every event that is not a pull request as "run
everything".

## The jobs

| Job (name on the pull request) | Component | Runner | Blocks |
|---|---|---|---|
| `changes` | Decides which components the change affects | `ubuntu-24.04` | yes |
| `Static hygiene` | The repository itself: workflows, scripts, generated binding, versions | `ubuntu-24.04` | yes |
| `C library / gcc, linux-x86_64` | C library | `ubuntu-24.04` | yes |
| `C library / clang, linux-x86_64` | C library | `ubuntu-24.04` | yes |
| `C library / gcc, linux-arm64` | C library | `ubuntu-24.04-arm` | yes |
| `C library / MinGW gcc, windows-x86_64` | C library | `windows-2022` | yes |
| `C library / AddressSanitizer, clang, linux-x86_64` | C library, memory errors and leaks | `ubuntu-24.04` | yes |
| `C library / UndefinedBehaviorSanitizer (uov, qruov_spec_kat), ...` | C library, undefined behaviour, the two slowest tests | `ubuntu-24.04` | yes |
| `C library / UndefinedBehaviorSanitizer (all other tests), ...` | C library, undefined behaviour, the other tests (43 in run 51015260380) | `ubuntu-24.04` | yes |
| `Rust port / workspace, Rust 1.100.1 (stable)` | Rust port, every crate of the workspace | `ubuntu-24.04` | yes |
| `Rust port / workspace, Rust 1.83.0 (minimum version)` | Rust port, every crate of the workspace | `ubuntu-24.04` | yes |
| `rustls integration / Rust 1.100.1 (stable)` | `integrations/rustls` | `ubuntu-24.04` | yes |
| `rustls integration / Rust 1.85.0 (minimum version)` | `integrations/rustls` | `ubuntu-24.04` | yes |
| `Python port / native backend, Python 3.14` and `3.11` | Python port through the C library | `ubuntu-24.04` | yes |
| `Python port / pure backend, Python 3.14` and `3.11` | Pure-Python port | `ubuntu-24.04` | yes |
| `OpenSSL provider / OpenSSL system` | `integrations/openssl-provider` against the OpenSSL package of the runner | `ubuntu-24.04` | yes |
| `OpenSSL provider / OpenSSL 3.5.10` | The same against OpenSSL 3.5.10, built from source | `ubuntu-24.04` | yes |
| `OpenSSL provider / OpenSSL 3.6.5`, `4.0.4`, `4.1.1` `(does not block)` | The same against newer OpenSSL series | `ubuntu-24.04` | **no** |
| `PR CI result` | The verdict over all jobs above that block | `ubuntu-24.04` | yes: **the one required check** |

"Blocks: no" means: the entry runs and shows its own result on the pull request, a failure
is marked with a warning on the page of the run, and `PR CI result` does not depend on it.

### Why there is one last job

GitHub treats a job that is skipped by its `if` as passed, so a job that only runs for some
changes can be a required check without leaving the pull request waiting for ever. A whole
workflow that is skipped by a `paths:` filter does the opposite: its checks stay "Pending"
and block the merge (GitHub Docs, "Troubleshooting required status checks", section
"Handling skipped but required checks"). That is why the selection is done by a job
(`changes`) and job-level `if`, not by `paths:`.

The same rule has a trap: a job that needs a **failed** job is skipped too, and skipped
counts as passed. `PR CI result` therefore always runs (`if: always()`) and compares the
result of every job with what `changes` said was needed (`tools/ci/result.py`):

| The job was | Accepted results |
|---|---|
| needed | `success` only |
| not needed | `skipped` (or `success`) |

`failure`, `cancelled`, a missing job, and `skipped` for a needed job all fail the check.
A job that is added to the workflow must be added to the table in `tools/ci/result.py`; the
script fails when it sees a job it does not know.

## Which change runs which job

The mapping is in one place, `tools/ci/changes.sh`. For a pull request the changed files are
taken with plain git from the merge commit GitHub builds (`git diff HEAD^1 HEAD`: the first
parent is the target branch); no API call and no third-party action is involved. The job
writes a table with the result on the page of the run.

| Changed path | C library (7 jobs) | Rust port | rustls | Python port | OpenSSL provider |
|---|---|---|---|---|---|
| `src/`, `include/`, `CMakeLists.txt` | runs | | | runs | runs |
| `tests/kat/` | runs | runs | | runs | |
| `tests/` (the rest) | runs | | | | |
| `src_rust/` | | runs | runs | | |
| `integrations/rustls/` | | | runs | | |
| `src_python/`, `tools/keys/` | | | | runs | |
| `integrations/openssl-provider/` | | | | | runs |
| `.github/`, `tools/ci/` | runs | runs | runs | runs | runs |
| `*.md` anywhere, `docs/`, `LICENSE`, `.gitignore`, `.gitattributes` | | | | | |
| `tools/release/`, `tools/ct/` | | | | | |
| `tools/tpm-seal/` (its own workflow `tpm-seal`) | | | | | |
| anything else | runs | runs | runs | runs | runs |

Why the dependencies are what they are:

- The Python native backend is built from the C sources, and the OpenSSL provider links the
  C library: a change of the C library can break both.
- The three languages read the same known-answer files in `tests/kat/`.
- `integrations/rustls` uses the crates of `src_rust` as path dependencies.
- `src_python/tests/test_keys_env.py` runs `tools/keys/nc_keytool.py`.
- A path the mapping does not know runs everything. A path may only be mapped to "no job"
  when no job can be affected by it.

`tools/release/` and `tools/ct/` are executed by no job here, with one exception:
`tools/release/check_exports.py` runs in the jobs of the C library, so a change of it runs
them. When a pull request changes them, the page of the run says so; start the workflow
`release` by hand on the branch (a dry run, [`RELEASING.md`](RELEASING.md)). A pull request
that changes `src/`, `tests/ct/`, `tools/ct/` or `.github/workflows/ct-evidence.yml` (other than
`*.md` files, which alone do not count) also
starts the separate workflow `ct-evidence`, which runs the constant-time checks on runners of
the release platforms; what it does and what its results mean is in
[`CT_EVIDENCE.md`](CT_EVIDENCE.md), sections 1a and 5e. It is not part of **PR CI result**
and not a required check. Its entry `ct_check under Valgrind (linux-arm64, gcc, O2)` failed
until the six findings of section 1a were fixed on 2026-12-22; since then every job of it has
passed (run 51015260371, the head of pull request #13). It does not run on a push to `main`:
after a merge that changes code which depends on the processor, start it by hand on `main`
(*Run workflow*).

## Which pull requests can go through together

Two pull requests can be reviewed and merged independently of each other when the sets of
jobs they run do not overlap: neither can change the result of a job of the other. The page
of each run shows the set in the table of the job `changes`.

| Pull request changes only | Jobs that run | Independent of |
|---|---|---|
| `integrations/openssl-provider/` | OpenSSL provider | Rust, rustls, Python and C-library changes that do not touch `src/`, `include/`, `CMakeLists.txt` |
| `src_rust/` | Rust port, rustls integration | C library, Python port, OpenSSL provider |
| `src_python/` | Python port | C library, Rust port, rustls, OpenSSL provider |
| `integrations/rustls/` | rustls integration | everything except `src_rust/` |
| documentation | none (hygiene only) | everything |

A pull request that changes `src/` or `include/` is **not** independent of a Python or
provider pull request: it runs their jobs too, because they build on the C library. A pull
request that changes one thing in C, Rust and Python at once (the usual shape of a change
of an algorithm, or new vectors in `tests/kat/` with the test code of three languages) runs
nearly everything and overlaps with every other pull request of that kind.

What the workflow does not do: it tests each pull request merged with the target branch as
it was when the run started. Two pull requests that both pass can still break `main`
together. The run on `main` after each merge shows that. Branch protection prevents it: a
pull request must be up to date with `main` before it can be merged, so one that has fallen
behind is rebased and checked again, and the state that was tested is the state that lands
(see [Repository settings](#repository-settings)). Pull requests whose sets of jobs do not
overlap can therefore be reviewed together, but they are merged one after the other, each
after a passing run on the current `main`.

## What each job covers and does not cover

### C library

Covers: the whole tree with `-DNC_BUILD_SHARED=ON -DNC_WERROR=ON` and the default options otherwise,
built with Ninja, and the complete suite of `ctest` (37 tests in the measured run below; 47
in each of the four entries in run 51015260380, whose tree is that of `main` at `c0bdb35`), with
four compilers: GCC and clang on Linux x86_64 (the two compilers of the README), GCC on
Linux arm64, MinGW-w64 GCC on Windows x86_64. The compilers and CMake are those of the
runner images; the job writes their versions on the page of the run. The ML-KEM test runs every
vector on the native (assembly) build and on the portable build of `nc_mlkem` where the runner's
processor has AVX2 or Neon; `ctest` shows a test's output only when it fails, so the log of a
passing job does not say which builds ran (the release dry run keeps every test's output).
The job configures with `-DNC_HASH_REQUIRE_DISASM_AUDIT=ON`, so the ctest `hash_hw_disasm` (the
machine-code audit of the hardware SHA-256 compression, `tools/ct/disasm_audit.py`) and
`slhdsa_hw_disasm` (no SHA-256 instruction in `libnc_slhdsa.a`) run in all
four entries and the configuration fails if Python 3 or a disassembler is missing; the release
build sets the same option (`tools/release/build.sh`).
After the tests, `tools/release/check_exports.py` compares the export table of the shared
library with `src/common/nc_exports.txt`, the public functions of `include/nc_*.h`: it fails on
any exported name that is not in the list and on any listed function that is not exported
(Windows: `objdump -p` of the MinGW installation of the compiler; Linux: `nm -D` of binutils).
The ctest `mldsa_stack` (key generation, signing and verification of ML-DSA on a thread with a
small, fixed stack, `tests/test_mldsa_stack.c`) is part of the suite; a step after the tests
prints its output, the measured stack peaks, and runs it once more in a Debug build (`-O0`) of
`nc_mldsa` alone (`-DNC_ONLY=mldsa`), because an unoptimised build can need more stack.

Does not cover:

- **FAEST code that the runners do not select.** The library chooses its FAEST
  implementation by the processor of the runner; the test forces the others that the runner
  can execute and prints what it ran (`src/faest/README.md`). The opt-in VAES code
  (`NC_FAEST_VAES`) is not built here.
- **macOS, Windows on arm64, and the release compiler (zig).** They are built and tested by
  the dry run of the release workflow only. Start it before merging a change of
  platform-specific code (random numbers, hardware AES, build files).
- Options other than the defaults (`NC_QRUOV_SPEC_COMPAT`, the key-generation consistency
  tests, `NC_AEAD_HWACCEL=OFF`, ...), `NC_FULL_KAT=1`, the install rules and the CMake
  package, the library as a subproject.
- Warnings beyond the default set of each compiler. The jobs build with `-DNC_WERROR=ON`
  (`-Werror`: any compiler warning fails the build; the count is still written on the page
  of the run), but the build adds no `-Wall` or `-Wextra`, because the library does not set
  warning options (README, "Build options"); the OpenSSL provider sets its own
  (`-Wall -Wextra -Wpedantic -Wshadow`). See
  [Compiler warnings on Linux](#compiler-warnings-on-linux-fixed).
- Timing. No job measures or checks constant-time behaviour.

### C library under the sanitizers

Covers: the complete suite (35 tests in the measured run, 45 in run 51015260380: without
the shared library there are no `*_shared` tests) built with clang, `-O2 -g` and `-DNC_WERROR=ON`, once with `-fsanitize=address` (memory errors; leak
detection on) and once with `-fsanitize=undefined`. Nothing is left out. The suite under
UndefinedBehaviorSanitizer is spread over two runners, because the tests `uov` and
`qruov_spec_kat` took 17 to 18 minutes each while they shared a runner with the other tests.

- AddressSanitizer: an error ends the test and fails the job.
- UndefinedBehaviorSanitizer: the build recovers after a report, so one run shows every
  finding. `tools/ci/ubsan-report.py` groups the reports by file and kind and compares them
  with `tools/ci/ubsan-known.txt`. A finding that is not in that file fails the job; the
  known ones are listed on the page of every run and do not fail it.

Does not cover: MemorySanitizer and ThreadSanitizer; GCC's sanitizers; the Python native
library and the OpenSSL provider (their own code is not built with a sanitizer here); code
paths the tests do not reach.

The AddressSanitizer entry and the UndefinedBehaviorSanitizer entry of the other tests also
print the output of the ctest `mldsa_stack`, the stack peaks of ML-DSA under the sanitizer.

**Classic McEliece in the C jobs.** The ten ctests `mceliece_<set>` (`tests/test_mceliece.c`)
regenerate the official known answers, and their time is mostly key generation. In the four
entries of "C library" (Release builds) every test runs all 10 records of its set and compares
the SHA-256 of the whole regenerated `.rsp` with that of the official file. The three sanitizer
entries set `NC_MCELIECE_KAT_RECORDS=2` (`.github/workflows/ci.yml`): each test regenerates the
first 2 records only, field by field, without the whole-file digest; the round trips, the
rejection, padding, RNG-failure and allocation-failure checks run in full. The ten tests run
in the AddressSanitizer entry and in the UndefinedBehaviorSanitizer entry of the other tests.
The release workflow runs all 10 records on every platform (`tools/release/run_tests.py`).

### Rust port

Covers: `cargo test --workspace --release --locked` in `src_rust`, that is every crate of
the workspace, with Rust 1.100.1 (the stable release when the workflow was written) and
with Rust 1.83.0 (the minimum version three crates declare). `--locked` fails when
`Cargo.lock` does not match the manifests. The stable entry also runs `cargo fmt --all --
--check` with the rustfmt of Rust 1.100.1 and `rustfmt --edition 2021 --check` on
`nc_snova/src/snova_core.rs` (included with `include!`, which `cargo fmt` does not follow).
There is no `rustfmt.toml`: the default style applies. Only one pinned rustfmt decides,
because rustfmt releases differ in details (rustfmt of Rust 1.97.0 lays out macro calls with
a doc comment differently from the one of 1.100.1); raising the stable version can therefore
need a `cargo fmt` run in the same change. Excluded from formatting, with
`#[rustfmt::skip]`: the fiat-crypto files of `nc_ecdh` and `nc_x25519` (byte-identical
upstream copies whose SHA-256 is recorded next to them) and the constant tables of FAEST,
SNOVA and MAYO (one row of the C source per line). `nc_keys/src/alg_table.rs` is generated
by `src/keys/tools/gen_algs.py` in rustfmt's layout and is checked like any other file.
Both entries run `cargo clippy --workspace --all-targets --locked -- -D warnings`, each with
the clippy of its own release (the lints differ between releases). `src_rust/clippy.toml`
sets `msrv = "1.83"`, so that clippy proposes no API newer than the minimum version (for
example `as_chunks` or `is_multiple_of`). No lint group is switched off for a crate as a
whole by this check; where a lint is allowed, the attribute sits on the item and gives its
reason on the same or the line before. The allowances are: `clippy::needless_range_loop` on
three matrix computations of the SQIsign LLL code and on one loop whose index changes in its
body (a false positive), `clippy::too_many_arguments` on functions whose parameters are those
of RFC 9180 or of the C function they port, `clippy::large_enum_variant` on two cipher enums
(boxing would move round keys to the heap), `clippy::module_inception` on two SQIsign modules
named after their C files, and `clippy::duplicate_mod` on the shared SQIsign sources that
each security level compiles with its own parameters. Allowances that were in the tree
before stay: the crate-level `clippy::needless_range_loop` of `nc_faest`, the module-level
ones of `nc_sqisign` (`mp`: index loops and argument counts; `ec`, `hd`: `needless_return`
and argument counts; `verification`: `needless_return`), and `clippy::all` on generated
or vendored code (fiat-crypto, the SQIsign field files).

After the tests, both entries run the ML-DSA stack test `nc_mldsa/tests/stack.rs` with its
ignored measurement (`measure_stack_peaks`, which bisects the thread stack size each operation
needs and prints it), once at opt-level 0 and once in release.

The BINSEC drivers in `src_rust/ct_binsec/checkct` are a workspace of their own and not a
member of `src_rust` (whose members are `nc_*`): this job neither builds, tests, formats nor
lints them. The workflow `ct-binsec` builds them.

Does not cover: the other ignored tests (the FAEST tests with all 100 records); `NC_FULL_KAT=1`;
cargo features that are off by default (clippy runs on the default features too); `cargo
audit`; other targets than Linux x86_64; Rust versions between the two; timing.

### rustls integration

Covers: `cargo test --release --locked` in `integrations/rustls`, with Rust 1.100.1 and
with Rust 1.85.0 (the minimum version its manifest declares); `cargo fmt -- --check` with
the rustfmt of Rust 1.100.1 (stable entry only, as for the Rust port); `cargo clippy
--all-targets --locked -- -D warnings` on both entries. The crate declares `rust-version =
"1.85"`, which clippy takes as its minimum version. The `src_rust` crates it depends on are
linted in the Rust port job, not here.

Does not cover: the six tests against an installed OpenSSL, which are opt-in and ignored by
default; the documentation example that is not compiled.

### Python port

Covers, on Python 3.14 and on Python 3.11 (the newest and the oldest version
`src_python/pyproject.toml` names; the patch release is the one `actions/setup-python`
provides and is written on the page of the run):

- `native`: the shared library is built from the C sources with `native/build.py --no-spec`
  (this compares the committed binding with the headers), it must load
  (`backend.require_native()`), `tests.test_native_backend` must pass in the strict default
  mode without a skipped test, and the complete suite must pass with
  `NEWCIPHERS_BACKEND=native+reference`, where the two test files of the native backend may
  not skip anything.
- `pure`: the complete suite with `NEWCIPHERS_BACKEND=pure`, without
  `test_native_backend.py` and `test_native_cross.py`: without the shared library they would
  only skip themselves, and the `native` entries run them.

The suites run one process per test file, four files at a time (`tools/ci/py-suite.sh`,
which runs `python -m unittest discover -s tests -p <file>` for each file); a file that
runs no test fails.

Does not cover: `NC_FULL_KAT=1` (the 8 tests that are skipped without it); Python 3.12 and
3.13; `pip install .` and wheels; Windows and macOS (the release workflow runs the native
suites there); the timing checks of `native/ct_timing.py`.

### OpenSSL provider

Covers: the provider built with GCC and `-DNC_WERROR=ON` (a warning in the provider, its
tests or the library parts it builds fails the entry) against one OpenSSL per entry, and its four tests
(`evp`, `tls`, `cli`, `python`).

| Entry | OpenSSL | Blocks | Why |
|---|---|---|---|
| `system` | The package of the runner image (Ubuntu 24.04: 3.0.13 in the measured run) | yes | The oldest series the provider supports, as a distribution ships it, and the only entry where the Python test loads the provider: Python's `ssl` module uses this OpenSSL |
| `3.5.10` | Built from the release archive | yes | The long-term-support series; the only blocking entry where no part of `evp`, `tls` and `cli` is skipped |
| `3.6.5`, `4.0.4`, `4.1.1` | Built from the release archive | no | Series the page of the provider lists as not tested. They are here so that their state is seen on every pull request |

The archives are the ones of the releases on GitHub (the download links of
openssl-library.org lead there), checked against a pinned SHA-256. An OpenSSL build is
OpenSSL's default configuration as a shared library, without OpenSSL's own test programs,
and is cached per version.

Does not cover: OpenSSL 3.0 to 3.4 built from source (the page of the provider lists the
versions that were tested by hand); the Python test with the provider on OpenSSL 3.5 or
later (the Python of the runner uses OpenSSL 3.0); clang; Windows and macOS; sanitizers;
`-DNCPROV_USE_INSTALLED_NEWCIPHERS=ON`. A newer OpenSSL is added with one line in the
matrix of the job (version and SHA-256). OpenSSL 3.0 to 3.4, clang and the sanitizers are
covered by the separate workflow `integration-hardening`, which is not a check of the pull
request (see [below](#the-workflow-integration-hardening)).

### Static hygiene

Covers:

- `actionlint` 1.7.12 on all workflows, with `shellcheck` 0.11.0 on their shell steps;
- `shellcheck` 0.11.0 on every shell script of the repository (every tracked `*.sh` file:
  `tools/ci/`, `tools/release/`, `tools/ct/` and the test scripts under `integrations/`);
- `tools/ci/check-tree.sh`: no template placeholder (a name between two pairs of at-signs)
  in a tracked text file; the same version in `CMakeLists.txt`,
  `src_python/newciphers/__init__.py` and every `src_rust/nc_*/Cargo.toml`; every action in
  every workflow pinned to a full commit id with a version comment; no workflow uses the
  event `pull_request_target`; the test-vector coverage inventory holds; the conformance
  matrices `docs/conformance/*.md` are consistent and every line they cite is unchanged;
  every exported C function has a Rust and a Python counterpart or a recorded reason; every
  upstream pin of `.claude/skills/upstream-drift-review/reference/upstreams.yml` is written in
  the README it cites, every vendored directory has a pin, and the review ledger is
  well-formed (offline);
- `src_python/native/gen_bindings.py --check`: the committed binding and the export list of
  the shared library (`src/common/nc_exports.txt`) are what the generator derives from the C
  headers (same API hash).

Does not cover: shell code that is neither in a `*.sh` file nor in a workflow step (the step
finds scripts by that name only); formatting of C, Python or Rust code; spelling; links in
the documentation.

## What no job covers

- macOS, Windows on arm64 and the release compiler: the dry run of the release workflow.
- Timing side channels: Valgrind and dudect are not part of this workflow. They are run by
  hand or by the workflow `ct-evidence` (`.github/workflows/ct-evidence.yml`, started by
  hand, and by pull requests that change the library sources or the timing harness), see
  [`CT_EVIDENCE.md`](CT_EVIDENCE.md). The BINSEC analysis of the Rust ML-DSA code is the
  workflow `ct-binsec`, section [The workflow ct-binsec](#the-workflow-ct-binsec).
- `tools/release/` and `tools/ct/` themselves.
- Performance.
- The OpenSSL provider against OpenSSL 3.0 to 3.4 built from source, with clang, and under
  ThreadSanitizer and AddressSanitizer: the workflow `integration-hardening`, next section.

## The workflow integration-hardening

`.github/workflows/integration-hardening.yml` runs the run parts of the skill
`.claude/skills/integration-hardening` (procedure and how to read a failure: its `SKILL.md`).
It is **not a required check and must not become one**: it reports on OpenSSL releases the
provider does not promise to support, so a new OpenSSL release can turn it red without a
change in this repository. Nothing in `ci.yml` and in "PR CI result" depends on it.

When it runs: weekly (Monday 03:23 UTC), by hand (`workflow_dispatch`, once the file is on
the default branch), and on pull requests that change `integrations/openssl-provider/`, the
skill, the workflow itself, `tools/ci/build-openssl.sh` or `tools/ci/fetch.sh`. Not on
pushes.

| Job | What |
|---|---|
| `plan` | reads the matrix from `reference/matrix.json` of the skill (seven OpenSSL series, the newest release of each, with the SHA-256 of the release archive; two compilers; the sanitizer versions) |
| `shared-state audit` | `scripts/shared_state.py --check`: writes to a reference-counted provider key that an entry point can reach after the key is shared; fails on a row that is not judged |
| `OpenSSL <version> (<variant>)` | one OpenSSL build per version (cached, the same cache key as the job `openssl-provider` above, so both workflows share it), and for 3.5.10 and 4.1.1 two builds with clang and the sanitizer itself (`-fsanitize=thread`; `enable-asan enable-ubsan`), so that ThreadSanitizer sees the atomics and locks inside libcrypto |
| `provider / OpenSSL <version> / gcc, clang` | the provider and its four tests with `-DNC_WERROR=ON`, then the offered-surface probe |
| `provider / OpenSSL <version> / tsan, asan` | provider, library and tests built with clang and the sanitizer: `test_evp` in its quick form (with the concurrent mutator test of the immutable keys) and `test_tls`; any report fails the cell |
| `report` | the table of all cells, the interface diff between the versions, and the offered-surface comparison with OpenSSL's own implementation (`scripts/surface_diff.py --check`; fails on a difference that is not judged) |

Exceptions, each with its reason in the skill's reference files: the OpenSSL 3.5.10 build
for AddressSanitizer + UndefinedBehaviorSanitizer leaves out `-fsanitize=function`, because
OpenSSL 3.5.10 itself stops in its own `openssl version` with an indirect call through a
wrong function type (`crypto/stack/stack.c:440`, `module_free`); the provider, the library
and the tests keep the full `-fsanitize=undefined`. No ThreadSanitizer suppression is active.

## The workflow ct-binsec

`.github/workflows/ct-binsec.yml` verifies the machine code of Rust crates that handle
secrets with BINSEC: for every entry point of the drivers in `src_rust/ct_binsec/checkct` it
decides, for all values of the inputs marked secret, whether a branch, a memory address or the
operand of a division depends on them. The drivers: `nc_mldsa_ct` (ML-DSA), `nc_mlkem_ct`
(ML-KEM), `nc_slhdsa_ct` (SLH-DSA), `nc_hqc_ct` (HQC), `nc_sym_ct` (`nc_aead`, `nc_ascon`,
`nc_kdf`, `nc_rijndael256`) and `nc_kex_ct` (`nc_x25519`, X-Wing of `nc_hybrid`, the HPKE key
schedule of `nc_hpke`). What the entry points are, what is proven and what is not:
[`CT_EVIDENCE.md`](CT_EVIDENCE.md), sections 14 (ML-DSA) and 15 (the others). It is **not a required check and must not
become one**, and nothing in `ci.yml` or "PR CI result" depends on it: an analysis can end
"unknown" when a new compiler emits an instruction BINSEC does not decode, which a person has
to read, and the first run on a new runner image builds the tools for 30 to 40 minutes.

When it runs: on pull requests that change `src_rust/**` (the library crates, the drivers and
the checker `src_rust/ct_binsec/binsec_results.py`) or the workflow itself, and by hand
(`workflow_dispatch`, once the file is on the default branch). Not on pushes, not on a
schedule.

| Step | What |
|---|---|
| jobs | `tools`: once per platform, BINSEC from the cache or built and saved (below). `binsec`: one job per driver and platform (6 x 2), started after `tools`, which restores the cache (`fail-on-cache-miss`) and analyses that one driver: it replaces the line `default-members` of `checkct/Cargo.toml` in its checkout with the driver, so that cargo-checkct builds and analyses only it. Every job has its own runner, so the memory limit below holds per runner |
| platforms | `linux-x86_64` (`ubuntu-24.04`, target `x86_64-unknown-linux-musl`) and `linux-arm64` (`ubuntu-24.04-arm`, target `aarch64-unknown-linux-musl`) |
| opam | the release binary of opam 2.6.1, checked against the SHA-256 GitHub publishes for the asset |
| BINSEC | built with opam from the opam-repository at a fixed commit: OCaml 5.4.1, `binsec` 0.11.3, `unisim_archisec` 0.0.14 (the Arm / AArch64 decoder), `bitwuzla-cxx` 0.9.1 (the solver). opam checks the checksum of every source archive (from the opam files of that commit). The opam root is cached under a key that holds every pin and the runner image |
| Rust | the channel of `src_rust/ct_binsec/checkct/rust-toolchain.toml` (1.100.1, the stable release of `ci.yml`) with the two musl targets, by rustup |
| cargo-checkct | `Ledger-Donjon/cargo-checkct` at commit `07b8c87a650aaa132278ec3d78f5738177719233` (fetched by commit and compared after the fetch), built with its own `Cargo.lock` |
| build | `cargo build --release --locked` of the drivers: fails when `src_rust/ct_binsec/checkct/Cargo.lock` is not current |
| analysis | `cargo-checkct run --dir src_rust/ct_binsec --timeout 900 --checks control-flow,memory-access,dividend,divisor --jobs 1`, in a systemd scope with `MemoryMax=12G` and `OOMPolicy=continue`: one analysis at a time, and one that needs more memory is killed and reported as "error" (without the limit, the x86-64 runner was shut down three times). The memory in use is logged every minute; at the end the job prints the kernel and systemd messages (OOM kills) |
| verdict | `src_rust/ct_binsec/binsec_results.py --driver <driver>` compares every result with the section `[<driver>]` of `src_rust/ct_binsec/expected.txt`; the BINSEC addresses of findings are looked up with `addr2line` (function, inlined functions, file and line) |
| artifact | `ct-binsec-<driver>-<platform>`: the log of cargo-checkct, the memory log, the BINSEC scripts it wrote and the analysed driver binary |

The job fails when an entry point does not have its expected result: a finding in an entry
point that is expected to be SECURE, a first finding outside the function `expected.txt`
names, "unknown" (time limit, instruction not decoded) or "error", except where
`expected.txt` allows it: "unknown" for the instructions that BINSEC 0.11.3 does not decode
(`fmov d<n>, d<m>` and `tbl` on AArch64;
`CT_EVIDENCE.md`, section 14) and "error" (memory
limit) for the whole signing functions. cargo-checkct's own table
is on the page of the run, followed by the table of the checker.

**How to read a failure.** The checker prints the address of the first finding and the
functions at it, innermost first, with file and line. A finding in library code that is not a
documented declassification is a constant-time defect of the Rust port; it is fixed in the
library, not by adding a line to `expected.txt`. A line is added to `expected.txt` only for a
value the library declassifies on purpose, with the argument in `CT_EVIDENCE.md`, section 14
or 15.
"unknown" with "unsupported instruction" (or similar) on stderr in the log is a gap of BINSEC,
not of the code: name the instruction in the pull request; do not raise the time limit for
it.

**Maintenance.** opam: `OPAM_VERSION` and the two SHA-256 (`gh api
repos/ocaml/opam/releases/tags/<version> --jq '.assets[] | .name + " " + .digest'`). BINSEC,
its plug-ins, OCaml: the versions in `env` and `OPAM_REPOSITORY_COMMIT` (a commit of
`ocaml/opam-repository` that has them). cargo-checkct: `CARGO_CHECKCT_COMMIT`; read the
changes of `src/run.rs` (the BINSEC options and the script template) and of the driver
template, which `checkct/common/harness.rs` follows. A new driver: a crate `checkct/nc_<x>_ct`
that compiles `common/harness.rs` as its module `harness`, added to `members` and
`default-members` of `checkct/Cargo.toml`, to the `driver` list of the matrix and as a section
of `expected.txt`. A driver that needs a private function of a library module compiles the
module's file into itself (`#[path]`, or `include!` of the copy that `common/include_private.rs`
makes in its build script, inside a module that adds forwarding functions); the library is
not changed. Rust: the channel in `rust-toolchain.toml` and
`RUST_TOOLCHAIN` together. Each change starts a new cache.

## The workflow tpm-seal

`.github/workflows/tpm-seal.yml` builds and tests the optional tool `tools/tpm-seal` (a TPM 2.0
holds the key-encryption key of `nc_keys`; [`tools/tpm-seal/README.md`](../tools/tpm-seal/README.md)).
It is **not a required check**: the tool is not part of the library, and nothing in `ci.yml` and
in **PR CI result** depends on it. `tools/ci/changes.sh` maps `tools/tpm-seal/` to no job of
`ci.yml`; the page of the run says so.

When it runs: on pull requests that change `tools/tpm-seal/`, the workflow itself,
`tools/ci/fetch.sh`, or the library parts the tool builds (`src/keys/`, `src/common/`,
`src/hash/`, `src/kdf/`, `src/aead/`, `src/hpke/`, their headers, `CMakeLists.txt`), and by hand
(`workflow_dispatch`, once the file is on the default branch). Not on pushes.

| Job | What |
|---|---|
| `tpm-seal / swtpm, linux-x86_64` | builds libtpms 0.10.3, swtpm 0.10.2 and tpm2-tss 4.2.3 from their releases into a cached prefix (`tools/tpm-seal/ci/build-deps.sh`; each archive checked by SHA-256 **and** by its OpenPGP signature with the pinned key, pins in `tools/tpm-seal/ci/pins.sh`), builds the tool with `-DNC_WERROR=ON`, and runs `tools/tpm-seal/test/e2e.sh`: swtpm on 127.0.0.1 only, with a state directory under a temporary directory; seal, check, wrap, unwrap with byte-identical round trips; the negative cases (extended PCR, wrong and missing authorization value, AES-128 parent, modified and truncated sealed file, another KEK); a restart of the TPM |

No Windows job: tpm2-tss cannot be built reproducibly there (its TBS interface only through a
Visual Studio solution that needs a file the release does not contain; no vcpkg or MSYS2
package; swtpm does not run on Windows). The tool README, section "Windows", has the details.
The Ubuntu packages the job installs (build tools and development headers) come from the
runner's package mirror and are not pinned, as in the other workflows.

## The workflow interop-openhitls

`.github/workflows/interop-openhitls.yml` checks TLS 1.3 interoperability of both TLS
integrations with [openHiTLS](https://github.com/openHiTLS/openHiTLS), a TLS implementation
that shares no code with libnewciphers, rustls or OpenSSL. It covers the hybrid groups
X25519MLKEM768 (4588), SecP256r1MLKEM768 (4587) and SecP384r1MLKEM1024 (4589) and ML-DSA
certificates with the signature schemes mldsa44, mldsa65 and mldsa87 (0x0904 to 0x0906), in
both directions. It is **not a required check and must not become one**, and nothing in
`ci.yml` or "PR CI result" depends on it: it builds a third-party project at a pre-release
commit, so a failure there needs a person to read it.

When it runs: on pull requests that change `integrations/**`, `tools/ci/interop-openhitls/**`
or the workflow itself; weekly (Monday 04:17 UTC); and by hand (`workflow_dispatch`, once the
file is on the default branch). Not on pushes. One job, `ubuntu-24.04`, about 15 minutes
with a cold cache.

| Step | What |
|---|---|
| openHiTLS | `tools/ci/interop-openhitls/build-openhitls.sh`: `git fetch --depth 1 origin <commit>` from the GitHub mirror (by commit id only, no tags, no submodules), then the fetched commit must be `HITLS_COMMIT` and its tree `HITLS_TREE`; CMake with openHiTLS' default ("full") profile and `-DHITLS_BUILD_EXE=ON` (the command-line tool, option documented in `docs/en/4_User Guide/1_Build and Installation Guide.md` at that commit), installed into a prefix that is cached under a key of commit, tree and the script |
| OpenSSL provider | OpenSSL 3.5.10 from the release archive (`tools/ci/build-openssl.sh`, the cache entry of the provider job in `ci.yml`), `ncprovider.so` built against it |
| rustls provider | Rust 1.100.1 (`tools/ci/install-rust.sh`), `cargo build --release --locked --example interop_peer` in `integrations/rustls` |
| openHiTLS peer | `tools/ci/interop-openhitls/hitls_peer.c` compiled with `-Wall -Wextra -Werror` against the headers and static libraries of the openHiTLS build |
| matrix | `tools/ci/interop-openhitls/run.sh`: makes an ML-DSA-44, -65 and -87 CA and server certificate (`CN=localhost`, SAN `DNS:localhost, IP:127.0.0.1`) with the OpenSSL provider, then runs every case below; the table of results goes to the page of the run |
| artifact | `interop-openhitls-logs`: the output of both sides of every connection and `summary.md` (no keys, no openHiTLS files) |

**The two sides.** libnewciphers: the rustls provider through `integrations/rustls/examples/interop_peer.rs`
(a test-only example; one connection, the key exchange restricted to the groups named on its
command line, the provider's defaults otherwise), or the OpenSSL provider through `openssl
s_server` / `s_client` with ncprovider loaded with `overlap = on` and preferred
(`default_properties = ?provider=ncprovider`), the configuration of
`integrations/openssl-provider/tests/test_cli.sh`. That configuration makes OpenSSL prefer
ncprovider's implementations; the in-process test `test_tls` of the provider is the one that
proves with operation counters which implementation ran, this job does not repeat that.
openHiTLS: `hitls_peer`, or openHiTLS' own `hitls s_server` / `hitls s_client`
(`apps/src/app_server.c`, `app_client.c`). At the pinned commit those two have no option for
the groups or the signature schemes (their option tables) and print only the protocol version
after a handshake. `hitls_peer` is a small program of this repository on openHiTLS' public API
(`HITLS_CFG_SetGroups`, `HITLS_CFG_SetSignature`, `HITLS_GetNegotiateGroup`,
`HITLS_GetPeerSignScheme` / `HITLS_GetLocalSignScheme`), written after openHiTLS' demo
`testcode/demo/example_tls_tls13_hybrid_pq.c`; the tools themselves run with their defaults.

**Cases** (each one TLS 1.3 connection over 127.0.0.1; every server binds to 127.0.0.1 only):

- for each libnewciphers side, each of the three groups and each ML-DSA level: `hitls_peer`
  server with that group and signature scheme against the libnewciphers client, and the
  libnewciphers server against `hitls_peer` client (2 x 3 x 3 x 2 = 36 connections);
- for each libnewciphers side: `hitls s_server` with its defaults and the ML-DSA-65
  certificate against the libnewciphers client restricted to X25519MLKEM768, and the
  libnewciphers server restricted to X25519MLKEM768 against `hitls s_client` with its
  defaults (4 connections);
- negative, for each libnewciphers side: the libnewciphers server takes SecP256r1MLKEM768
  only, `hitls s_client` offers its defaults (X25519MLKEM768 and the classical x25519,
  secp256r1, secp384r1, secp521r1, ffdhe*); and `hitls_peer` server offers X25519MLKEM768
  and x25519, the libnewciphers client SecP256r1MLKEM768 only (4 connections).

**What a pass means.** Not only "connected": the handshake completed on both sides; the
negotiated group and the signature scheme of the server's CertificateVerify are the expected
ones on every side that reports them (`hitls_peer` and `interop_peer` always do, as code
points; `openssl s_client` prints `Negotiated TLS1.3 group` and `Peer signature type`;
`openssl s_server -rev` prints `Peer Temp Key: <group>`, which must name the expected group;
`openssl s_server` in its plain mode and the openHiTLS tools print no group, there the other
side's report counts); the client's certificate check succeeded (`localhost` against the
SAN); and one line of application data went each way, each side printing what it received.
A negative case passes only if both sides report a failed handshake and no side reports a
negotiated group; a classical group in such a report fails the case as a **classical
fallback**.

**Known gaps.** `KNOWN_GAPS` in `run.sh` lists cases that fail for a reason outside
libnewciphers (case id and reason). Such a case is shown as "expected failure"; if it
passes, the run fails, so the list cannot go stale. A failure of any other case is triaged
before anything is changed: a defect of libnewciphers is reported and fixed in its own pull
request, a defect of openHiTLS becomes an entry of `KNOWN_GAPS` with the evidence in this
section (nothing is filed upstream from this repository's automation), a defect of the test
is fixed in the test. The list is empty: see the results below.

### Results

Run [52762118130](https://github.com/dcasota/libnewciphers/actions/runs/52762118130)
(2026-12-30, openHiTLS `15278e2a`, OpenSSL 3.5.10, Rust 1.100.1): **44 of 44 cases pass, no
expected failure.** Every row below holds for both libnewciphers sides (rustls provider and
OpenSSL provider) and both directions; the code points are those both sides reported.

| Group | mldsa44 (0x0904) | mldsa65 (0x0905) | mldsa87 (0x0906) |
|---|---|---|---|
| X25519MLKEM768 (0x11EC) | pass x 4 | pass x 4 | pass x 4 |
| SecP256r1MLKEM768 (0x11EB) | pass x 4 | pass x 4 | pass x 4 |
| SecP384r1MLKEM1024 (0x11ED) | pass x 4 | pass x 4 | pass x 4 |

"x 4": openHiTLS server with the rustls client, rustls server with the openHiTLS client, and
the same two with the OpenSSL provider. Cipher suite in every connection: TLS_AES_256_GCM_SHA384
(0x1302), the first choice of all three implementations. Also passing: `hitls s_server` and
`hitls s_client` with their defaults against both libnewciphers sides (X25519MLKEM768, ML-DSA-65,
4 connections). Negative cases (4), all refused on both sides without a fallback:
rustls server `NoKxGroupsInCommon` and OpenSSL `s_server` `no suitable key share` against
`hitls s_client`'s defaults (which include x25519 and the NIST curves); rustls client
`HandshakeFailure` alert and OpenSSL `s_client` `alert handshake failure` from `hitls_peer`
offering X25519MLKEM768 and x25519. No defect of libnewciphers or of openHiTLS was found; the
failures of the first runs of the job were in the test (the OpenSSL command lines) and are
fixed in it.

### The pin

`HITLS_COMMIT` = `15278e2ad6dbec337515444f4c022df97999270d`, tree
`da767126e53cda6b52455f1b04f4db4a3ad1c2c8`: the commit of the tag `openhitls-0.4.0-alpha21`
of the GitHub mirror (a lightweight tag on `main`, 2026-12-29, "fix(tls): Preserve writes
across send retries"). Verified on 2026-12-30 with `collect.py verify openhitls` (GitHub API:
the commit exists, the tag names it, it is an ancestor of `main`, two commits behind it) and
with `git rev-parse` on a bare clone of the mirror (commit and tree); `build-openhitls.sh`
checks both again after every fetch. The pin is the entry `openhitls` of
`.claude/skills/upstream-drift-review/reference/upstreams.yml` (kind `reference`, source this
workflow), so check 7 of `tools/ci/check-tree.sh` holds the workflow and the pin list
together and the upstream drift review covers openHiTLS like the other upstreams.

Why a pre-release tag and not a release: the newest release, `openhitls-0.3.3`
(`dd08164cb161b3d1ba7253f96db40e726ed921ce`, a commit of 2026-05-27, released on 2026-07-16), has the three hybrid groups but no
ML-DSA signature schemes in TLS (no `CERT_SIG_SCHEME_MLDSA*` in `include/tls/` at that tag;
`tls/config/src/config_sign.c` lists none), so it cannot run half of the matrix. It also lies
on a branch of its own: it is not an ancestor of `main` or of any `openhitls-0.4.0-alpha*` tag,
so "reachable from 0.3.3" cannot hold for any commit with ML-DSA in TLS. The first tag with
the ML-DSA schemes is `openhitls-0.4.0-alpha3`; `alpha21` is the newest tag at the time of the
pin. `hitls version` of the build reports "openHiTLS 0.4.0 31 Mar. 2026".

**To move the pin:** change `HITLS_COMMIT` and `HITLS_TREE` in the workflow, the commit, tag
and date of the entry `openhitls` in `upstreams.yml` and this section together; run
`collect.py verify openhitls` and record the result in the entry's `verified`; the new commit
builds anew (new cache key). Read the upstream changes to `tls/`, `apps/src/app_*.c` and the
build first (upstream-drift-review skill), and re-check `KNOWN_GAPS`.

### Licence and supply chain

**Licence.** openHiTLS is under the Mulan Permissive Software License, Version 2 (Mulan PSL
v2; `LICENSE` of the mirror, SPDX `MulanPSL-2.0`). Its conditions attach to redistribution
(section 4: give recipients a copy of the licence and keep the notices). This job only fetches,
builds and runs openHiTLS inside the runner: no openHiTLS file is committed to this repository,
none is part of a release or of an uploaded artifact (the artifact holds the job's logs), and
the build exists only in the job and in the Actions cache of this repository, which is not a
public download. No Mulan PSL v2 obligation is triggered. `hitls_peer.c` is libnewciphers' own
code under MIT; it includes openHiTLS' public headers only when it is compiled in the job. If
openHiTLS binaries or sources are ever shipped, this has to be revisited.

**Supply chain.** openHiTLS is developed on GitCode (`gitcode.com/openhitls/openhitls`, the
openHiTLS community, started by Huawei); the GitHub repository is a mirror. The job takes the
mirror at one commit id and checks commit and tree after the fetch, so the mirror cannot
substitute other content for the pinned id; it does not show that the mirror equals GitCode,
and the commit is a pre-release. Building openHiTLS runs its CMake files and compiler on the
runner, that is third-party code: the job has a read-only token, no secrets, nothing
it produces is used by another workflow, and it is not a required check, so the most such code
can do is change this job's result or its own cache entry (a cache written by a pull request
is visible to that pull request only). The OpenSSL archive, Rust and Ninja are pinned by
SHA-256 as in `ci.yml`; the actions by commit id.

## Known defects found by this workflow

The first runs of the workflow on the pull request that added it found the following on
`main` (commit `169e56f`). None of them was changed by that pull request.

### The Rust crate `nc_sqisign` did not compile on Linux (fixed)

With Rust 1.83.0 (run 50625174266):

```
error: couldn't read nc_sqisign/src/lvl1/../precomp/p324_3.rs: No such file or directory (os error 2)
  --> nc_sqisign/src/lib.rs:36:13
```

`src_rust/nc_sqisign/src/lib.rs` declared the modules of each level inside an inline module
(`pub mod lvl1 { #[path = "../precomp/p324_3.rs"] mod params; ... }`). In `lib.rs` such a
path is resolved from the directory of the file plus the names of the inline modules as
directories (The Rust Reference, "Modules", "The `path` attribute"), here `src/lvl1/`, which
does not exist. Windows shortens `lvl1/../precomp` without looking at `lvl1`; Linux looks
every part of the path up and fails, and so does macOS by the same rule (not run there). So
`cargo test --workspace` worked on Windows, where the port was developed and tested, and
failed on Linux with Rust 1.83.0 and 1.100.1 before any test ran. The crate is part of
v0.1.0 in this state.

The fix: each level is a file of its own (`src/lvl1.rs`, `lvl3.rs`, `lvl5.rs`), where a
`#[path]` is relative to the directory of that file, and the three paths per level
(`precomp/...`, `gf/...`, `lvlx/mod.rs`) contain no `..`. The public interface of the crate
is unchanged. The rest of the Rust workspace and `integrations/rustls` were searched for
the same kind of assumption (`#[path]` and `include!` paths with `..`, backslashes in
paths, file names that differ from their references in upper and lower case); nothing else
was found.

Consequence in the workflow: while the defect existed, the two blocking Rust entries left
the crate out (`--exclude nc_sqisign`) and a third entry, which did not block, tested the
crate alone and failed. Since the fix the two entries test the whole workspace, and the
third entry is gone.

### Undefined behaviour in third-party scheme code (fixed)

All 35 tests pass under AddressSanitizer without an error or a leak, and under
UndefinedBehaviorSanitizer. UndefinedBehaviorSanitizer (clang 18.1.3) reports four findings,
all in code taken from the submissions (five in the first run: the fifth, the Keccak finding
in FAEST's copy of the same file, went away with the update of FAEST to faest-ref 3.1.0, and
run 50652600171 reports nothing in `src/faest`):

| File | Lines | Report |
|---|---|---|
| `src/sdith/upstream/lib/sha3/opt64/KeccakP-1600-opt64.c` | 140 to 160, 535 | load of misaligned address for type `uint64_t` |
| `src/sdith/upstream/src/ggm.c` | 124, 126 | load of misaligned address for type `const uint64_t` |
| `src/uov/pqov/utils/utils_hash.c` | 185 | applying zero offset to null pointer |
| `src/snova/upstream/symmetric.c` | 81 | null pointer passed as argument 2, which is declared to never be null |

The first two read bytes as 64-bit words through a pointer cast (the XKCP Keccak code in
its 64-bit form, and the GGM tree of SDitH) at addresses that are not multiples of 8. The
third is `out += 0` on a null output pointer of a squeeze of length 0, the fourth
`memcpy(block, in, 0)` with a null input. All four are undefined behaviour by the C
standard. On the processors the library is built for, the compilers in use turn them into
working code, and the tests pass; that is an observation, not a guarantee for other
compilers or options.

Until they were fixed, the four findings were listed in `tools/ci/ubsan-known.txt` (file and
kind of report): shown on the page of every run, without failing the job. Since then the
file has no entry, and any report of UndefinedBehaviorSanitizer fails the job. The analysis
and the fixes, each a local change recorded in the README of the scheme; no change of an
algorithm, all known-answer tests unchanged:

| Finding | What it was | Effect | Upstream | Fix |
|---|---|---|---|---|
| SDitH, XKCP Keccak `KeccakP-1600-opt64.c` | `KeccakP1600_AddLanes` and the two `FastLoop_Absorb` functions (through `addInput` of `KeccakP-1600-64.macros`) read the caller's bytes as `uint64_t` through a pointer cast; `ExtractAndAddLanes` reads and writes the same way. A message or a buffer of the scheme need not be 8-aligned. | No wrong result was seen. A compiler may assume the alignment (for example in vector or paired loads), and on processors that fault on misaligned access (32-bit Arm with `ldm`/`ldrd`, SPARC, MIPS) it is a crash: availability, not confidentiality. | Fixed in XKCP by commit 78477d2 (2026-06-12, `load-store.h`); SDitH v3.0.0 vendors an older XKCP and is unchanged at its latest commit. FAEST's copy is the fixed one. | Lane access through `memcpy` (`nc_xkcp_load64`/`nc_xkcp_store64`, as XKCP's `XKCP_load64`/`XKCP_store64`); `addInput` takes a byte pointer (`loadInputLane`), as in XKCP. Same values, one load or store each. |
| SDitH, GGM tree `ggm.c` | `extract_kappabit_uint` reads `verif_delta0` as `uint64_t` words. In `sdith_verify` that buffer followed the `tau * 4` bytes of `verif_hidden_leaves_idx` without alignment: 4 bytes off for odd `tau` (8 of the 12 sets). Reached from `hidden_leaves_indexes2` and `delta1_from_delta0_ref`. | As above: no wrong result, a possible fault on strict-alignment processors. Verification only; the data is public. | Reported upstream (issue 9 of `sdith/sdith`); open pull request 10 there makes the same change. | `verif_delta0` mapped with alignment 32 in `sdith_verify` and `sdith_verify_tmp_bytes`, like the buffers around it (the scratch area grows by at most 31 bytes). |
| UOV `utils_hash.c` | `src/ov.c` calls `hash_final_digest(NULL, 0, ctx)` to release a hash context; the portable branch then computes `out += 0` on the null pointer. | None in practice (adding 0); it is undefined in C, and a compiler may infer from it that `out` is not null. | Unchanged at the vendored commit, which is upstream's latest. | The addition is skipped when no full block was squeezed. |
| SNOVA `symmetric.c` | `shake256()` copies the last partial input block with `memcpy(block, in, inlen)`; the library's wrapper `nc_snova_api.c` passed an empty message as `(NULL, 0)`. `memcpy` with a null pointer is undefined also for length 0. | None in practice; the same kind of inference as above. | Upstream's own API is not reached with a null message by its harness; upstream code unchanged at its latest commit. | In the library's wrapper (no change of upstream code): a null message of length 0 is passed to `shake256()` as a valid pointer to an empty array. |

### Compiler warnings on Linux (fixed)

`LIMITATIONS.md` reports 0 warnings for MinGW-w64 GCC 13.2, and the Windows entry of the
workflow (MinGW-w64 GCC 14.2.0) has 0 as well. On Linux the build log of run 50652600171
has 0 warnings with GCC 13.3.0 (x86_64 and arm64) and 1298 with clang 18.1.3: 1296 of them
`-Wunknown-warning-option` (a warning option of GCC that clang does not know) and 2
`-Wcomment`. (Before the update of FAEST to faest-ref 3.1.0 both compilers had 25 more, all
`"faest_explicit_bzero" redefined` in FAEST's `compat.h`.) Run 51003523112 (`main` at
`d7053c0`) has the same: 0 with GCC on x86_64, arm64 and MinGW, 1298 with clang in the
entry `clang, linux-x86_64` and in each of the three sanitizer entries, 0 in all five
entries of the OpenSSL provider. (The one warning of the provider's `tests/test_tls.c` with
OpenSSL 4.0.4 and 4.1.1, "assignment discards 'const' qualifier", is no longer there.)

The fixes are in the library's own files, none in vendored code:

- `src/mqom/CMakeLists.txt` gave every MQOM object library `-Wno-stringop-overflow` and
  `-Wno-stringop-overread`, which silence false positives of GCC on the upstream code.
  clang does not know the two options: two warnings for each of the 36 files of each of the
  18 parameter sets, 1296 in all. They are now passed to GCC only. Warning options do not
  change the generated code.
- `tests/test_slhdsa.c` and `tests/test_snova.c`: a file pattern with `/*` in the comment at
  the top of the file (`-Wcomment`); reworded.

Since then the jobs `c`, `c-sanitizers` and `openssl-provider` configure with
`-DNC_WERROR=ON` (option of `CMakeLists.txt` and of `integrations/openssl-provider/CMakeLists.txt`,
`OFF` by default): `-Werror` for GCC and clang on the C sources (and the preprocessed
assembly of the library) of the tree, so a new warning fails the job. The feature checks of
CMake do not get the option.

### Checks that were left out because the tree does not pass them

None at present. The checks once listed here (`cargo fmt --check` in `src_rust` and
`integrations/rustls`, clippy, `shellcheck` on two scripts) are steps of the workflow now.

### Two shell scripts did not pass `shellcheck` (fixed)

shellcheck 0.11.0 reported 12 notes SC2086 (a variable without quotes is split into words
and expanded as a file pattern) in `integrations/rustls/tests/data/gen.sh`, and in
`integrations/openssl-provider/tests/test_cli.sh` six notes SC2086 and two warnings SC2034
(the loop variables `try` and `i` of the function `tls` are not read). The variables in
question are file names made of fixed names, the port number, the protocol option and
the list of further `openssl` options of `tls`.

The fix does not change what the scripts run: the single values are quoted; the further
options (`-sigalgs <name>`, `-mtu 576`, or none) are split at blanks into an array once,
which gives the same words as the unquoted expansion did, without the file-pattern
expansion; the two loops count with `_`. Since then the step "Every tracked shell script"
of the job `hygiene` runs `shellcheck` on every `*.sh` file of the repository
(`git ls-files`), so a new script is checked without a change of the workflow.

## Measured run

**Run times today.** The last 20 successful runs of the workflow before 2026-12-22
09:42 UTC (run 50974918367 to run 51021345885, all of 2026-12-22: 6 on `main` after a merge,
13 on pull requests, 1 started by hand) took **13 minutes 20 seconds to 22 minutes 47
seconds** from the creation of the run to its last update, median 16 minutes 33 seconds; the
6 runs on `main` took 14 minutes 3 seconds to 18 minutes 46 seconds. Every one of them ran
the jobs of the C library (4 also left out the Rust and rustls jobs). The longest job of each
run was a job of the C library, 12 minutes 50 seconds to 16 minutes 59 seconds, most often
`UndefinedBehaviorSanitizer (all other tests)`; the rest of a run's time is waiting for
runners while several runs were active at once. Measured with `gh run list --workflow ci.yml
--status success` and `gh run view <id> --json createdAt,updatedAt,jobs`. The run below is
the first one, from 2026-12-20, when the suite was smaller.

Run [50630987416](https://github.com/dcasota/libnewciphers/actions/runs/50630987416) of
2026-12-20 on the pull request that added the workflow (commit `a4f58ad`; the later commits
of that pull request change documentation only). Every job ran, because the pull request
changes `.github/` and `tools/ci/`. The OpenSSL builds came from the cache; without the
cache, in the first run, an entry that builds OpenSSL took between 2 min 35 s and 3 min 24 s.

**From start to verdict: 10 minutes 54 seconds.**

| Job | Result | Duration | What ran |
|---|---|---|---|
| `changes` | passed | 0:08 | |
| `Static hygiene` | passed | 0:12 | 27 action references pinned; binding up to date, 757 functions, API hash `17597e900f6e8a3d` |
| C library, gcc, linux-x86_64 | passed | 6:08 | 37 of 37 tests |
| C library, clang, linux-x86_64 | passed | 9:21 | 37 of 37 tests |
| C library, gcc, linux-arm64 | passed | 6:09 | 36 of 36 tests (without `faest`) |
| C library, MinGW gcc, windows-x86_64 | passed | 9:21 | 37 of 37 tests |
| C library, AddressSanitizer | passed | 9:44 | 35 of 35 tests, no report |
| C library, UndefinedBehaviorSanitizer, `uov` and `qruov_spec_kat` | passed | 9:20 | 2 of 2 tests; known findings only |
| C library, UndefinedBehaviorSanitizer, all other tests | passed | 10:31 | 33 of 33 tests; known findings only |
| Rust port, workspace without `nc_sqisign`, 1.100.1 (entry of that run, see below) | passed | 10:04 | 647 tests passed, 12 ignored, 0 compiler warnings |
| Rust port, workspace without `nc_sqisign`, 1.83.0 (entry of that run, see below) | passed | 8:10 | 647 tests passed, 12 ignored, 0 compiler warnings |
| Rust port, `nc_sqisign`, 1.100.1 (did not block; entry of that run, see below) | **failed** | 0:24 | did not compile, see above |
| rustls integration, 1.100.1 | passed | 0:56 | 49 tests passed, 7 ignored |
| rustls integration, 1.85.0 | passed | 0:45 | 49 tests passed, 7 ignored |
| Python port, native, 3.14 | passed | 6:22 | 34 tests strict; 597 tests in 28 files, 8 skipped |
| Python port, native, 3.11 | passed | 6:15 | 34 tests strict; 597 tests in 28 files, 8 skipped |
| Python port, pure, 3.14 | passed | 4:30 | 530 tests in 26 files, 8 skipped |
| Python port, pure, 3.11 | passed | 4:55 | 530 tests in 26 files, 8 skipped |
| OpenSSL provider, system (3.0.13) | passed | 0:52 | `evp` 862 checks, 3 parts skipped; `tls` 86, 2 skipped; `cli` 25, 3 skipped; `python` 2 parts skipped |
| OpenSSL provider, 3.5.10 | passed | 1:12 | `evp` 1120 checks, `tls` 239, `cli` 35, nothing skipped; `python` 2 parts skipped |
| OpenSSL provider, 3.6.5 (does not block) | passed | 1:10 | as 3.5.10 |
| OpenSSL provider, 4.0.4 (does not block) | passed | 1:16 | as 3.5.10 |
| OpenSSL provider, 4.1.1 (does not block) | passed | 1:17 | as 3.5.10 |
| `PR CI result` | passed | 0:06 | |

The durations vary from run to run with the machine a job gets: in the run before
(50627985153) the two pure-Python entries took 7:24 and 8:01, and the C library with clang
5:35.

Since the Project Wycheproof vectors of ML-KEM and ML-DSA are in the suites (run 50645504726
of 2026-12-20, commit `9a571e5`, every job passed): the Python suites have 605 tests in 28
files with the native backend and 538 in 26 files with the pure backend, 8 skipped in each.
`test_mldsa.py` is now the longest file of the pure entries, 316 s on Python 3.14 and 273 s
on 3.11, of 388 s and 317 s for the whole suite (job durations 6:40 and 5:25); with the
native backend it takes 3.3 s and 2.1 s. These vectors are not cut and not put behind
`NC_FULL_KAT` (`src_python/PORTING.md`). The Rust entries ran 724 tests.

### The Rust entries since the fix of `nc_sqisign`

The three Rust rows above are the entries as they were in that run. Since the fix of
`nc_sqisign` (see [Known defects](#known-defects-found-by-this-workflow)) there are two,
and both test the whole workspace. Measured in run
[50639150601](https://github.com/dcasota/libnewciphers/actions/runs/50639150601) of
2026-12-20 on the pull request with the fix (commit `d29924a`; the later commit of that pull
request changes documentation only):

| Job | Result | Duration | What ran |
|---|---|---|---|
| Rust port, workspace, 1.100.1 | passed | 11:49 | 77 groups of tests: 717 tests passed, 12 ignored, 0 compiler warnings |
| Rust port, workspace, 1.83.0 | passed | 8:49 | 77 groups of tests: 717 tests passed, 12 ignored, 0 compiler warnings |

The 70 tests of `nc_sqisign` (42 unit tests, 27 in `tests/kat.rs`, 1 documentation test) are
the difference to the 647 above; the two test programs of the crate ran for 33 s and 41 s
with Rust 1.100.1 and for 28 s and 32 s with Rust 1.83.0. The run before on the same pull
request (50636620053, commit `4b95434`, the same tests) took 7:38 and 7:29 for the two
entries, so the difference between the two versions and to the durations in the table
above is that of the machines, not of the crate. In both runs every other job passed as
well, and the Rust entries were not the longest jobs: from start to verdict the runs took
15 minutes 43 seconds and 15 minutes 8 seconds, each bounded by a job of the C library.

The skipped parts of the provider tests are the ones the tests announce: with OpenSSL 3.0
everything that needs OpenSSL's own post-quantum implementation as the other side (3.5 or
later) and ML-DSA certificates in TLS (3.2 or later); with the versions built from source
the provider part of the Python test, because the Python of the runner uses OpenSSL 3.0.13.

So the provider builds and passes its tests against OpenSSL 3.6.5, 4.0.4 and 4.1.1 on
Linux x86_64 with GCC 13.3.0. These entries stay non-blocking until the owner of the
provider decides to support those series.

## Security of the workflow

- **Event.** `pull_request`, never `pull_request_target`. For a pull request from a fork
  GitHub gives the run a read-only token and no secrets (GitHub Docs, "Events that trigger
  workflows"). The workflow uses no secret at all.
- **Token.** `permissions: contents: read` for the whole workflow; no job asks for more.
  Checkout does not leave the token in the work tree (`persist-credentials: false`).
- **Actions.** Four, all by GitHub (`actions/checkout`, `setup-python`, `cache`,
  `upload-artifact`), each pinned to the full commit id of a release that runs on Node.js
  24. No third-party action. `check-tree.sh` fails on a reference that is not pinned.
- **Downloads.** Every downloaded tool is pinned by version and SHA-256 and refused when
  the hash differs: Ninja through pip's `--require-hashes`
  (`tools/ci/requirements-ninja.txt`); Rust, OpenSSL, actionlint and shellcheck through
  `tools/ci/fetch.sh`. Rust is installed from the standalone archive of the release, not
  with rustup, which takes its hashes from a manifest it downloads itself. The crates come
  from crates.io with the checksums of the committed lock files (`--locked`).
- **Not pinned:** the runner images and what they contain (GCC, clang, MinGW-w64, CMake,
  the system OpenSSL and its Python), and the patch release of Python that
  `actions/setup-python` provides for `3.11`, `3.12` and `3.14`. The jobs write the
  versions they used on the page of the run.
- **Expressions.** No workflow expression is expanded inside a shell command; values reach
  the scripts through environment variables. File names of a pull request are shown on
  the page of the run with every unusual character replaced.
- **Cache.** Only the OpenSSL builds are cached. A cache written by the run of a pull
  request can be read by later runs of the same pull request only; the caches every pull
  request reads are written by runs on `main`.
- **The limit of every pull-request workflow.** The workflow and its scripts are taken
  from the pull request itself. A pull request can therefore change what is checked,
  including `tools/ci/changes.sh` and `tools/ci/result.py`. Such a change is visible in the
  diff (and makes every job run), but only a reviewer can refuse it. See the next section.

## Repository settings

The settings that are applied, read on 2026-12-22 with
`gh api repos/dcasota/libnewciphers/branches/main/protection`,
`gh api repos/dcasota/libnewciphers/rulesets/30054078` and
`gh api repos/dcasota/libnewciphers/actions/permissions/...`. They are configured in the
settings of the repository, not by any workflow; read them again with the same commands
before relying on this table.

Branch protection of `main`:

| Setting | Applied | What it does |
|---|---|---|
| Require a pull request before merging | on, 0 approvals required, stale approvals dismissed on a new push | Nothing reaches `main` except through a pull request, and so not without its checks. No approval is required: the repository has one person with write access, its owner |
| Required status checks | **`PR CI result` only**, and only when reported by the app GitHub Actions (app id 15368) | A pull request can be merged only when this one check has passed on its head. The other jobs are not required one by one: their names change with the matrix, and the non-blocking entries would block. Because the source of the check is fixed, a status with the same name posted by anything else does not count |
| Require branches to be up to date before merging (`strict`) | on (since 2026-12-22) | A pull request that is behind `main` cannot be merged; it has to be brought up to date (rebased) and its run has to pass again. So the state that was tested is the state that lands, and two pull requests that each pass cannot break `main` together. The cost is one more run per pull request whenever another one was merged first: in the 20 runs measured below, 13 minutes 20 seconds to 22 minutes 47 seconds, median 16 minutes 33 seconds. A merge queue, which would batch this, cannot be enabled for a repository owned by a user account |
| Require conversation resolution before merging | on | Every review thread on the pull request must be marked resolved before it can be merged |
| Do not allow bypassing the above settings (`enforce_admins`) | on | The rules apply to the owner and administrators as well: no direct push to `main`, no merge without the passing check |
| Require linear history | on | `main` has no merge commits; a pull request is merged by squash or by rebase (the repository also allows merge commits, which this setting refuses for `main`). Every commit of `main` is then a commit of a pull request, which is what `git bisect` and the release notes, generated from the commits since the last tag, need |
| Allow force pushes, allow deletions | off | `main` cannot be rewritten or deleted |
| Require signed commits | off | |
| Require review from Code Owners | off | The repository has no `CODEOWNERS` file |

Not required checks: the workflows `ct-evidence`, `ct-binsec` (section [The workflow
ct-binsec](#the-workflow-ct-binsec)) and `release`. `ct-evidence` runs on a pull
request that changes `src/`, `tests/ct/`, `tools/ct/` or its own file (a change of `*.md` files
only does not count), and when started by
hand; it does **not** run on a push to `main`. After a merge that changes code which depends on
the processor (hardware AES, assembly, CPU dispatch, random numbers), start it by hand on
`main`. `release` runs on a pushed tag `v*` and when started by hand (a dry run, see
[`RELEASING.md`](RELEASING.md)).

Ruleset "release tags are immutable" (id 30054078), active, for the tags `refs/tags/v*`,
with nobody allowed to bypass it:

| Rule | What it does |
|---|---|
| Restrict deletions | A tag `v*` cannot be deleted |
| Restrict updates | A tag `v*` cannot be moved to another commit |
| Block force pushes | A tag `v*` cannot be overwritten by a force push |

Creating a tag `v*` is not restricted by the ruleset: anyone with write access can push one
and so start the workflow `release`. Today that is the owner only.

Settings of Actions:

| Setting | Applied | What it does |
|---|---|---|
| Default workflow permissions | read | The token of a run can read the repository and nothing more, unless a workflow asks for more; the three workflows state `contents: read` themselves, and only the publishing job of `release` asks for write access |
| Allow GitHub Actions to create and approve pull requests | off | A workflow cannot open or approve a pull request |
| Approval of runs of fork pull requests | first-time contributors | The run of a pull request from a fork by someone who has not contributed before waits until the owner approves it. Such a run gets a read-only token and no secrets in any case; the approval protects runner time |
| Allowed actions | all; pinning to a commit id is not enforced by GitHub | `tools/ci/check-tree.sh` enforces it instead: the hygiene job fails on an action reference that is not a full commit id |

## Decisions and rejected alternatives

- **Path selection by a job and job-level `if`, not by `paths:`.** A workflow skipped by
  `paths:` leaves a required check pending for ever. Rejected as well: a third-party
  "paths filter" action (one more dependency with access to the run, for what one
  `git diff` does) and the GitHub API (needs a token permission for nothing).
- **One required check.** Rejected: requiring every job. The names of matrix jobs are part
  of the required-check configuration and would have to be changed with every change of a
  matrix.
- **`push` to `main` as a trigger.** Kept: it checks the merged state and writes the cache
  the pull requests read.
- **No `merge_group` trigger.** The repository has no merge queue; see
  [When it runs](#when-it-runs).
- **Windows (MinGW-w64) is in, macOS is not.** The Windows entry passed the complete suite
  in the first run and takes about as long as the Linux entries (9 to 15 minutes in three
  runs), and Windows has the most code of its own (random numbers, the AES of FAEST through
  Windows CNG). macOS and Windows on arm64 stay in the release dry run: they would add
  runners to every pull request for platforms whose own code is small, and the release
  workflow tests them with the compiler the binaries are really built with.
- **Linux arm64 is in.** It is the only job that builds and runs the library on an arm64
  processor on a pull request, and it takes no longer than the x86_64 entries. Until FAEST
  was updated to faest-ref 3.1.0 (2026-12-20) it left out the test `faest`, which took more
  than an hour there without hardware AES; the results recorded in this document are from
  that time.
- **Sanitizers in separate builds, and the suite under UndefinedBehaviorSanitizer on two
  runners.** One build with both sanitizers ran the suite in 19 minutes (job 23.5 minutes,
  run 50625174266), UndefinedBehaviorSanitizer alone on one runner as well (job 24 minutes,
  run 50627985153). Rejected: leaving out the two slow tests. Nothing is left out now.
- **Known findings of UndefinedBehaviorSanitizer are listed, the job stays blocking.**
  Rejected: making the job non-blocking (new undefined behaviour would then pass), and
  switching off the alignment check (it would hide the same class of defect in new code).
- **Rust without rustup.** See [Security of the workflow](#security-of-the-workflow). The
  price: the version and its SHA-256 are changed by hand.
- **Pinned "stable" instead of the moving `stable`.** A new Rust release cannot break an
  unrelated pull request. The price: somebody has to raise the version.
- **The Python suites one process per file.** In one process the pure suite takes about
  20 minutes on a developer machine according to the README; file by file on four
  processors it took 4.5 to 8 minutes in the runs above.
- **No cache for cargo.** The workspace has one third-party crate; a cache would add a
  place where a build can differ for little time saved.
- **OpenSSL 3.6, 4.0 and 4.1 as non-blocking entries.** They pass today. They do not block
  because the provider has not been declared as supporting them.

## Maintenance

- **An action:** take the commit of the new release tag
  (`gh api repos/actions/<name>/commits/<tag> --jq .sha`), change commit id and comment
  together, in both workflows.
- **Rust:** the version and the SHA-256 of
  `https://static.rust-lang.org/dist/rust-<version>-x86_64-unknown-linux-gnu.tar.xz`
  (published next to it as `.sha256`) in the matrices of the jobs `rust` and `rustls`. The
  minimum versions change only together with `rust-version` in the manifests.
- **OpenSSL:** the version and the SHA-256 of `openssl-<version>.tar.gz` (published in the
  release on GitHub as `.sha256`) in the matrix of the job `openssl-provider`.
- **actionlint, shellcheck:** version and SHA-256 in the `env` block of the job `hygiene`.
- **Ninja:** `tools/ci/requirements-ninja.txt`, with the digests PyPI publishes for the
  wheels.
- **A new job:** add it to `needs` of the job `result` and to the table in
  `tools/ci/result.py`, and to the mapping in `tools/ci/changes.sh` if it belongs to a new
  component.
- **A new top-level directory:** add it to the mapping in `tools/ci/changes.sh`; until then
  a change in it runs everything.
