---
name: integration-hardening
description: Harden the OpenSSL provider of libnewciphers (integrations/openssl-provider) where it meets its host - audit by reading which writes to shared reference-counted key objects can happen while other holders use them, propose life-cycle and concurrent mutator tests, compare the parameters and TLS capabilities it offers with OpenSSL's own implementation, and run (on GitHub, not locally) the build and tests against every OpenSSL series with gcc and clang and under ThreadSanitizer and AddressSanitizer + UBSan. Use after any change under integrations/openssl-provider, when OpenSSL publishes a release, when the integration-hardening workflow fails, or when asked about thread safety, key life cycle, OpenSSL version compatibility or missing provider features (new key parameters, DTLS).
argument-hint: "[audit|tests|surface|matrix|sanitize|all]"
allowed-tools: Bash(python -I "${CLAUDE_SKILL_DIR}/scripts/shared_state.py" *) Bash(python3 -I "${CLAUDE_SKILL_DIR}/scripts/shared_state.py" *) Bash(python -I "${CLAUDE_SKILL_DIR}/scripts/surface_diff.py" *) Bash(python3 -I "${CLAUDE_SKILL_DIR}/scripts/surface_diff.py" *)
---

# Integration hardening: the OpenSSL provider

Defects that exist only where the library meets a host (skills analysis, items I1 to I4):
a key object changed while other holders use it, an untested host version, a feature the
host added later and the provider does not offer. Five steps; `$ARGUMENTS` selects them
(default `all`). The deterministic parts are scripts; reading their output and deciding is
yours. Every finding needs `file:line` or a run id; anything without one goes to "open
questions".

All commands run from the repository root. Use `python`, `python3` or `py -3`, Python 3.8 or
newer, always with `-I`. The scripts are in `${CLAUDE_SKILL_DIR}/scripts/`, their inputs and
the judgement files in `${CLAUDE_SKILL_DIR}/reference/` (`reference/README.md` lists them).

**Where things run.** `audit`, `tests` and the reading half of `surface` need no build.
`matrix`, `sanitize` and the probe of `surface` need Linux and many OpenSSL builds: they run
in `.github/workflows/integration-hardening.yml`. Do not start them on a developer machine
unless the user asks and the machine is Linux; never under MinGW (no ThreadSanitizer or
AddressSanitizer there). Starting the workflow (`gh workflow run integration-hardening.yml
--ref <branch>`, possible once the file is on the default branch; a pull request that
touches the provider starts it by itself) is an action with cost: do it only when asked.

## 1. audit (reading only)

```
python -I "${CLAUDE_SKILL_DIR}/scripts/shared_state.py" --check
```

The script finds every struct with a reference count (`NCPROV_KEY`), the up-ref function
and the holder fields that store such references (`ctx->key`), every entry point of an
`OSSL_DISPATCH` table, and every write to a field of the object that an entry point can reach
on an object that is not fresh. Each row has the chain entry point -> calls -> write with
`file:line`, the guards before the write, and the readers of that field on a shared
reference. Its docstring says exactly how it decides. Exit status 1: a row that is not judged.

| Class | Meaning | What to do |
|---|---|---|
| `unguarded` | no top-level refusal before the write: any holder can see the change or read freed memory | a finding (severity: vulnerability if a reader can run at the same time, otherwise correctness); go to step 2 |
| `partial` | refusals exist, none reads the written field | read the function: does every path that reaches the write prove the field is empty? If yes, add a judgement (below); if not, a finding |
| `stale judgement` | the function changed since it was judged | judge it again from the new code |

Then read the "Stated invariants" section: every comment that says immutable, never, only
once and the like, next to the code that writes. A comment that the rows contradict is a
finding of its own (the pre-fix code said "a key pair is immutable" next to an unguarded
`key_clear`).

A judgement goes into `reference/audit-judgements.json` with the function, the field, the
`body_sha256` that `--format json` prints, the status and a reason that cites the lines which
prove it. Never judge a row "not a finding" because a test passes: the tests did not see I1
either.

The script reads C only. The rustls integration (`integrations/rustls/`) is safe Rust plus
whatever `unsafe` it has; for it, list `unsafe` blocks and interior mutability
(`Cell`, `RefCell`, `UnsafeCell`, `Mutex`, atomics) behind `Arc` with grep and read them. Say
in the report that this part was done by reading without a script.

## 2. tests (proposals only)

For every finding of step 1 and every transition of `reference/lifecycle-checklist.md` that
`integrations/openssl-provider/tests/test_evp.c` does not cover, propose:

1. a deterministic life-cycle test (set A, create a context, try to set B, check the result
   and that the context still uses A; the same with the identical value; adding a part);
2. a stress test: N threads use a shared key (encapsulate, decapsulate, sign, verify,
   get-params, export) while one thread keeps calling the writer; it must run in the quick
   form of `test_evp` so that step 5 runs it under both sanitizers.

Write them in the style of the existing `test_immutable_*` functions (`CHECK`, `SKIP` of
`test_common.h`) and show them as a patch. Apply it only after the user agrees. A test that
only passes because of a fix is proposed together with that fix, never alone.

## 3. surface (offered parameters and capabilities)

The probe (`scripts/surface_probe.c`) loads OpenSSL's default provider and ncprovider into
one library context and prints, for every algorithm name both offer, the parameter lists of
key management, KEM and signature (gettable, settable, gen_settable, import, export,
context), and every `TLS-GROUP` and `TLS-SIGALG` capability field. It runs in every gcc cell of
the matrix; the report job of the workflow compares all versions:

```
python -I "${CLAUDE_SKILL_DIR}/scripts/surface_diff.py" --check <surface.tsv of each version>
python -I "${CLAUDE_SKILL_DIR}/scripts/surface_diff.py" --headers 3.5.10=<include dir> 4.1.1=<include dir>
```

To read a run: download its artifacts (`gh run download <run id> --dir <new empty dir>`;
the files are data, read them with `python -I`, run nothing from them). `report.py
--surface-files <dir>` lists the probe files in version order.

| Class | Meaning | What to do |
|---|---|---|
| `only-default` | OpenSSL's own implementation offers a parameter that ncprovider lacks (I4: `security-category` from 3.6 on) | read the OpenSSL source of that version (where the parameter is defined and what it means); either propose the parameter for the provider (behind `#ifdef` of its macro, with a test) or judge it |
| `field` | a TLS capability differs (I3: `tls-min-dtls` -1 against `DTLS1_3_VERSION` on 4.1) | the same: propose the change with a test in `test_tls.c`, or judge it |
| `type` | the same parameter with another data type | a finding: applications reading it get an error |
| `only-ncprovider` | information | none unless the name collides with an OpenSSL name of another meaning |

A judgement (`reference/surface-judgements.json`) is a decision that a difference stays:
name the kind, a regular expression over the algorithm names, the list, the parameter, and a
reason with its evidence (the provider README section that documents the choice, or the
OpenSSL source line that shows the parameter is specific to its implementation). Differences
the provider README already documents as deliberate are judged by citing it; anything else is
an owner decision and reported as such.

`--headers` lists `OSSL_FUNC_*` ids and `OSSL_*` names added or removed between versions: read
every added name that concerns key management, KEM, signature or TLS capabilities and say
whether the provider should offer it.

## 4. matrix (GitHub)

`reference/matrix.json` is the matrix: one entry per OpenSSL series (the newest release of the
series) with the SHA-256 of its release archive, the compilers (gcc, clang), and the
sanitizer versions and modes. `scripts/plan_matrix.py` turns it into the jobs; each cell runs
`scripts/ossl_matrix.sh test <prefix> <cc> <work> <version>` (configure with
`-DNC_WERROR=ON`, build, `ctest`, the surface probe) and writes `result.json`. The report job
prints the table (version x compiler x test: pass / fail with the check count and the first
failing check).

Update the matrix when OpenSSL publishes a release:

1. Read the releases from OpenSSL's own repository: `gh api repos/openssl/openssl/releases
   --paginate --jq '.[] | select(.prerelease == false) | .tag_name'` and the tags
   (`gh api repos/openssl/openssl/git/matching-refs/tags/openssl-`). Do not assume a version
   exists.
2. For each new version take the digest from `openssl-<v>.tar.gz.sha256` of the release and
   compare it with the `digest` the releases API reports for the asset. Both must agree;
   write it into `matrix.json` and the date into `read`.
3. Keep `ci.yml`'s `openssl-provider` entries for the same versions on the same digests (the
   two workflows share the cached builds through the same cache key).
4. A new series gets its own entry; a series that is not tested says so in `not_in_matrix`.

Reading a failure: the table names the first failing check (`FAIL file:line: condition`) or
the first compiler message. Open the cell's `log/` in the artifact. A build failure on a new
OpenSSL is an interface change: compare with step 3 `--headers`. Report it with the message;
propose the fix (usually `#if OPENSSL_VERSION_NUMBER` or a macro test) with the version it
first appears in. Then propose the version table of the provider README ("Results") from the
run, with the run id.

## 5. sanitize (GitHub)

For the versions of `matrix.json` `sanitize.versions`, OpenSSL is built with clang and the
sanitizer itself (`-fsanitize=thread`; `enable-asan enable-ubsan`), and the provider, the
library and the tests are built with the same flags (`ossl_matrix.sh tsan|asan`):
`test_evp <dir> quick` (it contains the concurrent mutator test) and `test_tls`. Any
sanitizer report fails the cell (UBSan without recovery, ASan with leak detection,
ThreadSanitizer with exit code 66).

ThreadSanitizer suppressions live in `reference/tsan-suppressions.txt`; there is none. A new
one needs, above its line: the report it silences, why it is not a defect, the evidence and
the date; never for a frame in `integrations/openssl-provider/src/` or the library. A report
in the provider or the library is a finding: give the two stacks (access and previous
access), map them to the audit rows, and say whether a test of step 2 provoked it.

## Report

Write the findings as one table, one row per finding:

`ID | class | location (file:line) | evidence (quote, command output or run id) | evidence level (verified by run / verified by reading / inferred) | severity | proposed action | owner decision needed`

Then the judgements you added (with reasons), the matrix table and run id, and a section
"Not checked" with everything this run did not cover (versions, tests that were not run,
code no test drives, hosts outside the matrix: LibreSSL, BoringSSL and AWS-LC have no provider
interface). Do not change library or provider code without being asked.

## Limits

- The audit is by reading: an indirect writer (through a function pointer or a macro-generated
  function) can be missed, and "a guard reads the field" does not prove that it refuses; the
  `partial` class is there so that a person reads those.
- Sanitizers see only what a test drives. ThreadSanitizer is timing-independent for the
  races it sees, but only on executed interleavings of memory accesses.
- The surface probe compares what the lists say, not what the implementations do with a
  parameter; it cannot see a feature that has no parameter or capability field.
- The matrix covers Linux x86_64 and the OpenSSL builds of `matrix.json` only.
