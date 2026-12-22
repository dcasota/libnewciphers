# Triage rubric

Applied to every candidate of `collect.py collect` (step 3 of `SKILL.md`), first by subject and
file list, then, for everything not dropped, by reading the diff.

## 1. Category of the upstream change

Give each candidate one category, the first that fits:

| Category | Signs in subject, message or diff | Read the diff? |
|---|---|---|
| security fix | CVE, GHSA, advisory, "overflow", "out of bounds", "use after free", "double free", a timing or side-channel fix, a missing check that lets an attacker reach memory or a secret | always |
| input validation | a new or corrected check on a length, range, encoding, key, point or parameter; a rejection that was missing | always |
| misuse resistance | state-machine rules (call order, reuse, re-init), NULL handling, output-buffer size checks | always |
| life cycle and memory | ownership, reference counts, immutability, wiping (zeroize, cleanse), leaks on error paths | always |
| conformance | behaviour brought in line with a standard, a draft or an errata; changed test vectors | always |
| interface change | new, removed or changed function, parameter, macro, error code, capability; a changed ABI or calling convention | always for the vendored subset and for interfaces an integration uses |
| feature | new algorithm, parameter set, mode, backend, option | message and file list; the diff only if libnewciphers offers or might offer it |
| tests | new vectors, new tests, harness fixes | message; the diff if the same kind of test exists here (C, Rust or Python) |
| performance | faster code with the same results | message; the diff only if the code is vendored (a performance change can still break constant time) |
| build, CI, docs, proofs, formatting | build system, workflows, documentation, proof scripts, reformatting, copyright years | no, unless the message names a defect |

Drop by rule, and count, but do not drop silently: commits whose files are all in
`ignore_paths` (the script does this), and commits whose subject places them in an area the
library does not have (for OpenSSL, for example: QUIC, CMS, X.509, PKCS#12, SM2, RSA). A drop
by subject is a judgement: name the area in the findings file and list the commit range so that
a reader can repeat it.

## 2. Verdict for libnewciphers

Locate the corresponding local code first (`local_paths` of the entry for vendored code; for a
reference upstream such as OpenSSL the own module with the same function), then give exactly
one verdict:

| Verdict | Meaning | Evidence required |
|---|---|---|
| applies | the defect, or the missing check, exists in libnewciphers' library code | the upstream commit and the local `file:line` that shows the absence or the defect |
| applies to an integration only | only the OpenSSL provider or the rustls provider is affected | as above, in `integrations/` |
| already handled | the local code already does what the upstream change adds | the local `file:line` that does it, and the test that checks it if there is one |
| not applicable | the code, the algorithm, the interface or the platform is not in libnewciphers, or not built | the local `file:line` or README section that shows it (for example the backend selection, the build option, the absent operation) |
| cannot tell without running | the effect depends on behaviour that reading does not settle (a newer OpenSSL, a compiler, a platform) | what has to be run, and on what |
| tests only | the change adds tests or vectors that libnewciphers lacks | the local test directory and what it holds |
| open | judged, but a decision of the owner is needed before it can be closed | the decision to be made |

"Already handled" and "not applicable" need evidence as much as "applies" does: a verdict
without a local `file:line` (or README section) is not allowed in the ledger; such a commit
goes to "open questions" of the findings file.

## 3. Severity of a finding

For `applies`, `applies to an integration only` and `tests only`:

| Severity | Meaning |
|---|---|
| vulnerability | memory safety, secret leakage, authentication bypass, or a wrong cryptographic result for some inputs |
| correctness | a wrong result or a wrong error that is not a vulnerability |
| conformance | the specification says otherwise; interoperability may suffer |
| misuse resistance | a caller error is accepted that should be refused |
| interoperability | another implementation or a newer host version behaves differently |
| coverage | tests or vectors exist upstream and not here |

## 4. What a proposed action may be

The skill proposes; it does not change vendored code, pins, or library code. Proposals are:

- **pin bump**: import a newer upstream release or commit (name it, give the commits that
  motivate it, and what the import must re-check: the "To re-check at the next import" list of
  the part README, constant-time evidence, KATs);
- **patch**: a local change to vendored code before upstream releases (name the upstream
  commit; the part README must then list the change, as `src/mayo/README.md` does);
- **own-code change**: a re-implementation of the idea in own code (no upstream code copied;
  give the licence situation if anything would be copied);
- **test**: a test or vector set to add;
- **document**: a sentence in a README or `LIMITATIONS.md`;
- **none** / **track upstream**.

## 5. Performance and assembly commits of vendored code

A performance commit to vendored code is not "not relevant" by default: it can change constant
time, register use (the Windows x64 callee-saved check of `src/mlkem/README.md`) or the proof
status. Read the message; read the diff if it touches a file libnewciphers builds.
