# Reference files of the skill integration-hardening

| File | Written by | Content |
|---|---|---|
| `matrix.json` | hand, from OpenSSL's GitHub releases (SKILL.md, step 4) | the OpenSSL versions with the SHA-256 of their release archives, the compilers, the sanitizer versions and modes |
| `audit-judgements.json` | hand, after reading | rows of `scripts/shared_state.py` that are not findings, keyed by function, field and the SHA-256 of the function |
| `surface-judgements.json` | hand, after reading | differences of `scripts/surface_diff.py` that stay, each with its reason and evidence |
| `tsan-suppressions.txt` | hand | ThreadSanitizer suppressions; none is active |
| `lifecycle-checklist.md` | hand | the life-cycle transitions of a provider key and the test shape for each (step 2) |

Scripts (`../scripts/`):

| Script | Step | Needs |
|---|---|---|
| `shared_state.py` | audit | Python 3.8+, the provider sources |
| `surface_probe.c` | surface | built and run by `ossl_matrix.sh` against each OpenSSL |
| `surface_diff.py` | surface | the probe outputs; `--headers` two or more installed include directories |
| `ossl_matrix.sh` | matrix, sanitize | Linux, cmake, ninja, gcc/clang, an OpenSSL from `tools/ci/build-openssl.sh` |
| `plan_matrix.py`, `cc_tag.sh` | workflow | the job matrices and the compiler part of the cache key |
| `report.py` | workflow, reading a run | the downloaded artifacts of a run |

Judgements are the only way to make a check pass without a change of the code. A judgement
without a reason that cites the tree or an upstream source is not allowed, and a judgement
that no longer matches is reported so that it is removed.
