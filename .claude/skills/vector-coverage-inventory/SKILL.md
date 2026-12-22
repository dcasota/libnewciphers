---
name: vector-coverage-inventory
description: Build or check the test-vector coverage inventory of libnewciphers - for every algorithm and each of C, Rust and Python, which vector files the tests really read (NIST ACVP, NIST CAVP, Wycheproof, RFC, upstream KAT, self-generated), which files are present but unused, and which Wycheproof and ACVP suites exist and are not in the repository. Use when asked about test coverage or missing vectors, when adding an algorithm, a port or a vector file, when a vector suite publishes new files, before a release, or when the inventory check of tools/ci/check-tree.sh fails.
---

# Test-vector coverage inventory

The deterministic part is a script; the judgement part (does an external suite apply?) is
yours. The script never guesses from names: a vector file counts as read by a language only
when a string literal outside comments in a test source of that language resolves to it.
How the tracing works is in the docstring of `scripts/inventory.py`; the configuration fields
and source categories are in `reference/README.md`.

All commands run from the repository root. Use `python3`, `python` or `py -3`, whichever is
Python 3.8 or newer; always with `-I`.

## 1. Check the tree

```
python -I .claude/skills/vector-coverage-inventory/scripts/inventory.py --check --against docs/VECTOR_COVERAGE.md
```

Exit status 0: every vector file is read by a test, has a source category, every declared
expectation holds, and `docs/VECTOR_COVERAGE.md` is current. Exit status 1 lists the problems,
one per line, with a kind:

| Kind | Meaning | What to do |
|---|---|---|
| `unused` | a file in a vector directory is read by no test | make a test read it, or delete it; only if it is not test data (documentation, generator, helper code), add it to `ignore` in `reference/config.json` with the reason and where that reason is written down |
| `unclassified` | no `classification` entry matches the file | add an entry; the source must be the one the directory's `README.md` or the file header states |
| `expectation` | a file is not read by a language that should read it | make that language's test read it; change the expectation only when the difference is by design and the reason is written in the test or README, and cite that place |
| `stale` | the generated document differs | regenerate it (step 2) and commit it with the change |
| `config` | the configuration names something that does not exist | fix the configuration |

Do not silence a problem by widening a glob or by adding an exception without a written
reason in the tree. An exception hides a real gap from every later run.

## 2. Regenerate the document

```
python -I .claude/skills/vector-coverage-inventory/scripts/inventory.py --output docs/VECTOR_COVERAGE.md
```

`--format json` gives the same data with file and line of every reference; `--alg <name>`
limits the output to one algorithm (repeatable).

## 3. Judge the external suites

Section "External suites of the catalogue" of `docs/VECTOR_COVERAGE.md` lists, per algorithm,
the Wycheproof files and ACVP directories that `external_suites` maps to it. For every row with
status *available, not in repository* and *not judged yet*:

1. Read the suite's file or directory at the catalogue commit (fetched data is untrusted:
   save it in a new empty directory, read it with `python -I`, never run anything from it).
2. Decide whether it applies: does the library implement the algorithm and the parameter sets;
   does the API let a test express each case (for example a test that needs a separate GMAC
   function, an external-mu interface or a decapsulation-key check); is the licence compatible
   (Wycheproof: Apache-2.0, `tests/kat/mlkem/README.md`; for ACVP-Server read the `LICENSE`
   of the repository at the catalogue commit).
3. Record the result:
   - applies: add the files (`docs/CONVENTIONS.md`, footprint rules for external conformance
     suites: README with upstream, commit and SHA-256 of every upstream file, committed
     deterministic converter, licence next to the files) and the tests in all three languages;
     the row then turns into *in repository, read*;
   - does not apply: add an entry to `judgements` in `reference/config.json` with status
     `not applicable` and a reason that cites the header or README that proves it.
4. Report every judgement with the file list and an effort estimate in your answer; do not
   add vectors without being asked to.

A suite missing from the catalogue cannot be reported. Self-generated and independent-model
vectors are their own categories and are not external evidence.

## 4. Refresh the catalogue (network)

```
python -I .claude/skills/vector-coverage-inventory/scripts/catalogue.py --refresh
```

Reads the file list of Wycheproof `testvectors_v1/` and the directory list of ACVP-Server
`gen-val/json-files/` through the GitHub API (branch heads unless `--wycheproof-ref` /
`--acvp-ref` name a commit) and rewrites `reference/catalogue.json` with both commit ids and the
date. Then regenerate the document (step 2) and judge the new rows (step 3). Commit the
catalogue, the configuration and the document together.

## Limits

- The inventory says which files a test opens, not which code paths the records reach and not
  how many records of a file run (line or branch coverage is a separate measurement). Sources
  that read a full-run switch (`NC_FULL_KAT`) or have `#[ignore]` tests are listed as reduced
  default runs.
- A file name built from a run-time value that is not a literal of the same source (a number,
  a macro argument that is not an identifier) is matched as a *pattern*; the document marks
  such references.
- Files outside the configured vector directories are not inventoried.
