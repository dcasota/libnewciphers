---
name: spec-conformance-audit
description: Audit a libnewciphers module against its specification - extract every normative statement (MUST, SHALL, SHOULD, RECOMMENDED, MAY and stated input limits) from the RFC or draft text, map each one to the enforcing code and the tests in C, Rust and Python, and write or check the traceability matrix docs/conformance/<module>.md with a verdict and the findings (conformance, misuse resistance, interoperability, coverage, parity, documentation). Use when asked whether a module conforms to its RFC or draft, which length or range limits are enforced, whether the three languages agree on a rule, when a specification publishes a new revision or erratum, when code cited by a matrix changes, before a release, or when the conformance check of tools/ci/check-tree.sh fails.
---

# Specification conformance audit

The scripts do the mechanical part: find the candidate statements in the specification text,
and check that a matrix accounts for every one of them, follows the format and still cites the
lines it was written against. The reading is yours: what a statement asks, who it binds,
whether the cited code does it, and what the verdict is. A row is never `conformant` without
a code reference and a test reference in every language.

All commands run from the repository root, with `python3`, `python` or `py -3`, whichever is
Python 3.8 or newer; always with `-I`. The scripts are in `${CLAUDE_SKILL_DIR}/scripts`
(`.claude/skills/spec-conformance-audit/scripts` in the repository). Formats and field meanings
are in `${CLAUDE_SKILL_DIR}/reference/README.md`; the matrix skeleton is
`${CLAUDE_SKILL_DIR}/reference/matrix-template.md`; `docs/conformance/hpke.md` is a complete
example.

## 1. Check the existing matrices

```
python -I "${CLAUDE_SKILL_DIR}/scripts/check_matrix.py"
```

This is check 5 of `tools/ci/check-tree.sh`. It needs no network. Exit status 0: every matrix
in `docs/conformance/` has the stable layout, valid cells and verdicts, a section for every
finding, and every cited `path:line` still has the text it had when the row was written.
Exit status 1 lists the problems, one per line; 2 means `reference/spec-map.json` is broken.

When cited lines changed (`fingerprint changed` or `line ... beyond the end`):

1. `--relocate` follows lines that only moved (lines inserted or removed above them) and
   rewrites the references; it leaves alone a reference whose text changed, whose surrounding
   lines changed, or whose text is not unique. Lines it leaves alone may still only have moved:
   find the new line in the diff (`git diff` of the file), not by searching for the text,
   which can find the same check made for another case.
2. For every reference still reported, read the row again against the new code. Correct the
   reference, the status, the verdict and the finding section if needed.
3. Only then `--update-anchors`, and run the check once more without options.

Never run `--update-anchors` to make the check pass without reading the rows: the anchors are
what makes a matrix fail when the code it vouches for changes.

## 2. Fetch the specification

Find the module and the specification in `${CLAUDE_SKILL_DIR}/reference/spec-map.json`. Then:

```
python -I "${CLAUDE_SKILL_DIR}/scripts/fetch_spec.py" <module> <spec id> --dest <new empty directory>
```

Use a directory outside the repository (a scratch directory): downloaded text is untrusted
data; it is only read, never executed, and every script that reads it runs with `-I`. Exit
status 0: the text has the SHA-256 recorded in `spec-map.json`. 3: no hash is recorded yet
(first audit; record the printed hash with the new matrix). 1: the text changed (a new draft
revision, an applied erratum, a broken download); go on with step 3 against the new text and
compare: `check_matrix.py --spec` shows every candidate that appeared, disappeared or changed.
2: no HTTPS plain-text source; for a PDF-only specification (NIST FIPS and SPs) convert it to
text yourself, say so in the matrix, and record the hash of the text you used.

## 3. Extract the candidates

```
python -I "${CLAUDE_SKILL_DIR}/scripts/extract_requirements.py" <text> --id-prefix <spec id> \
    --sections <sections from spec-map.json> --sha256 <hash from spec-map.json> --format md
```

`--format json` or `tsv` gives the same list with the line of each candidate. The extractor
finds statements by form (BCP 14 keywords in capitals, bounds and failure words, lower-case
modal verbs, pseudocode that raises, tables of limits), not by meaning. It finds more than the
requirements and it can miss a requirement that uses none of these forms. So:

- read every in-scope section of the specification yourself, not only the candidates;
- a requirement that is not a candidate cannot get a row (the ids come from the extractor):
  describe it in a finding section listed as outside the table, say that the extractor missed
  it, and extend the pattern of `extract_requirements.py` so that the next run finds it.

## 4. Write the rows

Every candidate goes into exactly one of the two tables of the matrix.

**Candidates that are not requirements on the library** (`ID | Section | Kind | Reason`): a
definition, an explanation, a pointer to another section (name the row that covers it), a
rule for a protocol that uses the specification, a statement about a part the library does not
implement (name the reference that says so).

**Requirements** (`ID | Section | Level | Party | Requirement | Limit | C | Rust | Python |
Verdict`), one row per statement the library must account for:

1. **Requirement:** the candidate text, quoted exactly; `check_matrix.py --spec` compares it.
2. **Level:** the BCP 14 level of the candidate, or `-` for limits, advice, code and tables.
3. **Party:** who the statement binds (`implementation`, `sender`, `recipient`, `caller`,
   `application`). A `caller` rule the library can check (a length) binds the implementation
   too: the library should refuse what it can recognise as wrong.
4. **Limit:** the bound in the library's own terms and units, per parameter set (for example
   `len(ikm) >= Nsk: 32 (P-256, X25519), 48 (P-384)`), or `-`. Compute it from the
   specification; never estimate.
5. **C, Rust, Python:** for each language, find the code that does it. Read the code; do not
   infer from names or comments. Cite the exact lines (`path:line`), then the tests that
   exercise it (a negative test for a check; vectors for a property that holds by
   construction), then the documentation of a deviation or a caller duty. Status as in the
   reference. With the native Python backend the Python functions call the C library; the
   Python column is the pure port unless `spec-map.json` says otherwise.
6. **Verdict:** apply the rules of the reference. In doubt, it is a finding.

The library's own rules come first: a deviation is only `deviation recorded` when the header,
a README or `LIMITATIONS.md` says what is done instead and why. An undocumented difference is
a finding, even when the behaviour is arguably safer.

## 5. Classify the findings

One `### F<n>` section per group of rows with the same cause. For each: the rows, the classes,
whether an owner decision is needed, the evidence (the quoted specification text and every
`path:line` in all three languages), and the proposed action.

| Class | Typical case |
|---|---|
| `conformance` | a MUST or MUST NOT is broken: wrong output, a missing check the specification requires, a forbidden input accepted |
| `misuse resistance` | a SHOULD, or a caller rule the library could check, is not enforced and no decision is recorded (the too-short `ikm` of DeriveKeyPair before it was fixed) |
| `interoperability` | a RECOMMENDED value for working with other implementations is neither applied nor recorded |
| `coverage` | a check exists but no test reaches its refusal |
| `parity` | the languages differ: one checks, another does not; one has a constant the others lack, or has it and does not use it |
| `documentation` | a caller duty or a deviation is not written where the caller reads |

Parity is checked row by row: compare the three cells of every row, not only the rows that
have findings. A constant defined and not used (`grep` the name in the same module) is a parity
finding as well.

A finding about code outside the in-scope sections (for example a draft extension) goes into a
section listed in the line `Findings outside the table: F<n>, ...`.

## 6. Write and check the matrix

1. New matrix: copy `${CLAUDE_SKILL_DIR}/reference/matrix-template.md`, set `matrix` of the
   module in `spec-map.json` and record `sha256` of the specification.
2. Fill the header: text source, hash, sections in scope and why, the commit of the code, what
   is not implemented, which Python backend the Python column describes, the summary counts
   (count them from the table), and the stable-columns paragraph.
3. `python -I "${CLAUDE_SKILL_DIR}/scripts/check_matrix.py" --update-anchors docs/conformance/<module>.md`
4. `python -I "${CLAUDE_SKILL_DIR}/scripts/check_matrix.py" --spec <spec id>=<text>`; repeat
   until it passes: every candidate accounted for, quotes exact, cells and verdicts valid.
5. `bash tools/ci/check-tree.sh`.

The layout of the requirements table is stable: other tools and skills parse it. Do not add,
remove or reorder columns; put further information into the note of a cell or into a finding.

## 7. Report

Report the verdict counts, every finding with its class and proposed action, and what the
audit did not establish (sections not in scope, specifications the text delegates to, tests not
run). Do not change library code in the same step unless asked: list the findings for the
owner.

## Limits

- The extractor finds statements by form. A requirement written without any of its patterns
  is found only by reading the section.
- The check proves that a matrix is complete against the candidates and that the cited lines
  did not change; it does not prove that a verdict is right. A row is as good as the reading
  behind it.
- Fingerprints cover the cited lines only. A change elsewhere that alters what those lines do
  (a caller that now skips the check, a constant changed in another file) is not detected; cite
  every line a verdict depends on.
- Only plain-text specifications are fetched and parsed. PDFs are converted by hand.
