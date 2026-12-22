# Reference of spec-conformance-audit

## spec-map.json

Maps each module of the library to the specifications it implements and to the code, tests and
documents an audit reads. `check_matrix.py` refuses the configuration (exit status 2) when a
path in it does not exist.

Per module (`modules.<name>`):

| Field | Meaning |
|---|---|
| `title` | what the module is |
| `matrix` | `docs/conformance/<module>.md`, or `null` while no matrix exists |
| `code.c`, `code.rust`, `code.python` | the public header and the sources of the three implementations |
| `tests.c`, `tests.rust`, `tests.python` | the test sources that exercise them |
| `decisions` | where deliberate deviations and caller duties are written down (header comments, READMEs, `LIMITATIONS.md`); a row may only say `deviation recorded` or `caller documented` with a reference into one of these or into the code comments |
| `python_backend` | how the Python port reaches the code (pure port, or the C library through the native backend) |
| `specifications` | list, see below |

Per specification:

| Field | Meaning |
|---|---|
| `id` | the prefix of the requirement ids (`RFC9180`, `FIPS203`); letters and digits only |
| `title` | the title of the document |
| `url` | the plain-text source fetched by `fetch_spec.py`, HTTPS only; `null` when only a PDF or HTML exists (then `format` says so) |
| `sha256` | SHA-256 of the text the matrix was built from; `null` while not audited |
| `sections` | the sections in scope (prefix match: `7` takes `7.1.3`) |
| `sections_reason` | why the other sections are not in scope |
| `not_implemented` | parts of the specification the library does not have; rows about them say so |
| `format` | only when `url` is `null`: in what form the text exists |

A new version of a specification (an erratum, a new draft revision) is a new hash: the matrix
fails `check_matrix.py --spec` until it is checked again against the new text.

## Candidates

`extract_requirements.py` pre-selects the statements an audit must account for. It finds them
by form, not by meaning; the reading is the auditor's. Kinds:

| Kind | What it matches |
|---|---|
| `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, `OPTIONAL` | a sentence with the BCP 14 keyword in capitals (RFC 2119, RFC 8174); the level is the strongest keyword in it |
| `limit` | a sentence with a bound or a failure rule: `at least`, `at most`, `exactly`, `up to`, `maximum`, `minimum`, `limit`, `bound`, `range`, `never`, `only once`, `overflow`, `exceed`, `reject`, `abort`, `fail` and similar (`LIMIT_RE` in the script) |
| `advice` | a sentence with lower-case `must`, `shall`, `should`, `required`, `has to`, `needs to`; RFC 8174 says these are not normative, but they often state a real rule |
| `code` | a line of the pseudocode that raises or aborts, with the function name and the condition above it |
| `table` | a table whose caption or content states a limit |

Each candidate gets the id `<spec id>-<section>-<letter>` in the order of the text (`a` to
`z`, then `aa`, `ab`, ...). The ids are stable as long as the text (its SHA-256) is the same.

## Matrix

The format is `matrix-template.md`. Two tables, both required:

- **Requirements:** `ID | Section | Level | Party | Requirement | Limit | C | Rust | Python |
  Verdict`. These columns are stable: other tools parse them, and `check_matrix.py` refuses
  any other header.
- **Candidates that are not requirements on the library:** `ID | Section | Kind | Reason`.
  Every candidate the extractor finds is in exactly one of the two tables.

### Party

Who the statement binds: `implementation` (the library must do it), `sender`, `recipient`
(the library acting in that role), `caller` (the application that calls the library), or
`application` (the protocol that uses HPKE). Several, comma-separated, when the statement
binds more than one; for `caller` the library's duty is to document the rule, and to enforce
it where it can be checked.

### Language cells

```
<status>[; code <refs>][; test <refs>][; doc <refs>][; note <text>]
```

Parts in this order; the note is last and may contain semicolons. `<refs>` is a
comma-separated list of `` `path:line` `` or `` `path:first-last` ``, relative to the
repository root.

| Status | Meaning |
|---|---|
| `enforced` | the code checks the rule and refuses what breaks it |
| `holds` | the rule is true by construction (an algorithm step, a fixed constant); vectors show it |
| `not enforced` | the code does not check a rule it could check |
| `deviates` | the code deliberately does something else; the reason is written down |
| `caller` | a duty of the application that the library cannot check; documentation is required |
| `n/a` | the statement does not apply to this language (with a note why) |

### Verdict

| Verdict | Condition |
|---|---|
| `conformant` | every language `enforced` or `holds`, each with a code reference and a test reference (or `note no test: <why>`) |
| `deviation recorded` | at least one language `deviates` or `not enforced`, each such cell has a `doc` reference to a recorded decision (what is done instead and why; a comment that only repeats the specification is not a decision), and no cell is `caller` or `n/a` |
| `caller documented` | the rule binds the caller, and each language cites where it is documented |
| `n/a` | the statement does not concern the library in any language |
| `finding: <classes> (F<n>)` | anything else; the matrix has a section `### F<n>` |

Finding classes: `conformance` (a MUST or MUST NOT broken), `misuse resistance` (a SHOULD or a
limit the library could enforce and does not, without a recorded decision), `interoperability`
(a RECOMMENDED value for working with other implementations is neither applied nor recorded),
`coverage` (enforced but no test), `parity` (the three languages differ), `documentation` (a
caller duty or deviation not written down).

A finding section has: the rows, the classes, whether an owner decision is needed, the evidence
(quoted spec text and `path:line` of every place), and a proposed action. A finding that does
not belong to a row (for example a part of the code that the in-scope sections do not cover)
is listed in the line `Findings outside the table: F<n>, ...`.

### Anchors

The comment `<!-- anchors v1 ... -->` at the end holds, for every cited range, the first 16
hex digits of the SHA-256 of its lines (joined with `\n`, trailing white space removed), and
the same for the range with two lines before and after it (its surroundings). The check fails
when a cited line changes or disappears; the surroundings are not checked. `--relocate`
follows lines that only moved: it needs the cited text and its surroundings to be found
together at exactly one place, so that a changed check line is never replaced by an identical
line elsewhere (the same check for another case). `--update-anchors` accepts the current text
and is run only after the rows that cite the changed lines were read again.
