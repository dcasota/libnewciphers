# Template of docs/conformance/<module>.md

Copy everything below the line into the new matrix and replace each `<...>`. The order of the
parts is fixed; `check_matrix.py` checks the marker, both table headers, the cells, the
verdicts, the finding sections and the anchors. Leave the anchors comment at the end empty:
`check_matrix.py --update-anchors` fills it. `docs/conformance/hpke.md` is a complete example.

---

```markdown
# <Spec title, short> conformance matrix of <module>

<!-- conformance-matrix v1 module=<module> spec=<spec id> sha256=<sha256 of spec-map.json> sections=<comma-separated sections of spec-map.json> -->

<One paragraph: what is mapped, which C header and sources, which Rust crate, which Python
package. Built and checked with the project skill `spec-conformance-audit`.>

- **Specification text:** `<url>`, fetched <date>, <lines> lines, SHA-256 `<sha256>`.
  Sections in scope: <...> (<why the others are not>).
- **Candidates:** `extract_requirements.py` pre-selects <n> statements; <r> are rows of the
  requirements table, <o> rows of the table of candidates that are not requirements.
- **Code:** origin/main at `<short commit>` (<date>). Every `path:line` below has a fingerprint
  in the comment at the end of this file.
- **Not implemented:** <parts of the specification the library does not have, with the
  reference that says so>.
- **Python column:** <pure port or native backend, with the reference>.

**Stable columns.** <The paragraph of docs/conformance/hpke.md, unchanged.>

**Summary.** <n> requirement rows: <a> conformant, <b> deviation recorded, <c> caller
documented, <d> n/a, <e> findings in <k> groups. <One sentence on MUST and MUST NOT.>

## Requirements

| ID | Section | Level | Party | Requirement | Limit | C | Rust | Python | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| <SPEC>-<sec>-<a> | <sec> | <level or - > | <party> | "<exact candidate text>" | <bound in library terms, or -> | <status>; code `<path:line>`; test `<path:line>` | <...> | <...> | conformant |

## Candidates that are not requirements on the library

Each row says why the statement asks nothing of the library, or which row covers it.

| ID | Section | Kind | Reason |
|---|---|---|---|
| <SPEC>-<sec>-<b> | <sec> | <kind> | <reason, or "covered by <ID>"> |

## Findings

Findings outside the table: <F<n>, ... or leave the line out>

### F<n> <one-line statement of the finding>

- **Rows:** <IDs>. Class: <classes>. Owner decision needed: <yes or no>.
- **Evidence:** <quoted specification text; `path:line` of every place in C, Rust, Python>.
- **Proposed action:** <change, test or decision to record, and where>.

## Not checked

- <What this matrix did not establish: specifications it delegates to, parts not in scope,
  whether tests were run.>

<!-- anchors v1
-->
```
