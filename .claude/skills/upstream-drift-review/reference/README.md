# Reference files of the upstream drift review

| File | Written by | Content |
|---|---|---|
| `upstreams.yml` | hand, reviewed like code | every upstream, its pins, the filters for `collect`, the last verification of each pin |
| `triage-rubric.md` | hand | categories, verdicts, severities, permitted actions |
| `docs/reviews/upstream-drift/ledger.md` (in the tree, not in the skill) | hand, after each run | last reviewed commit per upstream, one row per judged item |
| `docs/reviews/upstream-drift/<YYYY-MM-DD>.md` (in the tree) | hand, one per run day | the findings file of the run |

## `upstreams.yml`

A strict YAML subset (block mappings and lists, plain or quoted scalars, `[]`, comments; no
anchors, flow collections, block scalars or tabs). `collect.py` rejects anything else and any
unknown field.

Top level: `vendored_roots` (globs of directories of the tree that hold third-party code; each
match must lie in a pin's `local_paths`) and `upstreams` (a list).

| Field | Kinds | Meaning |
|---|---|---|
| `name` | all | unique, lower case; used on the command line and in the ledger |
| `kind` | all | `vendored` (code copied into the tree), `reference` (built against or compared with, not copied: OpenSSL), `dependency` (a package dependency: rustls), `vectors` (test data with a pinned commit), `draft` (an Internet-Draft the code follows) |
| `repo` | not `draft` | `https://github.com/<owner>/<name>` or `https://gitlab.com/<group>/<name>`; for an *archive upstream* (every pin has `url` and `sha256`: releases published as tarballs on a host without a git API, such as libmceliece) the https URL of the project's release page |
| `default_branch` | not `draft`, not an archive upstream | the branch whose head is the default end of a range |
| `pins` | required for `vendored`, `dependency`, `vectors` | list; see below |
| `watch_paths`, `ignore_paths` | not `draft` | path filters of `collect`: a prefix ending in `/`, an exact path, or an fnmatch glob (`*` also matches `/`). Empty `watch_paths`: every path |
| `message_regex` | not `draft` | Python regular expression, case-insensitive, over the subject; a match makes a commit a candidate whatever its paths |
| `tested_sources`, `tested_versions` | `reference` | the files that record the versions an integration was tested with, and those versions; `check` requires each version in one of the files |
| `crate` | `dependency` | crates.io name, for `verify` |
| `draft`, `rev`, `sources` | `draft` | draft name without revision, the two-digit revision the code follows, the files that name `<draft>-<rev>` |
| `notes` | all | free text |

A pin:

| Field | Meaning |
|---|---|
| `commit` | 40 hex digits, the upstream commit |
| `cited_as` | the abbreviation `source` uses, if it does not write the full commit (a prefix of `commit`) |
| `tag`, `version` | the release tag; a version string (crate version, or a name where no commit is recorded) |
| `date` | as `source` gives it |
| `source` | the tracked file of this repository that records the pin; `check` requires the commit (or `cited_as`), the tag and the version to appear in it |
| `local_paths` | files or directories of the tree that come from this pin |
| `url`, `sha256` | archive pins only (then with `version`, without `commit` and `tag`): the https URL of the release archive and its SHA-256 (64 lower-case hex digits). `check` requires the SHA-256 in `source`; `verify` downloads the archive (at most 256 MiB, into memory, never unpacked) and compares the digest; `collect` refuses, because there is no commit history: the new releases and their changelog are compared by hand |
| `verified` | `result` (`verified` or `not verified`), `on` (date), `how` (what was checked, or why it could not be) |

When a pin changes (an import, a vector refresh), change `source` and `upstreams.yml` in the
same commit, run `verify` for the entry, and record the result in `verified`. `check` fails
until both agree.

## Ledger

Three tables, each recognised by its heading; the header rows must be exactly as in the file.

- **Review state**: `Upstream | Last reviewed commit | Reviewed on | Range | Findings`. The
  commit is written in full in backticks. One row per upstream that has been reviewed; an
  upstream without a row starts at its pin.
- **Verdicts**: `ID | Upstream | Commits | Area | Category | Verdict | Local evidence | Action |
  State`. Every commit in backticks (7 to 40 hex digits); `collect` marks a commit as judged
  when one of these is a prefix of it. The verdict is one of those of `triage-rubric.md`.
  IDs: `OSSL-<item>` for the 42 items of the hand review, `<PREFIX>-<n>` or
  `<PREFIX>-<YYYYMMDD>-<n>` for later runs.
- **Watch items**: `ID | Upstream | Kind | Trigger | Condition or action | Source | State`.
  Kind `standing condition` (holds at every import of the upstream, e.g. an option that must
  stay undefined) or `tracking` (an event to wait for, e.g. a release tag). `collect` lists
  the items of the upstream in its output and at the top of the candidate list, so a run
  checks them against the range. IDs are unique across Verdicts and Watch items.

## Findings file

One per run day, `docs/reviews/upstream-drift/<YYYY-MM-DD>.md`: for each upstream reviewed the
range, the counts printed by `collect`, the cross-checks (release notes, advisories), the
findings table with the columns of the ledger plus severity, the proposed pin bumps and patches
for the owner, and a section "Not checked".
