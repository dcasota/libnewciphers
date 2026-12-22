#!/usr/bin/env bash
# Cheap, deterministic checks of the tracked files. No compiler, no network.
#
#   bash tools/ci/check-tree.sh          (from anywhere inside the checkout)
#
# 1. No template placeholder is left in a tracked text file: a name between two pairs of
#    at-signs.
# 2. The version is the same in the three places docs/RELEASING.md names: CMakeLists.txt,
#    src_python/newciphers/__init__.py and every src_rust/nc_*/Cargo.toml.
# 3. The hardening rules of the workflows hold: every action is pinned to a full commit id
#    followed by a comment with its release, and no workflow uses the event that runs with
#    write access and secrets on code from a fork.
# 4. The test-vector coverage inventory holds and docs/VECTOR_COVERAGE.md is current: every
#    vector file is read by a test, the declared per-language expectations hold (skill
#    vector-coverage-inventory, docs/CONVENTIONS.md). Needs Python 3.8 or newer; the
#    interpreter is $PYTHON, default python3.
# 5. The conformance matrices docs/conformance/*.md hold: stable layout, valid verdicts, a
#    section for every finding, and every cited path:line still has the text it had when
#    the row was written (skill spec-conformance-audit). Same interpreter as check 4.
# 6. The public API of C, Rust and Python is aligned: every exported C function has a Rust and
#    a Python counterpart, every public Rust and Python function a C one, or an entry with its
#    reason in the name map (skill api-misuse-and-parity). Same interpreter as check 4.
# 7. The upstream pins are consistent: every pin of
#    .claude/skills/upstream-drift-review/reference/upstreams.yml is written in the file of the
#    tree it cites, every vendored directory is covered by a pin, and the review ledger
#    docs/reviews/upstream-drift/ledger.md is well-formed (skill upstream-drift-review). Offline;
#    same interpreter as check 4.
#
# Every check runs; the exit status is 1 if one of them failed.
set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1
bad=0
fail() { echo "::error::$*"; bad=1; }

# ---- 1. placeholders ---------------------------------------------------------------------
found="$(git grep -n -I -E '@@[A-Za-z0-9_.-]+@@' -- . || true)"
if [ -n "$found" ]; then
  echo "$found"
  fail "template placeholder left in a tracked file (see the lines above)"
else
  echo "ok   no template placeholder in tracked files"
fi

# ---- 2. one version ----------------------------------------------------------------------
ver="$(sed -n 's/^project(libnewciphers VERSION \([0-9][0-9.]*\).*/\1/p' CMakeLists.txt)"
if [ -z "$ver" ]; then
  fail "no version in CMakeLists.txt"
else
  pyver="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' src_python/newciphers/__init__.py)"
  if [ "$pyver" != "$ver" ]; then
    fail "src_python/newciphers/__init__.py has version '$pyver', CMakeLists.txt has '$ver'"
  fi
  crates=0
  for f in src_rust/nc_*/Cargo.toml; do
    crates=$((crates + 1))
    rsver="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$f" | head -n 1)"
    if [ "$rsver" != "$ver" ]; then
      fail "$f has version '$rsver', CMakeLists.txt has '$ver'"
    fi
  done
  if [ "$crates" -eq 0 ]; then fail "no src_rust/nc_*/Cargo.toml found"; fi
  if [ "$bad" -eq 0 ]; then
    echo "ok   version $ver in CMakeLists.txt, the Python package and $crates Rust crates"
  fi
fi

# ---- 3. workflow hardening ---------------------------------------------------------------
wf_bad=0
uses=0
pinned='uses:[[:space:]]+[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+@[0-9a-f]{40}[[:space:]]+#[[:space:]]+v[0-9][0-9A-Za-z.-]*[[:space:]]*$'
for f in .github/workflows/*.yml .github/workflows/*.yaml; do
  [ -f "$f" ] || continue
  # Lines that are only a comment are not workflow code.
  code="$(grep -n -v -E '^[[:space:]]*#' "$f" || true)"
  refs="$(printf '%s\n' "$code" | grep -E '^[0-9]+:[[:space:]]*(-[[:space:]]+)?uses:' || true)"
  if [ -n "$refs" ]; then
    uses=$((uses + $(printf '%s\n' "$refs" | wc -l)))
    loose="$(printf '%s\n' "$refs" | grep -v -E "$pinned" || true)"
    if [ -n "$loose" ]; then
      printf '%s\n' "$loose" | sed "s|^|$f:|"
      fail "$f: action not pinned as 'owner/name@<40 hex digits> # vX.Y.Z' (see the lines above)"
      wf_bad=1
    fi
  fi
  if printf '%s\n' "$code" | grep -q 'pull_request_target'; then
    fail "$f uses the event pull_request_target"
    wf_bad=1
  fi
done
if [ "$uses" -eq 0 ]; then
  fail "no 'uses:' line found in .github/workflows (did the check stop matching?)"
elif [ "$wf_bad" -eq 0 ]; then
  echo "ok   $uses action references pinned to a commit id, no pull_request_target"
fi

# ---- 4. test-vector coverage inventory ----------------------------------------------------
py="${PYTHON:-python3}"
inv=.claude/skills/vector-coverage-inventory/scripts/inventory.py
if out="$("$py" -I "$inv" --check --against docs/VECTOR_COVERAGE.md 2>&1)"; then
  echo "ok   ${out##*$'\n'}"
else
  echo "$out"
  fail "test-vector coverage inventory (see the lines above; procedure in .claude/skills/vector-coverage-inventory/SKILL.md)"
fi

# ---- 5. conformance matrices ------------------------------------------------------------
cm=.claude/skills/spec-conformance-audit/scripts/check_matrix.py
if out="$("$py" -I "$cm" 2>&1)"; then
  echo "ok   ${out##*$'\n'}"
else
  echo "$out"
  fail "conformance matrices (see the lines above; procedure in .claude/skills/spec-conformance-audit/SKILL.md)"
fi

# ---- 6. API surface of C, Rust and Python ---------------------------------------------------
surf=.claude/skills/api-misuse-and-parity/scripts/api_surface.py
if out="$("$py" -I "$surf" --check 2>&1)"; then
  echo "ok   ${out##*$'\n'}"
else
  echo "$out"
  fail "API surface of C, Rust and Python (see the lines above; procedure in .claude/skills/api-misuse-and-parity/SKILL.md)"
fi

# ---- 7. upstream pins and review ledger -------------------------------------------------------
drift=.claude/skills/upstream-drift-review/scripts/collect.py
if out="$("$py" -I "$drift" check 2>&1)"; then
  echo "ok   ${out##*$'\n'}"
else
  echo "$out"
  fail "upstream pins or review ledger (see the lines above; procedure in .claude/skills/upstream-drift-review/SKILL.md)"
fi

exit "$bad"
