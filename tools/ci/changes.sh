#!/usr/bin/env bash
# Decides which components of the repository a set of changed files affects, and therefore
# which jobs of .github/workflows/ci.yml have to run.
#
#   git diff --name-only --no-renames -z <base> <head> | bash tools/ci/changes.sh
#   bash tools/ci/changes.sh --all "<reason>"         everything runs (no file list is read)
#
# Reads NUL-separated paths on standard input. Writes one line per component on standard
# output, in the form GitHub Actions takes for step outputs:
#
#   c=true|false  rust=...  rustls=...  python=...  provider=...
#
# and a table for people into the file named by GITHUB_STEP_SUMMARY, if that is set.
#
# The mapping below is the single place that says what depends on what. Its rule for anything
# it does not know: run everything. A path may only be mapped to "nothing" when no job of the
# workflow can be affected by it.
#
#   path                                  affects
#   src/ include/ CMakeLists.txt          C library; Python (the native backend is built from
#                                         the C sources); OpenSSL provider (links the C library)
#   tests/kat/                            C library, Rust port, Python port (all three read the
#                                         same known-answer files)
#   tests/ (the rest)                     C library
#   src_rust/                             Rust port; rustls integration (path dependencies)
#   integrations/rustls/                  rustls integration
#   src_python/ tools/keys/               Python port (tests/test_keys_env.py runs the key tool)
#   integrations/openssl-provider/        OpenSSL provider
#   .github/ tools/ci/                    everything (the checks themselves changed)
#   *.md docs/ LICENSE .gitignore .gitattributes    no job (the hygiene job always runs)
#   .claude/skills/                       no job (project skills for Claude Code; the inventory
#                                         check of tools/ci/check-tree.sh runs in the hygiene
#                                         job, which always runs)
#   tools/release/check_exports.py        C library (its jobs check the exports of the shared
#                                         library with it); and the release dry run, as below
#   tools/release/ tools/ct/              no job of this workflow: these are exercised by the
#                                         dry run of the release workflow and by the manual
#                                         constant-time runs; the summary says so
#   tools/tpm-seal/                       no job of this workflow: the optional TPM tool has its
#                                         own workflow, tpm-seal.yml; the summary says so
#   anything else                         everything
set -euo pipefail

c=false; rust=false; rustls=false; python=false; provider=false
all_reason=""
n=0
ci_paths=(); unknown=(); release_only=(); tpm_only=()

if [ "${1:-}" = "--all" ]; then
  all_reason="${2:?usage: changes.sh --all <reason>}"
else
  while IFS= read -r -d '' f; do
    n=$((n + 1))
    case "$f" in
      .github/*|tools/ci/*)            ci_paths+=("$f") ;;
      *.md|docs/*|LICENSE|.gitignore|.gitattributes) ;;
      .claude/skills/*)                ;;
      tests/kat/*)                     c=true; rust=true; python=true ;;
      src/*|include/*|CMakeLists.txt)  c=true; python=true; provider=true ;;
      tests/*)                         c=true ;;
      src_rust/*)                      rust=true; rustls=true ;;
      integrations/rustls/*)           rustls=true ;;
      src_python/*|tools/keys/*)       python=true ;;
      integrations/openssl-provider/*) provider=true ;;
      tools/release/check_exports.py)  c=true; release_only+=("$f") ;;
      tools/release/*|tools/ct/*)      release_only+=("$f") ;;
      tools/tpm-seal/*)                tpm_only+=("$f") ;;
      *)                               unknown+=("$f") ;;
    esac
  done
  if [ "${#ci_paths[@]}" -gt 0 ]; then
    all_reason="the workflow or its scripts changed (.github/, tools/ci/)"
  elif [ "${#unknown[@]}" -gt 0 ]; then
    all_reason="a changed path is not in the mapping of tools/ci/changes.sh"
  fi
fi

if [ -n "$all_reason" ]; then
  c=true; rust=true; rustls=true; python=true; provider=true
fi

printf 'c=%s\nrust=%s\nrustls=%s\npython=%s\nprovider=%s\n' "$c" "$rust" "$rustls" "$python" "$provider"

# File names come from the pull request: show them as code and replace every character that
# could end the code span or start markup.
show() { printf '%s' "$1" | tr -c 'A-Za-z0-9._/+ -' '?'; }
mark() { if [ "$1" = true ]; then echo "runs"; else echo "skipped"; fi; }

summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
{
  echo "### Components affected by this change"
  echo
  if [ -n "$all_reason" ]; then
    echo "Every job runs: $all_reason."
  else
    echo "$n changed files were mapped to components (mapping: \`tools/ci/changes.sh\`)."
  fi
  echo
  echo "| Component | Paths | Jobs | This run |"
  echo "|---|---|---|---|"
  echo "| C library | \`src/\`, \`include/\`, \`tests/\`, \`CMakeLists.txt\` | C library, C library with sanitizers | $(mark "$c") |"
  echo "| Rust port | \`src_rust/\`, \`tests/kat/\` | Rust port | $(mark "$rust") |"
  echo "| rustls integration | \`integrations/rustls/\`, \`src_rust/\` | rustls integration | $(mark "$rustls") |"
  echo "| Python port | \`src_python/\`, \`tools/keys/\`, \`tests/kat/\`, and the C library | Python port | $(mark "$python") |"
  echo "| OpenSSL provider | \`integrations/openssl-provider/\`, and the C library | OpenSSL provider | $(mark "$provider") |"
  echo "| Repository hygiene | everything | Static hygiene | runs |"
  if [ "${#unknown[@]}" -gt 0 ]; then
    echo
    echo "Paths without a mapping (they made every job run):"
    echo
    for f in "${unknown[@]}"; do echo "- \`$(show "$f")\`"; done
  fi
  if [ "${#release_only[@]}" -gt 0 ]; then
    echo
    echo "**Not covered by this workflow:** the following files belong to the release tooling or"
    echo "to the constant-time tooling. No job here executes them. Start the workflow \`release\`"
    echo "by hand on the branch (a dry run, see \`docs/RELEASING.md\`) for \`tools/release/\`, and"
    echo "repeat the constant-time runs of \`docs/CT_EVIDENCE.md\` for \`tools/ct/\`."
    echo
    for f in "${release_only[@]}"; do echo "- \`$(show "$f")\`"; done
  fi
  if [ "${#tpm_only[@]}" -gt 0 ]; then
    echo
    echo "**Not covered by this workflow:** the following files belong to the optional tool"
    echo "\`tools/tpm-seal/\`. Its own workflow \`tpm-seal\` (not a required check) builds and tests it."
    echo
    for f in "${tpm_only[@]}"; do echo "- \`$(show "$f")\`"; done
  fi
} >> "$summary"
