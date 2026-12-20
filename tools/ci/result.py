#!/usr/bin/env python3
"""The verdict of the last job of .github/workflows/ci.yml, "PR CI result": the one check a
branch protection rule has to require.

    NEEDS='<toJSON(needs) of that job>' python3 tools/ci/result.py

Why this job exists. A job that is skipped by its ``if`` reports success to GitHub, so it can
be a required check. But a job that depends on a FAILED job is skipped as well, and a skipped
job counts as passed. This job therefore always runs and compares, for every job before it,
the result with what the job "changes" said was needed:

    needed      the result must be "success"
    not needed  the result must be "skipped" (or "success")

"failure", "cancelled", a missing job, and "skipped" for a job that was needed all fail the
check. Standard library only. Exit status: 0 if every needed job passed, 1 otherwise.
"""

import json
import os
import sys

# job id, output of "changes" that says whether the job is needed (None = always), what it covers
JOBS = (
    ("changes", None, "path selection"),
    ("hygiene", None, "workflow lint, generated binding, placeholders, versions"),
    ("c", "c", "C library: build and complete test suite"),
    ("c-sanitizers", "c", "C library under AddressSanitizer and under UndefinedBehaviorSanitizer"),
    ("rust", "rust", "Rust port: workspace tests"),
    ("rustls", "rustls", "rustls integration: tests"),
    ("python", "python", "Python port: native and pure backend"),
    ("openssl-provider", "provider", "OpenSSL provider: tests against the blocking OpenSSL versions"),
)


def main():
    raw = os.environ.get("NEEDS")
    if not raw:
        sys.exit("result.py: NEEDS is not set")
    needs = json.loads(raw)
    if not isinstance(needs, dict):
        sys.exit("result.py: NEEDS is not a JSON object")
    outputs = (needs.get("changes") or {}).get("outputs") or {}

    bad = False
    rows = []
    for job, flag, what in JOBS:
        result = str((needs.get(job) or {}).get("result", "missing"))
        needed = "true" if flag is None else str(outputs.get(flag, "unknown"))
        if needed == "true" and result == "success":
            verdict = "ok"
        elif needed == "false" and result in ("skipped", "success"):
            verdict = "ok (not needed)"
        else:
            verdict = "FAILED"
            bad = True
        rows.append("| `%s` | %s | %s | %s | %s |" % (job, what, needed, result, verdict))

    unknown = sorted(set(needs) - {j[0] for j in JOBS})
    if unknown:
        # A job was added to "needs" in the workflow but not to the table above.
        bad = True

    lines = ["### PR CI result", "",
             "| Job | Covers | Needed | Result | Verdict |", "|---|---|---|---|---|"] + rows + [""]
    if unknown:
        lines += ["**Jobs this script does not know: %s.** Add them to `tools/ci/result.py`."
                  % ", ".join("`%s`" % u for u in unknown), ""]
    lines += ["Every job that this change needs passed." if not bad
              else "**At least one needed job did not pass.**", "",
              "Entries of the job `rust` and of the job `openssl-provider` that are marked "
              "\"does not block\" are not part of this verdict; read their result on the page "
              "of the run."]
    text = "\n".join(lines) + "\n"
    sys.stdout.write(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
