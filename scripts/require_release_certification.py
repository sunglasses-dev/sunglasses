#!/usr/bin/env python3
"""Refuse to publish a tree that CI did not fully verify.

Until 2026-09-10 the release path had no mechanical gate. `/ship` asked a human
whether to upload, and a human looking at a green-ish checks list cannot tell
the difference between "the matrix passed", "the matrix was skipped because the
change looked like documentation", and "the run was cancelled and nothing ever
reported". PyPI is immutable, so that difference only becomes visible after it
cannot be taken back.

This asks the one question that matters and answers it from the API rather than
from a summary line: did the FULL matrix run and succeed, on this exact commit?

Every failure mode here is a refusal. A missing run, an in-progress run, a
skipped leg, a cancelled leg, an API error, an unparseable reply -- none of
those are evidence that the work was done, and the absence of evidence is
exactly what this exists to catch.

Several runs can stand on one commit. A run that was cancelled is no verdict,
neither good nor bad, unless one of its test jobs failed before that. A failed
test job in ANY run of the commit refuses, also beside a green run: a red run is
answered by running its own failed jobs again, never by a fresh run beside it.
A pull request's run tests the merge GitHub makes, not the commit it is listed
under, so it can refuse a release and never certify one.

    python3 scripts/require_release_certification.py <sha> [--repo owner/name]

Exit 0 only when the tree is release certified. Anything else exits non-zero
with the reason on stderr.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime

WORKFLOW = "pattern-integrity"

# The legs that must have RUN and SUCCEEDED for a tree to be publishable.
# `integrity` is a matrix, so its legs are matched by prefix.
REQUIRED_EXACT = {"classify", "coverage", "certify"}
REQUIRED_MATRIX_PREFIX = "integrity"
REQUIRED_MATRIX_LEGS = 24         # 3.9 through 3.14, four shards each
# `fast` is the suite in four parts, `fast (1)` to `fast (4)`. A bare `fast`
# does not satisfy this: a run from before the split cannot stand in for one
# with all four parts, and a missing part is a quarter of the suite not run.
REQUIRED_FAST_PREFIX = "fast ("
REQUIRED_FAST_LEGS = 4

# When a run is cancelled these two still run and fail, because the legs they
# sum up did not end. Their failure there says "cancelled", not "a test failed".
SUMMARY_JOBS = {"coverage", "certify"}
JOB_FAILED = {"failure", "timed_out", "startup_failure"}
# GitHub also writes "cancelled" on a job it stopped at the job's own time limit.
# That is a test that hung, not a person who stopped a run. Minutes, as in
# pattern-integrity.yml; tests/test_release_certification_gate.py compares them.
JOB_LIMITS = {"classify": 10, "fast": 180, "integrity": 360}


def refuse(reason: str) -> None:
    print(f"RELEASE REFUSED: {reason}", file=sys.stderr)
    raise SystemExit(2)


def gh_json(args: list[str]):
    try:
        out = subprocess.run(["gh", *args], capture_output=True, text=True,
                             timeout=60)
    except FileNotFoundError:
        refuse("the gh CLI is not installed, so certification cannot be checked")
    except subprocess.TimeoutExpired:
        refuse("the GitHub API did not answer within 60s")
    if out.returncode != 0:
        refuse(f"gh {' '.join(args[:2])} failed: {out.stderr.strip()[:300]}")
    try:
        return json.loads(out.stdout)
    except json.JSONDecodeError:
        refuse("the GitHub API reply was not JSON; refusing to guess")


def _minutes(job) -> float:
    try:
        start, end = (datetime.fromisoformat(str(job[k]).replace("Z", "+00:00"))
                      for k in ("startedAt", "completedAt"))
        return (end - start).total_seconds() / 60
    except (KeyError, ValueError, TypeError):
        return 0.0


def failed_jobs(run, jobs) -> list[str]:
    """The names of a run's jobs that failed; a cancelled job counts only when it had reached its own time limit."""
    out = []
    for j in jobs:
        name, end = str(j.get("name", "?")), j.get("conclusion")
        if run.get("conclusion") == "cancelled" and name in SUMMARY_JOBS:
            continue
        limit = JOB_LIMITS.get(name.split(" (")[0])
        if end in JOB_FAILED or (end == "cancelled" and limit and _minutes(j) >= limit):
            out.append(name)
    return sorted(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("sha", help="the exact commit being released")
    ap.add_argument("--repo", default="sunglasses-dev/sunglasses")
    args = ap.parse_args()

    # A full, resolved commit sha, nothing shorter. Until 2026-09-13 this
    # accepted any prefix of seven or more characters and matched run heads on
    # their first seven, so a second commit sharing a seven-character prefix
    # (an independent review mined one in seven seconds) could borrow the
    # certified commit's run. Certification is a statement about one exact
    # tree; a prefix names a family of trees.
    sha = args.sha.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        refuse(f"{args.sha!r} is not a full 40-character commit sha; "
               "resolve it first (git rev-parse) and pass the whole thing")

    runs = gh_json(["run", "list", "--repo", args.repo,
                    "--workflow", f"{WORKFLOW}.yml", "--commit", sha, "--limit", "60",
                    "--json", "databaseId,headSha,status,conclusion,event"])

    mine = [r for r in runs if str(r.get("headSha", "")).lower() == sha]
    if not mine:
        refuse(f"no {WORKFLOW} run exists for {sha} ({sha[:12]}) — "
               "an unverified tree is not publishable")

    # Every run of this commit is asked, not only the newest: a failure must not
    # be hidden by a green run that ended later, or by cancelling the red one.
    completed = [r for r in mine if r.get("status") == "completed"]
    for r in completed:
        if r.get("conclusion") not in ("success", "cancelled"):
            refuse(f"run {r['databaseId']} concluded {r.get('conclusion')!r}; "
                   "run its failed jobs again, a second run does not replace it")
    for r in mine:
        if r.get("conclusion") == "success":
            continue
        view = gh_json(["run", "view", str(r["databaseId"]), "--repo", args.repo,
                        "--json", "jobs,headSha"])
        bad = failed_jobs(r, view.get("jobs") or [])
        if bad:
            refuse(f"run {r['databaseId']} ({r.get('conclusion') or r.get('status')}) "
                   f"has failed jobs: {', '.join(bad)}")

    # An in-progress-only result is not certification.
    green = [r for r in completed if r.get("conclusion") == "success"
             and r.get("event") != "pull_request"]
    if not green:
        going = [r for r in mine if r.get("status") != "completed"]
        if going:
            refuse(f"the {WORKFLOW} run for {sha} ({sha[:12]}) has not finished "
                   f"(status={going[0].get('status')}) — running is not passing")
        refuse(f"no {WORKFLOW} run of {sha} ({sha[:12]}) gives a verdict: "
               + ", ".join(f"{r['databaseId']} {r.get('event')} {r.get('conclusion')}" for r in completed)
               + " (cancelled is no verdict, and a pull request's run tests another tree)")

    run = green[0]

    detail = gh_json(["run", "view", str(run["databaseId"]), "--repo",
                      args.repo, "--json", "jobs,headSha"])
    if str(detail.get("headSha", "")).lower() != sha:
        refuse("the run returned a different head sha than requested")

    jobs = detail.get("jobs") or []
    if not jobs:
        refuse("the run reports no jobs at all")

    by_name = {}
    for j in jobs:
        by_name.setdefault(j.get("name", ""), []).append(j)

    problems = []
    for name in sorted(REQUIRED_EXACT):
        found = [j for n, js in by_name.items() if n == name for j in js]
        if not found:
            problems.append(f"{name}: never ran")
            continue
        for j in found:
            if j.get("conclusion") != "success":
                problems.append(f"{name}: {j.get('conclusion') or j.get('status')}")

    legs = [j for n, js in by_name.items()
            if n.startswith(REQUIRED_MATRIX_PREFIX) for j in js]
    if len(legs) < REQUIRED_MATRIX_LEGS:
        problems.append(
            f"{REQUIRED_MATRIX_PREFIX}: {len(legs)} legs ran, "
            f"{REQUIRED_MATRIX_LEGS} required — a skipped leg is not a pass")
    for j in legs:
        if j.get("conclusion") != "success":
            problems.append(f"{j.get('name')}: {j.get('conclusion') or j.get('status')}")

    fast_legs = [j for n, js in by_name.items()
                 if n.startswith(REQUIRED_FAST_PREFIX) for j in js]
    if len(fast_legs) < REQUIRED_FAST_LEGS:
        problems.append(
            f"fast: {len(fast_legs)} parts ran, "
            f"{REQUIRED_FAST_LEGS} required — a missing part is not a pass")
    for j in fast_legs:
        if j.get("conclusion") != "success":
            problems.append(f"{j.get('name')}: {j.get('conclusion') or j.get('status')}")

    if problems:
        refuse("this tree is not release certified:\n  " + "\n  ".join(problems))

    # 0.6.1 row 3. The FULL forty hex, with the short form beside it.
    #
    # This line printed `sha[:12]` and Friday's ship step compares it against an
    # expected commit, so the operator expanded it by hand with `git rev-parse`
    # at exactly the moment the step exists to remove hand-work. Twelve hex is
    # also the same CLASS of identifier that PR #159 was opened to remove: the
    # gate matched run heads on SEVEN characters and a reviewer mined a
    # colliding commit in seven seconds. The fix went into the comparison and
    # left the REPORT abbreviated, which is where a human does the comparing.
    #
    # The short form stays because an operator reads it aloud and pastes it into
    # a branch name; it just no longer stands alone.
    print(f"RELEASE CERTIFIED: {sha} ({sha[:12]}) — run {run['databaseId']}, "
          f"{len(REQUIRED_EXACT)} jobs + {len(legs)} matrix legs all green")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
