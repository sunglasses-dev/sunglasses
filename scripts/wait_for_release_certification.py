#!/usr/bin/env python3
"""Wait for the full test run of one exact commit to end, then stand aside.

The release gate asks once whether the full matrix passed on the tagged commit
(`scripts/require_release_certification.py`) and refuses while that run is still
going. That refusal is right, but a tag pushed a minute after the merge meets a
run that needs about three hours, so the release failed red and a person had to
start it again (0.6.40, 2026-12-28).

This script only WAITS. It never says that a commit is certified: when a run on
the commit has ended with a verdict, or none is going any more, it exits 0 and
the certification script reads the runs and decides. A cancelled run and a pull
request's run are no verdict on the commit and do not end the wait. It ends the
wait early, with a refusal, wherever waiting cannot help:

  - no run exists for the commit
  - a run that is still going, or one that was cancelled, has a failed test job
  - the API fails several times in a row
  - the named limit is reached

    python3 scripts/wait_for_release_certification.py <sha> --minutes 240
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time

from require_release_certification import WORKFLOW, failed_jobs

POLL_SECONDS = 120
API_FAILURES_IN_A_ROW = 5


class ApiFailed(Exception):
    pass


def refuse(reason: str) -> None:
    print(f"RELEASE REFUSED: {reason}", file=sys.stderr)
    raise SystemExit(2)


def gh_json(args: list[str]):
    try:
        out = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        refuse("the gh CLI is not installed, so the test run cannot be watched")
    except subprocess.TimeoutExpired:
        raise ApiFailed("no answer within 60s") from None
    if out.returncode != 0:
        raise ApiFailed(out.stderr.strip()[:300] or f"gh exit {out.returncode}")
    try:
        return json.loads(out.stdout)
    except json.JSONDecodeError:
        raise ApiFailed("the reply was not JSON") from None


def look(sha: str, repo: str) -> tuple[str, str]:
    """One look at the commit's runs: ("ended" | "missing" | "red" | "going", words for the log)."""
    runs = gh_json(["run", "list", "--repo", repo, "--workflow", f"{WORKFLOW}.yml", "--commit", sha,
                    "--limit", "60", "--json", "databaseId,headSha,status,conclusion,event"])
    mine = [r for r in runs if str(r.get("headSha", "")).lower() == sha]
    if not mine:
        return "missing", f"no {WORKFLOW} run exists for {sha}"
    ended = [r for r in mine if r.get("status") == "completed"]
    verdict = [r for r in ended if r.get("conclusion") != "cancelled"
               and (r.get("event") != "pull_request" or r.get("conclusion") != "success")]
    if verdict or len(ended) == len(mine):
        r = (verdict or ended)[0]
        return "ended", f"run {r['databaseId']} ended: {r.get('conclusion')}"
    words, red = [], False
    for r in mine:
        if r.get("conclusion") == "success":
            continue
        jobs = gh_json(["run", "view", str(r["databaseId"]), "--repo", repo, "--json", "jobs"]).get("jobs") or []
        bad = failed_jobs(r, jobs)
        done = sum(1 for j in jobs if j.get("status") == "completed")
        red = red or bool(bad)
        words.append(f"run {r['databaseId']} {r.get('conclusion') or 'going'}: {done} of {len(jobs)} jobs ended"
                     + (f", failed: {', '.join(bad)}" if bad else ""))
    return ("red" if red else "going"), "; ".join(words)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("sha", help="the exact commit being released")
    ap.add_argument("--repo", default="sunglasses-dev/sunglasses")
    ap.add_argument("--minutes", type=float, required=True, help="the longest wait")
    ap.add_argument("--poll-seconds", type=float, default=POLL_SECONDS)
    args = ap.parse_args()
    sha = args.sha.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        refuse(f"{args.sha!r} is not a full 40-character commit sha")

    start, failures = time.monotonic(), 0
    while True:
        try:
            state, words = look(sha, args.repo)
            failures = 0
        except ApiFailed as e:
            failures += 1
            state, words = "going", f"the GitHub API failed ({failures} in a row): {e}"
            if failures >= API_FAILURES_IN_A_ROW:
                refuse(words)
        waited = (time.monotonic() - start) / 60
        print(f"{waited:.0f} min: {words}", flush=True)
        if state == "ended":
            return 0
        if state == "missing":
            refuse(f"{words}; an unverified tree is not publishable")
        if state == "red":
            refuse(f"the tests of {sha[:12]} cannot pass any more: {words}")
        if waited >= args.minutes:
            refuse(f"the tests of {sha[:12]} have not ended after {args.minutes:g} minutes; "
                   "running is not passing. Start this job again when they have")
        time.sleep(args.poll_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
