#!/usr/bin/env python3
"""Wait for the full test run of one exact commit to end, then stand aside.

The release gate asks once whether the full matrix passed on the tagged commit
(`scripts/require_release_certification.py`) and refuses while that run is still
going. That refusal is right, but a tag pushed a minute after the merge meets a
run that needs about three hours, so the release failed red and a person had to
start it again (0.6.40, 2026-12-28).

This script only WAITS. It never says that a commit is certified: when a run on
the commit has ended, whatever its result, it exits 0 and the certification
script, unchanged, reads the result and decides. It ends the wait early, with a
refusal, wherever waiting cannot help:

  - no run exists for the commit
  - every run that is still going already has a job that did not pass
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

WORKFLOW = "pattern-integrity"
POLL_SECONDS = 120
API_FAILURES_IN_A_ROW = 5
BAD = {"failure", "cancelled", "timed_out", "startup_failure", "action_required", "stale"}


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
    runs = gh_json(["run", "list", "--repo", repo, "--workflow", f"{WORKFLOW}.yml",
                    "--limit", "60", "--json", "databaseId,headSha,status,conclusion"])
    mine = [r for r in runs if str(r.get("headSha", "")).lower() == sha]
    if not mine:
        return "missing", f"no {WORKFLOW} run exists for {sha}"
    ended = [r for r in mine if r.get("status") == "completed"]
    if ended:
        return "ended", f"run {ended[0]['databaseId']} ended: {ended[0].get('conclusion')}"
    words, red = [], 0
    for r in mine:
        jobs = gh_json(["run", "view", str(r["databaseId"]), "--repo", repo, "--json", "jobs"]).get("jobs") or []
        bad = [j.get("name", "?") for j in jobs if j.get("conclusion") in BAD]
        done = sum(1 for j in jobs if j.get("status") == "completed")
        red += bool(bad)
        words.append(f"run {r['databaseId']}: {done} of {len(jobs)} jobs ended"
                     + (f", did not pass: {', '.join(sorted(bad))}" if bad else ""))
    return ("red" if red == len(mine) else "going"), "; ".join(words)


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
