"""What a test says about a failed check since a check that is not yet right often enough gives no letter: the check still FAILED, on that file
and line, and the report says look first. "No letter" alone would let a lost catch pass green, so the two are asserted in one place.

    caught(report_or_folder, "fetch_and_run", "setup.sh", 3)              # look first: no letter, the row failed there
    caught(report, "approvals_off", ".claude/settings.json", 1, "D")      # a letter that stands, the row failed there
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _report(folder):
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(folder)],
                         capture_output=True, text=True, env=env, cwd=str(folder), timeout=300)
    return json.loads(out.stdout)


def caught(folder, check, file, line=None, state="look_first"):
    """`folder` is a graded report or the folder to grade. `state` is "look_first" or the letter that stands. Returns the report."""
    report = folder if isinstance(folder, dict) else _report(folder)
    rows = {r["key"]: r for r in report["checks"]}
    row = rows[check]
    found = {f["file"]: f["lines"] for f in row["files"]}
    failed = {key: [(f["file"], f["lines"]) for f in r["files"]] for key, r in rows.items() if r["state"] == "fail"}
    assert row["state"] == "fail" and file in found, (check, file, failed)
    assert line is None or line in found[file], (check, file, line, found[file])
    if state == "look_first":
        assert report["letter"] is None and report["state"] == "look_first" and report["lines_to_read"] >= 1, (report["letter"], report["state"])
    else:
        assert report["letter"] == state and report["state"] == "letter", (report["letter"], report["state"], state)
    return report
