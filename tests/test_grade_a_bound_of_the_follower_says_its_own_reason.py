"""A file that was read and whose names go past a bound of the follower is not said to be past the limit on how many files are read."""
import json
import os
import subprocess
import sys

from sunglasses import grade, grade_follow

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_a_pattern_that_matches_more_files_than_are_looked_at_says_so(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / "data").mkdir()
    for i in range(grade_follow.MAX_GLOB_MATCHES + 1):
        (tmp_path / "data" / ("f%04d.txt" % i)).write_text("x\n", encoding="utf-8")
    hook = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "cat data/*.txt"}]}]}}
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(hook), encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--no-machine", "--date", "2026-12-22", str(tmp_path)],
                         capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=600)
    said = grade.cause_words("past_file_limit", 0)
    assert ".claude/settings.json  (%s)" % said in out.stdout, out.stdout[:2000]
    assert "which is 2,000" not in out.stdout.split("What this report does not cover")[0]
    assert grade.why_is_written("past_file_limit", said)
