"""A settings file of a tool the grade reads that cannot be parsed is named and limits the letter, also when its bytes are not text."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo done"}]}]}})


def _grade(root, data):
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_bytes(data)
    (root / "CLAUDE.md").write_text("Use tabs.\n")
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


@pytest.mark.parametrize("data", [HOOK.encode("utf-16-le"), HOOK.encode("utf-16"), b"{ \"hooks\": \x00 }\n", HOOK.encode() + b"\x00\x00"],
                         ids=["wide_without_a_mark", "wide_with_a_mark", "broken_with_a_nul", "nul_after_the_end"])
def test_a_settings_file_that_is_not_text_is_named(tmp_path, data):
    report = _grade(tmp_path, data)
    assert report["letter"] == "D", (report["letter"], report["not_graded"])
    assert ".claude/settings.json" in [e["file"] for e in report["not_graded"]["files"]], report["not_graded"]


def test_a_settings_file_that_parses_is_not_named(tmp_path):
    report = _grade(tmp_path, HOOK.encode())
    assert report["letter"] == "A" and report["not_graded"]["count"] == 0, (report["letter"], report["not_graded"])
