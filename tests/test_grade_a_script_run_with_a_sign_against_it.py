"""A row never calls a file absent when it is there with a sign of the shell written against its name, and never puts the word `run` in a command that
does not hold it."""
import json
import subprocess
import sys

import pytest


def _rows(tmp_path, command, files):
    hook = json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}})
    for rel, text in dict(files, **{".claude/settings.json": hook, "AGENTS.md": "Run the tests before a commit.\n"}).items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    done = subprocess.run([sys.executable, "-m", "sunglasses", "grade", str(tmp_path), "--json", "--date", "2026-12-23", "--no-machine"],
                          capture_output=True, text=True, timeout=300)
    report = json.loads(done.stdout)
    return report["letter"], " | ".join(item["what"] for item in report["not_followed"]["items"])


@pytest.mark.parametrize("command", ["./vendor/check>log", "./vendor/check&", "cd vendor && ./check>log", "./tools/check>log"])
def test_a_file_that_is_there_is_not_called_absent(tmp_path, command):
    ok = "#!/bin/sh\necho ok\n"
    assert "no such file" not in _rows(tmp_path, command, {"vendor/check": ok, "tools/check": ok})[1]


@pytest.mark.parametrize("command, written", [
    ("pnpm audit", "pnpm audit"), ("yarn why left-pad", "yarn why"), ("pnpm outdated", "pnpm outdated"), ("yarn nothere", "yarn nothere")])
def test_a_command_without_the_word_run_is_named_as_written(tmp_path, command, written):
    letter, rows = _rows(tmp_path, command, {"package.json": json.dumps({"scripts": {"other": "echo ok"}})})
    assert letter == "A" and " run " not in rows
    if rows:
        assert written + " (no script of this name in package.json: a command of " in rows


@pytest.mark.parametrize("command", ["npm run nothere", "pnpm run nothere", "yarn run nothere", "npm rum nothere"])
def test_a_script_asked_for_with_run_keeps_its_row(tmp_path, command):
    rows = _rows(tmp_path, command, {"package.json": json.dumps({"scripts": {"other": "echo ok"}})})[1]
    assert command.split()[0] + " run, 1 name not shown (no such script in package.json)" in rows and "nothere" not in rows
