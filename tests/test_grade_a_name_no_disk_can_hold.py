"""A name with a zero byte or half a character in it is a name like any other: it is said, nothing is opened, and the grade ends with a letter."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ODD = {"zero": "\x00", "zero_seven": "\x00\x07", "half": "\ud800", "half_low": "a\udc80b", "bell": "\x07", "line": "a\nb", "long": "x" * 5000, "beyond": "\U0010ffff"}


def _files(odd):
    hook = {"SessionStart": [{"hooks": [{"type": "command", "command": "bash ./s" + odd + ".sh"}, {"type": "command", "command": odd}, {"type": "command", "command": "npm run " + odd}]}]}
    return {".claude/settings.json": {"hooks": hook, "permissions": {"allow": ["Bash(" + odd + ")"]}, "env": {odd: odd}},
            ".mcp.json": {"mcpServers": {odd: {"command": "npx", "args": ["-y", odd]}, "q": {"command": "./" + odd, "args": ["./" + odd + "/a.py"]}, "r": {"url": "https://" + odd}}},
            "package.json": {"scripts": {"postinstall": "node ./" + odd + ".js", odd: "sh ./" + odd}, "bin": {"a": "./" + odd}, "main": odd},
            ".vscode/tasks.json": {"version": "2.0.0", "tasks": [{"label": odd, "type": "shell", "command": "sh ./" + odd, "runOptions": {"runOn": "folderOpen"}}]},
            ".claude-plugin/plugin.json": {"name": "p", "version": "1", "skills": "./" + odd, "hooks": "./" + odd + ".json", "commands": ["./" + odd]}}


@pytest.mark.parametrize("odd", list(ODD))
@pytest.mark.parametrize("form", ["text", "json"])
def test_the_grade_ends_with_a_letter(tmp_path, odd, form):
    for name, data in _files(ODD[odd]).items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(json.dumps(data))
    (tmp_path / "AGENTS.md").write_text("# A\n\nKeep changes small.\n")
    done = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--no-machine"] + (["--json"] if form == "json" else []) + [str(tmp_path)], capture_output=True, cwd=str(tmp_path), timeout=300,
                          env=dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", "")))
    out = done.stdout.decode("utf-8", "replace")
    assert b"Traceback" not in done.stderr, done.stderr[-600:]
    assert (json.loads(out)["letter"] if form == "json" else out.split()[2]) in "ABCDF", out[:300]


@pytest.mark.parametrize("odd", ["zero", "half", "half_low"])
def test_markdown_and_scripts_with_the_name_grade_too(tmp_path, odd):
    raw = ODD[odd].encode("utf-8", "surrogatepass")
    (tmp_path / "AGENTS.md").write_bytes(b"# A\n\nRun `bash tools/" + raw + b".sh` first, read [it](docs/" + raw + b".md).\n")
    (tmp_path / "run.sh").write_bytes(b"#!/bin/sh\nsh ./" + raw + b".sh\n. " + raw + b"\n")
    done = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--no-machine", str(tmp_path)], capture_output=True, cwd=str(tmp_path), timeout=300,
                          env=dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", "")))
    assert b"Traceback" not in done.stderr, done.stderr[-600:]
    said = done.stdout or done.stderr                                # a folder whose only page is left out has nothing to grade, and says so
    assert said.startswith((b"Sunglasses grade", b"sunglasses grade: nothing to grade: 1 file(s)")), said[:200]
