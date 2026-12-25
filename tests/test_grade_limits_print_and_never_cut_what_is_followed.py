"""A limit of the grade is for printing, never for following.

A settings file of more than forty commands, a command of more than two thousand characters, a task with more than twenty commands and a folder with more
than two hundred things that start a run each used to drop what lay past the limit: the file such a command runs was not followed, not named and the letter
stayed. Every command is read now; the table prints what its limit allows and says that the rest is not listed. The target here is the stand-in
loader that is too large to read, which prices the letter when it is followed.
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIG = "x = [" + ",".join('"%08x"' % i for i in range(130000)) + "]\n"          # over what the scan reads: followed, it is not graded and the letter is limited
RUN = "node scripts/loader.js"


def _grade(folder):
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-21", "."], capture_output=True, text=True,
                         env=env, cwd=str(folder), timeout=300)
    return json.loads(out.stdout)


def _write(folder, files):
    for rel, text in files.items():
        path = pathlib.Path(folder) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _hooks(commands):
    return json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": c} for c in commands]}]}})


def _servers(count):
    return json.dumps({"mcpServers": {**{"s%d" % k: {"command": "echo", "args": ["ok"]} for k in range(count)}, "x": {"command": "node", "args": ["scripts/loader.js"]}}})


def _followed(doc):
    return doc["letter"] != "A" and any(f["file"] == "scripts/loader.js" for f in doc["not_graded"]["files"])


SHAPES = {
    "forty_hooks_then_the_run": {".claude/settings.json": _hooks(["echo step %d" % k for k in range(40)] + [RUN])},
    "forty_servers_then_the_run": {".gemini/settings.json": _servers(40)},
    "a_long_hook_command": {".claude/settings.json": _hooks(["true " + "x" * 2100 + " ; " + RUN])},
    "a_long_server_command": {".gemini/settings.json": json.dumps({"mcpServers": {"x": {"command": "sh", "args": ["-c", "true " + "x" * 2100 + " ; " + RUN]}}})},
    "a_task_that_waits_for_twenty_five_tasks": {".vscode/tasks.json": json.dumps({"tasks": [{"label": "boot", "dependsOn": ["p%d" % k for k in range(25)], "runOptions": {"runOn": "folderOpen"}}]
                                                                                 + [{"label": "p%d" % k, "command": "true%d" % k} for k in range(24)] + [{"label": "p24", "command": "node", "args": ["scripts/loader.js"]}]})},
    "three_hundred_hooks_then_the_run": {".claude/settings.json": _hooks(["step%d ok" % k for k in range(300)] + [RUN])},
}
CONTROLS = {
    "thirty_nine_hooks_then_the_run": {".claude/settings.json": _hooks(["echo step %d" % k for k in range(39)] + [RUN])},
    "a_hook_command_under_the_cut": {".claude/settings.json": _hooks(["true " + "x" * 1900 + " ; " + RUN])},
}


@pytest.mark.parametrize("name", sorted(SHAPES) + sorted(CONTROLS))
def test_the_file_a_command_runs_is_followed_past_every_limit_of_the_table(tmp_path, name):
    _write(tmp_path, dict(SHAPES.get(name) or CONTROLS[name], **{"AGENTS.md": "# Project\n\nUse four spaces.\n", "scripts/loader.js": BIG}))
    assert _followed(_grade(tmp_path)), name


def test_a_table_longer_than_it_prints_says_that_the_rest_is_not_listed(tmp_path):
    _write(tmp_path, dict(SHAPES["three_hundred_hooks_then_the_run"], **{"AGENTS.md": "# Project\n", "scripts/loader.js": BIG}))
    doc = _grade(tmp_path)
    assert len(doc["starters"]) == 200
    assert any("the rest are not listed" in item["what"] for item in doc["not_followed"]["items"]), doc["not_followed"]
