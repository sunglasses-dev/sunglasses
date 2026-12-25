"""After a change to a folder that cannot be placed, a name gets one row that says so, and never also that no such file is there."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEAD = '#!/bin/bash\nSCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"\nROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd -P)"\ncd "$ROOT_DIR"\n'


def _grade(root, body):
    files = {".claude/settings.json": json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "bash tools/qa/lint.sh"}]}]}}),
             "tools/qa/lint.sh": HEAD + body, "App/Integration/bridge.swift": "let a = 1\n", ".agents/skills/a/SKILL.md": "---\nname: a\n---\nhi\n"}
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data)
    (root / ".claude").mkdir(exist_ok=True)
    os.symlink("../.agents/skills", root / ".claude" / "skills")
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


@pytest.mark.parametrize("body,name", [
    ('if [[ -L .claude/skills && "$(readlink .claude/skills)" == "../.agents/skills" ]]; then\n  echo ok\nfi\n', ".claude/skills"),
    ('rg -n "LogiBridge" App/ -g "!App/Integration/**" App/Integration\n', "App/Integration"),
    ('find . -type f -not -path "./dist/*" -not -path "./vendor/*"\nfor d in dist/ vendor/; do echo "$d"; done\n', "vendor/"),
    ('pass() { echo "$1"; }\npass ".claude/skills points to ../.agents/skills"\n', ".claude/skills"),
    ('fail() { echo "$1"; }\nfail "App/Integration must hold the bridge"\n', "App/Integration"),
], ids=["a link", "a folder", "left out names", "a message about a link", "a message about a folder"])
def test_no_row_says_a_thing_that_is_there_is_not_there(tmp_path, body, name):
    rows = [(e["file"], e["what"]) for e in _grade(tmp_path, body)["not_followed"]["items"]]
    assert not [r for r in rows if "no such file" in r[1]], rows
    assert len([r for r in rows if r[1].startswith(name + " (")]) <= 1, rows


def test_a_script_named_after_the_change_is_still_listed(tmp_path):
    rows = [(e["file"], e["what"]) for e in _grade(tmp_path, "sh other/step.sh\n")["not_followed"]["items"]]
    assert [r for r in rows if r[1].startswith("…/step.sh (after a folder change")], rows


def test_without_a_folder_change_a_script_that_is_not_there_is_said(tmp_path):
    rows = [(e["file"], e["what"]) for e in _grade(tmp_path, 'cd .\nsh other/step.sh\n')["not_followed"]["items"]]
    assert rows, rows
