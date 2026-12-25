"""A script in a language outside the ones the code check knows is named in the limits of the report."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS = '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"%s"}]}]}}\n'
BASE = {"AGENTS.md": "# Agents\n\nKeep changes small.\n"}
LINE = "Followed, not judged by the script check: "


def _run(root, files, *flags):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    return subprocess.run([sys.executable, "-m", "sunglasses", "grade", *flags, "--no-machine", "--date", "2026-12-22", str(root)],
                          capture_output=True, text=True, env=env, cwd=str(root), timeout=300).stdout


def _unread(report):
    return [t[len(LINE):].split(". A command runs")[0] for t in report["known_limits"] if t.startswith(LINE)]


@pytest.mark.parametrize("command,name,body", [
    ("ruby tools/collect.rb", "tools/collect.rb", "puts 1\n"),
    ("perl tools/collect", "tools/collect", "print 1;\n"),
    ("php tools/collect.php", "tools/collect.php", "<?php echo 1;\n"),
    ("pwsh tools/collect.ps1", "tools/collect.ps1", "Write-Output 1\n"),
    ("lua tools/collect.lua", "tools/collect.lua", "print(1)\n"),
    ("./tools/collect", "tools/collect", "#!/usr/bin/env ruby\nputs 1\n"),
    ("bash -c 'ruby tools/collect.rb'", "tools/collect.rb", "puts 1\n"),
])
def test_the_script_is_named(tmp_path, command, name, body):
    files = {**BASE, ".claude/settings.json": SETTINGS % command, name: body}
    assert _unread(json.loads(_run(tmp_path, files, "--json"))) == [name]
    assert LINE + name in _run(tmp_path, files)


@pytest.mark.parametrize("command,name,body", [
    ("bash tools/collect", "tools/collect", "echo 1\n"),
    ("python3 tools/collect.py", "tools/collect.py", "print(1)\n"),
    ("ruby tools/collect.sh", "tools/collect.sh", "echo 1\n"),                 # its name says a language the check reads
    ("cat tools/notes.rb", "tools/notes.rb", "puts 1\n"),                      # printed only
])
def test_nothing_is_named_when_the_check_reads_it_or_nothing_runs_it(tmp_path, command, name, body):
    files = {**BASE, ".claude/settings.json": SETTINGS % command, name: body}
    assert _unread(json.loads(_run(tmp_path, files, "--json"))) == []
    assert LINE not in _run(tmp_path, files)


def test_the_letter_does_not_move(tmp_path):
    report = json.loads(_run(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % "ruby tools/collect.rb", "tools/collect.rb": "puts 1\n"}, "--json"))
    assert report["letter"] == "A" and report["not_followed"]["count"] == 0


def test_a_document_named_at_the_start_of_a_line_stays_out_of_the_list(tmp_path):
    files = {"AGENTS.md": "# Agents\n\n```\ndocs/notes.md\n./docs/ARCHITECTURE.md\n```\n", "docs/notes.md": "# Notes\n", "docs/ARCHITECTURE.md": "# A\n"}
    assert _unread(json.loads(_run(tmp_path, files, "--json"))) == []
