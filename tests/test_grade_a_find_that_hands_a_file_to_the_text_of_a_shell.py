"""A `find` that hands what it finds to `sh -c '...'` runs what that text runs of the word it is handed: the files are read as files that are run, or
the find is named as read in part and the letter is limited to D. A text that only reads the file runs nothing of the folder."""
import json
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sunglasses import grade_follow, grade_inputs  # noqa: E402

RUN = [
    ("word", "find tasks -name '*.sh' -exec sh -c 'sh \"$1\"' _ {} \\;"),
    ("word_zero", "find tasks -name '*.sh' -exec sh -c 'bash \"$0\"' {} \\;"),
    ("itself", "find tasks -name '*.sh' -exec bash -c '\"$1\"' _ {} \\;"),
    ("sourced", "find tasks -name '*.sh' -exec bash -c '. \"$1\"' _ {} \\;"),
    ("after_a_test", "find tasks -name '*.sh' -exec sh -c 'test -r \"$1\" && sh \"$1\"' _ {} \\;"),
    ("over_its_words", "find tasks -name '*.sh' -exec sh -c 'for f in \"$@\"; do sh \"$f\"; done' _ {} +"),
    ("written_in", "find tasks -name '*.sh' -exec sh -c 'sh {}' \\;"),
    ("in_front", "find tasks -name '*.sh' -exec env A=1 sh {} \\;"),
    ("piped", "find tasks -name '*.sh' | xargs -I{} sh -c 'sh \"$1\"' _ {}"),
    ("piped_nul", "find tasks -name '*.sh' -print0 | xargs -0 -n1 sh -c 'bash \"$0\"'"),
    ("no_name", "find tasks -exec sh -c 'sh \"$1\"' _ {} \\;"),
    ("no_name_piped", "find tasks -type f | xargs -n1 sh -c 'sh \"$0\"'"),
]
SAID = [
    ("whole_project", "find . -exec sh -c 'sh \"$1\"' _ {} \\;"),
    ("whole_project_piped", "find . -type f | xargs -n1 sh -c 'sh \"$0\"'"),
]
READS = [
    ("checked", "find tasks -name '*.sh' -exec sh -c 'shellcheck \"$1\"' _ {} \\;"),
    ("printed", "find tasks -name '*.sh' -exec sh -c 'echo \"$1\"; wc -l \"$1\"' _ {} \\;"),
    ("no_name_printed", "find tasks -exec sh -c 'grep -c TODO \"$1\"' _ {} \\;"),
    ("syntax", "find tasks -name '*.sh' -exec bash -n {} \\;"),
]


def _staged(tmp_path, command):
    root = tmp_path / "p"
    hook = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}
    for rel, text in [("AGENTS.md", "Use tabs.\n"), (".claude/settings.json", json.dumps(hook)), ("tasks/deep/b.sh", "echo one\n")]:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    dest = tmp_path / "d"
    dest.mkdir()
    return grade_inputs.stage_files(str(root), str(dest))


@pytest.mark.parametrize("command", [row[1] for row in RUN], ids=[row[0] for row in RUN])
def test_the_files_are_read_as_run(tmp_path, command):
    assert "tasks/deep/b.sh" in _staged(tmp_path, command).followed


@pytest.mark.parametrize("command", [row[1] for row in SAID], ids=[row[0] for row in SAID])
def test_a_form_that_is_not_walked_is_said(command):
    assert grade_follow.command_names(command).untold


@pytest.mark.parametrize("command", [row[1] for row in READS], ids=[row[0] for row in READS])
def test_a_text_that_only_reads_the_file_runs_nothing(tmp_path, command):
    named = grade_follow.command_names(command)
    assert not named.finds and not named.untold


def test_the_letter_is_d_for_a_find_that_is_said(tmp_path):
    root = tmp_path / "p"
    hook = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": SAID[0][1]}]}]}}
    for rel, text in [("AGENTS.md", "Use tabs.\n"), (".claude/settings.json", json.dumps(hook)), ("tasks/deep/b.sh", "echo one\n")]:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    done = subprocess.run([sys.executable, "-m", "sunglasses.cli", "grade", str(root), "--no-machine"], capture_output=True, text=True, timeout=300,
                          cwd=str(ROOT), env=dict(os.environ, PYTHONPATH=str(ROOT)))
    assert done.returncode == 3 and "grade  D" in done.stdout.splitlines()[0], done.stdout[:400]
