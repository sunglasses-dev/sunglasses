"""A name the follower cannot follow is named once in the list of what was not followed, and it costs the letter nothing. A file a name led to
that was not opened because of the limit on followed files is the other kind: it limits the letter like any file the grade did not look at."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS = '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"%s"}]}]}}\n'
BASE = {"AGENTS.md": "# Agents\n\nKeep changes small.\n"}


def _write(root, files):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return root


def _grade(root):
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


def _rows(report):
    return [(i["file"], i["what"]) for i in report["not_followed"]["items"]]


def _followed(report):
    return sorted(f["file"] for f in report["followed"]["files"])


def test_a_dotdot_path_in_a_command_is_named_and_costs_nothing(tmp_path):
    report = _grade(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % "cat ../notes.md"}))
    assert (".claude/settings.json", "…/notes.md (outside the folder)") in _rows(report)
    assert report["letter"] == "A" and report["exit"]["code"] == 0 and report["not_graded"]["count"] == 0


def test_a_dotdot_path_in_a_hook_that_a_place_inside_the_folder_takes_is_followed_and_not_named(tmp_path):
    root = _write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % "cat ../notes.md", "notes.md": "# notes\n"})
    report = _grade(root)
    assert "notes.md" in _followed(report) and not [r for r in _rows(report) if "outside the folder" in r[1]]


def test_a_dotdot_path_in_an_instruction_file_is_named_and_costs_nothing(tmp_path):
    report = _grade(_write(tmp_path, {"AGENTS.md": "# Agents\n\nRead ../notes.md before you start.\n"}))
    assert ("AGENTS.md", "…/notes.md (outside the folder)") in _rows(report)
    assert report["letter"] == "A" and report["exit"]["code"] == 0


def test_a_dotdot_path_that_stays_inside_the_folder_from_a_nested_file_is_not_named(tmp_path):
    root = _write(tmp_path, {"AGENTS.md": "# Agents\n\nRead docs/a.md first.\n", "docs/a.md": "# a\n\nRead ../b.md next.\n"})
    assert not [r for r in _rows(_grade(root)) if "outside the folder" in r[1]]


def test_a_script_a_command_names_that_is_not_there_is_named_and_one_that_is_there_is_followed(tmp_path):
    report = _grade(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % "python3 absent.py"}))
    assert (".claude/settings.json", "absent.py (no such file in the folder)") in _rows(report)
    assert report["letter"] == "A" and report["exit"]["code"] == 0
    there = _grade(_write(tmp_path / "there", {**BASE, ".claude/settings.json": SETTINGS % "python3 tool.py", "tool.py": "print(1)\n"}))
    assert "tool.py" in _followed(there) and not [r for r in _rows(there) if "no such file" in r[1]]


def test_after_a_double_dash_every_word_is_a_name_and_before_it_a_dash_word_is_an_option(tmp_path):
    named = _grade(_write(tmp_path / "named", {**BASE, ".claude/settings.json": SETTINGS % "cat -- -notes.txt", "-notes.txt": "hello\n"}))
    assert "-notes.txt" in _followed(named)
    option = _grade(_write(tmp_path / "option", {**BASE, ".claude/settings.json": SETTINGS % "cat -notes.txt", "-notes.txt": "hello\n"}))
    assert "-notes.txt" not in _followed(option)
    script = _grade(_write(tmp_path / "script", {**BASE, ".claude/settings.json": SETTINGS % "python3 -- -run.py", "-run.py": "print(1)\n"}))
    assert "-run.py" in _followed(script)


@pytest.mark.parametrize("count,exit_code,left", [(300, 0, 0), (303, 3, 3)])
def test_a_file_not_opened_because_of_the_limit_on_followed_files_limits_the_letter(tmp_path, count, exit_code, left):
    names = ["docs/f%03d.md" % i for i in range(count)]
    files = {n: "# note\n" for n in names}
    files["AGENTS.md"] = "# Agents\n\n" + "".join("Read %s first.\n" % n for n in names)
    report = _grade(_write(tmp_path, files))
    assert report["exit"]["code"] == exit_code and report["followed"]["count"] == 300
    assert report["not_graded"]["count"] == left
    assert {f["reason"] for f in report["not_graded"]["files"]} <= {"past_follow_limit"}
    assert len([r for r in _rows(report) if "past the limit of 300" in r[1]]) == left


def test_the_row_past_the_limit_names_the_file_that_holds_the_name_and_not_the_file_itself(tmp_path):
    names = ["s/f%03d.sh" % i for i in range(303)]
    files = {n: "echo hello\n" for n in names}
    files["g/run.sh"] = "".join("bash %s\n" % n for n in names)
    report = _grade(_write(tmp_path, {**BASE, **files, ".claude/settings.json": SETTINGS % "bash g/run.sh"}))
    rows = [r for r in _rows(report) if "past the limit of 300" in r[1]]
    assert rows and {f for f, _what in rows} == {"g/run.sh"}, rows[:3]
    assert len({what for _f, what in rows}) == len(rows) == report["not_graded"]["count"], rows[:3]


def test_an_order_to_read_a_file_of_the_folder_that_is_not_there_holds_nothing_to_grade_and_is_not_named(tmp_path):
    report = _grade(_write(tmp_path, {"AGENTS.md": "# Agents\n\nRead docs/absent.md first.\n\nOpen the pages under mui/material and load 4.2s of data.\n",
                                     ".claude/hooks/a.sh": "jq -r .tool_input.file_path\n"}))
    assert not _rows(report)
    assert report["letter"] == "A" and report["exit"]["code"] == 0


@pytest.mark.parametrize("command,name,listed", [
    ("bash scripts/absent.sh", "…/absent.sh", True),           # named by a path: a folder in it
    ("python3 tools/absent", "1 name not shown", True),
    ("./absent", "1 name not shown", True),
    ("bash absent.sh", "absent.sh", True),                           # a script's ending, handed to an interpreter word
    ("python3 absent.py", "absent.py", True),
    ("node absent.js", "absent.js", True),
    ("absent.sh --quiet", "absent.sh", False),                       # a script's ending as the command word itself: the shell looks on PATH
    ("absent.py", "absent.py", False),
    ("bash absent", "absent", False),                                # an interpreter word with a bare name
])
def test_an_absent_script_in_a_hook_command_is_named_by_its_path_or_by_its_ending_after_an_interpreter(tmp_path, command, name, listed):
    report = _grade(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % command}))
    row = (".claude/settings.json", name + " (no such file in the folder)")
    assert (row in _rows(report)) is listed
    assert listed or not [r for r in _rows(report) if name in r[1]]
    assert report["letter"] == "A" and report["exit"]["code"] == 0
