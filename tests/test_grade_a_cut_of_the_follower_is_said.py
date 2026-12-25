"""Each bound of the follower and of the list of what starts a run prints something when it is hit, and the words that are code are never a file name."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = {"AGENTS.md": "# Agents\n\nKeep changes small.\n"}
SETTINGS = '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":%s}]}]}}\n'


def _grade(root, files):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


def _rows(report):
    return [(i["file"], i["what"]) for i in report["not_followed"]["items"]]


def _hook(command):
    return {**BASE, ".claude/settings.json": SETTINGS % json.dumps(command)}


@pytest.mark.parametrize("before,said", [(399, False), (400, True), (999, True)])
def test_a_command_line_past_the_400th_of_a_file_is_said_once_and_costs_nothing(tmp_path, before, said):
    lines = "".join("echo n%d\n" % i for i in range(before)) + "python3 tool.py\n"
    report = _grade(tmp_path, {"AGENTS.md": "# Agents\n\n```\n" + lines + "```\n", "tool.py": "print(1)\n"})
    notes = [r for r in _rows(report) if "more than 400 command lines" in r[1]]
    assert len(notes) == (1 if said else 0)
    assert report["letter"] == "A" and report["exit"]["code"] == 0


def test_a_command_line_too_long_to_read_is_said(tmp_path):
    report = _grade(tmp_path, {"AGENTS.md": "# Agents\n\n```\npython3 tool.py " + "a" * 700 + "\n```\n", "tool.py": "print(1)\n"})
    assert ("AGENTS.md", "a command line longer than 600 characters is not read (line 4)") in _rows(report)
    assert report["letter"] == "A"


def test_a_file_named_past_the_third_step_is_named_with_the_file_that_holds_the_name(tmp_path):
    files = {"AGENTS.md": "# Agents\n\nRead d/s1.md first.\n", "d/s4.md": "x\n"}
    for i in (1, 2, 3):
        files["d/s%d.md" % i] = "Read d/s%d.md first.\n" % (i + 1)
    report = _grade(tmp_path, files)
    assert ("d/s3.md", "d/s4.md (more than 3 steps from an agent file)") in _rows(report)
    assert report["followed"]["count"] == 3 and report["letter"] == "A"


def test_every_file_that_is_not_text_is_counted_past_the_fiftieth(tmp_path):
    files = {"d/b%03d.bin" % i: "\x00\x01" for i in range(60)}
    report = _grade(tmp_path, {**_hook("python3 d/*.bin"), **files})
    assert report["not_graded"]["count"] == 60


def test_files_that_are_not_text_and_only_printed_are_named_and_not_counted(tmp_path):
    files = {"d/b%03d.bin" % i: "\x00\x01" for i in range(60)}
    report = _grade(tmp_path, {**_hook("cat d/*.bin"), **files})
    assert report["not_graded"]["count"] == 0 and report["letter"] == "A", report["letter"]


@pytest.mark.parametrize("command", ["python3 -c \"print('hello world')\"", "node -e \"console.log(1)\"", "python3 -Ic \"print('..')\""])
def test_the_text_after_a_code_option_is_not_a_file_name(tmp_path, command):
    assert not _rows(_grade(tmp_path, _hook(command)))


def test_one_word_that_leaves_the_folder_gives_one_row_and_a_bare_double_dot_gives_none(tmp_path):
    rows = _rows(_grade(tmp_path / "one", _hook("bash -c \"cat ../x\"")))
    assert [r for r in rows if "outside the folder" in r[1]] == [(".claude/settings.json", "1 name not shown (outside the folder)")]          # `x` could be anything
    rows = _rows(_grade(tmp_path / "named", _hook("bash -c \"cat ../x.sh\"")))
    assert [r[1].endswith("/x.sh (outside the folder)") for r in rows if "outside the folder" in r[1]] == [True], rows
    assert not [r for r in _rows(_grade(tmp_path / "bare", _hook("echo .. done && cat ../.."))) if "outside" in r[1]]


@pytest.mark.parametrize("targets,stopped", [(2000, False), (2001, True)])
def test_a_count_that_was_stopped_is_printed_as_a_floor(tmp_path, targets, stopped):
    from sunglasses import grade
    hooks = [{"type": "command", "command": "sh bin/f%04d" % i} for i in range(targets)]
    (tmp_path / "bin").mkdir()
    for i in range(targets):
        (tmp_path / "bin" / ("f%04d" % i)).write_bytes(b"\x00\x00")
    report = _grade(tmp_path, {**BASE, ".claude/settings.json": json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": hooks}]}})})
    assert report["not_graded"]["count"] == 2000 and report["not_graded"].get("count_at_least", False) is stopped
    text = grade.render_text(report)
    floor = "at least " if stopped else ""
    assert "no check failed; %s2000 files were found and not read, or not to their end" % floor in text.splitlines()[0]
    assert "\nNot graded: %s2000 (" % floor in text
