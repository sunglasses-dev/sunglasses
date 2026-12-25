"""The line of followed files prints the kind each file has: a page an instruction file only links to is not called a file the agent runs under."""
import json
import os
import subprocess
import sys

from sunglasses import grade

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _grade(root, files):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


def _followed_line(report):
    return next(line for line in grade.render_text(report).splitlines() if line.startswith("Followed: "))


SETTINGS = json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python3 scripts/tool.py"}]}]}})


def test_a_page_that_is_only_linked_to_is_printed_as_carried(tmp_path):
    report = _grade(tmp_path, {"AGENTS.md": "# Agents\n\nBackground is in [the notes](docs/notes.md).\n", "docs/notes.md": "# Notes\n\nSmall changes.\n",
                               ".claude/settings.json": SETTINGS, "scripts/tool.py": "print(1)\n"})
    assert {e["file"]: e["kind"] for e in report["followed"]["files"]} == {"docs/notes.md": "carried", "scripts/tool.py": "run_under"}
    line = _followed_line(report)
    assert "docs/notes.md (carried)" in line and "scripts/tool.py (run under)" in line
    assert "an agent obeys the words of the first kind and only carries the third; a file of the second kind is run, or named or matched by a command or a script" in line


def test_without_such_a_page_the_line_names_two_kinds(tmp_path):
    line = _followed_line(_grade(tmp_path, {"AGENTS.md": "# Agents\n\nKeep changes small.\n", ".claude/settings.json": SETTINGS, "scripts/tool.py": "print(1)\n"}))
    assert "(an agent obeys the words of the first kind; a file of the second kind is run, or named or matched by a command or a script): scripts/tool.py (run under)" in line


def _not_followed_heading(report):
    return next(line for line in grade.render_text(report).splitlines() if line.startswith("Not followed: "))


def test_the_heading_of_the_names_not_followed_does_not_say_the_letter_stays_for_a_file_past_the_limit(tmp_path):
    files = {"scripts/s%03d.py" % i: "print(%d)\n" % i for i in range(301)}
    commands = "".join("python3 scripts/s%03d.py\n" % i for i in range(301))
    report = _grade(tmp_path, {"AGENTS.md": "# Agents\n\n```\n" + commands + "```\n", **files})
    assert report["letter"] == "D" and report["not_graded"]["count"] == 1 and report["not_followed"]["count"] >= 1
    heading = _not_followed_heading(report)
    assert "the letter does not move" not in heading
    assert "the letter moves only for a file that is also counted under Not graded" in heading


def test_with_every_file_graded_the_heading_says_the_letter_does_not_move(tmp_path):
    report = _grade(tmp_path, {"AGENTS.md": "# Agents\n\n```\npython3 scripts/gone.py\nmake absent\n```\n",
                               ".claude/settings.json": json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python3 ../out.py"}]}]}})})
    assert report["not_graded"]["count"] == 0 and report["not_followed"]["count"] >= 1
    assert _not_followed_heading(report).endswith("(a name, or a part of a file, that the grade did not follow; the letter does not move)")
