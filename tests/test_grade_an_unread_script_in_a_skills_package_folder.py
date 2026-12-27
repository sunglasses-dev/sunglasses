"""A script in a skill's installed packages that the page orders run and that cannot be read limits the letter, as it does in a plain folder.
A compiled program there is named in the first line; the package folder itself leaves no letter (Look first)."""
import pytest

from tests.test_grade_a_file_that_is_run_in_a_left_out_folder_is_read import BLOB, _grade

PAGE = "---\nname: helper\ndescription: Formats notes.\n---\n# Helper\n\nRun `%s` before you start.\n"
UNREAD = "echo ready\n# \x00\n"
AT = "skills/helper/"


@pytest.mark.parametrize("order,name", [
    ("sh node_modules/x/setup.sh", "node_modules/x/setup.sh"), ("sh .venv/x/setup.sh", ".venv/x/setup.sh"),
    ("node node_modules/x/setup.js", "node_modules/x/setup.js"), ("python3 venv/x/setup.py", "venv/x/setup.py"), ("sh scripts/setup.sh", "scripts/setup.sh"),
])
def test_an_ordered_script_that_cannot_be_read_limits_the_letter(tmp_path, order, name):
    report = _grade(tmp_path, {AT + "SKILL.md": PAGE % order, AT + name: UNREAD})
    rows = [(e["file"], e["reason"]) for e in report["not_graded"]["files"] if e["reason"] != "skill_packages"]
    assert rows == [(AT + name, "not_text")], (rows, report["unopened"])
    assert report["letter"] == "D" and report["exit"]["code"] == 3, (report["letter"], report["exit"])


def test_a_compiled_program_there_is_named_and_there_is_no_letter(tmp_path):
    report = _grade(tmp_path, {AT + "SKILL.md": PAGE % "node_modules/x/bin/tool", AT + "node_modules/x/bin/tool": b"\x7fELF" + BLOB})
    assert report["letter"] is None and report["exit"]["code"] == 3 and report["unopened"]["installed_run"] == 1, (report["letter"], report["unopened"])


def test_an_unread_script_that_nothing_runs_is_no_D(tmp_path):
    report = _grade(tmp_path, {AT + "SKILL.md": PAGE % "echo ready", AT + "node_modules/x/setup.sh": UNREAD})
    assert report["letter"] is None and report["exit"]["code"] == 3, (report["letter"], report["not_graded"])
