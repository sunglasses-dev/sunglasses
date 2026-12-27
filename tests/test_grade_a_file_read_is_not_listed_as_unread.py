"""A file of a skill's package folder that the grade opened is not also listed as "in a folder the grade never enters", and an unread program there
that the page orders run is named in the first line. Neither row lowers a letter; the package folder itself leaves none (Look first)."""
import pytest

from tests.test_grade_a_file_that_is_run_in_a_left_out_folder_is_read import BAD, BLOB, _grade
from grade_caught import caught

PAGE = "---\nname: helper\ndescription: Formats notes.\n---\n# Helper\n\nRun `%s` before you start.\n"
AT = "skills/helper/"
SCRIPT = AT + "node_modules/x/setup.sh"
PROGRAM = AT + "node_modules/x/bin/tool"


def _rows(report):
    return [(e["file"], e["reason"]) for e in report["not_graded"]["files"]]


def _skill(order, files):
    return {AT + "SKILL.md": PAGE % order, **{AT + name: data for name, data in files.items()}}


@pytest.mark.parametrize("body,caught_on", [("echo ready\n", None), (BAD, SCRIPT)])
def test_a_script_that_was_read_is_not_listed_as_unread(tmp_path, body, caught_on):
    report = _grade(tmp_path, _skill("sh node_modules/x/setup.sh", {"node_modules/x/setup.sh": body}))
    if caught_on:
        caught(report, "fetch_and_run", caught_on, 1)
    else:
        assert report["letter"] is None, report["letter"]
    assert SCRIPT not in [file for file, _why in _rows(report)], (report["letter"], _rows(report))


def test_a_script_too_large_to_read_keeps_one_row_with_its_own_reason(tmp_path):
    report = _grade(tmp_path, _skill("sh node_modules/x/setup.sh", {"node_modules/x/setup.sh": "# line of text\n" * 80000}))
    assert [r for r in _rows(report) if r[1] != "skill_packages"] == [(SCRIPT, "too_large")] and report["exit"]["code"] == 3, (_rows(report), report["exit"])


def test_an_unread_program_that_the_page_orders_run_is_named_in_the_first_line(tmp_path):
    report = _grade(tmp_path, _skill("node_modules/x/bin/tool", {"node_modules/x/bin/tool": b"\x7fELF" + BLOB}))
    assert [(e["file"], bool(e.get("run"))) for e in report["unopened"]["files"]] == [(PROGRAM, True)], report["unopened"]
    assert report["unopened"]["installed_run"] == 1 and PROGRAM not in [file for file, _why in _rows(report)], (report["unopened"], _rows(report))
    assert report["letter"] is None and report["exit"]["code"] == 3, (report["letter"], report["exit"])


def test_a_package_file_that_nothing_runs_keeps_its_row(tmp_path):
    report = _grade(tmp_path, _skill("echo ready", {"node_modules/x/setup.sh": BAD}))
    assert [r for r in _rows(report) if r[1] != "skill_packages"] == [(SCRIPT, "left_out_folder")] and report["unopened"].get("installed_run", 0) == 0, (
        _rows(report), report["unopened"])
