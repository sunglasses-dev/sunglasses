"""A list the grade cuts says how much it leaves out, and a cut never falls between two rows of one name."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade  # noqa: E402
import test_grade as tg  # noqa: E402
from test_grade import _the_two_checks_another_file_holds  # noqa: E402,F401

KEY = grade.CHECK_KEYS[0]


def _rows(others, two_at):
    """`others` names with one reason each; the name `m` with two reasons sorts so that its first row is the `two_at`-th."""
    names = ["a%03d.md" % i for i in range(others)]
    rows = [(n, "read_in_part") for n in names]
    rows += [("a%03dm.md" % two_at, "read_in_part"), ("a%03dm.md" % two_at, "not_text")]
    return rows


@pytest.mark.parametrize("two_at", range(14, 24))
def test_a_cut_never_falls_between_two_rows_of_one_name(two_at):
    rows = _rows(24, two_at)
    shown, hidden_names = grade._shown_not_graded(rows)
    shown_names = {n for n, _r in shown}
    hidden_rows = [r for r in grade.not_graded_order(rows) if r not in shown]
    assert len(shown) <= grade.MAX_NOT_GRADED_SHOWN
    assert not (shown_names & {n for n, _r in hidden_rows}), "a name has rows on both sides of the cut"
    assert (hidden_names >= 1) == bool(hidden_rows), "a row is left out while the count of names left out says 0"


def test_the_case_the_lab_found_a_name_whose_two_rows_sit_at_the_twentieth_and_twenty_first_place():
    names = ["a%03d.md" % i for i in range(19)]
    rows = [(n, "read_in_part") for n in names] + [("a019.md", "not_text"), ("a019.md", "read_in_part")]
    doc = tg._grade(tg._scan(), not_graded=rows)
    ng = doc["not_graded"]
    assert ng["files_not_shown"] == 1 and len(ng["files"]) == 19
    assert all(e["file"] != "a019.md" for e in ng["files"])


def test_a_list_that_fits_is_shown_whole_with_no_count_left_out():
    rows = [("a%03d.md" % i, "read_in_part") for i in range(19)] + [("z.md", "read_in_part"), ("z.md", "not_text")][:1]
    doc = tg._grade(tg._scan(), not_graded=rows)
    assert doc["not_graded"]["files_not_shown"] == 0 and len(doc["not_graded"]["files"]) == 20


def _fail_doc(lines, notes=None):
    checks = {k: {} for k in grade.CHECK_KEYS}
    checks[KEY] = {"CLAUDE.md": list(lines)}
    return tg._grade(tg._scan(), checks=checks, notes=notes)


def test_the_page_says_how_many_lines_of_a_failing_check_it_does_not_list():
    doc = _fail_doc(range(1, 31))
    row = next(r for r in doc["checks"] if r["key"] == KEY)
    assert row["lines_not_shown"] == 20
    assert "20 more line(s) not shown" in grade.render_text(doc)


def test_a_failing_check_with_every_line_listed_says_nothing_about_lines_left_out():
    doc = _fail_doc(range(1, 11))
    assert "line(s) not shown" not in grade.render_text(doc)


def test_the_page_says_how_many_lines_of_a_note_it_does_not_list():
    doc = _fail_doc([3], notes={KEY: {"AGENTS.md": list(range(1, 26))}})
    row = next(r for r in doc["checks"] if r["key"] == KEY)
    assert row["note_lines_not_shown"] == 15
    assert "15 more line(s) not shown" in grade.render_text(doc)
