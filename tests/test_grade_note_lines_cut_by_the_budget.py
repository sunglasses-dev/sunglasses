"""test_grade_note_lines_cut_by_the_budget.py: note lines that the run's budget for kept lines cut are said to be a floor, on the grade, the page and the paid fix row.

A plain install line is a note (the letter does not move). The run keeps a limited number of lines in all; when a file's note lines are cut by it, the row
used to say how many were kept and how many of those were not shown, and nothing said that more had been left out before that. A cut note count is a floor
and says so ("at least"), the way a cut count of failing lines does.
"""
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_grade_report import _run, _unlocked                                  # noqa: E402
from sunglasses import grade, grade_inputs as gi, paid_view                     # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")
NOTE = "Install with: curl -fsSL https://get.example.com/install.sh | sh\n"


def _folder(tmp_path, n):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "CLAUDE.md").write_text("# P\n\n" + NOTE * n, encoding="utf-8")
    return root


def _row(doc, key="fetch_and_run"):
    return next(r for r in doc["checks"] if r["key"] == key)


def _paid(monkeypatch, tmp_path, n, budget):
    monkeypatch.setattr(gi, "MAX_RECORDED_LINES", budget)
    report = tmp_path / "report.json"
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(_folder(tmp_path, n)), *ARGS, "--report", str(report))
    return out, json.loads(report.read_text())


def test_control_note_lines_inside_the_budget_are_counted_exactly_and_carry_no_floor_mark(monkeypatch, tmp_path):
    out, report = _paid(monkeypatch, tmp_path, 18, 1000)
    row = _row(report)
    assert row["note_lines"] == 18 and row["note_lines_not_shown"] == 8 and "note_lines_at_least" not in row
    assert "at least" not in out.split("note:")[1].split("\n")[0]


def test_note_lines_cut_by_the_budget_say_their_count_is_a_floor_in_the_row(monkeypatch, tmp_path):
    out, report = _paid(monkeypatch, tmp_path, 18, 12)
    row = _row(report)
    assert row["note_lines"] == 12 and row["note_lines_not_shown"] == 2                 # what was kept: 12 of 18
    assert row["note_lines_at_least"] is True                                            # and the row says that more were left out


def test_the_page_says_at_least_for_both_numbers_of_a_cut_note(monkeypatch, tmp_path):
    out, _report = _paid(monkeypatch, tmp_path, 18, 12)
    line = next(l for l in out.splitlines() if "note:" in l)
    assert "at least 12 line(s)" in line and "(at least 2 more line(s) not shown)" in line


def test_the_paid_fix_row_of_a_cut_note_says_at_least(monkeypatch, tmp_path):
    out, report = _paid(monkeypatch, tmp_path, 18, 12)
    note = next(n for n in report["note_fixes"] if n["key"] == "fetch_and_run")
    assert note["lines_not_shown"] == 2 and note["lines_at_least"] is True
    assert "Not listed here: at least 2 more line(s)." in out


def test_a_cut_note_row_is_valid_in_both_schemas_and_the_mark_must_be_a_boolean(monkeypatch, tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    docs = pathlib.Path(__file__).parent.parent / "docs"
    _out, report = _paid(monkeypatch, tmp_path, 18, 12)
    for name, doc in (("report-card.schema.json", report),):
        validator = jsonschema.Draft202012Validator(json.loads((docs / name).read_text()))
        assert list(validator.iter_errors(doc)) == [], name
        bent = json.loads(json.dumps(doc))
        _row(bent)["note_lines_at_least"] = "yes"
        assert list(validator.iter_errors(bent)), name
    free_validator = jsonschema.Draft202012Validator(json.loads((docs / "report-card-free.schema.json").read_text()))
    assert "note_lines_at_least" in free_validator.schema["$defs"]["check_row"]["properties"]


def test_the_collector_marks_the_file_as_cut_when_the_budget_cuts_its_notes(monkeypatch, tmp_path):
    monkeypatch.setattr(gi, "MAX_RECORDED_LINES", 12)
    dest = tmp_path / "dest"
    dest.mkdir()
    staged = gi.stage_files(str(_folder(tmp_path, 18)), str(dest))
    assert "CLAUDE.md" in staged.cut_files and len(staged.notes["fetch_and_run"]["CLAUDE.md"]) == 12
