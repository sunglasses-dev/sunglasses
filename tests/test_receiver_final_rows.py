"""test_receiver_final_rows.py: the receiver's order of the not-graded list, its headline on an unpinned limit, and a cut list.

Each row makes a real report with the real command and then reads it the way a buyer's tool does.
"""
import json
import pathlib
import shutil
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_receiver_check import FILES, _compare, _make, _verify                  # noqa: E402
from sunglasses import grade, grade_inputs, receiver_check                        # noqa: E402


def _copy(root, tmp_path, name="same"):
    target = tmp_path / name
    shutil.copytree(root, target, symlinks=True)
    return target


def _cut_with_an_earlier_name(monkeypatch, tmp_path):
    """A folder left out whose names are cut to a summary, and an ordinary left-out file whose name sorts before the summary."""
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 2)
    files = {**FILES, **{f"legacy/p{i}/CLAUDE.md": "left out\n" for i in range(5)}, "Zed/AGENTS.md": "x\n"}
    return _make(monkeypatch, tmp_path, files, "--exclude", "legacy", "--exclude", "Zed")


def test_a_report_the_grade_wrote_with_a_summary_that_sorts_after_a_name_is_read_back(monkeypatch, tmp_path):
    root, report, fp = _cut_with_an_earlier_name(monkeypatch, tmp_path)
    doc = json.loads(report.read_text())
    reasons = [f["reason"] for f in doc["not_graded"]["files"]]
    assert "names_cut" in reasons and len(reasons) > 1
    names = [f["file"] for f in doc["not_graded"]["files"]]
    assert names != sorted(names)                                               # the grade puts the summary first, so the list is not in plain order
    result = _compare(report, root)
    assert result.code in (receiver_check.MATCH, receiver_check.LIMIT) and "not one this tool's grade writes" not in "\n".join(result.lines), result.lines


def test_the_order_the_grade_writes_is_the_one_the_receiver_holds_it_to_and_a_third_order_is_refused(monkeypatch, tmp_path):
    root, report, fp = _cut_with_an_earlier_name(monkeypatch, tmp_path)
    shown = json.loads(report.read_text())["not_graded"]["files"]
    assert [(f["file"], f["reason"]) for f in shown] == grade.not_graded_order([(f["file"], f["reason"]) for f in shown])

    def reverse(doc):
        doc["not_graded"]["files"].reverse()
    assert _compare(report, root, reverse).code == receiver_check.CANNOT          # the other plain order is not the grade's order

    def twice(doc):
        doc["not_graded"]["files"].append(dict(doc["not_graded"]["files"][-1]))
    assert _compare(report, root, twice).code == receiver_check.CANNOT


def test_an_unpinned_limit_is_not_called_a_match(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, "legacy/CLAUDE.md": "left out\n"}, "--exclude", "legacy*")
    code, out = _verify(monkeypatch, report, _copy(root, tmp_path))             # no --key-fp
    assert code == 3 and "limit  not read" in out
    assert "The folder matches" not in out and "Nothing that was compared differs" in out and "Who signed this report is not shown" in out


@pytest.mark.parametrize("extra", [(), ("--regrade",), ("--strict",), ("--regrade", "--strict")], ids=["lists", "regrade", "strict", "regrade-strict"])
def test_no_sentence_says_the_folder_matches_when_the_key_is_not_pinned_and_one_says_so_when_it_is(monkeypatch, tmp_path, extra):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    code, out = _verify(monkeypatch, report, _copy(root, tmp_path), None, *extra)             # no --key-fp
    assert code == (1 if "--strict" in extra else 3)
    assert "matches the report" not in out and "The folder matches" not in out
    assert "Nothing that was compared differs." in out and "Who signed this report is not shown" in out
    code, out = _verify(monkeypatch, report, _copy(root, tmp_path, "pinned"), fp, *extra)
    assert code == 0 and "The folder matches the report." in out and "Who signed this report is not shown" not in out


def test_a_left_out_pattern_of_exactly_the_longest_shown_length_is_compared_by_its_digest(monkeypatch, tmp_path):
    from sunglasses import grade_provenance
    whole = "legacy" + "x" * (grade_provenance.MAX_EXCLUDE_CHARS - len("legacy"))        # written whole: exactly the longest shown length
    assert len(whole) == grade_provenance.MAX_EXCLUDE_CHARS
    root, report, fp = _make(monkeypatch, tmp_path, FILES, "--exclude", whole)
    assert _compare(report, root).code in (receiver_check.MATCH, receiver_check.LIMIT)
    (tmp_path / "other").mkdir()
    longer, report2, fp2 = _make(monkeypatch, tmp_path / "other", FILES, "--exclude", whole + "y")   # cut when written: it cannot be repeated
    result = _compare(report2, longer)
    assert result.code == receiver_check.CANNOT and "longer than the report writes whole" in "\n".join(result.lines)
