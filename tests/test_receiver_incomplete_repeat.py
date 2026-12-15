"""test_receiver_incomplete_repeat.py: a repeat whose scan did not finish every file still names a difference it knows.

When the scan here did not finish, a difference in a member that takes its value from what the scan found may be the unfinished scan: that is
a limit. A member made from the folder alone, or one this tool does not write, is a difference whatever the scan did.
"""
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_receiver_check import FILES, _make                                         # noqa: E402
from sunglasses import receiver_check                                                # noqa: E402


def _incomplete(*a):
    """The repeat of a folder whose scan here stopped on one file for time: the grade as it came out, beside the grade with that file taken as finished."""
    import copy
    mine = receiver_check._grade_here(*a)
    finished = copy.deepcopy(mine)
    mine["scanned"] = dict(mine["scanned"], files_incomplete=1)
    mine.finished_here = finished
    return mine


def _bent(report, change):
    doc = json.loads(report.read_text())
    change(doc)
    return doc


def _compare(doc, root, grader):
    return receiver_check.compare(doc, str(root), do_regrade=True, grader=grader)


def test_a_member_that_differs_in_an_incomplete_repeat_is_a_difference_when_the_report_does_not_hold_together(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    result = _compare(_bent(report, lambda d: d.update(score=d["score"] - 1)), root, _incomplete)
    assert result.code == receiver_check.DIFFER and "does not match" in "\n".join(result.lines)


def test_a_complete_repeat_of_the_same_difference_is_a_difference(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    result = _compare(_bent(report, lambda d: d.update(score=d["score"] - 1)), root, receiver_check._grade_here)
    assert result.code == receiver_check.DIFFER


@pytest.mark.parametrize("change, named", [
    (lambda d: d.update(extra_claim="all clear"), "does not write"),
    (lambda d: d.update(date_zone="local"), "member differs: date_zone"),
], ids=["a member this tool does not write", "the date's zone"])
def test_a_member_made_from_the_folder_alone_still_differs_in_a_partial_repeat(monkeypatch, tmp_path, change, named):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    doc = _bent(report, change)
    complete = _compare(doc, root, receiver_check._grade_here)
    incomplete = _compare(doc, root, _incomplete)
    assert complete.code == receiver_check.DIFFER and named in "\n".join(complete.lines)
    assert incomplete.code == receiver_check.DIFFER and named in "\n".join(incomplete.lines), incomplete.lines


def test_a_folder_member_and_a_scan_member_together_name_the_folder_member(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    doc = _bent(report, lambda d: d.update(score=d["score"] - 1, date_zone="local"))
    result = _compare(doc, root, _incomplete)
    assert result.code == receiver_check.DIFFER and "member differs: date_zone" in "\n".join(result.lines)
