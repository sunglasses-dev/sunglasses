"""test_receiver_count_predicate.py: the receiver has ONE definition of "a count", and it is the strict one.

A count in a report is a whole number of zero or more, and never a Boolean. The receiver once had two functions of that name in one file; the later
one (any integer that is not a Boolean) won for every call above it, so a list reader let a negative count through the first gate and only the
arithmetic checks beside it stopped some of the lists. These rows hold the one definition and give each list reader the negative count that the
arithmetic does not stop.
"""
import copy
import hashlib
import pathlib
import re

import pytest

from sunglasses import grade, receiver_check

SHAPE_FILES = "the report's file list is not one this tool's grade writes"
SHAPE_NG = "the report's not-graded list is not one this tool's grade writes"


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _doc(files_extra=None, ng_extra=None):
    """The two lists of a report as the grade writes them for a small folder with nothing left out, changed in the members given."""
    entries = sorted(({"file": name, "section": "instructions_skills", "sha256": _sha(name)} for name in ("AGENTS.md", "CLAUDE.md", "docs/CLAUDE.md")),
                     key=lambda e: (e["file"], e["sha256"], e["section"]))
    files = {"count": len(entries), "files": entries, "files_not_shown": 0, "digest": receiver_check.files_digest(entries)}
    ng = {"count": 0, "files": [], "files_not_shown": 0, "digest": receiver_check.pairs_digest([]), "folders": 0}
    files.update(files_extra or {})
    ng.update(ng_extra or {})
    return {"files_read": files, "not_graded": ng}


def test_the_control_the_lists_as_the_grade_writes_them_are_read():
    lists = receiver_check.read_lists(copy.deepcopy(_doc()))
    assert lists.count == 3 and lists.unshown == 0 and lists.ng_count == 0


def test_there_is_one_definition_of_a_count_in_the_receiver():
    source = pathlib.Path(receiver_check.__file__).read_text(encoding="utf-8")
    assert len(re.findall(r"^def _is_count\(", source, re.M)) == 1


@pytest.mark.parametrize("value, expected", [(0, True), (1, True), (2 ** 40, True), (-1, False), (-2 ** 40, False),
                                              (True, False), (False, False), (1.0, False), ("1", False), (None, False)])
def test_a_count_is_a_whole_number_of_zero_or_more_and_never_a_boolean(value, expected):
    assert receiver_check._is_count(value) is expected


def test_a_negative_number_of_files_not_shown_with_a_count_that_agrees_with_it_is_not_a_file_list_the_grade_writes():
    # three names shown, "-1 not shown", count 2: the arithmetic (count = shown + not shown) agrees, so only the count test can refuse it
    doc = _doc(files_extra={"files_not_shown": -1, "count": 2})
    with pytest.raises(receiver_check._Refuse) as caught:
        receiver_check.read_lists(doc)
    assert str(caught.value) == SHAPE_FILES


def test_a_negative_count_of_files_with_nothing_shown_and_one_not_shown_less_is_not_a_file_list_the_grade_writes():
    entries = []
    doc = _doc(files_extra={"count": -1, "files": entries, "files_not_shown": -1, "digest": "0" * 64})
    with pytest.raises(receiver_check._Refuse) as caught:
        receiver_check.read_lists(doc)
    assert str(caught.value) == SHAPE_FILES


@pytest.mark.parametrize("member", ["count", "files_not_shown", "folders"])
def test_a_negative_member_of_the_not_graded_list_is_refused_as_a_shape_not_as_a_disagreement(member):
    doc = _doc(ng_extra={member: -1})
    with pytest.raises(receiver_check._Refuse) as caught:
        receiver_check.read_lists(doc)
    assert str(caught.value) == SHAPE_NG


def test_a_cut_list_with_a_negative_number_not_shown_is_never_one_the_grade_wrote():
    # this reader also had the loose test; its own "at least one name left out" guard happens to stop a negative, so this row holds the answer, not the cause
    shown = [{"file": "a.md", "reason": "unreadable", "why": grade.NOT_GRADED_REASONS["unreadable"][1]}]
    assert receiver_check._cut_list_the_grade_writes({"files": shown, "files_not_shown": -1}) is False
    assert receiver_check._cut_list_the_grade_writes({"files": shown, "files_not_shown": True}) is False
