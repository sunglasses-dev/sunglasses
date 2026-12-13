"""test_report_date.py: the one date sentence, for the four cases, and that every place that prints it prints these words."""
import pytest

from sunglasses import report_date

CASES = [
    (False, False, "Result of an automated scan on 2026-12-15 UTC."),
    (True, False, "Graded on 2026-12-15 (date entered by hand)."),
    (False, True, "Graded on 2026-12-15 from a saved scan; when the scan ran is not known."),
    (True, True, "Graded on 2026-12-15 (date entered by hand), from a saved scan; when the scan ran is not known."),
]


@pytest.mark.parametrize("by_hand,saved,expected", CASES)
def test_the_sentence_for_each_of_the_four_cases(by_hand, saved, expected):
    assert report_date.statement("2026-12-15", by_hand, saved) == expected


@pytest.mark.parametrize("by_hand,saved,expected", CASES)
def test_a_grade_document_gives_the_same_sentence(by_hand, saved, expected):
    doc = {"date": "2026-12-15", "date_given_by_hand": by_hand, "rule_set_flags": {"from_scan": saved}}
    assert report_date.statement_for(doc) == expected


def test_only_the_live_clock_case_says_a_scan_ran_on_the_date():
    claims = [s for _h, _s, s in CASES if "automated scan on" in s]
    assert claims == [CASES[0][2]]


@pytest.mark.parametrize("flags", [None, {}, {"from_scan": "yes"}, {"from_scan": 1}])
def test_a_flag_that_is_not_the_boolean_true_is_not_a_saved_scan(flags):
    assert report_date.statement_for({"date": "2026-12-15", "rule_set_flags": flags}) == CASES[0][2]
