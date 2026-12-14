"""The record that stands for the agent files past the list cut: it carries the whole digest of the names it counted, the count stops at a
ceiling and says "at least" there, and the words the report prints for it say the same. A name that sorts after the ceiling is neither counted
nor hashed, and that is pinned here as the boundary, not left to be found."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade, grade_inputs  # noqa: E402


def _record(tmp_path, monkeypatch, names, listed=2, ceiling=3):
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", listed)
    monkeypatch.setattr(grade_inputs, "MAX_COUNTED_PAST_CUT", ceiling)
    folder = tmp_path / "f"
    for name in names:
        (folder / "skip" / name).mkdir(parents=True)
        (folder / "skip" / name / "AGENTS.md").write_text("x\n")
    (folder / "CLAUDE.md").write_text("Run the tests.\n")
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"), exclude=("skip",))
    cut = [n for n, r in staged.not_graded if r == "names_cut"]
    assert len(cut) == 1
    return cut[0]


def test_the_record_carries_the_whole_digest_not_a_part_of_it(tmp_path, monkeypatch):
    record = _record(tmp_path, monkeypatch, list("abcde"))
    assert re.search(r"\[names [0-9a-f]{64}\]", record), record


def test_a_name_that_is_counted_changes_the_record(tmp_path, monkeypatch):
    one = _record(tmp_path / "one", monkeypatch, list("abcde"))
    two = _record(tmp_path / "two", monkeypatch, list("abcdz"))          # the fifth name is the third counted one
    assert one != two and "3 more agent files" in one


def test_the_count_stops_at_the_ceiling_and_says_at_least(tmp_path, monkeypatch):
    record = _record(tmp_path, monkeypatch, list("abcdefgh"))
    assert "(at least 3 more agent files, not named)" in record


def test_a_name_past_the_ceiling_is_neither_counted_nor_hashed_and_that_is_the_boundary(tmp_path, monkeypatch):
    one = _record(tmp_path / "one", monkeypatch, list("abcdefgh"))
    two = _record(tmp_path / "two", monkeypatch, list("abcdefgz"))       # the eighth name sorts after the ceiling
    assert one == two and "at least" in one


def test_below_the_ceiling_the_count_is_exact_and_says_so(tmp_path, monkeypatch):
    record = _record(tmp_path, monkeypatch, list("abcd"), ceiling=10)
    assert "(2 more agent files, not named)" in record and "at least" not in record


def test_the_words_the_report_prints_for_the_record_say_where_the_count_stops():
    for reason in ("names_cut", "names_cut_listed"):
        kind, words = grade.NOT_GRADED_REASONS[reason]
        assert "200,000" in words and "at least" in words
