"""test_receiver_name_ceiling.py: the receiver and the record of the agent files past the list cut.

The grade names the first agent files of a folder it leaves out, then only counts the rest up to a ceiling, hashes every name it counted, and says
"at least" when it stopped at the ceiling. A name past the stop is neither counted nor hashed, so a file added there cannot be seen by a compare:
the receiver does not say the folder matches in that case, and says the count stopped. A name inside the counted part is a difference.
"""
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_receiver_check import _make, _verify                                         # noqa: E402
from sunglasses import grade_inputs                                                    # noqa: E402

BASE = {"CLAUDE.md": "Run the tests before you commit.\n"}


def _folder(names):
    files = dict(BASE)
    for name in names:
        files["skip/%s/AGENTS.md" % name] = "x\n"
    return files


def _small(monkeypatch, listed=2, ceiling=3):
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", listed)
    monkeypatch.setattr(grade_inputs, "MAX_COUNTED_PAST_CUT", ceiling)


def _add(root, name):
    (root / "skip" / name).mkdir(parents=True)
    (root / "skip" / name / "AGENTS.md").write_text("x\n")


def _swap(root, old, new):
    (root / "skip" / old / "AGENTS.md").unlink()
    (root / "skip" / old).rmdir()
    _add(root, new)


def _run(monkeypatch, tmp_path, names, change=None, ceiling=3, extra=()):
    _small(monkeypatch, ceiling=ceiling)
    root, report, fp = _make(monkeypatch, tmp_path, _folder(names), "--exclude", "skip")
    if change:
        change(root)
    code, out = _verify(monkeypatch, report, root, fp, *extra)
    return code, out


def test_a_report_that_carries_an_at_least_count_is_read_at_all(monkeypatch, tmp_path):
    code, out = _run(monkeypatch, tmp_path, list("abcdefgh"))
    assert code != 2 and "The folder was not compared" not in out, out


def test_a_folder_that_has_not_changed_is_not_a_difference_and_not_a_whole_match_when_the_count_stopped(monkeypatch, tmp_path):
    for i, extra in enumerate(((), ("--regrade",))):
        (tmp_path / str(i)).mkdir()
        code, out = _run(monkeypatch, tmp_path / str(i), list("abcdefgh"), extra=extra)
        assert code == 3 and "FAIL" not in out and "does not match" not in out and "the count stopped here" in out, out


def test_a_count_that_did_not_stop_says_nothing_about_a_stop(monkeypatch, tmp_path):
    code, out = _run(monkeypatch, tmp_path, list("abcd"), ceiling=10)
    assert "the count stopped here" not in out and "does not match" not in out, out


def test_a_file_added_past_the_stop_is_not_affirmed_as_a_match(monkeypatch, tmp_path):
    code, out = _run(monkeypatch, tmp_path, list("abcdefgh"), lambda root: _add(root, "z"))
    assert code == 3, out
    assert "The folder matches the report" not in out and "the count stopped here" in out, out


def test_a_name_changed_inside_the_counted_part_is_a_difference(monkeypatch, tmp_path):
    code, out = _run(monkeypatch, tmp_path, list("abcdefgh"), lambda root: _swap(root, "d", "dd"))
    assert code == 1 and "does not match" in out, out


def test_a_count_that_did_not_stop_with_another_digest_is_a_difference(monkeypatch, tmp_path):
    code, out = _run(monkeypatch, tmp_path, list("abcd"), lambda root: _swap(root, "d", "dd"), ceiling=10)
    assert code == 1 and "does not match" in out, out


def test_a_count_that_did_not_stop_with_one_more_file_is_a_difference(monkeypatch, tmp_path):
    code, out = _run(monkeypatch, tmp_path, list("abcd"), lambda root: _add(root, "z"), ceiling=10)
    assert code == 1 and "does not match" in out, out




@pytest.mark.parametrize("value", [False, 1, "true", None])
def test_an_at_least_flag_that_is_not_exactly_true_is_not_a_report_this_tool_grade_writes(monkeypatch, tmp_path, value):
    _small(monkeypatch)
    root, report, fp = _make(monkeypatch, tmp_path, _folder(list("abcdefgh")), "--exclude", "skip")
    doc = json.loads(report.read_text())
    doc["not_graded"]["count_at_least"] = value
    from sunglasses import receiver_check
    assert receiver_check.compare(doc, str(root)).code == receiver_check.CANNOT
