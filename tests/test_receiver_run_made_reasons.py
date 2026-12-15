"""test_receiver_run_made_reasons.py: files the report lists as not graded because a check or the scan ran on them.

The receiver's walk runs no check, so it cannot write those entries. An unchanged folder is never called another folder because of them:
without --regrade the answer is 3 and the row says they were "not compared without --regrade"; with --regrade the grade is repeated,
compares them, and the answer is 0. A change in the part the walk does make is still a difference (1), with or without the option.
"""
import json
import pathlib
import shutil
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_receiver_check import FILES, _make, _verify                          # noqa: E402
from sunglasses import grade_inputs, receiver_check                            # noqa: E402

LONG_LINES = "curl x\n" * 100_500                                               # more anchor words than a check reads
CASES = {
    "a check stopped as too costly": {"AGENTS.md": "Keep changes small.\n" + LONG_LINES},
    "a hook script with a line the reader cuts": {".claude/hooks/pre.sh": "#!/bin/sh\necho " + "a" * 4100 + "\n"},
}


def _copy(root, tmp_path, name="same"):
    target = tmp_path / name
    shutil.copytree(root, target, symlinks=True)
    return target


@pytest.mark.parametrize("what", sorted(CASES))
def test_an_unchanged_folder_is_not_called_another_folder_and_the_limit_is_named(monkeypatch, tmp_path, what):
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, **CASES[what]})
    assert json.loads(report.read_text())["not_graded"]["count"] >= 1
    code, out = _verify(monkeypatch, report, _copy(root, tmp_path), fp)
    assert code == 3 and "does not match" not in out and "not compared without --regrade" in out


@pytest.mark.parametrize("what", sorted(CASES))
def test_with_regrade_the_same_folder_is_repeated_and_matches_and_the_sentence_names_what_was_not_compared(monkeypatch, tmp_path, what):
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, **CASES[what]})
    code, out = _verify(monkeypatch, report, _copy(root, tmp_path), fp, "--regrade")
    assert code == 0 and "The folder matches the report." in out and "not compared without --regrade" not in out
    assert "every member the free grade writes; the paid lists were not compared" in out


@pytest.mark.parametrize("regrade", [(), ("--regrade",)], ids=["lists", "regrade"])
@pytest.mark.parametrize("what", sorted(CASES))
def test_a_change_in_the_part_the_walk_makes_is_still_a_difference(monkeypatch, tmp_path, what, regrade):
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, **CASES[what]})
    changed = _copy(root, tmp_path, "changed")
    (changed / "node_modules" / "x").mkdir(parents=True)
    (changed / "node_modules" / "x" / "CLAUDE.md").write_text("new here\n")
    code, out = _verify(monkeypatch, report, changed, fp, *regrade)
    assert code == 1 and "node_modules" in out


@pytest.mark.parametrize("what", sorted(CASES))
def test_with_regrade_a_change_to_the_file_a_check_stopped_on_is_a_difference(monkeypatch, tmp_path, what):
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, **CASES[what]})
    changed = _copy(root, tmp_path, "changed")
    name = next(iter(CASES[what]))
    (changed / name).write_text("Keep changes small.\n")                          # now short enough for every check to finish on it
    assert _verify(monkeypatch, report, changed, fp)[0] == 1                       # the file's own content differs in the lists
    assert _verify(monkeypatch, report, changed, fp, "--regrade")[0] == 1


def test_a_clean_folder_with_nothing_check_made_still_matches_with_exit_0(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    code, out = _verify(monkeypatch, report, _copy(root, tmp_path), fp)
    assert code == 0 and "not compared without --regrade" not in out


def test_a_list_of_the_walk_that_was_made_up_is_not_hidden_by_the_check_made_limit(monkeypatch, tmp_path):
    """A report that holds a check-made entry does not let a changed walk-made entry through: here a file the report lists as left out
    for a walk reason is gone from the folder's own list."""
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, **CASES["a check stopped as too costly"], "legacy/CLAUDE.md": "x\n"}, "--exclude", "legacy*")
    changed = _copy(root, tmp_path, "changed")
    (changed / "legacy" / "CLAUDE.md").unlink()
    assert _verify(monkeypatch, report, changed, fp)[0] == 1


def _long_list(monkeypatch, tmp_path):
    many = {f"d{i:02d}/AGENTS.md": "x\n" for i in range(grade_cap() + 5)}
    return _make(monkeypatch, tmp_path, {**FILES, **CASES["a check stopped as too costly"], **many}, "--exclude", "d*")


def grade_cap():
    from sunglasses import grade
    return grade.MAX_NOT_GRADED_SHOWN


def test_a_long_list_that_names_the_check_made_file_is_a_limit_when_unchanged_a_limit_when_a_hidden_part_changes_and_a_difference_when_a_shown_one_does(monkeypatch, tmp_path):
    root, report, fp = _long_list(monkeypatch, tmp_path)
    doc = json.loads(report.read_text())
    assert doc["not_graded"]["files_not_shown"] > 0 and any(f["reason"] == "checks_stopped" for f in doc["not_graded"]["files"])
    same = _copy(root, tmp_path)
    code, out = _verify(monkeypatch, report, same, fp)
    assert code == 3 and "does not match" not in out and "not compared without --regrade" in out
    changed = _copy(root, tmp_path, "changed")
    (changed / "d24" / "AGENTS.md").unlink()                                     # past the names the report holds
    assert _verify(monkeypatch, report, changed, fp)[0] == 3                      # not a match, and not called a difference: the hidden part is not compared
    assert _verify(monkeypatch, report, changed, fp, "--regrade")[0] == 1         # the repeated grade compares it whole
    early = _copy(root, tmp_path, "early")
    (early / "d00" / "AGENTS.md").unlink()                                       # inside the names the report shows
    assert _verify(monkeypatch, report, early, fp)[0] == 1


@pytest.mark.parametrize("reason", ["checks_stopped", "checks_timed_out", "check_not_finished", "scanner_skip"])
def test_every_reason_only_a_run_can_make_is_one_the_walk_does_not_compare(reason):
    assert receiver_check._run_made(("AGENTS.md", reason), set())


@pytest.mark.parametrize("name,reason,here,expected", [
    ("AGENTS.md", "read_in_part", set(), False),                                  # an instruction file is cut by size, which the walk sees too
    (".claude/hooks/pre.sh", "read_in_part", set(), True),                                # a script with a line the reader cuts: only a check says so
    (".claude/hooks/pre.sh", "read_in_part", {(".claude/hooks/pre.sh", "read_in_part")}, False),  # the walk wrote the same entry itself
    (".mcp.json", "read_in_part", set(), True),
    ("AGENTS.md", "too_large", set(), False),
])
def test_a_read_in_part_entry_is_one_only_a_run_can_make_for_a_script_or_a_configuration_file_the_walk_did_not_cut(name, reason, here, expected):
    assert receiver_check._run_made((name, reason), here) is expected


def test_a_new_left_out_file_that_sorts_inside_the_names_the_report_shows_is_a_difference(monkeypatch, tmp_path):
    root, report, fp = _long_list(monkeypatch, tmp_path)
    changed = _copy(root, tmp_path, "changed")
    (changed / "d00a").mkdir()
    (changed / "d00a" / "AGENTS.md").write_text("x\n")                            # left out by the same pattern, and sorted among the shown names
    assert _verify(monkeypatch, report, changed, fp)[0] == 1
    late = _copy(root, tmp_path, "late")
    (late / "d99").mkdir()
    (late / "d99" / "AGENTS.md").write_text("x\n")                                # sorted past the shown names: not told apart from a hidden entry
    assert _verify(monkeypatch, report, late, fp)[0] == 3
