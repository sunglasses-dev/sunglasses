"""What the staging walk does with links, with a long list of left-out names, with a folder it cannot list, and with the scan's own skips."""
import contextlib
import io
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from sunglasses import cli, grade, grade_inputs

ROOT = Path(__file__).resolve().parents[1]


def _tree(root, files):
    for rel, text in files.items():
        target = Path(root) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return Path(root)


def _grade_json(folder, *extra):
    out, err = io.StringIO(), io.StringIO()
    old_argv, old_cwd, code = sys.argv, os.getcwd(), 0
    sys.argv = ["sunglasses", "grade", str(folder), "--no-machine", "--date", "2026-12-15", "--json", *extra]
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                result = cli.main()
                code = result if isinstance(result, int) else 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
    finally:
        sys.argv = old_argv
        os.chdir(old_cwd)
    return code, json.loads(out.getvalue()) if out.getvalue().strip().startswith("{") else None


# ---- a link is tested before any folder is walked ---------------------------------------------------------------

@pytest.mark.parametrize("kind", ["excluded", "pruned_name", "plain"])
def test_a_folder_link_is_never_the_start_of_a_walk(tmp_path, monkeypatch, kind):
    outside = _tree(tmp_path / "outside", {"CLAUDE.md": "outside\n", "deep/AGENTS.md": "outside\n"})
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "Run the tests.\n"})
    name = {"excluded": "skipme", "pruned_name": "node_modules", "plain": "docs"}[kind]
    os.symlink(str(outside), str(folder / name))
    starts = []
    real = os.walk

    def spy(top, *a, **k):
        starts.append(os.fspath(top))
        return real(top, *a, **k)
    monkeypatch.setattr(os, "walk", spy)
    exclude = ("skipme",) if kind == "excluded" else ()
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"), exclude=exclude)
    assert os.fspath(folder / name) not in starts
    names = [n for n, _r in staged.not_graded + staged.unopened]
    assert not any("outside" in n or "deep" in n for n in names), names
    assert (name, "link_left_out_name" if kind == "pruned_name" else "link_outside") in staged.not_graded + staged.unopened      # every link that leaves the folder is named once, whatever stands there


def test_a_link_to_an_excluded_folder_still_counts_the_pattern_as_used(tmp_path):
    outside = _tree(tmp_path / "outside", {"CLAUDE.md": "x\n"})
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "Run the tests.\n"})
    os.symlink(str(outside), str(folder / "skipme"))
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"), exclude=("skipme",))
    assert staged.excluded == 1


# ---- a list cut at the limit says how many more there were --------------------------------------------------------

def test_a_left_out_list_past_the_limit_records_how_many_more_and_the_grade_takes_it(tmp_path, monkeypatch):
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 3)
    files = {"CLAUDE.md": "Run the tests.\n"}
    files.update({f"skip/d{i}/AGENTS.md": "x\n" for i in range(8)})
    folder = _tree(tmp_path / "f", files)
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"), exclude=("skip",))
    named = [p for p in staged.not_graded if p[1] == "excluded_file"]
    cut = [p for p in staged.not_graded if p[1] == "names_cut"]
    assert len(named) == 3 and len(cut) == 1 and "5 more agent files" in cut[0][0]
    code, doc = _grade_json(folder, "--exclude", "skip")
    assert doc["not_graded"]["count"] == 8 and code == 3                   # 3 named and the 5 more the one pair stands for
    reasons = {f["reason"] for f in doc["not_graded"]["files"]}
    assert "names_cut" in reasons


def test_the_cut_for_pruned_folders_is_counted_across_them(tmp_path, monkeypatch):
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 4)
    files = {"CLAUDE.md": "Run the tests.\n"}
    files.update({f"node_modules/p{i}/AGENTS.md": "x\n" for i in range(3)})
    files.update({f"vendor/p{i}/AGENTS.md": "x\n" for i in range(3)})
    folder = _tree(tmp_path / "f", files)
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"))
    listed = [p for p in staged.not_graded if p[1] == "left_out_folder"]
    assert len(listed) == 4 and any(r == "names_cut_listed" and "2 more agent files" in n for n, r in staged.not_graded)


def test_below_the_limit_no_cut_is_recorded(tmp_path):
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "x\n", "skip/AGENTS.md": "y\n"})
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"), exclude=("skip",))
    assert not any(r == "names_cut" for _n, r in staged.not_graded)


# ---- a folder that cannot be listed is named, never called empty --------------------------------------------------

@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs a folder this user cannot list")
def test_an_excluded_folder_with_a_part_that_cannot_be_listed_is_not_called_a_folder_without_agent_files(tmp_path):
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "x\n", "skip/ok.txt": "y\n", "skip/locked/AGENTS.md": "z\n"})
    locked = folder / "skip" / "locked"
    locked.chmod(0)
    try:
        staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"), exclude=("skip",))
    finally:
        locked.chmod(0o755)
    assert ("skip", "excluded") not in staged.not_graded
    assert ("skip/locked", "folder_unreadable") in staged.not_graded and staged.unreadable >= 1


def test_a_link_out_inside_an_excluded_folder_is_not_followed_and_is_the_same_whatever_stands_there(tmp_path):
    outside = _tree(tmp_path / "outside", {"CLAUDE.md": "outside\n"})
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "x\n", "skip/ok.txt": "y\n"})
    os.symlink(str(outside), str(folder / "skip" / "inner"))
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"), exclude=("skip",))
    assert [(n, r) for n, r in staged.not_graded if r == "excluded"] == [("skip", "excluded")]
    assert not any("outside" in n or "inner" in n for n, _r in staged.not_graded + staged.unopened)
    shutil.rmtree(tmp_path / "outside")                      # the answer does not depend on what stands outside
    again = grade_inputs.stage_files(str(folder), str(tmp_path / "stage2"), exclude=("skip",))
    assert (again.not_graded, again.unopened) == (staged.not_graded, staged.unopened)


# ---- the scan's own skips are named by file ---------------------------------------------------------------------

def test_the_scans_skips_partial_reads_and_time_limits_are_named_by_file():
    scan = {"files_scanned": 3, "skipped": [{"file": "a/CONFIG.json", "reason": "too large"}],
            "partially_read": [{"file": "b/mcp.json", "reason": "cut"}], "time_limit_list": [{"file": "c/.mcp.json", "reason": "slow"}]}
    assert grade_inputs.scanner_skips(scan) == [("a/CONFIG.json", "scanner_skip"), ("b/mcp.json", "scanner_skip"), ("c/.mcp.json", "scanner_skip")]


@pytest.mark.parametrize("scan", [None, [], {}, {"skipped": "x"}, {"skipped": [None, 5, {"file": 3}, {"file": ""}, {"file": "/etc/x"}, {"file": "../x"}, {"file": "a\x00b"}]}])
def test_a_scan_document_that_is_not_shaped_as_expected_gives_no_names_and_never_raises(scan):
    assert grade_inputs.scanner_skips(scan) == []


def test_add_scanner_skips_adds_each_name_once(tmp_path):
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "x\n"})
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"))
    scan = {"skipped": [{"file": "a.json", "reason": "x"}, {"file": "a.json", "reason": "y"}]}
    assert grade_inputs.add_scanner_skips(staged, scan) == 1
    assert grade_inputs.add_scanner_skips(staged, scan) == 0
    assert staged.not_graded.count(("a.json", "scanner_skip")) == 1


def test_a_file_the_scan_skipped_is_named_in_the_report_and_caps_the_letter(tmp_path, monkeypatch):
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "Run the tests.\n", ".mcp.json": json.dumps({"mcpServers": {}}) + "\n"})
    real = grade_inputs.run_scan

    def scan_that_skips(stage, runner=None, renamed=None):
        doc = real(stage, renamed=renamed) if runner is None else real(stage, runner=runner, renamed=renamed)
        doc["skipped"] = [{"file": ".mcp.json", "reason": "too large for the scan"}]
        return doc
    monkeypatch.setattr(grade_inputs, "run_scan", scan_that_skips)
    code, doc = _grade_json(folder)
    entries = {(f["file"], f["reason"]) for f in doc["not_graded"]["files"]}
    assert (".mcp.json", "scanner_skip") in entries
    assert code == 3 and doc["letter"] in ("D", "F")


# ---- a flagged folder costs nothing only when it was listed whole ------------------------------------------------------------------

def _capped(folder, *extra):
    code, doc = _grade_json(folder, *extra)
    return code, doc, doc["capped_by"]


def test_a_flagged_folder_with_no_agent_file_listed_whole_costs_nothing(tmp_path):
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "Run the tests.\n", "extras/readme.txt": "x\n", "extras/src/a.py": "x\n"})
    code, doc, capped = _capped(folder, "--exclude", "extras")
    assert capped is None and ("extras", "excluded") in [(f["file"], f["reason"]) for f in doc["not_graded"]["files"]]


def test_a_flagged_folder_holding_an_agent_file_caps_the_letter(tmp_path):
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "Run the tests.\n", "extras/AGENTS.md": "x\n"})
    code, doc, capped = _capped(folder, "--exclude", "extras")
    assert capped is not None and code == 3


def test_a_flagged_folder_whose_list_was_cut_caps_the_letter_even_when_it_holds_no_agent_file_in_the_part_listed(tmp_path, monkeypatch):
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 1)
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "Run the tests.\n", "extras/a/AGENTS.md": "x\n", "extras/b/AGENTS.md": "x\n"})
    code, doc, capped = _capped(folder, "--exclude", "extras")
    assert capped is not None and "names_cut" in {f["reason"] for f in doc["not_graded"]["files"]}


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs a folder this user cannot list")
def test_a_flagged_folder_that_cannot_be_listed_caps_the_letter(tmp_path):
    folder = _tree(tmp_path / "f", {"CLAUDE.md": "Run the tests.\n", "extras/ok.txt": "x\n"})
    locked = folder / "extras"
    locked.chmod(0)
    try:
        code, doc, capped = _capped(folder, "--exclude", "extras")
    finally:
        locked.chmod(0o755)
    assert capped is not None and "folder_unreadable" in {f["reason"] for f in doc["not_graded"]["files"]}
