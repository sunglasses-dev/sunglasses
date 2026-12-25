"""test_report_printed_truth_rows.py: what the paid report says about when it was graded, and what it prints about its own file."""
import json
import os
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_grade_report import _unlocked, _run, project                    # noqa: E402,F401
from sunglasses import paid_view                                           # noqa: E402

ARGS = ("--no-machine",)
BY_HAND = "Graded on 2026-12-15 (date entered by hand)"
SAVED = "from a saved scan; when the scan ran is not known"
FIXED = "Result of an automated scan on"


def _saved_scan(monkeypatch, tmp_path, project):
    import test_grade
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(test_grade._scan((test_grade.FILE_OF["mcp_servers"], [("M-1", "low")]))))
    return path


def _report(monkeypatch, tmp_path, *argv, name="r.json"):
    report = tmp_path / name
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), *argv, "--report", str(report))
    return code, out, err, report


def test_a_typed_date_is_said_as_typed_in_the_text_and_never_as_the_scan_date(monkeypatch, tmp_path, project):
    code, out, err, report = _report(monkeypatch, tmp_path, str(project), *ARGS, "--date", "2026-12-15")
    assert BY_HAND in out and FIXED not in out and SAVED not in out


def test_the_clock_date_is_said_as_the_scan_date(monkeypatch, tmp_path, project):
    code, out, err, report = _report(monkeypatch, tmp_path, str(project), *ARGS)
    assert FIXED in out and "entered by hand" not in out and SAVED not in out


def test_a_saved_scan_is_refused_and_no_report_is_written(monkeypatch, tmp_path, project):
    saved = _saved_scan(monkeypatch, tmp_path, project)
    code, out, err, report = _report(monkeypatch, tmp_path, "--from-scan", str(saved), "--date", "2026-12-15", name="r2.json")
    assert code == 2 and not report.exists() and "the six checks need the files" in out + err


@pytest.mark.parametrize("by_hand, saved, expect", [
    (False, False, "Result of an automated scan on 2026-12-15 UTC."),
    (True, False, "Graded on 2026-12-15 (date entered by hand)."),
    (False, True, "Graded on 2026-12-15 from a saved scan; when the scan ran is not known."),
    (True, True, "Graded on 2026-12-15 (date entered by hand), from a saved scan; when the scan ran is not known."),
])
def test_the_date_sentence_for_each_way_a_date_comes(by_hand, saved, expect):
    doc = {"date": "2026-12-15", "date_given_by_hand": by_hand, "rule_set_flags": {"from_scan": saved}}
    assert paid_view.date_statement(doc) == expect


def test_the_unsigned_file_carries_the_same_statement_as_the_text(monkeypatch, tmp_path, project):
    code, out, err, report = _report(monkeypatch, tmp_path, str(project), *ARGS, "--date", "2026-12-15")
    doc = json.loads(report.read_text())
    assert "attestation" not in doc and doc["unsigned"]["statement"].startswith(BY_HAND)
    assert doc["unsigned"]["statement"] in out


def test_the_unsigned_file_for_a_clock_date_carries_the_fixed_sentence(monkeypatch, tmp_path, project):
    code, out, err, report = _report(monkeypatch, tmp_path, str(project), *ARGS)
    assert json.loads(report.read_text())["unsigned"]["statement"].startswith(FIXED)


@pytest.mark.parametrize("name", ["-", ""])
def test_a_report_named_with_a_dash_or_nothing_is_refused_before_grading(monkeypatch, tmp_path, project, name):
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report", name)
    assert code == 2 and out == "" and "takes a file name" in err


def _signed_run(monkeypatch, tmp_path, project, name):
    from sunglasses.receipts import keys
    keys.init(tmp_path / "home")
    report = tmp_path / name
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report", str(report))
    return out, report


def test_a_plain_report_name_gets_a_verify_command_that_names_it(monkeypatch, tmp_path, project):
    out, report = _signed_run(monkeypatch, tmp_path, project, "plain report.json")
    assert f"sunglasses verify '{report}' --key-fp" in out


@pytest.mark.parametrize("name", ["bad‮name.json", "tab\tname.json", "mark​name.json", "del\x7fname.json", "c1\x85name.json"])
def test_a_name_that_cannot_be_shown_gets_no_verify_command(monkeypatch, tmp_path, project, name):
    try:
        out, report = _signed_run(monkeypatch, tmp_path, project, name)
    except OSError:
        pytest.skip("this file system takes no such name")
    assert report.exists() and "<the report file>" not in out and "sunglasses verify '" not in out
    assert "cannot be shown here, so no command is printed" in out
    assert all(ch not in out for ch in ("‮", "​", "\x7f", "\x85", "\t"))


def test_a_report_in_a_folder_whose_name_starts_with_a_dash_is_named_so_it_is_not_taken_as_an_option(monkeypatch, tmp_path, project):
    folder = tmp_path / "-dash"
    folder.mkdir()
    monkeypatch.chdir(folder)
    from sunglasses.receipts import keys
    keys.init(tmp_path / "home")
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report=-r.json")
    assert (folder / "-r.json").exists() and "sunglasses verify ./-r.json --key-fp" in out
