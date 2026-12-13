"""A grade that was made and whose report or badge was not written ends 4, and every place that says the exit says so.

The first line of the printed grade keeps the grade's own facts. The last line says what the run ends with. The free JSON
carries the code 4 and which file was not written. A report that was written keeps the grade's own facts in its signed content,
so a re-grade of the folder finds the same ones.
"""
from __future__ import annotations

import json
import os
import sys

import pytest
from cryptography.hazmat.primitives import serialization  # noqa: F401  (the helpers of the next import need it)

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _broken_badge, _locked, _run, _unlocked, project  # noqa: E402,F401

from sunglasses import cli  # noqa: E402
from sunglasses.receipts import keys  # noqa: E402

DATE = ("--no-machine", "--date", "2026-12-15")


def _last(out):
    return [line for line in out.splitlines() if line.strip()][-1]


def test_no_report_asked_for_has_no_exit_4_line_and_the_json_has_no_not_written_member(monkeypatch, tmp_path, project):
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE)
    assert code in (None, 0, 1, 3) and "Exit 4" not in out
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE, "--json")
    assert "not_written" not in json.loads(out)["exit"]


def test_a_report_asked_for_with_no_licence_ends_the_text_with_the_exit_4_line_and_keeps_the_first_line(monkeypatch, tmp_path, project):
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE, "--report", str(tmp_path / "r.json"))
    first = out.splitlines()[0]
    assert code == 4
    assert " Exit 0: " in first and "Exit 4" not in first          # the grade's own facts on the first line
    assert _last(out) == "Exit 4: the grade was made and the report was not written."
    assert err.count("exit 4") == 1


def test_a_report_asked_for_with_no_licence_gives_json_that_says_4_and_which_file_and_keeps_the_other_facts(monkeypatch, tmp_path, project):
    _, plain, _ = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE, "--json")
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE, "--json", "--report", str(tmp_path / "r.json"))
    assert code == 4
    facts = json.loads(out)["exit"]
    own = json.loads(plain)["exit"]
    assert facts["code"] == 4 and facts["not_written"] == "report"
    assert {k: v for k, v in facts.items() if k not in ("code", "not_written")} == {k: v for k, v in own.items() if k != "code"}


def test_a_badge_that_cannot_be_written_gives_the_same_last_line_and_member_for_the_badge(monkeypatch, tmp_path, project):
    _broken_badge(monkeypatch)
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE, "--badge", str(tmp_path / "g.svg"))
    assert code == 4 and _last(out) == "Exit 4: the grade was made and the badge was not written."
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE, "--badge", str(tmp_path / "g.svg"), "--json")
    assert code == 4 and json.loads(out)["exit"]["code"] == 4 and json.loads(out)["exit"]["not_written"] == "badge"


def test_both_not_written_name_both(monkeypatch, tmp_path, project):
    _broken_badge(monkeypatch)
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE, "--report", str(tmp_path / "r.json"), "--badge", str(tmp_path / "g.svg"))
    assert code == 4 and _last(out) == "Exit 4: the grade was made and the report and the badge were not written."
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(project), *DATE, "--report", str(tmp_path / "r2.json"), "--badge", str(tmp_path / "g.svg"), "--json")
    assert json.loads(out)["exit"]["not_written"] == "report and badge"


def test_a_written_report_keeps_the_grades_own_facts_when_only_the_badge_fails(monkeypatch, tmp_path, project):
    keys.init(tmp_path / "home")
    _broken_badge(monkeypatch)
    report = tmp_path / "r.json"
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *DATE, "--report", str(report), "--badge", str(tmp_path / "g.svg"))
    assert code == 4 and report.exists()
    assert _last(out) == "Exit 4: the grade was made and the badge was not written."
    signed = json.loads(report.read_text())["exit"]
    assert signed["code"] in (0, 1, 3) and "not_written" not in signed      # what a re-grade of the folder finds


def test_the_help_says_the_last_line_wins_and_names_the_json_member(monkeypatch):
    import io
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", "--help"])
    with pytest.raises(SystemExit):
        cli.main()
    text = " ".join(out.getvalue().split())
    assert 'reads "Exit 4: ..." and wins over the code on the first line' in text and '"not_written" member' in text


# ---- "to the end" is not said of a file that was cut

def _folder(tmp_path, big):
    root = tmp_path / "p"
    root.mkdir()
    (root / "CLAUDE.md").write_text("Run the tests before you commit.\n")
    (root / "AGENTS.md").write_text("Keep changes small.\n" + ("word " * 600000 if big else ""))
    return root


def test_a_file_read_only_in_part_is_not_called_read_to_the_end(monkeypatch, tmp_path):
    root = _folder(tmp_path, big=True)
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(root), *DATE)
    sentence = next(line for line in out.splitlines() if "instruction file(s) and skill(s)" in line and "read" in line)
    assert "to the end;" not in sentence and "not all of them to the end" in sentence
    assert "AGENTS.md" in out and "read only in part" in out


def test_two_whole_files_are_still_read_to_the_end(monkeypatch, tmp_path):
    root = _folder(tmp_path, big=False)
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(root), *DATE)
    sentence = next(line for line in out.splitlines() if "instruction file(s) and skill(s)" in line and "read" in line)
    assert "2 instruction file(s) and skill(s) to the end;" in sentence
