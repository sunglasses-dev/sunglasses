"""A badge asked for on a system that lacks the folder access it is written through leaves the grade printed and ends 4, never an error."""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import test_grade  # noqa: E402
from test_grade_report import _locked, _run  # noqa: E402

from sunglasses import cli  # noqa: E402
from test_grade import live_run_with_scan                                  # noqa: E402

DATE = ("--no-machine", "--date", "2026-12-15")


@pytest.fixture
def saved(tmp_path):
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(test_grade._scan((test_grade.FILE_OF["mcp_servers"], [("M-1", "low")]))))
    return path


@pytest.mark.parametrize("lacking", ["O_DIRECTORY", "O_NOFOLLOW"])
def test_a_folder_capability_the_system_lacks_gives_the_free_grade_a_documented_sentence_and_exit_4(monkeypatch, tmp_path, saved, lacking):
    badge = tmp_path / "g.svg"
    monkeypatch.delattr(os, lacking)
    code, out, err = _run(monkeypatch, tmp_path, _locked(), live_run_with_scan(monkeypatch, tmp_path, saved), *DATE, "--badge", str(badge))
    assert code == 4 and not badge.exists()
    assert out.startswith("Sunglasses grade") and out.rstrip().splitlines()[-1] == "Exit 4: the grade was made and the badge was not written."
    assert "does not give the folder access that a badge needs, so no badge is written" in err


def test_the_same_with_json_prints_the_free_json_with_exit_4_and_the_badge_named(monkeypatch, tmp_path, saved):
    monkeypatch.delattr(os, "O_DIRECTORY")
    code, out, err = _run(monkeypatch, tmp_path, _locked(), live_run_with_scan(monkeypatch, tmp_path, saved), *DATE, "--json", "--badge", str(tmp_path / "g.svg"))
    doc = json.loads(out)
    assert code == 4 and doc["exit"]["code"] == 4 and doc["exit"]["not_written"] == "badge" and doc["letter"]


def test_a_failure_that_is_not_an_os_error_in_the_badge_writer_also_leaves_the_grade_and_ends_4(monkeypatch, tmp_path, saved):
    def boom(path, svg, graded_folder=None):
        raise AttributeError("no such capability")
    monkeypatch.setattr(cli, "_write_badge", boom)
    code, out, err = _run(monkeypatch, tmp_path, _locked(), live_run_with_scan(monkeypatch, tmp_path, saved), *DATE, "--badge", str(tmp_path / "g.svg"))
    assert code == 4 and out.startswith("Sunglasses grade") and "the badge could not be written (AttributeError)" in err


def test_control_with_the_capabilities_present_the_badge_is_written_and_the_run_does_not_end_4(monkeypatch, tmp_path, saved):
    badge = tmp_path / "g.svg"
    code, out, err = _run(monkeypatch, tmp_path, _locked(), live_run_with_scan(monkeypatch, tmp_path, saved), *DATE, "--badge", str(badge))
    assert (code or 0) != 4 and badge.exists() and badge.read_text().startswith("<!-- sunglasses grade badge -->\n<svg")
