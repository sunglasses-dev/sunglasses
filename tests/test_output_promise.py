"""What the command promises on its way out: a file asked for is written even when the page cannot be made, and a stream that takes
only part of a write still gets the whole document."""
from __future__ import annotations

import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _locked, _run, _unlocked, project  # noqa: E402,F401

from sunglasses import cli, grade as _grade, licence  # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")


def test_a_licensed_run_whose_page_cannot_be_made_still_writes_the_report_file_and_does_not_end_4(monkeypatch, tmp_path, project):
    base = tmp_path / "base.json"
    code0, _out0, _err0 = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report", str(base))
    assert base.exists()

    def broken(*args, **kwargs):
        raise RuntimeError("the page maker is broken")

    monkeypatch.setattr(_grade, "render_text", broken)
    report = tmp_path / "r.json"
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report", str(report))
    assert report.exists(), (code, out[-300:], err[-300:])
    assert json.loads(report.read_text())["letter"] == json.loads(base.read_text())["letter"]
    assert code == code0 and "no report was written" not in err, (code, out[-300:], err[-300:])
    assert sorted(p.name for p in tmp_path.iterdir() if p.suffix == ".tmp") == []


class _ShortWrites(io.StringIO):
    """A stream that takes at most a few characters per write and says how many it took."""

    def write(self, text):
        taken = text[:7]
        super().write(taken)
        return len(taken)


def test_a_stream_that_takes_only_a_short_write_still_gets_the_whole_json(monkeypatch, tmp_path, project):
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: _locked())
    out, err = _ShortWrites(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(project), *ARGS, "--json"])
    try:
        code = cli.main()
    except SystemExit as exc:
        code = exc.code
    doc = json.loads(out.getvalue())                     # the whole document, not its first few characters
    assert doc["letter"] and (code or 0) in (0, 1, 3)
