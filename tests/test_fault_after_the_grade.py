"""A fault at any call the step that makes the report and the badge makes never takes the finished grade away.

The row counts the calls that step makes (Python functions and built-ins its own code calls), and the same for every call the two writers make, then runs the real command once for each of them with that
one call raising. Every run must print the grade, end 4 exactly when a file that was asked for is not on disk, and leave nothing else behind.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _run, _unlocked, project  # noqa: E402,F401

from sunglasses import cli, grade as _grade  # noqa: E402
from sunglasses.receipts import keys  # noqa: E402
from grade_caught import caught  # noqa: E402

DATE = ("--no-machine", "--date", "2026-12-15")
REAL = cli._make_files                                          # kept here: the row replaces the name on every run
STEP = REAL.__code__
WRITERS = (cli._write_badge.__code__, cli._write_report_file.__code__,
           *(c for c in cli._write_report_file.__code__.co_consts if hasattr(c, "co_code")))     # the two writers and the cleanup inside the report's
CODES = (STEP, *WRITERS)
KINDS = {"text_both": ("--report", "--badge"), "json_both": ("--report", "--badge", "--json"), "text_badge": ("--badge",), "json_badge": ("--badge", "--json")}


class _Fault(Exception):
    pass


def _free_tool(mon):
    for number in (3, 4, 2, 1, 0, 5):
        try:
            mon.use_tool_id(number, "fault-after-the-grade")
            return number
        except ValueError:
            continue
    pytest.skip("no monitoring tool id is free in this run")


def _run_with(monkeypatch, tmp_path, project, kind, fault_at):
    """One run of the command; `fault_at` None counts the calls, a number makes that call raise. Returns (calls, code, out, err)."""
    seen = {"n": 0}
    home = tmp_path / "home"
    if not home.exists():
        keys.init(home)

    def watch(code, offset, callee, arg0):
        seen["n"] += 1
        if fault_at is not None and seen["n"] == fault_at + 1:
            raise _Fault("injected")

    argv = [str(project), *DATE]
    for flag in KINDS[kind]:
        if flag == "--report":
            argv += ["--report", str(tmp_path / "report.json")]
        elif flag == "--badge":
            argv += ["--badge", str(tmp_path / "grade.svg")]
        else:
            argv.append(flag)
    real = REAL

    def wrapped(*a, **k):
        if hasattr(sys, "monitoring"):                          # 3.12 and later: a callback on every call the step's own code makes, built-ins included
            mon = sys.monitoring
            TOOL = _free_tool(mon)
            mon.register_callback(TOOL, mon.events.CALL, lambda code, offset, callee, arg0: watch(code, offset, callee, arg0))
            for code in CODES:
                mon.set_local_events(TOOL, code, mon.events.CALL)
            try:
                return real(*a, **k)
            finally:
                for code in CODES:
                    mon.set_local_events(TOOL, code, 0)
                mon.register_callback(TOOL, mon.events.CALL, None)
                mon.free_tool_id(TOOL)

        def profile(frame, event, arg):                         # 3.9 to 3.11: a profile function sees a Python function entered from the step's code, and a built-in it calls
            if event == "call" and frame.f_back is not None and frame.f_back.f_code in CODES:
                watch(None, None, None, None)
            elif event == "c_call" and frame.f_code in CODES:
                watch(None, None, None, None)
        sys.setprofile(profile)
        try:
            return real(*a, **k)
        finally:
            sys.setprofile(None)
    monkeypatch.setattr(cli, "_make_files", wrapped)
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), *argv)
    return seen["n"], code, out, err


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_fault_at_each_call_of_the_step_that_makes_the_files_keeps_the_grade_and_tells_the_truth(monkeypatch, tmp_path_factory, project, kind):
    base = tmp_path_factory.mktemp("count")
    calls, code, out, err = _run_with(monkeypatch, base, project, kind, None)
    assert calls > 5 and code != 4                            # the control: with no fault the files are made
    losses = 0
    for at in range(calls):
        work = tmp_path_factory.mktemp("fault")
        _, code, out, err = _run_with(monkeypatch, work, project, kind, at)
        asked = [name for flag, name in (("--report", "report"), ("--badge", "badge")) if flag in KINDS[kind]]
        lost = [name for name in asked if not (work / {"report": "report.json", "badge": "grade.svg"}[name]).exists()]
        if "--json" in KINDS[kind]:
            doc = json.loads(out)                               # one JSON document on the screen, the free grade or the paid report
            caught(doc, "fetch_and_run", "CLAUDE.md", 2)
            assert doc["grade_format"] == 1, at
        else:
            assert out.startswith("Sunglasses grade") or "Sunglasses grade" in out.splitlines()[0], at
        page_failed = "the paid page could not be made" in err            # the report file is whole, the page for the screen was not, and the run says so and ends 4
        assert (code == 4) == (bool(lost) or page_failed), (kind, at, code, lost, err[-300:])
        if page_failed:
            assert "(exit 4)" in err and (kind.startswith("json") or out.rstrip().splitlines()[-1].startswith("Exit 4: ")), (kind, at, out[-200:])
        losses += bool(lost)
        if lost and "--json" not in KINDS[kind]:
            assert out.rstrip().splitlines()[-1] == "Exit 4: " + _grade.not_written_words(lost), (kind, at)
        assert sorted(p.name for p in work.iterdir() if p.name != "home") == sorted(
            {"report": "report.json", "badge": "grade.svg"}[name] for name in asked if name not in lost), (kind, at)
    assert losses >= 3                                          # the faults really landed: files were lost in some runs and the grade was still printed
