"""A fault while the page is made, composed or printed, a reader that is gone, and Ctrl-C: the grade is still told, the exit code says what happened.

The census counts the calls made by the code that renders and prints the page, then runs the real command once for each call with that one call
raising. Every run must show the grade (the page, or one fixed line), end with the grade's own code or 4 when a file asked for is absent, and when
it prints JSON the JSON must say the same code the process ends with.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import test_grade  # noqa: E402,F401
from test_grade_report import _locked, _run, _unlocked, project  # noqa: E402,F401
from test_fault_after_the_grade import _Fault, _free_tool  # noqa: E402

from sunglasses import cli, grade as _grade  # noqa: E402
from sunglasses.receipts import keys  # noqa: E402

DATE = ("--no-machine", "--date", "2026-12-15")
ROOT = pathlib.Path(__file__).resolve().parent.parent
REAL_PAGES, REAL_EMIT = cli._pages, cli._emit


def _nested(code):
    yield code
    for const in code.co_consts:
        if hasattr(const, "co_code"):
            yield from _nested(const)


CODES = tuple(c for fn in (cli._free_pages, cli._pages, cli._short_line, cli._compose, cli._fallback, cli._emit, cli._stream_gone,
                           _grade.render_text, _grade.render_json) for c in _nested(fn.__code__))
KINDS = {"text_no_licence": (_locked, ("--report", "--badge")), "json_no_licence": (_locked, ("--report", "--badge", "--json")),
         "json_licence": (_unlocked, ("--report", "--badge", "--json"))}


def _run_with(monkeypatch, tmp_path, project, kind, fault_at):
    """One run; `fault_at` None counts the calls the page step's code makes, a number makes that call raise. Returns (calls, code, out, err)."""
    state, flags = KINDS[kind]
    seen = {"n": 0}
    keys.init(tmp_path / "home")

    def watch(*_):
        seen["n"] += 1
        if fault_at is not None and seen["n"] == fault_at + 1:
            raise _Fault("injected")

    def profile(frame, event, arg):                                     # 3.9 to 3.11
        if event == "call" and frame.f_back is not None and frame.f_back.f_code in CODES:
            watch()
        elif event == "c_call" and frame.f_code in CODES:
            watch()
    tool = {}

    def start():
        if hasattr(sys, "monitoring"):
            mon = sys.monitoring
            tool["id"] = _free_tool(mon)
            mon.register_callback(tool["id"], mon.events.CALL, watch)
            for code in CODES:
                mon.set_local_events(tool["id"], code, mon.events.CALL)
        else:
            sys.setprofile(profile)

    def stop():
        if "id" not in tool and hasattr(sys, "monitoring"):
            return
        if "id" in tool:
            mon = sys.monitoring
            for code in CODES:
                mon.set_local_events(tool["id"], code, 0)
            mon.register_callback(tool["id"], mon.events.CALL, None)
            mon.free_tool_id(tool.pop("id"))
        else:
            sys.setprofile(None)

    def pages(*a, **k):
        start()
        return REAL_PAGES(*a, **k)

    def emit(*a, **k):
        try:
            return REAL_EMIT(*a, **k)
        finally:
            stop()
    monkeypatch.setattr(cli, "_pages", pages)
    monkeypatch.setattr(cli, "_emit", emit)
    argv = [str(project), *DATE]
    for flag in flags:
        argv += [flag, str(tmp_path / ("report.json" if flag == "--report" else "grade.svg"))] if flag != "--json" else [flag]
    try:
        code, out, err = _run(monkeypatch, tmp_path, state(), *argv)
    finally:
        stop()                                                       # a no-op when `emit` already stopped it
    return seen["n"], code, out, err


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_fault_at_each_call_of_the_page_step_never_takes_the_grade_away_or_makes_the_json_say_another_code(monkeypatch, tmp_path_factory, project, kind):
    base = tmp_path_factory.mktemp("count")
    calls, base_code, base_out, _ = _run_with(monkeypatch, base, project, kind, None)
    base_code = base_code or 0
    assert calls > 10, calls
    asked = {"report": "report.json", "badge": "grade.svg"}
    shown_short = 0
    for at in range(calls):
        work = tmp_path_factory.mktemp("fault")
        _, code, out, err = _run_with(monkeypatch, work, project, kind, at)
        here = sorted(p.name for p in work.iterdir() if p.name != "home")
        lost = [name for name in asked if asked[name] not in here]
        code = code or 0
        assert "Traceback" not in err, (kind, at, err[-300:])
        # A call of the emit step that raises on standard output's flush is a write that raised: with --json the run ends 4 and standard error says
        # so (the document on the stream carries the grade's own code, and the sentence says why the command's code is 4).
        flush_raised = "--json" in KINDS[kind][1] and "the output stream raised an error while the document was written" in err
        assert code == (4 if lost or flush_raised else base_code), (kind, at, code, base_code, lost)
        assert here == sorted(asked[name] for name in asked if name not in lost), (kind, at, here)
        if "--json" in KINDS[kind][1]:
            if out.strip():
                doc = json.loads(out)
                assert (doc.get("exit") or {}).get("code", code) == (base_code if flush_raised else code) or doc.get("paid_format"), (kind, at, code, doc.get("exit"))
                if lost and doc.get("exit"):
                    assert doc["exit"]["code"] == 4 and doc["exit"].get("not_written"), (kind, at)
            else:
                assert False, (kind, at, "the output is never empty: a page that cannot be made gives a small document", err[-200:])
            if out.strip() and json.loads(out).get("page") == "not made":
                assert "the page could not be made" in err and "Sunglasses grade" in err, (kind, at, err[-200:])
                shown_short += 1
        else:
            assert out.startswith("Sunglasses grade"), (kind, at, out[:120])
            if "the page could not be made" in out:
                shown_short += 1
                first = out.splitlines()[0]
                if lost:
                    assert "Exit code" not in first, (kind, at, first)                                 # the last line of the page names the 4
                else:
                    assert f"Exit code {code}." in first, (kind, at, first, code)                      # the line names the code the command ends with
            if lost:
                assert out.rstrip().splitlines()[-1].startswith("Exit 4: "), (kind, at, out[-200:])
    assert shown_short >= 3                                              # the faults really landed in the page


def test_the_fixed_line_is_made_from_the_letter_the_score_and_the_code_alone(monkeypatch, tmp_path, project):
    keys.init(tmp_path / "home")

    def broken(*a, **k):
        raise RuntimeError("no page")
    monkeypatch.setattr(_grade, "render_text", broken)
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *DATE, "--badge", str(tmp_path / "g.svg"))
    first = out.splitlines()[0]
    assert first.startswith("Sunglasses grade ") and "the page could not be made, so only the result is shown. Exit code " in first
    assert (tmp_path / "g.svg").exists() and "Badge written to" in out and "Traceback" not in err


@pytest.mark.parametrize("licensed,asked", [(True, ("--badge",)), (False, ("--report",)), (False, ())], ids=["badge written", "report refused", "no file asked"])
def test_with_json_a_page_that_cannot_be_made_prints_a_small_document_with_the_code_the_command_ends_with(monkeypatch, tmp_path, project, licensed, asked):
    keys.init(tmp_path / "home")

    def broken(*a, **k):
        raise RuntimeError("no page")
    monkeypatch.setattr(_grade, "render_json", broken)
    argv = [str(project), *DATE, "--json"]
    for flag in asked:
        argv += [flag, str(tmp_path / ("report.json" if flag == "--report" else "g.svg"))]
    code, out, err = _run(monkeypatch, tmp_path, _unlocked() if licensed else _locked(), *argv)
    doc = json.loads(out)                                                # never an empty page with a code of 0
    # the project's failed check lowers no letter: the small document says look first and carries no letter and no number
    assert doc["page"] == "not made" and (doc["state"], doc["letter"], doc["score"]) == ("look_first", None, None)
    assert "Sunglasses grade look first: " in err
    assert doc["exit"]["code"] == (code or 0)
    lost = "--report" in asked and not licensed
    assert (code or 0) == (4 if lost else doc["exit"]["code"]) and ("not_written" in doc["exit"]) == lost
    assert "the page could not be made" in err and "Traceback" not in err


# ---- a reader that is gone, and Ctrl-C

def _real(*argv, **kw):
    return subprocess.Popen([sys.executable, "-m", "sunglasses", *argv], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=dict(os.environ, PYTHONPATH=str(ROOT)), cwd=str(ROOT), **kw)


def test_a_reader_that_closes_the_pipe_early_leaves_the_grade_s_own_exit_code(tmp_path, project):
    whole = subprocess.run([sys.executable, "-m", "sunglasses", "grade", str(project), *DATE], capture_output=True,
                           env=dict(os.environ, PYTHONPATH=str(ROOT)), cwd=str(ROOT), timeout=300)
    proc = _real("grade", str(project), *DATE)
    proc.stdout.close()                                                  # nobody reads the page
    err = proc.stderr.read()
    code = proc.wait(timeout=300)
    assert code == whole.returncode and code != 120, (code, whole.returncode, err[-300:])
    assert b"Traceback" not in err and b"BrokenPipe" not in err, err[-300:]


def test_the_receiver_s_reader_that_closes_the_pipe_early_leaves_the_exit_code(monkeypatch, tmp_path):
    from test_receiver_check import FILES, _make
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES))
    whole = subprocess.run([sys.executable, "-m", "sunglasses", "verify", str(report), "--folder", str(root)], capture_output=True,
                           env=dict(os.environ, PYTHONPATH=str(ROOT)), cwd=str(ROOT), timeout=300)
    proc = _real("verify", str(report), "--folder", str(root))
    proc.stdout.close()
    err = proc.stderr.read()
    code = proc.wait(timeout=300)
    assert code == whole.returncode and code != 120, (code, whole.returncode, err[-300:])
    assert b"Traceback" not in err and b"BrokenPipe" not in err, err[-300:]


@pytest.mark.parametrize("where", ["the scan", "the writer of the report", "the writer of the badge"])
def test_ctrl_c_is_one_line_and_no_traceback_and_leaves_nothing(monkeypatch, tmp_path, project, where):
    keys.init(tmp_path / "home")
    report, badge = tmp_path / "report.json", tmp_path / "g.svg"
    real = {"scan": None}

    def stop(*a, **k):
        raise KeyboardInterrupt
    if where == "the scan":
        monkeypatch.setattr(_grade, "exit_facts", stop)
    elif where == "the writer of the report":
        real = cli._write_report_file

        def leave_a_temporary_then_stop(*a, **k):
            cli._note_temporary(str(tmp_path), ".sunglasses-report-%d-x.tmp" % os.getpid())          # a writer notes its temporary, as the real ones do
            (tmp_path / (".sunglasses-report-%d-x.tmp" % os.getpid())).write_text("part")
            raise KeyboardInterrupt
        monkeypatch.setattr(cli, "_write_report_file", leave_a_temporary_then_stop)
    else:
        monkeypatch.setattr(cli, "_write_badge", stop)
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *DATE, "--report", str(report), "--badge", str(badge))
    assert code == 130 and out == "" and "Traceback" not in err
    assert err.strip().splitlines() == ["sunglasses grade: interrupted; the run ended where it was and no part of a file was left."], err
    assert [p.name for p in tmp_path.iterdir() if p.suffix == ".tmp"] == [] 
    assert not report.exists() and (not badge.exists() or badge.read_text().startswith("<!-- sunglasses grade badge -->\n<svg"))          # a file that was whole before the interrupt stays whole


def test_the_help_says_what_ctrl_c_does_and_what_a_kill_signal_leaves(capsys, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", "--help"])
    with pytest.raises(SystemExit):
        cli.main()
    text = " ".join(capsys.readouterr().out.split())
    assert "Once the grade has started, Ctrl-C ends the run with one line and no traceback, exit 130" in text
    assert "A kill signal (SIGTERM or SIGHUP) ends the run where it is and can leave the staging folder" in text
    assert "A reader that closes the pipe early does not change the exit code." in text
