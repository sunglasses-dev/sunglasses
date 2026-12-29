"""The limits of a grade count the processor time the child used, so other work on the machine moves no letter; a backstop by the clock stands behind them and
says so when it is what stopped a read. Windows has no such alarm and keeps the clock."""
import contextlib
import json
import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from sunglasses import grade, grade_checks, grade_clock as clock
from sunglasses import grade_inputs as gi

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_clock_every_file import ARGS, _clean_folder  # noqa: E402
from test_grade_report import _locked, _run  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
by_processor = pytest.mark.skipif(not clock.PROCESSOR_TIME, reason="this system has no processor-time alarm: the limits count clock time here")


@contextlib.contextmanager
def a_busy_machine(monkeypatch):
    """The child of the run gets the processor for a tenth of the time, as on a machine with ten times the work it can do. Yields the longest wait seen for one
    question, in a list, by the clock."""
    children, longest, over = [], [0.0], threading.Event()
    real_start, real_call = clock.Worker._start, clock.Worker.call

    def start(self):
        real_start(self)
        children.append(self._proc)

    def call(self, op, args, seconds):
        began = time.monotonic()
        try:
            return real_call(self, op, args, seconds)
        finally:
            longest[0] = max(longest[0], time.monotonic() - began)

    def tell(what):
        for child in list(children):
            if child.returncode is None:
                with contextlib.suppress(OSError):
                    child.send_signal(what)

    def hold():
        while not over.is_set():
            tell(signal.SIGSTOP)
            time.sleep(0.045)
            tell(signal.SIGCONT)
            time.sleep(0.005)

    thread = threading.Thread(target=hold, daemon=True)
    with monkeypatch.context() as patch:
        patch.setattr(clock.Worker, "_start", start)
        patch.setattr(clock.Worker, "call", call)
        thread.start()
        try:
            yield longest
        finally:
            over.set()
            thread.join()
            tell(signal.SIGCONT)


@by_processor
def test_a_read_on_a_busy_machine_is_not_stopped_by_the_time_others_used(monkeypatch):
    with a_busy_machine(monkeypatch) as longest, clock.Worker() as w:
        reply = w.call("pause", {"seconds": 0.0, "busy": 0.5}, 1.5)
    assert longest[0] > 1.5                                                     # by the clock it took longer than its limit
    assert reply.status == "ok" and 0.4 < reply.seconds < 1.5


@by_processor
def test_one_folder_graded_on_a_quiet_and_on_a_busy_machine_gets_one_report(monkeypatch, tmp_path):
    project = _clean_folder(tmp_path / "p")
    lines = "".join("say 'step %d of the build'\nif [ -f out/%d.log ]; then cat out/%d.log | sort | uniq -c; fi\n" % (n, n, n) for n in range(1500))
    (project / ".claude" / "skills" / "s" / "scripts" / "s.sh").write_text("#!/bin/sh\n" + lines)
    used = []
    real = clock.Worker.call

    def call(self, op, args, seconds):
        reply = real(self, op, args, seconds)
        used.append(reply.seconds)
        return reply

    with monkeypatch.context() as patch:
        patch.setattr(clock.Worker, "call", call)
        quiet = _run(patch, tmp_path / "quiet", _locked(), str(project), *ARGS)
    limit = 3 * max(used)                                                       # room for a slower core, and far under what the busy machine needs by the clock
    monkeypatch.setattr(grade_checks, "CHILD_SECONDS", limit)
    with a_busy_machine(monkeypatch) as longest:
        busy = _run(monkeypatch, tmp_path / "busy", _locked(), str(project), *ARGS)
    assert longest[0] > limit, (longest[0], limit)                              # the old limit, by the clock, would have stopped this read
    assert json.loads(quiet[1])["letter"] == "A"
    assert quiet[0] == busy[0] and json.loads(quiet[1]) == json.loads(busy[1])


@by_processor
def test_the_alarm_ends_the_child_in_the_middle_of_one_pattern():
    code = ("import sys, re; sys.path.insert(0, sys.argv[1])\nfrom sunglasses import grade_clock as c\nc._alarm(0.3)\n"
            "re.match(r'(a+)+$', 'a' * 64 + 'b')\n")
    done = subprocess.run([sys.executable, "-c", code, ROOT], timeout=60, check=False)
    assert done.returncode == -signal.SIGPROF


@by_processor
def test_a_program_that_ignores_or_blocks_the_signal_still_gets_a_limit():
    code = ("import signal, sys; sys.path.insert(0, sys.argv[1])\n"
            "signal.signal(signal.SIGPROF, signal.SIG_IGN); signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGPROF})\n"
            "from sunglasses import grade_clock as c\n"
            "with c.Worker() as w: r = w.call('pause', {'seconds': 0, 'busy': 300}, 0.3)\n"
            "print(r.status, r.by_clock, r.seconds)\n")
    done = subprocess.run([sys.executable, "-c", code, ROOT], timeout=60, capture_output=True, text=True, check=False)
    assert done.stdout.split() == ["timeout", "None", "0.3"], (done.stdout, done.stderr[-500:])


@by_processor
def test_each_question_has_a_limit_of_its_own_and_none_is_left_running():
    with clock.Worker() as w:
        got = [w.call("pause", {"seconds": 0.0, "busy": 0.3}, 0.8).status for _ in range(4)]            # 1.2 seconds together
        assert w.call("nothing by this name", {}, 0.3).status == "ok"                                   # a question that raised takes its alarm away too
        assert w.call("pause", {"seconds": 0.0, "busy": 0.5}, 5).status == "ok"
        assert got == ["ok"] * 4 and w.starts == 1


@by_processor
def test_what_is_left_of_a_limit_does_not_ring_while_the_next_question_comes_in():
    long_to_read = {"seconds": 0.0, "pad": list(range(3_000_000))}               # far more than what is left of either limit below, before the next alarm is set
    with clock.Worker() as w:
        assert w.call("pause", {"seconds": 0.0, "busy": 0.45}, 0.5).status == "ok"
        assert w.call("pause", long_to_read, 5).status == "ok"
        assert w.call("nothing by this name", {}, 0.1).result == {"error": "KeyError"}
        assert w.call("pause", long_to_read, 5).status == "ok"
        assert w.starts == 1


@by_processor
def test_the_backstop_ends_a_read_that_is_given_no_processor_time_and_says_which_wait_it_was(monkeypatch):
    monkeypatch.setattr(clock, "BACKSTOP_SECONDS", 1.0)
    monkeypatch.setattr(clock, "RUN_BACKSTOP_SECONDS", 1.5)
    with clock.Worker() as w:
        first = w.call("pause", {"seconds": 60}, 30)
        second = w.call("pause", {"seconds": 60}, 30)
        third = w.call("pause", {"seconds": 0}, 30)
        assert w.starts == 2                                                    # the third is not asked: the wait of the run is over
    assert [r.status for r in (first, second, third)] == ["timeout"] * 3
    assert [r.by_clock for r in (first, second, third)] == [("question", 1.0), ("run", 1.5), ("run", 1.5)]
    assert first.seconds == 0.0                                                 # what it used is not known, so nothing is taken from the time of the run


def test_without_the_alarm_the_limit_is_the_clock(monkeypatch):
    monkeypatch.setattr(clock, "PROCESSOR_TIME", False)
    with clock.Worker() as w:
        late = w.call("pause", {"seconds": 60}, 1.0)
        assert w.call("pause", {"seconds": 0.0}, 60).status == "ok"
    assert late.status == "timeout" and late.by_clock is None and late.seconds >= 1.0
    before = clock.seconds_used()
    time.sleep(0.05)
    assert clock.seconds_used() - before >= 0.04


def _stopped(which, ops):
    real = clock.Worker.call

    def call(self, op, args, seconds):
        return clock.Reply("timeout", [], None, 0.0, which) if op in ops else real(self, op, args, seconds)
    return call


@pytest.mark.parametrize("which, says", [(("question", 120.0), "the wait of 120 seconds by the clock ended"), (("run", 720.0), "the 720 seconds by the clock that one run waits for all its reads"), (None, None)])
@pytest.mark.parametrize("ops, name, reason", [(("code",), ".claude/skills/s/scripts/s.sh", "checks_timed_out"), (("follow",), ".", "list_timed_out"),
                                                (("orders",), "AGENTS.md", "checks_timed_out")])
def test_a_row_says_when_the_clock_and_not_the_limit_stopped_a_read(monkeypatch, tmp_path, which, says, ops, name, reason):
    monkeypatch.setattr(clock.Worker, "call", _stopped(which, ops))
    code, out, _err = _run(monkeypatch, tmp_path / "h", _locked(), str(_clean_folder(tmp_path / "p")), *ARGS)
    doc = json.loads(out)
    rows = {(row["file"], row["reason"]): row["why"] for row in doc["not_graded"]["files"]}
    why = rows[name, reason]
    assert code == 3 and doc["letter"] != "A" and grade.why_is_written(reason, why)
    if says is None:
        assert why == grade.NOT_GRADED_REASONS[reason][1]
    else:
        assert says in why and "when the machine is quiet" in why


def test_a_script_whose_printed_lines_were_not_read_in_time_is_not_called_broken(monkeypatch, tmp_path):
    project = _clean_folder(tmp_path / "p")
    (project / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": [
        {"type": "command", "command": "sh .claude/skills/s/scripts/s.sh"}]}]}}))
    asked, real = [], clock.Worker.call

    def call(self, op, args, seconds):
        if op == "script" and args.get("by_itself"):
            asked.append(args["path"])
            return clock.Reply("timeout", [], None, 0.0, ("question", 120.0))
        return real(self, op, args, seconds)

    monkeypatch.setattr(clock.Worker, "call", call)
    code, out, _err = _run(monkeypatch, tmp_path / "h", _locked(), str(project), *ARGS)
    doc = json.loads(out)
    assert asked == [".claude/skills/s/scripts/s.sh"] and code == 3 and doc["letter"] != "A"
    assert [(row["file"], row["reason"]) for row in doc["not_graded"]["files"]] == [(asked[0], "checks_timed_out")]
    assert "120 seconds by the clock" in doc["not_graded"]["files"][0]["why"]


@pytest.mark.parametrize("order", [(None, ("question", 120.0)), (("question", 120.0), None)])
def test_a_file_its_own_limit_stopped_is_not_said_to_be_the_clocks(order):
    staged = gi.Staged()
    for which in order:
        gi._say_what_stopped(staged, "checks", {"path": "AGENTS.md"}, clock.Reply("timeout", [], None, 0.0, which))
    assert staged.causes == {("AGENTS.md", "checks_timed_out"): grade.NOT_GRADED_REASONS["checks_timed_out"][1]}


def test_a_hooks_row_is_named_by_the_file_it_stands_in():
    staged = gi.Staged()
    gi._say_what_stopped(staged, "config", {"path": ".claude/settings.json", "row": "hooks/a.sh"}, clock.Reply("timeout", [], None, 0.0, ("run", 720.0)))
    assert [row for row, _reason in staged.causes] == ["hooks/a.sh"]
