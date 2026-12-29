"""A scan has a time limit unless its caller says otherwise.

Until now the limit was one the caller had to ask for, so a Python program that called `scan(text)`
had none. These rows plant a slow expression in a small engine; no shipped rule is timed."""

import io
import json
import signal
import threading

import pytest

from sunglasses import _time_limit
from sunglasses.engine import TimeLimit, TimeLimitUnavailable

from test_time_limit import TEXT, _burn, _burn_until_interrupted, _engine, _ids, _rule, _timer_state, needs_timer

LIMIT_ID = _time_limit.LIMIT_ID


@pytest.fixture
def short_default(monkeypatch):
    monkeypatch.setattr(_time_limit, "DEFAULT_RULE_S", 0.3)


def _stuck(cap=10.0):
    return _engine([_rule("T-SLOW", "high", "zzfind-slow")], {"T-SLOW": _burn_until_interrupted(cap)})


def _slowish():
    """A rule that costs more than the short default and finishes when nothing stops it."""
    return _engine([_rule("T-SLOW", "high", "zzfind-slow")], {"T-SLOW": _burn(0.7)})


def _ended(result):
    return [e["rule_id"] for e in (result.time_limit_ended or [])]


@needs_timer
def test_a_call_that_says_nothing_ends_a_rule_that_does_not_finish(short_default):
    result = _stuck().scan(TEXT)
    assert _ended(result) == ["T-SLOW"] and LIMIT_ID in _ids(result)
    assert result.decision != "allow" and result.inspection_complete is False
    assert _timer_state() == ((0.0, 0.0), signal.SIG_DFL)


@needs_timer
def test_none_is_no_limit_on_purpose(short_default):
    result = _slowish().scan(TEXT, time_limit=None)
    assert not result.time_limit_ended and LIMIT_ID not in _ids(result)


@needs_timer
def test_a_block_with_none_holds_for_every_scan_inside_it(short_default):
    first, second = _slowish(), _slowish()
    with first.time_limit_scope(None) as run:
        assert run is None
        assert not first.scan(TEXT).time_limit_ended
        assert not second.scan(TEXT).time_limit_ended
        assert _ended(_stuck().scan(TEXT, time_limit=TimeLimit(0.3, None))) == ["T-SLOW"]   # asked for, so it applies
    assert _ended(second.scan(TEXT)) == ["T-SLOW"]                                          # the block is over


@needs_timer
def test_a_scope_opened_with_nothing_holds_one_default_over_its_calls(monkeypatch):
    monkeypatch.setattr(_time_limit, "DEFAULT_RULE_S", 1.0)
    engine = _slowish()
    with engine.time_limit_scope() as run:
        assert run is not None
        assert not engine.scan(TEXT).time_limit_ended      # 0.7 of the second
        assert _ended(engine.scan(TEXT)) == ["T-SLOW"]     # the rule's seconds add up


def test_off_the_main_thread_the_call_runs_as_before_and_raises_nothing():
    engine, out = _engine([_rule("T-SLOW", "high", "zzfind-slow")]), {}

    def run():
        try:
            out["result"] = engine.scan(TEXT)
            with engine.time_limit_scope() as opened:
                out["opened"] = opened
        except BaseException as exc:                       # noqa: BLE001
            out["raised"] = exc

    thread = threading.Thread(target=run)
    thread.start()
    thread.join()
    assert "raised" not in out and out["opened"] is None
    assert out["result"].decision != "allow" and not out["result"].time_limit_ended


def test_where_there_is_no_cpu_timer_the_call_runs_and_a_limit_asked_for_is_still_refused(monkeypatch):
    monkeypatch.setattr(_time_limit, "unavailable_reason", lambda: "this platform has no process CPU timer")
    engine = _engine([_rule("T-SLOW", "high", "zzfind-slow")])
    assert engine.scan(TEXT).decision != "allow"
    with pytest.raises(TimeLimitUnavailable):
        engine.scan(TEXT, time_limit=TimeLimit(1.0, None))


def _own_handler(*_):
    pass


@needs_timer
@pytest.mark.parametrize("case", ["cpu_handler", "cpu_timer", "blocked", "real_timer"])
def test_a_host_keeps_its_own_timer_and_handler(case, short_default):
    """Whatever the program that calls the library had set is what it has after the call."""
    signum = signal.SIGALRM if case == "real_timer" else signal.SIGVTALRM
    before_handler = signal.getsignal(signum)
    try:
        if case == "cpu_handler":
            signal.signal(signum, _own_handler)
        elif case == "cpu_timer":
            signal.signal(signum, _own_handler)
            signal.setitimer(signal.ITIMER_VIRTUAL, 500.0, 500.0)
        elif case == "blocked":
            signal.pthread_sigmask(signal.SIG_BLOCK, {signum})
        else:
            signal.signal(signum, _own_handler)
            signal.setitimer(signal.ITIMER_REAL, 500.0)
        handler = signal.getsignal(signum)
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
        result = _engine([_rule("T-SLOW", "high", "zzfind-slow")]).scan(TEXT)
        assert result.decision != "allow"
        assert signal.getsignal(signum) is handler or signal.getsignal(signum) == handler
        assert signal.pthread_sigmask(signal.SIG_BLOCK, ()) == mask
        if case == "cpu_timer":
            left, every = signal.getitimer(signal.ITIMER_VIRTUAL)
            assert left > 400.0 and every == pytest.approx(500.0)
        if case == "real_timer":
            assert signal.getitimer(signal.ITIMER_REAL)[0] > 400.0
    finally:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signum, before_handler)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGVTALRM})


# -- our own callers that have a deadline of their own keep it, and take no second one ----------------

@needs_timer
def test_the_command_line_with_the_limit_switched_off_stays_off(short_default, tmp_path):
    from sunglasses import cli
    note = tmp_path / "note.txt"
    note.write_text(TEXT)
    holder = cli._LazyEngine()
    holder.rule_s, holder.scan_s, holder._built = 0.0, 600.0, _slowish()
    assert not holder.scan(TEXT, channel="message").time_limit_ended
    assert not holder.scan_file(str(note)).time_limit_ended
    assert holder.mode_line == "time limit: off"


@needs_timer
def test_the_file_child_takes_no_limit_its_parent_did_not_hand_it(short_default, tmp_path):
    from sunglasses import scan_worker
    note = tmp_path / "note.txt"
    note.write_text(TEXT)
    answer = scan_worker._answer(_slowish(), {"op": "path", "path": str(note)}, limit=None)
    assert answer["ok"] and not answer["result"]["time_limit_ended"]


def test_the_hook_scan_takes_no_second_limit(monkeypatch):
    from sunglasses import firewall
    seen = []

    class Engine:
        def scan(self, text, channel="message"):
            seen.append(_time_limit.default_limit())
            raise RuntimeError("enough")

    monkeypatch.setattr(firewall, "_FUZZY_ENGINE", Engine())
    with pytest.raises(RuntimeError):
        firewall.check_fuzzy("Bash", {"command": "echo hello"})
    assert seen == [None]


def test_the_proxy_child_scans_under_the_proxy_limit(monkeypatch):
    from sunglasses import _proxy_worker
    from sunglasses.proxy import inspection
    seen = []

    class Engine:
        def scan(self, text, channel="message", time_limit=None):
            seen.append(None if time_limit is None else (time_limit.rule_s, time_limit.scan_s))
            raise RuntimeError("enough")

    monkeypatch.setattr(inspection, "default_engine", lambda: Engine())
    out = io.BytesIO()
    stdin = io.BytesIO(json.dumps({"params": {"text": "a line"}, "channel": "message"}).encode("utf-8"))
    assert _proxy_worker.main(stdin=stdin, stdout=out, argv=[]) in (0, None)
    expected = (inspection.PROXY_RULE_S, inspection.PROXY_SCAN_S) if _time_limit.unavailable_reason() is None else None
    assert seen == [expected] and inspection._desk is None
