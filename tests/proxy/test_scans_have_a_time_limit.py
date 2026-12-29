"""The default proxy puts a time limit on each scan.

The proxy scans on its two pump threads, and the CPU timer of a limit can only be taken on the main
thread, so the pump threads hand their scans to it. These rows run a real proxy with one planted
expression that does not finish on a marked text; no shipped rule is timed."""

import json
import os
import pathlib
import queue
import signal
import subprocess
import sys
import threading
import time

import pytest

from sunglasses.proxy import approvals, inspection

ROOT = pathlib.Path(__file__).resolve().parents[2]
needs_timer = pytest.mark.skipif(
    not (hasattr(signal, "setitimer") and hasattr(signal, "ITIMER_VIRTUAL") and hasattr(signal, "SIGVTALRM")),
    reason="this platform has no process CPU timer")

MARK = "zzstuck-mark"

LAUNCHER = """
import sys, time
sys.path.insert(0, {root!r})
from sunglasses import patterns
from sunglasses.engine import SunglassesEngine
from sunglasses.proxy import inspection, serve

rid = patterns.PATTERNS[0]["id"]            # an id the proxy's catalog holds
engine = SunglassesEngine(patterns=[{{"id": rid, "name": "planted", "category": "prompt_injection", "severity": "high",
                                     "channel": ["message", "file", "tool_output", "api_response"],
                                     "regex": [{mark!r} + "(?!)"]}}], mechanisms=False)    # runs on a marked text only, matches nothing

class Stuck:
    def __init__(self, real):
        self.real = real
    def __getattr__(self, name):
        return getattr(self.real, name)
    def _burn(self, text):
        if {mark!r} in text:
            end = time.process_time() + 60
            while time.process_time() < end:
                for _ in range(50000):
                    pass
    def search(self, text, *rest):
        self._burn(text)
        return self.real.search(text, *rest)
    def match(self, text, *rest):
        self._burn(text)
        return self.real.match(text, *rest)

for _pattern, compiled in engine._regex_patterns:
    compiled[:] = [(mode, Stuck(rx), guards) for mode, rx, guards in compiled]
inspection._engine = engine
inspection.PROXY_RULE_S = float(sys.argv[1])
serve.exit_process(serve.main(sys.argv[2:]))
"""


class Proxy:
    def __init__(self, tmp_path, rule_s, *server_args):
        launcher = tmp_path / "launch.py"
        launcher.write_text(LAUNCHER.format(root=str(ROOT), mark=MARK))
        self.state = tmp_path / "state"
        self.errors = (tmp_path / "stderr.log").open("ab")
        env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
        self.p = subprocess.Popen(
            [sys.executable, "-B", str(launcher), str(rule_s), "--state-root", str(self.state), "--",
             sys.executable, "-B", "-m", "sunglasses.proxy.echo_server", *server_args],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errors, env=env, start_new_session=True)
        self.replies = queue.Queue()
        self.seen = {}
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.replies.put(json.loads(line))

    def send(self, ident, method, params=None):
        message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if ident is not None:
            message["id"] = ident
        self.p.stdin.write((json.dumps(message) + "\n").encode())
        self.p.stdin.flush()

    def answer(self, ident, timeout=60):
        end = time.monotonic() + timeout
        while ident not in self.seen:
            message = self.replies.get(timeout=max(end - time.monotonic(), 0.01))
            if "id" in message:
                self.seen[message["id"]] = message
        return self.seen[ident]

    def call(self, ident, text):
        self.send(ident, "tools/call", {"name": "echo", "arguments": {"text": text}})

    def approve(self):
        self.send(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "t", "version": "1"}})
        self.answer(1)
        self.send(None, "notifications/initialized")
        self.send(2, "tools/list")
        assert self.answer(2)["error"]["data"]["reason_code"] == "APPROVAL_REQUIRED"
        capture, = (self.state / "captures").glob("*.json")
        server_id, snapshot, _ = capture.name.split(".")
        approvals.Store(self.state, server_id=server_id).approve(snapshot_sha256=snapshot, viewed=True)
        self.send(3, "tools/list")
        assert "result" in self.answer(3)

    def stop(self):
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGKILL)
            self.p.wait(timeout=10)
        self.errors.close()


@pytest.fixture
def proxy(tmp_path):
    running = []

    def start(rule_s=1.0, *server_args):
        running.append(Proxy(tmp_path, rule_s, *server_args))
        running[-1].approve()
        return running[-1]

    yield start
    for each in running:
        each.stop()


def _echoed(reply):
    return reply["result"]["content"][0]["text"]


@needs_timer
def test_a_call_whose_scan_does_not_finish_is_withheld_and_the_next_one_passes(proxy):
    p = proxy()
    p.call(10, "write " + MARK)
    refused = p.answer(10, timeout=30)
    assert "result" not in refused and "error" in refused
    p.call(11, "write the file")
    assert _echoed(p.answer(11)) == "write the file"


@needs_timer
def test_two_messages_at_once_one_each_way_both_get_an_answer(proxy):
    p = proxy(1.0, "--inject", "result " + MARK)     # every call's result is the text that does not finish
    p.call(20, "write the file")                     # its result is scanned by one pump thread
    p.call(21, "write " + MARK)                      # while the other one scans this request
    for ident in (20, 21):
        reply = p.answer(ident, timeout=40)
        assert "result" not in reply and "error" in reply, reply


@needs_timer
def test_ctrl_c_ends_the_proxy_while_a_scan_runs(proxy):
    p = proxy(45.0)
    p.call(30, "write " + MARK)
    time.sleep(2.0)
    assert p.p.poll() is None and 30 not in p.seen
    p.p.send_signal(signal.SIGINT)
    assert p.p.wait(timeout=20) != 0


@needs_timer
def test_a_client_that_leaves_while_a_result_is_scanned_does_not_hold_the_proxy_open(proxy):
    p = proxy(3.0, "--inject", "result " + MARK)
    p.call(40, "write the file")
    time.sleep(1.0)
    p.p.stdin.close()
    p.p.wait(timeout=30)


def test_a_scan_still_waiting_when_the_desk_closes_is_answered_as_not_finished():
    desk = inspection.ScanDesk()
    outcome = []

    def ask():
        try:
            outcome.append(desk.run(lambda: "ran"))
        except TimeoutError:
            outcome.append("not finished")

    asking = threading.Thread(target=ask)
    asking.start()
    time.sleep(0.2)
    desk.close()
    asking.join(5)
    assert not asking.is_alive() and outcome == ["not finished"]
    later = threading.Thread(target=ask)
    later.start()
    later.join(5)
    assert outcome == ["not finished", "not finished"]


def test_the_desk_gives_the_value_or_the_error_back_to_the_thread_that_asked():
    desk = inspection.ScanDesk()
    got = []

    def ask():
        got.append(desk.run(lambda: 7))
        try:
            desk.run(lambda: {}["absent"])
        except KeyError:
            got.append("KeyError")

    asking = threading.Thread(target=ask)
    asking.start()
    desk.serve(until=lambda: not asking.is_alive(), seconds=10)
    desk.close()
    assert got == [7, "KeyError"]
    assert desk.run(lambda: "on its own thread") == "on its own thread"


def test_once_the_session_is_over_the_limit_clock_jumps_after_the_grace(monkeypatch):
    monkeypatch.setattr(inspection, "CLOSING_GRACE_S", 0.2)
    over = threading.Event()
    desk = inspection.ScanDesk(over=over.is_set)
    before = desk.clock()
    over.set()
    assert desk.clock() - before < 100
    time.sleep(0.3)
    assert desk.clock() - before > 1e8
