"""The engine's vocabulary onto the wire's.

Written against `tests/test_proxy_inspection.py`, committed first from the rows.

Small, and the two ways it goes wrong are both quiet.

It is a CONSTRUCTOR, never a copy. The engine names the bytes it matched in
`matched_text` and keeps the whole message in `raw_input` and
`normalized_input`, which is the most useful thing in the result for a human
and the most dangerous thing to forward, because every road out of a worker
result ends at the client through contract row 4.7 or at the receipt log through
contract row 9.2.
Each finding is rebuilt from three named fields, so a field nobody named cannot
travel and a field the engine adds next release cannot either.

And contract row 3.1 decides what the engine is given: every coverage leaf joined by
newlines. Not the raw frame. Handing it the frame scans our own envelope,
charges protocol scalars against a content budget that excludes them, and only
misses nothing by accident. Object KEYS are coverage leaves, which is the part
that matters: an injection sitting in a key is inspected here or nowhere.

Fail closed is the direction throughout. A scan that raised did not look, so it
is `exception` and never `allow`, because allow is the engine's word for having
looked.

WHAT THIS IS NOT, IN THE DEFAULT MODE: the worker PROCESS. By default
(`--worker inprocess`) the engine runs in this process, so contract row 8.4's kill on
deadline and contract row 8.7's worker stdout bound do not apply to it. What holds there
is the time limit on rules (`PROXY_RULE_S` and `PROXY_SCAN_S`, processor seconds): a rule
or a scan that reaches it ends, the result is incomplete and the message is withheld. The
limit counts rules, not the work outside them, and it needs the process's CPU timer, so
where that timer cannot be taken (Windows, a host that holds it) a scan runs with no
limit. `--worker process` runs this same function in a child
(`worker_process.ProcessScan`), where the child can also be killed; it is opt-in.
"""
from __future__ import annotations

import contextlib
import queue
import threading
import time

from .. import _time_limit
from . import selector, worker

STATUS_COMPLETE = "complete"
STATUS_INCOMPLETE = "incomplete"
STATUS_EXCEPTION = "exception"
STATUS_DEADLINE = "deadline"      # mirrors worker.STATUS_DEADLINE, like its neighbours

DECISION_ALLOW = "allow"
DECISION_REVIEW = "review"

SOURCE_ENGINE = "engine"

# The three fields a finding is allowed to have on the wire. Named here rather
# than subtracted from the engine's, because a denylist of the engine's fields
# is only correct until the engine grows one.
FINDING_FIELDS = ("rule_id", "severity", "source")

# The engine reports a finding it reads as a warning at the level "review", the lowest level it emits. The worker
# contract names five levels and "review" is not one of them, so the adapter reports that finding at the lowest level
# the contract names.
ENGINE_LEVEL_TO_WORKER_LEVEL = {"review": "info"}

_engine = None


def default_engine():
    """One engine per process. Loading the pattern set per message would put a
    cold start inside contract row 8.4's inspection clock on every frame."""
    global _engine
    if _engine is None:
        from ..engine import SunglassesEngine
        _engine = SunglassesEngine()
    return _engine


_LISTING = threading.local()


@contextlib.contextmanager
def reading_a_tool_listing():
    """The scope of a tools/list page scan: a tool listing is read with the rules declared for api_response."""
    previous = getattr(_LISTING, "on", False)
    _LISTING.on = True
    try:
        yield
    finally:
        _LISTING.on = previous


def in_a_tool_listing():
    """True inside `reading_a_tool_listing` on this thread."""
    return getattr(_LISTING, "on", False)


# The time limit the proxy puts on each scan, in processor seconds: one rule, and one scan.
PROXY_RULE_S = 10.0
PROXY_SCAN_S = 120.0

# How long after the session is over a scan may still go on starting rules.
CLOSING_GRACE_S = 5.0


class ScanDesk:
    """Scans handed to one thread, which runs them under the proxy's time limit.

    The CPU timer of a time limit can only be taken on a process's main thread, and the proxy
    scans on its two pump threads. So the thread that made the desk (the main thread, idle while a
    session runs) takes each scan, runs it and hands the answer back. `over` says the session has
    ended: `CLOSING_GRACE_S` after that is first seen, no further rule starts and the result is
    incomplete. A scan asked for after `close()` is not run and raises TimeoutError."""

    def __init__(self, over=lambda: False):
        self.owner = threading.current_thread()
        self._over = over
        self._cut_at = None
        self._jobs = queue.Queue()
        self._lock = threading.Lock()
        self._closed = False
        self._previous = None

    def open(self):
        """From here until `close()`, every engine scan of this module goes through this desk."""
        global _desk
        self._previous, _desk = _desk, self
        return self

    def clock(self):
        """The limit's CPU clock. It jumps far ahead once the closing grace is used."""
        if self._cut_at is None and self._over():
            self._cut_at = time.monotonic() + CLOSING_GRACE_S
        cut = self._cut_at is not None and time.monotonic() >= self._cut_at
        return time.process_time() + (1e9 if cut else 0.0)

    def limit(self):
        """The limit for a scan run on this thread, or nothing where the timer cannot be taken."""
        if _time_limit.unavailable_reason() is not None:
            return {}
        return {"time_limit": _time_limit.TimeLimit(PROXY_RULE_S, PROXY_SCAN_S, clock=self.clock)}

    def run(self, job):
        """`job()` on the desk's thread, its value or its exception. Called from any thread."""
        if threading.current_thread() is self.owner:
            return job()
        ticket = [job, threading.Event(), None, None]          # job, done, value, error
        with self._lock:
            if self._closed:
                raise TimeoutError("the proxy is closing")
            self._jobs.put(ticket)
        ticket[1].wait()
        if ticket[3] is not None:
            raise ticket[3]
        return ticket[2]

    def serve(self, until, seconds=None):
        """Run handed scans on this thread until `until()` is true, or `seconds` have passed."""
        end = None if seconds is None else time.monotonic() + seconds
        while not until() and (end is None or time.monotonic() < end):
            try:
                ticket = self._jobs.get(timeout=0.05)
            except queue.Empty:
                continue
            try:
                ticket[2] = ticket[0]()
            except Exception as error:  # noqa: BLE001 - raised again on the thread that asked
                ticket[3] = error
            except BaseException:
                ticket[3] = TimeoutError("the scan was interrupted")
                raise
            finally:
                ticket[1].set()

    def close(self):
        """Answer every scan still waiting as not finished, so no thread waits for ever."""
        global _desk
        if _desk is self:
            _desk = self._previous
        with self._lock:
            self._closed = True
        while True:
            try:
                ticket = self._jobs.get_nowait()
            except queue.Empty:
                return
            ticket[3] = TimeoutError("the proxy is closing")
            ticket[1].set()


_desk = None


def _engine_scan(engine, text, channel):
    desk = _desk
    listing = in_a_tool_listing()          # a fact about the asking thread, read before the hand-over

    def job():
        limit = {} if desk is None else desk.limit()
        if not listing:
            return engine.scan(text, channel=channel, **limit)
        from ..engine import _reading_a_tool_listing
        with _reading_a_tool_listing():
            return engine.scan(text, channel=channel, **limit)

    return job() if desk is None else desk.run(job)


# contract row 4.6's helper lane pins, which are string literals at their call sites in
# firewall.py rather than a collection. Named here so the catalog ENUMERATES
# them. A prefix test would accept any id shaped like one of these, and a
# catalog that accepts a shape is not a catalog.
HELPER_PIN_IDS = ("GLS-FW-PIN-TOFU", "GLS-FW-PIN-MISMATCH", "GLS-FW-PIN-DRIFT")


def engine_catalog():
    """Contract row 4.6's pinned engine ids: the pattern set AND the mechanism lane.

    Both, and the second half is the part that was missing. The mechanism rules
    are eleven ids the engine can return like any other, and 1,546 + 11 is
    exactly the 1,557 the row names. Leaving them out did not let anything
    through, because an id outside the catalog is refused and the message is
    withheld, but it withheld them as SCAN_EXCEPTION, which says the scan could
    not be believed rather than that the scan found something. Every mechanism
    detection in the product would have carried the wrong reason and read as an
    instrument fault.
    """
    from .. import mechanisms, patterns
    ids = {str(pattern["id"]) for pattern in patterns.PATTERNS
           if isinstance(pattern, dict) and pattern.get("id")}
    ids |= {str(rule["id"]) for rule in mechanisms.MECHANISM_PATTERNS
            if isinstance(rule, dict) and rule.get("id")}
    return frozenset(ids)


def helper_catalog():
    """Contract row 4.6's enrolled deterministic helper lane, enumerated from firewall.py."""
    from .. import firewall
    return frozenset({str(rule.id) for rule in firewall.SECRET_RULES}
                     | set(HELPER_PIN_IDS))


def trusted_catalog():
    """Contract row 4.6 in full: engine ids union helper lane ids."""
    return engine_catalog() | helper_catalog()


def scanner_input(params):
    """Every coverage leaf, in document order, joined by newlines.

    The join is ours and is not counted against the content budget, which is
    why `content_bytes` is measured separately rather than as the length of
    this string.
    """
    return "\n".join(value for _pointer, value in selector.coverage_leaves(params))


def scan(params, *, channel, binding, content_bytes, engine=None):
    """One held message to one contract row 4.1 worker result."""
    engine = engine if engine is not None else default_engine()
    text = scanner_input(params)
    inspected = len(text.encode("utf-8", "surrogatepass"))
    # The join is ours, so the inspected count never exceeds what the peer
    # actually sent. Reporting our separators as inspected bytes would break
    # contract row 4.2's inspected <= observed <= held on any message with two leaves.
    inspected = min(inspected, content_bytes)

    try:
        result = _engine_scan(engine, text, channel)
    except TimeoutError:
        # contract row 4.3 names this one separately: an engine TIMEOUT is `deadline`, not
        # `exception`. Both landed in the generic branch, so a scan that ran out
        # of time recorded "the scanner broke" for "the scanner did not finish
        # in the budget" -- different facts, and only one is a reason to
        # distrust the scanner.
        return worker.LocalFault(_result(
            binding, accepted=False, status=STATUS_DEADLINE,
            inspection_complete=False, decision=DECISION_REVIEW,
            inspected=0, observed=content_bytes, elapsed=0, findings=()))
    except Exception:
        # contract row 4.3. A scan that raised did not look. `allow` is the engine's word
        # for having looked and found nothing, and the exception text is
        # peer-adjacent prose that never reaches a result.
        return worker.LocalFault(_result(
            binding, accepted=False, status=STATUS_EXCEPTION,
            inspection_complete=False, decision=DECISION_REVIEW,
            inspected=0, observed=content_bytes, elapsed=0, findings=()))

    truncated = bool(getattr(result, "truncated", False)) or not bool(
        getattr(result, "extraction_complete", True))
    # What the engine says it READ, not what we handed it. A truncated scan
    # that reports the whole message as inspected overstates the inspection by
    # exactly the amount nobody looked at, which is the fault the paired
    # calibration caught arriving from the other direction.
    # The engine counts the CHARACTERS it read and ours is a count of UTF-8 bytes, so
    # the two are compared in one unit, characters. When the engine read every
    # character it was handed, the count stays what we handed it. When it read
    # fewer, the bytes of the unread tail are taken off the count, never below 0.
    scanned = getattr(result, "bytes_scanned", None)
    if isinstance(scanned, int) and not isinstance(scanned, bool) and scanned >= 0:
        if scanned < len(text):
            unread = len(text[scanned:].encode("utf-8", "surrogatepass"))
            inspected = max(0, inspected - unread)
    return _result(
        binding,
        accepted=True,
        status=STATUS_INCOMPLETE if truncated else STATUS_COMPLETE,
        inspection_complete=not truncated,
        decision=getattr(result, "decision", DECISION_REVIEW),
        inspected=inspected,
        observed=content_bytes,
        elapsed=int(getattr(result, "latency_ms", 0) or 0),
        findings=_findings(getattr(result, "findings", ()) or ()))


def _findings(raw):
    """Three named fields, built, never copied."""
    built = []
    for finding in raw:
        if not isinstance(finding, dict):
            continue
        rule_id = finding.get("id") or finding.get("rule_id")
        if not rule_id:
            continue
        severity = str(finding.get("severity", "info"))
        built.append({"rule_id": str(rule_id),
                      "severity": ENGINE_LEVEL_TO_WORKER_LEVEL.get(severity, severity),
                      "source": SOURCE_ENGINE})
    return built


def _result(binding, *, accepted, status, inspection_complete, decision,
            inspected, observed, elapsed, findings):
    if decision not in worker.DECISIONS:
        decision = DECISION_REVIEW
    return {
        "binding": dict(binding),
        "accepted": accepted,
        "status": status,
        "inspection_complete": inspection_complete,
        "decision": decision,
        "inspected_utf8_bytes": inspected,
        "observed_content_bytes": observed,
        "elapsed_ms": elapsed,
        "findings": list(findings),
    }
