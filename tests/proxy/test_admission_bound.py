"""Contract row R6, the admission bound, as its own subject.

The contract table bounds in-flight held messages plus pending forwarded
requests (outstanding correlations), and queued bytes, at 8 and 16 MiB; the
refusal is S3 OVERLOADED per T6.R7, and held items are not dropped.
`bounds.check_admission` implements both halves, and the pump asks it, so a
ninth correlation is refused: the row is a bound rather than a table entry.

The queued-byte half of the same row is NOT here: it reads `queued_bytes`, an
attribute the write queue owns.
"""
import json
import threading
import time
import types

import pytest

from sunglasses.proxy import bounds, pump


def test_the_eighth_outstanding_request_is_still_admitted():
    """Eight is the cap, not seven. A bound that refuses AT the limit is a
    different promise from one that refuses past it, and this one counts items
    already held -- so the eighth is the last one in, not the first one out."""
    session = pump.Session()
    for request_id in range(bounds.OUTSTANDING):
        assert session.admit_request(request_id, method="ping", origin="client"), (
            f"request {request_id} was refused below the cap of {bounds.OUTSTANDING}")


def test_the_ninth_outstanding_request_is_refused():
    """T801. The ninth is the one the table forbids, and refusing the NEW item
    is T6.R7: a held message is never dropped to make room, because dropping
    one withdraws an answer somebody is already waiting for."""
    session = pump.Session()
    for request_id in range(bounds.OUTSTANDING):
        assert session.admit_request(request_id, method="ping", origin="client")
    assert not session.admit_request(bounds.OUTSTANDING, method="ping",
                                     origin="client")


def test_the_refusal_is_recorded_as_overloaded():
    """A refusal nobody can see in the receipts is a session that silently
    stops accepting work. The emit carries the reason the table names."""
    session = pump.Session()
    seen = []
    original = session._core._emit
    session._core._emit = lambda event, *a, **k: (
        seen.append((event, k.get("reason"))), original(event, *a, **k))[1]
    for request_id in range(bounds.OUTSTANDING):
        assert session.admit_request(request_id, method="ping", origin="client")
    assert not session.admit_request(99, method="ping", origin="client")
    assert ("ADMISSION_REFUSED", "OVERLOADED") in seen, seen


def test_an_upstream_request_is_not_counted_against_the_client_cap():
    """The row counts CLIENT correlations. Counting upstream's own requests
    against the same cap would let a chatty server close the client's window,
    which is the opposite of what a bound on admission is for."""
    session = pump.Session()
    for request_id in range(bounds.OUTSTANDING):
        assert session.admit_request(request_id, method="ping", origin="client")
    # The client cap is full; upstream's namespace is its own.
    assert session.admit_request(1, method="ping", origin="upstream")


def test_an_upstream_correlation_does_not_consume_the_client_cap():
    """The distinguishing control, and the reason it exists is worth writing
    down: the row above cannot separate "count client correlations" from "count
    everything", because an upstream admission skips the cap entirely either
    way. Only a session holding BOTH can tell them apart.

    One upstream request outstanding, then the client's full eight. If the
    count is of everything, the eighth client is refused by a correlation the
    client did not make -- a server that keeps one request open would
    permanently cost the client a slot.
    """
    session = pump.Session()
    assert session.admit_request(1, method="ping", origin="upstream")
    for request_id in range(bounds.OUTSTANDING):
        assert session.admit_request(request_id, method="ping", origin="client"), (
            f"client request {request_id} was refused with an upstream "
            f"correlation outstanding; the cap is counting the wrong things")
    assert not session.admit_request(bounds.OUTSTANDING, method="ping",
                                     origin="client")


# ── the bound ───────────────────────────────────────────────────────────────
#
# These rows are written from the control that exercises each way past the
# bound, not from the code under test.

def _fill(session, n=bounds.OUTSTANDING, origin="client"):
    return all(session.admit_request(i, method="ping", origin=origin)
               for i in range(n))


def test_an_item_being_answered_is_still_outstanding():
    """AR05. The window between `_pending` and retirement is not a rare race.

    A response leaves `_pending` and sits in `_settling` while the handoff to
    the client completes. Counting `_pending` alone would admit a ninth
    correlation during EVERY response -- the client is still waiting for that
    answer and its id is still ours. The control holds the handoff open with
    the existing barrier and the ninth is refused.
    """
    session = pump.Session()
    assert _fill(session)
    entered, release = threading.Event(), threading.Event()
    original = session._settle_outside_lock

    def held(identity):
        entered.set()
        release.wait(5)
        return original(identity)

    session._settle_outside_lock = held
    worker = threading.Thread(
        target=lambda: session.deliver_response(origin="upstream", request_id=0))
    worker.start()
    try:
        assert entered.wait(3), "the handoff barrier never opened"
        assert not session.admit_request(bounds.OUTSTANDING, method="ping",
                                         origin="client"), (
            "a ninth correlation was admitted while the eighth was mid-handoff")
        assert len(session._pending) + len(session._settling) == bounds.OUTSTANDING
    finally:
        release.set()
        worker.join(5)


def test_two_admissions_at_the_boundary_cannot_both_win(monkeypatch):
    """AR06. The check and the insert are one step, or the cap is advisory.

    Reading the occupancy outside the lock lets two admissions both read seven
    and both insert, giving nine pending against a cap of eight -- no fault
    injection, just two threads.

    TWO NOTES ON THE CONTROL.

    Holding both threads INSIDE `check_admission` on a barrier is only reachable
    while the check sits outside the lock, so against the fix the barrier does
    not fill and the probe dies with BrokenBarrierError -- the instrument
    breaking, not the property failing.

    Racing four bare threads is the opposite failure: it PASSES against the
    broken code, because the unlocked window is a few bytecodes wide and the
    GIL closes it nearly every time. A control that cannot fail against the
    defect it names is not evidence.

    So the window is widened rather than synchronised: `check_admission` sleeps
    after it answers. Outside a lock that sleep lets the second thread read the
    same occupancy and both insert; inside one it makes the second thread wait,
    which is the whole difference being asserted.
    """
    slow = bounds.check_admission

    def measured(**kwargs):
        answer = slow(**kwargs)
        time.sleep(0.02)
        return answer

    monkeypatch.setattr(bounds, "check_admission", measured)
    session = pump.Session()
    assert _fill(session, bounds.OUTSTANDING - 1)
    answers = []
    start = threading.Barrier(4)

    def race(request_id):
        start.wait(5)
        answers.append(session.admit_request(request_id, method="ping",
                                             origin="client"))

    threads = [threading.Thread(target=race, args=(i,)) for i in range(100, 104)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
    assert len(answers) == 4, answers
    assert sum(answers) == 1, (
        f"{sum(answers)} admissions won ONE free slot; the check and the insert "
        f"are not one step")
    assert len(session._pending) == bounds.OUTSTANDING, len(session._pending)


def test_a_refused_item_gets_a_terminal_settlement_not_just_a_false():
    """AR07. A boolean is not a receipt.

    The refusal emits ADMISSION_REFUSED and returns False, and a terminal
    settlement says the item has ENDED. T6.R7 names the refusal S3
    `OVERLOADED`; a terminal settlement carrying exactly that is what makes the
    refusal gradeable against the row, and what stops the caller inventing a
    reason.
    """
    session = pump.Session()
    assert _fill(session)
    assert not session.admit_request(99, method="ping", origin="client")
    terminal = [event for event in session._core.events
                if event["kind"] == "SETTLED" and event.get("rule") == "S3"
                and event.get("reason_code") == "OVERLOADED"]
    assert len(terminal) == 1, [e["kind"] for e in session._core.events]


def test_the_refusal_names_its_own_cause_to_the_caller():
    """AR07, the half that reaches the user.

    `route.py` answers a bound breach with its cause, not UNINSPECTED_METHOD,
    so a well-behaved client is not told its method could not be inspected. The
    session says why.

    It says it TO THE CALLER, into a place that caller owns: a table keyed by
    the id is shared by every attempt that ever uses it.
    """
    session = pump.Session()
    assert _fill(session)
    mine = []
    assert not session.admit_request(99, method="ping", origin="client",
                                     on_refusal=mine.append)
    assert len(mine) == 1 and mine[0].cause.reason == "OVERLOADED"
    assert mine[0].cause.rule == "S3"
    # An admission that SUCCEEDS tells its caller nothing, because there is
    # nothing to tell -- not "nothing left over from someone else".
    theirs = []
    session.deliver_response(origin="upstream", request_id=0)
    assert session.admit_request(77, method="ping", origin="client",
                                 on_refusal=theirs.append)
    assert theirs == []


def test_a_duplicate_id_at_capacity_is_malformed_not_overloaded():
    """DP01. Malformed before resource.

    At capacity, a duplicate id is not refused as OVERLOADED: the client broke
    T6.R6, and telling it the server is busy leaves both ends disagreeing about
    what that id names. Protocol validation decides first; only a well-formed
    request can be too many.
    """
    session = pump.Session()
    assert _fill(session)
    assert not session.admit_request(0, method="ping", origin="client")
    assert session._closed is not None, "a duplicate id at capacity did not close"
    assert session._closed[0] == "MALFORMED_CLIENT", session._closed


def test_the_upstream_origin_has_a_bound_of_its_own():
    """AR04, by refinement.

    The row names outstanding correlations with no origin qualifier. Read
    literally -- one shared count of eight -- an upstream request permanently
    costs the client a slot, which is what the two rows above this block
    refuse. Left unbounded, a server could open correlations for ever. Each
    origin is bounded separately at the same figure, so neither can spend the
    other's window and neither is free. The contract copy carries this as the
    contract row R6 origin scope note.
    """
    session = pump.Session()
    assert _fill(session, bounds.OUTSTANDING, origin="upstream")
    assert not session.admit_request(bounds.OUTSTANDING, method="ping",
                                     origin="upstream"), (
        "the ninth UPSTREAM correlation was admitted; that origin is unbounded")
    # And the client's window is untouched by all eight of them.
    assert _fill(session, bounds.OUTSTANDING, origin="client")


def test_the_client_is_told_overloaded_and_not_uninspected_method():
    """AR07's client half, and the one change here a user can see.

    `route.py` answered EVERY non-closing refusal with UNINSPECTED_METHOD. So a
    client that did nothing wrong, and whose method is perfectly inspectable,
    was told its method could not be inspected -- a receipt that cannot be
    graded against the row that actually fired, and advice nobody can act on.
    The row it breached says S3 `OVERLOADED`, and that is what has to arrive.

    This drives the real `Route` rather than the pump alone, because the
    defect was in the translation between them: the pump knew the reason all
    along and the route layer was not asking.
    """
    from sunglasses.proxy.route import Route

    written = []
    session = pump.Session(strict=False)
    route = Route(session=session, log=None, upstream_write=lambda raw: None,
                  client_write=written.append,
                  scan=lambda params, **kw: pytest.fail(
                      "a refused request reached the scanner"),
                  catalog=frozenset(),
                  approvals=types.SimpleNamespace(may_call=lambda *a: None, may_proceed=lambda *a: None))
    route._record = lambda event, **kw: True
    assert _fill(session)

    frame = {"jsonrpc": "2.0", "id": 99, "method": "tools/call",
             "params": {"name": "echo", "arguments": {"text": "ordinary"}}}
    route.client_frame((json.dumps(frame) + "\n").encode())

    assert written, "the client was told nothing at all"
    answered = [json.loads(raw) for raw in written]
    reasons = [body.get("error", {}).get("data", {}).get("reason_code")
               or body.get("result", {}).get("reason_code")
               for body in answered]
    assert "OVERLOADED" in reasons, answered
    assert "UNINSPECTED_METHOD" not in reasons, (
        "the bound breach still reaches the client as an inspection refusal")


# ── the state of one attempt is not stored against the identity ─────────────
#
# State that belongs to ONE ATTEMPT and is stored against the identity can be
# read by a later attempt or overwritten by a paused older one. These rows
# drive the real Route.

def test_a_second_refusal_reports_its_own_reason_not_the_previous_one():
    """XE02. The refusal a caller is holding is the one it gets told about.

    An id refused OVERLOADED, then refused again by T2.R16 for an unknown
    method, answers the client with the second cause: the route asks why and is
    told why THIS attempt failed, not the previous one.
    """
    session = pump.Session()
    assert _fill(session)
    first = []
    assert not session.admit_request(99, method="ping", origin="client",
                                     on_refusal=first.append)
    assert first[0].cause.reason == "OVERLOADED"
    # Same id, a different refusal, decided before the bound is ever consulted.
    second = []
    assert not session.admit_request(99, method="extension/unknown",
                                     origin="client", on_refusal=second.append)
    assert second[0].cause.reason == "UNINSPECTED_METHOD", (
        f"the second attempt was reported as {second[0].cause.reason}, which is why "
        f"the first one failed")
    # The FIRST attempt's answer is untouched by the second. With a shared table
    # the first caller would read the later caller's reason (XE03_OVERLAP), and
    # it can only be caught by holding both answers at once -- which is what
    # these two lists do.
    assert first[0].cause.reason == "OVERLOADED", (
        f"the first attempt's cause became {first[0].cause.reason} when a second "
        f"attempt on the same id was refused")


def test_a_paused_refusal_cannot_rename_a_later_admission():
    """XR03. A generation, once handed out, is not taken back.

    Reserving the refused attempt's generation in a SECOND critical section
    inside `_refuse_overloaded`, after the section that took the decision has
    been released, leaves a gap: pause a refusal between the two, let an
    ordinary admission of the same id complete in the gap, and the refusal's
    bump renames the live item's key -- the core still owes an entry the pump no
    longer has, and the reader raises.

    Driven through two real `Route.client_frame` calls, and here at the pump,
    which is the layer that owns the generation.
    """
    session = pump.Session()
    assert _fill(session)
    entered, release = threading.Event(), threading.Event()
    original = session._refuse_overloaded

    def held(*args):
        entered.set()
        release.wait(5)
        return original(*args)

    session._refuse_overloaded = held
    failures = []

    def refuse():
        try:
            session.admit_request(99, method="ping", origin="client")
        except Exception as error:            # noqa: BLE001 - the point of the row
            failures.append(type(error).__name__)

    worker = threading.Thread(target=refuse)
    worker.start()
    try:
        assert entered.wait(3), "the refusal never reached its report"
        # One slot frees, and the SAME id is admitted for real while the
        # earlier attempt is still parked mid-report.
        session.deliver_response(origin="upstream", request_id=0)
        assert session.admit_request(99, method="ping", origin="client")
        live = session._core_key(pump.key("client", 99))
    finally:
        release.set()
        worker.join(5)
    assert not failures, failures

    # THE DISCRIMINATOR, and the first draft of this row missed it. Counting
    # pending against owed passes on the broken head, because the damage is not
    # a missing entry -- it is that the identity's generation moved UNDER a live
    # item. On 184188f the live admission holds key (..., 1) while the counter
    # reads 2, so every later lookup for this id computes a key the core does
    # not own, and the orphan only surfaces when the reader tries to settle it.
    # A row that waits for the symptom would have passed on the defect.
    recomputed = session._core_key(pump.key("client", 99))
    assert recomputed == live, (
        f"the live item was admitted as {live} and is now looked up as "
        f"{recomputed}; the earlier attempt moved its generation")
    assert recomputed in session._core.owed(), "the live item is not owed"
    assert len(session._pending) == len(session._core.owed())

    # And it can still be answered, which is what ownership is FOR.
    session.deliver_response(origin="upstream", request_id=99)
    assert session._core.settled_as(live) is not None, (
        "the live item could not be settled after the earlier attempt resumed")


def test_the_refusal_receipt_carries_no_prose():
    """Event detail is a closed vocabulary.

    The emit does not carry `detail="8 correlations already outstanding"` into
    the event stream. `Cause.as_receipt` excludes `detail` BY NAME and says why
    -- the frame receipt leaked peer material through exactly that field twice
    -- and an emit that adds it back defeats the allowlist from the other side.
    WHICH BOUND broke is a closed vocabulary and is what a reader needs.
    """
    session = pump.Session()
    assert _fill(session)
    assert not session.admit_request(99, method="ping", origin="client")
    refused = [e for e in session.events if e["kind"] == "ADMISSION_REFUSED"]
    assert len(refused) == 1, [e["kind"] for e in session.events]
    assert "detail" not in refused[0], refused[0]
    assert refused[0]["bound"] in ("outstanding", "queued"), refused[0]
    assert refused[0]["origin"] == "client", refused[0]


def test_an_earlier_refusal_cannot_retire_a_later_live_request(tmp_path):
    """XR03_OWNER. A refused attempt touches nothing of the live one.

    Two attempts on id 99: the first is refused at the cap and parked
    mid-report, a slot frees, the second is ADMITTED and forwarded upstream.
    When the first resumes it must touch nothing of the second's.

    The ROUTE side is keyed by more than the id alone: a refused attempt's
    `_withhold` that called `settle_from(CLIENT, 99, ...)` would retire the live
    request as UNINSPECTED_METHOD, leaving the live item neither owed nor
    answerable. Here the live item stays owed and answerable.

    A predicate of "no orphan AND a terminal exists" is not used for this:
    settling the live item early satisfies both, so that predicate can only be
    met by the defect this row names.
    """
    from sunglasses.proxy import receipts
    from sunglasses.proxy.route import Route

    written = []
    session = pump.Session()
    route = Route(session=session, log=receipts.Log(tmp_path, run_id="r4",
                                                    header={}),
                  upstream_write=lambda raw: None,
                  client_write=written.append, scan=None, catalog=frozenset())
    assert _fill(session)

    entered, release = threading.Event(), threading.Event()
    original = session._refuse_overloaded

    def held(*args):
        entered.set()
        release.wait(5)
        return original(*args)

    session._refuse_overloaded = held
    failures = []

    def refuse():
        try:
            route.client_frame(json.dumps(
                {"jsonrpc": "2.0", "id": 99, "method": "initialize"}).encode() + b"\n")
        except Exception as error:            # noqa: BLE001
            failures.append(type(error).__name__)

    worker = threading.Thread(target=refuse)
    worker.start()
    try:
        assert entered.wait(3), "the refusal never reached its report"
        session.deliver_response(origin="upstream", request_id=0)
        route.client_frame(json.dumps(
            {"jsonrpc": "2.0", "id": 99, "method": "initialize"}).encode() + b"\n")
        live = session._core_key(pump.key("client", 99))
    finally:
        release.set()
        worker.join(5)

    assert not failures, failures
    assert live in session._core.owed(), (
        "the earlier refusal retired the later live request")
    assert pump.key("client", 99) in session._pending
    assert session._core.settled_as(live) is None, (
        "the live request was given a terminal before its answer arrived")
    # And it can still be answered exactly once, which is the whole point of
    # keeping it: the client asked, and an answer is owed.
    assert session.deliver_response(origin="upstream", request_id=99) is not None


# ── the attempt token, end to end ───────────────────────────────────────────

def test_every_refusal_reserves_a_generation(tmp_path):
    """R4_UNKNOWN_TOKEN. The reservation is made for the unknown-method refusal
    as well as for the bound refusal, so that refusal reaches the route with an
    attempt identity."""
    session = pump.Session()
    identity = pump.key("client", 99)
    seen = []
    for _ in range(2):
        before = session._generation.get(identity, 0)
        assert not session.admit_request(99, method="extension/unknown",
                                         origin="client",
                                         on_refusal=seen.append)
        assert session._generation.get(identity, 0) > before, (
            "the unknown-method refusal reserved no generation")
    assert [a.token for a in seen] == [identity + (1,), identity + (2,)], seen
    assert {a.cause.reason for a in seen} == {"UNINSPECTED_METHOD"}


def test_an_older_withheld_attempt_cannot_settle_a_newer_generations_debt(tmp_path):
    """The reachable form of R4_WITHHOLD_OWNER.

    A response to a request that was withheld and never forwarded is refused, so
    the setup is: an older attempt withheld with its writer paused before the
    trailing settlement, a NEW attempt admitted and forwarded on the same id,
    then the older writer resumes.

    Two things matter, and both are the same mistake at different levels.
    `settle_from` uses the generation of the attempt, not the CURRENT
    generation, so the older settlement does not pop the newer entry. And the
    attempt is not parked on `self`, so a second `client_frame` does not
    overwrite it and the older call, resuming, does not claim the NEWER
    attempt's item. The token is a LOCAL that travels as a parameter, which is
    what "end to end" means.
    """
    from sunglasses.proxy import receipts
    from sunglasses.proxy.route import Route

    entered, release = threading.Event(), threading.Event()
    written, forwarded, failures = [], [], []

    def client_write(raw):
        if threading.current_thread().name == "older":
            entered.set()
            release.wait(5)
        written.append(raw)

    session = pump.Session()
    route = Route(session=session,
                  log=receipts.Log(tmp_path, run_id="r5", header={}),
                  upstream_write=forwarded.append, client_write=client_write,
                  catalog=frozenset(),
                  approvals=types.SimpleNamespace(
                      may_call=lambda *a: "APPROVAL_REQUIRED",
                      invalidate=lambda: None))

    def older():
        try:
            route.client_frame(json.dumps(
                {"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                 "params": {"name": "review"}}).encode() + b"\n")
        except Exception as error:            # noqa: BLE001
            failures.append(type(error).__name__)

    worker = threading.Thread(target=older, name="older")
    worker.start()
    try:
        assert entered.wait(3), "the older attempt never reached its write"
        older_token = session._core_key(pump.key("client", 99))
        route.client_frame(json.dumps(
            {"jsonrpc": "2.0", "id": 99, "method": "initialize"}).encode() + b"\n")
        live = session._core_key(pump.key("client", 99))
    finally:
        release.set()
        worker.join(5)

    assert not failures, failures
    assert older_token != live, "the newer attempt reserved no generation"
    assert live in session._core.owed(), "the newer attempt lost its debt"
    assert pump.key("client", 99) in session._pending
    assert session._core.settled_as(live) is None, (
        "the older attempt settled the newer generation's item")
    assert session._core.settled_as(older_token) is not None, (
        "the older attempt's own debt was left owed for the session")


def test_a_response_to_a_request_that_was_never_forwarded_is_refused(tmp_path):
    """A withheld request never reaches upstream, so a response carrying its id
    is unsolicited by construction.

    THE WINDOW IS THE ROW. The item leaves `_pending` at the claim for the local
    answer, before the frame is written, and not at the withhold's TRAILING
    settlement; a response arriving between the two is refused for a request
    upstream never saw. Outside the window the response is refused anyway, so a
    row that does not pause the writer passes without testing this. This one
    pauses it.
    """
    from sunglasses.proxy import receipts
    from sunglasses.proxy.route import Route

    entered, release = threading.Event(), threading.Event()
    written, accepted = [], []

    def client_write(raw):
        entered.set()
        release.wait(5)
        written.append(raw)

    session = pump.Session()
    route = Route(session=session,
                  log=receipts.Log(tmp_path, run_id="r5b", header={}),
                  upstream_write=lambda raw: None, client_write=client_write,
                  catalog=frozenset(),
                  approvals=types.SimpleNamespace(
                      may_call=lambda *a: "APPROVAL_REQUIRED",
                      invalidate=lambda: None))
    worker = threading.Thread(target=lambda: route.client_frame(json.dumps(
        {"jsonrpc": "2.0", "id": 99, "method": "tools/call",
         "params": {"name": "review"}}).encode() + b"\n"))
    worker.start()
    try:
        assert entered.wait(3), "the withheld answer never reached the writer"
        accepted.append(session.deliver_response(
            origin="upstream", request_id=99,
            frame={"jsonrpc": "2.0", "id": 99, "result": {"content": []}}))
    finally:
        release.set()
        worker.join(5)

    assert accepted == [None], (
        "a response was accepted for a request that was withheld and never "
        "forwarded, in the window between the answer and its settlement")


def test_settle_from_settles_the_generation_it_was_given_or_refuses():
    """R-179-R5, the last two instances of the class.

    `settle_from` recomputed `_core_key(identity)` after popping, which is the
    current generation by definition. A caller holding an attempt passes its
    token and settles exactly that; a stale token is a typed refusal, because
    the item that caller is talking about is gone and settling something else
    in its place is the whole defect.
    """
    session = pump.Session()
    identity = pump.key("client", 7)
    assert session.admit_request(7, method="ping", origin="client")
    stale = session._core_key(identity)
    # The first attempt is answered and a SECOND is admitted on the same id.
    assert session.settle_from("client", 7, "UNINSPECTED_METHOD", "S1",
                               token=stale) is not None
    assert session.admit_request(7, method="ping", origin="client")
    live = session._core_key(identity)
    assert live != stale

    refused = session.settle_from("client", 7, "UNINSPECTED_METHOD", "S1",
                                  token=stale)
    assert refused is None, "a stale token settled something"
    assert live in session._core.owed(), (
        "the stale settlement took the live generation's debt")
    assert identity in session._pending


def test_a_cancellation_settles_the_generation_it_observed():
    """The same class in the cancellation path, driven through the window.

    `cancel` settled `_core_key(identity)` at the END of the call -- current by
    definition -- so a generation admitted between the pop and the settle is
    the one that gets cancelled. `_remember_tombstone` runs in exactly that gap,
    which makes it the seam to drive: admit a NEW attempt there and the old
    head cancels the newcomer.

    The first draft of this row asserted only that the observed token was
    settled, with no interleaving, and it passed on the defect -- the fourth
    control this week that was green on the thing it was written to catch.
    """
    session = pump.Session()
    identity = pump.key("client", 7)
    assert session.admit_request(7, method="ping", origin="client")
    observed = session._core_key(identity)

    original = session._remember_tombstone

    def admit_a_newcomer(ident):
        session._remember_tombstone = original       # once
        assert session.admit_request(7, method="ping", origin="client")
        return original(ident)

    session._remember_tombstone = admit_a_newcomer
    session.cancel(7, origin="client")

    live = session._core_key(identity)
    assert live != observed, "the newcomer reserved no generation"
    assert session._core.settled_as(observed) is not None, (
        "the cancellation did not settle the item it observed")
    assert session._core.settled_as(live) is None, (
        "the cancellation settled a generation admitted after it")
    assert live in session._core.owed()


# ── what a refusal is allowed to touch ──────────────────────────────────────

def _route_for(session, tmp_path, *, client_write=None, upstream_write=None):
    """The real Route over a real log, with approvals that hold.

    These rows drive ordinary frames through this rather than calling the pump
    directly: they are reachable only through the route, and a row that pokes
    the pump would measure a composition no client can actually produce.
    """
    from sunglasses.proxy import receipts
    from sunglasses.proxy.route import Route

    return Route(session=session,
                 log=receipts.Log(tmp_path, run_id="r6", header={}),
                 upstream_write=upstream_write or (lambda raw: None),
                 client_write=client_write or (lambda raw: None),
                 catalog=frozenset(),
                 approvals=types.SimpleNamespace(
                     may_call=lambda *a: "APPROVAL_REQUIRED",
                     invalidate=lambda: None))


def _request(request_id, method):
    return json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method,
                       "params": {"name": "review"}}).encode() + b"\n"


def test_a_refusal_never_renames_a_live_request(tmp_path):
    """R5_UNKNOWN_LIVE. The refusal path reserved a generation FIRST.

    An unknown method was refused before any of the three protocol tests ran,
    and refusing reserves -- which bumps the very counter that identifies the
    live correlation already standing under that id. So an unknown method sent
    on a pending id renamed the pending request's core key: the core went on
    owing the old one, `_core_key` returned the new one, and the real answer
    when it arrived settled a generation nobody owned while the original debt
    stayed owed with no pending entry to find it by. Pending 0, owed 1, no
    exception anywhere.

    Ownership is decided before anything is reserved now, so the duplicate is
    what it has always been -- a protocol fault -- and the refusal can only
    ever reserve on an id that owns nothing.
    """
    session = pump.Session()
    forwarded = []
    route = _route_for(session, tmp_path, upstream_write=forwarded.append)
    route.client_frame(_request(99, "initialize"))
    live = session._core_key(pump.key("client", 99))
    assert live in session._core.owed(), "the initialize was never really forwarded"

    route.client_frame(_request(99, "extension/unknown"))

    assert session._core_key(pump.key("client", 99)) == live, (
        "the refusal moved the generation that names the live request")
    assert session.closed_with() is not None, (
        "reusing a pending id is a protocol fault whatever method it carries")
    assert not session._core.owed(), (
        f"the live debt was orphaned: {session._core.owed()}")


def test_a_paused_owner_keeps_the_claim_on_its_own_item(tmp_path):
    """R5_UNKNOWN_WITHHOLD. The same generation move, from the other side.

    An admitted request is paused at its withhold, an unknown method arrives on
    the same id, and the older caller resumes to find its claim REFUSED --
    because the generation it owns is no longer the current one. Its core debt
    was settled and its pending entry was left behind: pending with no owed
    owner, the exact mirror of the row above. The route ignored the failed
    claim and carried on.
    """
    session = pump.Session()
    entered, release, failures = threading.Event(), threading.Event(), []
    original = pump.Session.claim_for_local_answer

    def paused(self, token):
        if threading.current_thread().name == "older":
            entered.set()
            assert release.wait(5)
        return original(self, token)

    session.claim_for_local_answer = types.MethodType(paused, session)
    route = _route_for(session, tmp_path)

    def older():
        try:
            route.client_frame(_request(99, "tools/call"))
        except Exception as error:            # noqa: BLE001
            failures.append(type(error).__name__)

    worker = threading.Thread(target=older, name="older")
    worker.start()
    try:
        assert entered.wait(3), "the older attempt never reached its claim"
        route.client_frame(_request(99, "extension/unknown"))
    finally:
        release.set()
        worker.join(5)

    assert not failures, failures
    assert not session._pending, f"a pending entry was stranded: {session._pending}"
    assert not session._core.owed(), f"a debt was stranded: {session._core.owed()}"


def test_a_locally_claimed_answer_still_counts_against_the_bound(tmp_path):
    """R5_LOCAL_CAP. The bound counts attempts claimed for a local answer.

    Claiming an attempt for a local answer takes it out of `_pending` before
    the frame is written, which is what makes a later upstream response
    unsolicited. It stays in the count: eight refused attempts parked at their
    writers count as eight, and a ninth request is refused rather than admitted
    with nine debts owed. Contract row R6 names in-flight held messages
    explicitly.
    """
    entered, release, failures = threading.Condition(), threading.Event(), []
    arrived = [0]

    def client_write(raw):
        with entered:
            arrived[0] += 1
            entered.notify_all()
        assert release.wait(5)

    session = pump.Session()
    route = _route_for(session, tmp_path, client_write=client_write)

    def offer(request_id):
        try:
            route.client_frame(_request(request_id, "tools/call"))
        except Exception as error:            # noqa: BLE001
            failures.append(type(error).__name__)

    workers = [threading.Thread(target=offer, args=(i,))
               for i in range(bounds.OUTSTANDING)]
    for worker in workers:
        worker.start()
    try:
        with entered:
            ready = entered.wait_for(lambda: arrived[0] == bounds.OUTSTANDING, 3)
        assert ready, f"only {arrived[0]} attempts reached their writer"
        admitted = session.admit_request(99, method="ping", origin="client")
        owed_at_cap = len(session._core.owed())
    finally:
        release.set()
        for worker in workers:
            worker.join(5)

    assert not failures, failures
    assert owed_at_cap == bounds.OUTSTANDING, owed_at_cap
    assert not admitted, (
        "a ninth correlation was admitted while eight answers were mid-write")


def test_a_claimed_answer_does_not_make_upstream_solicited(tmp_path):
    """The other half of the row above, and the reason `_claimed` is its own
    table rather than a second home in `_settling`.

    Counting the item again must not undo what claiming it was FOR: the
    request was never forwarded, so a response carrying its id is unsolicited
    by construction and stays that way while the local answer is being written.
    """
    session = pump.Session()
    route = _route_for(session, tmp_path)
    attempts = []
    session.admit_request(5, method="tools/call", origin="client",
                          on_attempt=attempts.append)
    assert session.claim_for_local_answer(attempts[0].token)
    with session._settlement:
        counted = session._outstanding_locked("client")
    assert counted == 1, "the claim stopped counting"
    assert not session.expects(5, origin="client"), (
        "a claimed item still reads as one upstream may answer")


def test_a_teardown_racing_the_settlement_never_raises_at_a_client(tmp_path):
    """R5_WITHHOLD_CLOSE, in its reachable form.

    An already-settled guard that takes the core's lock twice (`settled_as`,
    then `settle`) lets a legitimate `_close` land between them, so the
    teardown settles the token and the settle that follows raises `Settled` out
    of `Route.client_frame` -- an exception reaching a client where a receipt
    belongs. ADJACENT LINES ARE NOT ATOMICITY. Decision and action are one call
    under the core's lock, so this drives the race on the seam that does the
    settling.
    """
    session = pump.Session()
    entered, release, failures = threading.Event(), threading.Event(), []

    # BOTH SEAMS ARE ARMED AND THE FIRST ONE TO FIRE WINS, because the row
    # has to pause wherever the implementation ACTUALLY decides, not wherever
    # this file guesses it does.
    #
    # Where the decision and the action are two calls, the window is AFTER
    # `settled_as` has answered "not settled" and before `settle` acts on that
    # answer, so that seam pauses on the way out. Where they are one call under
    # the core's lock there is no between, so the closest reachable drive is a
    # teardown completing immediately BEFORE the call, and that seam pauses on
    # the way in.
    #
    # Wrapping `settle_or_report` alone is an AttributeError where it does not
    # exist, a red that says only "this method is absent". Choosing the seam by
    # what the core offers makes a mutant that leaves `settle_or_report` defined
    # and stops calling it fail on "the settlement was never reached", a kill
    # scored from a barrier that did not fill rather than from behaviour.
    fired = []

    def arm(name, before):
        original = getattr(session._core, name, None)
        if original is None:
            return

        def paused(*args, **kwargs):
            mine = (threading.current_thread().name == "older"
                    and not fired)
            if mine and before:
                fired.append(name)
                entered.set()
                assert release.wait(5)
            value = original(*args, **kwargs)
            if mine and not before:
                fired.append(name)
                entered.set()
                assert release.wait(5)
            return value

        setattr(session._core, name, paused)

    arm("settle_or_report", before=True)
    arm("settled_as", before=False)
    route = _route_for(session, tmp_path)

    def older():
        try:
            route.client_frame(_request(99, "tools/call"))
        except Exception as error:            # noqa: BLE001
            failures.append(type(error).__name__)

    worker = threading.Thread(target=older, name="older")
    worker.start()
    try:
        assert entered.wait(3), "the settlement was never reached"
        session._close("MALFORMED_CLIENT", "a legitimate teardown")
    finally:
        release.set()
        worker.join(5)

    assert not failures, f"an exception reached the client: {failures}"
    assert not session._core.owed(), session._core.owed()


def test_the_settled_guard_is_one_call_and_not_two():
    """The shape, pinned, because the timing row above can only catch it when
    the timing repeats. `settle_attempt` must not ask the core a question and
    then act on the answer in a second call."""
    import ast
    import inspect
    import textwrap

    tree = ast.parse(textwrap.dedent(
        inspect.getsource(pump.Session.settle_attempt)))
    called = {ast.unparse(node.func) for node in ast.walk(tree)
              if isinstance(node, ast.Call)}
    assert "self._core.settled_as" not in called, (
        "the guard is a check followed by a separate action again")
    assert "self._core.settle_or_report" in called, called


def test_a_stale_token_cancels_nothing(tmp_path):
    """R5_STALE_CANCEL. The optional token is new API and was never validated.

    `cancel` popped the pending entry and tombstoned the id BEFORE looking at
    the token it was handed, so a cancellation carrying the token of an attempt
    that had already been answered retired the LIVE request admitted on that id
    afterwards -- and tombstoned the id for the rest of the session. The newer
    request kept its debt and lost its correlation.
    """
    session = pump.Session()
    session.admit_request(7, method="ping", origin="client")
    stale = session._core_key(pump.key("client", 7))
    session.deliver_response(origin="upstream", request_id=7)
    session.admit_request(7, method="ping", origin="client")
    live = session._core_key(pump.key("client", 7))
    assert stale != live

    session.cancel(7, origin="client", token=stale)

    assert live in session._core.owed(), "the live request lost its debt"
    assert pump.key("client", 7) in session._pending, (
        "the live request lost its pending correlation")
    assert pump.key("client", 7) not in session._tombstones, (
        "a stale cancellation tombstoned an id it does not own")


def test_an_attempt_cannot_be_edited_after_it_is_issued():
    """R5_IMMUTABLE_ATTEMPT. The attempt carrier is immutable, not only the
    tuple the property returns.

    `attempt.generation += 1` would change the token every later reader is
    handed -- an id-only key with extra steps.
    """
    session = pump.Session()
    issued = []
    session.admit_request(99, method="extension/unknown", origin="client",
                          on_refusal=issued.append)
    attempt = issued[0]
    before = attempt.token
    with pytest.raises(AttributeError):
        attempt.generation += 1
    assert attempt.token == before


def test_a_withhold_with_no_attempt_refuses_instead_of_settling_twice(tmp_path):
    """R5_NOATTEMPT_REFUSAL. The comment promised a refusal; the code wrote
    two successful settlements.

    The no-attempt branch recorded SETTLED and then fell through to a second
    unconditional SETTLED below it: two terminal receipts for an item that was
    never settled at all, on the one path whose whole point is that nobody owns
    the thing being answered.
    """
    session = pump.Session()
    route = _route_for(session, tmp_path)
    events = []
    route._record = lambda event, **fields: events.append(event) or True

    route._withhold(99, "UNINSPECTED_METHOD", "S1")

    assert events.count("SETTLED") == 0, events
    assert events.count("SETTLEMENT_REFUSED") == 1, events


def test_a_close_while_an_answer_is_claimed_still_pays_that_debt(tmp_path):
    """The third table has to be drained, or counting it creates the hole.

    `_close` retains what is owed by walking `_pending` and `_settling`. An
    attempt claimed for a local answer is in neither, so adding the table
    without adding it here would be RC13's "in neither table" window with a new
    name: a client blocked on a request the teardown never records a debt for,
    and never answers. Measured rather than assumed, because the fix for the
    bound and the hole in the close are one line apart.
    """
    session = pump.Session()
    attempts = []
    session.admit_request(5, method="tools/call", origin="client",
                          on_attempt=attempts.append)
    assert session.claim_for_local_answer(attempts[0].token)

    session._close("MALFORMED_UPSTREAM", "a teardown mid-answer")

    assert not session._core.owed(), (
        f"the claimed attempt's debt was never recorded: {session._core.owed()}")
    owed_ids = [identity for identity, _, _ in session._owed_refusals]
    assert pump.key("client", 5) in owed_ids, (
        "the close retained no refusal for the item being answered")


# ── a record is keyed on what it retires ────────────────────────────────────

def _claim_two_generations(session, request_id=7):
    """Two live locally-claimed generations of ONE id, the reviewed way.

    Same-id reuse is behaviour this lane deliberately keeps: a completed id may
    be used again. Claiming removes the pending entry, so the next admission of
    that id is legitimate while the first answer is still being written.
    """
    tokens = []
    for _ in range(2):
        issued = []
        assert session.admit_request(request_id, method="tools/call",
                                     origin="client",
                                     on_attempt=issued.append)
        tokens.append(issued[0].token)
        assert session.claim_for_local_answer(tokens[-1])
    assert tokens[0] != tokens[1], "the second admission reserved no generation"
    return tokens


def test_two_claimed_generations_of_one_id_each_hold_a_slot(tmp_path):
    """R6_CLAIM_SAME_ID_CAP. I keyed the new table by IDENTITY.

    That is the id-only key this PR has spent six rounds removing, and I
    introduced it in the fix for the bound itself. `_claimed[identity] = token`
    keeps only the newest claim, so nine owed generations of one id counted as
    ONE and a tenth request was admitted. The distinct-id row stayed green
    because distinct ids cannot collide in that dictionary -- a control that
    cannot reach the defect.
    """
    session = pump.Session()
    tokens = _claim_two_generations(session)

    with session._settlement:
        counted = session._outstanding_locked("client")
    assert counted == 2, f"two live claims counted as {counted}"
    assert len(session._core.owed()) == 2, session._core.owed()


def test_finishing_the_newer_claim_leaves_the_older_counted(tmp_path):
    """R6_CLAIM_NEWEST_FINISHES_FIRST. Completion order is not ownership.

    Settling the newer generation popped the single identity-keyed entry, so
    the older claim -- still owed, still being written -- stopped consuming a
    slot. A claim that is still held keeps its own slot whatever else finishes.
    """
    session = pump.Session()
    older, newer = _claim_two_generations(session)

    session.settle_attempt(newer, "UNINSPECTED_METHOD", "S1")

    with session._settlement:
        counted = session._outstanding_locked("client")
    assert counted == 1, f"the older claim stopped counting: {counted}"
    assert older[:-1] in [t[:-1] for t in session._claimed] or \
        older in session._claimed, session._claimed


def test_a_close_retains_one_obligation_for_every_claim(tmp_path):
    """R6_CLOSE_MULTI_CLAIM. The teardown recomputed the LATEST key.

    `_core_key(identity)` answers for the newest generation, so two claimed
    generations of one id were read under one key and the close retained a
    single refusal for two waiting obligations. Each obligation is owned by the
    token it was claimed with.
    """
    session = pump.Session()
    _claim_two_generations(session)

    session._close("MALFORMED_UPSTREAM", "teardown mid-answer")
    drained = list(session.read_upstream(b""))

    assert len(drained) == 2, f"two claims, {len(drained)} refusals"
    assert not session._core.owed(), session._core.owed()


def test_a_cancel_holding_another_ids_token_changes_nothing(tmp_path):
    """R6_CANCEL_WRONG_ID. Generation equality is not token ownership.

    The round-6 validation compared `token[-1]` alone, so another id's REAL
    token at the same generation passed it: cancelling id 2 while holding id
    1's token popped id 2's correlation, tombstoned id 2 for the session, and
    settled id 1. A token is (origin, id-type, id, generation) and the identity
    half is most of the identity.
    """
    session = pump.Session()
    first, second = [], []
    assert session.admit_request(1, method="ping", origin="client",
                                 on_attempt=first.append)
    assert session.admit_request(2, method="ping", origin="client",
                                 on_attempt=second.append)

    session.cancel(2, origin="client", token=first[0].token)

    assert pump.key("client", 2) in session._pending, (
        "the wrong id lost its correlation")
    assert pump.key("client", 2) not in session._tombstones, (
        "the wrong id was tombstoned for the session")
    assert second[0].token in session._core.owed(), "the wrong id lost its debt"
    assert session._core.settled_as(first[0].token) is None, (
        "a cancellation for another id settled this one")


def test_an_issued_attempt_cannot_be_unfrozen_by_deleting_the_flag():
    """R6_ATTEMPT_DELETE. Deletion is a write, and my guard covered assignment.

    `del attempt._frozen` succeeded and the token became editable again, so
    "frozen the way `Cause` is" was false -- `Cause` has carried a
    `__delattr__` guard all along. A freeze with a documented way out is a
    convention, not an invariant.
    """
    session = pump.Session()
    issued = []
    session.admit_request(99, method="extension/unknown", origin="client",
                          on_refusal=issued.append)
    attempt = issued[0]
    before = attempt.token

    with pytest.raises(AttributeError):
        del attempt._frozen
    with pytest.raises(AttributeError):
        del attempt.generation
    assert attempt.token == before


def test_a_close_racing_a_local_writer_leaves_one_wire_answer(tmp_path):
    """R6_CLOSE_LOCAL_DOUBLE_ANSWER. One TERMINAL is not one FRAME.

    The close walk and a local writer already inside the client sink were both
    certain they owed this request an answer, and the client got both -- one
    drained refusal and one local frame, with a single core terminal and no
    exception anywhere. Atomic core settlement cannot establish this; delivery
    has to be owned.

    Whoever takes delivery under the settlement owner keeps it and the other
    finds nothing to write.
    """
    from sunglasses.proxy import receipts
    from sunglasses.proxy.route import Route

    entered, release = threading.Event(), threading.Event()
    written, failures = [], []

    def client_write(raw):
        entered.set()
        assert release.wait(5)
        written.append(raw)

    session = pump.Session()
    route = Route(session=session,
                  log=receipts.Log(tmp_path, run_id="r7", header={}),
                  upstream_write=lambda raw: None, client_write=client_write,
                  catalog=frozenset(),
                  approvals=types.SimpleNamespace(
                      may_call=lambda *a: "APPROVAL_REQUIRED",
                      invalidate=lambda: None))

    def offer():
        try:
            route.client_frame(json.dumps(
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                 "params": {"name": "review"}}).encode() + b"\n")
        except Exception as error:            # noqa: BLE001
            failures.append(type(error).__name__)

    worker = threading.Thread(target=offer)
    worker.start()
    try:
        assert entered.wait(3), "the local writer never reached the sink"
        session._close("MALFORMED_UPSTREAM", "reader teardown")
        drained = list(session.read_upstream(b""))
    finally:
        release.set()
        worker.join(5)

    assert not failures, failures
    assert len(drained) + len(written) == 1, (
        f"one request, {len(drained)} drained + {len(written)} written")


# ── the complete-token rule, everywhere it applies ──────────────────────────

def _admit(session, request_id, origin="client", method="ping"):
    issued = []
    assert session.admit_request(request_id, method=method, origin=origin,
                                 on_attempt=issued.append)
    return issued[0].token


@pytest.mark.parametrize("other,label", [
    (2, "another id"),
    (1.0, "the same value with another JSON type"),
    ("upstream", "the same id from the other origin"),
])
def test_settle_from_refuses_a_token_for_another_item(tmp_path, other, label):
    """R7_SETTLE_FROM_*. The rule `cancel` follows, applied to `settle_from`.

    `settle_from` compares the whole token and not `token[-1]` alone: a REAL
    token for another item would otherwise pass, the pending entry named by
    `request_id` would be popped and the TOKEN's item settled -- two items
    damaged by one call, and neither of them the one the caller asked about.
    """
    session = pump.Session()
    first = _admit(session, 1)
    if other == "upstream":
        second_id, second_origin = 1, "upstream"
    else:
        second_id, second_origin = other, "client"
    second = _admit(session, second_id, origin=second_origin)
    assert first != second, f"{label}: the two tokens are the same"

    answer = session.settle_from(second_origin, second_id, "CLEAN", "S1",
                                 token=first)

    assert answer is None, f"{label}: the call was not refused"
    assert pump.key(second_origin, second_id) in session._pending, (
        f"{label}: the item the caller named lost its correlation")
    assert session._core.settled_as(first) is None, (
        f"{label}: the token's own item was settled by a call about another")
    assert session._core.settled_as(second) is None, (
        f"{label}: the named item was settled by a refused call")


def test_a_refused_wrong_token_leaves_the_first_item_answerable(tmp_path):
    """R7_SETTLE_FROM_FOLLOWUP. The damage showed up one frame later.

    With the first item quietly settled by a call about the second, its own
    ordinary response then reached a SECOND core settlement and `Settled`
    escaped the reader -- an exception where a receipt belongs, which is the
    same ending as #168's round-6 close race by a different road.
    """
    session = pump.Session()
    first = _admit(session, 1)
    second = _admit(session, 2)
    session.settle_from("client", 2, "CLEAN", "S1", token=first)

    answered = session.settle_from("client", 1, "CLEAN", "S1", token=first)

    assert answered is not None, "the first item could no longer be answered"
    assert session._core.settled_as(first) is not None


def test_every_token_entry_point_validates_the_whole_token():
    """THE SHAPE OF THIS CLASS, pinned so the next sibling does not ship.

    The class is stateable: a method that takes a token AND a separate identity
    can be told two different things and must check they agree. A method that
    derives its identity FROM the token -- `claim_for_local_answer`,
    `settle_attempt`, `take_delivery` -- cannot disagree with itself and needs
    no such check.

    So this row reads the source and holds every method of the first kind to
    the rule, and it fails on the next one added without it.
    """
    import ast
    import inspect
    import textwrap

    tree = ast.parse(textwrap.dedent(inspect.getsource(pump.Session)))
    offenders = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        args = {a.arg for a in node.args.args + node.args.kwonlyargs}
        if "token" not in args or "request_id" not in args:
            continue            # derives its identity from the token, or takes none
        body = ast.unparse(node)
        if "token[:-1]" not in body:
            offenders.append(node.name)
    assert not offenders, (
        f"these take a token AND a separate identity but never compare the "
        f"two: {offenders}. A token is (origin, id-type, id, generation); "
        f"comparing only its generation lets another item's real token pass.")
