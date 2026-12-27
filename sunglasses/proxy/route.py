"""The client direction, and the thing that finally calls the parts.

Written against `tests/test_proxy_route.py`, committed first from the rows.

Every decision here was already built and none of it was wired. The selector
knows the channel and the two accountings, the worker validates, the policy
settles, the envelope carries only what contract row 4.7 names, the receipt log makes a
release durable before the bytes move. This module is the order they happen in,
and the order IS the security property: a proxy whose parts each pass their own
tests while nothing drives them forwards every payload it was installed to
hold. That was found in this lane on 2026-09-13 at five components.

So the shape below is deliberately boring. One entry point, one pass per frame,
and every exit either releases the ORIGINAL bytes or writes an envelope, never
both and never neither. The original bytes are forwarded rather than a
re-serialisation, because a proxy that rebuilds the frame it forwards is a
proxy that can change it, and the client sent the bytes it sent.

The gates fail closed. No approval store means no approval. A receipt that
cannot be written stops the release rather than being mentioned afterwards. A
worker result that cannot be believed is S3 SCAN_EXCEPTION and never a verdict,
because "not obviously bad" is not a scan.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import uuid

from . import (activation, bounds, envelope, framing, handshake, inspection,
               policy, pump, receipts, selector, snapshot, worker)

# ONE DEFINITION, ALIASED RATHER THAN RE-SPELLED. These were two more copies
# of a vocabulary `pump` already owns: `ORIGIN_CLIENT`, `ORIGIN_UPSTREAM`,
# `ORIGIN_PROXY`. Equal by value, with nothing keeping them equal -- and the
# moment origin goes onto a receipt, a drifted spelling is a false fact in a
# durable record. Binding them to pump's constants keeps this module's own
# idiom at the eight call sites that use it while making a divergence
# impossible rather than merely unlikely.
CLIENT = pump.ORIGIN_CLIENT
UPSTREAM = pump.ORIGIN_UPSTREAM
REQUEST = "request"
RESULT = "result"

# THE THIRD CAUSE, AND IT LIVES HERE BECAUSE IT CANNOT LIVE WITH THE OTHER TWO.
# `worker_process` labels a fault `crashed` or `malformed_output` at the moment
# it builds one. It cannot label this one: at that moment the result has not
# been validated, and validation happens below, after `worker.validate`. Putting
# all three in one enum in one module would leave a value that module could
# never emit -- and nobody would notice, because an unset cause and an absent
# one look identical in a receipt.
CAUSE_SCHEMA_INVALID = "schema_invalid"


def _unusable(result):
    """The SCAN_RESULT fields for a result `worker.validate` refused.

    Both catches wrote `schema_invalid` for EVERYTHING
    that raised `Invalid`, and every fault this process builds has
    `accepted=False`, which `validate` always refuses. So a crash, unusable
    output, an engine exception and a deadline were all recorded as a contract
    failure -- three causes collapsed back into one, by the change written to
    split them.

    A `worker.LocalFault` keeps its own status and its own cause, and a fault
    with no cause (a deadline, an engine that raised in-process) records NONE
    rather than borrowing one. Only a result the proxy did not build is a
    contract failure. Returns (status, cause); `Route._record_unusable` OMITS
    the field when there is no cause, never writing null: a supplied null
    claims a cause and names nobody.
    """
    if isinstance(result, worker.LocalFault):
        return result.get("status"), result.get("detector_status")
    return "exception", CAUSE_SCHEMA_INVALID

REASON_APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
REASON_SCAN_EXCEPTION = "SCAN_EXCEPTION"
REASON_UNINSPECTED_METHOD = "UNINSPECTED_METHOD"
REASON_UNSUPPORTED_CONTENT = "UNSUPPORTED_CONTENT"

# `_surface` answer for a member that is present and is not an object or list.
# Distinct from None, which means "the frame carries no such member".
_UNREADABLE = object()
REASON_REQUEST_CANCELLED = "REQUEST_CANCELLED"
REASON_DESCRIPTOR_CHANGED = "DESCRIPTOR_CHANGED"
REASON_RECEIPT_IO_ERROR = "RECEIPT_IO_ERROR"
REASON_STATE_IO_ERROR = "STATE_IO_ERROR"


class _NoFrameId:
    """Not an id. A null id is one, so `None` cannot stand for "no id here"."""

    __slots__ = ()

    def __repr__(self):
        return "<no frame id>"


_NO_FRAME_ID = _NoFrameId()
REASON_CLEAN = "CLEAN"


class _NoId:
    """The absence of an id, which is NOT the id `null`.

    Contract row 1.2 makes null a legal JSON-RPC id, so `{"id": null, "method": ...}` is a
    REQUEST owed exactly one response, while a frame with no `id` member at all
    is a notification owed none. Both arrive in Python as None, and using None
    for the second meant every null-id call was settled as a notification: no
    refusal, no answer, and a client left waiting on a request the contract
    says it must be answered. A sentinel keeps the two apart.
    """

    def __repr__(self):
        return "<no id>"


NO_ID = _NoId()


# The only client requests that are not held behind the approval gate: the handshake, and the two that run
# the activation themselves (`tools/list` lists and refuses, `tools/call` checks the approval). Every other
# method a client may send is refused with APPROVAL_REQUIRED and never reaches the server until a committed
# activation has opened the gate (default deny before approval).
PRE_APPROVAL_CLIENT_METHODS = frozenset({"initialize", "tools/list", "tools/call"})
# The one client notification that crosses before approval: the handshake's own.
PRE_APPROVAL_CLIENT_NOTIFICATIONS = frozenset({"notifications/initialized"})

RULE_ADMISSION = "S1"
RULE_RESOURCE = "S3"
RULE_APPROVAL = "S4"
RULE_PROTOCOL = "S5"


class Route:
    """One MCP client on stdin, one mediated server on the other side."""

    # How many (server id, snapshot) pairs the approve-command notice remembers.
    NOTICE_HISTORY = 256

    def __init__(self, *, session, log, upstream_write, client_write,
                 scan=None, catalog=None, approvals=None,
                 descriptor_sha_for=None, control=None, server_identity=None,
                 approval_notice=None):
        self.session = session
        # Called the first time an APPROVAL_REQUIRED answer is built for a
        # (server id, snapshot sha) pair that is not among the last
        # NOTICE_HISTORY newly seen, with those two ids. The caller decides
        # where the line goes (the proxy command writes it to its own stderr);
        # a route built without one stays silent, as before.
        self.approval_notice = approval_notice
        self._noticed = {}
        self.log = log
        self.upstream_write = upstream_write
        self.client_write = client_write
        # The real adapter by default. A route whose scan has to be supplied
        # is a route that does nothing on its own, and the default being a test
        # double is how a suite goes green over a product that never scanned.
        self.scan = scan if scan is not None else inspection.scan
        self.catalog = (frozenset(catalog) if catalog is not None
                        else inspection.trusted_catalog())
        self.approvals = approvals
        self.descriptor_sha_for = descriptor_sha_for or (lambda name: None)
        # THE CLIENTS THE SESSION STILL OWES A FRAME: its `_unanswered`
        # set, keyed by attempt token and taken one at a time by
        # `_pay_bounded_refusals`.
        #
        # RETIREMENT IS NOT ANSWERING. On the release paths the pump has
        # already retired the record when authorisation fails, so the session
        # has nothing owed to retain and the client -- who has received no
        # bytes at all -- is owed an answer nobody is holding. A writer takes
        # the token before it writes, gives it back if the write fails, and
        # confirms it final only after the bytes have moved; only that
        # confirmation means answered.
        #
        # `_paying` stops re-entry while the bounded-refusal loop is active;
        # that loop writes straight to the sink and gives an obligation back
        # if its write fails.
        self._paying = False
        # contract row 2.6's re-list runs through this. None means no control channel is
        # wired, and a tools/list is then refused rather than forwarded: the
        # client asked us, and handing its request to the server unread is the
        # one answer this row never permits.
        self.control = control
        self.server_identity = server_identity
        self.page_scan = self._scan_page
        self._approved_tools = {}
        self._activated = False
        self._activated_sha = None
        # DEFAULT DENY BEFORE APPROVAL. `_gate_ever` remembers that the gate was
        # open once in this session, so the one frame a server must still be
        # able to send after a revoke (tools/list_changed) is not dropped as if
        # nothing had ever been approved.
        self._gate_ever = False
        self._state_fault = None
        # contract row 5.4 and contract row 6.5, the two things that can retire a held item while its
        # answer is still in flight. Kept on the session because ONE authority
        # decides whether a result may be released, and a check that lives in
        # the middle of the release path is a check the next release path
        # forgets to make.
        self._invalidated_reason = None

    # ── one frame from the client ──────────────────────────────────────────

    def client_frame(self, raw):
        if self.session.closed_with():
            return
        frame = framing.parse_frame(raw, origin=CLIENT)
        if not self._record("FRAME_IN", direction="client_to_upstream",
                            raw_len=frame.bytes,
                            raw_sha256=hashlib.sha256(raw).hexdigest()):
            return
        if not frame.ok:
            self._refuse_unparsed(frame)
            return

        message = frame.message
        method = message.get("method")
        if method is None:
            # A response arriving from the client correlates to an upstream
            # REQUEST, which contract row 2.15 never let through, so there is nothing it
            # can be an answer to.
            # Its own kind: this frame PARSED, so there is no parse fault to
            # inherit. The client sent a response, and a response from the
            # client can only answer an upstream request, which contract row 2.15 never
            # let through. My enumeration missed this site because I grouped it
            # with the ones that take their reason from a parse result; it
            # takes the reason but not the fault.
            self._close(framing.MALFORMED_CLIENT, RULE_PROTOCOL, None,
                        kind="CLIENT_RESPONSE_UNSOLICITED")
            return

        if "id" in message:
            self._client_request(raw, message, method)
        else:
            self._client_notification(raw, message, method)

    # ── the upstream direction ─────────────────────────────────────────────

    def pump_upstream(self, stream):
        """Every frame the client is allowed to see, and nothing else.

        This is the half people mean by mediation. A request carries what the
        user asked for; a RESULT carries whatever the server decided to say
        back, which is where an injection arrives from a poisoned document or a
        compromised server. Inspecting only the outbound direction reads the
        letters you send and none of the letters you receive.
        """
        for raw in self.session.read_upstream(stream,
                                              inspect=self._inspect_result,
                                              gate=(self._release_gate,
                                                    self._release_frame,
                                                    self._release_record)):
            self._release_inbound(raw)

    def pay_retained_refusals(self):
        """The debt a close retained, paid by the side still standing.

        `Session._close` keeps a refusal for every client still
        owed a frame, and `read_upstream` pays them on its way out. When the
        upstream reader is the thing that failed, that generator is dead and
        its exit is never reached, so serve.py's drain calls this instead. Each
        refusal crosses through `_release_inbound` exactly as the reader's own
        would: authorised and recorded before its bytes move, and a receipt
        that cannot be written still falls back to the bounded payment.
        """
        for raw in self.session._drain_refusals():
            self._release_inbound(raw)

    def announce_close(self, reason, rule):
        """The close, said to the client, as the one error
        JSON-RPC allows without an id. A frame that raised before admission
        has no id this proxy trusts, so it is owed no per-id refusal, and this
        is how the client learns why it was cut off. The frame is the one
        `_answer_close` sends a request that arrives after a close. It carries
        the reason and the rule; the class is in the close's detail, because
        `envelope.withheld` drops every detail by design (contract row 4.7).
        """
        self._answer_close((reason, rule), None)

    def _release_inbound(self, raw):
        """Contract row 9.2 applies in BOTH directions.

        A frame going to the client is as irreversible as one going upstream:
        once the model has read it, no later receipt can unsay it. The outbound
        release was authorised and made durable before its bytes moved and this
        one was not, so half the wire had an audit trail and half did not, and
        the half without it is the half that carries what a compromised server
        said.
        """
        # TAKEN BEFORE THE AUTHORISATION, not cleared after the
        # write. The window between committing to a release and clearing the
        # id let a concurrent receipt failure pay a client whose frame was
        # already on its way, so the original AND a bounded refusal both
        # reached it. Committing first and giving the obligation
        # back if the authorisation fails leaves exactly one of the two.
        # THE READER SAYS WHICH OBLIGATION THIS FRAME DISCHARGES.
        # Working it out from the id cannot be done any more, and that is the
        # point: an id can have two unanswered tokens at once -- a finished
        # generation whose frame never reached the sink, and a live one.
        owed = self.session.obligation_of_last_yield()
        if owed is not None:
            self.session.answered_on_the_wire(owed)
        try:
            self.log.authorise_release(
                # There is no Attempt on this path: the reader holds the
                # obligation TOKEN itself, and passing it names the generation
                # this release answered, which is the whole point of the
                # receipt. A bare marker named nothing.
                self._token("inbound", token=owed),  # attempt-exempt: no Attempt here; the obligation token is passed instead and names the generation
                write=lambda: self.client_write(raw))
        except receipts.ReceiptIOError:
            if owed is not None:
                self.session.owe_again(owed)
            # A release that cannot be recorded does not happen, and the session stops
            # rather than continuing to mediate with nothing written down.
            #
            # PAY FIRST, then stop. The party that knows whose answer it is has NOT already
            # sent the bounded error on these executions: `_release_frame` only pays when
            # the BUILD fails; authorisation failing here happens after a successful
            # build, with the record already retired, and the client has received nothing
            # at all.
            #
            # The refusal is keyed on ownership rather than on this call failing, so the
            # frame that already crossed is not answered twice and a notification -- which
            # owns no id -- borrows nobody's.
            self._record("SETTLED", reason_code=REASON_RECEIPT_IO_ERROR,
                         rule=RULE_RESOURCE, forwarded=False)
            self._pay_bounded_refusals()
            return
        except Exception:
            # THE SINK ITSELF FAILED, and the obligation is not
            # discharged by an attempt to discharge it. Giving it back is the
            # same rule as the receipt path: taking is reversible until the
            # bytes have actually moved. Without this the take was permanent
            # and a client whose write raised was owed an answer nobody held.
            if owed is not None:
                self.session.owe_again(owed)
            raise
        # IDEMPOTENT, AND THE NAME IS LOAD-BEARING. The id was taken above,
        # before the authorisation; this confirms it once the bytes have
        # actually moved, and a test control locates this exact statement
        # by AST to pause a thread here. Deleting it turned that control
        # into a StopIteration -- an instrument broken by a change it had no
        # reason to notice, the `_handoff` signature lesson one more time.
        self._answered_for(raw, owed)
        self._record("WRITE_COMPLETE", bytes=len(raw))

    def _release_barrier(self, request_id):
        """The ONE question asked before any held answer is released.

        Cancellation and invalidation both retire an item while its answer is
        still in flight, and both were checked nowhere. Asking them here, once,
        is the difference between a rule and a habit: a second release path
        added later inherits the check instead of forgetting it.
        """
        # READ FROM THE SESSION, which is the one place authority
        # lives and the one place it is written under a lock. A route-local
        # copy read here and written there is two sources for one fact, which
        # is how this lane spent three rounds.
        _, invalidated = self.session.authority_state()
        if request_id is not NO_ID and self.session.cancellation_accepted(
                request_id, origin=CLIENT):
            return REASON_REQUEST_CANCELLED
        if invalidated:
            return REASON_DESCRIPTOR_CHANGED
        return None

    @property
    def _invalidated(self):
        return self._invalidated_reason

    @_invalidated.setter
    def _invalidated(self, reason):
        """Setting this attribute IS accepting the authority.

        A property rather than a method because the attribute is what the
        test controls assign -- `rt._invalidated = 'DESCRIPTOR_CHANGED'`
        is how an invalidation is driven in them -- and an acceptance
        that only happens when someone remembers to call a method is an
        acceptance that a later caller will forget. Recording it here means
        every way of setting it, ours or a control's, bumps the epoch the
        reader validates against.

        And every way of setting it is a DURABLE record. The
        session's own APPROVAL_INVALIDATED goes to `session.events`, which is
        memory; this is the one that reaches the chain. Here rather than in the
        session because the route owns the log, and after the acceptance so the
        record never claims a revoke the session has not taken. Two revokes are
        two records, and the chain's signed `seq` is their order.
        """
        self._invalidated_reason = reason
        if reason is not None:
            self.session.accept_invalidation(reason)
            self._record("APPROVAL_INVALIDATED", reason_code=reason)

    def _release_gate(self, request_id):
        """The release barrier, asked again AT THE HANDOFF.

        THE NAME IS LOAD-BEARING. Test controls wrap this attribute to drive a
        close from inside the decision and measure whether the settlement owner
        blocks the close while it runs. A control finds it by name, so renaming
        it breaks the instrument, the same constraint as the `_handoff`
        signature. This returns a DECISION only; `_release_frame` builds the
        frame.

        `_release_barrier` is asked once in `_inspect_result`, which runs
        BEFORE the scan -- and the scan is where the time goes. A cancellation
        or a descriptor invalidation that completes during it would otherwise
        be judged against a question asked before it happened, and the original
        would cross anyway. A test instrument pauses the reader on the yield
        line itself and completes the action there; the client then receives
        REQUEST_CANCELLED or DESCRIPTOR_CHANGED instead of the original (or,
        with a finding, the PROHIBITED_CONTENT refusal).

        Returns None to let the crossing through unchanged, or the reason the
        original is withheld. `_release_frame` builds the replacement bytes for
        that reason.

        Called by the pump INSIDE the settlement critical section, so the
        decision and the discharge of the obligation are one step. It takes the
        decision only: it builds no frame, writes no receipt and does not settle
        in the core, because the item was settled when it left `_pending` and
        contract row 6.1 allows exactly one answer -- a withheld reason
        REPLACES the frame, it does not add one.
        """
        if request_id is NO_ID:
            return None
        # THE ADAPTER, and the name is why it is still here. This
        # attribute is wrapped by test controls and its calls are COUNTED
        # (a test asserts exactly two), so the decision it
        # returns had to become reachable from somewhere that is not a call to
        # it -- the retirement re-derives after a writer lands during the
        # fallible frame build, which is a third derivation that may not be a
        # third gate call. The policy moved to the session, where every input
        # it reads already lives; this is not a copy of it.
        #
        # That rule lives there now with the rest: a recorded S3 fault is terminal
        # and no authority overrides it, so a cancellation arriving after a
        # scan fault cannot replace SCAN_EXCEPTION on the wire while the core
        # keeps it in the receipt.
        return self.session.release_decision(request_id, origin=CLIENT)

    def _release_frame(self, request_id, reason):
        """The frame for a decision already taken, built OUTSIDE the owner.

        Building is all this does: it makes the withheld frame without writing
        a receipt. `_release_record` writes the receipt once the obligation has
        been retired, and that is why the write is kept out of here and out of
        the decision: a failed write answers by calling `Session._close`, which
        takes the settlement lock the reader was holding while it decided, so a
        write under that lock deadlocks.

        NO DEADLOCK DOES NOT MEAN ONE ANSWER IS DELIVERED.
        A receipt failure takes the answer with it: the failed write closes
        the session, the reader hands over nothing, and `_release_inbound`
        refuses to release anything it cannot authorise -- so the client would
        get zero frames for a request it is still blocked on. The bounded
        refusal is sent by the ownership payer (`_pay_bounded_refusals`),
        because it is the party that still knows whose answer it was:
        `_release_inbound` holds bytes with no id, and a second bounded error
        raised down there would be the second answer contract row 6.1 forbids.

        Best effort and never claimed durable, which is all a component that
        has just lost its log may claim.
        """
        # PURE, AND IT KEEPS ITS NAME. Test controls wrap this
        # attribute to drive a writer during preparation (the cancel and
        # re-derive tests), so it stays the thing called once per build --
        # but building is all it does. A superseded decision leaves no
        # trace in the receipt stream, because it is not a settlement: the item
        # settles once, `_release_record` writes that once, and a reader
        # counting SETTLED rows per item counts what the wire carried.
        frame, _, _ = self._withhold_result(request_id, reason, RULE_APPROVAL,
                                            record=False)
        return frame if frame is not None else b""

    def _release_record(self, request_id, reason, rule=None, forwarded=False):
        """The FALLIBLE half, once, after the decision can no longer move.

        Called by the pump when the obligation has been retired under
        `_authority_lock`, so the answer this records is the answer that
        crosses. It is the half that can fail, and a failure here is covered by
        the ownership payer: the id is still unanswered on the wire until its
        frame reaches the sink, whatever the record did.

        Returns False when the receipt could not be written, in which case
        nothing may cross -- the client's one answer is then the bounded
        refusal the payer has already sent.
        """
        return self._record("SETTLED", reason_code=reason,
                            rule=rule or RULE_APPROVAL, forwarded=forwarded)

    def _inspect_result(self, raw, message):
        """None to deliver the original, or (replacement, reason, rule).

        Called by the pump BEFORE it settles, so whatever this returns is the
        item's first and only outcome.
        """
        # `"id" in message` and not `.get`, because null IS an id: a result
        # correlated to a null-id request is a response, and reading it as a
        # notification loses the client's one answer.
        request_id = message["id"] if "id" in message else NO_ID
        is_response = request_id is not NO_ID
        method = (self.session.expected_method(request_id, origin=CLIENT)
                  if is_response else message.get("method"))
        if not method:
            return None

        if method == "notifications/tools/list_changed":
            # contract row 5.4. The descriptors moved, so every undelivered result of this
            # generation is now an answer from a server nobody approved.
            self._invalidated = REASON_DESCRIPTOR_CHANGED
            self._activated = False
            self._approved_tools = {}
            if self.approvals:
                try:
                    self.approvals.invalidate()
                except Exception:
                    pass

        retired = self._release_barrier(request_id)
        if retired is not None and is_response:
            return self._withhold_result(request_id, retired, RULE_APPROVAL, record=False)

        # DEFAULT DENY BEFORE APPROVAL, the server's side. A notification the server sends while no committed
        # activation has opened the gate is dropped, whatever it says: it comes from a server nobody has approved,
        # and a notification carries free text (a log line, a progress message) the client may put in front of a
        # model. The one exception is the descriptor-changed signal AFTER an approval existed, because the client
        # has to learn the list moved (it re-lists and is refused with DESCRIPTOR_CHANGED). A request the server
        # sends is answered to the server with an error elsewhere and never reaches here as a notification.
        if not is_response and "id" not in message and not self._gate_is_open(activate=False):
            if not (method == "notifications/tools/list_changed" and self._gate_ever):
                return self._withhold_result(NO_ID, REASON_APPROVAL_REQUIRED, RULE_APPROVAL)

        # A CLEAN VERDICT COVERS WHAT WAS READ. The scan reads one member of the
        # frame and a clean verdict forwards the original bytes, so a second
        # member crossed to the client without a rule seeing it. Withheld whole,
        # the way binary content is: reporting the read part clean describes a
        # frame that was not read.
        if self._unread_members(message, is_response):
            return self._withhold_result(request_id,
                                         REASON_UNSUPPORTED_CONTENT,
                                         RULE_RESOURCE, record=False)

        surface, channel = self._surface(message, method)
        if surface is _UNREADABLE:
            # A result, error or params that is a string, number or boolean is
            # not an object a scan reads, and "nothing to inspect" forwarded it.
            return self._withhold_result(request_id,
                                         REASON_UNSUPPORTED_CONTENT,
                                         RULE_RESOURCE, record=False)
        if surface is None:
            return None

        # contract row 2.14 BEFORE everything else, exactly as in the client direction.
        # A ping result with nothing in it has zero inspectable leaves and no
        # channel of its own, so scanning it means handing a worker nothing to
        # read on a channel that does not exist, and every rule is scoped to a
        # channel. One that carries content is not that shape and falls to the
        # channel test below.
        if selector.zero_leaves_is_complete(method, surface, surface_only=True):
            return None

        if channel is None:
            # The selector has no row for this result. Fail closed: a scan on
            # a null channel runs no rule at all and reports a clean pass.
            return self._withhold_result(request_id,
                                         REASON_UNINSPECTED_METHOD,
                                         RULE_ADMISSION, record=False)

        # contract row 2.4. Binary content is UNSUPPORTED and the WHOLE
        # message is withheld. Skipping the blob and inspecting the rest
        # reports a clean scan of a message we did not read.
        if selector.unsupported(method, surface) is not None:
            return self._withhold_result(request_id,
                                         REASON_UNSUPPORTED_CONTENT,
                                         RULE_RESOURCE, record=False)

        held_bytes = selector.content_bytes(surface)
        binding = {"digest": hashlib.sha256(raw).hexdigest(),
                   "channel": channel,
                   "generation": 1,
                   "invocation_token": uuid.uuid4().hex}
        if not self._record("SCAN_STARTED", method=method):
            return self._withhold_result(request_id, REASON_RECEIPT_IO_ERROR,
                                         RULE_RESOURCE, record=False)

        result = self.scan(surface, channel=channel, binding=binding,
                           content_bytes=held_bytes)
        try:
            worker.validate(result, binding=binding,
                            held_content_bytes=held_bytes,
                            catalog=self.catalog)
        except worker.Invalid:
            # Either the scan produced a result that did not fit the contract,
            # or this process built a fault because it produced none -- and
            # `validate` refuses both. `_unusable` keeps them apart.
            self._record_unusable(result)
            return self._withhold_result(request_id, REASON_SCAN_EXCEPTION,
                                         RULE_RESOURCE, record=False)

        # An inbound result is not an outbound call, so contract row 4.4(7)'s direction
        # test is false here and a finding settles PROHIBITED_CONTENT. Saying
        # SECRET on an arriving message would describe an exfiltration that did
        # not happen.
        held = {"direction": RESULT, "is_request": False, "method": method}
        settlement = policy.settle(result, held=held,
                                   held_content_bytes=held_bytes)
        self._record("SCAN_RESULT", accepted=settlement.accepted,
                     status=settlement.status,
                     inspection_complete=settlement.inspection_complete,
                     rule_ids=[r for r in settlement.rule_ids
                               if r in self.catalog])
        # THE BARRIER IS ASKED AGAIN, and the second asking is the point.
        #
        # It was asked once, before the scan, and never after -- so a
        # cancellation or a `list_changed` that landed WHILE the scan ran was
        # not seen, and the original crossed. That is the one window where it
        # matters: the scan is the part that takes time, so it is where a
        # descriptor change or a cancel is most likely to arrive, and an answer
        # released after either one is an answer nobody is entitled to any
        # more. Asked here, after the scan returns and before anything is
        # handed back to the pump.
        retired = self._release_barrier(request_id)
        if retired is not None and is_response:
            return self._withhold_result(request_id, retired, RULE_APPROVAL, record=False)

        if settlement.reason == REASON_CLEAN:
            # contract row 2.5. The ENTIRE original, its own id and its own code.
            # An error is a real answer and rewriting it into ours loses what
            # the server said.
            return None
        return self._withhold_result(request_id, settlement.reason,
                                     settlement.rule, settlement=settlement,
                                     result=result, record=False)

    @staticmethod
    def _unread_members(message, is_response):
        """The top-level members of this frame that no scan will read.

        `_surface` reads the first of `result`, `error` and `params`. The frame
        envelope (`jsonrpc`, `id`) is correlated by the session, and `method`
        is read by the selector on a notification and is not a member of a
        response at all. Anything else in the frame is not read.
        """
        read = {"jsonrpc", "id"}
        if not is_response:
            read.add("method")
        for member in ("result", "error", "params"):
            if member in message:
                read.add(member)
                break
        return sorted(set(message) - read)

    def _surface(self, message, method):
        """The inspected surface and its channel, per contract row 2's result rows."""
        for member in ("result", "error", "params"):
            if member in message:
                surface = message[member]
                if surface is None:
                    return None, None
                if not isinstance(surface, (dict, list)):
                    return _UNREADABLE, None
                # An ERROR is a reply whatever it answers, and the selector
                # names its channel under `error`, not under the method. Asked
                # by method, a ping error found no channel at all and was
                # refused unread, where main forwarded it.
                return surface, selector.channel_for(
                    "error" if member == "error" else method, RESULT)
        return None, None

    def _withhold_result(self, request_id, reason, rule, *, settlement=None,
                         result=None, record=True):
        """One answer in the client's own typed id, or nothing at all when the
        thing withheld was a notification.

        `record=False` builds the BYTES and writes nothing. The
        result direction re-derives its answer when authority moves during
        preparation, so the build may run more than once for one item -- and a
        SETTLED row per build is a second terminal for an item that settles
        once. The caller records separately, after the decision is final.
        """
        # A notification is built once and has no later decision to wait for,
        # so `record=False` does not apply to it: the pump's own drop event is
        # in memory only, and without this row nothing durable says why the
        # frame never reached the client.
        if record or request_id is NO_ID:
            self._record("SETTLED", reason_code=reason, rule=rule,
                         forwarded=False)
        if request_id is NO_ID:
            return (None, reason, rule)
        result = result or {}
        body = envelope.withheld(
            request_id=request_id, reason_code=reason, rule=rule,
            accepted=bool(settlement.accepted) if settlement else False,
            status=settlement.status if settlement else "not_run",
            inspection_complete=(bool(settlement.inspection_complete)
                                 if settlement else False),
            inspected_utf8_bytes=result.get("inspected_utf8_bytes", 0),
            observed_content_bytes=result.get("observed_content_bytes", 0),
            elapsed_ms=result.get("elapsed_ms", 0),
            rule_ids=settlement.rule_ids if settlement else (),
            catalog=self.catalog,
            **self._approval_hint(reason))
        return ((json.dumps(body, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8"),
                reason, rule)
    def _approval_hint(self, reason):
        """The two ids `proxy approve` needs, for the one reason it answers.

        Without them APPROVAL_REQUIRED tells a user their call was refused and
        nothing about what to do next: the command wants a server-id and a
        snapshot sha, and the only way to learn either was to list the captures
        directory. Both are already here — the server id is what the store is
        keyed by, and the snapshot is the one the store last captured for
        approval.

        EMPTY for every other reason, so no other refusal grows a field it has
        no use for, and empty when a value is missing rather than inventing one:
        a hint naming the wrong snapshot is worse than no hint.
        """
        if reason == REASON_DESCRIPTOR_CHANGED:
            self._announce_change()          # our error stream only: the reply is as it was
        if reason != REASON_APPROVAL_REQUIRED:
            return {}
        hint = {}
        server_id = getattr(self.approvals, "server_id", None)
        if isinstance(server_id, str) and server_id.isalnum():
            hint["server_id"] = server_id
        pending = getattr(self.approvals, "pending_snapshot", None)
        if isinstance(pending, str) and pending.isalnum():
            hint["snapshot_sha256"] = pending
        self._announce_approval(hint)
        return hint

    def _announce_approval(self, hint):
        """Tell the operator what to type, once per recently seen snapshot.

        The two ids ride in the JSON error for a client that parses it, but a
        person who just wrapped a server looks at the terminal, where the proxy
        printed nothing: a refusal with an empty stderr. Only when BOTH ids are
        known, so the line never names a snapshot that was not captured, and
        never for a failure of its own: a closed stderr must not turn a refusal
        the client is owed into an exception.
        """
        notice = self.approval_notice
        if notice is None or "server_id" not in hint or "snapshot_sha256" not in hint:
            return
        key = (hint["server_id"], hint["snapshot_sha256"])
        if key in self._noticed:
            return
        # Server-controlled churn (a new snapshot per list) must not grow this for the
        # life of the proxy: keep the newest pairs. The cost of forgetting an old pair
        # is that it is announced once more if that exact snapshot comes back.
        self._noticed[key] = None
        while len(self._noticed) > self.NOTICE_HISTORY:
            del self._noticed[next(iter(self._noticed))]
        try:
            notice(*key)
        except Exception:  # noqa: BLE001
            pass

    def _announce_change(self):
        """Tell the operator that the server changed after their yes, once per change.

        With the snapshot the new words are stored under, or with None while they are not
        stored yet (a change in the middle of a session is stored at the next start).
        """
        notice = getattr(self.approval_notice, "changed", None)
        server_id = getattr(self.approvals, "server_id", None)
        if notice is None or not isinstance(server_id, str) or not server_id.isalnum():
            return
        pending = getattr(self.approvals, "pending_snapshot", None)
        try:
            approved = self.approvals.read().get("snapshot_sha256")
        except Exception:  # noqa: BLE001
            approved = None
        if not isinstance(pending, str) or not pending.isalnum() or pending == approved:
            pending = None
        key = (server_id, pending, "changed")
        if key in self._noticed:
            return
        self._noticed[key] = None
        while len(self._noticed) > self.NOTICE_HISTORY:
            del self._noticed[next(iter(self._noticed))]
        try:
            notice(server_id, pending)
        except Exception:  # noqa: BLE001
            pass

    def _withhold_refusal(self, request_id, attempt, *, instead=None):
        """The answer to an admission that was REFUSED, and nothing else.

        The difference from `_withhold` is the whole point.
        `_withhold` ends with `settle_from(CLIENT, request_id, ...)`, which
        retires whatever is pending under that ID. For an item that WAS
        admitted that is exactly right. For a refusal it is a live grenade: a
        refused attempt and a later admitted attempt share the id, so the
        earlier attempt's answer retired the later attempt's real request -- the live
        item ended neither owed nor
        answerable.

        A refused attempt has nothing of its own to settle here. The pump
        already settled the refused attempt's own core key, under its own
        reserved generation, when it reported the refusal. So this writes the
        client's answer and the receipt, and touches no table.
        """
        cause = attempt.cause if attempt is not None else None
        reason, rule = ((cause.reason, cause.rule) if cause is not None
                        else (REASON_UNINSPECTED_METHOD, RULE_ADMISSION))
        if instead is not None:
            reason, rule = instead
        self._record("SETTLED", reason_code=reason, rule=rule, forwarded=False)
        self._to_client(envelope.withheld(  # to-client-exempt: the attempt was refused AT ADMISSION, so the pump already settled it under its own token and there is no obligation here to take
            request_id=request_id, reason_code=reason, rule=rule,
            accepted=False, status="not_run", inspection_complete=False,
            inspected_utf8_bytes=0, observed_content_bytes=0, elapsed_ms=0,
            catalog=self.catalog))

    def _decline_probe(self, request_id):
        """The `server/discover` probe, answered the way an older peer answers.

        Not a refusal, and the same in every state: before an approval and after one the client gets plain
        JSON-RPC "Method not found" and nothing reaches the server, because the selector has no row for this
        method and admission declines it before the approval gate is asked. The pump already reserved and settled this attempt when
        it reported the admission refusal, so there is nothing to settle here
        either (the `_withhold_refusal` argument). The client gets plain
        JSON-RPC "Method not found", its own id in its own type, and upstream
        sees nothing.
        """
        # No `method` field: the receipt log only takes methods the selector
        # knows, and this one is by definition not among them. The event name
        # says which probe it was.
        self._record("PROBE_DECLINED", id_type=type(request_id).__name__)
        self._to_client(envelope.method_not_found(request_id))  # to-client-exempt: a declined probe was refused AT ADMISSION and the pump already settled it under its own token, so no obligation is owed here

    # ── requests ───────────────────────────────────────────────────────────

    @staticmethod
    def _offer_is_text(message):
        """True when `params.protocolVersion` is a string. An absent `params`
        or `protocolVersion` is not decided here: this row is about a present
        offer of the wrong type."""
        params = message.get("params")
        if not isinstance(params, dict) or "protocolVersion" not in params:
            return True
        return isinstance(params["protocolVersion"], str)

    def _client_request(self, raw, message, method):
        request_id = message["id"]

        # THE ATTEMPT CARRIES ITS OWN ANSWER. `refusal` is a local
        # in this call, so nothing else can read it and no later attempt on the
        # same id can overwrite it -- which is what three rounds of a table
        # keyed by the id kept producing.
        refusal = []
        admitted = []
        if not self.session.admit_request(request_id, method=method,
                                          origin=CLIENT,
                                          on_refusal=refusal.append,
                                          on_attempt=admitted.append):
            closed = self.session.closed_with()
            if closed:
                self._answer_close(closed, request_id)
            elif (method == handshake.DISCOVER_PROBE_METHOD
                  and refusal and refusal[0].cause is not None
                  and refusal[0].cause.reason == REASON_UNINSPECTED_METHOD):
                self._decline_probe(request_id)
            else:
                first = refusal[0] if refusal else None
                cause = first.cause if first is not None else None
                # DEFAULT DENY BEFORE APPROVAL: ONE reason for every refused request while no approval holds.
                # A method the selector has no row for reads APPROVAL_REQUIRED like every other; its own
                # reason (UNINSPECTED_METHOD) lives on after an approval only.
                shut = ((cause is None or cause.reason == REASON_UNINSPECTED_METHOD)
                        and not self._gate_is_open(activate=False))
                self._withhold_refusal(
                    request_id, first,
                    instead=(REASON_APPROVAL_REQUIRED, RULE_APPROVAL) if shut else None)
            return
        # THE ATTEMPT THIS CALL OWNS, as a LOCAL and never on the
        # instance. Parking it on `self` looks equivalent and is the same bug
        # one level up: a second `client_frame` for the same id overwrites it,
        # and an older call resuming mid-write then settles the NEWER attempt's
        # item. Measured -- the newer request lost its debt and the older one
        # kept it. It travels as a parameter from here to every settlement and
        # every release token.
        attempt = admitted[0] if admitted else None
        # ORIGIN, beside the id type. The type answers "was it 4 or \"4\"";
        # origin answers WHO AUTHORED the request, which the proxy already knows
        # here -- it is part of the identity key (`pump.key()` is origin plus
        # JSON type plus value) and it was passed into `admit_request` a few
        # lines above. It was known at this exact moment and dropped, so a
        # reader of the ADMITTED record could not tell a client call from an
        # upstream-authored one. `FRAME_IN` carries `direction`, which is the
        # hop, not the author.
        self._record("ADMITTED", id_type=type(request_id).__name__,
                     origin=CLIENT)

        # DEFAULT DENY BEFORE APPROVAL. Only the handshake (`initialize`) and the two methods that run the
        # activation themselves pass; a ping is answered by the proxy; every other method gets the typed approval
        # refusal and is never forwarded. This sits before the zero-leaf shortcut below, which would otherwise
        # forward the leafless requests without asking.
        if method == "ping":
            # A client's liveness check must not depend on a server nobody approved: before an approval the
            # proxy answers it itself with the empty result and forwards nothing. It never starts the
            # activation either (that runs the server's tools/list).
            if not self._gate_is_open(activate=False):
                self._answer_ping(request_id, attempt=attempt)
                return
        elif method not in PRE_APPROVAL_CLIENT_METHODS and not self._gate_is_open():
            self._withhold(request_id, REASON_APPROVAL_REQUIRED, RULE_APPROVAL,
                           attempt=attempt)
            return

        # contract row 2.14. Zero inspectable leaves is COMPLETE for these shapes only, so
        # they are forwarded without a scan rather than sent to a worker to
        # inspect nothing on a clock that can still expire.
        if selector.zero_leaves_is_complete(method, message):
            self._release(raw, request_id, attempt=attempt)
            return

        if method == "tools/list":
            # contract row 2.6. The client's frame is NOT forwarded. One client request
            # becomes up to sixty four of ours and is answered once, here.
            self._client_list(request_id, attempt=attempt)
            return

        # contract row 2.16: refuse methods the selector has no row for.
        # `ping` is advertised by contract row 1.3, and a bare one carries nothing to scan
        # (contract row 2.14). A ping that carries params is read on the message
        # channel (see selector `_REQUEST_CHANNEL`). Everything else the
        # selector has no row for is refused here, which is fail closed and keeps
        # it away from upstream either way.
        if selector.refusal(method, REQUEST, origin=CLIENT) is not None:
            self._withhold(request_id, REASON_UNINSPECTED_METHOD, RULE_ADMISSION,
                           attempt=attempt)
            return

        # contract row 1.2, the CLIENT side. `handshake.negotiate` judges the version the
        # server answers with; the version the client OFFERS was never read, so
        # a `protocolVersion` of 7, null or a list went upstream and the
        # handshake began from a frame nobody had looked at. Only the TYPE is
        # refused: a string the supported set does not name still goes upstream,
        # because the server answers with a version it does support and the
        # client decides whether to go on. Withhold the request, answer it
        # once, then end the session the way an unsupported answer does.
        if method == "initialize" and not self._offer_is_text(message):
            self._withhold(request_id, handshake.UNSUPPORTED_PROTOCOL,
                           RULE_PROTOCOL, attempt=attempt)
            self._close(handshake.UNSUPPORTED_PROTOCOL, RULE_PROTOCOL, None,
                        kind="PROTOCOL_VERSION_UNSUPPORTED")
            return

        approved_under = None
        if method == "tools/call":
            # Read BEFORE the approval is asked, so anything that moves
            # the approval after this point is seen at the handoff.
            approved_under = self._approval_stamp()
            blocked = self._approval_reason(message)
            if blocked is not None:
                # contract row 5.2. Before any scan, because a call we may not make is not
                # a call whose contents are interesting.
                if blocked == REASON_STATE_IO_ERROR:
                    self._withhold(request_id, blocked, RULE_RESOURCE,
                                   attempt=attempt)
                    self._close_on_state_fault()
                    return
                self._withhold(request_id, blocked, RULE_APPROVAL,
                               attempt=attempt)
                return

        # The content bound is a bound on CONTENT, not on the direction it happens to
        # be travelling. It applies to calls as well as results: a client request
        # carrying more than the cap would otherwise go to the worker and then to the
        # server, and the limit that exists to stop an unbounded scan would be
        # reachable by sending the bytes the other way.
        #
        # Refused BEFORE inspection, because the point of the bound is that the
        # scan never runs on that much input.
        #
        # Counted over `bound_surface`, as the notification side is: the surface a
        # scan reads, `params` and any member beside the envelope, so an oversized
        # extra member is counted like the rest.
        over = bounds.check_content(
            selector.bound_bytes(selector.bound_surface(method, message)))
        if over:
            # This refusal (#168, #179) must pass this call's admitted
            # attempt, so it settles the correct generation; omitting it would
            # use the default None.
            self._withhold(request_id, over.reason, over.rule,
                           budget=over.budget, attempt=attempt)
            return

        self._inspect(raw, message, method, request_id=request_id,
                      attempt=attempt, approved_under=approved_under)

    # ── contract rows 2.6 and 2.7, and the list flow ─────────────────────────────────

    def _client_list(self, request_id, *, attempt=None):
        """Re-list in our own namespace, scan every page, then decide.

        The attempt is threaded because every refusal below is this
        attempt's own answer and `_client_request` has it in scope at the one
        call site. A refusal left at the default of None would lose the rule on
        the whole list flow, silently, because the parameter has a default.
        """
        if self.control is None:
            self._withhold(request_id, REASON_APPROVAL_REQUIRED, RULE_APPROVAL,
                           attempt=attempt)
            return
        outcome = activation.activate(
            self.approvals,
            list_pages=self._pager(),
            scan=self.page_scan,
            server_identity=self.server_identity or getattr(
                self.approvals, "server_id", None))

        if not outcome.activated and outcome.provenance == REASON_STATE_IO_ERROR:
            # Our own state failed, so this id is refused as
            # a resource fault and the session ends: every later list would fail
            # the same way and no approval can ever be made from here.
            self._state_fault = outcome.detail
            self._withhold(request_id, REASON_STATE_IO_ERROR, RULE_RESOURCE,
                           attempt=attempt)
            self._close_on_state_fault()
            return

        if not outcome.activated:
            # contract row 5.2. The provenance travels: APPROVAL_REQUIRED describes a
            # server nobody approved, DESCRIPTOR_CHANGED one that moved, and a
            # scan reason describes what its descriptors carried. Collapsing
            # them would tell an operator the wrong thing to do next.
            self._withhold(request_id, outcome.provenance or
                           REASON_APPROVAL_REQUIRED, RULE_APPROVAL,
                           attempt=attempt,
                           rule_ids=getattr(outcome, "rule_ids", ()))
            return

        found = outcome.snapshot
        # contract row 2.7's gate, and it is defence in depth rather than a second
        # decision: a successful activation has already committed this exact
        # sha as the active snapshot, so this can only refuse if the store
        # moved between the two calls. The mutation that removes it is
        # therefore equivalent on every reachable path, which is written down
        # here rather than left as an open survivor in a mutation report.
        blocked = self.approvals.may_deliver_list(found.sha256)
        if blocked is not None:
            self._withhold(request_id, blocked, RULE_APPROVAL,
                           attempt=attempt)
            return

        self._approved_tools = dict(found.tools)
        self._gate_ever = True
        # The SUCCESS caller takes and confirms its wire obligation like the three
        # REFUSAL callers in this method, because take/confirm live in the callers and
        # not in `_to_client`: an approved list delivered without taking it would be
        # answered twice under a receipt failure. Success is a response like any
        # other: take, deliver, confirm.
        owed = (attempt.token if attempt is not None
                and attempt.request_id == request_id
                else self.session.obligation_for(request_id))
        if not self.session.take_obligation(owed):
            return
        self._to_client({"jsonrpc": "2.0", "id": request_id,
                         "result": {"tools": self._tools_of(found)}})
        self._answered(owed, final=True)
        # contract row 6.1. Delivering the answer is not settling the item. Left pending,
        # the teardown still owes this id a refusal and the client receives a
        # SECOND answer to a request it has already had answered, which is the
        # one thing the row forbids in either direction.
        self.session.settle_from(CLIENT, request_id, REASON_CLEAN,
                                 RULE_APPROVAL)
        self._record("SETTLED", reason_code=REASON_CLEAN, rule=RULE_APPROVAL,
                     forwarded=False)

    def _answer_ping(self, request_id, *, attempt=None):
        """The empty result for a ping, written by the proxy: take the obligation, deliver, confirm, settle."""
        owed = (attempt.token if attempt is not None
                and attempt.request_id == request_id
                else self.session.obligation_for(request_id))
        if not self.session.take_obligation(owed):
            return
        self._to_client({"jsonrpc": "2.0", "id": request_id, "result": {}})
        self._answered(owed, final=True)
        self.session.settle_from(CLIENT, request_id, REASON_CLEAN, RULE_APPROVAL)
        self._record("SETTLED", reason_code=REASON_CLEAN, rule=RULE_APPROVAL,
                     forwarded=False)

    def _pager(self):
        from .control import ControlTimeout

        pager = self.control.pager("tools/list")

        def request(cursor):
            try:
                return pager(cursor)
            except ControlTimeout:
                # A server that stops answering is not a short tool list. The
                # collector reads this as an unusable page and refuses, and
                # no prefix is activated.
                return None
        return request

    @staticmethod
    def _tools_of(found):
        tools = []
        for page in found.pages:
            tools.extend(page.get("tools") or [])
        return tools

    def _scan_page(self, page):
        """Every page, on the api_response channel it arrived on."""
        binding = {"digest": hashlib.sha256(
                       json.dumps(page, sort_keys=True).encode()).hexdigest(),
                   "channel": selector.API_RESPONSE,
                   "generation": 1,
                   "invocation_token": uuid.uuid4().hex}
        held = selector.content_bytes(page)
        with inspection.reading_a_tool_listing():
            result = self.scan(page, channel=selector.API_RESPONSE,
                               binding=binding, content_bytes=held)
        try:
            worker.validate(result, binding=binding, held_content_bytes=held,
                            catalog=self.catalog)
        except worker.Invalid:
            return {"accepted": False, "status": "exception",
                    "inspection_complete": False, "decision": "review",
                    "findings": [], "check_pin": "error"}
        return dict(result, check_pin=self._pin_outcome(page))

    def _pin_outcome(self, page):
        """Contract row 1.1's helper adaptation for `check_pin`, over one page of tools.

        The adapter converts the helper's own return into an explicit outcome
        rather than reading None as "nothing to say": None from an applicable
        helper is `clean`, a deny is `deny`, an ask is `ask`, and an exception
        is `error`. Contract row 5.3(c) then requires clean for every tool, so an ask
        holds the activation rather than passing it.

        The name is QUALIFIED before the call, per contract row 1.1: `check_pin` ignores
        anything that is not `mcp__<server>__<tool>`, so handing it a bare wire
        name would make every tool non-applicable and return None, and reading
        THAT as clean is the exact misreading the row names.
        """
        from .. import firewall

        try:
            pins = firewall.load_pins(self._pin_path())
            worst = "clean"
            for tool in page.get("tools") or []:
                name = tool.get("name")
                if not isinstance(name, str):
                    return "error"
                # The SAME id the store pinned under. Qualifying with a
                # different one makes every lookup miss and every tool read as
                # unpinned, which is an "ask" that looks exactly like a server
                # nobody has seen before.
                qualified = "mcp__%s__%s" % (self._server_short(), name)
                decision = firewall.check_pin(qualified, tool, pins)
                if decision is None:
                    continue
                action = getattr(decision, "action", None)
                if action == "deny":
                    return "deny"
                worst = "ask"
            return worst
        except Exception:
            return "error"

    def _server_short(self):
        return str(getattr(self.approvals, "server_id", None)
                   or self.server_identity or "server")[:8]

    def _pin_path(self):
        root = getattr(self.approvals, "root", None)
        return pathlib.Path(root or ".") / "pins.json"

    # ── notifications ──────────────────────────────────────────────────────

    def _client_notification(self, raw, message, method):
        """A notification has no response, whatever we decide about it,
        so the only two outcomes are forwarded or dropped with a receipt."""
        if selector.refusal(method, REQUEST, origin=CLIENT) is not None:
            self._record("SETTLED", reason_code=REASON_UNINSPECTED_METHOD,
                         rule=RULE_ADMISSION, forwarded=False)
            return
        if method == "notifications/cancelled":
            # contract row 6.5. Honoured, not merely forwarded. The id is retired BEFORE
            # any release, the client gets its one answer now, and the late
            # result is discarded rather than delivered to a caller that has
            # already been told the request is over.
            self._cancel(message)
            return
        # DEFAULT DENY BEFORE APPROVAL. Every client notification except the handshake's own is dropped, with one
        # receipt, while the gate is shut: it would otherwise reach a server nobody has approved. (A cancel is
        # honoured above and never forwarded.) No activation is started from a notification.
        if (method not in PRE_APPROVAL_CLIENT_NOTIFICATIONS
                and not self._gate_is_open(activate=False)):
            self._record("SETTLED", reason_code=REASON_APPROVAL_REQUIRED,
                         rule=RULE_APPROVAL, forwarded=False)
            return
        if selector.zero_leaves_is_complete(method, message):
            self._release(raw, NO_ID)  # attempt-exempt: a notification has no id and gets no response, so admission is never called and there is no attempt
            return
        # The content bound on the notification side. `_client_request` refuses a frame over
        # the content bound before any scan; a notification that went straight to
        # `_inspect` would be scanned and forwarded oversized. It has no
        # response to give, so it is dropped like an unknown notification above:
        # one receipt carrying the budget, nothing to either side.
        over = bounds.check_content(
            selector.bound_bytes(selector.bound_surface(method, message)))
        if over:
            self._record("SETTLED", reason_code=over.reason, rule=over.rule,
                         budget=over.budget, forwarded=False)
            return
        self._inspect(raw, message, method, request_id=NO_ID)  # attempt-exempt: same, a notification has no id to answer

    def _cancel(self, message):
        params = message.get("params")
        target = params.get("requestId") if isinstance(params, dict) else None
        if target is None and not (isinstance(params, dict)
                                   and "requestId" in params):
            return
        if not framing.valid_id(target):
            # Not a string, a number or null, so it names no request, and a
            # list or an object cannot be a key of the sets below. A cancel is
            # a notification and is owed no answer; there is nothing to cancel.
            return
        if not self.session.was_issued(target, origin=CLIENT):
            # No request with this id was ever admitted, so there is nothing to
            # cancel, and recording it would grow the tables below by one entry
            # for every id a peer cares to invent.
            return
        # Accepted in the session, under ITS lock, so a reader
        # parked at the handoff sees the epoch move and re-derives. The writer
        # never waits on that reader.
        deferred = self.session.accept_cancellation(target, origin=CLIENT)
        self._record("CANCEL_ACCEPTED", id_type=type(target).__name__)
        if deferred:
            # The call is being written upstream right now. Answering
            # here would tell the client "cancelled" before the bytes leave;
            # `_release` finishes this cancel once the write has returned.
            return
        self._finish_cancel(target)

    def _finish_cancel(self, target):
        if self.session.is_settling(target, origin=CLIENT):
            # The item has left `_pending` and its answer is in the
            # reader's hands, NOT the client's. Settling it here would be the
            # second answer contract row 6.1 forbids, and returning early -- which is what
            # the `expects` test below used to do -- treated it as already
            # delivered and let the original cross. The cancellation is
            # recorded (above) and stays AUTHORITATIVE: `_release_gate` turns
            # the crossing into this client's one answer at the handoff.
            return
        if not self.session.expects(target, origin=CLIENT):
            return
        # session.cancel TOMBSTONES the id, which is the part that matters:
        # without it the late result arrives for an id nothing is waiting on,
        # the pump reads that as unsolicited and closes MALFORMED_UPSTREAM, and
        # the client is told its cancelled request failed on a protocol fault.
        # contract row 6.5 calls a late answer to a cancelled id DISCARDED_LATE, and the
        # session stays serviceable.
        self.session.cancel(target, origin=CLIENT)
        body = envelope.withheld(
            request_id=target, reason_code=REASON_REQUEST_CANCELLED,
            rule=RULE_ADMISSION, accepted=False, status="cancelled",
            inspection_complete=False, inspected_utf8_bytes=0,
            observed_content_bytes=0, elapsed_ms=0, catalog=self.catalog)
        owed = self.session.obligation_for(target)
        if not self.session.take_obligation(owed):
            return
        self._to_client(body)
        self._answered(owed, final=True)
        self._record("SETTLED", reason_code=REASON_REQUEST_CANCELLED,
                     rule=RULE_ADMISSION, forwarded=False)

    # ── the held path ──────────────────────────────────────────────────────

    def _inspect(self, raw, message, method, *, request_id, attempt=None,
                 approved_under=None):
        channel = selector.channel_for(method, REQUEST)
        params = selector.client_surface(method, message)
        held_bytes = selector.content_bytes(params)

        binding = {
            "digest": hashlib.sha256(raw).hexdigest(),
            "channel": channel,
            "generation": 1,
            "invocation_token": uuid.uuid4().hex,
        }
        # A field named `kind` cannot go through `_record`: it forwards to
        # `record_or_stop(self, kind, **fields)`, whose first parameter is also
        # called `kind`, so the call would receive two values for `kind` and
        # raise TypeError.
        if not self._record("HOLD_ENTERED"):
            return
        if not self._record("SCAN_STARTED", method=method):
            return

        # The INSPECTED SURFACE, not the frame. The client contract rows all name
        # `params`, and handing the scan the whole message would inspect our
        # own envelope and the id we are correlating on.
        result = self.scan(params, channel=channel, binding=binding,
                           content_bytes=held_bytes)
        try:
            worker.validate(result, binding=binding,
                            held_content_bytes=held_bytes,
                            catalog=self.catalog)
        except worker.Invalid:
            # contract row 4.2. A result we cannot believe is a fact about the scan, never
            # a verdict about the message, and reading an incoherent allow as
            # allow is how a scan that found the thing forwards it anyway.
            self._record_unusable(result)
            self._settle_withheld(request_id, REASON_SCAN_EXCEPTION,
                                  RULE_RESOURCE, attempt=attempt)
            return

        # contract row 4.4(7) takes a DESCRIPTOR of the held message, not the message.
        # Handing it the raw frame makes `direction` and `is_request` absent,
        # the direction test false, and every outbound secret settles as the
        # weaker PROHIBITED_CONTENT while still looking blocked.
        held = {"direction": REQUEST,
                "is_request": request_id is not NO_ID,
                "method": method}
        settlement = policy.settle(result, held=held,
                                   held_content_bytes=held_bytes)
        self._record("SCAN_RESULT", accepted=settlement.accepted,
                     status=settlement.status,
                     inspection_complete=settlement.inspection_complete,
                     rule_ids=[r for r in settlement.rule_ids
                               if r in self.catalog],
                     inspected_bytes=result.get("inspected_utf8_bytes", 0),
                     observed_bytes=result.get("observed_content_bytes", 0))

        if settlement.reason == REASON_CLEAN:
            self._release(raw, request_id, attempt=attempt,
                          approved_under=approved_under)
            return
        self._settle_withheld(request_id, settlement.reason, settlement.rule,
                              attempt=attempt, settlement=settlement,
                              result=result)

    # ── the two exits ──────────────────────────────────────────────────────

    def _release(self, raw, request_id, *, attempt=None, approved_under=None):
        """The authorisation is durable BEFORE the first original byte
        leaves, so there is no moment where the payload is gone and the record
        of letting it go is not there.

        A request whose cancellation the client has already been
        answered for is never forwarded. The session decides, inside its
        settlement owner, and `_cancel` has already written SETTLED and the
        client's one answer, so this adds neither.
        """
        if request_id is NO_ID:
            self._forward(raw, request_id, attempt)
            return
        # A call approved against descriptors or an approval record
        # that moved before this point is withheld with its one answer. The
        # record half is read here; the descriptor half is decided with the
        # claim, under the authority lock `accept_invalidation` takes.
        descriptors_at = None
        if approved_under is not None:
            descriptors_at, record_at = approved_under
            if record_at != self._approval_stamp()[1]:
                # A revision the session never holds, so the gate says moved.
                descriptors_at = -1
        decision = self.session.request_release_decision(
            request_id, origin=CLIENT, admitted_under=descriptors_at)
        if decision == REASON_REQUEST_CANCELLED:
            return
        if decision == REASON_DESCRIPTOR_CHANGED:
            self._withhold(request_id, REASON_DESCRIPTOR_CHANGED, RULE_APPROVAL,
                           attempt=attempt)
            return
        # The gate's answer was a claim. A cancel accepted while it is
        # held was recorded and not answered; it is answered here, after the
        # write, so its answer never precedes the call it cancels.
        # After the write ATTEMPT, returned or raised: a write that
        # raised has still ended, and the cancel the client sent is owed its
        # one answer either way (R66). The exception leaves as before.
        try:
            self._forward(raw, request_id, attempt)
        finally:
            if self.session.end_request_release(request_id, origin=CLIENT):
                self._finish_cancel(request_id)

    def _forward(self, raw, request_id, attempt):
        try:
            self.log.authorise_release(self._token(request_id, attempt),
                                       write=lambda: self.upstream_write(raw))
        except receipts.ReceiptIOError:
            self._receipt_failure(request_id)
            return
        self._record("WRITE_COMPLETE", bytes=len(raw))
        self._record("SETTLED", reason_code=REASON_CLEAN, rule=RULE_ADMISSION,
                     forwarded=True)

    def _settle_withheld(self, request_id, reason, rule, *, attempt=None,
                         settlement=None,
                         result=None):
        if request_id is NO_ID:
            # contract row 2.13. Dropped with a receipt, and no acknowledgement, because a
            # notification has no response to put one in.
            self._record("SETTLED", reason_code=reason, rule=rule,
                         forwarded=False)
            return
        self._withhold(request_id, reason, rule, attempt=attempt,
                       settlement=settlement,
                       result=result)

    def _withhold(self, request_id, reason, rule, *, attempt=None,
                  settlement=None, result=None, budget=None, rule_ids=None):
        # THE BODY IS BUILT FIRST so the two cases can be one if/else and the take can
        # sit at the top level, where it plainly dominates the write. A take inside the
        # claim branch with the write outside it dominates only because the other path
        # happens to return -- true, but invisible to any analysis that does not model
        # returns, and exactly a take hidden in a branch. Making the code obviously
        # correct beats making the gate clever enough to follow it.
        #
        # Building the body earlier costs nothing: it is pure construction from the
        # arguments, and every claim and take still happens before a single byte is
        # written.
        result = result or {}
        body = envelope.withheld(
            request_id=request_id,
            reason_code=reason,
            rule=rule,
            budget=budget,
            accepted=bool(settlement.accepted) if settlement else False,
            status=settlement.status if settlement else "not_run",
            inspection_complete=(bool(settlement.inspection_complete)
                                 if settlement else False),
            inspected_utf8_bytes=result.get("inspected_utf8_bytes", 0),
            observed_content_bytes=result.get("observed_content_bytes", 0),
            elapsed_ms=result.get("elapsed_ms", 0),
            rule_ids=(settlement.rule_ids if settlement
                       else (rule_ids or ())),
            catalog=self.catalog,
            **self._approval_hint(reason))
        # TAKE, do not assume. If this obligation is already
        # someone else's -- the payer has it, or a close drained it -- there is
        # nothing here to answer and writing anyway is the second frame.
        # `_to_client` keeps the one argument a test control stubs it with,
        # so the ownership call sits beside it rather than inside it.
        # THE ORDER OF THE TWO REPAIRS (#168's ownership take, #179's typed
        # refusal), and getting it wrong is silent. The ownership take (below)
        # returns before anything is recorded, which would swallow #179's typed
        # refusal whole: a `_withhold` for an item nobody owns would write NO
        # receipt at all instead of exactly one SETTLEMENT_REFUSED, which
        # #179's own row catches. Both repairs are right; composed in the wrong
        # order one eats the other.
        #
        # So the no-owner case is decided FIRST, because the ownership gate is
        # about a COMPETING WRITER for an obligation this attempt owns, and on
        # this path there is no attempt to own one. The client still gets the
        # frame #179 writes here, and the receipt still says the settlement
        # was refused.
        if attempt is None or attempt.request_id != request_id:
            self._to_client(body)  # to-client-exempt: nobody owns this item, so there is no obligation to take, and this branch returns before the take below
            # NO ATTEMPT, NO SETTLEMENT -- the typed refusal, verbatim from
            # #179's reasoning below.
            self._record("SETTLEMENT_REFUSED", reason_code=reason, rule=rule,
                         reason="no_attempt", forwarded=False)
            return
        # CLAIM THE ITEM BEFORE THE ANSWER IS WRITTEN. A
        # withheld request is never forwarded, so a response carrying its id
        # is unsolicited -- but only if the item has stopped being pending by
        # the time that response arrives.
        self.session.claim_for_local_answer(attempt.token)
        # R-168-R12. THE SINGLE ACQUIRE, over both sets,
        # before a byte moves. It keeps the name `take_delivery` because
        # test controls hook that attribute to drive the reuse race; the
        # plumbing gives way, not the control.
        if not self.session.take_delivery(attempt.token):
            return
        # Already acquired above, in the claim branch, as one operation.
        owed = attempt.token
        # The cause is committed BEFORE the bytes, so a
        # close that wins the race while `_to_client` is paused inside the sink
        # settles this item with the cause the client was actually told. The
        # settlement itself still happens after the write, because #179's bound
        # row requires an answer mid-write to stay outstanding.
        self.session.commit_local_cause(attempt.token, reason, rule)
        self._to_client(body)
        self._answered(owed, final=True)
        # contract row 6.1. The held item is settled here and not merely answered, so the
        # correlation table releases the id. Leaving it pending makes the next
        # legitimate use of that id look like a duplicate and closes the
        # session on the client for our own bookkeeping.
        # By the OWNED token. `settle_from` recomputed the
        # current generation, so an older withheld attempt resuming after a
        # newer one was admitted on the same id popped the newer entry and
        # settled ITS generation: the new request lost its debt. A stale token
        # settles nothing and says so.
        self.session.settle_attempt(attempt.token, reason, rule)
        # EXACTLY ONE TERMINAL, and it is written here.
        self._record("SETTLED", reason_code=reason, rule=rule,
                     forwarded=False)

    def _refuse_unparsed(self, frame):
        """One error where JSON-RPC allows one, with a null id because
        there is no id we can trust, then the session closes. A frame we could
        not parse is not a frame we may resynchronise after."""
        self._to_client(envelope.withheld(  # to-client-exempt: an unparsed frame has a null id and no correlation, so no obligation exists to take
            request_id=None, reason_code=frame.reason, rule=frame.rule,
            budget=frame.budget, accepted=False, status="not_run",
            inspection_complete=False, inspected_utf8_bytes=0,
            observed_content_bytes=0, elapsed_ms=0, catalog=self.catalog))
        self._close(frame.reason, frame.rule, frame.budget, kind=frame.kind)

    def _answer_close(self, closed, request_id):
        reason, rule = closed
        self._to_client(envelope.withheld(  # to-client-exempt: the close took delivery of each retained obligation in its own walk before handing it here, so taking again would refuse its own frame
            request_id=None, reason_code=reason, rule=rule, accepted=False,
            status="not_run", inspection_complete=False,
            inspected_utf8_bytes=0, observed_content_bytes=0, elapsed_ms=0,
            catalog=self.catalog))

    def _receipt_failure(self, request_id):
        """Best effort, bounded, and never claimed durable, because it is
        being sent by something that has just discovered it cannot write
        anything down."""
        if request_id is NO_ID:
            return
        # A DELIVERY PATH, so it takes like the others. Writing
        # without taking left the obligation on the books, and the payer -- run
        # by the very receipt failure this frame is reporting -- answered the
        # same request a second time (RS09). Every path that puts an answer on
        # the wire owns it first.
        owed = self.session.obligation_for(request_id)
        if not self.session.take_obligation(owed):
            return
        self._to_client(envelope.withheld(
            request_id=request_id, reason_code=REASON_RECEIPT_IO_ERROR,
            rule=RULE_RESOURCE, accepted=False, status="not_run",
            inspection_complete=False, inspected_utf8_bytes=0,
            observed_content_bytes=0, elapsed_ms=0, catalog=self.catalog))
        self.session.answered_on_the_wire(owed, final=True)

    # ── plumbing ───────────────────────────────────────────────────────────

    def _approval_stamp(self):
        """What a call's approval is read under: the session's
        descriptor revision and the approval record's own revision."""
        return (self.session.descriptor_revision(),
                getattr(self.approvals, "revision", None))

    def _approval_reason(self, message):
        """No store is no approval. A gate that opens when its authority is
        missing is not a gate."""
        if not self.approvals:
            return REASON_APPROVAL_REQUIRED
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or not name:
            # A tool name is a non-empty string. Anything else, a missing name
            # included, names no approved tool, cannot be looked up in the
            # tables below, and must not start the activation (which writes a
            # control request upstream) on its way to being refused.
            return REASON_APPROVAL_REQUIRED
        self._activate_once()
        if self._state_fault is not None:
            return REASON_STATE_IO_ERROR
        # The descriptor sha comes from the snapshot this session ACTIVATED,
        # not from an argument a caller supplies. contract row 5.2 admits a call when the
        # tool's descriptor matches the approved one, and a sha handed in from
        # outside would let the caller answer the question being asked.
        known = self._approved_tools.get(name) if name else None
        return self.approvals.may_call(name,
                                       known or self.descriptor_sha_for(name))

    def _activate_once(self):
        """Contract row 5.3's activation, run on the first admission rather than at the
        literal first frame.

        The row says at session start. Doing it on the first call that needs it
        is equivalent for the property that matters, since no call is admitted
        before a committed activation either way, and it avoids listing a
        server for a client that only ever pings. The deviation is written here
        rather than left for a reader to infer from the absence of a call in
        serve.py.
        """
        if self.control is None or not self.approvals:
            return
        if self._activated and self._activated_sha == self._record_sha():
            # Activated already, against the record that is still on disk.
            return
        # contract row 5.3 says at session start AND whenever the approval record changes
        # on disk. Both halves matter and both were missing. Without the retry,
        # a session that started before a human approved anything never
        # notices the approval and refuses for ever. Without the re-read, a
        # record edited underneath us keeps admitting calls against a snapshot
        # nobody approved any more, which is the revocation doing nothing.
        self._activated = True
        self._activated_sha = self._record_sha()
        self._approved_tools = {}
        outcome = activation.activate(
            self.approvals, list_pages=self._pager(), scan=self.page_scan,
            server_identity=self.server_identity or getattr(
                self.approvals, "server_id", None))
        if outcome.activated:
            self._approved_tools = dict(outcome.snapshot.tools)
            self._gate_ever = True
        elif outcome.provenance == REASON_DESCRIPTOR_CHANGED:
            # ONLY an actual revoke is assigned. Re-assigning the CURRENT value on every
            # other failure would be read by the setter as a revoke: a route already revoked
            # would accept a second invalidation that never happened, bumping the
            # epoch again, and with the durable record it would write one too.
            # Nothing is lost by not re-assigning: the session's revoke is
            # sticky, so the release barrier already refuses everything.
            self._invalidated = outcome.provenance
        elif outcome.provenance == REASON_STATE_IO_ERROR:
            self._state_fault = outcome.detail

    def _gate_is_open(self, *, activate=True):
        """True only while the approval store says a committed activation holds for the record on disk now.

        `activate=True` (a client request) may run the activation once when an approval record exists, so a
        session that starts after a human approved is not refused for ever. A reader thread and a notification
        never pass it: the activation waits on the reader and must not be started from it. No store, no
        record, a revoke, or a record that moved since the activation = shut.
        """
        if self._invalidated_reason is not None or not self.approvals:
            return False
        if activate and self._record_sha() is not None:
            self._activate_once()
        try:
            opened = self.approvals.may_proceed() is None
        except Exception:
            return False
        if opened:
            self._gate_ever = True
        return opened

    def _record_sha(self):
        """What the approval record on DISK says right now.

        Read every time rather than cached, because the whole point of a
        revocation is that it happens without asking us.
        """
        try:
            record, bad = self.approvals._record_or_reason()
        except Exception:
            return None
        if bad or record is None:
            return None
        return record.get("snapshot_sha256")

    def _close(self, reason, rule, budget, *, kind):
        # pump.Session owns the teardown and exposes it privately. A public
        # close belongs on Session and is owed, and it is not added here
        # because that module is under review and this is not the change to
        # put in front of it.
        self.session._close(reason, "the client frame could not be trusted",
                            rule=rule, budget=budget, kind=kind)

    def _answered_for(self, raw, owed=None):
        """Confirm the obligation a released frame answered: the bytes MOVED.

        Idempotent, and `final` is the half that matters: the take before the
        authorisation is reversible, this is not. The token comes from the
        reader rather than from the frame, because the frame's id names an
        item and not an attempt. A test control locates this
        statement by AST, so the name stays whatever it is handed.
        """
        if owed is not None:
            self.session.answered_on_the_wire(owed, final=True)

    def _id_of(self, raw):
        """The id a released frame answers, or the sentinel when it answers none.

        A notification carries no `id` key, and `b""` is the reader saying
        nothing crosses -- neither is an answer. A null id IS one.
        """
        if not raw:
            return _NO_FRAME_ID
        try:
            message = json.loads(raw)
        except ValueError:
            return _NO_FRAME_ID
        if isinstance(message, dict) and "id" in message:
            return message["id"]
        return _NO_FRAME_ID

    def _to_client(self, body):
        """Keep one argument, because tests substitute this method with a
        one-argument sink to watch what reaches the client; a second parameter
        would make that substitute raise TypeError (the same constraint as the
        `_handoff` signature).

        The obligation a local answer discharges is therefore confirmed by the
        CALLER, which is the party that knows its token, immediately before
        calling this. `_withhold` and `_cancel` both do.
        """
        self.client_write((json.dumps(body, separators=(",", ":"), allow_nan=False) + "\n")
                          .encode("utf-8"))
        self._record("FRAME_OUT", direction="upstream_to_client",
                     raw_len=len(json.dumps(body)))

    def _answered(self, token, *, final=False):
        """This attempt's answer is committed to the sink; `final` once it
        moved."""
        if token is not None:
            self.session.answered_on_the_wire(token, final=final)

    def _close_on_state_fault(self):
        """Pay first, then close, as the receipt fault does
        below; the literal is kept so test_t4_contract's sweep reads it."""
        self._pay_bounded_refusals()
        self.session._close(
            "STATE_IO_ERROR",
            self._state_fault or "the proxy's state could not be written",
            rule=RULE_RESOURCE, kind="CAPTURE_IO_ERROR")

    def _pay_bounded_refusals(self):
        """One bounded RECEIPT_IO_ERROR to every client still owed a frame.

        Contract row 9.4's answer, finally given on every path rather than
        one. A receipt failure anywhere -- the scan events, the first
        settlement, the release authorisation, the fsync inside it -- used to
        end with the session closed and, for most of those sites, ZERO frames
        for a client still blocked on its request. The close could not help:
        the record had already been retired, so there was no obligation to
        retain, and `_release_inbound` will not release what it cannot
        authorise.

        NOT A BLANKET REFUSAL ON EVERY FAILURE, which would be the wrong fix.
        It pays what is OWED and nothing else, so a failure to record
        completion AFTER a frame has crossed pays nobody, and an id paid once is never paid
        twice however many later writes fail.

        Written straight to the sink: no receipt, no authorisation, never
        claimed durable. It is being sent by a component that has just
        discovered it cannot write anything down.
        """
        if self._paying:
            # `_to_client` records, a record fails, and the failure lands back
            # here. The flag makes the second pass a drop rather than a
            # recursion -- and these frames go out through `client_write`
            # directly for the same reason.
            return
        self._paying = True
        try:
            # TAKEN ONE AT A TIME, UNDER THE OWNER, and never
            # from a snapshot. The old loop read the whole list and marked each
            # entry afterwards, so a real cancellation could answer an id while
            # this payer was paused holding a stale copy -- and the payer then
            # paid it again. Taking IS the claim, so nothing held here can go
            # stale in the hand.
            while True:
                owed = self.session.take_next_unanswered()
                if owed is None:
                    break
                request_id = owed[2]
                confirmed = False
                try:
                    self.client_write((json.dumps(envelope.withheld(
                        request_id=request_id,
                        reason_code=REASON_RECEIPT_IO_ERROR,
                        rule=RULE_RESOURCE, accepted=False, status="not_run",
                        inspection_complete=False, inspected_utf8_bytes=0,
                        observed_content_bytes=0, elapsed_ms=0,
                        catalog=self.catalog), separators=(",", ":"))
                        + "\n").encode("utf-8"))
                    # The bytes have moved: confirm, and no give-back may
                    # resurrect this one.
                    self.session.answered_on_the_wire(owed, final=True)
                    confirmed = True
                finally:
                    if not confirmed:
                        # The sink failed. The obligation was taken and not
                        # discharged, so it goes back on the books rather than
                        # vanishing with the attempt to pay it.
                        self.session.owe_again(owed)
        finally:
            self._paying = False

    def _record_unusable(self, result):
        """The SCAN_RESULT for a result `worker.validate` refused, every field
        named here: the closed key rule (#172) forbids splicing a mapping into
        a row, so the two shapes are two calls, not one dict."""
        status, cause = _unusable(result)
        if cause is None:
            return self._record("SCAN_RESULT", accepted=False,
                                inspection_complete=False, status=status)
        return self._record("SCAN_RESULT", accepted=False,
                            inspection_complete=False, status=status,
                            detector_status=cause)

    def _record(self, event, **fields):
        """Every receipt goes through here so a log that cannot be written
        stops the session rather than being noticed later.

        The parameter is `event` and not `kind` because `kind` is one of the
        allowlisted FIELDS, and a signature that shadows a field name makes the
        call that passes it a TypeError rather than a receipt.
        """
        stop = self.log.record_or_stop(event, **fields)
        if stop.stopped:
            # A log that cannot be written is a session that is mediating with nothing
            # written down, and that must not continue: a caller who checks the return
            # value stops one step, and every caller who does not carries on with no
            # record at all, so the session is closed here.
            #
            # `_close` is idempotent on the session, so the first failed
            # receipt decides the cause and the ones that follow it -- there
            # are always several, because a failed log fails every write --
            # cannot relabel it.
            # PAY FIRST, then close. The close records what the
            # SESSION still owes; this pays what the CLIENT is still owed, and
            # on the release paths those are not the same set -- the record is
            # retired by then and the client has had nothing.
            self._pay_bounded_refusals()
            self.session._close(
                REASON_RECEIPT_IO_ERROR,
                "the receipt log could not be written, so the session cannot "
                "say what it did",
                rule=RULE_RESOURCE, kind="RECEIPT_WRITE_FAILED")
        return not stop.stopped

    def _token(self, request_id, attempt=None, *, token=None):
        """ID AND GENERATION.

        Hashing the id alone gave two attempts on one id the same release
        token, so a receipt could not say which attempt a release belonged to
        -- the same id-only key as everything else this round, in the one place
        that is supposed to be evidence.

        `token=` takes a raw obligation token for the
        one caller that holds the token WITHOUT an Attempt: `_release_inbound`
        gets it from `obligation_of_last_yield`, because the reader is what
        knows which obligation a frame discharges. It used to hash the literal
        marker "inbound", so the one receipt that exists to say WHAT WAS
        ANSWERED named nothing -- the id-only key again, wearing no id at all.
        the receipt equals the wire.
        """
        if token is not None:
            owned = token
        else:
            owned = (attempt.token if attempt is not None
                     and attempt.request_id == request_id else request_id)
        return hashlib.sha256(repr(owned).encode()).hexdigest()[:16]
