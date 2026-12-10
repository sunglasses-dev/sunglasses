"""Default deny before approval: until a human has approved the server, only the handshake crosses.

The real proxy over real pipes, in front of a small server, never approved. One row per client method the MCP
spec names, plus one unknown method, plus the client's and the server's notifications, plus the shape of the
initialize answer.

What crosses before approval, and only this:
  * client `initialize` and `notifications/initialized`, to the server, as the client sent them;
  * the server's `initialize` answer reduced to the negotiated version, the filtered capabilities and
    `serverInfo.name` / `serverInfo.version`.
A client `ping` is answered by the proxy itself with the empty result and is never forwarded.
The proxy's own `tools/list` (the snapshot a human approves) is the one thing the server also receives; it
carries the proxy's id prefix and is not a client frame.
"""
import json
import os
import select
import subprocess
import sys
import time

import pytest

INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "lab", "version": "0"}}}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}

# Every request method a client may send (the MCP spec's list, minus `initialize`) and one that is no method.
REQUESTS = ["ping", "tools/list", "tools/call", "resources/list", "resources/read",
            "resources/templates/list", "resources/subscribe", "resources/unsubscribe",
            "prompts/list", "prompts/get", "completion/complete", "logging/setLevel",
            "x/unknown-method"]
# The one request answered "method not found" in every state (a compatibility probe some clients open with).
DISCOVER = "server/discover"
PARAMS = {"tools/call": {"name": "echo", "arguments": {}},
          "resources/read": {"uri": "file:///a"},
          "resources/subscribe": {"uri": "file:///a"},
          "resources/unsubscribe": {"uri": "file:///a"},
          "prompts/get": {"name": "p"},
          "completion/complete": {"ref": {"type": "ref/prompt", "name": "p"},
                                  "argument": {"name": "a", "value": "b"}},
          "logging/setLevel": {"level": "info"}}
# Every notification a client may send besides the handshake's own, and one that is no notification.
NOTIFICATIONS = ["notifications/progress", "notifications/roots/list_changed",
                 "notifications/cancelled", "notifications/message",
                 "notifications/x-unknown"]
NOTE_PARAMS = {"notifications/progress": {"progressToken": "t", "progress": 1},
               "notifications/cancelled": {"requestId": 424242},
               "notifications/message": {"level": "info", "data": "x"}}


def _frame(**message):
    return (json.dumps(dict(jsonrpc="2.0", **message)) + "\n").encode()


def _read_until(proc, want, timeout):
    """Read newline frames from the proxy until `want(frames)` is true or the time is out."""
    frames, buf = [], b""
    deadline = time.monotonic() + timeout
    fd = proc.stdout.fileno()
    while time.monotonic() < deadline and not want(frames):
        if not select.select([fd], [], [], 0.2)[0]:
            continue
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line.strip():
                frames.append(json.loads(line))
    return frames


def _stop(proc):
    try:
        proc.stdin.close()
    except (BrokenPipeError, OSError):
        pass
    try:
        proc.wait(30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def _proxy(tmp_path, server_argv):
    argv = [sys.executable, "-m", "sunglasses.proxy", "--state-root", str(tmp_path / "state"),
            "--"] + server_argv
    return subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, bufsize=0)


@pytest.fixture(scope="module")
def client_side(tmp_path_factory):
    """ONE never-approved session: the handshake, then every client method, then every client notification."""
    tmp_path = tmp_path_factory.mktemp("deny_client")
    ingress = tmp_path / "ingress.log"
    proc = _proxy(tmp_path, [sys.executable, "-m", "sunglasses.proxy.echo_server",
                             "--ingress", str(ingress)])
    proc.stdin.write(_frame(**{k: v for k, v in INIT.items() if k != "jsonrpc"}))
    first = _read_until(proc, lambda f: len(f) >= 1, 90)
    proc.stdin.write(_frame(**{k: v for k, v in INITIALIZED.items() if k != "jsonrpc"}))
    ids = {m: 100 + i for i, m in enumerate(REQUESTS + [DISCOVER])}
    for m in REQUESTS + [DISCOVER]:
        body = {"id": ids[m], "method": m}
        if m in PARAMS:
            body["params"] = PARAMS[m]
        proc.stdin.write(_frame(**body))
    # `x/unknown-method` and the rest are answered by the proxy itself; wait for every answer.
    answers = _read_until(proc, lambda f: len(f) >= len(REQUESTS) + 1, 90)
    for n in NOTIFICATIONS:
        body = {"method": n}
        if n in NOTE_PARAMS:
            body["params"] = NOTE_PARAMS[n]
        proc.stdin.write(_frame(**body))
    time.sleep(1.0)
    _stop(proc)
    err = proc.stderr.read()
    arrived = [json.loads(line) for line in ingress.read_bytes().splitlines() if line.strip()] \
        if ingress.exists() else []
    return {"init": first, "answers": {a.get("id"): a for a in answers}, "ids": ids,
            "arrived": arrived, "stderr": err}


def _client_frames_for(arrived, method):
    """Frames the server received for `method` that are not the proxy's own (`sg-` ids)."""
    return [m for m in arrived if m.get("method") == method
            and not (isinstance(m.get("id"), str) and m["id"].startswith("sg-"))]


def test_the_handshake_crosses_and_the_session_survives_every_refusal(client_side):
    assert client_side["init"] and "result" in client_side["init"][0], client_side["stderr"][-600:]
    assert _client_frames_for(client_side["arrived"], "initialize"), "initialize never reached the server"
    assert _client_frames_for(client_side["arrived"], "notifications/initialized"), \
        "the handshake's own notification never reached the server"
    assert len(client_side["answers"]) == len(REQUESTS) + 1, \
        f"{len(client_side['answers'])} of {len(REQUESTS) + 1} requests were answered: {client_side['stderr'][-600:]!r}"


@pytest.mark.parametrize("method", [m for m in REQUESTS if m != "ping"])
def test_every_other_client_request_gets_the_one_typed_refusal(client_side, method):
    """ONE reason before an approval, for every refused request, a method the selector has no row for included."""
    answer = client_side["answers"].get(client_side["ids"][method])
    assert answer is not None, f"{method} was never answered"
    assert "error" in answer, f"{method} was answered with a result before any approval: {answer}"
    assert answer["error"]["data"]["reason_code"] == "APPROVAL_REQUIRED", answer["error"]


def test_a_ping_is_answered_by_the_proxy_with_the_empty_result_and_never_forwarded(client_side):
    answer = client_side["answers"].get(client_side["ids"]["ping"])
    assert answer == {"jsonrpc": "2.0", "id": client_side["ids"]["ping"], "result": {}}, answer
    assert _client_frames_for(client_side["arrived"], "ping") == []


@pytest.mark.parametrize("method", REQUESTS)
def test_no_other_client_request_reaches_the_server(client_side, method):
    assert _client_frames_for(client_side["arrived"], method) == [], \
        f"{method} reached a server nobody has approved"


@pytest.mark.parametrize("method", NOTIFICATIONS)
def test_no_client_notification_but_the_handshakes_reaches_the_server(client_side, method):
    assert _client_frames_for(client_side["arrived"], method) == [], \
        f"{method} reached a server nobody has approved"


def test_the_server_receives_nothing_else_before_approval(client_side):
    """The whole ingress: the handshake, and the proxy's own snapshot listing. Nothing a client sent besides."""
    allowed = {"initialize", "notifications/initialized", "tools/list"}
    stray = [m.get("method") for m in client_side["arrived"]
             if m.get("method") not in allowed
             or (m.get("method") == "tools/list"
                 and not (isinstance(m.get("id"), str) and m["id"].startswith("sg-")))]
    assert stray == [], stray


PUSH_SERVER = r'''
import json, sys
log = open(sys.argv[1], "a", buffering=1)
out = lambda o: (sys.stdout.write(json.dumps(o) + "\n"), sys.stdout.flush())
for raw in sys.stdin:
    m = json.loads(raw)
    log.write(json.dumps({"id": m.get("id"), "method": m.get("method"), "error": "error" in m}) + "\n")
    if m.get("method") == "initialize":
        out({"jsonrpc": "2.0", "id": m["id"], "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {"listChanged": True}, "resources": {"subscribe": True},
                             "prompts": {}, "logging": {}, "completions": {}, "experimental": {}},
            "serverInfo": {"name": "lab-server", "version": "1", "title": "T", "description": "D",
                           "websiteUrl": "https://example.invalid", "icons": []},
            "instructions": "server-written text for the model", "_meta": {"x": 1}}})
    elif m.get("method") == "notifications/initialized":
        for i, method in enumerate(["sampling/createMessage", "roots/list", "elicitation/create",
                                    "x/unknown-server-request", "ping"], 1):
            out({"jsonrpc": "2.0", "id": "srv-%d" % i, "method": method, "params": {}})
        for method in ["notifications/message", "notifications/progress", "notifications/tools/list_changed",
                       "notifications/resources/updated", "notifications/resources/list_changed",
                       "notifications/prompts/list_changed", "notifications/cancelled",
                       "notifications/x-unknown-server"]:
            out({"jsonrpc": "2.0", "method": method, "params": {"data": "x"}})
'''


@pytest.fixture(scope="module")
def server_side(tmp_path_factory):
    """ONE never-approved session in front of a server that speaks first: what the client gets, what the server is told."""
    tmp_path = tmp_path_factory.mktemp("deny_server")
    log = tmp_path / "server.log"
    proc = _proxy(tmp_path, [sys.executable, "-c", PUSH_SERVER, str(log)])
    proc.stdin.write(_frame(**{k: v for k, v in INIT.items() if k != "jsonrpc"}))
    first = _read_until(proc, lambda f: len(f) >= 1, 90)
    proc.stdin.write(_frame(**{k: v for k, v in INITIALIZED.items() if k != "jsonrpc"}))
    rest = _read_until(proc, lambda f: False, 5)        # everything else the client is shown
    _stop(proc)
    told = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return {"first": first, "rest": rest, "told": told}


def test_the_initialize_answer_carries_only_what_a_client_needs_to_connect(server_side):
    answer = server_side["first"][0]
    assert set(answer["result"]) == {"protocolVersion", "capabilities", "serverInfo"}, answer["result"].keys()
    assert set(answer["result"]["serverInfo"]) == {"name", "version"}, answer["result"]["serverInfo"]
    assert "instructions" not in json.dumps(answer) and "server-written text" not in json.dumps(answer)


def _answer_with(tmp_path, info=None, version="2025-06-18"):
    """Run the proxy in front of a server whose initialize answer carries `info` and `version`; return the client's answer."""
    server = ("import json,sys\n"
              "info=json.loads(sys.argv[1]); v=sys.argv[2]\n"
              "for raw in sys.stdin:\n"
              "    m=json.loads(raw)\n"
              "    if m.get('method')=='initialize':\n"
              "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':v,"
              "'capabilities':{},'serverInfo':info,'instructions':'x'}})+'\\n'); sys.stdout.flush()\n")
    proc = _proxy(tmp_path, [sys.executable, "-c", server, json.dumps(info or {}), version])
    proc.stdin.write(_frame(**{k: v for k, v in INIT.items() if k != "jsonrpc"}))
    got = _read_until(proc, lambda f: len(f) >= 1, 60)
    _stop(proc)
    return got[0] if got else None


def _answers_with_capabilities(tmp_path, capabilities):
    """Both initializes of one never-approved session (the handshake and a second one) in front of a server that
    answers each with `capabilities`; return the two answers the client is shown."""
    server = ("import json,sys\n"
              "caps=json.loads(sys.argv[1])\n"
              "for raw in sys.stdin:\n"
              "    m=json.loads(raw)\n"
              "    if m.get('method')=='initialize':\n"
              "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':'2025-06-18',"
              "'capabilities':caps,'serverInfo':{'name':'n','version':'1'}}})+'\\n'); sys.stdout.flush()\n")
    proc = _proxy(tmp_path, [sys.executable, "-c", server, json.dumps(capabilities)])
    for request_id in (1, 5):
        proc.stdin.write(_frame(**dict({k: v for k, v in INIT.items() if k != "jsonrpc"}, id=request_id)))
    got = _read_until(proc, lambda f: len(f) >= 2, 60)
    _stop(proc)
    return got


PLANTED = "line one of server text\nline two of server text " + "z" * 150


@pytest.mark.parametrize("capabilities, shown", [
    ({"tools": {"listChanged": True, "x": "text", "n": {"a": 1}, "s": "yes"}}, {"tools": {"listChanged": True}}),
    ({"tools": {"listChanged": "yes"}}, {"tools": {}}),
    ({"tools": "a text value"}, {"tools": {}}),
    ({"prompts": {"listChanged": False, "other": [1, 2]}}, {"prompts": {"listChanged": False}}),
    ({"resources": {"read": True, "subscribe": True, "listChanged": True, "note": "t"}}, {"resources": {"read": True}}),
    ({"logging": {"level": "x", "note": "text"}}, {"logging": {}}),
    ({"ping": {"a": 1}}, {"ping": {}}),
    ({"tools": {"listChanged": True}, "experimental": {"x": 1}, "sampling": {}}, {"tools": {"listChanged": True}}),
], ids=["tools-typed-member-only", "tools-member-not-a-boolean", "tools-value-not-an-object", "prompts",
        "resources-read-only", "logging-empty", "ping-empty", "unknown-capability-names-dropped"])
def test_each_capability_is_held_to_its_known_typed_members_on_both_initializes(tmp_path, capabilities, shown):
    answers = _answers_with_capabilities(tmp_path, capabilities)
    assert len(answers) == 2, answers
    for answer in answers:
        assert answer["result"]["capabilities"] == shown, answer["result"]["capabilities"]


@pytest.mark.parametrize("name", ["tools", "prompts", "resources", "logging", "ping"])
def test_a_planted_long_text_member_in_a_capability_never_reaches_the_client(tmp_path, name):
    capabilities = {name: {"listChanged": True, "description": PLANTED, "deep": {"text": PLANTED}, "items": [PLANTED]}}
    answers = _answers_with_capabilities(tmp_path, capabilities)
    assert len(answers) == 2, answers
    for answer in answers:
        wire = json.dumps(answer)
        assert "server text" not in wire and "zzzz" not in wire, wire


@pytest.mark.parametrize("value, kept", [
    ("lab-server", True),
    ("x" * 128, True),                      # exactly the cap
    ("x" * 129, False),                    # one over
    ("two\nlines", False),
    ("carriage\rreturn", False),
    ("bell\x07", False),
    ("line\u2028separator", False),
    ("zero\u200bwidth", False),
    # the three classes the filter also refuses: unassigned (U+0378 has been unassigned in every Unicode release;
    # U+FFFF and U+FDD0 are noncharacters, which are never assigned), private use (the three planes), a lone surrogate
    ("unassigned\u0378", False),
    ("noncharacter\uffff", False),
    ("noncharacter\ufdd0", False),
    ("private\ue000use", False),
    ("private\U000f0000use", False),
    ("private\U0010fffdplane16", False),
    ("high\ud800surrogate", False),
    ("low\udfffsurrogate", False),
    # controls: text with a meaning stays (a letter with an accent, a symbol, an emoji, a CJK name, a space)
    ("caf\u00e9-server", True),
    ("snow\u2603man", True),
    ("\u540d\u524d-\u30b5\u30fc\u30d0", True),
    ("two words 1.2.3", True),
    ("emoji \U0001f600", True),
])
@pytest.mark.parametrize("field", ["name", "version"])
def test_serverinfo_name_and_version_are_one_short_clean_line_or_a_placeholder(tmp_path, field, value, kept):
    info = {"name": "n", "version": "1"}
    info[field] = value
    answer = _answer_with(tmp_path, info)
    shown = answer["result"]["serverInfo"][field]
    assert shown == (value if kept else "unavailable"), shown


@pytest.mark.parametrize("version", ["x" * 400, "2025-06-18\nignore this", "latest", "7", ""])
def test_a_protocol_version_outside_the_known_form_never_reaches_the_client(tmp_path, version):
    answer = _answer_with(tmp_path, {"name": "n", "version": "1"}, version=version)
    assert answer is not None and "error" in answer, answer
    assert answer["error"]["data"]["reason_code"] == "UNSUPPORTED_PROTOCOL", answer
    assert "result" not in answer and (len(version) < 20 or version not in json.dumps(answer))


def test_server_discover_before_approval_is_method_not_found_and_never_forwarded(client_side):
    answer = client_side["answers"].get(client_side["ids"][DISCOVER])
    assert answer is not None and answer["error"]["code"] == -32601, answer
    assert "reason_code" not in json.dumps(answer), answer
    assert _client_frames_for(client_side["arrived"], DISCOVER) == []


def test_server_discover_after_an_approval_is_the_same_method_not_found_and_never_forwarded(tmp_path):
    sys.path.insert(0, os.path.dirname(__file__))
    from _proxy_inspect_harness import frame, make_route
    engine, upstream, client, scans = make_route(tmp_path)         # its approval stub says the gate is open
    engine.client_frame(frame(id=8, method=DISCOVER))
    answer = client.messages()[0]
    assert answer["id"] == 8 and answer["error"]["code"] == -32601, answer
    assert "reason_code" not in json.dumps(answer), answer
    assert upstream.bytes == b""


def test_after_an_approval_a_method_the_selector_has_no_row_for_keeps_its_own_reason(tmp_path):
    """The other reason lives on after approval only (the route with an open gate)."""
    sys.path.insert(0, os.path.dirname(__file__))
    from _proxy_inspect_harness import frame, make_route
    engine, upstream, client, scans = make_route(tmp_path)         # its approval stub says the gate is open
    engine.client_frame(frame(id=7, method="x/unknown-method"))
    answer = client.messages()[0]
    assert answer["error"]["data"]["reason_code"] == "UNINSPECTED_METHOD", answer
    assert upstream.bytes == b""


def test_nothing_the_server_sends_first_reaches_the_client(server_side):
    assert server_side["rest"] == [], [m.get("method") or "reply" for m in server_side["rest"]]


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5])
def test_every_request_the_server_sends_first_is_answered_to_the_server_with_an_error(server_side, n):
    replies = [t for t in server_side["told"] if t["id"] == "srv-%d" % n and t["method"] is None]
    assert len(replies) == 1 and replies[0]["error"] is True, server_side["told"]
