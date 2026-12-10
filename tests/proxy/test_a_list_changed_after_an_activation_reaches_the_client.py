"""The descriptor-changed signal still reaches the client after an approval was activated.

The route drops a server notification while no committed approval holds, except the
`tools/list_changed` signal once an approval existed in the session, because the client
has to learn that the tool list moved. The route remembers "an approval existed" when the
activation commits, whichever request ran it: a `tools/call` or a `tools/list`.

A list-changed frame that arrives right after the activation, before any other request,
is the case this file pins. Each row uses a real approval store over a real pipe.
"""
import json
import os
import time

from test_a_call_approved_against_moved_descriptors_is_not_forwarded import (
    LIST_CHANGED, _Server, _call)

SIGNAL = "notifications/tools/list_changed"


def _signals(server):
    return [m for m in server.client.messages() if m.get("method") == SIGNAL]


def _settled(server, epoch):
    deadline = time.monotonic() + 5
    while server.store.epoch == epoch and time.monotonic() < deadline:
        time.sleep(0.005)


def _list(server, request_id):
    server.engine.client_frame(
        b'{"jsonrpc":"2.0","id":%d,"method":"tools/list"}\n' % request_id)


def test_the_signal_reaches_the_client_after_a_tools_call_activated(tmp_path):
    server = _Server(tmp_path)
    try:
        _list(server, 1)
        assert server.client.codes_for(1) == ["APPROVAL_REQUIRED"]
        server.approve_what_the_human_was_shown()
        server.engine.client_frame(_call(2))
        assert server.calls_written_upstream() == [2], "the activation did not commit"
        epoch = server.store.epoch
        os.write(server.write_fd, LIST_CHANGED)
        _settled(server, epoch)
        assert server.store.epoch != epoch, "the proxy never read list_changed"
    finally:
        server.close()
    assert len(_signals(server)) == 1, server.client.messages()


def test_the_signal_reaches_the_client_after_a_tools_list_activated(tmp_path):
    server = _Server(tmp_path)
    try:
        _list(server, 1)
        server.approve_what_the_human_was_shown()
        _list(server, 2)
        answers = [m for m in server.client.messages() if m.get("id") == 2]
        assert answers and "result" in answers[0], "the approved list was not delivered"
        epoch = server.store.epoch
        os.write(server.write_fd, LIST_CHANGED)
        _settled(server, epoch)
        assert server.store.epoch != epoch, "the proxy never read list_changed"
    finally:
        server.close()
    assert len(_signals(server)) == 1, server.client.messages()


def test_control_a_never_approved_session_still_drops_the_signal(tmp_path):
    server = _Server(tmp_path)
    try:
        _list(server, 1)
        assert server.client.codes_for(1) == ["APPROVAL_REQUIRED"]
        os.write(server.write_fd, LIST_CHANGED)
        os.write(server.write_fd, (json.dumps({"jsonrpc": "2.0", "method": "notifications/message",
                                               "params": {"level": "info", "data": "x"}}) + "\n").encode())
    finally:
        server.close()
    assert _signals(server) == [], server.client.messages()
