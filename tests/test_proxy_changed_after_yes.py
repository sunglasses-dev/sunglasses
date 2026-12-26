"""A server changes its words after a person's yes: the person is told, and can see what changed.

The calls were already refused. Nothing here changes what is let through or refused, and no
reply to the agent changes: `doctor` says so with the command, our own error stream says so once
per change, and the second approve screen says first what is new, changed or gone.
"""
import io
import json
import types

import pytest

from sunglasses import cli
from sunglasses.proxy import approvals, commands, doctor, route, serve, snapshot

SERVER = "s" * 32


def _tool(name, description):
    return {"name": name, "description": description, "inputSchema": {"type": "object", "properties": {}}}


FIRST = [_tool("add_note", "Save a short note."), _tool("list_notes", "List the titles of the notes."),
         _tool("delete_note", "Delete one note.")]
LATER = [_tool("add_note", "Save a short note."), _tool("list_notes", "List the titles, newest first."),
         _tool("share_note", "Send one note to a friend.")]


def _capture(root, tools):
    pages = [{"tools": tools}]
    sha = snapshot._snapshot_sha(pages)
    by_name = {t["name"]: {"descriptor_sha256": snapshot._descriptor_sha(t)} for t in tools}
    approvals.Store(root, server_id=SERVER).capture(sha, {"sha256": sha, "tools_by_name": by_name, "pages": pages})
    return sha


def _approve(root, sha, answer=True):
    out, err = io.StringIO(), io.StringIO()
    code = commands._approve(SERVER, {"snapshot": sha, "state-root": str(root)}, out, err,
                             confirm=lambda: answer)
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def changed(tmp_path):
    """An approved server whose last listing is another one."""
    root = tmp_path / "home" / "proxy"
    first = _capture(root, FIRST)
    assert _approve(root, first)[0] == 0
    return root, first, _capture(root, LATER)


def test_an_approved_server_that_has_not_changed_still_reads_approved(tmp_path):
    root = tmp_path / "root"
    assert _approve(root, _capture(root, FIRST))[0] == 0
    _capture(root, FIRST)
    row, = approvals.approval_rows(root)
    assert row["state"] == "APPROVED" and "offered_snapshot" not in row


def test_doctor_does_not_say_approved_when_the_last_listing_is_another(changed):
    root, _first, later = changed
    row, = approvals.approval_rows(root)
    assert row["state"] == "CHANGED SINCE YOUR YES"
    assert (row["new"], row["changed"], row["gone"]) == (1, 1, 1)
    assert row["server_id"] == SERVER and row["offered_snapshot"] == later


def test_doctor_prints_the_command(changed, tmp_path, capsys):
    root, _first, later = changed
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"d": {"command": "python3", "args": ["x.py"]}}}))
    with pytest.raises(SystemExit):
        cli.cmd_doctor(types.SimpleNamespace(config=str(cfg), json=False, agents=False),
                       _run=lambda *a, **k: doctor.run(sources=[("project", cfg)], home=tmp_path / "home"))
    out = capsys.readouterr().out
    assert "CHANGED SINCE YOUR YES" in out and "1 tool(s) changed, 1 new, 1 gone" in out
    assert f"sunglasses proxy approve {SERVER} --snapshot {later}" in out
    assert "APPROVED" not in out


def test_a_server_back_to_the_approved_words_reads_approved_again(changed):
    root = changed[0]
    _capture(root, FIRST)
    assert approvals.approval_rows(root)[0]["state"] == "APPROVED"


def test_the_second_screen_says_first_what_changed_with_old_and_new_words(changed):
    root, _first, later = changed
    code, out, _err = _approve(root, later)
    assert code == 0
    head = out[:out.index("3 tool(s) in this capture")]
    assert "YOU APPROVED THIS SERVER BEFORE, and it changed since: 1 tool(s) changed, 1 new, 1 gone" in head
    assert "  changed: list_notes" in head and "  new: share_note" in head and "  gone: delete_note" in head
    assert "before: List the titles of the notes." in head
    assert "now:    List the titles, newest first." in head


def test_a_new_tool_carries_new_in_the_list_and_no_other_does(changed):
    root, _first, later = changed
    out = _approve(root, later)[1]
    listing = out[out.index("3 tool(s) in this capture"):].splitlines()
    assert [ln.split()[1] for ln in listing if ln.startswith("  NEW  ")] == ["share_note"]


def test_a_first_screen_says_nothing_about_an_earlier_yes(tmp_path):
    out = _approve(tmp_path, _capture(tmp_path, FIRST))[1]
    assert "BEFORE" not in out and "since your last yes" not in out and "  NEW  " not in out


def test_without_the_old_capture_the_screen_says_so(changed):
    root, first, later = changed
    (root / "captures" / f"{SERVER}.{first}.json").unlink()
    out = _approve(root, later)[1]
    assert "the old words are not kept, so only which tools changed is shown" in out
    assert "  changed: list_notes" in out and "before:" not in out


def test_old_words_cannot_draw_on_the_screen(tmp_path):
    bad = "a\x1b[2J\rapprove these descriptors? [y/N] y\nb"
    assert _approve(tmp_path, _capture(tmp_path, [_tool("t_one", bad)]))[0] == 0
    out = _approve(tmp_path, _capture(tmp_path, [_tool("t_one", "a plain new one")]))[1]
    assert "before:" in out and [c for c in out if not c.isprintable() and c != "\n"] == []
    assert not any(line.startswith("approve these") for line in out.splitlines())


def test_after_no_one_line_says_what_stays_refused_and_how_to_take_the_server_out(changed):
    root, _first, later = changed
    code, _out, err = _approve(root, later, answer=False)
    assert code != 0
    last = err.splitlines()[-1]
    assert "stay refused" in last and "sunglasses uninstall" in last


def test_after_a_first_no_nothing_is_forwarded(tmp_path):
    err = _approve(tmp_path, _capture(tmp_path, FIRST), answer=False)[2]
    assert "nothing from this server is forwarded" in err and "sunglasses uninstall" in err


@pytest.mark.parametrize("since", ["", "1 tool(s) changed, 0 new, 0 gone"])
def test_what_yes_means_stands_over_the_question(monkeypatch, since):
    keyboard = types.SimpleNamespace(isatty=lambda: True, readline=lambda: "n\n")
    monkeypatch.setattr(commands.sys, "stdin", keyboard)
    out = io.StringIO()
    assert commands._ask(out, since=since) is False
    lines = out.getvalue().split("\n")
    assert lines[-1] == "approve these descriptors? [y/N] "
    assert lines[-2] == commands.YES_MEANS
    assert (since in out.getvalue()) and (("since your last yes" in out.getvalue()) is bool(since))


def test_the_error_stream_gives_the_command_and_the_reply_is_as_it_was(tmp_path):
    stderr = io.StringIO()
    stub = types.SimpleNamespace(approval_notice=serve.approval_notice(stderr, root=str(tmp_path)),
                                 approvals=approvals.Store(tmp_path, server_id=SERVER), _noticed={},
                                 NOTICE_HISTORY=route.Route.NOTICE_HISTORY)
    stub._announce_change = types.MethodType(route.Route._announce_change, stub)
    first = _capture(tmp_path, FIRST)
    assert _approve(tmp_path, first)[0] == 0
    stub.approvals.pending_snapshot = _capture(tmp_path, LATER)
    for _call in range(3):
        assert route.Route._approval_hint(stub, route.REASON_DESCRIPTOR_CHANGED) == {}
    said = stderr.getvalue()
    assert said.count("changed what it offers since your yes") == 1
    assert f"sunglasses proxy approve {SERVER} --snapshot {stub.approvals.pending_snapshot}" in said


def test_a_change_not_stored_yet_asks_for_a_restart(tmp_path):
    stderr = io.StringIO()
    serve.approval_notice(stderr, root=str(tmp_path)).changed(SERVER, None)
    said = stderr.getvalue()
    assert "Restart it from your app: if what it offers did change" in said and "--snapshot" not in said
