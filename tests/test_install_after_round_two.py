"""Four things an outside read of the named-client install found, each with a row that fails when its fix is taken out.

1. A value that only looks like our marker is the user's own variable on the default path, and the default install's record has the fields it
   always had.
2. A Gemini wrapper does not replace a SUNGLASSES_WRAPPER value the user put in the entry's env.
3. The scan workers the proxy starts are really started without the marker (the test starts the child and reads what it saw).
4. The folders checked on the way to a named client's file are looked at again just before the file is replaced.
"""
import json
import os
import pathlib
import sys

import pytest

from sunglasses import install, install_clients
from sunglasses.proxy import worker_process

ENTRY = {"command": "echo", "args": ["hi"]}
LOOKALIKE = json.dumps({"artifact": "demo", "sha256": "demo", "command": "echo"})
DIGEST_SHAPED = json.dumps({"artifact": "/x/y", "sha256": "a" * 64, "command": "/x/python"})


def _config(tmp_path, env_value):
    path = tmp_path / ".mcp.json"
    path.write_bytes((json.dumps({"mcpServers": {"probe": {**ENTRY, "env": {install.MARKER_ENV: env_value}}}}, indent=2) + "\n").encode())
    return path


def _record(home, name):
    _, rec_path, _, _ = install._records_dir(str(home), name)
    return json.loads(pathlib.Path(rec_path).read_text())


def test_a_value_shaped_like_the_marker_with_no_digest_does_not_stop_a_default_install(tmp_path):
    path, home = _config(tmp_path, LOOKALIKE), tmp_path / "records"
    before = path.read_bytes()
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert "x-sunglasses" in json.loads(path.read_text())["mcpServers"]["probe"]
    assert json.loads(path.read_text())["mcpServers"]["probe"]["env"] == {install.MARKER_ENV: LOOKALIKE}      # the user's value is left as it was
    install.uninstall(str(path), "probe", home=str(home))
    assert path.read_bytes() == before


def test_a_value_that_holds_a_digest_is_still_taken_for_ours_and_refused(tmp_path):
    path, home = _config(tmp_path, DIGEST_SHAPED), tmp_path / "records"
    before = path.read_bytes()
    with pytest.raises(install.ConfigConflict):
        install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert path.read_bytes() == before


def test_a_default_install_writes_a_record_with_the_fields_it_always_had(tmp_path):
    path, home = tmp_path / ".mcp.json", tmp_path / "records"
    path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert "servers_created" not in _record(home, "probe")


def test_a_record_says_servers_created_only_when_a_map_was_made(tmp_path):
    path, home = tmp_path / "settings.json", tmp_path / "records"
    path.write_text(json.dumps({"theme": "dark"}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home), argv=["echo", "hi"], create_map=True)
    assert _record(home, "probe")["servers_created"] is True


@pytest.mark.parametrize("value", ["test", "", LOOKALIKE])
def test_a_wrapper_for_gemini_does_not_replace_the_value_the_user_put_in_env(tmp_path, value):
    path, home = _config(tmp_path, value), tmp_path / "records"
    before = path.read_bytes()
    with pytest.raises(install.ConfigConflict, match="already has its own"):
        install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home), marker_in="env")
    assert path.read_bytes() == before


# ── the scan workers the proxy starts ────────────────────────────────────

def _parent_environment(monkeypatch, seen):
    monkeypatch.setenv("SUNGLASSES_WRAPPER", "fixture")
    monkeypatch.setenv("SUNGLASSES_REPORT_TOKEN", "token")
    monkeypatch.setenv("KEEP", "v")
    monkeypatch.setenv("EMPTY", "")
    monkeypatch.setenv("SEEN_FILE", str(seen))


def test_the_warm_scan_worker_is_started_without_the_marker(tmp_path, monkeypatch):
    seen = tmp_path / "warm.seen"
    _parent_environment(monkeypatch, seen)
    # The stand-in child says what it was given, then says `R` on the ready pipe it is handed, as the engine does once it is loaded.
    body = ("import os,sys;fd=int(sys.argv[sys.argv.index('--ready-fd')+1]);"
            "open(os.environ['SEEN_FILE'],'w').write(repr((os.environ.get('SUNGLASSES_WRAPPER'),os.environ.get('KEEP'),"
            "os.environ.get('EMPTY'),'SUNGLASSES_REPORT_TOKEN' in os.environ)));os.write(fd,b'R')")
    child, ready_r = worker_process._spawn([sys.executable, "-c", body])
    assert worker_process._await_ready(ready_r, 20000)
    child.wait(20)
    assert seen.read_text() == repr((None, "v", "", False))


def test_the_cold_scan_worker_is_started_without_the_marker(tmp_path, monkeypatch):
    seen = tmp_path / "cold.seen"
    _parent_environment(monkeypatch, seen)
    body = ("import os,sys;sys.stdin.read();"
            "open(os.environ['SEEN_FILE'],'w').write(repr((os.environ.get('SUNGLASSES_WRAPPER'),os.environ.get('KEEP'),"
            "os.environ.get('EMPTY'),'SUNGLASSES_REPORT_TOKEN' in os.environ)))")
    worker_process.run({"params": {}}, argv=[sys.executable, "-c", body],
                       binding={"digest": "d" * 64, "channel": "message", "generation": 1, "invocation_token": "tok"}, timeout_ms=20000)
    assert seen.read_text() == repr((None, "v", "", False))


# ── the folders checked on the way to a named client's file ──────────────

pytestmark_link = pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows")


def _cursor_project(tmp_path):
    proj, home, elsewhere = tmp_path / "proj", tmp_path / "home", tmp_path / "elsewhere"
    for d in (proj / ".cursor", home, elsewhere):
        d.mkdir(parents=True)
    body = (json.dumps({"mcpServers": {"probe": ENTRY}}, indent=2) + "\n").encode()
    (proj / ".cursor" / "mcp.json").write_bytes(body)
    (elsewhere / "mcp.json").write_bytes(body)
    return proj, home, elsewhere, body


def _swap_in_a_link(proj, elsewhere):
    (proj / ".cursor").rename(proj / ".cursor-real")
    (proj / ".cursor").symlink_to(elsewhere, target_is_directory=True)


@pytestmark_link
def test_a_folder_swapped_for_a_link_after_the_check_is_refused_before_the_write(tmp_path):
    proj, home, elsewhere, body = _cursor_project(tmp_path)
    path = install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    _swap_in_a_link(proj, elsewhere)
    with pytest.raises(install.ConfigConflict, match="changed after it was checked"):
        install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(tmp_path / "records"))
    assert (elsewhere / "mcp.json").read_bytes() == body
    assert sorted(p.name for p in elsewhere.iterdir()) == ["mcp.json"]      # no temporary file left in the folder the link points at


@pytestmark_link
def test_the_same_swap_without_the_second_look_writes_into_the_folder_behind_the_link(tmp_path, monkeypatch):
    # The control: with the look taken out the write lands in the other folder, which is what the row above stops.
    proj, home, elsewhere, body = _cursor_project(tmp_path)
    path = install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    _swap_in_a_link(proj, elsewhere)
    monkeypatch.setattr(install, "_folders_still_checked", lambda p: None)
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(tmp_path / "records"))
    assert (elsewhere / "mcp.json").read_bytes() != body


def test_a_file_that_was_never_checked_has_nothing_pinned(tmp_path):
    path = tmp_path / "custom.json"
    path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(tmp_path / "records"))
    assert "x-sunglasses" in json.loads(path.read_text())["mcpServers"]["probe"]
