"""The named-client install's file writes: the folders checked on the way to a client's file are looked at again by path just before the
file is replaced, a folder that cannot be looked at by its path is not accepted, the lock files are owner-only, a default install writes
the record fields it always had, and an ordinary command whose arguments only look like our launch words is wrapped as it is on main.
"""
import contextlib
import json
import os
import pathlib
import sys

import pytest

from sunglasses import install, install_clients

ENTRY = {"command": "echo", "args": ["hi"]}


def _record(home, name):
    _, rec_path, _, _ = install._records_dir(str(home), name)
    return json.loads(pathlib.Path(rec_path).read_text())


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


@pytest.mark.skipif(sys.platform == "win32", reason="file modes are not owner-only bits on Windows")
def test_the_lock_files_and_their_folder_are_owner_only_even_when_an_earlier_build_made_them_wider(tmp_path):
    home = tmp_path / "records"
    locks = home / "proxy" / "locks"
    locks.mkdir(parents=True)
    os.chmod(str(locks), 0o755)
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert (locks.stat().st_mode & 0o777) == 0o700
    made = list(locks.glob("*.lock"))
    assert made and all((p.stat().st_mode & 0o777) == 0o600 for p in made)


# ── the scan workers the proxy starts ────────────────────────────────────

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
def test_a_folder_that_could_not_be_sampled_by_its_path_is_refused(tmp_path, monkeypatch):
    # A folder that cannot be looked at by its path is not accepted as checked.
    proj, home, _, body = _cursor_project(tmp_path)
    monkeypatch.setattr(install_clients, "_folder_identity", lambda folder: None)
    with pytest.raises(install_clients.ClientTargetRefused, match="could not be checked by its path"):
        install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    assert (proj / ".cursor" / "mcp.json").read_bytes() == body


# ── the server the proxy starts ──────────────────────────────────────────

def test_a_file_that_was_never_checked_has_nothing_pinned(tmp_path):
    path = tmp_path / "custom.json"
    path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(tmp_path / "records"))
    assert "x-sunglasses" in json.loads(path.read_text())["mcpServers"]["probe"]



def test_an_ordinary_command_whose_arguments_begin_with_the_launch_words_is_wrapped_and_given_back_as_on_main(tmp_path):
    home = tmp_path / "records"
    path = tmp_path / ".mcp.json"
    body = json.dumps({"mcpServers": {"probe": {"command": "echo", "args": ["-m", "sunglasses.proxy", "--", "hello"]}}}) + "\n"
    path.write_text(body)
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert "x-sunglasses" in json.loads(path.read_text())["mcpServers"]["probe"]
    install.uninstall(str(path), "probe", home=str(home))
    assert path.read_text() == body


def test_an_entry_written_by_hand_in_our_launch_form_with_no_marker_is_wrapped_again_as_on_main(tmp_path):
    # stated in the release text: only an entry that carries the marker is ours
    home = tmp_path / "records"
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"probe": {"command": sys.executable, "args": [*install.launch_args(), "--", "echo"]}}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    entry = json.loads(path.read_text())["mcpServers"]["probe"]
    assert "x-sunglasses" in entry
    assert entry["args"] == [*install.launch_args(), "--", sys.executable, *install.launch_args(), "--", "echo"]


def _run_cli_in_process(monkeypatch, capsys, argv):
    from sunglasses import cli
    monkeypatch.setattr(sys, "argv", ["sunglasses", *argv])
    try:
        cli.main()
        code = 0
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else 0
    return code, capsys.readouterr().out


@pytestmark_link
@pytest.mark.parametrize("verb", ["install", "uninstall"])
def test_a_checked_folder_swapped_for_another_folder_before_the_replace_is_refused_by_the_command_line(tmp_path, monkeypatch, capsys, verb):
    # The command line takes the path from `checked_client_config_path` and the writer asks for the folders of the string it is given. If
    # those two strings were not the same, the second look would find nothing pinned and the swap would pass without a word.
    proj, home, elsewhere, body = _cursor_project(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(proj)
    if verb == "uninstall":
        assert _run_cli_in_process(monkeypatch, capsys, ["install", "probe", "--client", "cursor"])[0] == 0
    config = proj / ".cursor" / "mcp.json"
    before = config.read_bytes()
    elsewhere_before = (elsewhere / "mcp.json").read_bytes()
    real = install._atomic_write

    def swap_then_write(path, data):                 # after everything was read and checked, at the moment of the write
        _swap_in_a_link(proj, elsewhere)
        return real(path, data)

    monkeypatch.setattr(install, "_atomic_write", swap_then_write)
    # Uninstall compares the bytes and the identity it read just before the rename, and that comparison also refuses a swapped folder, with
    # its own words. It is taken out here so that the row measures the folder pin and nothing else.
    monkeypatch.setattr(install, "_expect_unchanged", lambda *args, **kwargs: contextlib.nullcontext())
    code, out = _run_cli_in_process(monkeypatch, capsys, [verb, "probe", "--client", "cursor"])
    assert code == 2 and "changed after it was checked" in " ".join(out.split()), out
    assert (proj / ".cursor-real" / "mcp.json").read_bytes() == before                # the folder that was checked was not written
    assert (elsewhere / "mcp.json").read_bytes() == elsewhere_before                  # nor was the folder that was swapped in
    assert sorted(p.name for p in elsewhere.iterdir()) == ["mcp.json"]
