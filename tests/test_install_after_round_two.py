"""The named-client install's file writes: the folders checked on the way to a client's file are looked at again just before the file is
replaced, the descriptor of the checked folder is the one written through, the lock files are owner-only, a default install writes the
record fields it always had, and an ordinary command whose arguments only look like our launch words is wrapped as it is on main.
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


def _watch_temporary_files(monkeypatch):
    """Record every open of a `.sg-` temporary file: (the name, whether it was opened relative to a folder descriptor)."""
    real, seen = os.open, []

    def spy(path, flags, mode=0o777, *, dir_fd=None):
        if os.path.basename(str(path)).startswith(".sg-") and "records" not in str(path):
            seen.append((str(path), dir_fd is not None))
        return real(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", spy)
    return seen


@pytestmark_link
@pytest.mark.skipif(not install_clients._walks_by_descriptor(), reason="this system does not open folders by descriptor")
def test_the_temporary_file_is_made_in_the_folder_that_was_checked_even_when_the_folder_is_swapped_at_that_moment(tmp_path, monkeypatch):
    # The swap happens after the check and before the temporary file is made (the name is chosen at that step). With the second look
    # also taken out, the write still lands in the folder that was checked, and nothing is ever opened in the folder behind the link.
    proj, home, elsewhere, body = _cursor_project(tmp_path)
    path = install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    real_token = install.secrets.token_hex
    monkeypatch.setattr(install.secrets, "token_hex", lambda n: (_swap_in_a_link(proj, elsewhere), real_token(n))[1])
    monkeypatch.setattr(install, "_folders_still_checked", lambda p: None)
    seen = _watch_temporary_files(monkeypatch)
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(tmp_path / "records"))
    assert seen and all(by_descriptor for _, by_descriptor in seen)
    assert (elsewhere / "mcp.json").read_bytes() == body and sorted(p.name for p in elsewhere.iterdir()) == ["mcp.json"]
    assert "x-sunglasses" in json.loads((proj / ".cursor-real" / "mcp.json").read_text())["mcpServers"]["probe"]


@pytestmark_link
@pytest.mark.skipif(not install_clients._walks_by_descriptor(), reason="this system does not open folders by descriptor")
def test_a_swap_at_that_moment_is_refused_and_leaves_the_checked_folder_as_it_was(tmp_path, monkeypatch):
    proj, home, elsewhere, body = _cursor_project(tmp_path)
    path = install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    real_token = install.secrets.token_hex
    monkeypatch.setattr(install.secrets, "token_hex", lambda n: (_swap_in_a_link(proj, elsewhere), real_token(n))[1])
    seen = _watch_temporary_files(monkeypatch)
    with pytest.raises(install.ConfigConflict, match="changed after it was checked"):
        install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(tmp_path / "records"))
    assert seen and all(by_descriptor for _, by_descriptor in seen)
    assert (elsewhere / "mcp.json").read_bytes() == body and sorted(p.name for p in elsewhere.iterdir()) == ["mcp.json"]
    assert (proj / ".cursor-real" / "mcp.json").read_bytes() == body and sorted(p.name for p in (proj / ".cursor-real").iterdir()) == ["mcp.json"]


@pytestmark_link
def test_the_same_swap_by_path_writes_into_the_folder_behind_the_link(tmp_path, monkeypatch):
    # The control: with the descriptor and the second look both taken out, the swap sends the write behind the link, and the temporary
    # file is opened by a path. This is what the two rows above prevent.
    proj, home, elsewhere, body = _cursor_project(tmp_path)
    path = install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    _swap_in_a_link(proj, elsewhere)
    monkeypatch.setattr(install, "_folders_still_checked", lambda p: None)
    monkeypatch.setattr(install, "_checked_folder_fd", lambda p: None)
    seen = _watch_temporary_files(monkeypatch)
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(tmp_path / "records"))
    assert seen and not any(by_descriptor for _, by_descriptor in seen)
    assert (elsewhere / "mcp.json").read_bytes() != body


@pytestmark_link
def test_a_folder_swapped_for_another_real_folder_between_the_sampling_and_the_open_is_refused(tmp_path, monkeypatch):
    # The identity sampled by path and the folder the descriptor opens must be the same folder. Here the folder is swapped for another real
    # one right after it is sampled, and put back after the check: the final look by path would see the sampled identity again.
    proj, home, other, body = _cursor_project(tmp_path)
    real_identity = install_clients._folder_identity
    swapped = []

    def sample_then_swap(folder):
        ident = real_identity(folder)
        if folder.name == ".cursor" and not swapped:
            swapped.append(1)
            (proj / ".cursor").rename(proj / ".cursor-parked")
            other.rename(proj / ".cursor")
        return ident

    monkeypatch.setattr(install_clients, "_folder_identity", sample_then_swap)
    with pytest.raises(install_clients.ClientTargetRefused, match="another folder when it was opened"):
        install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    assert (proj / ".cursor" / "mcp.json").read_bytes() == body      # the folder that was swapped in was not written to


@pytestmark_link
def test_a_folder_that_could_not_be_sampled_by_its_path_is_refused_when_it_opens(tmp_path, monkeypatch):
    # No sample is not a match: the folder that opened is accepted only when the path check saw the same folder.
    proj, home, _, body = _cursor_project(tmp_path)
    monkeypatch.setattr(install_clients, "_folder_identity", lambda folder: None)
    with pytest.raises(install_clients.ClientTargetRefused, match="could not be checked by its path"):
        install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    assert (proj / ".cursor" / "mcp.json").read_bytes() == body


def _rerender_setup(tmp_path):
    proj, home, _, body = _cursor_project(tmp_path)
    path = install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    seen = path.read_bytes()
    moved = (json.dumps({"mcpServers": {"probe": ENTRY, "later": {"command": "x"}}}) + "\n").encode()
    path.write_bytes(moved)      # the file moved after the caller read it
    return proj, path, seen, moved


def _staged(proj):
    return [p for p in (proj / ".cursor").iterdir() if p.name.startswith(".sg-")]


def test_a_changed_input_on_the_descriptor_route_is_refused_and_nothing_is_written_a_second_time(tmp_path):
    proj, path, seen, moved = _rerender_setup(tmp_path)
    rendered = []
    with install._render_from(path, seen, lambda current: rendered.append(current) or b'{"redone": true}\n'):
        with pytest.raises(install.ConfigConflict, match="Run the command again"):
            install._atomic_write(path, b'{"first": true}\n')
    assert rendered == []
    assert path.read_bytes() == moved
    assert sorted(p.name for p in (proj / ".cursor").iterdir()) == ["mcp.json"]


def test_a_stage_that_was_moved_out_of_the_folder_before_a_changed_input_is_refused_keeps_only_its_first_bytes(tmp_path, monkeypatch):
    proj, path, seen, moved = _rerender_setup(tmp_path)
    real = install._exclusive

    @contextlib.contextmanager
    def move_stage_then_lock(lock):
        _staged(proj)[0].rename(proj / "aside")
        with real(lock):
            yield

    monkeypatch.setattr(install, "_exclusive", move_stage_then_lock)
    with install._render_from(path, seen, lambda current: b'{"redone": true}\n'):
        with pytest.raises(install.ConfigConflict, match="Run the command again"):
            install._atomic_write(path, b'{"first": true}\n')
    assert path.read_bytes() == moved
    assert (proj / "aside").read_bytes() == b'{"first": true}\n'
    assert sorted(p.name for p in (proj / ".cursor").iterdir()) == ["mcp.json"]


def test_a_file_put_at_the_stage_name_before_the_rename_is_refused_and_left_where_it_is(tmp_path, monkeypatch):
    proj, path, _, _ = _rerender_setup(tmp_path)
    before = path.read_bytes()
    real = install._folders_still_checked

    def swap_then_check(p):
        staged = _staged(proj)[0]
        staged.rename(proj / "aside")
        staged.write_bytes(b"put there by somebody else")
        real(p)

    monkeypatch.setattr(install, "_folders_still_checked", swap_then_check)
    with pytest.raises(install.ConfigConflict, match="no longer the file that was written") as refused:
        install._atomic_write(path, b'{"first": true}\n')
    assert path.read_bytes() == before
    left = _staged(proj)
    assert len(left) == 1 and left[0].read_bytes() == b"put there by somebody else"      # the file somebody else put there is not removed
    assert left[0].name in str(refused.value)
    assert (proj / "aside").read_bytes() == b'{"first": true}\n'


def test_a_stage_that_is_gone_before_the_rename_is_refused_and_the_moved_file_is_untouched(tmp_path, monkeypatch):
    proj, path, _, _ = _rerender_setup(tmp_path)
    before = path.read_bytes()
    real = install._folders_still_checked

    def move_then_check(p):
        _staged(proj)[0].rename(proj / "aside")
        real(p)

    monkeypatch.setattr(install, "_folders_still_checked", move_then_check)
    with pytest.raises(install.ConfigConflict, match="is gone"):
        install._atomic_write(path, b'{"first": true}\n')
    assert path.read_bytes() == before
    assert (proj / "aside").read_bytes() == b'{"first": true}\n'
    assert sorted(p.name for p in (proj / ".cursor").iterdir()) == ["mcp.json"]


def test_a_stage_name_that_already_exists_is_never_removed(tmp_path, monkeypatch):
    proj, path, _, _ = _rerender_setup(tmp_path)
    taken = proj / ".cursor" / ".sg-aaaaaaaaaaaaaaaa.tmp"
    taken.write_bytes(b"somebody else's file")
    monkeypatch.setattr(install.secrets, "token_hex", lambda n: "a" * 16)
    with pytest.raises(install.ConfigIOError, match="cannot create a temporary file"):
        install._atomic_write(path, b'{"first": true}\n')
    assert taken.read_bytes() == b"somebody else's file"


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
