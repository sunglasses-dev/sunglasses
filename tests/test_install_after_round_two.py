"""Four things an outside read of the named-client install found, each with a row that fails when its fix is taken out.

1. On the default path a SUNGLASSES_WRAPPER value is ours only when an install record in this home holds that exact text; a value that only
   looks like our marker (whatever its digest or artifact) is the user's own variable, and the default install's record has the fields it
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
A_DIGEST = "a" * 64
DIGEST_SHAPED = json.dumps({"artifact": "demo", "sha256": A_DIGEST, "command": "echo"})       # shaped like a marker, names no artifact of ours


def _ours(digest=A_DIGEST):
    """A marker value that names this package's proxy entry point, which is what an install of this package writes."""
    return json.dumps({"artifact": str(install.resolve_artifact().resolve()), "sha256": digest, "command": sys.executable})


def _recorded_marker(tmp_path, home):
    """What a real install writes: a Gemini-mode install of this package into its own file, with its record in `home`. Returns the env text."""
    path = tmp_path / "recorded.json"
    path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home), marker_in="env")
    return json.loads(path.read_text())["mcpServers"]["probe"]["env"][install.MARKER_ENV]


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


@pytest.mark.parametrize("value", [DIGEST_SHAPED, json.dumps({"artifact": "demo", "sha256": "A" * 64, "command": "echo"}),
                                   json.dumps({"artifact": "/x/y", "sha256": A_DIGEST, "command": "/x/python"}), _ours()])
def test_a_value_shaped_like_a_marker_that_no_record_in_this_home_holds_is_the_users_own_on_the_default_path(tmp_path, value):
    # The round three input (64 hex digits of one letter in place of "demo") and the round four one (this package's own entry point, written by
    # hand): no install here wrote them down, so they are the user's variable. It installs and undoes as it does on main.
    path, home = _config(tmp_path, value), tmp_path / "records"
    before = path.read_bytes()
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    wrapped = json.loads(path.read_text())["mcpServers"]["probe"]
    assert "x-sunglasses" in wrapped and wrapped["env"] == {install.MARKER_ENV: value}
    install.uninstall(str(path), "probe", home=str(home))
    assert path.read_bytes() == before


def _default_file_with(tmp_path, name, marker, **extra):
    path = tmp_path / ".mcp.json"
    path.write_bytes(json.dumps({"mcpServers": {name: {**ENTRY, **extra, "env": {install.MARKER_ENV: marker}}}}).encode())
    return path


def test_the_text_the_install_record_of_that_name_holds_is_ours_and_refused(tmp_path):
    # The control of the row above: the marker a real install wrote for `probe`, found in the entry `probe` of a default-route file.
    home = tmp_path / "records"
    marker = _recorded_marker(tmp_path, home)
    path = _default_file_with(tmp_path, "probe", marker)
    before = path.read_bytes()
    with pytest.raises(install.ConfigConflict, match="already carries a wrapper|already wrapped"):
        install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert path.read_bytes() == before


def test_a_copy_of_that_text_in_an_entry_of_another_name_is_the_users_own(tmp_path):
    # The record is of the name `probe`; the same text under the entry `other` is not what an install wrote for `other`.
    home = tmp_path / "records"
    marker = _recorded_marker(tmp_path, home)
    path = _default_file_with(tmp_path, "other", marker)
    before = path.read_bytes()
    install.install(str(path), "other", artifact=install.resolve_artifact(), home=str(home))
    install.uninstall(str(path), "other", home=str(home))
    assert path.read_bytes() == before


def test_a_wrapper_of_ours_whose_record_is_gone_is_still_not_wrapped_again(tmp_path):
    # The entry starts our launch form and carries the real marker; the record folder was deleted. A second wrapper is not nested in it.
    import shutil
    home = tmp_path / "records"
    _recorded_marker(tmp_path, home)
    entry = json.loads((tmp_path / "recorded.json").read_text())["mcpServers"]["probe"]
    shutil.rmtree(home)
    path = tmp_path / ".mcp.json"
    path.write_bytes(json.dumps({"mcpServers": {"probe": entry}}).encode())
    before = path.read_bytes()
    with pytest.raises(install.ConfigConflict):
        install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert path.read_bytes() == before


def test_the_same_text_with_no_record_in_this_home_is_the_users_own(tmp_path):
    # An install at another path, or in another home, wrote the marker: this home holds no record of it, so it is not ours to refuse.
    marker = _recorded_marker(tmp_path, tmp_path / "elsewhere_records")
    path, home = _config(tmp_path, marker), tmp_path / "records"
    before = path.read_bytes()
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    install.uninstall(str(path), "probe", home=str(home))
    assert path.read_bytes() == before


def test_a_store_that_cannot_be_read_refuses_the_install_instead_of_nesting(tmp_path, monkeypatch):
    from sunglasses import child_env
    monkeypatch.setattr(child_env, "marker_recorded", lambda value, home=None, name=None: None)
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


@pytest.mark.parametrize("value", ["test", "", LOOKALIKE, DIGEST_SHAPED, _ours()])
def test_a_wrapper_for_gemini_does_not_replace_the_value_the_user_put_in_env(tmp_path, value):
    path, home = _config(tmp_path, value), tmp_path / "records"
    before = path.read_bytes()
    with pytest.raises(install.ConfigConflict, match="already has its own|already carries a wrapper|already wrapped"):
        install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home), marker_in="env")
    assert path.read_bytes() == before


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


def test_doctor_and_the_listing_read_an_env_marker_by_the_records_of_their_home(tmp_path):
    # classify is given the home by doctor and the agent listing: a marker in env that no record there holds is a plain entry (DIRECT, as on
    # main); the same entry in the home that wrote it is WRAPPED; a marker kept under the entry key does not depend on any record.
    artifact = install.resolve_artifact()
    written, other = tmp_path / "written", tmp_path / "other"
    for marker_in, name in (("env", "g"), ("key", "k")):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
        install.install(str(path), "probe", artifact=artifact, home=str(written), marker_in=marker_in) if name == "g" else \
            install.install(str(path), "probe", artifact=artifact, home=str(tmp_path / "keyhome"), marker_in=marker_in)
    env_entry = json.loads((tmp_path / "g.json").read_text())["mcpServers"]["probe"]
    key_entry = json.loads((tmp_path / "k.json").read_text())["mcpServers"]["probe"]
    assert install.classify(env_entry, artifact=artifact) == "WRAPPED"
    assert install.classify(env_entry, artifact=artifact, home=str(written)) == "WRAPPED"
    assert install.classify(env_entry, artifact=artifact, home=str(other)) == "DIRECT"
    assert install.classify(key_entry, artifact=artifact, home=str(other)) == "WRAPPED"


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


def _rerender_setup(tmp_path):
    proj, home, _, body = _cursor_project(tmp_path)
    path = install_clients.checked_client_config_path("cursor", "project", home=home, cwd=proj)
    seen = path.read_bytes()
    moved = (json.dumps({"mcpServers": {"probe": ENTRY, "later": {"command": "x"}}}) + "\n").encode()
    path.write_bytes(moved)      # the file moved after the caller read it
    return proj, path, seen, moved


def test_the_rerender_is_written_through_the_file_that_is_held_open(tmp_path):
    proj, path, seen, moved = _rerender_setup(tmp_path)
    redone = b'{"redone": true}\n'
    with install._render_from(path, seen, lambda current: redone):
        install._atomic_write(path, b'{"first": true}\n')
    assert path.read_bytes() == redone
    assert sorted(p.name for p in (proj / ".cursor").iterdir()) == ["mcp.json"]


def test_a_temporary_name_that_is_another_file_by_the_time_of_the_rename_is_refused(tmp_path):
    proj, path, seen, moved = _rerender_setup(tmp_path)

    def render_and_swap(current):
        staged = [p for p in (proj / ".cursor").iterdir() if p.name.startswith(".sg-")][0]
        staged.rename(proj / "aside")
        staged.write_bytes(b"planted by name")
        return b'{"redone": true}\n'

    with install._render_from(path, seen, render_and_swap):
        with pytest.raises(install.ConfigConflict, match="no longer the file that was written"):
            install._atomic_write(path, b'{"first": true}\n')
    assert path.read_bytes() == moved
    assert sorted(p.name for p in (proj / ".cursor").iterdir()) == ["mcp.json"]


# ── the server the proxy starts ──────────────────────────────────────────

def test_the_upstream_server_gets_a_user_value_of_the_marker_variable_as_it_was_written(monkeypatch):
    from sunglasses import child_env
    monkeypatch.setenv("SUNGLASSES_WRAPPER", "test")
    monkeypatch.setenv("KEEP", "v")
    monkeypatch.setenv("EMPTY", "")
    got = child_env.server_child_env()
    assert (got.get("SUNGLASSES_WRAPPER"), got["KEEP"], got["EMPTY"]) == ("test", "v", "")


def _home_with_record(tmp_path, monkeypatch, value=None):
    """A home whose install store holds `value` as the marker of an entry (None: an empty store). Returns the home."""
    home = tmp_path / "h"
    store = home / ".sunglasses" / "proxy" / "installs"
    store.mkdir(parents=True)
    if value is not None:
        (store / "probe.json").write_text(json.dumps({"installed_entry": {"command": "x", "env": {"SUNGLASSES_WRAPPER": value}}}))
    monkeypatch.setenv("HOME", str(home))
    return home


@pytest.mark.parametrize("value", [LOOKALIKE, DIGEST_SHAPED, json.dumps({"artifact": "/x/y", "sha256": "A" * 64, "command": "/x/python"}), "[]", "123", "test"])
def test_the_upstream_server_gets_a_text_that_only_looks_a_little_like_a_marker(tmp_path, monkeypatch, value):
    from sunglasses import child_env
    _home_with_record(tmp_path, monkeypatch)
    monkeypatch.setenv("SUNGLASSES_WRAPPER", value)
    assert child_env.server_child_env()["SUNGLASSES_WRAPPER"] == value


@pytest.mark.parametrize("value", [json.dumps({"artifact": "/x/y", "sha256": A_DIGEST, "command": "/x/python"}), _ours()])
def test_the_upstream_server_does_not_get_exactly_what_an_install_writes_even_when_no_record_holds_it(tmp_path, monkeypatch, value):
    # The record was deleted, or was written in another home, or the folder cannot be read: the text is still the installer's, so it is withheld.
    from sunglasses import child_env
    _home_with_record(tmp_path, monkeypatch)
    monkeypatch.setenv("SUNGLASSES_WRAPPER", value)
    assert "SUNGLASSES_WRAPPER" not in child_env.server_child_env()


@pytest.mark.parametrize("value", [_ours(), json.dumps({"artifact": "/another/copy/proxy/__main__.py", "sha256": "c" * 64, "command": "/x/python"})])
def test_the_upstream_server_does_not_get_a_marker_an_install_record_in_this_home_holds(tmp_path, monkeypatch, value):
    # Whatever path the package that wrote it was at: the record, not the path, says it is ours.
    from sunglasses import child_env
    _home_with_record(tmp_path, monkeypatch, value)
    monkeypatch.setenv("SUNGLASSES_WRAPPER", value)
    monkeypatch.setenv("KEEP", "v")
    got = child_env.server_child_env()
    assert "SUNGLASSES_WRAPPER" not in got and got["KEEP"] == "v"


def test_the_upstream_server_keeps_a_value_when_the_store_cannot_be_read(tmp_path, monkeypatch):
    from sunglasses import child_env
    home = tmp_path / "h"
    (home / ".sunglasses" / "proxy").mkdir(parents=True)
    (home / ".sunglasses" / "proxy" / "installs").write_text("a file where the store should be")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SUNGLASSES_WRAPPER", "test")
    assert child_env.server_child_env()["SUNGLASSES_WRAPPER"] == "test"
    monkeypatch.setenv("SUNGLASSES_WRAPPER", _ours())
    assert "SUNGLASSES_WRAPPER" not in child_env.server_child_env()


def test_a_file_that_was_never_checked_has_nothing_pinned(tmp_path):
    path = tmp_path / "custom.json"
    path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(tmp_path / "records"))
    assert "x-sunglasses" in json.loads(path.read_text())["mcpServers"]["probe"]



def test_a_copy_of_one_servers_marker_in_another_entry_is_the_users_own_for_doctor_and_the_listing(tmp_path):
    # seam 3: the install guard already looks at the record of the entry's own name; doctor and the agent listing call classify(entry, home=...),
    # which must be given the name too, so a user's own copy of probe's marker in an entry called other is DIRECT there, and probe's own entry stays WRAPPED.
    home = tmp_path / "records"
    path = tmp_path / "recorded.json"
    path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home), marker_in="env")
    probe = json.loads(path.read_text())["mcpServers"]["probe"]
    copy_in_other = {"command": "echo", "env": {install.MARKER_ENV: probe["env"][install.MARKER_ENV]}}
    art = install.resolve_artifact()
    assert install.classify(probe, artifact=art, home=str(home), name="probe") == "WRAPPED"        # the control: the entry the record belongs to
    assert install.classify(copy_in_other, artifact=art, home=str(home), name="other") == "DIRECT"


def test_a_second_default_install_over_our_own_launch_form_is_refused_whatever_else_the_entry_carries(tmp_path):
    # seam 9: no marker anywhere, no record: the args alone say it is our wrapper. The refusal must not wait for a marker to be there.
    home = tmp_path / "records"
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"probe": {"command": sys.executable, "args": [*install.launch_args(), "--", "echo", "hi"]}}}))
    before = path.read_bytes()
    with pytest.raises(install.ConfigConflict):
        install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert path.read_bytes() == before


def test_the_same_words_without_the_double_dash_are_an_ordinary_server_and_install(tmp_path):
    # the control of the row above: only the exact start the installer writes counts as ours
    home = tmp_path / "records"
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"probe": {"command": sys.executable, "args": [*install.launch_args(), "echo"]}}}))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home))
    assert "x-sunglasses" in json.loads(path.read_text())["mcpServers"]["probe"]


@pytest.mark.parametrize("artifact", ["proxy/__main__.py", "./proxy/__main__.py", "~/venv/proxy/__main__.py"])
def test_the_upstream_server_gets_the_installer_form_with_a_path_that_is_not_absolute(tmp_path, monkeypatch, artifact):
    # seam 8 (already true on 320dc6bb; false on 9dededd6): a near form, kept as written
    from sunglasses import child_env
    value = json.dumps({"artifact": artifact, "sha256": A_DIGEST, "command": "/x/python"})
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SUNGLASSES_WRAPPER", value)
    assert child_env.server_child_env()["SUNGLASSES_WRAPPER"] == value


def test_the_listing_reads_a_copied_marker_under_another_name_as_the_users_own(tmp_path, monkeypatch):
    # the agent listing names each entry to the classifier, so a copy of probe's marker in an entry called other reads DIRECT there
    from sunglasses.proxy import agent_discovery
    home = tmp_path / "h"
    path = tmp_path / "recorded.json"
    path.write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    monkeypatch.setenv("HOME", str(home))
    install.install(str(path), "probe", artifact=install.resolve_artifact(), home=str(home / ".sunglasses"), marker_in="env")
    probe = json.loads(path.read_text())["mcpServers"]["probe"]
    copy_in_other = {"command": "echo", "env": {install.MARKER_ENV: probe["env"][install.MARKER_ENV]}}
    art = install.resolve_artifact()
    assert agent_discovery._state(probe, art, "probe") == "WRAPPED"
    assert agent_discovery._state(copy_in_other, art, "other") == "DIRECT"
