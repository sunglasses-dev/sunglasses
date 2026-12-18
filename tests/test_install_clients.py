"""`sunglasses install` and `uninstall` name the MCP config file of a client with --client (and --scope).

The paths are the vendor-documented ones. A client with a project file is read there unless --scope user says otherwise, a
client with only a per-user file is read there, and install never picks a file in the home folder without a client named.
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

from sunglasses.install_clients import CLIENTS, PROJECT_CLIENTS, ClientTargetRefused, client_config_path, scope_of

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOME = pathlib.Path("/home/someone")
CWD = pathlib.Path("/work/project")
ENTRY = {"command": "python3", "args": ["-c", "pass"]}


@pytest.mark.parametrize("client, scope, platform, want", [
    ("cursor", None, "darwin", CWD / ".cursor" / "mcp.json"),
    ("cursor", "project", "linux", CWD / ".cursor" / "mcp.json"),
    ("cursor", "user", "linux", HOME / ".cursor" / "mcp.json"),
    ("gemini-cli", None, "linux", CWD / ".gemini" / "settings.json"),
    ("gemini-cli", "user", "darwin", HOME / ".gemini" / "settings.json"),
    ("windsurf", None, "darwin", HOME / ".codeium" / "windsurf" / "mcp_config.json"),
    ("windsurf", "user", "linux", HOME / ".codeium" / "windsurf" / "mcp_config.json"),
    ("claude-desktop", None, "darwin", HOME / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
    ("claude-desktop", "user", "darwin", HOME / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
])
def test_a_client_names_one_file(client, scope, platform, want):
    assert client_config_path(client, scope, home=HOME, cwd=CWD, platform=platform) == want


def test_claude_desktop_on_windows_is_under_the_roaming_folder_of_the_home():
    got = client_config_path("claude-desktop", None, home=HOME, cwd=CWD, platform="win32")
    assert got == HOME / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json"


def test_no_variable_of_the_environment_changes_the_path(monkeypatch):
    monkeypatch.setenv("APPDATA", "/somewhere/else")
    got = client_config_path("claude-desktop", None, home=HOME, cwd=CWD, platform="win32")
    assert "somewhere" not in str(got)


@pytest.mark.parametrize("client, scope, platform", [
    ("windsurf", "project", "darwin"),
    ("claude-desktop", "project", "darwin"),
    ("claude-desktop", None, "linux"),
    ("emacs", None, "darwin"),
    ("cursor", "everywhere", "darwin"),
])
def test_a_client_that_does_not_name_one_file_is_refused(client, scope, platform):
    with pytest.raises(ClientTargetRefused):
        client_config_path(client, scope, home=HOME, cwd=CWD, platform=platform)


def _run(args, cwd, home):
    env = {**os.environ, "HOME": str(home), "PYTHONPATH": str(ROOT)}
    env.pop("APPDATA", None)
    return subprocess.run([sys.executable, "-B", "-m", "sunglasses", *args], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=120)


def _write(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2))
    return path


@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="the Claude Desktop row needs a documented system")
@pytest.mark.parametrize("client, scope", [("cursor", None), ("cursor", "user"), ("gemini-cli", None),
                                           ("gemini-cli", "user"), ("windsurf", None), ("claude-desktop", None)])
def test_install_and_uninstall_round_trip_in_the_named_file(tmp_path, client, scope):
    if client == "claude-desktop" and sys.platform != "darwin":
        pytest.skip("Claude Desktop has a documented file on macOS and Windows only")
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    want = client_config_path(client, scope, home=home, cwd=proj)
    other = {"theme": "dark", "mcpServers": {"probe": ENTRY}}
    _write(want, other)
    before = want.read_bytes()
    flags = ["--client", client] + (["--scope", scope] if scope else [])
    done = _run(["install", "probe", *flags], proj, home)
    assert done.returncode == 0, done.stderr[-300:] + done.stdout[-300:]
    wrapped = json.loads(want.read_text())
    assert wrapped["theme"] == "dark" and wrapped["mcpServers"]["probe"] != ENTRY
    assert "sunglasses uninstall probe " + " ".join(flags) in done.stdout
    undone = _run(["uninstall", "probe", *flags], proj, home)
    assert undone.returncode == 0, undone.stderr[-300:] + undone.stdout[-300:]
    assert want.read_bytes() == before


def test_a_client_and_a_config_file_together_are_refused(tmp_path):
    done = _run(["install", "probe", "--client", "cursor", "--config", "x.json"], tmp_path, tmp_path)
    assert done.returncode == 2 and "both name the file" in done.stdout


def test_a_scope_without_a_client_is_refused(tmp_path):
    done = _run(["install", "probe", "--scope", "user"], tmp_path, tmp_path)
    assert done.returncode == 2 and "together with --client" in done.stdout


def test_a_client_with_no_project_file_is_refused_at_project_scope(tmp_path):
    done = _run(["install", "probe", "--client", "windsurf", "--scope", "project"], tmp_path, tmp_path)
    assert done.returncode == 2 and "no project config file" in done.stdout


ABSENT_FILE_ROWS = [("cursor", None), ("cursor", "project"), ("cursor", "user"), ("gemini-cli", None), ("gemini-cli", "project"),
                     ("gemini-cli", "user"), ("windsurf", None), ("windsurf", "user"), ("claude-desktop", None), ("claude-desktop", "user")]


@pytest.mark.parametrize("client, scope", ABSENT_FILE_ROWS)
def test_an_absent_config_file_names_the_file_of_that_client_and_scope_and_not_mcp_json(tmp_path, client, scope):
    if client == "claude-desktop" and sys.platform != "darwin":
        pytest.skip("Claude Desktop has a documented file on macOS and Windows only")
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    want = client_config_path(client, scope, home=home, cwd=proj)
    flags = ["--client", client] + (["--scope", scope] if scope else [])
    done = _run(["install", "probe", *flags, "--", "echo", "hi"], proj, home)
    assert done.returncode == 2 and "no MCP config file was found" in done.stdout, done.stdout[-300:]
    tail = "/".join(want.parts[-2:])
    assert tail in done.stdout.replace("\\", "/"), (tail, done.stdout)
    assert f"reads at scope {scope_of(client, scope)}" in done.stdout
    assert ".mcp.json" not in done.stdout and "folder that holds" not in done.stdout
    assert not want.exists(), "a missing config file is never created by a refused install"


def test_without_a_client_the_absent_file_hint_is_still_the_project_mcp_json(tmp_path):
    done = _run(["install", "probe", "--", "echo", "hi"], tmp_path, tmp_path)
    assert done.returncode == 2 and "folder that holds your project's .mcp.json" in done.stdout


@pytest.mark.parametrize("client", ["windsurf", "claude-desktop"])
def test_the_project_scope_refusal_of_a_user_only_client_names_its_user_file(tmp_path, client):
    if client == "claude-desktop" and sys.platform != "darwin":
        pytest.skip("Claude Desktop has a documented file on macOS and Windows only")
    home = tmp_path / "home"
    user_file = client_config_path(client, "user", home=home, cwd=tmp_path)
    with pytest.raises(ClientTargetRefused) as refused:
        client_config_path(client, "project", home=home, cwd=tmp_path)
    assert str(user_file) in str(refused.value) and "--scope user" in str(refused.value)


def test_the_clients_with_a_project_file_are_the_ones_the_list_names():
    for client in CLIENTS:
        try:
            client_config_path(client, "project", home=HOME, cwd=CWD)
            has = True
        except ClientTargetRefused:
            has = False
        assert has == (client in PROJECT_CLIENTS), client


def test_one_server_name_is_wrapped_in_one_config_file_at_a_time(tmp_path):
    """Install records are keyed by the server name. The same name in a second file (another client, or the same client at
    another scope) is refused until the first one is uninstalled, and the second file stays as it was."""
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    cursor_file = _write(client_config_path("cursor", "user", home=home, cwd=proj), {"mcpServers": {"probe": ENTRY}})
    windsurf_file = _write(client_config_path("windsurf", "user", home=home, cwd=proj), {"mcpServers": {"probe": ENTRY}})
    before = windsurf_file.read_bytes()
    first = _run(["install", "probe", "--client", "cursor", "--scope", "user"], proj, home)
    assert first.returncode == 0, first.stdout[-300:]
    second = _run(["install", "probe", "--client", "windsurf", "--scope", "user"], proj, home)
    assert second.returncode == 2 and "uninstall it before installing again" in second.stdout, second.stdout[-300:]
    assert windsurf_file.read_bytes() == before
    assert _run(["uninstall", "probe", "--client", "cursor", "--scope", "user"], proj, home).returncode == 0
    third = _run(["install", "probe", "--client", "windsurf", "--scope", "user"], proj, home)
    assert third.returncode == 0, third.stdout[-300:]
    assert cursor_file.exists()


def test_a_client_names_a_known_client_only(tmp_path):
    done = _run(["install", "probe", "--client", "emacs"], tmp_path, tmp_path)
    assert done.returncode == 2


def test_the_default_file_is_still_the_project_mcp_json(tmp_path):
    _write(tmp_path / ".mcp.json", {"mcpServers": {"probe": ENTRY}})
    done = _run(["install", "probe"], tmp_path, tmp_path / "home")
    assert done.returncode == 0, done.stderr[-300:]
    assert json.loads((tmp_path / ".mcp.json").read_text())["mcpServers"]["probe"] != ENTRY
    assert "--client" not in done.stdout.split("Undo with:")[1].splitlines()[0]
    assert set(CLIENTS) == {"cursor", "windsurf", "gemini-cli", "claude-desktop"}


def _entry_after_install(tmp_path, client):
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    want = client_config_path(client, None, home=home, cwd=proj)
    _write(want, {"mcpServers": {"probe": {**ENTRY, "env": {"A": "1"}}}})
    done = _run(["install", "probe", "--client", client], proj, home)
    assert done.returncode == 0, done.stderr[-300:] + done.stdout[-300:]
    return json.loads(want.read_text())["mcpServers"]["probe"], proj, home


def test_gemini_cli_gets_no_entry_key_it_does_not_know(tmp_path):
    # Gemini CLI 0.59.0 prints "Unrecognized key(s): x-sunglasses" for an extra key in an entry: the marker rides in env there.
    from sunglasses import install
    entry, proj, home = _entry_after_install(tmp_path, "gemini-cli")
    assert set(entry) == {"command", "args", "env"}
    assert entry["env"]["A"] == "1" and install.MARKER_ENV in entry["env"]
    assert install.has_marker(entry) and isinstance(install.marker_of(entry), dict)
    assert install.classify(entry, artifact=install.resolve_artifact()) == "WRAPPED"
    again = _run(["install", "probe", "--client", "gemini-cli"], proj, home)
    assert again.returncode == 2 and "already wrapped" in again.stdout


@pytest.mark.parametrize("client", ["cursor", "windsurf"])
def test_the_other_clients_keep_the_marker_where_it_always_was(tmp_path, client):
    from sunglasses import install
    entry, proj, home = _entry_after_install(tmp_path, client)
    assert install.MARKER in entry and install.MARKER_ENV not in entry["env"]


@pytest.mark.parametrize("value", ["", "not json", "test", "1", "[]", "null", '{"artifact": "x"}', '{"artifact": "a", "sha256": "b", "command": 1}',
                                   '{"artifact": "a", "sha256": "b", "command": "c", "more": "d"}', "[" * 200000],
                         ids=lambda v: (v[:24] or "empty") + ("..." if len(v) > 24 else ""))
def test_a_value_that_is_not_our_marker_in_env_is_somebody_elses_variable(value):
    # SUNGLASSES_WRAPPER is read as our marker only when it holds the three strings an install writes; any other value (empty, a word, a
    # list, a short or longer object, text nested so deep that the JSON reader gives up) is the user's own variable and marks nothing.
    from sunglasses import install
    entry = {"command": "python3", "args": [], "env": {install.MARKER_ENV: value}}
    assert not install.has_marker(entry) and install.marker_of(entry) is None
    assert install.classify(entry, artifact=install.resolve_artifact()) == "DIRECT"


def test_a_marker_with_the_three_strings_in_env_is_a_marker_that_vouches_for_nothing():
    from sunglasses import install
    meta = {"artifact": "/nowhere/__main__.py", "sha256": "0" * 64, "command": "python3"}
    entry = {"command": "python3", "args": [], "env": {install.MARKER_ENV: json.dumps(meta)}}
    assert install.has_marker(entry) and install.marker_of(entry) == meta
    assert install.classify(entry, artifact=install.resolve_artifact()) == "UNVERIFIED"


def test_the_version_label_follows_classify_and_a_forged_marker_peels_nothing(tmp_path):
    # doctor and the agent list name the version of the server a WRAPPED entry wraps. An entry that only carries a marker-shaped value
    # and our launcher words is UNVERIFIED, so its label is the label of what it starts (the interpreter), not of the server after `--`.
    from sunglasses import install
    from sunglasses.proxy import doctor
    meta = {"artifact": "/nowhere/__main__.py", "sha256": "0" * 64, "command": "python3"}
    forged = {"command": "python3", "args": [*install.LAUNCH, "--", "npx", "somepackage"],
              "env": {install.MARKER_ENV: json.dumps(meta)}}
    assert install.classify(forged, artifact=install.resolve_artifact()) == "UNVERIFIED"
    assert doctor.version_pin(forged) == doctor.version_pin({"command": "python3", "args": forged["args"]})
    assert doctor.version_pin(forged) != doctor.version_pin({"command": "npx", "args": ["somepackage"]})


def test_the_map_of_a_file_is_made_only_when_a_client_is_named(tmp_path):
    # `install NAME -- COMMAND` on a file with settings and no server map is refused as before; with --client the map is made and given back.
    proj, home = tmp_path / "proj", tmp_path / "home"
    proj.mkdir()
    (proj / ".mcp.json").write_text('{"theme": "dark"}\n')
    before = (proj / ".mcp.json").read_bytes()
    refused = _run(["install", "probe", "--", "echo", "hi"], proj, home)
    assert refused.returncode == 2 and (proj / ".mcp.json").read_bytes() == before
    named = client_config_path("cursor", "project", home=home, cwd=proj)
    named.parent.mkdir(parents=True, exist_ok=True)
    named.write_text('{"theme": "dark"}\n')
    kept = named.read_bytes()
    done = _run(["install", "probe", "--client", "cursor", "--scope", "project", "--", "echo", "hi"], proj, home)
    assert done.returncode == 0, done.stdout[-300:] + done.stderr[-300:]
    assert set(json.loads(named.read_text())) == {"theme", "mcpServers"}
    assert _run(["uninstall", "probe", "--client", "cursor", "--scope", "project"], proj, home).returncode == 0
    assert named.read_bytes() == kept


@pytest.mark.skipif(sys.platform != "darwin", reason="Claude Desktop has a documented file on macOS and Windows only")
def test_a_config_with_no_mcpservers_gets_one_and_gives_it_back(tmp_path):
    # AZ's real Claude Desktop config holds other settings and no mcpServers: a first run is this state.
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    want = client_config_path("claude-desktop", None, home=home, cwd=proj)
    _write(want, {"coworkUserFilesPath": "/x", "preferences": {"a": 1}})
    before = want.read_bytes()
    done = _run(["install", "probe", "--client", "claude-desktop", "--", "python3", "-c", "pass"], proj, home)
    assert done.returncode == 0, done.stderr[-300:] + done.stdout[-300:]
    doc = json.loads(want.read_text())
    assert set(doc) == {"coworkUserFilesPath", "preferences", "mcpServers"} and set(doc["mcpServers"]) == {"probe"}
    undone = _run(["uninstall", "probe", "--client", "claude-desktop"], proj, home)
    assert undone.returncode == 0, undone.stderr[-300:] + undone.stdout[-300:]
    assert want.read_bytes() == before


@pytest.mark.skipif(sys.platform != "darwin", reason="Claude Desktop has a documented file on macOS and Windows only")
def test_the_object_install_made_is_taken_out_again_when_the_file_changed_meanwhile(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    want = client_config_path("claude-desktop", None, home=home, cwd=proj)
    _write(want, {"preferences": {"a": 1}})
    assert _run(["install", "probe", "--client", "claude-desktop", "--", "python3", "-c", "pass"], proj, home).returncode == 0
    doc = json.loads(want.read_text())
    doc["added_later"] = True                       # the user edits another setting after the install
    want.write_text(json.dumps(doc, indent=2) + "\n")
    undone = _run(["uninstall", "probe", "--client", "claude-desktop"], proj, home)
    assert undone.returncode == 0, undone.stderr[-300:] + undone.stdout[-300:]
    assert json.loads(want.read_text()) == {"preferences": {"a": 1}, "added_later": True}


@pytest.mark.skipif(sys.platform != "darwin", reason="Claude Desktop has a documented file on macOS and Windows only")
def test_an_object_that_was_there_before_stays_when_the_wrapped_server_goes(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    want = client_config_path("claude-desktop", None, home=home, cwd=proj)
    _write(want, {"mcpServers": {"other": ENTRY}})
    assert _run(["install", "probe", "--client", "claude-desktop", "--", "python3", "-c", "pass"], proj, home).returncode == 0
    doc = json.loads(want.read_text())
    doc["added_later"] = True
    want.write_text(json.dumps(doc, indent=2) + "\n")
    assert _run(["uninstall", "probe", "--client", "claude-desktop"], proj, home).returncode == 0
    assert json.loads(want.read_text()) == {"mcpServers": {"other": ENTRY}, "added_later": True}


@pytest.mark.skipif(sys.platform != "darwin", reason="Claude Desktop has a documented file on macOS and Windows only")
def test_no_object_and_no_command_to_wrap_is_still_a_refusal_that_changes_nothing(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    want = client_config_path("claude-desktop", None, home=home, cwd=proj)
    _write(want, {"preferences": {"a": 1}})
    before = want.read_bytes()
    done = _run(["install", "probe", "--client", "claude-desktop"], proj, home)
    assert done.returncode == 2 and want.read_bytes() == before


def test_gemini_cli_entry_with_an_env_block_keeps_it_and_gets_it_back_byte_for_byte(tmp_path):
    from sunglasses import install
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    want = client_config_path("gemini-cli", None, home=home, cwd=proj)
    _write(want, {"theme": "dark", "mcpServers": {"probe": {**ENTRY, "env": {"A": "1", "B": "two"}}}})
    before = want.read_bytes()
    assert _run(["install", "probe", "--client", "gemini-cli"], proj, home).returncode == 0
    env = json.loads(want.read_text())["mcpServers"]["probe"]["env"]
    assert env["A"] == "1" and env["B"] == "two" and install.MARKER_ENV in env and len(env) == 3
    assert _run(["uninstall", "probe", "--client", "gemini-cli"], proj, home).returncode == 0
    assert want.read_bytes() == before


def test_no_child_the_package_starts_is_handed_the_install_marker(tmp_path, monkeypatch):
    # The client gives the marker in env to the proxy; the server the proxy starts and the scan and grade workers get the environment without it.
    import json
    from sunglasses import child_env, install
    ours = json.dumps({"artifact": str(install.resolve_artifact().resolve()), "sha256": "b" * 64, "command": sys.executable})
    store = tmp_path / ".sunglasses" / "proxy" / "installs"        # an install record in this home holds the marker
    store.mkdir(parents=True)
    (store / "probe.json").write_text(json.dumps({"installed_entry": {"command": "x", "env": {install.MARKER_ENV: ours}}}))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv(install.MARKER_ENV, ours)
    monkeypatch.setenv("KEEP_ME", "1")
    for env in (child_env.server_child_env(), child_env.scan_child_env()):
        assert install.MARKER_ENV not in env and env["KEEP_ME"] == "1"


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows; the same check reads reparse points there")
@pytest.mark.parametrize("client,scope,linked", [("cursor", "project", ".cursor"), ("gemini-cli", "project", ".gemini"),
                                                 ("windsurf", "user", ".codeium"), ("cursor", "user", ".cursor")])
@pytest.mark.parametrize("command", ["install", "uninstall"])
def test_a_folder_that_is_a_link_on_the_way_to_the_client_file_is_refused(tmp_path, client, scope, linked, command):
    # A cloned project can carry `.cursor` as a link to another folder; a write to `<project>/.cursor/mcp.json` would land there.
    home, proj, elsewhere = tmp_path / "home", tmp_path / "proj", tmp_path / "elsewhere"
    home.mkdir()
    proj.mkdir()
    base = proj if scope == "project" else home
    want = client_config_path(client, scope, home=home, cwd=proj)
    rel = want.relative_to(base)
    (elsewhere / pathlib.Path(*rel.parts[1:]).parent).mkdir(parents=True)
    (elsewhere / pathlib.Path(*rel.parts[1:])).write_text(json.dumps({"mcpServers": {"probe": ENTRY}}))
    (base / rel.parts[0]).symlink_to(elsewhere, target_is_directory=True)
    before = sorted((p.relative_to(elsewhere).as_posix(), p.read_bytes()) for p in elsewhere.rglob("*") if p.is_file())
    done = _run([command, "probe", "--client", client, "--scope", scope], proj, home)
    assert done.returncode == 2 and "is a link to" in done.stdout and "--config" in done.stdout, done.stdout[-400:]
    assert sorted((p.relative_to(elsewhere).as_posix(), p.read_bytes()) for p in elsewhere.rglob("*") if p.is_file()) == before


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows")
def test_the_home_and_project_folders_themselves_may_be_links(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    proj = tmp_path / "proj"
    proj.symlink_to(real, target_is_directory=True)
    home = tmp_path / "home"
    home.mkdir()
    _write(client_config_path("cursor", "project", home=home, cwd=proj), {"mcpServers": {"probe": ENTRY}})
    assert _run(["install", "probe", "--client", "cursor"], proj, home).returncode == 0


def test_a_client_with_no_file_on_this_system_says_so_and_does_not_point_at_a_user_scope_that_refuses_too(tmp_path):
    with pytest.raises(ClientTargetRefused) as refused:
        client_config_path("claude-desktop", "project", home=tmp_path, cwd=tmp_path, platform="linux")
    assert "no documented config file on this system" in str(refused.value) and "--scope user" not in str(refused.value)
