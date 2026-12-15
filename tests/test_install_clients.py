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

from sunglasses.install_clients import CLIENTS, ClientTargetRefused, client_config_path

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
    assert client_config_path(client, scope, home=HOME, cwd=CWD, platform=platform, environ={}) == want


def test_claude_desktop_on_windows_is_under_appdata():
    got = client_config_path("claude-desktop", None, home=HOME, cwd=CWD, platform="win32",
                             environ={"APPDATA": "/appdata"})
    assert got == pathlib.Path("/appdata") / "Claude" / "claude_desktop_config.json"


@pytest.mark.parametrize("client, scope, platform, environ", [
    ("windsurf", "project", "darwin", {}),
    ("claude-desktop", "project", "darwin", {}),
    ("claude-desktop", None, "linux", {}),
    ("claude-desktop", None, "win32", {}),
    ("claude-desktop", None, "win32", {"APPDATA": "  "}),
    ("emacs", None, "darwin", {}),
    ("cursor", "everywhere", "darwin", {}),
])
def test_a_client_that_does_not_name_one_file_is_refused(client, scope, platform, environ):
    with pytest.raises(ClientTargetRefused):
        client_config_path(client, scope, home=HOME, cwd=CWD, platform=platform, environ=environ)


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
