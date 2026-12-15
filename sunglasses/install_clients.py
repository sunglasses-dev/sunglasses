"""The MCP config file of each client that `sunglasses install` and `uninstall` can name with `--client`.

The paths are the ones each vendor's own documentation names, and the same ones `doctor --agents` reads for the first three
(`proxy/agent_discovery.py`). Claude Desktop keeps one file per user, in a place that depends on the system. `install` never
chooses a file in the home folder on its own: a client has to be named, and a client that has a project file is read there
unless `--scope user` says otherwise.
"""
import os
import pathlib
import sys

CLIENTS = ("cursor", "windsurf", "gemini-cli", "claude-desktop")
# Clients that flag an entry key they do not know. For these install keeps its marker in the entry's env (install.MARKER_ENV).
MARKER_IN_ENV = frozenset({"gemini-cli"})
SCOPES = ("project", "user")


class ClientTargetRefused(Exception):
    """The client, the scope and the system do not name one file."""


def _claude_desktop_user_file(home, platform, environ):
    if platform == "darwin":
        return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if platform == "win32":
        appdata = environ.get("APPDATA", "")
        if not appdata.strip():
            raise ClientTargetRefused("Claude Desktop keeps its config under %APPDATA%, and APPDATA is not set here")
        return pathlib.Path(appdata) / "Claude" / "claude_desktop_config.json"
    raise ClientTargetRefused("Claude Desktop has no documented config file on this system; name the file with --config")


def client_config_path(client, scope=None, *, home=None, cwd=None, platform=None, environ=None):
    """The one config file `client` names at `scope`. A client with a project file is read there when `scope` is None."""
    home = pathlib.Path(home) if home is not None else pathlib.Path.home()
    cwd = pathlib.Path(cwd) if cwd is not None else pathlib.Path.cwd()
    platform = platform if platform is not None else sys.platform
    environ = environ if environ is not None else os.environ
    if client not in CLIENTS:
        raise ClientTargetRefused(f"{client!r} is not a client install knows; it knows {', '.join(CLIENTS)}")
    if scope is not None and scope not in SCOPES:
        raise ClientTargetRefused(f"{scope!r} is not a scope; it is project or user")
    project_files = {
        "cursor": cwd / ".cursor" / "mcp.json",
        "gemini-cli": cwd / ".gemini" / "settings.json",
    }
    user_files = {
        "cursor": lambda: home / ".cursor" / "mcp.json",
        "gemini-cli": lambda: home / ".gemini" / "settings.json",
        "windsurf": lambda: home / ".codeium" / "windsurf" / "mcp_config.json",
        "claude-desktop": lambda: _claude_desktop_user_file(home, platform, environ),
    }
    if scope is None:
        scope = "project" if client in project_files else "user"
    if scope == "project":
        if client not in project_files:
            raise ClientTargetRefused(f"{client} has no project config file; its file is per user, so say --scope user")
        return project_files[client]
    return user_files[client]()
