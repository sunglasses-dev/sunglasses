"""The MCP config file of each client that `sunglasses install` and `uninstall` can name with `--client`.

The paths are the ones each vendor's own documentation names, and the same ones `doctor --agents` reads for the first three
(`proxy/agent_discovery.py`). Claude Desktop keeps one file per user, in a place that depends on the system. `install` never
chooses a file in the home folder on its own: a client has to be named, and a client that has a project file is read there
unless `--scope user` says otherwise.
"""
import os
import pathlib
import sys

CLIENTS = ("cursor", "windsurf", "claude-desktop")
# A client that is a valid name for --client and is refused with this sentence, before any file is read or written.
NOT_YET = {"gemini-cli": "Gemini CLI needs its marker in env, which this release does not write; leave Gemini out for now"}
SCOPES = ("project", "user")
PROJECT_CLIENTS = ("cursor",)      # the clients that also read a file in the project folder


class ClientTargetRefused(Exception):
    """The client, the scope and the system do not name one file."""


def _claude_desktop_user_file(home, platform):
    if platform == "darwin":
        return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if platform == "win32":
        # %APPDATA% is the Roaming folder of the profile; the package reads no environment variable for it, so the file of a
        # profile that moved it is not found here
        return home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json"
    raise ClientTargetRefused("Claude Desktop has no documented config file on this system; name the file with --config")


def scope_of(client, scope=None):
    """The scope a command reads for `client` when `scope` is not given: project where the client has a project file, else user."""
    return scope if scope is not None else ("project" if client in PROJECT_CLIENTS else "user")


def client_config_path(client, scope=None, *, home=None, cwd=None, platform=None):
    """The one config file `client` names at `scope`. A client with a project file is read there when `scope` is None."""
    home = pathlib.Path(home) if home is not None else pathlib.Path.home()
    cwd = pathlib.Path(cwd) if cwd is not None else pathlib.Path.cwd()
    platform = platform if platform is not None else sys.platform
    if client in NOT_YET:
        raise ClientTargetRefused(NOT_YET[client])
    if client not in CLIENTS:
        raise ClientTargetRefused(f"{client!r} is not a client install knows; it knows {', '.join(CLIENTS)}")
    if scope is not None and scope not in SCOPES:
        raise ClientTargetRefused(f"{scope!r} is not a scope; it is project or user")
    project_files = {
        "cursor": cwd / ".cursor" / "mcp.json",
    }
    user_files = {
        "cursor": lambda: home / ".cursor" / "mcp.json",
        "windsurf": lambda: home / ".codeium" / "windsurf" / "mcp_config.json",
        "claude-desktop": lambda: _claude_desktop_user_file(home, platform),
    }
    if scope is None:
        scope = "project" if client in project_files else "user"
    if scope == "project":
        if client not in project_files:
            where = user_files[client]()        # on a system with no documented file this refuses with that fact, not with a hint to say --scope user
            raise ClientTargetRefused(f"{client} has no project config file; its file is per user ({where}), so say --scope user")
        return project_files[client]
    return user_files[client]()


def _is_link(path):
    """True for a symbolic link and, on Windows, for a junction or other reparse point. False for a path that is not there."""
    try:
        info = path.lstat()
    except OSError:
        return False
    import stat
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def checked_client_config_path(client, scope=None, *, home=None, cwd=None, platform=None):
    """`client_config_path`, and a refusal when a folder on the way to the file is a link.

    The file a client reads is `<project>/.cursor/mcp.json` or `<home>/.codeium/windsurf/mcp_config.json`. A cloned project can carry
    `.cursor` as a link to some other folder, and a write there would land in that folder. Each folder below the project (or home)
    folder that is a link is refused, and the answer names the folder and where it points; the project and home folders themselves
    may be links, they are where the user is. A link at the file itself is refused by `install` as before.
    """
    home_path = pathlib.Path(home) if home is not None else pathlib.Path.home()
    cwd_path = pathlib.Path(cwd) if cwd is not None else pathlib.Path.cwd()
    path = client_config_path(client, scope, home=home_path, cwd=cwd_path, platform=platform)
    base = cwd_path if scope_of(client, scope) == "project" else home_path
    try:
        parts = path.parent.relative_to(base).parts
    except ValueError:
        return path
    here = base
    pins = []
    for part in parts:
        here = here / part
        if _is_link(here):
            try:
                behind = here.resolve()
            except (OSError, RuntimeError):
                behind = "somewhere else"
            raise ClientTargetRefused(
                f"{here} is a link to {behind}, and {client} reads {path}; a write there would land in that folder. "
                f"Name the real file with --config <path> and leave out --client")
        ident = _folder_identity(here)
        if ident is not None:
            pins.append((here, ident))
    handle, opened = _open_folders(base, parts, client, path)
    old = _FOLDER_FD.pop(str(path), None)
    if old is not None:
        _close(old)
    if handle is not None:
        # The folders that were really opened are what is pinned: the identity each one has by fstat of its own descriptor. The identity
        # sampled by path above must be the same folder, or one was swapped between the sampling and the open, and nothing is written.
        sampled = {folder: ident for folder, ident in pins}
        for folder, ident in opened:
            if folder not in sampled:
                _close(handle)
                raise ClientTargetRefused(
                    f"{folder} could not be checked by its path before it was opened, and {client} reads {path}; "
                    f"nothing was written. Name the real file with --config <path> and leave out --client")
            if sampled[folder] != ident:
                _close(handle)
                raise ClientTargetRefused(
                    f"{folder} was another folder when it was opened than when it was checked, and {client} reads {path}; "
                    f"nothing was written. Name the real file with --config <path> and leave out --client")
        pins = opened
        _FOLDER_FD[str(path)] = handle
    _PINNED[str(path)] = tuple(pins)
    return path


# The folders checked above, by the file they lead to, with the identity each had when it was checked. `install._atomic_write`
# looks again just before it replaces the file, and refuses when one of them is another folder or a link by then.
_PINNED = {}
# The last of those folders, held open from the walk that checked it: where the temporary file is made, written, renamed over the
# file and cleaned up, so none of those steps names the folder by a path again. Only on a system that opens folders by descriptor.
_FOLDER_FD = {}


def _close(fd):
    try:
        os.close(fd)
    except OSError:
        pass


def _check_walks_by_descriptor():
    try:
        os.O_DIRECTORY, os.O_NOFOLLOW
    except AttributeError:
        return False
    return (os.open in os.supports_dir_fd and os.rename in os.supports_dir_fd and os.unlink in os.supports_dir_fd
            and os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks)     # os.replace takes the same two descriptors as rename


_WALKS = _check_walks_by_descriptor()      # asked once, when the module is loaded


def _walks_by_descriptor():
    return _WALKS


def _open_folders(base, parts, client, path):
    """Open `base` (which may be a link: it is where the user is), then each folder below it with no link followed, each one from the
    descriptor of the one before. Returns (the descriptor of the last folder, [(folder, (device, inode)) read by fstat from each
    descriptor opened]), or (None, []) when the system cannot do this or a folder is not there yet (the file is not there either;
    install refuses that before it writes). A folder that is a link now, or cannot be opened for any other reason, is refused."""
    if not _walks_by_descriptor():
        return None, []
    try:
        cur = os.open(str(base), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None, []
    opened = []
    here = base
    try:
        for part in parts:
            here = here / part
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur)
            except FileNotFoundError:
                _close(cur)
                return None, []
            except OSError as e:
                raise ClientTargetRefused(
                    f"{part} below {base} cannot be opened without following a link ({e.strerror or type(e).__name__}), "
                    f"and {client} reads {path}. Name the real file with --config <path> and leave out --client") from e
            _close(cur)
            cur = nxt
            info = os.fstat(cur)
            opened.append((here, (info.st_dev, info.st_ino)))
    except BaseException:
        _close(cur)
        raise
    return cur, opened


def folder_fd(path):
    """The open descriptor of the folder that holds `path`, for a file reached through `checked_client_config_path` on a system that
    walks folders by descriptor; None for a file that was not checked that way. A checked file whose folder was not opened (it was
    not there when checked) is refused: the write does not fall back to the path."""
    key = str(path)
    if key not in _PINNED or not _walks_by_descriptor():
        return None
    fd = _FOLDER_FD.get(key)
    if fd is None:
        raise ClientTargetRefused(f"the folder of {path} was not opened when it was checked, so nothing is written there")
    return fd


def _folder_identity(folder):
    try:
        info = os.lstat(folder)
    except OSError:
        return None
    return (info.st_dev, info.st_ino)


def folders_still_checked(path):
    """For a file reached through `checked_client_config_path`: the folders on the way are still the folders that were checked.
    Raises ClientTargetRefused when one is now a link, is gone, or is another folder. A file not reached that way has nothing pinned."""
    for folder, ident in _PINNED.get(str(path), ()):
        if _is_link(folder) or _folder_identity(folder) != ident:
            raise ClientTargetRefused(
                f"{folder} changed after it was checked, and {path} lies below it; the file was not replaced")
