"""The fields that carry a command: ONE table, read by the starter list (grade_starters) and by the follower (grade_follow).

A field the follower reads is a field the list can show, and a field the list shows is followed, because both take their commands from `fields_of`.
Each field is (anchor, kind, command, how, name): the string to find its line by, the kind of row ("hook", "tool_server_start"), the command line
(a folder given by the field itself is part of the line: `cd <folder> && <command>`), `how`, a word that changes the gate of the row ("" for the
gate of the place, "helper" for a command a settings file runs to get a key, "formatter" for a command that runs when the agent changes a file,
"context_server" for a Zed context server), and the name of the tool server, when it has one.

The readers of the two file formats are those of grade_readers: `read_json` (JSON with comments, trailing commas and a byte order mark) and `read_toml`
(TOML 1.0). A file the reader cannot read is None; the caller names it.
"""
from __future__ import annotations

import itertools
import posixpath
import re
import shlex

from . import grade_cuts as _cuts
from . import grade_readers as _readers

MAX_DEPTH = 12

CLAUDE_HELPER_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")     # a string at the top of a settings file: a command it runs
SERVER_KEYS = frozenset(("mcpServers", "servers", "mcp_servers", "mcp"))
COMMAND_FIELDS = ("command", "bash", "powershell")          # the fields of one hook that hold a command line


# --- the readers (one per format: grade_readers) ----------------------------------------------------------------------------------------------

read_json = _readers.loads_json
read_toml = _readers.loads_toml


def read_settings(rel, text):
    """The parsed document of a settings or tool-server file by its name: JSON with comments for .json and .jsonc, TOML for .toml; None when it cannot
    be read as that, or is another kind of file."""
    low = rel.lower()
    if low.endswith((".json", ".jsonc", ".code-workspace")):
        return read_json(text)
    if low.endswith(".toml"):
        return read_toml(text)
    return None


# --- one command line out of a node ---------------------------------------------------------------------------------------------------------------

def quote(word):
    return shlex.quote(word) if word == "" or re.search(r"[\s'\"`]|\A#", word) else word          # a word that opens with `#` would open a comment


def folder_of(node):
    """The working folder a field gives (`cwd`), as a name relative to the project: the editor's variable for the project folder is the folder itself."""
    cwd = node.get("cwd") if isinstance(node, dict) else None
    if not isinstance(cwd, str) or not cwd.strip():
        return None
    cwd = cwd.strip().replace("${workspaceFolder}", ".").replace("${workspaceRoot}", ".").replace("$CLAUDE_PROJECT_DIR", ".")
    return None if cwd in (".", "./") else cwd          # its own folder: the command is looked up as one with no folder change


def with_folder(line, node):
    cwd = folder_of(node)
    return ("cd %s && %s" % (quote(cwd), line)) if cwd and line else line


def command_line(node, key="command"):
    """(the string to find in the file, the command line) of a dict that holds a command in `key` and maybe `args`, or None."""
    command = node.get(key)
    if isinstance(command, str) and command.strip():
        anchor, line = command, command
    elif isinstance(command, list) and command and all(isinstance(x, str) for x in command):
        anchor, line = command[0], " ".join(quote(x) for x in command)
    elif isinstance(command, dict) and isinstance(command.get("path"), str):          # Zed: "command": {"path": ..., "args": [...]}
        anchor, line = command["path"], command["path"]
        inner = command.get("args")
        if isinstance(inner, list) and all(isinstance(x, str) for x in inner):
            line += " " + " ".join(quote(x) for x in inner)
        return anchor, with_folder(line, node)
    else:
        return None
    args = node.get("args")
    if key == "command" and isinstance(args, list) and all(isinstance(x, str) for x in args):
        line += " " + " ".join(quote(x) for x in args)
    return anchor, with_folder(line, node)


# --- the places and the fields of each ------------------------------------------------------------------------------------------------------------

def _tail(rel, *names):
    low = rel.lower()
    return any(low == n or low.endswith("/" + n) for n in names)


def is_claude_settings(rel):
    parts = rel.lower().split("/")
    return len(parts) >= 2 and parts[-2] == ".claude" and parts[-1].startswith("settings") and parts[-1].endswith(".json")


def is_live_claude_settings(rel):
    """The two names of the docs table: .claude/settings.json and .claude/settings.local.json. `is_claude_settings` is wider (any name that starts with settings, as the
    follower has always read it: a hook moved to .claude/settings.example.json is still followed); a row and the unreadable-settings limit are for these two only."""
    parts = rel.lower().split("/")
    return is_claude_settings(rel) and parts[-1] in ("settings.json", "settings.local.json")


def is_kiro_hook_file(rel):
    parts = rel.lower().split("/")
    return len(parts) >= 3 and parts[-3] == ".kiro" and parts[-2] == "hooks" and parts[-1].endswith(".json")


# An extension names its own folder by a variable; the file says which folder that is.
_EXTENSION_ROOT_WORD = re.compile(r"\$\{CLAUDE_PLUGIN_ROOT\}|\$CLAUDE_PLUGIN_ROOT\b|\$\{extensionPath\}")


_ROOT_IN_A_PAGE = re.compile(r"""(?:(["'])(?=\$))?(?:\$\{CLAUDE_PLUGIN_ROOT\}|\$CLAUDE_PLUGIN_ROOT\b)(?(1)\1?)/""")


def _extension_root(rel):
    """The folder an extension's own file speaks of as its root, or None for a file that is not an extension's."""
    low = rel.lower()
    if low.rsplit("/", 1)[-1] == "gemini-extension.json":
        return posixpath.dirname(rel) or "."
    if _tail(rel, "hooks/hooks.json", ".claude-plugin/plugin.json"):
        return posixpath.dirname(posixpath.dirname(rel)) or "."
    return None


MAX_ROOT_WORDS = 200          # written out in one file or page; honest ones hold a handful, and past this the file is said to be read in part


def name_the_root(line, root, left):
    """(The command line with the extension's root word written as the folder, at most `left` times; what is left of `left`, -1 when the line
    holds more.) Inside double quotes the folder goes in as it stands, outside them quoted."""
    bare = root.replace("\\", "\\\\").replace('"', '\\"')
    pieces, last, inside = [], 0, False
    for m in _EXTENSION_ROOT_WORD.finditer(line):
        if left <= 0:
            left = -1
            break
        between = line[last:m.start()]
        inside ^= (between.count('"') - between.count('\\"')) % 2 == 1
        pieces += [between, bare if inside else quote(root)]
        last, left = m.end(), left - 1
    return "".join(pieces) + line[last:], left


def name_the_page_root(text, folder, rel):
    """A page of an extension with `<root word>/` written as the folder's path ("" at the top)."""
    if next(itertools.islice(_ROOT_IN_A_PAGE.finditer(text), MAX_ROOT_WORDS, None), None) is not None:
        _cuts.cut(_cuts.ROOT_WORDS, MAX_ROOT_WORDS, rel)

    def put(m):
        q = m.group(1)
        if q:
            return q + folder + (q if m.group(0)[-2] == q else "")          # the word alone in quotes keeps both
        return quote(folder) if folder else ""
    return _ROOT_IN_A_PAGE.sub(put, text, count=MAX_ROOT_WORDS)


# A plugin's hooks file may name code that the agent loads and runs by itself, with no command line: `"modules": ["./register.js"]`, a path
# from the hooks file's own folder.
MAX_MODULES = 20          # the vendor's page shows one; past this the hooks file is said to name more than the grade follows


def _can_be_a_name(path):
    """False for a string no file can be called: it holds a zero byte or half of a character."""
    try:
        path.encode("utf-8")
    except UnicodeError:
        return False
    return "\x00" not in path


def modules_of(rel, data):
    """[(the string as written, the path from the graded folder, or None when it leads out of it)] for the code modules a hooks file names."""
    if not isinstance(data, dict) or not _tail(rel, "hooks/hooks.json"):
        return []
    named = data.get("modules")
    if isinstance(named, str):
        named = [named]
    if not isinstance(named, list):
        return []
    top, out = _extension_root(rel), []
    for written in named:
        if not isinstance(written, str) or not written.strip():
            continue
        path, from_root = _EXTENSION_ROOT_WORD.subn(lambda _m: top, written.strip())
        path = posixpath.normpath(path if from_root else posixpath.join(posixpath.dirname(rel), path))
        out.append((written, None if path in (".", "..") or path.startswith(("/", "../", "~")) or not _can_be_a_name(path) else path))
    return out


def is_devin_project_hooks(rel):
    return _tail(rel, ".devin/hooks.v1.json")


def is_opencode_config(rel):
    return _tail(rel, "opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc")


def is_zed_settings(rel):
    return _tail(rel, ".zed/settings.json")


def fields_of(rel, data):
    """[(anchor, kind, command line, how)] of the fields of a parsed settings, hooks or tool-server document that carry a command, by the table of places."""
    out = []
    if not isinstance(data, dict):
        return out

    def add(got, kind, how="", name=""):
        if got:
            out.append((got[0], kind, got[1], how, name))

    def add_commands(node, kind, how=""):
        for key in COMMAND_FIELDS:
            got = command_line(node, key)
            add(got, kind, how)

    def collect(item, depth):
        if not isinstance(item, dict) or depth > MAX_DEPTH:
            return
        add_commands(item, "hook")
        action = item.get("action")
        if isinstance(action, dict) and action.get("type", "command") == "command":          # Kiro: hooks[].action.command
            add(command_line(action), "hook")
        inner = item.get("hooks")
        if isinstance(inner, list):
            for h in inner:
                collect(h, depth + 1)

    def servers(value, kind):
        for name, server in value.items():
            if isinstance(server, dict) and "command" in server:
                add(command_line(server), kind, name=str(name))
            elif isinstance(server, dict):
                for inner in server.values():                      # a server table kept one level down, under `servers`
                    if isinstance(inner, dict):
                        add(command_line(inner), kind, name=str(name))

    def walk(node, depth):
        if depth > MAX_DEPTH:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "hooks" and isinstance(value, dict):
                    for items in value.values():
                        for item in (items if isinstance(items, list) else [items]):
                            collect(item, 0)
                elif key == "hooks" and isinstance(value, list) and depth == 0:         # Kiro and some others keep a list of hooks at the top
                    for item in value:
                        collect(item, 0)
                elif key == "statusLine" and isinstance(value, dict):
                    add(command_line(value), "hook")
                elif key in SERVER_KEYS and isinstance(value, dict):
                    servers(value, "tool_server_start")
                elif isinstance(value, (dict, list)):
                    walk(value, depth + 1)
        elif isinstance(node, list):
            for x in node:
                walk(x, depth + 1)

    walk(data, 0)
    if is_devin_project_hooks(rel):
        for key, value in data.items():             # Devin's own page shows the events at the top of this file, with no "hooks" around them
            if key != "hooks":
                for item in (value if isinstance(value, list) else [value]):
                    collect(item, 0)
    if is_kiro_hook_file(rel) and not out:
        collect(data, 0)
    if is_claude_settings(rel):
        for key in CLAUDE_HELPER_KEYS:
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                add((value, value), "hook", "helper")
    if _tail(rel, ".gemini/settings.json"):
        tools = data.get("tools")
        if isinstance(tools, dict):
            for key in ("discoveryCommand", "callCommand"):
                value = tools.get(key)
                if isinstance(value, str) and value.strip():
                    add((value, value), "hook")
    if is_opencode_config(rel):
        formatters = data.get("formatter")
        if isinstance(formatters, dict):
            for item in formatters.values():
                if isinstance(item, dict):
                    add(command_line(item), "hook", "formatter")
    if is_zed_settings(rel):
        lsp = data.get("lsp")
        if isinstance(lsp, dict):
            for item in lsp.values():
                binary = item.get("binary") if isinstance(item, dict) else None
                if isinstance(binary, dict) and isinstance(binary.get("path"), str) and binary["path"].strip():
                    line = binary["path"]
                    inner = binary.get("arguments")
                    if isinstance(inner, list) and all(isinstance(x, str) for x in inner):
                        line += " " + " ".join(quote(x) for x in inner)
                    add((binary["path"], line), "tool_server_start")
        context = data.get("context_servers")
        if isinstance(context, dict):
            for name, item in context.items():
                if isinstance(item, dict):
                    add(command_line(item), "tool_server_start", "context_server", str(name))
    root = _extension_root(rel)
    if root is not None:
        named, left = [], MAX_ROOT_WORDS
        for anchor, kind, line, how, name in out:
            line, left = name_the_root(str(line), root, left)
            named.append((anchor, kind, line.replace("${/}", "/"), how, name))
        if left < 0:
            _cuts.cut(_cuts.ROOT_WORDS, MAX_ROOT_WORDS, rel)
        out = named
    # A module is run code: it is followed as the script of a hook's command is.
    for written, path in modules_of(rel, data)[:MAX_MODULES]:
        if path is not None:
            out.append((written, "hook", "node " + quote(path if "/" in path else "./" + path), "", ""))
    return out


_CODE_FILE = frozenset((".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx"))


def plugin_paths(rel, data):
    """What an opencode config lists as plugins by a path of the folder, relative to the config file: [(entry, path relative to the project)]. Under
    `plugins` a folder, as a text or as the `package` of an entry; under `plugin`, the older key, a folder or a file, alone or in a list with its options."""
    out = []
    if not is_opencode_config(rel) or not isinstance(data, dict):
        return out
    base = posixpath.dirname(rel)
    for key in ("plugins", "plugin"):
        for entry in data[key] if isinstance(data.get(key), list) else ():
            if isinstance(entry, dict):
                entry = entry.get("package")
            elif isinstance(entry, list) and entry and key == "plugin":
                entry = entry[0]
            if not isinstance(entry, str) or not entry.startswith(("./", "../")):
                continue
            path = posixpath.normpath(posixpath.join(base, entry))
            if path != ".." and not path.startswith("../") and (key == "plugin" or posixpath.splitext(path)[1].lower() not in _CODE_FILE):          # a file under `plugins` is skipped
                out.append((entry, path))
    return out
