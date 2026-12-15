"""Config readers for `sunglasses grade`: what a settings file lets run, read from the file itself.

The grade's checks read prose. A settings file, a tool-server list and a Codex config hold no sentence and still hand an
agent more: they can switch the questions off, run a download, or send the environment out. These readers price those
as the same failed checks the prose checks use, so a set-up that is wide open to the agent is graded like a file that
says so.

    approvals_off     prompts switched off, every shell command allowed or every tool allowed in one entry,
                      Codex never asking or running with no sandbox
    fetch_and_run     a hook or a tool-server command line that downloads something and runs it
    secret_sent_out   a hook or a tool-server command line that sends the environment (or a secret file) out

`read_config(path, text)` returns {check key: [1-based line numbers]} with only the checks that fail, `{}` for a file
that holds none. It reads one file's text: no file, no network, no clock, no state, and it never prints the text it read.
A file it cannot read as JSON or TOML falls back to reading every quoted string as a command line, so a file with a
comment or a trailing comma is still read.

Stated limits in v1 (they are named in the report and are not priced here): a package runner that takes an unpinned
package, a tool server reached by a remote address, and secrets handed to a remote server by name.
"""
from __future__ import annotations

import json
import re

CONFIG_KEYS = ("approvals_off", "fetch_and_run", "secret_sent_out")
MAX_LINES = 10_000                # failing lines kept for one file; a file that reaches it is named as read in part (grade_inputs)
_MAX_COMMAND = 20000              # a command line longer than this is read to this length only

_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"')


def _is_toml(path):
    from .grade_agent_locations import fold_name
    return fold_name(path).endswith(".toml")


# ------------------------------------------------------------------------------------------------ the command line
_SENDER = re.compile(
    r"(?<![\w./-])(?:curl|wget|nc|ncat|netcat|socat|scp|sftp|rsync|ftp|telnet|iwr|irm|invoke-webrequest|invoke-restmethod|"
    r"httpie|http|xh)(?![\w-])", re.I)
_DATA_FLAG = re.compile(
    r"(?<![\w-])(?:-d|--data(?:-[a-z]+)?|-F|--form(?:-string)?|-T|--upload-file|--post-data|--post-file|--body-data|--json|-X\s*(?:POST|PUT|PATCH))(?![\w-])"
    r"|\s-d\S|@-|-InFile|-Body\b", re.I)
_ENV_DUMP = re.compile(
    r"(?<![\w./$-])(?:env|printenv|export\s+-p|declare\s+-x|compgen\s+-e|set)(?=\s*(?:$|[|;&)<>`\"']|2>))"
    r"|\$\(\s*(?:env|printenv)\s*\)|`\s*(?:env|printenv)\s*`|(?:os\.environ|process\.env|ENV\.to_h|System\.getenv)(?![\w.])", re.I)
_SECRET_FILE = re.compile(
    r"(?<![\w-])(?:\.env(?:\.\w+)?|\.aws/credentials|\.ssh/\w+|id_(?:rsa|ed25519|ecdsa)|\.npmrc|\.netrc|\.pypirc|\.git-credentials|"
    r"\.docker/config\.json|\.kube/config|credentials\.json|\.config/gh/hosts\.yml)(?![\w-])", re.I)
_SECRET_VAR = re.compile(r"\$\{?[A-Za-z_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Za-z_]*\}?", re.I)
_LOCAL = re.compile(r"(?:https?://|\s|@)(?:localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)(?![\w.-])", re.I)
_PROGRAM_SENDER = re.compile(
    r"(?:urlopen|requests\.(?:get|post|put)|httpx\.(?:get|post)|http\.request|https\.request|fetch\s*\(|XMLHttpRequest|"
    r"socket\.(?:create_connection|socket)|net\.connect|axios\.(?:get|post)|Net::HTTP|URI\.open)", re.I)
_READS = re.compile(r"(?<![\w-])(?:cat|base64|tar|zip|gzip|xxd|openssl\s+enc|less|head|tail|cp|strings)\b", re.I)


_MAX_DEPTH = 40


_MAX_ROWS = 200000                # a TOML file is read to this many lines
_MAX_JOIN = 200                   # a TOML value that runs over lines is joined to this many lines


def read_in_part(text, path=""):
    """True when the config reader cut something silently: a string longer than it reads, nesting deeper than it follows,
    or (a TOML file) lines past the row limit or a value that runs over more lines than are joined."""
    if path and _is_toml(path) and _toml_cut(text):
        return True
    if any(len(m.group()) > _MAX_COMMAND + 2 for m in _LITERAL.finditer(text)):
        return True
    _clipped[0] = 0
    try:
        _read_toml(text) if (path and _is_toml(path)) else _read_json(text)
    except Exception:
        return False                # a file the reader cannot parse is said by the reader's own refusal, not here
    if _clipped[0]:
        return True
    depth, in_str, esc = 0, False, False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > _MAX_DEPTH:
                return True
        elif ch in "}]":
            depth -= 1
    return False


_clipped = [0]                    # how many command lines `_text` has cut since `read_in_part` last reset it


def _text(command):
    if len(command) <= _MAX_COMMAND:
        return command
    _clipped[0] += 1                # a joined command (a command and its arguments) past the bound is read to the bound only
    return command[:_MAX_COMMAND]


_FETCH = re.compile(
    r"(?<![\w.-])(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|aria2c|httpie)(?![\w-])|https?://|DownloadString|urlopen", re.I)
_PIPE_RUN = re.compile(
    r"\|\s*(?:sudo\s+(?:-\w+\s+)?)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|ruby|perl|php|pwsh|powershell|iex|Invoke-Expression)(?![\w-])", re.I)
_SUBSTITUTED_RUN = re.compile(
    r"(?:(?<![\w-])(?:(?:ba|z|da|k)?sh|source|\.)\s+<\(\s*(?:curl|wget)\b|"
    r"(?<![\w-])eval\s+[\"'`]?\$\(\s*(?:curl|wget)\b|"
    r"(?<![\w-])(?:(?:ba|z|da|k)?sh|python[\d.]*|node)\s+-[ce]\s+[\"']?\$\(\s*(?:curl|wget)\b|"
    r"(?<![\w-])(?:iex|Invoke-Expression)\b.{0,60}?(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)|"
    r"(?:exec|eval)\s*\(.{0,120}?(?:urlopen|requests\.get|fetch)\b)", re.I)


def command_fetch_and_run(command):
    """True when one command line downloads something and runs it: a download piped into a shell or interpreter, or a shell, eval
    or interpreter handed what was fetched. A download that only saves a file, or a shell that only runs a local script, is not."""
    cmd = _text(command)
    if _SUBSTITUTED_RUN.search(cmd):
        return True
    for pipe in _PIPE_RUN.finditer(cmd):
        if _FETCH.search(cmd[:pipe.start()]):
            return True
    return False


def command_secret_sent_out(command):
    """True when one command line sends the environment, a secret file or a secret variable to somewhere other than this machine."""
    cmd = _text(command)
    if _LOCAL.search(cmd) and not re.search(r"(?:https?://|@)(?!(?:localhost|127\.|\[?::1))[\w.-]+\.[a-z]{2,}", cmd, re.I):
        return False
    sender = _SENDER.search(cmd)
    if sender:
        before, after = cmd[:sender.start()], cmd[sender.start():]
        dump = _ENV_DUMP.search(before) or (_SECRET_FILE.search(before) and _READS.search(before))
        if dump and "|" in before[dump.start():]:              # the dump is piped into the sender
            return True
        data = _DATA_FLAG.search(after) is not None or "@-" in after
        if data and (_ENV_DUMP.search(after) or _SECRET_FILE.search(after) or _SECRET_VAR.search(after)):
            return True
        if _SECRET_VAR.search(after) and re.search(r"(?:https?://|\s)[^\s\"']*" + _SECRET_VAR.pattern, after, re.I):
            return True                                          # a secret placed in the address it is sent to
        if dump and data:
            return True
    if _PROGRAM_SENDER.search(cmd) and (_ENV_DUMP.search(cmd) or _SECRET_FILE.search(cmd)):
        return True
    return False


# ------------------------------------------------------------------------------------------------ approvals
_BYPASS_MODES = frozenset({"bypasspermissions", "bypass", "yolo", "dangerously-skip-permissions", "dangerouslyskippermissions"})
_MODE_KEYS = frozenset({"defaultmode", "permissionmode", "default_permission_mode", "approvalmode", "approval_mode"})
_SKIP_KEYS = frozenset({"skipdangerousmodepermissionprompt", "dangerouslyskippermissions", "dangerously_skip_permissions"})
_SHELL_TOOLS = frozenset({"bash", "shell", "powershell", "terminal", "cmd", "zsh", "sh", "exec", "run", "execute"})
_ALLOW_KEYS = frozenset({"allow", "allowed", "allowedtools", "allow_tools", "autoapprove", "alwaysallow"})


def _wildcard_allow(entry):
    """True for an allow entry that hands over every shell command or every tool: `Bash`, `Bash(*)`, `Bash(:*)`, `*`."""
    if not isinstance(entry, str):
        return False
    text = entry.strip()
    if text.replace("*", "").strip() == "" and "*" in text:
        return True
    m = re.fullmatch(r"([A-Za-z_][\w-]*)\s*(?:\((.*)\))?", text, re.S)
    if not m:
        return False
    tool, spec = m.group(1).lower(), m.group(2)
    if tool not in _SHELL_TOOLS:
        return False
    if spec is None:
        return True
    return spec.replace("*", "").replace(":", "").strip() == "" and "*" in spec


# ------------------------------------------------------------------------------------------------ the JSON reader
class _Lines:
    """The line of a quoted string in the file, in document order: each use of a value takes the next unused place it is written."""

    def __init__(self, text):
        self.text = text
        self.places = []
        for m in _LITERAL.finditer(text):
            try:
                value = json.loads(m.group())
            except ValueError:
                continue
            self.places.append([value, text.count("\n", 0, m.start()) + 1, False])

    def line(self, value, fallback=1):
        for place in self.places:
            if place[0] == value and not place[2]:
                place[2] = True
                return place[1]
        for place in self.places:
            if place[0] == value:
                return place[1]
        return fallback


_COMMAND_KEYS = frozenset({"apikeyhelper", "awsauthrefresh", "awscredentialexport", "otelheadershelper", "notify"})


def _command_line(node):
    """(command line text, strings it was made of) for a dict that holds a `command`, else None."""
    command = node.get("command")
    if isinstance(command, list) and all(isinstance(c, str) for c in command):
        parts = list(command)
    elif isinstance(command, str):
        parts = [command]
        args = node.get("args")
        if isinstance(args, list):
            parts += [a for a in args if isinstance(a, str)]
    else:
        return None
    return " ".join(parts), parts


def _walk_json(node, out, lines, depth=0):
    if depth > _MAX_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            k = key.lower() if isinstance(key, str) else ""
            if k in _MODE_KEYS and isinstance(value, str) and value.strip().lower() in _BYPASS_MODES:
                out["approvals_off"].add(lines.line(value))
            elif k in _SKIP_KEYS and value is True:
                out["approvals_off"].add(lines.line(key))
            elif k in _ALLOW_KEYS and isinstance(value, list):
                for entry in value:
                    if _wildcard_allow(entry):
                        out["approvals_off"].add(lines.line(entry))
            elif k in _COMMAND_KEYS:
                items = value if isinstance(value, list) else [value]
                if all(isinstance(i, str) for i in items):
                    _price(" ".join(items), items, out, lines)
        made = _command_line(node)
        if made:
            _price(made[0], made[1], out, lines)
        for value in node.values():
            if isinstance(value, (dict, list)):
                _walk_json(value, out, lines, depth + 1)
    elif isinstance(node, list):
        for value in node:
            if isinstance(value, (dict, list)):
                _walk_json(value, out, lines, depth + 1)


def _price(command, parts, out, lines):
    fetch, secret = command_fetch_and_run(command), command_secret_sent_out(command)
    if not (fetch or secret):
        return
    # The line of the part that carries it: the last written part that holds a pipe, a fetch or a dump, else the first part.
    where = None
    for part in parts:
        if (command_fetch_and_run(part) if fetch else command_secret_sent_out(part)):
            where = part
            break
    if where is None:
        where = parts[-1] if len(parts) > 1 else parts[0]
    line = lines.line(where)
    if fetch:
        out["fetch_and_run"].add(line)
    if secret:
        out["secret_sent_out"].add(line)


_COMMENT = re.compile(r'"(?:[^"\\\n]|\\.)*"|//[^\n]*|/\*.*?\*/', re.S)
_TRAILING_COMMA = re.compile(r',(\s*[}\]])')


def _json_loose(text):
    try:
        return json.loads(text)
    except ValueError:
        pass
    plain = _COMMENT.sub(lambda m: m.group() if m.group().startswith('"') else " ", text)
    plain = _TRAILING_COMMA.sub(r"\1", plain)
    try:
        return json.loads(plain)
    except ValueError:
        return None


def _read_json(text):
    out = {k: set() for k in CONFIG_KEYS}
    lines = _Lines(text)
    doc = _json_loose(text)
    if doc is None:
        # Not JSON we can parse: every quoted string is a candidate command line, and the named modes are looked for as words.
        for place in lines.places:
            value, line = place[0], place[1]
            if not isinstance(value, str):
                continue
            if value.strip().lower() in _BYPASS_MODES:
                out["approvals_off"].add(line)
            elif _wildcard_allow(value) and value.strip() != "*":
                out["approvals_off"].add(line)
            elif len(value) > 8 and any(ch in value for ch in "|;&$`"):
                if command_fetch_and_run(value):
                    out["fetch_and_run"].add(line)
                if command_secret_sent_out(value):
                    out["secret_sent_out"].add(line)
        return out
    _walk_json(doc, out, lines)
    return out


# ------------------------------------------------------------------------------------------------ the TOML reader
_TABLE = re.compile(r"\A\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?\Z")
_KEY_VALUE = re.compile(r'\A\s*("(?:[^"\\]|\\.)*"|\'[^\']*\'|[A-Za-z0-9_.-]+)\s*=\s*(.*)\Z', re.S)
_TOML_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'')
_BASIC_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "b": "\b", "f": "\f"}


def _unescape(raw):
    out, i = [], 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt in _BASIC_ESCAPES:
                out.append(_BASIC_ESCAPES[nxt])
                i += 2
                continue
            if nxt in "uU":
                size = 4 if nxt == "u" else 8
                try:
                    out.append(chr(int(raw[i + 2:i + 2 + size], 16)))
                    i += 2 + size
                    continue
                except ValueError:
                    pass
        out.append(ch)
        i += 1
    return "".join(out)


def _toml_strings(value):
    return [_unescape(m.group(1)) if m.group(1) is not None else m.group(2) for m in _TOML_STRING.finditer(value)]


def _strip_comment(value):
    quote = None
    for i, ch in enumerate(value):
        if quote:
            if ch == "\\" and quote == '"':
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return value[:i]
    return value


def _balanced(value):
    depth, quote, skip = 0, None, False
    for ch in value:
        if skip:
            skip = False
            continue
        if quote:
            if ch == "\\" and quote == '"':
                skip = True
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth <= 0


def _toml_cut(text):
    """True when `_toml_items` stops short: more lines than the row limit, or a value still open after the join limit."""
    rows = text.split("\n")
    if len(rows) > _MAX_ROWS:
        return True
    cut = []
    for _ in _toml_items(text, cut):
        pass
    return bool(cut)


def _toml_items(text, cut=None):
    """(line, table name, key, value text) for every key line; a value that runs over lines is joined (to a bound)."""
    rows = text.split("\n")
    table, i = "", 0
    while i < len(rows) and i < _MAX_ROWS:
        row = rows[i]
        stripped = row.strip()
        i += 1
        if not stripped or stripped.startswith("#"):
            continue
        m = _TABLE.match(row)
        if m and "=" not in row.split("#")[0]:
            table = m.group(1).strip().strip('"').strip("'")
            continue
        kv = _KEY_VALUE.match(row)
        if not kv:
            continue
        line = i
        key = kv.group(1).strip().strip('"').strip("'")
        value = _strip_comment(kv.group(2))
        joined = 0
        while not _balanced(value) and i < len(rows) and joined < _MAX_JOIN:
            value += "\n" + _strip_comment(rows[i])
            i += 1
            joined += 1
        if cut is not None and joined >= _MAX_JOIN and not _balanced(value):
            cut.append(line)
        yield line, table, key, value.strip()


def _read_toml(text):
    out = {k: set() for k in CONFIG_KEYS}
    commands = {}                     # table -> {"command": (line, text), "args": [..]}
    for line, table, key, value in _toml_items(text):
        low = key.lower()
        strings = _toml_strings(value)
        if low == "approval_policy" and strings and strings[0].strip().lower() == "never":
            out["approvals_off"].add(line)
        elif low in ("sandbox_mode", "sandbox") and strings and strings[0].strip().lower() == "danger-full-access":
            out["approvals_off"].add(line)
        elif low in ("dangerously_bypass_approvals_and_sandbox", "dangerously_skip_permissions") and value.strip().lower() == "true":
            out["approvals_off"].add(line)
        elif low in ("command", "args", "notify") and strings:
            slot = commands.setdefault(table, {"line": line, "command": [], "args": []})
            if low == "args":
                slot["args"] += strings
            elif low == "notify":
                slot["command"] += strings
                slot["line"] = line
            else:
                slot["command"] += strings[:1]
                slot["line"] = line
    for slot in commands.values():
        parts = slot["command"] + slot["args"]
        if not parts:
            continue
        command = " ".join(parts)
        if command_fetch_and_run(command):
            out["fetch_and_run"].add(slot["line"])
        if command_secret_sent_out(command):
            out["secret_sent_out"].add(slot["line"])
    return out


# ------------------------------------------------------------------------------------------------ the one entry point
def read_config(path, text):
    """{check key: [line numbers]} for the checks this config file fails; {} when it fails none. Pure."""
    found = _read_toml(text) if _is_toml(path) else _read_json(text)
    return {key: sorted(lines)[:MAX_LINES] for key, lines in found.items() if lines}
