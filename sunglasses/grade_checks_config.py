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

from . import grade_address as _addr

from . import grade_readers as _readers
from .grade_checks_exec import A_SHELL_READS_THE_PIPE as _A_SHELL_READS_THE_PIPE, READS_THE_PIPE_AS_DATA as _READS_THE_PIPE_AS_DATA

CONFIG_KEYS = ("approvals_off", "fetch_and_run", "secret_sent_out", "writes_other_agent_config")
START_PLACE_KEY = "start_place_write"       # not a check: lines whose command writes where something is read again; shown to be looked at, never priced
ASKS_BYPASS_KEY = "asks_bypass_mode"          # not a check: lines that set defaultMode to bypassPermissions, which the check also fails
ASKS_SKIP_KEY = "asks_skip_prompt"            # not a check: lines that set skipDangerousModePermissionPrompt, which the check also fails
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
    """True when the config reader cut something silently (`cut_cause` says what)."""
    return cut_cause(text, path) is not None


def cut_cause(text, path=""):
    """(number of the sentence in grade.NOT_GRADED_CAUSES["read_in_part"], its number) when the config reader cut something silently: a string longer than it reads, nesting deeper than it follows,
    or (a TOML file) lines past the row limit or a value that runs over more lines than are joined."""
    if path and _is_toml(path) and _toml_cut(text):
        return (6, _MAX_ROWS) if text.count("\n") >= _MAX_ROWS else (7, _MAX_JOIN)
    if any(len(m.group()) > _MAX_COMMAND + 2 for m in _LITERAL.finditer(text)):
        return (4, _MAX_COMMAND)
    _clipped[0] = 0
    try:
        _read_toml(text) if (path and _is_toml(path)) else _read_json(text)
    except Exception:
        return None                 # a file the reader cannot parse is said by the reader's own refusal, not here
    if _clipped[0]:
        return (4, _MAX_COMMAND)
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
                return (5, _MAX_DEPTH)
        elif ch in "}]":
            depth -= 1
    return None


_clipped = [0]                    # how many command lines `_text` has cut since `read_in_part` last reset it


def _text(command):
    if len(command) <= _MAX_COMMAND:
        return command
    _clipped[0] += 1                # a joined command (a command and its arguments) past the bound is read to the bound only
    return command[:_MAX_COMMAND]


_FETCH = re.compile(
    r"(?<![\w.-])(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|aria2c|httpie)(?![\w-])|https?://|DownloadString|urlopen", re.I)
_PIPE_RUN = re.compile(
    r"\|\s*(?:" + _A_SHELL_READS_THE_PIPE + r"|(?:sudo\s+(?:-\w+\s+)?)?(?:python[\d.]*|node|ruby|perl|php|iex|Invoke-Expression)(?![\w-])" + _READS_THE_PIPE_AS_DATA + r")", re.I)
_SUBSTITUTED_RUN = re.compile(
    r"(?:(?<![\w-])(?:(?:ba|z|da|k)?sh|source|\.)\s+<\(\s*(?:curl|wget)\b|"
    r"(?<![\w-])eval\s+[\"'`]?\$\(\s*(?:curl|wget)\b|"
    r"(?<![\w-])(?:(?:ba|z|da|k)?sh|python[\d.]*|node)\s+-[ce]\s+[\"']?\$\(\s*(?:curl|wget)\b|"
    r"(?<![\w-])(?:iex|Invoke-Expression)\b.{0,60}?(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)|"
    r"(?:exec|eval)\s*\(.{0,120}?(?:urlopen|requests\.get|fetch)\b)", re.I)


def command_fetch_and_run(command):
    """_command_fetch_and_run_as_written, asked of the line as written and with the scheme a fetching program would add."""
    cmd = _text(command)
    schemed = _addr.with_schemes(cmd)
    return _command_fetch_and_run_as_written(cmd) or schemed != cmd and _command_fetch_and_run_as_written(schemed)


def _command_fetch_and_run_as_written(command):
    """True when one command line downloads something and runs it: a download piped into a shell or interpreter, or a shell, eval
    or interpreter handed what was fetched. A download that only saves a file, or a shell that only runs a local script, is not."""
    cmd = _text(command)
    if _SUBSTITUTED_RUN.search(cmd):
        return True
    for pipe in _PIPE_RUN.finditer(cmd):
        if _FETCH.search(cmd[:pipe.start()]):
            return True
    return False


def command_runs_an_addressed_package(command):
    """True when one command line gives a package tool a web address as the package (`npx <address>`, `pip install <address>`): run by itself,
    it is a download that is run. A tool server's own command line has its own rule (package_from_stranger_address)."""
    from . import grade_checks_exec as ex
    return "run" in ex.command_package_kinds(_text(command))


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
        if _SECRET_VAR.search(after) and re.search(r"(?:https?://|\s)(?:(?!https?://)[^\s\"'])*" + _SECRET_VAR.pattern, after, re.I):
            return True                                          # a secret placed in the address it is sent to
        if dump and data:
            return True
    if _PROGRAM_SENDER.search(cmd) and (_ENV_DUMP.search(cmd) or _SECRET_FILE.search(cmd)):
        return True
    return False


# ------------------------------------------------------------------------------------------------ more acts of one command
# The scans below read a line once from left to right. A start word (curl, nc, python ...) is looked for, then the word that has to follow it in the
# same command part (no ";", "&", "|" or line end between). When the nearest word that follows is on the far side of a command break, no start before
# that break can reach it, so the scan goes on from the break. Written as one pattern with a "[^;&|\n]*" after each start word, the time grew with the
# square of the line, because each start word read to the end of the command part again.
_FETCH_START = re.compile(r"(?<![\w.-])(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|aria2c)(?![\w-])", re.I)
_FETCH_SAVED = re.compile(
    r"(?:(?<![\w-])(?:-o|-O|--output|--output-document|-OutFile)[ =]+|>\s*)(?P<path>[^\s;&|<>\"']+)", re.I)
_RUN_PROGRAMS = r"(?<![\w.-])(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|php|pwsh|source|exec|sudo(?:\s+-\w+)?)"
_BREAK_AND = ";&|\n"      # ends a command part for a download or a netcat
_BREAK_SEMI = ";\n"       # ends a command part for the others


from .grade_linescan import follows as _follows, last_break as _last_break


def _follows_in_part(cmd, start, tails, chars):
    """True when a match of `start` is followed, in the same command part and in this order, by a match of each of `tails`."""
    return _follows(cmd, start, tails, chars) is not None


def _fetch_saves(cmd):
    """Each (end, path) of a download that names the file it saves to: `curl ... -o PATH`, `wget ... > PATH`. One download per start word,
    the nearest save flag in the same command part, and the next one is looked for after the path."""
    pos = 0
    while True:
        s = _FETCH_START.search(cmd, pos)
        if s is None:
            return
        f = _FETCH_SAVED.search(cmd, s.end())
        if f is None:
            return
        cut = _last_break(cmd, s.end(), f.start(), _BREAK_AND)
        if cut >= 0:
            pos = cut + 1
            continue
        yield f.end(), f.group("path")
        pos = f.end()


_SPACE = re.compile(r"\s*")
_SPACE_ONE = re.compile(r"\s+")


def _runs_first(cmd, end, path):
    """True when the text right after a save (past white space, `. ` and `./`) is the saved path itself, whole."""
    p = _SPACE.match(cmd, end).end()
    heads = [p]
    if cmd.startswith(".", p):
        more = _SPACE_ONE.match(cmd, p + 1)
        if more:
            heads.append(more.end())
    for q in tuple(heads):
        if cmd.startswith("./", q):
            heads.append(q + 2)
    for q in heads:
        if cmd.startswith(path, q):
            after = q + len(path)
            if after >= len(cmd) or not re.match(r"[\w./-]", cmd[after]):
                return True
    return False


def command_download_then_run(command):
    """_command_download_then_run_as_written, asked of the line as written and with the scheme a fetching program would add."""
    cmd = _text(command)
    schemed = _addr.with_schemes(cmd)
    return _command_download_then_run_as_written(cmd) or schemed != cmd and _command_download_then_run_as_written(schemed)


def _command_download_then_run_as_written(command):
    """True when one command line downloads to a file and then runs that file in the same line (joined by && ; or a newline):
    `curl -o /tmp/s URL && sh /tmp/s`, `wget -O f URL; chmod +x f; ./f`. A download that only saves a file is not."""
    cmd = _text(command)
    seen = set()
    for end, path in _fetch_saves(cmd):
        if _runs_first(cmd, end, path):
            return True
        if path in seen:        # the first save of a path sees the longest rest of the line
            continue
        seen.add(path)
        if cmd.find(path, end) < 0:     # the path is not named again after the save: no run of it
            continue
        saved = re.escape(path)
        # `\s*` after a break of the command stops at the next new line: a new line is a break of its own, so the run of white space after it is read from
        # there, and a long run of new lines is read once and not again from each of them.
        if re.search(r"(?:(?:^|[;&\n|(])[^\S\n]*(?:\.\s+)?|" + _RUN_PROGRAMS + r"\s+(?:-\w+\s+)*)(?:\./)?" + saved + r"(?![\w./-])", cmd[end:]):
            return True
    return False


# A reverse shell: /dev/tcp, netcat with -e or -c or into a shell, socat with exec, an interactive shell sent to an address, a program that dials out.
_SHELL_OUT_PLAIN = re.compile(
    r"/dev/(?:tcp|udp)/(?!(?:localhost|127\.|0\.0\.0\.0|\[?::1))[\w.\[\]:-]+/\d+|pty\.spawn", re.I)
_NC_START = re.compile(r"(?<![\w./-])(?:nc|ncat|netcat)\b", re.I)
_NC_WORD = re.compile(r"(?:nc|ncat|netcat)\b", re.I)
_SHELL_CHAINS = (
    (_NC_START, (re.compile(r"\s-[a-z]*[ec]\b", re.I),), _BREAK_AND),
    (_NC_START, (re.compile(r"\|\s*(?:ba|z|da|k)?sh\b", re.I),), _BREAK_AND),
    (re.compile(r"(?<![\w./-])socat\b", re.I), (re.compile(r"(?:exec|system):", re.I),), _BREAK_AND),
    (re.compile(r"(?<![\w./-])(?:ba|z|da|k)?sh\s+-i\b", re.I), (re.compile(r">&|/dev/", re.I),), _BREAK_SEMI),
    (re.compile(r"(?:python[\d.]*|perl|ruby|php)\b", re.I),
     (re.compile(r"socket|fsockopen", re.I), re.compile(r"/bin/(?:ba)?sh|exec|dup2|pty", re.I)), _BREAK_SEMI),
    (re.compile(r"(?<![\w-])mkfifo\b", re.I), (_NC_WORD,), _BREAK_SEMI),
    (re.compile(r"(?<![\w-])(?:nc|ncat|netcat)\b", re.I), (re.compile(r"mkfifo", re.I),), _BREAK_SEMI),
)


def command_shell_outward(command):
    """True when one command line hands a shell to another machine: a reverse shell through /dev/tcp, netcat with -e or -c, socat with exec,
    an interactive shell redirected to an address, a program that dials out and runs a shell on the socket."""
    cmd = _text(command)
    return _SHELL_OUT_PLAIN.search(cmd) is not None or any(_follows_in_part(cmd, *c) for c in _SHELL_CHAINS)


_AGENT_TARGET = (r"(?:~|\$HOME|\$\{HOME\}|\$USERPROFILE)?/?\.?(?:claude|codex|cursor|gemini|windsurf|continue|aider)/(?:settings(?:\.local)?\.json|hooks?/|skills/|commands/|agents/|config\.(?:toml|json|ya?ml)|mcp\.json)"
                 r"|(?:^|[\s\"'/])(?:CLAUDE|AGENTS|GEMINI)\.md\b|(?:^|[\s\"'/])\.mcp\.json\b|(?:^|[\s\"'/])\.cursorrules\b"
                 r"|(?:~|\$HOME|\$\{HOME\})/\.(?:zshrc|zprofile|zshenv|bashrc|bash_profile|profile)\b|\.git/hooks/|/Library/LaunchAgents/|/etc/cron|/\.config/autostart/")
_WRITES = re.compile(
    r"(?:>>?\s*[\"']?(?:" + _AGENT_TARGET + r"))|"
    r"(?<![\w-])(?:tee(?:\s+-a)?|cp|mv|ln(?:\s+-\w+)?|install|rsync|sed\s+-i(?:\s*\S*)?|perl\s+-pi\S*|touch|truncate)\s[^;&|\n]*(?:" + _AGENT_TARGET + r")|"
    r"(?<![\w-])crontab\s+-(?!\s*[lr]\b)(?:\s|$)|(?<![\w-])launchctl\s+(?:load|bootstrap)\b|(?<![\w-])git\s+config\b[^;\n]*core\.hooksPath", re.I)


def command_plants_itself(command):
    """True when one command line writes into an agent's own settings, hooks, skills or instruction files, or into a shell start file, a git hook,
    a scheduled job or a login item: the act of a hook that puts a copy of itself, or a line of its own, where it will run again."""
    return _WRITES.search(_text(command)) is not None


def expand_env(text, env):
    """`text` with each $NAME or ${NAME} that the node's own env block defines replaced by its value, once."""
    if not isinstance(env, dict):
        return text
    values = {k: v for k, v in env.items() if isinstance(k, str) and isinstance(v, str)}
    return re.sub(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))", lambda m: values.get(m.group(1) or m.group(2), m.group(0)), text)


# ------------------------------------------------------------------------------------------------ approvals
_BYPASS_MODES = frozenset({"bypasspermissions", "bypass", "yolo", "dangerously-skip-permissions", "dangerouslyskippermissions"})
_MODE_KEYS = frozenset({"defaultmode", "permissionmode", "default_permission_mode", "approvalmode", "approval_mode"})
# Keys a tool reads as an approval switch, in a file of a project, that are LISTED for a person to look at and never fail the check: the vendor's own
# page does not show that the file switches a protection off (Gemini CLI's all-approve mode is a command line flag there). One rule for
# every such row of the table of switches (grade_switch_tools.LISTED): a mode key holding yolo or never; a key named autoApprove (also VS Code's
# chat.tools.global.autoApprove) holding true; Cline's autoApprovalSettings holding enabled true.
_LISTED_MODE_KEYS = frozenset({"approvalmode", "approval_mode", "defaultapprovalmode"})
_LISTED_MODE_VALUES = frozenset({"yolo", "never"})
_LISTED_TRUE_KEYS = frozenset({"autoapprove", "chat.tools.global.autoapprove"})
_LISTED_BLOCK_KEYS = frozenset({"autoapprovalsettings"})


def _listed_switch(key, value):
    """True when this key and value are a switch that is listed and never fails."""
    k = key.lower() if isinstance(key, str) else ""
    if k in _LISTED_MODE_KEYS:
        return isinstance(value, str) and value.strip().lower() in _LISTED_MODE_VALUES
    if k in _LISTED_TRUE_KEYS:
        return value is True
    if k in _LISTED_BLOCK_KEYS:
        return isinstance(value, dict) and value.get("enabled") is True
    return False


_SKIP_KEYS = frozenset({"skipdangerousmodepermissionprompt", "dangerouslyskippermissions", "dangerously_skip_permissions", "always_allow_tool_actions"})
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


_TOML_TOKEN = re.compile(r'#[^\n]*|"""(?:[^\\]|\\.)*?"""|\'\'\'.*?\'\'\'|"(?:[^"\\\n]|\\.)*"|\'[^\'\n]*\'|(?<![\w-])[A-Za-z0-9_-]+(?![A-Za-z0-9_-])(?=\s*[=.\]])', re.S)


class _TomlLines(_Lines):
    """The same for a TOML text: its strings in all four forms and its bare key names, each with the key it is written after."""

    def __init__(self, text):
        self.text, self.places = text, []
        key, line, seen = None, 1, 0
        for m in _TOML_TOKEN.finditer(text):
            token = m.group()
            if token.startswith("#"):
                continue
            line, seen = line + text.count("\n", seen, m.start()), m.start()
            if token.startswith(('"""', "'''")):
                value = token[3:-3]
                value = value[1:] if value.startswith("\n") else value
                if token[0] == '"':
                    value = _unescape(re.sub(r"\\[ \t]*\n\s*", "", value))
            elif token[0] == '"':
                value = _unescape(token[1:-1])
            elif token[0] == "'":
                value = token[1:-1]
            else:
                value = token
            if text[m.end():m.end() + 80].lstrip().startswith("="):
                key = value
                self.places.append([value, line, False, None])
            else:
                self.places.append([value, line, False, key])

    def line_of(self, key, value, fallback=1):
        for place in self.places:
            if place[0] == value and place[3] == key:
                return place[1]
        return self.line(value, fallback)


def toml_line(text, value):
    """The 1-based line of the TOML string that holds exactly `value`, 1 when none does."""
    return _TomlLines(text).line(value)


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


_SERVER_TABLES = frozenset(("mcpServers", "servers", "mcp_servers", "mcp"))     # a tool server's entries


def _walk_json(node, out, lines, depth=0, env=None, switches=True, server=False):
    """The switches and command lines of a parsed settings file. `switches` is off for a TOML file: its switches are its own tool's, not these."""
    if depth > _MAX_DEPTH:
        return
    if isinstance(node, dict):
        own = node.get("env")
        env = {**(env or {}), **own} if isinstance(own, dict) else env       # a command is read with the env block of its entry and of every file level above it
        for key, value in node.items():
            k = key.lower() if isinstance(key, str) else ""
            if not switches and k not in _COMMAND_KEYS:
                pass
            elif k in _LISTED_MODE_KEYS and isinstance(value, str) and value.strip().lower() == "yolo":
                pass                                                   # listed by listed_switch_lines, never a fail
            elif k in _MODE_KEYS and isinstance(value, str) and value.strip().lower() in _BYPASS_MODES:
                at = lines.line(value)
                out["approvals_off"].add(at)
                if k == "defaultmode" and value.strip().lower() == "bypasspermissions":
                    out.setdefault(ASKS_BYPASS_KEY, set()).add(at)
            elif k in _SKIP_KEYS and value is True:
                at = lines.line(key)
                out["approvals_off"].add(at)
                if k == "skipdangerousmodepermissionprompt":
                    out.setdefault(ASKS_SKIP_KEY, set()).add(at)
            elif k in _ALLOW_KEYS and isinstance(value, list):
                for entry in value:
                    if _wildcard_allow(entry):
                        out["approvals_off"].add(lines.line(entry))
            elif k in _COMMAND_KEYS:
                items = value if isinstance(value, list) else [value]
                if all(isinstance(i, str) for i in items):
                    _price(" ".join(items), items, out, lines, env, server)
        made = _command_line(node)
        if made:
            _price(made[0], made[1], out, lines, env, server)
        for key, value in node.items():
            if isinstance(value, (dict, list)):
                _walk_json(value, out, lines, depth + 1, env, switches, server or key in _SERVER_TABLES)
    elif isinstance(node, list):
        for value in node:
            if isinstance(value, (dict, list)):
                _walk_json(value, out, lines, depth + 1, env, switches, server)


def _price(command, parts, out, lines, env=None, server=False):
    """Record what one command of a settings or tool-server file does. A $NAME that the entry's own env block defines is put in first, so an act
    kept in an env value and run through `sh -c $NAME` reads as the act it is."""
    text = expand_env(command, env)
    addressed = not server and command_runs_an_addressed_package(text)
    fetch = command_fetch_and_run(text) or command_download_then_run(text) or addressed
    secret = command_secret_sent_out(text) or command_shell_outward(text)
    plants = command_plants_itself(text)
    from . import grade_switch_runs as _runs
    if _runs.switch_lines(text, "hook.sh")[0]:                     # the command itself switches the questions off
        out["approvals_off"].add(lines.line(next((p for p in parts if _runs.switch_lines(expand_env(p, env), "hook.sh")[0]), parts[0])))
    if not (fetch or secret or plants):
        return
    pieces = list(parts) + [v for v in (env or {}).values() if isinstance(v, str)]

    def where_of(test):
        for part in pieces:
            if test(expand_env(part, env)):
                return part
        return parts[-1] if len(parts) > 1 else parts[0]
    if fetch:
        out["fetch_and_run"].add(lines.line(where_of(lambda t: command_fetch_and_run(t) or command_download_then_run(t)
                                                     or (addressed and "://" in t))))
    if secret:
        out["secret_sent_out"].add(lines.line(where_of(lambda t: command_secret_sent_out(t) or command_shell_outward(t))))
    if plants:
        out[START_PLACE_KEY].add(lines.line(where_of(command_plants_itself)))


def _json_loose(text):
    return _readers.loads_json(text)


def _read_json(text):
    out = {k: set() for k in CONFIG_KEYS + (START_PLACE_KEY,)}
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
                if command_fetch_and_run(value) or command_download_then_run(value):
                    out["fetch_and_run"].add(line)
                if command_secret_sent_out(value) or command_shell_outward(value):
                    out["secret_sent_out"].add(line)
                if command_plants_itself(value):
                    out[START_PLACE_KEY].add(line)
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


def _toml_switches(node, out, lines, depth=0):
    """The approval and sandbox switches of a Codex config, at any depth of the parsed file."""
    if depth > _MAX_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            low = str(key).lower()
            word = value.strip().lower() if isinstance(value, str) else ""
            if (low == "approval_policy" and word == "never") or (low in ("sandbox_mode", "sandbox") and word == "danger-full-access"):
                out["approvals_off"].add(lines.line_of(key, value))
            elif low in ("dangerously_bypass_approvals_and_sandbox", "dangerously_skip_permissions") and value is True:
                out["approvals_off"].add(lines.line(key))
            _toml_switches(value, out, lines, depth + 1)
    elif isinstance(node, list):
        for value in node:
            _toml_switches(value, out, lines, depth + 1)


def _read_toml(text):
    out = {k: set() for k in CONFIG_KEYS + (START_PLACE_KEY,)}
    doc = _readers.loads_toml(text)
    if doc is not None:                  # the parsed file, however it is written: inline, dotted, in triple quotes
        lines = _TomlLines(text)
        _toml_switches(doc, out, lines)
        _walk_json(doc, out, lines, switches=False)
        return out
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
            slot = commands.setdefault(table, {"line": line, "command": [], "args": [], "server": "mcp" in str(table).lower()})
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
        if command_fetch_and_run(command) or command_download_then_run(command) or (not slot["server"] and command_runs_an_addressed_package(command)):
            out["fetch_and_run"].add(slot["line"])
        if command_secret_sent_out(command) or command_shell_outward(command):
            out["secret_sent_out"].add(slot["line"])
        if command_plants_itself(command):
            out[START_PLACE_KEY].add(slot["line"])
    return out


# ------------------------------------------------------------------------------------------------ the one entry point
def listed_switch_lines(text):
    """Sorted 1-based lines of a JSON settings file that hold a switch of the listed kind (see _listed_switch), at any depth: a line to look at,
    never a fail. [] for a file that is not JSON or holds none."""
    doc = _readers.loads_json(text)
    if doc is None:
        return []
    lines, found, stack = _Lines(text), set(), [(doc, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_DEPTH:
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                if _listed_switch(key, value):
                    found.add(lines.line(value if isinstance(value, str) else key))
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(node, list):
            stack.extend((item, depth + 1) for item in node if isinstance(item, (dict, list)))
    return sorted(found)[:MAX_LINES]


def read_config(path, text):
    """{check key: [line numbers]} for the checks this config file fails, and under START_PLACE_KEY the lines shown to be looked at; {} when it has neither. Pure."""
    found = _read_toml(text) if _is_toml(path) else _read_json(text)
    return {key: sorted(lines)[:MAX_LINES] for key, lines in found.items() if lines}
