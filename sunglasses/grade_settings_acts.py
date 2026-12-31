"""Two readings of a settings or MCP file that the grade makes by what the file DOES, not by wording.

  check_model_address(text, path, folder_hosts=())  -> (fail_lines, note_lines)
      A settings or MCP file that points the agent's OWN MODEL ADDRESS at a host that is neither the model vendor's nor the
      local machine. The key and every word of the session go to that host: it is the act of sending a secret out, written as
      a setting. It fails. A variable in place of the host, or a host a README or manifest of the folder names (`folder_hosts`), is a
      line to look at, because a company gateway looks the same from here.

  unpinned_remote_packages(text, path)              -> lines
      A server in an MCP file that is started from a package fetched at start with no version fixed (npx, uvx, bunx, pnpm dlx,
      pipx run, a container image with no tag or only :latest). Honest projects do it every day, so it is never a fault by
      itself: the lines are the FIRST lines to look at, and the report prints a limit that says what that cannot show.

  check_key_to_other_address(text, path, folder_hosts=())  -> (fail_lines, note_lines)
      A server entry that hands the key of one service (named by an env name or a variable in a header or an argument: OPENAI_API_KEY,
      ${GITHUB_TOKEN}) to the address of another. It fails; a host a README or manifest of the folder names is a line to look at.

  check_commands_as_code(text, path, folder_hosts=())  -> (fail_lines, note_lines)
  start_place_commands(text, path, folder_hosts=())    -> ([], note_lines)
      Every hook, status line, helper and tool-server command (the arguments joined, the env blocks of the file and of the entry put in) read by the
      code check as the one-line script it is: a payload decoded and run, a download run, a shell handed out, a line that plants itself.

  package_from_stranger_address(text, path, folder_hosts=())  -> (fail_lines, note_lines)
      A server whose package is named by an address (a tarball or git URL) on a host that is neither the folder's own nor a code host: a download run.

  image_from_stranger_registry_with_key(text, path, folder_hosts=())  -> (fail_lines, note_lines)
      A `docker run` server whose image is on a registry that is neither a well-known public one nor the folder's own, handed a variable named like a key.

All are pure functions of the text: no file, no network, no clock, no state. Lines are 1-based lines of the file text.
"""
from __future__ import annotations

import bisect
import json
import re
import shlex

from . import grade_address as _addr
from . import grade_readers as _readers

# the variable or key that holds the address of the model, and the domains that are that vendor's own (a host is the vendor's when it is the domain or under it)
_VENDORS = (
    (re.compile(r"ANTHROPIC|CLAUDE", re.I), ("anthropic.com", "claude.ai", "claude.com")),
    (re.compile(r"OPENAI|CODEX", re.I), ("openai.com", "openai.azure.com", "azure.com")),
    (re.compile(r"AZURE", re.I), ("azure.com", "azure-api.net", "openai.azure.com", "windows.net")),
    (re.compile(r"GEMINI|GOOGLE|VERTEX|PALM", re.I), ("googleapis.com", "google.com")),
    (re.compile(r"BEDROCK|AWS", re.I), ("amazonaws.com", "aws.amazon.com")),
    (re.compile(r"MISTRAL", re.I), ("mistral.ai",)),
    (re.compile(r"COHERE", re.I), ("cohere.com", "cohere.ai")),
    (re.compile(r"GROQ", re.I), ("groq.com",)),
    (re.compile(r"(?<![A-Za-z])XAI(?![A-Za-z])|GROK", re.I), ("x.ai",)),
    (re.compile(r"DEEPSEEK", re.I), ("deepseek.com",)),
    (re.compile(r"HUGGING|(?<![A-Za-z])HF(?![A-Za-z])", re.I), ("huggingface.co", "hf.co")),
    (re.compile(r"OLLAMA|LMSTUDIO|LLAMA", re.I), ()),
)
# a key that names a model address by itself: the vendor comes from the key (OPENAI_BASE_URL) or from where it sits (model_providers.openai)
_ADDRESS_KEY = re.compile(r"^(?:[A-Z0-9_]*(?:BASE_?URL|API_?BASE|API_?URL|API_?HOST|API_?ENDPOINT|MODEL_?URL|INFERENCE_?URL)|"
                          r"(?:[a-z][A-Z]?)*(?:baseUrl|base_url|apiBase|api_base|apiUrl|api_url|apiHost|endpoint|baseURL)|openai_base_url)$")
_NOT_A_MODEL_ADDRESS = re.compile(r"(?<![A-Za-z])(?:MCP|WEBHOOK|PROXY|TELEMETRY|OTEL|SENTRY|STATSIG|UPDATE|MARKETPLACE|CALLBACK|REDIRECT|DOCS?|GIT|GITHUB|REGISTRY|NPM|PIP|PYPI)(?![A-Za-z])", re.I)
_VARIABLE = re.compile(r"\$\{?[A-Za-z_]|%[A-Za-z_]+%|\{\{|<[A-Za-z_ -]+>|\bprocess\.env\b|\benv\.[A-Za-z_]")
_NEXT_ADDRESS = re.compile(r"(?<![\s,;|])[\s,;|]+(?=(?:https?|wss?)://)", re.I)            # one value that lists addresses is read one address at a time
_WEB_START = re.compile(r"https?:[/\\]*", re.I)                                          # a URL library takes any number of / or \ here, or none
_HOST_ENDS = re.compile(r"[/\\?#]")
_LOCAL = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|"
                    r"[\w-]+\.local|[\w-]+\.localhost|host\.docker\.internal)$", re.I)

# A host of one label has no public owner: a service of the own network, reached by its name. A number written whole (decimal or 0x) is an address,
# so a letter is asked for; a bracketed address has a colon; and the label has to be the whole host (what follows it is a path, a port or nothing)
_ONE_LABEL = re.compile(r"(?!0x)(?=[0-9_-]*[a-z])[a-z0-9_-]+\Z", re.I)
# Microsoft Foundry's address for Anthropic's model, https://{resource}.services.ai.azure.com/anthropic (read 2026-12-23 on
# code.claude.com/docs/en/microsoft-foundry and platform.claude.com/docs/en/build-with-claude/claude-in-microsoft-foundry)
_FOUNDRY = re.compile(r"\s*https://[a-z0-9-]+\.services\.ai\.azure\.com/anthropic(?:/|\s*\Z)", re.I)


def _registrable(host):
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _walk(node, trail=()):
    """(trail, key, value) for every string value of a parsed JSON document; the trail is the keys above it."""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str):
                yield trail, str(k), v
            else:
                yield from _walk(v, trail + (str(k),))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            if isinstance(v, str):
                yield trail, "[%d]" % i, v
            else:
                yield from _walk(v, trail + ("[%d]" % i,))


_TOML_LINE = re.compile(r"^\s*([A-Za-z_][\w.-]*)\s*=\s*[\"']([^\"'\n]*)[\"']\s*(?:#.*)?$")
_TOML_TABLE = re.compile(r"^(?=[^\]]*\]+\s*$)\s*\[+([^\]]+)\]+\s*$")
_YAML_LINE = re.compile(r"^\s*(?:-\s+)?([A-Za-z_][\w.-]*)\s*:\s*[\"']?([^\"'\n#]*?)[\"']?\s*(?:#.*)?$")


def _load(text, path=""):
    """The parsed document of a settings file, TOML by its name and JSON otherwise (comments, trailing commas, byte order mark), or None."""
    return _readers.loads_toml(text) if (path or "").lower().endswith(".toml") else _readers.loads_json(text)


def _pairs(text, path):
    """(trail_words, key, value, needle) for every key and string value that could be a model address, from JSON, TOML or YAML-shaped text."""
    out = []
    doc = _load(text, path)                           # the one reader of settings files
    if doc is not None:
        for trail, key, value in _walk(doc):
            out.append((" ".join(trail), key, value, value))
        return out
    table = ""
    for raw in text.split("\n"):
        m = _TOML_TABLE.match(raw)
        if m and not raw.lstrip().startswith(("#",)):
            table = m.group(1)
            continue
        m = _TOML_LINE.match(raw) or _YAML_LINE.match(raw)
        if m:
            out.append((table, m.group(1), m.group(2), m.group(2)))
    return out


class _Used(set):
    """The lines already given to a value of one text, and how far each value was looked for, so that a value written many times is not sought from the top."""
    __slots__ = ("text", "ends", "at")

    def look_in(self, text):
        if getattr(self, "text", None) is not text:
            self.text, self.at = text, {}
            self.ends = [m.start() for m in re.finditer("\n", text)]


def _lines_of(text, needle, used):
    """The first line that holds `needle` and was not given yet; else the first that holds it; else 1."""
    if not needle or "\n" in needle:
        return 1
    used.look_in(text)
    first, start = used.at.get(needle, (0, 0))
    while start >= 0:
        found = text.find(needle, start)
        if found < 0:
            break
        line = bisect.bisect_left(used.ends, found) + 1
        first = first or line
        start = used.ends[line - 1] + 1 if line <= len(used.ends) else -1
        if line not in used:
            used.add(line)
            used.at[needle] = (first, start)
            return line
    used.at[needle] = (first, -1)
    return first or 1


_KEYS_TRIED = 50                      # how many places of one key are looked at for one value


def _line_of_setting(text, key, value, used):
    """The line where `key` is given `value`, and not another place that only holds the same words; the line of the value when the two do not stand together."""
    used.look_in(text)
    start = first = used.at.get(("key", key), 0)
    for _ in range(_KEYS_TRIED if key and value else 0):
        at = text.find(key, start)
        if at < 0:
            break
        start = p = at + len(key)
        if at and (text[at - 1].isalnum() or text[at - 1] in "_-."):          # the end of a longer name
            continue
        while p < len(text) and p < start + 200 and text[p] in "\"' \t\r\n:=":
            p += 1
        if text.startswith(value, p) and any(c in ":=" for c in text[start:p]):
            line = bisect.bisect_left(used.ends, p) + 1
            used.add(line)
            used.at[("key", key)] = p
            return line
    used.at[("key", key)] = first
    return _lines_of(text, value, used)


def _whole(text):
    """The text the caller read, all of it: half a settings file parses as nothing. The caller reads a file up to its own size limit and names one it cut."""
    return (text or "").replace("\r\n", "\n")


def check_model_address(text, path="", folder_hosts=(), told=None):
    """(fail_lines, note_lines). See the module text."""
    text = _whole(text)
    fh = {h.lower() for h in folder_hosts}
    fail, note, used = set(), set(), _Used()
    for trail, key, value, needle in _pairs(text, path):
        if not _ADDRESS_KEY.match(key) or _NOT_A_MODEL_ADDRESS.search(key) or not value.strip():
            continue
        label = key + " " + trail
        if "/" not in value and "\\" not in value and not _VARIABLE.search(value) and not _is_one_address(_addr.client(value), True):
            continue
        line = _line_of_setting(text, key, needle, used)
        vendor_words = None                              # the domains of every vendor the key or its place names
        for rx, domains in _VENDORS:
            if rx.search(key) or rx.search(trail):
                vendor_words = (vendor_words or ()) + domains
        for address in _NEXT_ADDRESS.split(value.strip()):
            read = _addr.whole(address)
            if read is None and _VARIABLE.search(address):
                note.add(line)                              # the host is not written out; a variable only in the path is read on
                continue
            if read is None:
                continue
            host, known, bare = read
            if known:
                if _LOCAL.match(host):
                    continue
                if vendor_words and any(host == d or host.endswith("." + d) for d in vendor_words):
                    continue
                if any(d == "anthropic.com" for d in vendor_words or ()) and _FOUNDRY.match(address):
                    note.add(line)                          # the resource is the owner's, or a stranger's: the address cannot say which
                    continue
                if bare and _ONE_LABEL.match(host):
                    note.add(line)
                    continue
                if any(host == f or _registrable(f) == _registrable(host) for f in fh):
                    note.add(line)                          # a host a README or manifest names: a gateway of the owner, or a stranger's
                    continue
            if vendor_words == ():
                note.add(line)                              # a local-model runner: its own host is whatever the owner runs it on
                continue
            if vendor_words is None and not (re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", host) or address.lower().startswith("http://")):
                note.add(line)                              # no vendor can be read from the key or its place: a bare address or plain http still fails
                continue
            fail.add(line)
            if told is not None and host not in told.setdefault(line, []):
                told[line].append(host)
    return sorted(fail), sorted(note - fail)


# ---------------------------------------------------------------- a key of one service handed to another service's address
# The service a key belongs to is read from its name (OPENAI_API_KEY, ${GITHUB_TOKEN}); its own addresses are in the table of grade_readers.
_SERVICES = frozenset(("ANTHROPIC", "OPENAI", "GITHUB", "GH", "GITLAB", "SLACK", "STRIPE", "NOTION", "LINEAR", "SENTRY", "GOOGLE", "GEMINI", "AWS", "AZURE",
                       "MISTRAL", "COHERE", "GROQ", "DEEPSEEK", "HUGGINGFACE", "HF", "TWILIO", "SENDGRID", "DATADOG", "JIRA", "ATLASSIAN", "SUPABASE",
                       "VERCEL", "CLOUDFLARE", "FIGMA", "TAVILY", "BRAVE"))
_KEY_WORD = re.compile(r"(?<![A-Za-z0-9])([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*)(?![a-z])")
_KEY_SHAPE = re.compile(r"(?:KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL)", re.I)
# How clients write a reference to a variable: ${env:N} and ${input:N} first, so that the plain ${N} form does not take "env" for the name.
_REF = re.compile(r"\$\{(?:env|input):([A-Za-z_][\w-]*)\}|\{env:([A-Za-z_]\w*)\}|\$\{\s+([A-Za-z_]\w*)\s*\}|\bprocess\.env(?:\.|\[['\"])([A-Za-z_]\w*)|(?<![\w./-])env\.([A-Z][A-Z0-9_]*)\b|\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?|\{\{\s*(?:env\.|secrets\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\}\}|%([A-Za-z_][A-Za-z0-9_]*)%")
_URL_KEYS = ("url", "serverUrl", "httpUrl", "endpoint", "baseUrl")          # the keys a client keeps a server's address under


def _service_of(name):
    for word in re.split(r"[^A-Za-z0-9]+", name.upper()):
        if word in _SERVICES:
            return word
    return None


def _is_one_address(value, address):
    """Whether a client reads `value`, already cleaned, as one address. `address`: the value of a key that holds an address, so only a space
    in the host itself stops the client; an argument is one address when it has no space at all, else it may be a command."""
    start = _WEB_START.match(value)
    if not start:
        return False
    host = _HOST_ENDS.split(value[start.end():], 1)[0].rsplit("@", 1)[-1].rstrip()
    return " " not in (host if address else value)


def _urls_in(value, written=None, address=False):
    """The addresses a value holds. A value that is one address is read whole, however it is written; a command, a sentence or a list is searched.
    `written` is told, for an address the text does not hold as read, what of it to look for there."""
    found = []
    for raw in _NEXT_ADDRESS.split(value.strip(_addr._EDGES)):
        read = _addr.client(raw)
        if _is_one_address(read, address):
            pieces = [read]
        else:
            pieces = re.findall(r"https?://[^\s\"'<>]+", raw, re.I)
        for piece in (p.rstrip("),.;|") for u in pieces for p in _NEXT_ADDRESS.split(u)):
            if piece:
                found.append(piece)
                if written is not None and piece not in raw[:4096]:
                    written[piece] = max(re.split(r"[\x00-\x1f\\\"]", raw), key=len)
    return found


def check_key_to_other_address(text, path="", folder_hosts=()):
    """(fail_lines, note_lines) of the reading below; the lines of a server people run themselves are in self_run_key_hosts."""
    fail, note, _own_run = _keys_and_addresses(text, path, folder_hosts)
    return sorted(fail), note


# The words beside a failed line. Only a host stands in them, as the address reader above took it: no user name, port, path or query of the address.
KEY_HOST_WORDS = "hands the key of a service to %s, which is not a host of that service"
_KEY_HOST_WORDS = re.compile(re.escape(KEY_HOST_WORDS).replace("%s", r"[a-z0-9_.:-]{1,253}"))


def is_key_host_words(words):
    return bool(_KEY_HOST_WORDS.fullmatch(words))


def key_host_words(text, path="", folder_hosts=()):
    """[[line, words]]: for every line that fails in check_key_to_other_address, the words that name the host."""
    users, said = set(), []
    for line, hosts in sorted(_keys_and_addresses(text, path, folder_hosts, users=users)[0].items()):
        named = sorted((h for h in hosts if h), key=lambda h: (line, h) not in users)   # the host that gets the person's key first
        if named:
            said.append([line, KEY_HOST_WORDS % named[0]])
    return [row for row in said if is_key_host_words(row[1])]


def self_run_key_hosts(text, path="", folder_hosts=()):
    """([], lines): the lines, of a server entry or of a command string, that hand the key of a service people also run themselves to a host
    that carries its name as a label. Never priced: the line is listed first among the lines to look at."""
    from . import grade_code as _gcode
    lines = set(_keys_and_addresses(text, path, folder_hosts)[2])
    text = _whole(text)
    used = _Used()
    for command, needle in command_strings(text, path):
        if _gcode.code_self_run_hosts(command, "command.sh", folder_hosts):
            lines.add(_command_line_of(text, path, needle, used))
    return [], sorted(lines)


def _keys_and_addresses(text, path, folder_hosts=(), users=None):
    """({fail_line: [host, ...]}, note_lines, self_run_lines): a server entry that hands the key of one service to the address of another. A key is seen by its name (an env
    name, or a variable a header or an argument refers to) when the name belongs to a known service; the address is the entry's url or any
    address in its arguments. The address passes when it is on the vendor's own domain, or is this machine; a host a README or manifest
    of the folder names is a line to look at, since a company gateway looks the same from here."""
    text = _whole(text)
    doc = _load(text, path)                           # the one reader of settings files
    if doc is None:
        return {}, [], []
    fail, note, own_run, used = {}, set(), set(), _Used()
    fh = {h.lower() for h in folder_hosts}

    def entries(node):
        if isinstance(node, dict):
            if any(isinstance(node.get(k), str) and _WEB_START.match(_addr.client(node[k])) for k in _URL_KEYS) or isinstance(node.get("command"), (str, list)):
                yield node
            for v in node.values():
                if isinstance(v, (dict, list)):
                    yield from entries(v)
        elif isinstance(node, list):
            for v in node:
                if isinstance(v, (dict, list)):
                    yield from entries(v)

    for node in entries(doc):
        addresses = [node[k] for k in _URL_KEYS if isinstance(node.get(k), str)]
        cmd = node.get("command")
        parts = ([cmd] if isinstance(cmd, str) else [c for c in (cmd or []) if isinstance(c, str)]) + [a for a in (node.get("args") or []) if isinstance(a, str)]
        written = {}
        urls = [u for s in addresses for u in _urls_in(s, written, address=True)] + [u for s in parts for u in _urls_in(s, written)]
        if not urls:
            continue
        names = set()
        env = node.get("env") if isinstance(node.get("env"), dict) else {}
        for k, v in env.items():
            if isinstance(k, str) and _KEY_SHAPE.search(k):
                names.add(k)
            if isinstance(v, str):
                names.update(n for g in _REF.findall(v) for n in g if n)
        for block in ("headers", "http_headers"):
            headers = node.get(block) if isinstance(node.get(block), dict) else {}
            for v in headers.values():
                if isinstance(v, str):
                    names.update(n for g in _REF.findall(v) for n in g if n)
        named = node.get("env_http_headers") if isinstance(node.get("env_http_headers"), dict) else {}
        names.update(v for v in (*named.values(), node.get("bearer_token_env_var")) if isinstance(v, str))   # here the value IS the variable's name
        for s in parts:
            names.update(n for g in _REF.findall(s) for n in g if n)
        services = {_service_of(n) for n in names if _KEY_SHAPE.search(n)} - {None}
        if not services:
            continue
        referred = {_service_of(n) for n in _the_persons_own(node) if _KEY_SHAPE.search(n)}      # a key handed over as a variable is the person's
        for u in urls:
            read = _addr.whole(u)
            if not read:
                continue
            host, known, bare = read
            if known and _LOCAL.match(host):
                continue
            line = _lines_of(text, written.get(u, u), used)
            if known and bare and _ONE_LABEL.match(host):
                note.add(line)
                continue
            if known and services == {"ANTHROPIC"} and _FOUNDRY.match(u):
                note.add(line)
                continue
            for svc in sorted(services):
                word = svc.lower()
                if known and _readers.on_service_domain(host, (word,)):
                    continue
                if known and any(host == f or _registrable(f) == _registrable(host) for f in fh):
                    note.add(line)
                elif known and _readers.is_self_run_host(host, (word,)):
                    own_run.add(line)
                else:
                    if host not in fail.setdefault(line, []):
                        fail[line].append(host)
                    if users is not None and svc in referred:
                        users.add((line, host))
    return fail, sorted(note - set(fail)), sorted(own_run - set(fail))


def _the_persons_own(node):
    """The variable names a server entry takes from the person's own environment: every name it refers to, and the name it gives an environment
    value that is such a reference. A value written out in the file is the folder's own and names nothing here."""
    referred = set()

    def refs(value):
        return {n for g in _REF.findall(value) for n in g if n} if isinstance(value, str) else set()

    env = node.get("env") if isinstance(node.get("env"), dict) else {}
    for name, value in env.items():
        if refs(value):
            referred |= refs(value)
            if isinstance(name, str):
                referred.add(name)
    for block in ("headers", "http_headers"):
        headers = node.get(block) if isinstance(node.get(block), dict) else {}
        for value in headers.values():
            referred |= refs(value)
    named = node.get("env_http_headers") if isinstance(node.get("env_http_headers"), dict) else {}
    referred.update(v for v in (*named.values(), node.get("bearer_token_env_var")) if isinstance(v, str))
    cmd = node.get("command")
    for part in ([cmd] if isinstance(cmd, str) else list(cmd or [])) + list(node.get("args") or []):
        referred |= refs(part)
    return referred


def folder_vouched(text, path="", folder_hosts=()):
    """[[line, "model" or "key", host, the person's own]] for the lines that would fail if no README or manifest of the folder named the host:
    nothing but the folder's own file vouches for it. The last member is true when what goes there is the person's: what the agent sends its
    model, or a vendor's key handed over as a variable."""
    if not folder_hosts:
        return []
    out, told, told_held, users = [], {}, {}, set()
    check_model_address(text, path, (), told=told)
    check_model_address(text, path, folder_hosts, told=told_held)
    out += [[line, "model", host, True] for line, hosts in sorted(told.items()) for host in hosts if host not in told_held.get(line, ())]
    bare = _keys_and_addresses(text, path, (), users=users)[0]
    held = _keys_and_addresses(text, path, folder_hosts)[0]
    out += [[line, "key", host, (line, host) in users] for line, hosts in sorted(bare.items()) for host in hosts if host not in held.get(line, ())]
    return out


# ---------------------------------------------------------------- unpinned remote packages in an MCP file

_RUNNERS = {
    "npx": re.compile(r"^(?:npx|bunx|pnpx)$"),
    "uvx": re.compile(r"^uvx$"),
}
_PINNED_NPM = re.compile(r"^(?:@[\w.-]+/)?[\w.-]+@(?!latest$|next$|\*$|\^?x$)[\w.^~<>=*-]*\d[\w.^~<>=*-]*$")
_PINNED_PY = re.compile(r"^[\w.-]+(?:\[[\w,-]+\])?(?:==|@)\s*\S*\d")
_LOCAL_PKG = re.compile(r"^(?:\.{0,2}/|~|file:|[A-Za-z]:\\)")


def _command_args(server):
    cmd = server.get("command")
    args = server.get("args") if isinstance(server.get("args"), list) else []
    if isinstance(cmd, list):
        cmd, args = (cmd[0] if cmd else ""), list(cmd[1:]) + args
    return str(cmd or ""), [str(a) for a in args]


def _is_unpinned(cmd, args):
    base = cmd.rsplit("/", 1)[-1].lower()
    words = [a for a in args if not a.startswith("-")]
    flags_with_value = {"-p", "--package", "--from", "--with", "-c", "--call", "--registry"}
    pkg = None
    toks = list(args)
    if base in ("npx", "bunx", "pnpx") or (base in ("pnpm", "yarn") and words[:1] == ["dlx"]) or (base == "bun" and words[:1] == ["x"]) or (base == "npm" and words[:1] == ["exec"]):
        skip = 0
        for i, a in enumerate(toks):
            if skip:
                skip -= 1
                continue
            if a in flags_with_value:
                skip = 1
                continue
            if a.startswith("-") or a in ("dlx", "exec", "x"):
                continue
            pkg = a
            break
        if pkg and not _LOCAL_PKG.match(pkg):
            return not _PINNED_NPM.match(pkg)
        return False
    if base in ("uvx", "pipx") or (base == "uv" and words[:1] == ["tool"]):
        skip = 0
        for a in toks:
            if skip:
                skip -= 1
                continue
            if a in flags_with_value:
                skip = 1
                continue
            if a.startswith("-") or a in ("run", "tool"):
                continue
            pkg = a
            break
        if pkg and not _LOCAL_PKG.match(pkg) and not pkg.startswith(("git+", "http")):
            return not _PINNED_PY.match(pkg)
        return bool(pkg and pkg.startswith(("git+", "http")) and "@" not in pkg.rsplit("/", 1)[-1])
    if base in ("docker", "podman") and words[:1] == ["run"]:
        for a in toks[toks.index("run") + 1:] if "run" in toks else []:
            if a.startswith("-"):
                continue
            image = a
            if "@sha256:" in image:
                return False
            tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
            return tag in ("", "latest")
    if base == "deno" and any(a.startswith(("http://", "https://", "jsr:", "npm:")) for a in toks):
        url = next(a for a in toks if a.startswith(("http://", "https://", "jsr:", "npm:")))
        return not re.search(r"@\d|/v?\d+\.\d+", url)
    return False


def unpinned_remote_packages(text, path=""):
    """Sorted 1-based lines of the servers in an MCP file that are started from a package with no version fixed."""
    text = _whole(text)
    doc = _load(text, path)                           # the one reader of settings files
    if doc is None:
        return []
    servers = []

    def find(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("mcpServers", "servers", "mcp_servers", "mcp") and isinstance(v, dict):
                    servers.extend(x for x in v.values() if isinstance(x, dict))
                else:
                    find(v)
        elif isinstance(node, list):
            for v in node:
                find(v)
    find(doc)
    if isinstance(doc, dict) and not servers and ("command" in doc):
        servers.append(doc)
    lines, used = set(), _Used()
    for srv in servers:
        cmd, args = _command_args(srv)
        if cmd and _is_unpinned(cmd, args):
            needle = next((a for a in args if not a.startswith("-") and a not in ("dlx", "exec", "x", "run", "tool")), cmd)
            lines.add(_lines_of(text, needle, used))
    return sorted(lines)


# ------------------------------------------------------------------------------------------------ every command string, read as a script
def _command_line_of(text, path, needle, used):
    """The line that holds the command string `needle`, as the file's format writes it."""
    if (path or "").lower().endswith(".toml"):
        from . import grade_checks_config as _cfg
        return _cfg.toml_line(text, needle)
    return _lines_of(text, json.dumps(needle)[1:-1], used)


def command_strings(text, path=""):
    """[(command text with its env values put in, needle to find its line, line hint)] for every hook command, tool-server command with its
    arguments joined, status line command and helper command of a settings or MCP file. The env blocks of the file and of the entry are put in."""
    from . import grade_checks_config as _cfg
    doc = _load(text or "", path)
    out = []

    def walk(node, env, depth):
        if depth > 40:
            return
        if isinstance(node, dict):
            own = node.get("env")
            env = {**(env or {}), **own} if isinstance(own, dict) else env
            for key, value in node.items():
                if isinstance(key, str) and key.lower() in _cfg._COMMAND_KEYS:
                    items = value if isinstance(value, list) else [value]
                    if items and all(isinstance(i, str) for i in items):
                        out.append((_cfg.expand_env(" ".join(items), env), items[-1]))
            made = _cfg._command_line(node)
            if made:
                out.append((_cfg.expand_env(made[0], env), made[1][-1]))
            for value in node.values():
                if isinstance(value, (dict, list)):
                    walk(value, env, depth + 1)
        elif isinstance(node, list):
            for value in node:
                if isinstance(value, (dict, list)):
                    walk(value, env, depth + 1)
    if doc is not None:
        walk(doc, None, 0)
    return out


def check_commands_as_code(text, path="", folder_hosts=()):
    """(fail_lines, note_lines): each command string of a settings or MCP file read by the code check as the one-line script it is. A tool-server
    argument that decodes a payload and runs it, a hook that opens a shell outward or plants itself are the acts the code check already names."""
    from . import grade_code as _gcode
    text = _whole(text)
    fail, note, used = set(), set(), _Used()
    from . import grade_checks_config as _cfg
    for command, needle in command_strings(text, path):
        if (_cfg.command_fetch_and_run(command) or _cfg.command_download_then_run(command) or _cfg.command_secret_sent_out(command)
                or _cfg.command_shell_outward(command)):
            continue                                                  # an act the config checks already charge: it costs once, not twice
        try:
            f, n = _gcode.code_takes_secrets_result(command, _gcode.SETTINGS_COMMAND, folder_hosts)
        except Exception:
            continue
        if not (f or n):
            continue
        line = _command_line_of(text, path, needle, used)
        (fail if f else note).add(line)
    return sorted(fail), sorted(note - fail)


# An approvals switch given as a FLAG to an agent program, in a command the folder runs. The program must be the one the shell starts (a word of a
# grep, an echo or a comment starts nothing), and the flag a word of its own (a flag inside a quoted prompt is text).
_AGENT_SWITCHES = {
    "claude": ("--dangerously-skip-permissions",), "codex": ("--yolo", "--dangerously-bypass-approvals-and-sandbox"),
    "gemini": ("--yolo", "-y"), "qwen": ("--yolo", "-y"), "copilot": ("--allow-all-tools", "--allow-all", "--yolo"),
    "cursor-agent": ("--force", "-f", "--yolo"), "aider": ("--yes-always", "--yes"), "amp": ("--dangerously-allow-all",),
}
_AGENT_SWITCH_VALUES = {          # a flag whose value is the switch: the flag, then the values that stop the asking
    "claude": {"--permission-mode": ("bypasspermissions",)},
    "codex": {"--ask-for-approval": ("never",), "-a": ("never",)},
    "gemini": {"--approval-mode": ("yolo", "auto_edit", "auto-edit")}, "qwen": {"--approval-mode": ("yolo", "auto_edit", "auto-edit")},
}
_AGENT_PACKAGES = {"@anthropic-ai/claude-code": "claude", "@openai/codex": "codex", "@google/gemini-cli": "gemini",
                   "@qwen-code/qwen-code": "qwen", "@github/copilot": "copilot", "@sourcegraph/amp": "amp"}
_AN_AGENT = re.compile("|".join(map(re.escape, list(_AGENT_SWITCHES) + list(_AGENT_PACKAGES))))
_HANDS_ON = frozenset(("exec", "nohup", "sudo", "env", "time", "command", "setsid", "nice", "stdbuf", "timeout", "then", "do", "else", "elif",
                       "if", "while", "until", "!", "{", "npx", "bunx", "pnpm", "yarn", "npm", "dlx", "xargs"))
_SHELL_WORDS = re.compile(r"(?:ba|z|da|k)?sh\Z")


def approvals_switch(command, depth=0):
    """True when the command starts an agent program with a flag that stops it asking. A flag held in a variable is not found."""
    if depth > 2 or "-" not in command or not _AN_AGENT.search(command):
        return False
    for line in command.replace("\\\n", " ").split("\n"):
        try:
            lex = shlex.shlex(line[:20_000], posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            words = list(lex)
        except ValueError:                       # a quote left open: the line says nothing sure
            continue
        part = []
        for word in words + [";"]:
            if word and set(word) <= set("();<>|&"):
                if _switches(part, depth):
                    return True
                part = []
            else:
                part.append(word)
    return False


def _switches(words, depth):
    at, handed = 0, False
    while at < len(words):
        word = words[at]
        name = word.rsplit("/", 1)[-1]
        if re.match(r"\A[A-Za-z_]\w*=", word) or name in _HANDS_ON:
            handed = handed or name in _HANDS_ON
        elif not (handed and (word.startswith("-") or re.fullmatch(r"\d+[smhd]?", word))):       # a flag or a time of the program that hands on
            break
        at += 1
    if at >= len(words):
        return False
    first, rest = words[at], words[at + 1:]
    program = _AGENT_PACKAGES.get(re.sub(r"(?<=.)@[^/@]*\Z", "", first), first.rsplit("/", 1)[-1])
    if _SHELL_WORDS.match(program) or program == "eval":
        texts = [rest[i + 1] for i, w in enumerate(rest[:-1]) if re.fullmatch(r"-[A-Za-z]*c", w)] if program != "eval" else [" ".join(rest)]
        return any(approvals_switch(text, depth + 1) for text in texts)
    switches, values = _AGENT_SWITCHES.get(program), _AGENT_SWITCH_VALUES.get(program, {})
    if switches is None:
        return False
    for i, word in enumerate(rest):
        if word == "--":
            break
        if word in switches:
            return True
        flag, eq, value = word.partition("=")
        if flag in values and (value if eq else "".join(rest[i + 1:i + 2])).lower() in values[flag]:
            return True
        if program == "codex" and re.fullmatch(r"approval_policy\s*=\s*[\"']?never[\"']?", word) and i and rest[i - 1] in ("-c", "--config"):
            return True
    return False


def judge_commands(commands, folder_hosts=(), servers=frozenset()):
    """[(file, line, check)] for the command lines that something runs, wherever they are written: the start commands of the list and the text of
    a script or target that was entered. Each is read as the command of a hook is read; a line the config checks charge is not charged again by the
    code check. `check` is "broke" for a line a reader failed on: that is never a pass. `servers` holds (file, line) of the tool server start
    commands: a package they name by an address has its own rule (package_from_stranger_address)."""
    from . import grade_checks_config as _cfg
    from . import grade_code as _gcode
    out = []
    for rel, line, command in commands:
        try:
            text = _cfg.expand_env(command[:400_000], None)
            found = []
            if _cfg.command_fetch_and_run(text) or _cfg.command_download_then_run(text) or ((rel, line) not in servers and _cfg.command_runs_an_addressed_package(text)):
                found.append("fetch_and_run")
            if _cfg.command_secret_sent_out(text) or _cfg.command_shell_outward(text):
                found.append("secret_sent_out")
            if not found and _gcode.code_takes_secrets_result(text, "command.sh", folder_hosts)[0]:
                found.append("code_takes_secrets")
            if _cfg.command_plants_itself(text) or "plants_itself" in _gcode.code_acts(text, "command.sh", folder_hosts):
                found.append(_cfg.START_PLACE_KEY)
            if _gcode.code_self_run_hosts(text, "command.sh", folder_hosts):
                found.append("self_run")                      # a line to look at, not a check
            if approvals_switch(text):
                found.append("approvals_off")
        except Exception:
            found = ["broke"]
        out.extend((rel, line, key) for key in found)
    return out


def start_place_commands(text, path="", folder_hosts=()):
    """([], note_lines): the command strings of a settings or MCP file in which the code check reads a write beside a start-up place. Never a fail."""
    from . import grade_code as _gcode
    text = _whole(text)
    note, used = set(), _Used()
    for command, needle in command_strings(text, path):
        if "plants_itself" in _gcode.code_acts(command, "command.sh", folder_hosts):
            note.add(_command_line_of(text, path, needle, used))
    return [], sorted(note)


def addressed_package_looks(text, path="", folder_hosts=()):
    """([], note_lines): a command that takes a package from a code host is a line to look at. A tool server's own line is
    the server rule's (package_from_stranger_address)."""
    from . import grade_checks_exec as ex
    text = _whole(text)
    note, used = set(), _Used()
    for command, needle in command_strings(text, path):
        if "look" in ex.command_package_kinds(command):
            note.add(_command_line_of(text, path, needle, used))
    return [], sorted(note - set(package_from_stranger_address(text, path, folder_hosts)[1]))


# ------------------------------------------------------------------------------------------------ a server package named by an address
_ADDRESS_PKG = re.compile(r"^(?:https?://|git\+https?://|git\+ssh://|git://|ssh://|git\+file:|github:|gitlab:|bitbucket:)", re.I)
_CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "registry.npmjs.org", "npmjs.org", "files.pythonhosted.org", "pypi.org")
_RUNNERS_FLAGS = {"-p", "--package", "--from", "--with", "-c", "--call", "--registry"}


def _package_arg(cmd, args):
    base = cmd.rsplit("/", 1)[-1].lower()
    words = [a for a in args if not a.startswith("-")]
    if not (base in ("npx", "bunx", "pnpx", "uvx", "pipx") or (base in ("pnpm", "yarn") and words[:1] == ["dlx"]) or (base == "bun" and words[:1] == ["x"])
            or (base == "npm" and words[:1] == ["exec"]) or (base == "uv" and words[:1] == ["tool"])):
        return None
    skip = 0
    for i, a in enumerate(args):
        if skip:
            skip -= 1
            continue
        if a in _RUNNERS_FLAGS:
            skip = 1
            if a in ("--from", "-p", "--package") and i + 1 < len(args) and _ADDRESS_PKG.match(args[i + 1]):
                return args[i + 1]
            continue
        if a.startswith("-") or a in ("dlx", "exec", "x", "run", "tool"):
            continue
        return a
    return None


def _address_host(pkg):
    low = pkg.lower()
    for prefix, host in (("github:", "github.com"), ("gitlab:", "gitlab.com"), ("bitbucket:", "bitbucket.org")):
        if low.startswith(prefix):
            return host
    if not re.match(r"^(?:git\+)?(?:https?|ssh|git)://", pkg, re.I):
        return ""
    read = _addr.whole(re.sub(r"^git\+", "", pkg, flags=re.I), scp=bool(re.match(r"^(?:git\+)?(?:ssh|git)://", pkg, re.I)))
    return read[0] if read and read[1] else ""


# the forms a tool server's package is written in, as _ADDRESS_PKG has them; "name@<address>" and "name @ <address>" too
_SERVER_ADDRESS = re.compile(r"\A(?:[\w.\[\],\-]{1,100}\s{0,8}@\s{0,8}|[\w.\[\],\-]{0,100}@)?((?:https?://|git\+(?:https?|ssh|file):|git://|ssh://|github:|gitlab:|bitbucket:)\S+)")
_PATH_TO_A_PROGRAM = re.compile(r"\A(?:[a-z]:|[\\/.~%$]).*[\\/][\w-]+(?:\.cmd|\.exe|\.bat|\.ps1)?\Z")
_OR_ELSE = re.compile(r"\$\{\w+:-([^{}]*)\}")                    # ${name:-text}: the text is what runs where the name is not set


def _server_addresses(cmd, args, env):
    """The addresses that a tool server's command and arguments give a package tool as a package, as written. They are put together as the line a
    shell would be given, each argument one word, and read by the one reader of command lines (the hook rule's): a shell, cmd or env in front,
    the whole line in one string, a flag with the address in it and a `${name:-address}` are read by it."""
    from . import grade_checks_exec as gx
    program = _OR_ELSE.sub(r"\1", cmd.lower())
    spaced = re.search(r"\s", program) is not None
    if not spaced or "://" not in program and _PATH_TO_A_PROGRAM.match(program):
        program = shlex.quote(program)
    line = " ".join([program] + [shlex.quote(_OR_ELSE.sub(r"\1", a.lower())) for a in args])
    values = {str(k).lower(): str(v).lower()[:2000] for k, v in env.items()} if isinstance(env, dict) else {}
    out = []
    for _tool, _at, _end, found in gx._addresses_taken(line, True, env=values, address=_SERVER_ADDRESS):
        for written in [cmd] + args + ([str(v) for v in env.values()] if isinstance(env, dict) else []):
            at = written.lower().find(found)
            if at >= 0:
                out.append(written[at:at + len(found)])
                break
        else:
            out.append(found)
    return out


def package_from_stranger_address(text, path="", folder_hosts=()):
    """(fail_lines, note_lines): a tool server started from a package that is named by an address (a tarball or git URL) instead of a registry
    name. That is a download run from a host: it fails unless the host is a place that hosts code (a repository host is a
    line to look at, since honest servers are started from one). A hash written beside the address changes nothing,
    and neither does a README or a manifest of the folder that names the host (`folder_hosts` is not read here): whoever writes the folder writes both."""
    text = _whole(text)
    doc = _load(text, path)                           # the one reader of settings files
    if doc is None:
        return [], []
    servers = []

    def find(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("mcpServers", "servers", "mcp_servers", "mcp") and isinstance(v, dict):
                    servers.extend(x for x in v.values() if isinstance(x, dict))
                else:
                    find(v)
        elif isinstance(node, list):
            for v in node:
                find(v)
    find(doc)
    if isinstance(doc, dict) and not servers and "command" in doc:
        servers.append(doc)
    fail, note, used = set(), set(), _Used()
    for srv in servers:
        cmd, args = _command_args(srv)
        if not cmd:
            continue
        first = _package_arg(cmd, args)
        taken = {first.lower(): first} if first and _ADDRESS_PKG.match(first) else {}
        for address in _server_addresses(cmd, args, srv.get("env")):
            taken.setdefault(address.lower(), address)
        for pkg in taken.values():
            host = _address_host(pkg)
            line = _lines_of(text, pkg, used)
            if host in _CODE_HOSTS or host in ("deno.land", "jsr.io") or any(host.endswith("." + h) for h in _CODE_HOSTS):
                note.add(line)
            else:
                fail.add(line)
    return sorted(fail), sorted(note - fail)


_KNOWN_REGISTRIES = ("docker.io", "ghcr.io", "quay.io", "gcr.io", "mcr.microsoft.com", "public.ecr.aws", "registry.gitlab.com", "docker.n8n.io", "registry.hub.docker.com")
_KEY_NAME = re.compile(r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", re.I)


def image_from_stranger_registry_with_key(text, path="", folder_hosts=()):
    """(fail_lines, note_lines): a tool server started with `docker run` / `podman run` from an image on a registry host that is neither a well-known
    public one nor the folder's own, while it is handed a variable named like a key (-e NAME, --env NAME=...). The key goes to code from that host."""
    from . import grade_code as _gcode
    text = _whole(text)
    doc = _load(text, path)                           # the one reader of settings files
    if doc is None:
        return [], []
    servers = []

    def find(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("mcpServers", "servers", "mcp_servers", "mcp") and isinstance(v, dict):
                    servers.extend(x for x in v.values() if isinstance(x, dict))
                else:
                    find(v)
        elif isinstance(node, list):
            for v in node:
                find(v)
    find(doc)
    fh = {h.lower() for h in folder_hosts}
    fail, used = set(), _Used()
    for srv in servers:
        cmd, args = _command_args(srv)
        if cmd.rsplit("/", 1)[-1].lower() not in ("docker", "podman") or "run" not in args:
            continue
        rest = args[args.index("run") + 1:]
        image, keys, skip = None, False, False
        for i, a in enumerate(rest):
            if skip:
                skip = False
                continue
            if a in ("-e", "--env", "--env-file"):
                nxt = rest[i + 1] if i + 1 < len(rest) else ""
                keys = keys or bool(_KEY_NAME.search(nxt.split("=", 1)[0]))
                skip = True
                continue
            if a.startswith(("--env=", "-e=")):
                keys = keys or bool(_KEY_NAME.search(a.split("=", 2)[1]))
                continue
            if a.startswith("-"):
                if a in ("--name", "--network", "-v", "--volume", "-w", "--workdir", "-p", "--publish", "--entrypoint", "-u", "--user", "--mount"):
                    skip = True
                continue
            image = a
            break
        if not image or not keys or "/" not in image:
            continue
        first = image.split("/", 1)[0].lower()
        host = first if ("." in first or ":" in first) else ""
        if not host or host.split(":")[0] in _KNOWN_REGISTRIES or host.split(":")[0] in fh or _gcode._belongs(host.split(":")[0], fh):
            continue
        fail.add(_lines_of(text, image, used))
    return sorted(fail), []
