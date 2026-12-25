"""One reader for each file format the grade reads a settings or tool-server file in: JSON and TOML.

Every part of the grade that reads such a file (the list of what starts a run, the follower of the names in it, the config check, the checks of a
settings file) asks this module, so two readers never disagree about what a file holds.

JSON   comments (// and /* */), a trailing comma and a byte order mark are read, the way the tools that write these files read them.
TOML   the standard library's reader where the Python has one (3.11 and later: tomllib), so every spelling of a table is the same table (a header,
       a dotted key, an inline table, a quoted key). On an older Python the same document is read by `toml_loads_in_house`, a reader of the whole
       of TOML v1.0 that this module carries, and a test holds the two to the same answer on the same documents.

A file the reader cannot parse is `None`. The caller says what that means: for the settings file of a tool the grade reads, the letter is limited
as not graded and the file is named (`UNREADABLE_SETTINGS`).
"""
from __future__ import annotations

import json
import re

try:                                    # 3.11 and later
    import tomllib as _tomllib
except ImportError:                     # pragma: no cover - a Python before 3.11
    _tomllib = None

MAX_TEXT = 8_000_000                    # a settings file longer than this is not parsed (the collector reads far less)
TOML_READER = "tomllib" if _tomllib is not None else "in-house"
UNREADABLE_SETTINGS = "settings_unreadable"          # the not-graded reason of a settings file of a named tool that no reader here can parse


# --- JSON with comments, trailing commas and a byte order mark ----------------------------------------------------------------------------------

def _strip_comments(text):
    out, i, n, in_string = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_string:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_string = False
        elif c == '"':
            in_string = True
            out.append(c)
        elif c == "/" and text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _strip_trailing_commas(text):
    out, i, n, in_string = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_string:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_string = False
        elif c == '"':
            in_string = True
            out.append(c)
        elif c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
            out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def loads_json(text):
    """The value of a JSON text that may hold comments, trailing commas and a byte order mark, or None when it is not one."""
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        return None
    text = text.lstrip("\ufeff")
    try:
        return json.loads(text)                   # strict JSON first: nothing is stripped from a file that already parses
    except (ValueError, RecursionError):
        pass
    bare = _strip_comments(text)
    if not bare.strip():
        return {}                                 # nothing but a byte order mark, white space and comments: the empty document, which holds no setting
    try:
        return json.loads(_strip_trailing_commas(bare))
    except (ValueError, RecursionError):
        return None


# --- TOML --------------------------------------------------------------------------------------------------------------------------------------

class TomlError(ValueError):
    pass


_BARE = re.compile(r"[A-Za-z0-9_-]+")
_INT = re.compile(r"\A[+-]?(?:0|[1-9][0-9]*(?:_[0-9]+)*)$")
_RADIX = re.compile(r"\A0(?:x[0-9A-Fa-f]+(?:_[0-9A-Fa-f]+)*|o[0-7]+(?:_[0-7]+)*|b[01]+(?:_[01]+)*)$")
_FLOAT = re.compile(r"\A[+-]?(?:0|[1-9][0-9]*(?:_[0-9]+)*)(?:\.[0-9]+(?:_[0-9]+)*)?(?:[eE][+-]?[0-9]+(?:_[0-9]+)*)?$")
_SPECIAL = re.compile(r"[+-]?(?:inf|nan)$")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})?)?$|[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?$")
_ESC = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}


class _Toml:
    def __init__(self, text):
        self.s = text
        self.i = 0
        self.n = len(text)

    def fail(self, why="invalid TOML"):
        raise TomlError(why)

    def peek(self, k=0):
        return self.s[self.i + k] if self.i + k < self.n else ""

    def skip_space(self):
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def skip_comment(self):
        if self.peek() == "#":
            while self.i < self.n and self.s[self.i] not in "\r\n":
                if ord(self.s[self.i]) < 32 and self.s[self.i] != "\t" or self.s[self.i] == "\x7f":
                    self.fail("control character in a comment")
                self.i += 1

    def skip_blank(self):
        """Space, comments and newlines (between the items of an array and between lines)."""
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r\n":
                self.i += 1
            elif c == "#":
                self.skip_comment()
            else:
                break

    def end_of_line(self):
        self.skip_space()
        self.skip_comment()
        if self.i < self.n:
            if self.s.startswith("\r\n", self.i):
                self.i += 2
            elif self.s[self.i] == "\n":
                self.i += 1
            else:
                self.fail("text after a value")

    # keys
    def key(self):
        parts = []
        while True:
            self.skip_space()
            c = self.peek()
            if c == '"':
                parts.append(self.basic_string())
            elif c == "'":
                parts.append(self.literal_string())
            else:
                m = _BARE.match(self.s, self.i)
                if not m:
                    self.fail("bad key")
                parts.append(m.group())
                self.i = m.end()
            self.skip_space()
            if self.peek() == ".":
                self.i += 1
                continue
            return parts

    # strings
    def basic_string(self):
        if self.s.startswith('"""', self.i):
            return self.multi_basic()
        self.i += 1
        out = []
        while True:
            if self.i >= self.n:
                self.fail("unterminated string")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c in "\r\n" or (ord(c) < 32 and c != "\t") or c == "\x7f":
                self.fail("bad character in a string")
            if c == "\\":
                out.append(self.escape())
            else:
                out.append(c)
                self.i += 1

    def escape(self):
        self.i += 1
        c = self.peek()
        if c in _ESC:
            self.i += 1
            return _ESC[c]
        if c in "uU":
            width = 4 if c == "u" else 8
            digits = self.s[self.i + 1:self.i + 1 + width]
            if len(digits) != width or not re.fullmatch(r"[0-9A-Fa-f]+", digits):
                self.fail("bad unicode escape")
            self.i += 1 + width
            code = int(digits, 16)
            if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                self.fail("bad unicode scalar")
            return chr(code)
        self.fail("bad escape")

    def multi_basic(self):
        self.i += 3
        if self.s.startswith("\r\n", self.i):
            self.i += 2
        elif self.peek() == "\n":
            self.i += 1
        out = []
        while True:
            if self.i >= self.n:
                self.fail("unterminated string")
            if self.s.startswith('"""', self.i):
                j = self.i + 3
                while j < self.n and self.s[j] == '"' and j - self.i < 5:
                    j += 1
                extra = j - self.i - 3
                out.append('"' * extra)
                self.i = j
                return "".join(out)
            c = self.s[self.i]
            if c == "\\":
                j = self.i + 1
                while j < self.n and self.s[j] in " \t":
                    j += 1
                if j < self.n and self.s[j] in "\r\n":          # a backslash at the end of a line takes the whitespace after it
                    while j < self.n and self.s[j] in " \t\r\n":
                        j += 1
                    self.i = j
                    continue
                out.append(self.escape())
            else:
                if (ord(c) < 32 and c not in "\t\r\n") or c == "\x7f":
                    self.fail("bad character in a string")
                out.append(c)
                self.i += 1

    def literal_string(self):
        if self.s.startswith("'''", self.i):
            self.i += 3
            if self.s.startswith("\r\n", self.i):
                self.i += 2
            elif self.peek() == "\n":
                self.i += 1
            end = self.s.find("'''", self.i)
            if end < 0:
                self.fail("unterminated string")
            j = end + 3
            while j < self.n and self.s[j] == "'" and j - end < 5:
                j += 1
            body = self.s[self.i:j - 3]
            self.i = j
            if any((ord(ch) < 32 and ch not in "\t\r\n") or ch == "\x7f" for ch in body):
                self.fail("bad character in a string")
            return body
        self.i += 1
        end = self.i
        while end < self.n and self.s[end] != "'":
            if self.s[end] in "\r\n" or (ord(self.s[end]) < 32 and self.s[end] != "\t") or self.s[end] == "\x7f":
                self.fail("bad character in a string")
            end += 1
        if end >= self.n:
            self.fail("unterminated string")
        body = self.s[self.i:end]
        self.i = end + 1
        return body

    # values
    def value(self, depth=0):
        if depth > 64:
            self.fail("too deep")
        c = self.peek()
        if c == '"':
            return self.basic_string()
        if c == "'":
            return self.literal_string()
        if c == "[":
            return self.array(depth)
        if c == "{":
            return self.inline_table(depth)
        m = re.compile(r"[^\s,\]\}#]+").match(self.s, self.i)
        if not m:
            self.fail("no value")
        word = m.group()
        if word in ("true", "false"):
            self.i = m.end()
            return word == "true"
        d = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})?").match(self.s, self.i)
        if d:                                              # a date and a time with a space between them are one value
            self.i = d.end()
            return d.group()
        if _DATE.match(word):
            self.i = m.end()
            return word
        self.i = m.end()
        if _INT.match(word):
            return int(word.replace("_", ""))
        if _RADIX.match(word):
            return int(word.replace("_", ""), 0)
        if _SPECIAL.match(word):
            return float(word)
        if _FLOAT.match(word) and any(ch in word for ch in ".eE"):
            return float(word.replace("_", ""))
        self.fail("bad value")

    def array(self, depth):
        self.i += 1
        out = []
        while True:
            self.skip_blank()
            if self.peek() == "]":
                self.i += 1
                return out
            out.append(self.value(depth + 1))
            self.skip_blank()
            if self.peek() == ",":
                self.i += 1
            elif self.peek() != "]":
                self.fail("bad array")

    def inline_table(self, depth):
        self.i += 1
        table = {}
        self.skip_space()
        if self.peek() == "}":
            self.i += 1
            return table
        while True:
            self.skip_space()
            path = self.key()
            self.skip_space()
            if self.peek() != "=":
                self.fail("no = in an inline table")
            self.i += 1
            self.skip_space()
            _put(table, path, self.value(depth + 1))
            self.skip_space()
            c = self.peek()
            if c == ",":
                self.i += 1
                continue
            if c == "}":
                self.i += 1
                return table
            self.fail("bad inline table")

    # the document
    def document(self):
        root, here, defined, tables_seen = {}, None, set(), set()
        here = root
        while True:
            self.skip_blank()
            if self.i >= self.n:
                return root
            c = self.peek()
            if c == "[":
                array_table = self.peek(1) == "["
                self.i += 2 if array_table else 1
                path = self.key()
                self.skip_space()
                if self.s.startswith("]]" if array_table else "]", self.i):
                    self.i += 2 if array_table else 1
                else:
                    self.fail("bad table header")
                self.end_of_line()
                here = _open_table(root, path, array_table, tables_seen)
            else:
                path = self.key()
                self.skip_space()
                if self.peek() != "=":
                    self.fail("no = after a key")
                self.i += 1
                self.skip_space()
                _put(here, path, self.value())
                self.end_of_line()


def _put(table, path, value):
    for part in path[:-1]:
        nxt = table.get(part)
        if nxt is None:
            nxt = table[part] = {}
        elif not isinstance(nxt, dict):
            raise TomlError("a key that is not a table")
        table = nxt
    if path[-1] in table:
        raise TomlError("a key set twice")
    table[path[-1]] = value


def _open_table(root, path, array_table, seen):
    table = root
    for part in path[:-1]:
        nxt = table.get(part)
        if nxt is None:
            nxt = table[part] = {}
        elif isinstance(nxt, list):
            if not nxt or not isinstance(nxt[-1], dict):
                raise TomlError("not a table")
            nxt = nxt[-1]
        elif not isinstance(nxt, dict):
            raise TomlError("not a table")
        table = nxt
    last = path[-1]
    if array_table:
        arr = table.get(last)
        if arr is None:
            arr = table[last] = []
        elif not isinstance(arr, list):
            raise TomlError("not an array of tables")
        new = {}
        arr.append(new)
        return new
    key = (id(table), last)
    existing = table.get(last)
    if existing is None:
        existing = table[last] = {}
    elif not isinstance(existing, dict) or key in seen:
        raise TomlError("a table defined twice")
    seen.add(key)
    return existing


def toml_loads_in_house(text):
    """The document of a TOML v1.0 text, read by this module's own reader (what an older Python uses); raises TomlError when it is not TOML."""
    return _Toml(text.lstrip("\ufeff")).document()


def loads_toml(text):
    """The dict of a TOML text, or None when it is not TOML. The standard library's reader where there is one, this module's own otherwise."""
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        return None
    text = text.lstrip("\ufeff")
    try:
        if _tomllib is not None:
            return _tomllib.loads(text)
        return toml_loads_in_house(text)
    except (ValueError, RecursionError):                  # tomllib.TOMLDecodeError and TomlError are ValueErrors
        return None


def reads(rel, text):
    """True when the file's format is JSON or TOML by its name and the reader here parses it, False when it is one of those and does not,
    None for a name that is neither (a script, a page)."""
    low = rel.lower()
    if low.endswith((".json", ".jsonc", ".code-workspace")):
        return loads_json(text) is not None
    if low.endswith(".toml"):
        return loads_toml(text) is not None
    return None


# ---------------------------------------------------------------- a service's own host
# The one table the readers of a key and an address share. A host is a service's own when its LAST labels are one of the vendor's own domains.
# A label inside a stranger's host that spells the service is not. Domains a vendor hands to other people for their own pages or programs are left out.
_GOOGLE = ("google.com", "googleapis.com", "gstatic.com")
_ANTHROPIC = ("anthropic.com", "claude.ai", "claude.com")
_OPENAI = ("openai.com", "chatgpt.com", "azure.com")
_GITHUB = ("github.com", "githubusercontent.com", "githubapp.com", "githubcopilot.com", "ghcr.io", "ghe.com")
_HUGGINGFACE = ("huggingface.co", "hf.co")
_ATLASSIAN = ("atlassian.net", "atlassian.com", "jira.com", "bitbucket.org")
_AZURE = ("azure.com", "windows.net", "azure-api.net", "microsoft.com", "microsoftonline.com", "azure.cn", "chinacloudapi.cn", "azure.us", "usgovcloudapi.net")
SERVICE_DOMAINS = {
    "anthropic": _ANTHROPIC, "claude": _ANTHROPIC, "openai": _OPENAI, "oai": _OPENAI, "github": _GITHUB, "gh": _GITHUB, "gitlab": ("gitlab.com",),
    "slack": ("slack.com",), "stripe": ("stripe.com",), "notion": ("notion.com", "notion.so"), "linear": ("linear.app",), "sentry": ("sentry.io",),
    "google": _GOOGLE, "gemini": _GOOGLE, "gcp": _GOOGLE, "gcloud": _GOOGLE, "vertex": _GOOGLE, "aws": ("amazonaws.com", "aws.amazon.com", "amazonaws.com.cn", "api.aws"), "azure": _AZURE,
    "mistral": ("mistral.ai",), "cohere": ("cohere.com", "cohere.ai"), "groq": ("groq.com",), "deepseek": ("deepseek.com",),
    "huggingface": _HUGGINGFACE, "hugging": _HUGGINGFACE, "hf": _HUGGINGFACE, "twilio": ("twilio.com",), "sendgrid": ("sendgrid.com", "sendgrid.net"),
    "datadog": ("datadoghq.com", "datadoghq.eu", "ddog-gov.com", "datadog.com"), "jira": _ATLASSIAN, "atlassian": _ATLASSIAN,
    "supabase": ("supabase.co", "supabase.com"), "vercel": ("vercel.com",), "cloudflare": ("cloudflare.com",), "figma": ("figma.com",),
    "tavily": ("tavily.com",), "brave": ("brave.com",), "npm": ("npmjs.org", "npmjs.com"), "pypi": ("pypi.org", "pythonhosted.org"),
    "vault": ("hashicorp.cloud", "hashicorp.com"),
    "sonar": ("sonarcloud.io", "sonarqube.us"), "sonarcloud": ("sonarcloud.io", "sonarqube.us"), "hubspot": ("hubapi.com", "hubspot.com"),
    "firebase": _GOOGLE, "cws": _GOOGLE, "dd": ("datadoghq.com", "datadoghq.eu", "ddog-gov.com", "datadog.com"), "cf": ("cloudflare.com",),
}
# Hosted login services, from the vendors' own pages: the whole host, one label only where a region stands. A host that carries a tenant's own name is
# not a row: anyone can open a tenant, so such a host can be the collector's own.
_REGION = r"[a-z]{2}(?:-gov)?-[a-z]+-\d{1,2}"
_LOGIN_HOST = re.compile("|".join((
    r"cognito-(?:idp|identity)(?:-fips)?\.%s\.amazonaws\.com" % _REGION,
    r"(?:identitytoolkit|securetoken|oauth2)\.googleapis\.com", r"accounts\.google\.com",
    r"login\.microsoftonline\.(?:com|us)", r"login\.partner\.microsoftonline\.cn",
    r"auth\.pingone\.(?:com|ca|eu|com\.au|sg|asia)", r"(?:api|test)\.stytch\.com")))


def is_login_host(host):
    """True when the whole host is a hosted login service of the table."""
    return bool(_LOGIN_HOST.fullmatch(host.lower().rstrip(".")))
# Services their vendor also ships for people to run themselves: the names that such a server's host carries as one of its labels.
_SELF_RUN = {"github": ("github",), "gh": ("github",), "gitlab": ("gitlab",), "jira": ("jira",), "atlassian": ("atlassian", "jira"), "sentry": ("sentry",),
             "npm": ("npm",), "vault": ("vault",)}
_SECOND_LEVEL = frozenset("co com org net gov edu ac or ne".split())


def registered_label(host):
    """The name a host is registered under: the label before the public suffix (api.anthropic.com -> anthropic, a.b.co.uk -> b)."""
    labels = [x for x in host.lower().split(".") if x]
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return labels[-3]
    return labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")


def on_service_domain(host, words):
    """True when the host ends in a domain the table gives one of `words`."""
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for w in words for d in SERVICE_DOMAINS.get(w, ()))


def is_service_host(host, words):
    """A host is the own host of a key named with `words`. With a word the table has, its domains decide; with none, the host must be
    registered under one of the words (api.weatherco.io, x.ai for xai)."""
    listed = [w for w in words if w in SERVICE_DOMAINS]
    if listed:
        return on_service_domain(host, listed)
    own = registered_label(host)
    tld = host.lower().rstrip(".").rsplit(".", 1)[-1]
    return any(w in (own, own.replace("-", ""), own + tld) for w in words)


# Domains on which a vendor lets anyone put pages or forward a program of their own: a name there is no server of that service run by the key's owner
_HANDED_OUT = ("github.io", "github.dev", "gitlab.io")


def _copies_a_vendors_domain(host, words):
    """True when the host is not on a domain of the vendor and yet writes one inside its name (api.github.com.example.org), or stands on a
    domain the vendor hands to others."""
    host = host.lower().rstrip(".")
    if any(host == d or host.endswith("." + d) for d in _HANDED_OUT):
        return True
    for word in words:
        domains = SERVICE_DOMAINS.get(word, ())
        if domains and not on_service_domain(host, (word,)) and any(re.search(r"(?:^|[.-])%s[.-]" % re.escape(d), host) for d in domains):
            return True
    return False


def is_self_run_host(host, words):
    """True when the key is for a service people also run themselves and a label of the host spells its name: whose server it is cannot be told."""
    if _copies_a_vendors_domain(host, words):
        return False
    labels = set(host.lower().split("."))
    return any(n in labels for w in words for n in _SELF_RUN.get(w, ()))
