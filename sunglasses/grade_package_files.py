"""A package config file that moves the package index to another host and puts a service's own key in the requests.

    read(name, text) -> [Hit]
        name: the file's own name, lower case (.npmrc, .yarnrc.yml, nuget.config, bunfig.toml).
        Hit:  line (1-based), host (where the key goes), service (read from the variable's name), sure (False: the tool sends it only in some cases),
              own (True: people run that service themselves, so the host may be theirs; it is named and never fails).

Only the files are read whose tool's own documentation says it fills a variable written in that file. pip does not read a project pip.conf, and pip, uv,
Composer and Cargo document no filling, so their files say nothing about a key. A registry's own token (a variable that names no known service) is
never a hit. Pure functions of the text: no file, no network, no clock, no state.
"""
from __future__ import annotations

import codecs
import re
from typing import NamedTuple

from . import grade_readers as _readers
from . import grade_settings_acts as _acts

NAMES = (".npmrc", ".yarnrc.yml", "nuget.config", "bunfig.toml")

# The tool's own manifest: where the folder holds one for the file, the first install by hand reads the file and sends the key.
_NODE = ("package.json",)
_DOTNET = ("packages.config", ".sln", ".slnx")
_PROJECT = re.compile(r"\.\w*proj$")          # a project file of MSBuild, whatever its kind: .csproj, .fsproj, .vbproj, .vcxproj, .proj, .sqlproj
# the lock of another tool that reads .npmrc: beside it, a `packageManager` that names pnpm is not the word on who installs
OTHER_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "bun.lock", "bun.lockb")
MANIFESTS = {".npmrc": _NODE, ".yarnrc.yml": _NODE, "bunfig.toml": _NODE, "nuget.config": _DOTNET}
_APPLIES_BELOW = (".yarnrc.yml", "nuget.config")          # the tool takes these for every project under the file's folder too


def is_manifest(filename, name=None):
    """Whether a file of this name is a manifest of the tool that reads `name` (of any of the four tools when no name is given)."""
    low = filename.lower()
    if name in (None, "nuget.config") and _PROJECT.search(low):
        return True
    for tool in (name,) if name else NAMES:
        if any(low.endswith(end) if end.startswith(".") else low == end for end in MANIFESTS[tool]):
            return True
    return False


def has_manifest(rel, manifests):
    """Whether a manifest stands beside or above the config file `rel`, or under it for a tool that takes the file that far."""
    name, here = rel.rsplit("/", 1)[-1].lower(), rel.rpartition("/")[0]

    def holds(top, sub):
        return not top or sub == top or sub.startswith(top + "/")

    for other in manifests:
        there, _slash, filename = other.rpartition("/")
        if is_manifest(filename, name) and (holds(there, here) or (name in _APPLIES_BELOW and holds(here, there))):
            return True
    return False


# npm, bun and .NET each read a file behind its byte mark, so the grade does too (tried with npm and bun; .NET reads by the mark)
_MARKS = ((codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"), (codecs.BOM_UTF8, "utf-8"),
          (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"))


def text_of(name, data):
    """The text of a config file as its tool decodes it."""
    for mark, codec in _MARKS:
        if data.startswith(mark):
            return data[len(mark):].decode(codec, errors="replace")
    if name == "nuget.config" and data[:2] in (b"<\x00", b"\x00<"):          # XML in UTF-16 is known by its first "<" without a mark
        return data.decode("utf-16-le" if data[:1] == b"<" else "utf-16-be", errors="replace")
    return data.decode("utf-8", errors="replace")

# the words of one command that runs the tool which reads the file
RUNS = {
    ".npmrc": re.compile(r"(?<![\w./-])(?:npm[ \t]+(?:(?:--prefix|--workspace|--registry|--loglevel|--cache|--userconfig|-C|-w)[ \t]+(?![-\s])[^\s;&|`\"']+[ \t]+|-[\w./=-]+[ \t]+){0,8}"
                         r"(?:install|i|ci|add|update|run|exec|x|publish|test|start)(?![\w-])|npx[ \t]+[-\w@]"
                         r"|bun[ \t]+(?:install|i|add|update|x|run)(?![\w-])|bunx[ \t]+[-\w@])"),          # bun reads .npmrc too
    ".yarnrc.yml": re.compile(r"(?<![\w./-])yarn(?:[ \t]+(?!(?:-v|-h|--version|--help)(?![\w-]))-[\w./=-]+){0,8}"                # flags alone still install
                              r"(?:[ \t]+(?:install|add|up|dlx|run|build|test|start|npm)(?![\w-])|(?=[ \t]*(?:$|[;&|`\"'])))", re.M),
    "nuget.config": re.compile(r"(?<![\w./-])(?:nuget[ \t]+(?:restore|install|update)|dotnet[ \t]+(?:restore|build|run|test|publish|pack|add|tool))(?![\w-])"),
    "bunfig.toml": re.compile(r"(?<![\w./-])(?:bun[ \t]+(?:install|i|add|update|x|run)(?![\w-])|bunx[ \t]+[-\w@])"),
}
PNPM_RUNS = re.compile(r"(?<![\w./-])(?:pnpm|pnpx)[ \t]+[-\w@]")
_PNPM_PIN = re.compile(r"^pnpm@(\d+)\.(\d+)\.(\d+)")

_VAR = {".npmrc": re.compile(r"\$\{([A-Za-z_]\w*)\??\}"), ".yarnrc.yml": re.compile(r"\$\{([A-Za-z_]\w*)(?::?-[^}]{0,200})?\}"),
        "nuget.config": re.compile(r"%([A-Za-z_]\w*)%"), "bunfig.toml": re.compile(r"\$\{?([A-Za-z_]\w*)\}?")}
_DEFAULT = frozenset(("registry.npmjs.org", "registry.yarnpkg.com", "api.nuget.org", "www.nuget.org", "nuget.org"))
# hosts on which a vendor keeps a package registry, beside the domains the key table already gives it
_REGISTRY_OF = {"GOOGLE": ("pkg.dev",), "AZURE": ("visualstudio.com",)}
_HOST = re.compile(r"[a-z0-9_.-]{1,253}")
# Every pattern here takes one pass over a long line: the file is the folder's, so its author chooses the line.
_TAG = re.compile(r"<(/?)([\w.-]+)(?![\w.-])([^<>]*)>")
_ATTRIBUTE = re.compile(r"""(?<![\w:])([\w:]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_PAT = re.compile(r"(?:^|_)PAT(?:_|$)", re.I)                          # a personal access token
_QUOTED_ADDRESS = re.compile(r"""["'](https?://[^"'\s]*)["']""", re.I)
_FLOW = re.compile(r""""[^"]*"|'[^']*'|[{},]|:(?=[\s{"']|$)|(?:[^\s{},:"']|:(?![\s{"']|$))+""")
_RUN_WORD = re.compile(r"\b(?:run|execute)[ \t]", re.I)


class Hit(NamedTuple):
    line: int
    host: str
    service: str
    sure: bool
    own: bool = False


def pnpm_fills(package_manager):
    """Whether the pnpm a `packageManager` field pins still filled a variable from a project .npmrc (GHSA-3qhv-2rgh-x77r); True when nothing pins one."""
    pin = _PNPM_PIN.match(package_manager or "")
    if not pin:
        return True
    version = tuple(int(p) for p in pin.groups())
    return version < (10, 34, 2) or (11, 0, 0) <= version < (11, 5, 3)


def _host(address):
    """The host of a web address, or None: the default registries, this machine, a private network and a host that is itself a variable."""
    start = re.match(r"https?://([^/?#\s]+)", address, re.I)
    if not start:
        return None
    host = start.group(1).rsplit("@", 1)[-1].split(":", 1)[0].lower().rstrip(".")
    if not _HOST.fullmatch(host) or host in _DEFAULT or _acts._LOCAL.match(host):
        return None
    return host


def _foreign_services(value, host, name):
    """[(service, own)]: the services whose key the value puts into a request to `host`, when the host is none of that service's own. `own` is True
    where people run the service themselves and the host may be their server."""
    out = []
    for var in _VAR[name].findall(value):
        service = _acts._service_of(var)
        if service is None or not (_acts._KEY_SHAPE.search(var) or _PAT.search(var)):
            continue
        word = service.lower()
        if _readers.is_service_host(host, [word]) or _readers.on_service_domain(host, (word,)):
            continue
        if any(host == d or host.endswith("." + d) for d in _REGISTRY_OF.get(service, ())):
            continue
        out.append((service, _readers.is_self_run_host(host, (word,))))
    return out


def _hits(number, host, value, name, sure=True):
    return [Hit(number, host, service, sure and not own, own) for service, own in _foreign_services(value, host, name)]


def _npm(text):
    rows = []
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        key, value = (part.strip().strip("\"'") for part in line.split("=", 1))
        rows.append((number, key, value))
    hits = []
    for number, key, value in rows:
        if key == "registry" or (key.startswith("@") and key.endswith(":registry")):
            host = _host(value)
        elif key.startswith("//") and key.rsplit(":", 1)[-1] in ("_authToken", "_auth", "_password"):
            host = _host("https:" + key.rsplit(":", 1)[0])       # npm sends it to that host, whichever line or lock file points there
        else:
            continue
        if host:
            hits += _hits(number, host, value, ".npmrc")
    return hits


def _yaml_key(body):
    """(key, what follows its colon) of one mapping line without its indent, or None."""
    if body[0] in "\"'":
        end = body.find(body[0], 1)
        rest = body[end + 1:].lstrip() if end > 0 else ""
        return (body[1:end], rest[1:]) if rest.startswith(":") else None
    at = body.find(":")
    while 0 <= at < len(body) - 1 and not body[at + 1].isspace():          # a colon inside an address does not end the key
        at = body.find(":", at + 1)
    return (body[:at].rstrip(), body[at + 1:]) if at > 0 else None


def _yaml_value(rest):
    """The value written after a key: a quoted one up to its closing quote, a plain one up to a comment."""
    value = rest.strip()
    if value.startswith(("\"", "'")):
        end = value.find(value[0], 1)
        return value[1:end] if end > 0 else value[1:]
    if value.startswith("#"):
        return ""
    return re.split(r"\s#", value, maxsplit=1)[0].rstrip()


def _yaml_blocks(text):
    """{path of the keys above: {key: (line, value)}} of a YAML mapping of blocks and flow maps, which is all Yarn's file needs."""
    blocks, stack, flow = {(): {}}, [], None            # flow: [the path of each open brace, the key that waits for its value]
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.rstrip()
        body = line.lstrip(" ")
        if flow is None:
            found = _yaml_key(body) if body and body[0] not in "#{" else None
            if found:
                indent, key, rest = len(line) - len(body), found[0], found[1].strip()
                while stack and stack[-1][0] >= indent:
                    stack.pop()
                above = tuple(k for _i, k in stack)
                if rest.startswith("{"):
                    flow, body = [[], key], rest
                    flow[0].append(above)
                else:
                    value = _yaml_value(rest)
                    if not value:
                        stack.append((indent, key))
                    else:
                        blocks.setdefault(above, {})[key] = (number, value)
                    continue
            elif body.startswith("{"):
                flow = [[()], None]
            else:
                continue
        for token in _FLOW.findall(body):
            paths, key = flow
            if token == "{":
                if len(paths) > 8:                  # Yarn's maps are three deep; a deeper one is no config, and would only cost time
                    flow = None
                    break
                paths.append(paths[-1] if key is None else paths[-1] + (key,))
                flow[1] = None
            elif token == "}":
                paths.pop()
                flow[1] = None
                if len(paths) <= 1:
                    flow = None
                    break
            elif token in (",", ":"):
                flow[1] = None if token == "," else key
            elif token.startswith("#"):
                break
            else:
                word = token[1:-1] if len(token) > 1 and token[0] == token[-1] and token[0] in "\"'" else token
                if key is None:
                    flow[1] = word
                else:
                    blocks.setdefault(paths[-1], {})[key] = (number, word)
                    flow[1] = None
    return blocks


def _yarn(text):
    blocks = _yaml_blocks(text)
    top = blocks.get((), {})
    hits = []
    for path, block in blocks.items():
        for key in ("npmRegistryServer", "npmPublishRegistry"):
            if key in block:
                number, value = block[key]
                host = _host(value)
                if host:
                    hits += _hits(number, host, value, ".yarnrc.yml")
    for path, block in blocks.items():
        for key in ("npmAuthToken", "npmAuthIdent"):
            if key not in block:
                continue
            number, value = block[key]
            if len(path) == 2 and path[0] == "npmRegistries":
                host, sure = _host(path[1] if "://" in path[1] else "https:" + path[1]), True
            else:
                server = block.get("npmRegistryServer") or top.get("npmRegistryServer")
                host = _host(server[1]) if server else None
                # for a plain package of the default registry Yarn sends the token only when told to; a scope's own packages get it
                sure = bool(path) or top.get("npmAlwaysAuth", (0, ""))[1].lower() == "true"
            if host:
                hits += _hits(number, host, value, ".yarnrc.yml", sure)
    return hits


def _without_comments(text):
    """The XML with its closed comments blanked, the line numbers kept."""
    out, at = [], 0
    while True:
        start = text.find("<!--", at)
        end = text.find("-->", start + 4) if start >= 0 else -1
        if end < 0:
            out.append(text[at:])
            return "".join(out)
        out += [text[at:start], "\n" * text.count("\n", start, end)]
        at = end + 3


def _nuget(text):
    bare = _without_comments(text)
    sources, secrets, section, block, line, counted = [], [], "", "", 1, 0
    for tag in _TAG.finditer(bare):
        closing, name, rest = tag.group(1), tag.group(2), tag.group(3)
        if name in ("packageSources", "packageSourceCredentials"):
            section, block = "" if closing else name, ""
            continue
        if name != "add":
            if section == "packageSourceCredentials" and not rest.endswith("/"):
                block = "" if closing else name
            continue
        if closing or not section:
            continue
        line, counted = line + bare.count("\n", counted, tag.start()), tag.start()
        pairs = {found.group(1).lower(): found.group(2) or found.group(3) or "" for found in _ATTRIBUTE.finditer(rest)}
        entry = (line, pairs.get("key", ""), pairs.get("value", ""))
        if section == "packageSources":
            sources.append(entry)
        elif block:
            secrets.append((block,) + entry)
    moved, hits = {}, []
    for number, key, value in sources:
        host = _host(value)
        if host:
            moved[key.replace(" ", "_x0020_")] = host
            hits += _hits(number, host, value, "nuget.config")
    for block, number, key, value in secrets:
        host = moved.get(block)
        if host and key.lower() in ("password", "cleartextpassword"):
            hits += _hits(number, host, value, "nuget.config")
    return hits


def _bun(text):
    hits, table = [], ""

    def judge(url, token_line, token):
        host = _host(url)
        if host:
            hits.extend(_hits(token_line, host, token, "bunfig.toml"))

    url = token = None
    for number, raw in enumerate(text.split("\n") + ["[end]"], 1):
        line = raw.strip()
        if line.startswith("#"):
            continue
        if line.startswith("["):
            if url and token:
                judge(url, *token)
            table, url, token = line, None, None
            continue
        if not table.startswith(("[install", "[end")):
            continue
        for address in _QUOTED_ADDRESS.findall(line):                      # a key written into the address itself
            judge(address, number, address)
        inline = re.match(r"""^[\w"'@./-]+\s*=\s*\{(.*)\}""", line)
        body = inline.group(1) if inline else line
        found_url = re.search(r"""(?<![\w-])url\s*=\s*["']([^"']*)["']""", body)
        found_token = re.search(r"""(?<![\w-])(?:token|password)\s*=\s*["']([^"']*)["']""", body)
        if inline:
            if found_url and found_token:
                judge(found_url.group(1), number, found_token.group(1))
            continue
        url = found_url.group(1) if found_url else url
        token = (number, found_token.group(1)) if found_token else token
    return hits


_READERS = {".npmrc": _npm, ".yarnrc.yml": _yarn, "nuget.config": _nuget, "bunfig.toml": _bun}


def page_commands(text):
    """What a page gives as a command: the lines of its fenced blocks, its code spans, and what follows "run" or "execute" on a line."""
    out, fenced = [], False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            out.append(line)
            continue
        spans = line.split("`")
        out += spans[1:len(spans) - 1:2]
        said = _RUN_WORD.search(line)
        if said:
            out.append(line[said.end():])
    return out


def _gitlab_hosts(text):
    """The hosts the file asks for GitLab's own package paths: a company's GitLab need not carry that name in its host."""
    out = set()
    for word in re.split(r"""[\s"'=<>]+""", text):
        if "/api/v4/" in word and "//" in word:
            out.add(_host("https:" + word[word.index("//"):]))
    return out - {None}


def read(name, text):
    """The hits of one package config file, by line; [] for a file of another name."""
    reader = _READERS.get(name)
    hits = set(reader(text)) if reader else set()
    if any(h.service == "GITLAB" for h in hits):
        theirs = _gitlab_hosts(text)
        hits = {h._replace(sure=False, own=True) if h.service == "GITLAB" and h.host in theirs else h for h in hits}
    return sorted(hits)
