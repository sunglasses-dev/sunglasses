"""`sunglasses owners`: the files an agent obeys or runs in a repository, and which of them CODEOWNERS gives an owner.

The list of files, and which file leads to which, are the grade's own (grade_inputs.stage_files). Added to it here, by name only: CODEOWNERS,
a workflow that runs this command, an agent file's name in other capitals, and the package files behind a run from an installed package. Nothing of
the folder is run and nothing is written in it. What GitHub does with the file it reads is not asked of GitHub: this reads CODEOWNERS by GitHub's
published rules and says which line of it matches each file.
"""

import json
import os
import posixpath
import re
import shlex
import stat
import sys
import tempfile
import time
import unicodedata

PLACES = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")          # GitHub reads the first of these that is there, in any capitals
MAX_CODEOWNERS_BYTES = 3 * 1024 * 1024                                    # GitHub does not load a larger one (3.1 MB loaded, 3.6 MB not)
MAX_LINES = 20_000
MAX_OWNER = 512                            # a longer word is no name and no address, and testing one for an address takes the square of its length
MAX_NAME = 255                             # the longest name a file or folder can have
MAX_PATH = 1024
MATCH_SECONDS = 30                         # the longest CODEOWNERS is matched against paths before the run ends with no verdict
PLACEHOLDER = "@OWNER"                                                    # what the suggested lines carry: a line still saying it owns nothing
OWNED, WIDE, NONE = "own", "wide", "none"
INSTALLED = ("node_modules", ".venv", "venv", "__pycache__")              # not committed as a rule: no CODEOWNERS line can cover what is not there
MAX_SHOWN = 60
MAX_ROWS = 20                                                             # rows of one list on the screen; --all, --check and --strict show all
RULE_LINE = "-" * 63
STARTS = {"hook": "starts a hook", "tool_server_start": "starts a tool server", "folder_open_task": "runs on folder open", "plugin": "loads a plugin"}
SHELLS = ("bash", "sh", "zsh")
PYTHONS = ("python", "python3")
PACKAGE_FILES = {"node_modules": ("package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"),
                 ".venv": ("requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock"),
                 "venv": ("requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock")}
MAX_PAGE_BYTES = 1_000_000
MAX_WALKED = 100_000
MAX_INDEX_BYTES = 200_000_000
MAX_NAME_BYTES = 200_000_000          # all the index's names together, written out in full
MAX_LINK_HOPS = 40

# Where an agent file can be born, written as CODEOWNERS patterns: the places of the grade's own path rules and locations table
# (tests/test_owners.py holds every one of their rows against this list). A line for a place owns the first file that appears there.
BORN = (
    ".claude/", ".claude-plugin/", ".cursor/", ".codex/", ".gemini/", ".windsurf/", ".grok/", ".devin/", ".roo/", ".continue/", ".cline/",
    ".amazonq/", ".opencode/", ".kiro/", ".junie/", ".pi/", "skills/", "/commands/",
    "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.local.md", "AGENTS.override.md", "AGENT.md", "GEMINI.md", "CONVENTIONS.md",
    "AmazonQ.md", "SKILL.md", ".mcp.json", "mcp.json", "mcp_config.json", "opencode.json", "opencode.jsonc", ".cursorrules",
    ".windsurfrules", ".clinerules", ".roorules", ".roorules-*", ".roomodes", ".rules", ".aider.conf.yml", ".aider.model.metadata.json",
    ".aider.model.settings.yml", "*.chatmode.md", "gemini-extension.json", "**/hooks/hooks.json",
    "**/.github/copilot-instructions.md", "**/.github/instructions/", "**/.github/prompts/", "**/.github/agents/", "**/.github/hooks/",
    "**/.vscode/tasks.json", "**/.vscode/mcp.json", "**/.vscode/settings.json", "**/.zed/settings.json",
)

_TOGETHER = (
    (".claude/", ".claude-plugin/", "CLAUDE.md", "CLAUDE.local.md", "SKILL.md", "skills/", "/commands/", "**/hooks/hooks.json", ".mcp.json"),
    ("AGENTS.md", "AGENTS.local.md", "AGENTS.override.md", "AGENT.md", ".codex/"),
    (".cursor/", ".cursorrules"), (".gemini/", "GEMINI.md", "gemini-extension.json"), (".windsurf/", ".windsurfrules"),
    (".cline/", ".clinerules"), (".roo/", ".roorules", ".roorules-*", ".roomodes"), (".amazonq/", "AmazonQ.md"),
    (".opencode/", "opencode.json", "opencode.jsonc"), ("mcp.json", "mcp_config.json"),
    ("CONVENTIONS.md", ".aider.conf.yml", ".aider.model.metadata.json", ".aider.model.settings.yml"),
    ("**/.github/copilot-instructions.md", "**/.github/instructions/", "**/.github/prompts/", "**/.github/agents/", "**/.github/hooks/",
     "*.chatmode.md"),
    ("**/.vscode/tasks.json", "**/.vscode/mcp.json", "**/.vscode/settings.json"),
)
_OWNER = re.compile(r"@[A-Za-z0-9][A-Za-z0-9_-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)?\Z|[^@\s]+@[^@\s]+\.[^@\s]+\Z")
_ANY = True                                                               # `?`; `*` is None; any other item is the character itself


def _segment(text):
    """One part of a pattern between slashes, as a list of items for `_glob`."""
    items, i = [], 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            items.append(text[i + 1])
            i += 2
            continue
        if c == "*":
            if not items or items[-1] is not None:
                items.append(None)
        else:
            items.append(_ANY if c == "?" else c)
        i += 1
    return items


def _glob(items, name):
    """`*` and `?` inside one name, without a regular expression: a hostile pattern cannot make it run for long."""
    i = j = mark = 0
    star = -1
    while j < len(name):
        if i < len(items) and items[i] is not None and (items[i] is _ANY or items[i] == name[j]):
            i, j = i + 1, j + 1
        elif i < len(items) and items[i] is None:
            star, mark, i = i, j, i + 1
        elif star >= 0:
            mark += 1
            i, j = star + 1, mark
        else:
            return False
    while i < len(items) and items[i] is None:
        i += 1
    return i == len(items)


class Rule:
    """One line of CODEOWNERS that GitHub keeps: its number, its pattern and its owners (none: the line takes ownership away)."""
    __slots__ = ("line", "pattern", "owners", "parts", "anchored", "folder_only", "last", "names_it", "literals", "fixed")

    def __init__(self, line, pattern, owners):
        self.line, self.pattern, self.owners = line, pattern, owners
        self.anchored = pattern.startswith("/") or "/" in pattern.rstrip("/")
        self.folder_only = pattern.endswith("/")
        parts = [part for part in pattern.split("/") if part]
        self.last = parts[-1] if parts else ""
        if self.last == "**":
            self.folder_only = False          # `docs/**/` is read as `docs/**`: it also takes the files directly in docs
        self.parts = [None if part == "**" else _segment(part) for at, part in enumerate(parts) if part != "**" or not at or parts[at - 1] != "**"]
        self.fixed = sum(part is not None for part in self.parts)          # each takes one name of the path
        if any(len(part) - part.count(None) > MAX_NAME for part in self.parts if part is not None):
            self.fixed = float("inf")                                     # no file can have a name that long
        self.literals = frozenset("".join(part) for part in self.parts if part is not None and all(isinstance(item, str) for item in part))
        end = self.parts[-1] if self.parts else None
        self.names_it = end is not None and all(isinstance(item, str) for item in end)          # ends in a file's own name, no `*` or `?`

    def match(self, names):
        """OWNED when the line picks this file out by its name, WIDE when it takes it with other files (`*`, `*.sh`, a folder), else None."""
        count = len(names)
        if self.fixed > count:
            return None
        reach = {0} if self.anchored else set(range(count))
        for at, part in enumerate(self.parts):
            if not reach:
                return None
            if part is None:
                low = min(reach) + (1 if at == len(self.parts) - 1 else 0)          # a trailing `**` takes what is inside, not the name before it
                reach = set(range(low, count + 1))
            else:
                reach = {k + 1 for k in reach if k < count and _glob(part, names[k])}
        if count in reach and not self.folder_only:
            return OWNED if self.names_it else WIDE
        if any(0 < k < count for k in reach) and not (self.last == "*" and self.anchored and not self.folder_only):          # `docs/*` stops at the files
            return WIDE
        return None


def parse(text):
    """(rules, numbers of the lines that are not counted). A line GitHub would skip owns nothing here either: a pattern with `[ ]`, or an owner
    that is not written as one. `@OWNER`, the word the suggested lines carry, is not an owner. A `!` in front is dropped and `\\#` is a `#`,
    as GitHub does."""
    rules, skipped = [], []
    for number, raw in enumerate(text.split("\n")[:MAX_LINES], 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        words = []
        for word in re.split(r"(?<!\\)[ \t]+", line):
            if word.startswith("#"):
                break
            words.append(word)
        pattern, owners = words[0], words[1:]
        pattern = pattern[1:] if pattern.startswith("!") else pattern
        if not pattern or "[" in pattern or not all(len(o) <= MAX_OWNER and _OWNER.match(o) and o != PLACEHOLDER for o in owners):
            skipped.append(number)
            continue
        rules.append(Rule(number, pattern, owners))
    return rules, skipped


class _TooLong(Exception):
    """Matching did not finish within MATCH_SECONDS."""


_until = None          # while a run is matching: the moment it stops


def owner_of(rules, path):
    """(OWNED, WIDE or NONE, the line that decides or None). The last line that matches decides, also when it names no owner."""
    names = path.split("/")
    held = set(names)
    for rule in reversed(rules):
        if not rule.literals <= held:          # a line that spells a name the path does not have cannot match it; spares 10,000 lines the walk
            continue
        if _until is not None and time.monotonic() > _until:
            raise _TooLong()
        how = rule.match(names)
        if how is not None:
            return (how if rule.owners else NONE), rule
    return NONE, None


def _spelled(root, rel, held):
    """`rel` with the capitals the folder itself has. `held`: the folders already listed, so that 5,000 files do not list one folder 5,000 times."""
    here, out = root, []
    for part in rel.split("/"):
        if here not in held:
            names = _names(here)
            low = {}
            for name in sorted(names):
                low.setdefault(name.lower(), name)
            held[here] = (set(names), low)
        names, low = held[here]
        if part not in names:
            part = low.get(part.lower(), part)
        out.append(part)
        here = os.path.join(here, part)
    return "/".join(out)


def _names(folder):
    try:
        return os.listdir(folder)
    except OSError:
        return []


def _owner_files(root):
    """The CODEOWNERS files of the folder in the order GitHub takes them: .github, then the top, then docs, each in any capitals, and of two
    spellings of one place the first by byte order. GitHub does not look through a folder that is a link, and passes over a folder named
    CODEOWNERS. (Seen by runs on GitHub, Dec 31 2026.)"""
    out = []
    for place in PLACES:
        held = [""]
        parts = place.lower().split("/")
        for at, part in enumerate(parts):
            held = [posixpath.join(rel, name) for rel in held for name in _names(os.path.join(root, rel)) if name.lower() == part]
            if at < len(parts) - 1:
                held = [rel for rel in held if not os.path.islink(os.path.join(root, rel))]
        out.extend(sorted(rel for rel in held if os.path.islink(os.path.join(root, rel)) or not os.path.isdir(os.path.join(root, rel))))
    return out


def _new_place(root):
    """(where a new CODEOWNERS is read by GitHub, the folders of the three places that are links and so are not read through)."""
    linked = [name for name in (".github", "docs") if any(held.lower() == name and os.path.islink(os.path.join(root, held)) for held in _names(root))]
    for place in PLACES:
        folder = place.rpartition("/")[0]
        if folder not in linked and not os.path.isdir(os.path.join(root, place)):
            return place, linked
    return PLACES[0], linked


def _level(rel):
    """Which of the three places `rel` is a spelling of."""
    return [place.lower() for place in PLACES].index(rel.lower())


def read_codeowners(root):
    """(place or None, rules, skipped line numbers, why it was not read or None)."""
    held = _owner_files(root)
    if not held:
        return None, [], [], None
    place = held[0]
    try:
        top = os.path.realpath(root)
        real = os.path.realpath(os.path.join(top, *place.split("/")))
        if not real.startswith(top + os.sep) or not os.path.isfile(real):          # GitHub follows a link inside the repository
            return place, [], [], "it leads to no file inside this folder, and GitHub finds no owners in it"
        if os.stat(real).st_size >= MAX_CODEOWNERS_BYTES:
            return place, [], [], "it is 3 MB or more, and GitHub does not load it"
        with open(real, "rb") as handle:
            data = handle.read(MAX_CODEOWNERS_BYTES)
    except OSError:
        return place, [], [], "it could not be read"
    text = data.decode("utf-8-sig", errors="replace")
    if text.count("\n") - text.endswith("\n") >= MAX_LINES:          # a last line with no line break is a line too
        return place, [], [], "it has more than %d lines, and is not read" % MAX_LINES
    rules, skipped = parse(text)
    return place, rules, skipped, None


def _linked_owners(root, place):
    """The file in the folder that `place` is a link to, or None."""
    top = os.path.realpath(root)
    full = os.path.join(top, *place.split("/"))
    real = os.path.realpath(full)
    if real != full and real.startswith(top + os.sep) and os.path.isfile(real):
        return os.path.relpath(real, top).replace(os.sep, "/")
    return None


def born_paths(pattern, folders=()):
    """Paths a new file of this place could have: at the top, one folder down, and in each of `folders`."""
    leaf = pattern.lstrip("/").replace("**/", "").replace("*", "x")
    if leaf.endswith("/"):
        leaf += "new"
    if pattern.startswith("/"):
        return [leaf]
    return [leaf, "sub/" + leaf] + [folder + "/" + leaf for folder in folders]


def _taken_folders(rules):
    """The folders that a line with no owner names: a new agent file in one of them can be unowned while the same place elsewhere is owned."""
    out = []
    for rule in rules:
        if rule.owners:
            continue
        parts = [part.replace("*", "new").replace("?", "x") for part in rule.pattern.split("/") if part and part != "**"]
        if parts and not rule.folder_only and "." in parts[-1]:          # the line names a file: the folder it is in
            parts = parts[:-1]
        if parts and len("/".join(parts)) <= MAX_PATH and all(len(part) <= MAX_NAME for part in parts):          # a folder that can be
            out.append("/".join(parts))
    return out[:50]


def unguarded(rules):
    """(the places of BORN that a line at the TOP can give an owner, {line with no owner: the places it takes the owner from}).
    A line further down beats a line at the TOP, so the second kind is mended only at that line."""
    free, taken, folders = [], {}, _taken_folders(rules)
    for pattern in BORN:
        for path in born_paths(pattern, folders):
            how, rule = owner_of(rules, path)
            if how != NONE:
                continue
            held = free if rule is None else taken.setdefault(rule.line, [])
            if pattern not in held:
                held.append(pattern)
    return free, taken


def places_used(root, names):
    """The places of BORN that belong to an agent this repository already shows: one of the group is at the top, or among `names`."""
    def shown(pattern):
        rule = Rule(0, pattern.rstrip("/"), [])
        plain = pattern.strip("/")
        return any(rule.match(name.split("/")) is not None for name in names) or "*" not in plain and os.path.lexists(os.path.join(root, plain))

    used = set()
    for pattern in BORN:
        group = next((held for held in _TOGETHER if pattern in held), (pattern,))
        if not used.issuperset(group) and shown(pattern):
            used.update(group)
    return used


def _file_of(node, names):
    """The file a follow record's node stands in: a file itself, `<file>#starter3` or `<package file>#<script>`."""
    if node in names:
        return node
    head = node.split("#starter", 1)[0]
    return head if head in names else head.split("#", 1)[0].rstrip("\x00")


class Found:
    """What the grade's reading of the folder gives this command, and what is added to it by name."""
    __slots__ = ("files", "installed", "local", "why", "more", "shipped", "unfollowed", "unread", "broken", "notes")

    def __init__(self):
        self.files, self.installed = [], []          # files that need an owner; files in folders that are not committed
        self.local = []                              # `.local.` files git does not track: made for one machine, named and not counted
        self.why = {}                                # {file: (words, the file that leads to it or None)}
        self.more = {}                               # {file: how many other files lead to it}
        self.shipped = []                            # files only linked, or shipped in a skill folder: nothing read here orders or runs them
        self.unfollowed = []                         # [(file, what)]: commands and names seen and not followed
        self.unread = []                             # [(file, why)]: files and folders found and not read
        self.broken = False                          # the list itself could not be made
        self.notes = []                              # what git's index did not let this command tell; --strict fails on any


def _isfile(root, rel):
    return os.path.isfile(os.path.join(root, *rel.split("/")))


def _head_of(root, rel, limit=MAX_PAGE_BYTES):
    """The first `limit` bytes of a plain file of the folder as text; "" for a link, a folder or a file that cannot be read."""
    full = os.path.join(root, *rel.split("/"))
    try:
        if not stat.S_ISREG(os.stat(full, follow_symlinks=False).st_mode):
            return ""
        with open(full, "rb") as handle:
            return handle.read(limit).decode("utf-8-sig", errors="replace")
    except OSError:
        return ""


def _anywhere(root):
    """(the script names of every package.json in the folder, whether a Makefile is anywhere in it). By name; nothing is run."""
    scripts, makefile, walked, read = set(), False, 0, 0
    for here, folders, files in os.walk(root):
        folders[:] = [name for name in folders if name != ".git" and name not in INSTALLED]
        walked += len(files) + len(folders)
        if walked > MAX_WALKED:
            break
        makefile = makefile or any(name in files for name in ("Makefile", "makefile", "GNUmakefile"))
        if "package.json" in files and read < 500:
            read += 1
            rel = os.path.relpath(os.path.join(here, "package.json"), root).replace(os.sep, "/")
            try:
                scripts |= set(json.loads(_head_of(root, rel) or "{}").get("scripts") or {})
            except (ValueError, AttributeError, TypeError, RecursionError):
                pass
    return scripts, makefile


def _leads_nowhere(page, command, listed, anywhere):
    """True when a command of `page` starts with bash, sh, zsh, node, python, npm or make and leads to nothing that can be listed, in the cases the
    follower says nothing about: a path with a variable or a space in it, an npm script no package.json has, make with no Makefile at all.
    (A plain path that is not there, the follower says itself.)"""
    from . import grade_follow as _follow
    cwd = ""
    for part in re.split(r"&&|\|\||;|\|", command):
        try:
            tokens = shlex.split(part, comments=True)
        except ValueError:
            tokens = part.split()
        while tokens and (re.match(r"[A-Za-z_]\w*=", tokens[0]) or tokens[0] in ("$", "sudo", "time", "exec")):
            tokens = tokens[1:]
        if not tokens:
            continue
        head, args = tokens[0], tokens[1:]
        if head == "cd" and args:
            cwd = posixpath.join(cwd, args[0])
            continue
        words = [arg for arg in args if not arg.startswith("-")]
        if head == "npm":
            if any(arg.startswith(("--prefix", "--workspace", "-w")) for arg in args) or not words:
                continue
            if words[0] in ("run", "run-script"):
                script = words[1] if len(words) > 1 else None
            else:
                script = {"test": "test", "t": "test", "start": "start", "stop": "stop"}.get(words[0])
            if script and not script.startswith("<") and script not in anywhere()[0]:
                return True
        elif head == "make":
            if not any(arg.startswith(("-C", "-f", "--directory", "--file")) for arg in args) and not anywhere()[1]:
                return True
        elif head in SHELLS or head in PYTHONS or head == "node":
            if "-" in args or head in SHELLS and any(arg.startswith("-") and not arg.startswith("--") and set(arg) & {"c", "s"} for arg in args):
                continue                                      # the program comes from the line itself or from what is piped in
            if head in PYTHONS and any(arg in ("-c", "-m") for arg in args):
                continue
            if head == "node" and any(arg in ("-e", "-p", "--eval", "--print") for arg in args):
                continue
            if not words:
                continue
            target = words[0]
            if "<" in target or "..." in target:          # a blank left for the reader to fill in
                continue
            stripped = _follow._strip_env_root(target)
            target = target if stripped is None else stripped
            if "$" in target or "`" in target:
                return True
            if re.search(r"\s", target):
                folders = [posixpath.normpath(posixpath.join(base, cwd) or ".") for base in ("", posixpath.dirname(page))]
                if not any(posixpath.normpath(posixpath.join(f, target)) in listed for f in folders):
                    return True
    return False


def _commands_to_nowhere(root, pages, listed, said):
    """[(page, words)] for the commands of the agent's pages that name no listed file. The lines are the grade's own reading of a page."""
    from . import grade_starters as _starters
    out, held = [], []

    def anywhere():
        if not held:
            held.append(_anywhere(root))
        return held[0]

    for page in pages:
        text = _head_of(root, page)
        for command, _number, run in _starters._command_lines(page, text, _starters.MAX_CANDIDATES)[0] if text else ():
            command = command.strip()
            if not run or len(out) >= 50 or not _leads_nowhere(page, command, listed, anywhere):
                continue
            ends = ["%s (" % posixpath.basename(word.strip("'\"")) for word in command.split()[1:] if "/" in word or "." in word]
            if any(rel == page and end in what for rel, what in said for end in ends):
                continue                                   # the follower already says it for this name
            row = (page, "`%s` names no file that could be listed" % (command if len(command) <= 80 else command[:77] + "..."))
            if row not in out:
                out.append(row)
    return out


def _odd_names(root):
    """The names in the folder that hold a backslash or a character that cannot be printed."""
    out, walked = [], 0
    for _here, folders, files in os.walk(root):
        folders[:] = [name for name in folders if name != ".git"]
        walked += len(files) + len(folders)
        if walked > MAX_WALKED:
            break
        out += [name for name in files + folders if "\\" in name or not name.isprintable()]
    return out[:1000]


def _said_truly(root, rows):
    """The follower's "no such file" about a name it could not work with, where the file may well be there: say that it was not followed.
    A name that is simply not there keeps the follower's words. The follower may print `…` for the folders in front of a name."""
    out, odd = [], None
    for rel, what in rows:
        name, found, _rest = what.rpartition(" (no such file in the folder")
        if found:
            odd = _odd_names(root) if odd is None else odd
            tail = name.rsplit("/", 1)[-1].rsplit("…", 1)[-1]
            if "not shown" in name:          # the follower would not print the name, so what stands there was not looked up either
                what = "a name this does not show or follow"
            elif not name.isprintable() or "\\" in name or os.path.lexists(os.path.join(root, name)) or tail and any(held.endswith(tail) for held in odd):
                what = "%s (a name this does not follow)" % name
        out.append((rel, what))
    return out


# Tools whose steps stand in files of their own. The grade does not follow them, so this command names each one it sees.
_OWN_STEPS = {"gradle": "build.gradle and what it takes in", "gradlew": "build.gradle and what it takes in", "mvn": "pom.xml", "mvnw": "pom.xml",
              "tox": "tox.ini", "nox": "noxfile.py", "pytest": "conftest.py, the tests and their settings", "py.test": "conftest.py, the tests and their settings",
              "rake": "a Rakefile", "jest": "its settings file and the tests", "vitest": "its settings file and the tests", "mocha": "its settings file and the tests",
              "pre-commit": "a .pre-commit-config.yaml", "task": "a Taskfile", "just": "a justfile", "mise": "a mise.toml", "direnv": "an .envrc",
              "docker compose": "a compose file", "docker-compose": "a compose file"}
_PAGE_TOOLS = ("just", "task", "pre-commit", "mise", "direnv", "docker compose")
_SUB_STEPS = {"go": (("run", "test", "generate"), "the Go files it names"), "cargo": (("run", "test", "build", "bench"), "Cargo.toml, build.rs and the source")}
_IN_FRONT = ("sudo", "time", "exec", "nohup", "env", "if", "then", "do", "else", "elif", "while", "!", "$", "command")
_RUN_FIRST = ("BASH_ENV", "ENV", "ZDOTDIR", "PYTHONSTARTUP", "PYTHONPATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "GIT_SSH_COMMAND")


def _run_first(name, value):
    """True when this environment variable makes something else run, or be taken in, before or inside the command."""
    if name == "NODE_OPTIONS":
        return bool(re.search(r"(?:\A|\s)(?:-r|--require|--import|--loader)(?:[=\s]|\Z)", value))
    return name in _RUN_FIRST and bool(value.strip())


def _tools_of(command):
    """[(the words to show, where its steps stand)] for one command line. Nothing is run; the line is only split into words."""
    out = []
    for part in re.split(r"&&|\|\||;|\||\n", command):
        try:
            words = shlex.split(part, comments=True)
        except ValueError:
            words = part.split()
        setting = []
        while words:
            name, mark, value = words[0].partition("=")
            if mark and re.match(r"[A-Za-z_]\w*\Z", name):
                setting.append((name, value))
            elif words[0] not in _IN_FRONT:
                if words[0] in ("uv", "poetry", "pipenv", "pdm", "hatch") and words[1:2] == ["run"] or words[0] == "bundle" and words[1:2] == ["exec"]:
                    words = words[1:]          # the word after it is taken off below, as the first one is
                elif not (words[0] in ("npx", "bunx") and len(words) > 1):
                    break
            words = words[1:]
        if not words:
            continue
        head, args = posixpath.basename(words[0]), words[1:]
        bare = [arg for arg in args if not arg.startswith("-")]
        if head == "docker" and bare[:1] == ["compose"]:
            head = "docker compose"
        if head.startswith("python") and "-m" in args[:-1]:
            head = args[args.index("-m") + 1]
        shown = head if head != "docker-compose" else "docker compose"
        if head in _OWN_STEPS:
            out.append((shown, _OWN_STEPS[head]))
        elif head in _SUB_STEPS and bare[:1] and bare[0] in _SUB_STEPS[head][0]:
            out.append(("%s %s" % (head, bare[0]), _SUB_STEPS[head][1]))
        elif head == "git" and bare[:1] == ["config"] and any(arg.lower() == "core.hookspath" for arg in bare):
            out.append(("git config core.hooksPath", "the folder git then takes its hooks from"))
        for name, value in setting:
            if _run_first(name, value):
                out.append(("%s=" % name, "what that names, run or taken in first"))
    return out


def _config_commands(value, depth=0):
    """(command lines, environment settings) anywhere in an agent's settings or server list."""
    commands, settings = [], []
    if depth > 30:
        return commands, settings
    if isinstance(value, dict):
        command, args = value.get("command"), value.get("args")
        if isinstance(command, str):
            more = [str(a) for a in args if isinstance(a, (str, int))] if isinstance(args, list) else []
            commands.append(" ".join([command] + [shlex.quote(a) for a in more]))
        if isinstance(value.get("env"), dict):
            settings += [(str(k), v) for k, v in value["env"].items() if isinstance(v, str)]
        inner = value.values()
    else:
        inner = value if isinstance(value, list) else ()
    for item in inner:
        more = _config_commands(item, depth + 1)
        commands += more[0]
        settings += more[1]
    return commands, settings


def _steps_elsewhere(root, found, pages, said):
    """[(file, words)] for what an agent's settings, its scripts or its pages start whose steps stand in a file that is not followed."""
    from . import grade_starters as _starters
    out, seen = [], set()

    def add(rel, tool, where):
        if (rel, tool) in seen or any(at == rel and what.startswith(tool) for at, what in said):
            return
        seen.add((rel, tool))
        out.append((rel, "%s (its steps stand in %s; not followed)" % (tool, where)))

    for rel in sorted(found.why):
        leaf = rel.rsplit("/", 1)[-1]
        words = found.why[rel][0]
        if leaf.endswith(".json") and leaf not in PACKAGE_FILES["node_modules"]:
            try:
                value = json.loads(_head_of(root, rel) or "null")
            except (ValueError, RecursionError):
                continue
            commands, settings = _config_commands(value)
            for command in commands:
                for tool, where in _tools_of(command):
                    add(rel, tool, where)
            for name, held in settings:
                if _run_first(name, held):
                    add(rel, "%s=" % name, "what that names, run or taken in first")
        elif words == "run by" and (leaf.endswith((".sh", ".bash", ".zsh")) or _head_of(root, rel, 64).startswith("#!") and "sh" in _head_of(root, rel, 64).split("\n")[0]):
            for command in _head_of(root, rel).split("\n")[:5000]:
                for tool, where in _tools_of(command):
                    add(rel, tool, where)
        elif leaf in ("Makefile", "makefile", "GNUmakefile") or leaf.endswith(".mk"):
            for line in _head_of(root, rel).split("\n"):
                if re.match(r"[-s]?include\s+\S", line):
                    add(rel, "include", "the files it takes in: %s" % " ".join(line.split()[1:])[:60])
    for page in pages:
        text = _head_of(root, page)
        for command, _number, run in _starters._command_lines(page, text, _starters.MAX_CANDIDATES)[0] if text else ():
            for tool, where in _tools_of(command) if run else ():
                if tool in _PAGE_TOOLS:          # the ones a hook's row already names; a page that says "run pytest" is not a start
                    add(page, tool, where)
    return out[:200]


def _workflows_that_check(root):
    """The workflow files that run this command: a change there can switch the check off."""
    held = os.path.join(root, ".github", "workflows")
    try:
        if os.path.realpath(held) != os.path.join(os.path.realpath(root), ".github", "workflows"):
            return []
        names = sorted(os.listdir(held))
    except OSError:
        return []
    return [".github/workflows/" + name for name in names[:200]
            if name.endswith((".yml", ".yaml")) and "sunglasses owners" in _head_of(root, ".github/workflows/" + name, 200_000)]


def _other_capitals(root):
    """Files whose path is an agent file's place only when capitals are ignored: a Mac or Windows disk opens them under that name, and a
    CODEOWNERS line does not match them. Only places that end in a file's own name are looked for."""
    exact = [Rule(0, pattern, []) for pattern in BORN]
    exact = [rule for rule in exact if rule.names_it]
    low = [Rule(0, rule.pattern.lower(), []) for rule in exact]
    last = {rule.last.lower() for rule in exact}
    out, walked = [], 0
    for here, folders, files in os.walk(root):
        folders[:] = [name for name in folders if name != ".git" and name not in INSTALLED]
        walked += len(files) + len(folders)
        if walked > MAX_WALKED:
            break
        for name in files:
            if name.lower() not in last:
                continue
            rel = os.path.relpath(os.path.join(here, name), root).replace(os.sep, "/")
            parts = rel.split("/")
            if any(rule.match(rel.lower().split("/")) == OWNED for rule in low) and not any(rule.match(parts) == OWNED for rule in exact):
                out.append(rel)
    return out[:200]


def _plain(path):
    """A path in the one form the index and the disk are compared in: a Mac disk hands accented names back split in two."""
    return unicodedata.normalize("NFC", path)


def _git_dir(root):
    git = os.path.join(root, ".git")
    if os.path.isfile(git):          # a linked worktree or a submodule: the file says where
        with open(git, "rb") as handle:
            where = handle.read(4096).decode("utf-8", errors="surrogateescape").partition("gitdir:")[2].strip()
        git = os.path.join(root, where)
    return git


def _entries(data, width):
    """({path: mode}, True when a sparse checkout leaves some of them off the disk) from the bytes of an index, object ids `width` long.
    ValueError for a form this does not read whole."""
    version, count = int.from_bytes(data[4:8], "big"), int.from_bytes(data[8:12], "big")
    if data[:4] != b"DIRC" or version not in (2, 3, 4) or count > len(data) // 40:
        raise ValueError("not a git index this reads")
    out, sparse, at, last, held = {}, False, 12, b"", 0
    for _number in range(count):
        start = at
        mode = int.from_bytes(data[at + 24:at + 28], "big")
        at += 40 + width
        flags = int.from_bytes(data[at:at + 2], "big")
        at += 2
        if flags & 0x4000:
            if version < 3:
                raise ValueError("not a git index this reads")
            sparse = sparse or bool(int.from_bytes(data[at:at + 2], "big") & 0x4000)
            at += 2
        if version == 4:          # the name is the last one with some bytes cut off its end, and a new end
            byte = data[at]
            at, cut = at + 1, byte & 127
            while byte & 128 and cut <= len(last):          # it only grows: past the last name's length there is nothing to read on
                byte = data[at]
                at, cut = at + 1, ((cut + 1) << 7) + (byte & 127)
            if cut > len(last):
                raise ValueError("not a git index this reads")
            end = data.index(b"\0", at)
            name, at = last[:len(last) - cut] + data[at:end], end + 1
        else:
            end = data.index(b"\0", at)
            name, at = data[at:end], start + ((end - start + 8) & ~7)
        last, held = name, held + len(name)
        if held > MAX_NAME_BYTES:          # a short entry may repeat the whole of a long name before it
            raise ValueError("names too long in all")
        out[_plain(os.fsdecode(name.rstrip(b"/")))] = mode
    while at + 8 <= len(data) - width:          # what follows the entries: a split index keeps most of them in another file
        if data[at:at + 4] == b"link":
            raise ValueError("a split index")
        if data[at:at + 4] == b"sdir":
            sparse = True
        at += 8 + int.from_bytes(data[at + 4:at + 8], "big")
    if at != len(data) - width:
        raise ValueError("not a git index this reads")
    return out, sparse


def _git_index(root):
    """(({path: mode}, sparse) or None when there is no index here that can be read whole). Only the file is read; git is not run."""
    try:
        index = os.path.join(_git_dir(root), "index")
        info = os.stat(index)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_INDEX_BYTES:
            return None
        with open(index, "rb") as handle:
            data = handle.read(MAX_INDEX_BYTES)
    except (OSError, ValueError):
        return None
    for width in (20, 32):          # SHA-1, then SHA-256
        try:
            return _entries(data, width)
        except (ValueError, IndexError):
            continue
    return None


def _way(root, rel):
    """(the links passed on the way to `rel`, the plain path they end at or None when they leave the folder or do not end). git has no path
    through a link: it has the link, and it has the file where it really lies. One change can point any of the links elsewhere."""
    links, done, ahead = [], [], rel.split("/")
    for _hop in range(MAX_LINK_HOPS * 4):
        if not ahead:
            return links, "/".join(done)
        part = ahead.pop(0)
        full = os.path.join(root, *done, part)
        if not os.path.islink(full):
            done.append(part)
            continue
        here = "/".join(done + [part])
        if here in links or len(links) >= MAX_LINK_HOPS:
            return links, None
        links.append(here)
        try:
            target = os.readlink(full)
        except OSError:
            return links, None
        if os.path.isabs(target):
            top = os.path.realpath(root) + os.sep
            if not os.path.normpath(target).startswith(top):
                return links, None
            done, target = [], os.path.normpath(target)[len(top):]
        target = posixpath.normpath(posixpath.join("/".join(done), target.replace(os.sep, "/")))
        if target == ".." or target.startswith(("../", "/")):
            return links, None
        done, ahead = [], ([] if target == "." else target.split("/")) + ahead
    return links, None


def _through_links(root, found):
    """List every link passed on the way to a listed file, and the file where it really lies."""
    for group in (found.files, found.installed):
        for rel in list(group):
            links, real = _way(root, rel)
            if not links:
                continue
            for link in links:
                if link != rel and link not in found.why:
                    found.why[link] = ("a link on the way to", rel)
                    group.append(link)
            if rel not in links:          # a path through a linked folder: git has no such path, so no line can be about it
                group.remove(rel)
            if real and real not in found.why and os.path.isfile(os.path.join(root, *real.split("/"))):
                found.why[real] = (found.why[rel] if rel not in links else ("behind the link", rel))
                group.append(real)


def _submodule_of(root, rel, index):
    """The folder above `rel`, or `rel` itself, that is another repository: git has only that one path for all of it. Else None."""
    parts = rel.split("/")
    for end in range(1, len(parts) + 1):
        part = "/".join(parts[:end])
        if index is not None:
            if index.get(_plain(part)) == 0o160000:
                return part
        elif os.path.lexists(os.path.join(root, part, ".git")):
            return part
    return None


def _as_git_has_it(root, found):
    """What the index says decides, not what is on the disk: a committed file counts wherever it lies, a `.local.` file git does not have
    is made for one machine, and of another repository inside this one git has only the folder's own path."""
    read = _git_index(root)
    index, sparse = read if read is not None else (None, False)
    if read is None:
        found.notes.append("No git index could be read here, so which files are committed is not known: every file found is counted.")
    if sparse:
        found.notes.append("This checkout is sparse: part of the repository is not on the disk, and what is not there was not read.")
    _through_links(root, found)
    for group in (found.files, found.installed):
        for rel in list(group):
            holder = _submodule_of(root, rel, index)
            if holder is not None and holder != rel:
                group.remove(rel)
                if holder not in found.why:
                    found.why[holder] = ("another repository (submodule) that holds", rel)
                    found.files.append(holder)
    kept = [rel for rel in found.installed if index is None or _plain(rel) in index]
    found.installed = [rel for rel in found.installed if rel not in kept]
    found.files += kept
    local = [rel for rel in found.files if ".local." in rel.rsplit("/", 1)[-1]]
    found.local = sorted(rel for rel in local if index is not None and _plain(rel) not in index)
    found.files = sorted(set(found.files) - set(found.local))
    found.installed = sorted(set(found.installed))


def collect(root):
    """The files an agent obeys or runs in `root`, from the grade's own reading and following."""
    from . import grade as _grade
    from . import grade_inputs as _inputs

    with tempfile.TemporaryDirectory(prefix="sunglasses-owners-") as stage:
        staged = _inputs.stage_files(root, stage, want_chain=True)
    found, listed_folders = Found(), {}
    found.broken = staged.chain is False
    edges, entered = staged.chain or (set(), set())
    read = {rel: section for rel, section, _digest in staged.read_files if section in _grade.FILE_SECTIONS}
    names = set(read) | set(staged.followed) | set(entered)
    for rel, reason in staged.not_graded:
        full = os.path.join(root, *rel.split("/"))
        if rel == "." or reason == "folder_unreadable" or os.path.isdir(full):
            if reason in ("list_timed_out", "check_not_finished"):
                found.broken = True
            found.unread.append((rel, "not read: %s" % reason.replace("_", " ")))
        elif os.path.lexists(full):
            names.add(rel)
            found.unread.append((rel, "found, and not read whole (%s): what it names may not be followed" % reason.replace("_", " ")))
    found.unfollowed += list(staged.not_followed)

    starts = {}                                  # {file: what it starts}, from the grade's list of what starts a run
    for row in staged.starters:
        file, kind, runs = row[0], row[2], row[3]
        if kind in STARTS and runs != "named" and STARTS[kind] not in starts.setdefault(file, []):
            starts[file].append(STARTS[kind])

    parents, others = {}, {}
    for source, target, runs in sorted(edges, key=lambda e: (not e[2], str(e[0]), str(e[1]))):
        from_file, to_file = _file_of(source, names), _file_of(target, names)
        if from_file != to_file:
            first = parents.setdefault(to_file, (from_file, runs))
            if from_file != first[0] and runs == first[1]:
                others.setdefault(to_file, set()).add(from_file)

    for rel in sorted(names):
        if rel not in entered and _grade.kind_of(rel, staged.followed) == _grade.CARRIED:
            found.shipped.append(_spelled(root, rel, listed_folders))
            continue
        shown = _spelled(root, rel, listed_folders)
        source, runs = parents.get(rel, (None, False))
        if source is not None and (rel in staged.followed or rel in entered):
            told = staged.told.get(rel)
            words = ("told to read by" if told == _grade.OBEYED or staged.followed.get(rel) == _grade.OBEYED
                     else "run by" if runs and told is None else "named by")
            found.why[shown] = (words, _spelled(root, source, listed_folders))
            found.more[shown] = len(others.get(rel, ()))
        else:
            section = read.get(rel)
            words = ", ".join(starts.get(rel, ())) or {"instructions_skills": "instructions", "mcp_servers": "tool servers"}.get(section, "agent settings")
            found.why[shown] = (words, None)
        (found.installed if any(part in INSTALLED for part in shown.split("/")[:-1]) else found.files).append(shown)
    def add(rel, words, source=None):
        if rel not in found.why:
            found.why[rel] = (words, source)
            found.files.append(rel)

    for rel in list(found.installed):          # what a run takes from a package is decided by the package file and the lock file
        source = found.why.get(rel, (None, None))[1]
        parts = rel.split("/")
        at = next((k for k, part in enumerate(parts) if part in PACKAGE_FILES), None)
        if source is None or at is None:
            continue
        for folder in ("/".join(parts[:at]), ""):
            for name in PACKAGE_FILES[parts[at]]:
                held = posixpath.join(folder, name)
                if _isfile(root, held):
                    add(held, "decides what %s runs" % _grade.display_name(source))
    for rel in _workflows_that_check(root):
        add(rel, "runs this check")
    for rel in _other_capitals(root):
        add(rel, "an agent file's name in other capitals")
    for rel, what in found.unread:          # `.claude` that is a link: what is behind it is not read, and one change can point it elsewhere
        if what == "not read: folder link" and any(Rule(0, pattern.rstrip("/"), []).match(rel.split("/")) is not None for pattern in BORN):
            add(rel, "a link to a folder, not read through")

    _as_git_has_it(root, found)
    found.shipped = sorted(set(found.shipped))

    pages = sorted(rel for rel in names if read.get(rel) == "instructions_skills" or staged.followed.get(rel) == _grade.OBEYED)
    listed = set(found.why)
    found.unfollowed = _said_truly(root, found.unfollowed)
    found.unfollowed += _commands_to_nowhere(root, pages, listed, list(found.unfollowed))
    found.unfollowed += _steps_elsewhere(root, found, pages, list(found.unfollowed))
    return found


def line_for(path):
    """(the CODEOWNERS pattern for `path`, whether it also takes other names), or None when no line can name it. GitHub reads no `[ ]`, so a
    bracketed part is written as `*`."""
    if not path.isprintable() or path.endswith("\\"):          # a backslash at the end would take the blank before the owner
        return None
    pattern = re.sub(r"\*{2,}", "*", re.sub(r"\[[^\]/]*\]|\[|\]", "*", path))
    return "/" + pattern.replace("\\", "\\\\").replace(" ", "\\ "), any(c in pattern for c in "*?")


def report(found, place, rules, skipped, unread, block=True, behind=None, every=False, used=frozenset(), new_place=PLACES[0], linked=()):
    """(the lines printed, {OWNED: [...], WIDE: [...], NONE: [...]}, the places of BORN with no owner, the CODEOWNERS places GitHub would read
    before the one it reads now that have no owner). `block`: print the lines to paste. `every`: all rows, and the places of every agent."""
    from . import grade as _grade
    show = _grade.display_name

    files, why = list(found.files), dict(found.why)
    if place is not None:          # who may change the list of owners is part of the list: unowned, one change takes every other line away unasked
        files = sorted(set(files) | {place})
        why[place] = ("says who approves the others", None)
    if behind is not None and behind not in why:
        files = sorted(files + [behind])
        why[behind] = ("behind the link", place)
    earlier = [p for p in PLACES[:_level(place)] if owner_of(rules, p)[0] == NONE] if place else []
    groups, decided = {OWNED: [], WIDE: [], NONE: []}, {}
    for rel in files:
        how, rule = owner_of(rules, rel)
        groups[how].append(rel)
        decided[rel] = rule

    def cut(text, limit=MAX_SHOWN):
        return text if len(text) <= limit else text[:limit - 3] + "..."

    def plural(number, one, many=None):
        return "%d %s" % (number, one if number == 1 else many or one + "s")

    def some(rows):
        """`rows`, cut to MAX_ROWS on the screen."""
        if every or not block or len(rows) <= MAX_ROWS:
            return rows
        return rows[:MAX_ROWS] + ["  and %d more: sunglasses owners --all" % (len(rows) - MAX_ROWS)]

    width = min(max([len(show(rel)) for rel in files + found.installed] or [0]), MAX_SHOWN)

    def row(rel, with_owner):
        words, source = why[rel]
        text = "  %-*s  %s" % (width, cut(show(rel)), words if source is None else "%s %s" % (words, cut(show(source))))
        if found.more.get(rel):
            text += " and %d more" % found.more[rel]
        if with_owner:
            rule = decided[rel]
            text += "  -> %s (line %d: %s)" % (cut(" ".join(show(o) for o in rule.owners[:MAX_SHOWN])), rule.line, cut(show(rule.pattern[:MAX_SHOWN]), 40))
        elif decided.get(rel) is not None:
            text += "  (line %d of CODEOWNERS takes the owner away)" % decided[rel].line
        return text

    # ---- what is here, and whether it has an owner
    count = len(found.files)
    bare = [rel for rel in groups[NONE] if rel in found.files]
    if not count:
        out = ["No file that tells an AI agent what to do, or is run by one, was found in this repository."]
    else:
        out = ["%s in this repository %s an AI agent what to do, or %s run by it." % (plural(count, "file"), "tells" if count == 1 else "tell",
                                                                                   "is" if count == 1 else "are")]
        if not bare:
            out[0] += " It has an owner." if count == 1 else " Every one of them has an owner."
        elif len(bare) == count:
            out[0] += " It has no owner." if count == 1 else " None of them has an owner."
        else:
            out[0] += " %d of them %s no owner." % (len(bare), "has" if len(bare) == 1 else "have")
        if place in groups[NONE]:
            out[0] += " CODEOWNERS itself has none."
        elif earlier:
            out[0] += " A new CODEOWNERS in an earlier folder would replace theirs, and no line owns that."
    out += found.notes

    whole = [rule for rule in rules if rule.pattern == "*" and rule.owners]
    one_line = whole and not groups[NONE] and not groups[OWNED] and all(decided[rel].pattern == "*" for rel in files)
    if place is None:
        if files:
            out.append("")
            out += some([row(rel, False) for rel in files])
    else:
        for how, head, with_owner in ((NONE, "No owner", False), (WIDE, "Owned only by a wide line (`*`, `*.json`, a folder)", True),
                                      (OWNED, "Owned by their own line", True)):
            if groups[how]:
                out += ["", "%s (%d):" % (head, len(groups[how]))]
                out += some([row(rel, with_owner) for rel in groups[how]])
    if found.installed:
        out += ["", "In installed packages, not in git, so a line there does nothing (%d):" % len(found.installed)]
        out += some([row(rel, False) for rel in found.installed])
    for names, head in ((found.shipped, "Only linked, or shipped in a skill folder: no order this could follow leads to them, so they are not counted"),
                        (found.local, "Not counted: .local. files that git does not have, made for one machine")):
        if names:
            out += ["", "%s (%d):" % (head, len(names))]
            out += some(["  %s" % cut(show(rel)) for rel in names])

    # ---- the CODEOWNERS that is there
    if place is not None:
        out.append("")
        out.append("CODEOWNERS: %s: %s." % (place, unread) if unread else "CODEOWNERS: %s." % place)
        if skipped:
            out.append("  Lines not counted ([ ] in the pattern, or an owner that is not @name, @org/team or an email): %s%s"
                       % (", ".join(str(n) for n in skipped[:12]), " and %d more" % (len(skipped) - 12) if len(skipped) > 12 else ""))
        if not whole:
            out += ["  GitHub reads this file in other capitals too (.GitHub/, codeowners), and such a new one can come before yours.",
                    "  A line with the name spelled out does not cover those spellings."]
    for name in linked:
        out.append("`%s` is a link: GitHub does not read a CODEOWNERS through it." % name)
    if one_line:
        out += ["", "One line for the whole repository (`* %s`) owns all of them. Nothing is missing." % cut(" ".join(show(o) for o in whole[-1].owners[:MAX_SHOWN])),
                "To have someone else asked for agent files, add lines of their own below it."]

    # ---- the lines to add
    own_place = place if place is not None else new_place
    free, taken = unguarded(rules)
    born = [pattern for pattern in BORN if pattern in free or any(pattern in held for held in taken.values())]
    # AGENTS.md is offered to every repository: several agents read it, and it is the commonest new agent file
    offered = [pattern for pattern in BORN if pattern in free and (every or pattern in used or pattern == "AGENTS.md")]
    adding = list(groups[NONE])
    if adding or earlier or place is None and (files or offered and block):          # a new CODEOWNERS in an earlier place replaces this one whole
        adding += [p for p in PLACES[:_level(own_place) + 1] if p not in adding and p not in files and owner_of(rules, p)[0] == NONE]
    held_back = len(free) - len(offered)
    here = []          # the lines for the files that are here
    for rel in adding:
        named = line_for(rel)
        if named is None:
            here.append("# %s: no line can name it" % show(rel))
        else:
            here.append("%s %s%s" % (named[0], PLACEHOLDER, "   # also matches its neighbours" if named[1] else ""))
    ahead = ["%s %s" % (pattern.rstrip("/"), PLACEHOLDER) for pattern in offered]          # `x/` would not own a link named x
    if not block:
        ahead = []          # --check and --strict print the lines for what is here; the places are only counted
    printed = bool(here or ahead)
    if printed:
        if place is None:
            out += ["", "What to do: make the file %s, paste everything between the two lines below," % own_place,
                    "and put a GitHub name (@maria) or a team where it says %s." % PLACEHOLDER,
                    "GitHub then asks that person to look when a pull request changes one of these files.", RULE_LINE]
            if ahead:
                out += ["# new agent files, wherever they appear (keep this part first)"] + ahead
            if here:
                out += ["# the files that are here today"] + here
            out.append(RULE_LINE)
        else:
            out += ["", "What to do: paste the lines below into %s, and put a GitHub name (@maria) or a team where it says %s."
                    % (own_place, PLACEHOLDER)]
            if ahead:
                out += ["", "At the TOP of the file, so that your own lines still win:", RULE_LINE,
                        "# new agent files, wherever they appear (keep this part at the top: lower down it takes files from their owners)"]
                out += ahead + [RULE_LINE]
            if here:
                out += ["", "At the END of the file (the last line that matches wins):", RULE_LINE] + here + [RULE_LINE]
    for number in sorted(taken):
        out.append("Line %d of CODEOWNERS takes the owner away from %d places a new agent file can appear (%s): give that line an owner."
                   % (number, len(taken[number]), cut(", ".join(taken[number][:4]) + (", ..." if len(taken[number]) > 4 else ""), 100)))
    if held_back and block:
        out.append("(%s for agents this repository does not use yet: sunglasses owners --all)" % plural(held_back, "more place is", "more places are"))

    # ---- what a line does and does not do
    if count:
        out += ["", "A line only asks, it does not stop anything: a push straight to the branch asks nobody, and a draft is not asked about.",
                "GitHub's documentation says the branch rule 'Require review from Code Owners' holds a merge until an owner approves (apply it to admins too).",
                "Not checked here: that rule, and whether each owner exists and can write."]
        if printed and block:
            out += ["You work alone? GitHub's documentation says an author cannot approve their own pull request, so these lines are for changes",
                    "that come from other people and from bots. Your own are not held by them."]

    for rows, head in ((found.unfollowed, "Commands and names seen and not followed"), (found.unread, "Files and folders not read whole")):
        if rows:
            out += ["", "%s (%d):" % (head, len(rows))]
            out += some(["  %s: %s" % (cut(show(rel)), cut(show(what), 120)) for rel, what in rows])

    out += ["", "What it does not look for: sunglasses owners --help"]
    if printed and block:
        out.append("Next: paste the lines, then run `sunglasses owners --check`.")
    elif not block and offered:
        out.append("Next: run `sunglasses owners` for the lines to add.")

    # the same files as the first line counts; CODEOWNERS itself is said beside them, as there
    own, wide = (sum(rel in found.files for rel in groups[how]) for how in (OWNED, WIDE))
    if not count:
        last = "No listed file"
    elif bare:
        last = "%d of %s %s no owner" % (len(bare), plural(count, "file"), "has" if len(bare) == 1 else "have")
    else:
        last = "The file has a line that names an owner" if count == 1 else "All %d files have a line that names an owner" % count
    if own or wide:
        last += "; %d owned by their own line, %d only by a wide line" % (own, wide)
    if place in groups[NONE]:
        last += "; CODEOWNERS itself has none"
    elif earlier:
        last += "; a new CODEOWNERS in an earlier folder would replace this one, and no line owns it"
    if behind in groups[NONE] and behind not in found.files:
        last += "; the file CODEOWNERS links to has no owner"
    for names, words in ((found.shipped, "only linked"), (found.installed, "in installed packages"), (found.local, ".local. not counted")):
        if names:
            last += "; %d %s" % (len(names), words)
    last += "; %s not followed" % plural(len(found.unfollowed), "command")
    if found.unread:
        last += "; %s not read whole" % plural(len(found.unread), "file")
    if born:
        last += "; %s for a new agent file with no owner" % plural(len(born), "place")
    out.append(last + ".")
    return out, groups, born, earlier


def _top_above(root):
    """The folder above `root` that holds `.git`, when `root` itself does not."""
    here = os.path.abspath(root)
    if os.path.lexists(os.path.join(here, ".git")):
        return None
    while True:
        up = os.path.dirname(here)
        if up == here:
            return None
        here = up
        if os.path.lexists(os.path.join(here, ".git")):
            return here


def _is_inside(path, folder):
    """Is `path` the folder, or somewhere under it? Asked of the file system, so that other capitals do not hide it."""
    here = os.path.realpath(path)
    while True:
        try:
            if os.path.samefile(here, folder):
                return True
        except OSError:
            pass
        up = os.path.dirname(here)
        if up == here:
            return False
        here = up


def run(args):
    """0: the list was printed. 1: --check or --strict found a listed file with no owner (or a CODEOWNERS that a new one would replace unasked);
    --strict also found a command not followed, a file not read whole, or git's index could not tell what is committed; --places found a place for a new agent file with no owner.
    2: no verdict (not a folder, not the top of the repository, or the list could not be made)."""
    from . import grade as _grade
    from . import grade_inputs as _inputs

    def refuse(message):
        print("sunglasses owners: %s" % message, file=sys.stderr)
        return 2

    root = _inputs.folder_as_named(args.path)
    if not os.path.isdir(root) or os.path.islink(root):
        return refuse("the path is not a plain folder")
    top = _top_above(root)
    if top is not None:
        return refuse("run it at the top of the repository (%s): CODEOWNERS and its paths are read from there" % _grade.display_name(top))
    named = (os.environ.get("TMPDIR"), os.environ.get("TEMP"), os.environ.get("TMP"))          # read first: asking tempfile writes a probe file in the folder it picks
    if any(folder and _is_inside(folder, root) for folder in named) or _is_inside(tempfile.gettempdir(), root):          # the reading's copies go there
        return refuse("the system's temporary folder is inside this folder: set TMPDIR to a folder outside it. This is no verdict")
    try:
        found = collect(root)
        place, rules, skipped, unread = read_codeowners(root)
    except _grade.GradeInputError as exc:
        return refuse(str(exc))
    except OSError as exc:
        return refuse("the folder could not be read (%s)" % exc.__class__.__name__)
    behind = _linked_owners(root, place) if place is not None and unread is None else None
    new_place, linked = _new_place(root)
    every = bool(getattr(args, "all", False) or args.places)
    used = places_used(root, found.files + found.shipped + found.local)
    global _until
    _until = time.monotonic() + MATCH_SECONDS
    try:
        lines, groups, born, earlier = report(found, place, rules, skipped, unread, not (args.check or args.strict), behind,
                                              every, used, new_place, linked)
    except _TooLong:
        return refuse("matching CODEOWNERS (%d lines) against the files and places here did not finish in %d seconds, so who owns the %d files "
                      "found, and which places for a new agent file have no owner, was not worked out: this is no verdict" % (len(rules) + len(skipped), MATCH_SECONDS, len(found.files)))
    finally:
        _until = None
    print("\n".join(lines))
    if found.broken:
        return refuse("the list could not be made whole, so this is no verdict")
    if (args.check or args.strict) and (groups[NONE] or earlier):
        return 1
    if args.strict and (found.unfollowed or found.unread or found.notes):
        return 1
    if args.places and born:
        return 1
    return 0
