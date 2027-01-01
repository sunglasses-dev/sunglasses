"""What a row about a command prints of it. A report is shared, and a command can hold a password, a token or a signed address in any of its words, so a row
prints only what is known to be a name, and counts the rest: "make, 1 name not shown (target not read in the Makefile)". Known to be a name:

    a file or folder of the folder that was graded
    the program (or the package a runner fetches), at the place of a command where the program stands, and the name of a variable that is set there
    a package script or a make target that a package.json or a Makefile of the folder holds
    a file that is not there, when its last name is plain, short, and ends as a script or a page does (`_ENDINGS`, a closed list): that last name, behind
    the folders that are there; three dots stand for the others

The words around a name come from closed lists as well: the runners below, and the reasons a row ends with. A row that this file does not know shows nothing but
its count. It is the last step of the list and the follow: what is followed, the checks and the letter do not depend on it."""

from __future__ import annotations

import posixpath
import re

CUT = "\u2026"
MAX_NAME = 64

_RUNNERS = frozenset(("make", "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "node", "deno", "tsx", "ts-node", "python", "python3", "uv", "uvx", "pip", "pip3", "pipx", "poetry", "rye", "hatch",
                      "bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "ruby", "perl", "php", "source", ".", "eval", "include", "find"))
# programs whose own name is written with a capital or opens with a digit, asked in small letters
_ALSO_PROGRAMS = frozenset(("powershell.exe", "pwsh.exe", "cmd", "cmd.exe", "msbuild", "msbuild.exe", "dotnet", "dotnet.exe", "xvfb", "xvfb-run", "7z", "7za", "7z.exe", "rscript"))
_VERSIONED = re.compile(r"(?:python|node|ruby|php|perl)\d{1,2}(?:\.\d{1,3}){0,2}\Z")
_VERBS = frozenset(("run", "run-script", "exec", "dlx", "x", "install", "tool", "-m", "-c"))
_TAKE_A_TARGET = frozenset(("make",))
_TAKE_A_SCRIPT = frozenset(("npm", "pnpm", "yarn", "bun", "npx", "bunx", "pnpx"))

# an absent file is named by its last name only when that name ends as one of these; the list is short on purpose, the ending is the lock
_ENDINGS = ("sh", "bash", "zsh", "fish", "ps1", "bat", "cmd", "py", "js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "rb", "pl", "php", "lua", "md", "mdc", "mdx", "rst", "txt")
_ABSENT = re.compile(r"[A-Za-z0-9._-]{1,%d}\.(?:%s)\Z" % (MAX_NAME, "|".join(_ENDINGS)))
_STARS = re.compile(r"\*{1,2}(?:\.(?:test|spec|d|min|config|stories))?(?:\.(?:%s|json|jsonc|ya?ml|toml))?\Z" % "|".join(_ENDINGS))

# a program or a package at its own place: small letters, as such names are written, and not a row of digits, as a key is
_PROGRAM = re.compile(r"(?:@[a-z0-9][a-z0-9._-]{0,40}/)?[a-z_][a-z0-9_]{0,40}(?:[.+-][a-z0-9_]{1,30}){0,6}(?:@(?:latest|next|beta|canary|[~^]?\d{1,4}(?:\.\d{1,6}){0,3}))?\Z")
_IS_SET = re.compile(r"(?:\$env:)?[A-Za-z_]\w{0,40}(?:\[\u2026\])?\+?=\u2026\Z")
_RULE = re.compile(r"^([^\s:#=][^:#=\n]{0,800})::?(?!=)", re.M)          # the names before the colon of a rule of a Makefile
_FOR_A_PROGRAM = ("(no command)", "(first target)", "(on install)")

# whole rows that name nothing of a command
_SENTENCES = re.compile(r"(?:more than \d+ (?:command lines|commands of scripts and targets|things that start a run|files that could not be opened)[^\"'$`]{0,120}"
                        r"|more command lines in rule and instruction files than the grade lists \(\d+\); the rest are not listed"
                        r"|a command line longer than \d+ characters is not read \(line \d+(?: and \d+ more)?\)"
                        r"|find leaves out something this reader cannot name: only its top folder is read"
                        r"|builds an image: what its steps do inside the image is not judged"
                        r"|a task that runs when the folder opens \(the file could not be read as a task file\)|a task file the grade could not read"
                        r"|(?:just|task|pre-commit|mise|direnv|docker compose) \(its steps stand in "
                        r"(?:a justfile|a Taskfile|a \.pre-commit-config\.yaml|a mise\.toml|an \.envrc|a compose file); they are not followed from this command\))\Z")

_PACKAGE_REASONS = (r"an installed tool, not followed|fetched at start: a package, not a file of the folder", r"no script of this name in package\.json: a command of [a-z]{2,5} itself or an installed tool")
_REASONS = (r"no such file in the folder(?: it changes into)?", r"a picture on a page only a list leads to; not read", r"more than \d+ steps from an agent file", r"past the limit of \d+ followed files", r"run by a command line past the limit of command lines", r"after a folder change the grade cannot place",
            r"in a folder the grade cannot place", r"in a package chosen by workspace name, not followed", r"a package\.json of another folder has a script of this name; not followed there",
            r"no file given", r"outside the folder", r"target not read in the Makefile", r"not read in the file named with -f",
            r"what -f reads is given to it when the command runs, and is not read", r"the folder it changes into is not here", r"no such script in package\.json",
            r"a prerequisite named by a variable", r"a prerequisite made by a pattern rule", r"a default goal named by a variable", r"the prerequisites past the \d+th are not read",
            r"a pattern that matches more files than are looked at", r"left out by --exclude", r"the file holds only this name, and it is not in the folder",
            r"the files it finds are handed to a shell or an interpreter in a form this grade does not follow",
            r"this file is a link, and what it names beside the real file is not followed", r"it is, or goes through, a link to a place outside the folder; nothing there is read",
            r"an order speaks of what it holds; not followed", r"a line that begins with a pattern")
_OF_THE_PROGRAM = (r"the (?:words|pieces) past the \d+th of a command are not looked up", r"a command string nested past \d+ levels is not looked up",
                   r"an option in front of the command is not one the grade knows; what it runs is not read")
_REASON = re.compile(r"[ ](\((?:(?P<package>" + "|".join(_PACKAGE_REASONS) + r")|(?P<program>" + "|".join(_OF_THE_PROGRAM) + r")|" + "|".join(_REASONS) + r")\))\Z")
_LEFT_OUT = re.compile(r"[ ]\(in a folder that is left out \(([^()\s]{1,80})\)\)\Z")
_UNDER = re.compile(r"[ ]\(under (.{1,300}): a folder the grade cannot place\)\Z", re.S)
_TOOL_FILE = re.compile(r"(?:just|task|pre-commit|mise|direnv|docker compose) \(reads ([^\n]{1,280}), which the grade does not follow\)\Z")          # the file is one of the folder
MAX_WORDS = 40


_HIDES = re.compile(r"(?<!\d)\d+ names? not shown(?: \(|\Z)")


def hides_a_name(what):
    """Whether a printed row leaves a name out: such rows may read alike and still be about two things."""
    return bool(_HIDES.search(what))


def _some(count):
    return "%d name%s not shown" % (count, "" if count == 1 else "s")


class Words:
    """The names a row may print. `there(rel)` says what stands at a name inside the folder ("file", "folder", "link") or None; `resolver` reads a package.json or a
    Makefile of it; `held` are the script and target names the follow found, as (file, name)."""

    def __init__(self, there, resolver=None, held=()):
        self._there, self._resolver, self._seen = there, resolver, {}
        self._scripts = {name for file, name in held if posixpath.basename(file) == "package.json"}
        self._targets = {name for file, name in held if self._is_a_makefile(file)}
        self._texts, self._rules = {}, {}

    # ---- files

    def _stands(self, rel):
        got = self._seen.get(rel, 0)
        if got == 0:
            got = self._seen[rel] = self._there(rel) if len(rel) < 1000 else None
        return got

    def _path(self, word, rel):
        """`word` as a row prints it when it names a file of the folder, or one that is not there and whose name shows that it is a file; None otherwise."""
        plain = word.replace("\\", "/")
        if not plain or "\x00" in plain or "\n" in plain:
            return None
        parts = plain.split("/")
        inner = [p for i, p in enumerate(parts) if p not in ("", ".") and not (p == ".." and not any(q not in ("", ".", "..") for q in parts[:i]))]
        if not inner:
            return word if set(plain) <= set("./") else None                # `.`, `..`, `/`: signs, no name
        home = posixpath.dirname(rel)
        best = 0
        if ".." not in inner and not plain.startswith("/"):
            for base in dict.fromkeys(("", home)):
                asked = posixpath.normpath(posixpath.join(base, plain))
                if asked.startswith("../"):
                    continue
                if self._stands(asked):
                    return word
                climbs = parts[:next(i for i, p in enumerate(parts) if p not in ("", ".", ".."))]
                have, folder = 0, posixpath.normpath(posixpath.join(base, *climbs)) if climbs else base
                for part in inner[:-1]:
                    folder = posixpath.join("" if folder == "." else folder, part)
                    if folder.startswith("../") or self._stands(folder) not in ("folder", "link"):
                        break
                    have += 1
                best = max(best, have)
        last = inner[-1]
        if not (_ABSENT.match(last) and len(last) <= MAX_NAME or ("*" in last and _STARS.match(last))):
            return None
        between = [CUT] if len(inner) - 1 > best else []
        if between and all(_STARS.match(p) for p in inner[best:-1]):
            between = inner[best:-1]
        lead = "" if between or best else "./" if plain.startswith("./") else ""
        if (plain.startswith(("/", "~", "../")) or parts[0] == "..") and not between and not best:
            between = [CUT]
        return lead + "/".join(inner[:best] + between + [last])

    # ---- scripts and targets

    def _text(self, rel):
        if rel not in self._texts:
            self._texts[rel] = (self._resolver.read(rel) or "") if self._resolver is not None and self._stands(rel) == "file" else ""
        return self._texts[rel]

    def _targets_of(self, rel):
        """The targets a Makefile writes a rule for. Read once for each file, however many rows ask."""
        if rel not in self._rules:
            self._rules[rel] = {name for got in _RULE.finditer(self._text(rel)) for name in got.group(1).split()}
        return self._rules[rel]

    @staticmethod
    def _is_a_makefile(rel):
        return posixpath.basename(rel).lower().endswith(("makefile", ".mk"))

    def _near(self, rel):
        folder, out = posixpath.dirname(rel), []
        while folder:
            out.append(folder)
            folder = posixpath.dirname(folder)
        return out[:12] + [""]

    def _is_held(self, name, rel, target):
        """Whether a Makefile (`target`) or a package.json of the folder holds the name."""
        if name in (self._targets if target else self._scripts):
            return True
        if len(name) > 200 or self._resolver is None:
            return False
        if target:
            files = [rel] + [posixpath.join(folder, leaf) for folder in self._near(rel) for leaf in ("Makefile", "makefile", "GNUmakefile")]
            return any(name in self._targets_of(f) for f in files if self._is_a_makefile(f))
        elsewhere = getattr(self._resolver, "script_elsewhere", None)
        return bool(elsewhere and elsewhere(name))

    # ---- one body

    def _body(self, body, rel, program=False, package=False):
        """(the words shown, how many are not) for what a row says before its reason. `program`: the word at the place of the program; `package`: a fetched one."""
        body = body.strip()
        bare = body.strip("\"'`")
        whole = self._path(bare, rel)
        if whole is not None and (whole == bare or not re.search(r"\s", bare)):
            return whole, 0
        words = body.split()
        head = []
        while words and len(head) < 3 and (words[0].lower() in _RUNNERS or _VERSIONED.match(words[0].lower()) if not head else words[0] in _VERBS):
            head.append(words.pop(0))
        rest = " ".join(words)
        if not words:
            return " ".join(head), 0
        if rest in _FOR_A_PROGRAM:
            return " ".join(head + [rest]), 0
        if head:
            named = body[len(body) - len(body.split(None, len(head))[len(head)]):].strip("\"'`")
            first = head[0].lower()
            if first in _TAKE_A_TARGET or first in _TAKE_A_SCRIPT and not package:
                if self._is_held(named, rel, first in _TAKE_A_TARGET):
                    return " ".join(head + [named]), 0
                return " ".join(head), 1
            whole = self._path(named, rel)
            if whole is not None and (whole == named or not re.search(r"\s", named)):
                return " ".join(head + [whole]), 0
        if head and (package or head[-1] in ("-c", "-m")) or not head and program:
            if len(words) == 1 and (rest.lower() in _ALSO_PROGRAMS or _PROGRAM.match(rest) and sum(c.isdigit() for c in rest.split("@")[0 if rest[0] != "@" else 1]) < 4 or not package and _IS_SET.match(rest)):
                return " ".join(head + [rest]), 0
        shown, hidden = [], 0
        for word in words[:MAX_WORDS]:
            got = self._path(word.strip("\"'`"), rel)
            if got is None:
                hidden += 1
            else:
                shown.append(got)
        return " ".join(head + shown), hidden + max(0, len(words) - MAX_WORDS)

    def _in_a_file(self, body, rel):
        """`npm run x in web/package.json`: the script is looked up in the file the row names."""
        got = re.match(r"(.{1,250}?) in (\S[^\n]{0,300})\Z", body, re.S)
        if not got or self._stands(got.group(2)) != "file":
            return None
        shown, hidden = self._body(got.group(1), got.group(2))
        return (shown + (", " if shown else "") + _some(hidden) if hidden else shown) + " in " + got.group(2)

    def row(self, rel, what):
        """The row `what` about the file `rel`, as it is printed."""
        rel = rel.split("#", 1)[0]
        tool = _TOOL_FILE.match(what)
        if _SENTENCES.match(what) or tool and self._stands(tool.group(1)) == "file":
            return what
        reason, body, program, package = "", what, False, False
        for pattern in (_REASON, _LEFT_OUT, _UNDER):
            got = pattern.search(what)
            if not got:
                continue
            body = what[:got.start()]
            if pattern is _REASON:
                reason, program, package = " " + got.group(1), bool(got.group("program")), bool(got.group("package"))
            elif pattern is _LEFT_OUT:
                reason = got.group() if any(got.group(1) == p for p in body.split("/")) and self._path(body, rel) == body else " (in a folder that is left out)"
            else:
                reason = " (under a folder the grade cannot place)"
            break
        placed = self._in_a_file(body, rel)
        if placed is not None:
            return placed + reason
        shown, hidden = self._body(body, rel, program, package)
        return (shown + (", " if shown and hidden else "") + (_some(hidden) if hidden else "")) + reason

    def rows(self, rows):
        """The rows [(file, words)] as they are printed, one for each name: two names of one file that are not shown read alike and count as two."""
        return [(rel, self.row(rel, what)) for rel, what in dict.fromkeys((rel, what) for rel, what in rows)]

    def target(self, rel, shown):
        """What a listed thing starts, as it is printed: names with a comma between them, or the program of the command."""
        rel = rel.split("#", 1)[0]
        if _SENTENCES.match(shown) or shown in _FOR_A_PROGRAM or self._path(shown, rel) == shown:
            return shown
        out = []
        for piece in shown.split(", "):
            words, hidden = self._body(piece, rel, program=True)
            out.append((words + " (" + _some(hidden) + ")" if words else _some(hidden)) if hidden else words)
        return ", ".join(out)
