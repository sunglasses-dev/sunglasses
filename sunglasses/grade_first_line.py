"""Which program the first line of a script starts, and the language that program reads the rest in.

`program(text)` is the one reader of a first line. It walks the words of that line as the system does: the program is the first word, or the word
`env` comes to after its options and its assignments, or the program a runner (`uv run`, `npx`) is given. A folder of the path, the value of an
option and an argument of the program are never taken for it. A program that is looked up below the folder itself may be any file of that name:
it is `local`, and nothing in the script is excused for the language its name says.
"""
import collections
import functools
import posixpath
import re
import shlex

Program = collections.namedtuple("Program", "language name local", defaults=(False,))      # language: sh, py, js, ps, "other" (of another language), None
NONE = Program(None, "")
# a program that is not known: a shell, Python or node word of its path still gives the language the code check reads the file in
_PATH_WORD = re.compile(r"^#!\s*\S*?(?:/env\s+(?:(?:-\S+|\w+=\S*)\s+)*)?(python[0-9.]*|node|deno|bun|bash|sh|zsh|ksh|dash)\b")
_LOOKED_UP_ELSEWHERE = re.compile(r"[ \t'\"](?:PATH=|-\w*[PC]|--path\b|--chdir\b)")          # `env` is told where to look for the program
MAX_LINE = 4096                    # characters of a first line that are read

_KINDS = (("sh", re.compile(r"(?:ba|z|da|k|mk|pdk|a|ya|rba)?sh[\d.\-]*\Z")),
          ("py", re.compile(r"(?:python|pypy|ipython|micropython|graalpy)[\d.]*[tw]?\Z")),
          ("js", re.compile(r"(?:node|nodejs|deno|bun|tsx|ts-node|ts-node-esm|zx|qjs|jiti|esno|vite-node|esr|swc-node|babel-node)[\d.]*\Z")),
          ("ps", re.compile(r"(?:pwsh|powershell)(?:-preview|[\d.])*\Z")),
          ("other", re.compile(r"(?:ruby|jruby|irb|perl|php|lua|luajit|osascript|rscript|swift|tclsh|wish|expect|[gmn]?awk|fish|nu|elixir|escript|groovy|scala|"
                               r"julia|guile|racket|sbcl|raku|crystal|kotlin|kotlinc|runghc|runhaskell|stack|cargo|rust-script|go|gorun|make|sed|jq|tcsh|csh|elvish|xonsh)[\d.]*\Z")))
_SETS = re.compile(r"\A[A-Za-z_]\w*=")
# options of env that take the next word, or the rest of their own
_ENV_TAKES = {"u": True, "C": True, "P": True, "a": True, "L": True, "U": True}
_ENV_TAKES_LONG = ("--unset", "--chdir", "--argv0", "--path")
_STARTERS = {"busybox": (), "toybox": (), "sudo": ("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U"), "doas": ("-u", "-C"), "nohup": (), "nice": ("-n",),
             "time": ("-f", "-o"), "caffeinate": ("-t", "-w"), "stdbuf": ("-i", "-o", "-e"), "exec": ("-a",), "command": (), "arch": (), "setsid": (), "ionice": ("-c", "-n"),
             "timeout": ("-k", "-s")}
# a runner: the words that must follow it, the language of what it starts where no program is named, its options that take a word
_UV = ("--with", "--with-editable", "--with-requirements", "--python", "-p", "--from", "--extra", "--group", "--only-group", "--project", "--directory", "--index",
       "--index-url", "--default-index", "--extra-index-url", "--find-links", "-f", "--env-file", "--cache-dir", "--config-file", "--package", "--exclude-newer",
       "--index-strategy", "--link-mode", "--refresh-package", "--reinstall-package", "--upgrade-package", "-P", "-i", "-w", "--color", "--allow-insecure-host")
_NPM = ("-p", "--package", "-w", "--workspace", "--prefix", "--cache", "--registry", "--userconfig", "--shell", "--node-options")
_RUNNERS = {
    "uv": (("run", "tool run", "x"), "py", _UV), "uvx": ((), "py", _UV), "pipx": (("run",), "py", ("--spec", "--python", "--pip-args", "--index-url", "-i")),
    "poetry": (("run",), "py", ("-C", "--directory", "-P", "--project")), "pipenv": (("run",), "py", ()), "pdm": (("run",), "py", ("-p", "--project")),
    "hatch": (("run",), "py", ("-e", "--env")), "rye": (("run",), "py", ()), "pixi": (("run",), "py", ("-e", "--environment", "--manifest-path")),
    "conda": (("run",), "py", ("-n", "--name", "-p", "--prefix", "--cwd")), "mamba": (("run",), "py", ("-n", "--name", "-p", "--prefix")),
    "npx": ((), "js", _NPM), "bunx": ((), "js", ("-p", "--package")), "pnpx": ((), "js", _NPM), "npm": (("exec", "x"), "js", _NPM),
    "pnpm": (("dlx", "exec"), "js", _NPM + ("-C", "--dir")), "yarn": (("dlx", "exec"), "js", ("-p", "--package", "--cwd")), "bun": (("x",), "js", ("-p", "--package")),
    "mise": (("exec", "x", "run"), None, ("-C", "--cd", "-j")), "asdf": (("exec",), None, ()), "direnv": (("exec",), None, ()), "nix": ((), None, ()),
}
MAX_STEPS = 12                     # a program that starts a program that starts a program


def _base(word):
    name = posixpath.basename(word.rstrip("/")).lower()
    return name[:-4] if name.endswith(".exe") else name


def _kind(name):
    return next((lang for lang, rx in _KINDS if rx.match(name)), None)


def _past_options(words, takes):
    """`words` from the first one that is no option on; an option of `takes` has the next word for its value, and `--` ends them."""
    at = 0
    while at < len(words) and words[at].startswith("-") and words[at] != "-":
        if words[at] == "--":
            return words[at + 1:]
        at += 2 if words[at] in takes else 1
    return words[at:]


def _past_env(words):
    """The words `env` starts: past its options, the word some of them take, and its assignments. `-S` gives the rest as words of their own."""
    at = 0
    while at < len(words):
        word = words[at]
        if word == "--":
            at += 1
        elif word.startswith("--"):
            name, sign, value = word.partition("=")
            if name == "--split-string":
                return _past_env(([value] if sign and value else []) + words[at + 1:])
            at += 2 if name in _ENV_TAKES_LONG and not sign else 1
        elif word.startswith("-"):
            step = 1
            for i, letter in enumerate(word[1:], 1):
                if letter == "S":
                    return _past_env(([word[i + 1:]] if word[i + 1:] else []) + words[at + 1:])
                if letter in _ENV_TAKES:
                    step = 1 if word[i + 1:] else 2
                    break
            at += step
        elif _SETS.match(word):
            at += 1
        else:
            return words[at:]
    return []


def _started(words):
    """The program `words` start, however many starters stand before it."""
    for _ in range(MAX_STEPS):
        if not words:
            return NONE
        name = _base(words[0])
        if name == "env":
            words = _past_env(words[1:])
            continue
        if name in _STARTERS:
            rest = _past_options(words[1:], _STARTERS[name])
            while rest and _SETS.match(rest[0]):
                rest = rest[1:]
            words = rest[1:] if name == "timeout" else rest
            continue
        if name in _RUNNERS:
            verbs, own, takes = _RUNNERS[name]
            rest = _past_options(words[1:], takes)
            if verbs:
                verb = next((v.split() for v in verbs if rest[:len(v.split())] == v.split()), None)
                if verb is None:
                    return Program(_kind(name) or own, name)
                rest = rest[len(verb):]
                module = bool(rest) and ("-m" in rest[:1] or "--module" in rest[:1])
                rest = [] if module else _past_options(rest, takes)
            return _started(rest) if rest else Program(own, name)
        return Program(_kind(name), name)
    return Program("sh", "")                               # more starters than any honest line has: the strictest reading


@functools.lru_cache(maxsize=4096)
def _of_line(line):
    said = re.sub(r"\$\{\w{1,60}\}", "", line[2:]).replace("\r", " ")          # `env -S` writes a value in: it may be empty
    words = [word for word in re.split(r"[ \t]+", said) if word]
    if not words:
        return Program("sh", "")                           # `#!` with nothing behind it: the shell that starts the file reads it itself
    if _base(words[0]) == "env" and any(q in said for q in "\"'\\"):
        try:                                               # `env -S` takes quotes, and `\_` for a space
            words = shlex.split(said.replace("\\_", " "), posix=True)
        except ValueError:
            words = [word.strip("\"'") for word in words]
    words = [word.strip("\"'") for word in words]
    words = [word for word in words if word]
    found = _started(words)
    local = "/" in words[0] and not words[0].startswith("/") or bool(_LOOKED_UP_ELSEWHERE.search(said))
    if found.language is None or found.name in _RUNNERS:          # a runner that is given no program: a shell word of the path stays the stricter reading
        word = _PATH_WORD.match(line)
        by = _kind(word.group(1)) if word else None
        if found.language is None or local or by == "sh":
            return Program(by, found.name, True)
    return found._replace(local=local)


def program(text):
    """The Program the first line of `text` starts, or NONE where the text has no such line."""
    if not text or not text.startswith("#!"):
        return NONE
    return _of_line(text[:MAX_LINE].split("\n", 1)[0])
