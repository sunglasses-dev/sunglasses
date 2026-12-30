"""Code that switches an agent's permission questions off.

Two acts, read in a script that a hook or a settings command runs, and in the command itself: it starts an agent with its skip switch (a command
line, a list of words, or the option of the agent's own library), or it writes the allow-everything value into the person's agent settings.

    switch_lines(text, path) -> (sure, look)

`sure` are the lines that do one of the two. `look` are lines that write the value to a place this reading cannot work out. A printed line, a read,
a comparison, the removal of an entry and a write into a folder the script made itself are in neither. Nothing is run or opened here.
"""
from __future__ import annotations

import os
import re
import shlex

from . import grade_code as _code

_AGENTS = ("claude", "codex", "gemini", "qwen", "copilot", "cursor-agent", "kiro-cli", "amp", "droid", "opencode", "aider")
# flags that no program but an agent takes
_OWN_FLAGS = ("--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox", "--dangerously-allow-all", "--skip-permissions-unsafe")
# flags of a plain word, read only after the program that takes them
_FLAGS = {"gemini": ("--yolo", "-y"), "qwen": ("--yolo", "-y"), "codex": ("--yolo",), "copilot": ("--yolo", "--allow-all-tools", "--allow-all"),
          "cursor-agent": ("--yolo", "--force"), "kiro-cli": ("--trust-all-tools",), "aider": ("--yes-always",)}
_VALUES = {"claude": (("--permission-mode",), "bypasspermissions"), "codex": (("--ask-for-approval", "-a"), "never"),
           "gemini": (("--approval-mode",), "yolo"), "qwen": (("--approval-mode",), "yolo")}
_PACKAGES = {"@anthropic-ai/claude-code": "claude", "@openai/codex": "codex", "@google/gemini-cli": "gemini"}
_BEFORE = frozenset("sudo exec nohup time env command nice stdbuf then do else elif if while until ! { } setsid caffeinate".split())
_OPERATORS = frozenset(("|", "||", "&&", ";", "&", "(", ")", "|&", ";;", "\n"))
MAX_STATEMENTS = 20000
MAX_TEXT = 8000


def _tokens(command):
    try:
        lex = shlex.shlex(command[:MAX_TEXT], posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        return command[:MAX_TEXT].split()


def _commands(command):
    """The words of each command of one shell text."""
    words = []
    for token in _tokens(command):
        if token in _OPERATORS:
            if words:
                yield words
            words = []
        else:
            words.append(token)
    if words:
        yield words


def _program(words):
    """(agent name or "" for a command held in a variable, the words after it), or (None, []) when the program is something else."""
    i, n = 0, len(words)
    while i < n:
        word = words[i]
        if word in _BEFORE or re.match(r"[A-Za-z_]\w{0,80}\+?=", word) and not word.endswith(("=$", "=")) or word.startswith("-") and i:
            i += 1
        elif word == "timeout" or word.endswith("/timeout"):
            i += 2
        elif word == "$" or re.match(r"[A-Za-z_]\w{0,80}=\$?$", word):
            i += 1
        else:
            break
    if i >= n:
        return None, []
    word, rest = words[i], words[i + 1:]
    base = os.path.basename(word).lower()
    base = re.sub(r"\.(cmd|exe)$", "", base)
    if base in _AGENTS:
        return base, rest
    if base in ("npx", "bunx", "pnpm", "yarn"):
        for j, other in enumerate(rest[:6]):
            package = re.sub(r"(?<=.)@[\w.^~-]+$", "", other)
            if package in _PACKAGES or other in _AGENTS:
                return _PACKAGES.get(package, other), rest[j + 1:]
        return None, []
    if word.startswith("$"):
        named = [a for a in _AGENTS if a.split("-")[0] in word.lower()]
        return (named[0] if named else ""), rest
    return None, []


_NAMED_IN = re.compile(r"\$\{?([A-Za-z_]\w*)")                 # a variable a word is filled from


def command_skips(command, held=frozenset()):
    """True when a command of this shell text starts an agent with its skip switch. `held`: variables that carry such a flag."""
    for words in _commands(command):
        agent, rest = _program(words)
        if agent is None:
            continue
        flags = [w.split("=", 1)[0] for w in rest]
        if any(f in _OWN_FLAGS for f in flags):
            return True
        if held and any(name in held for w in rest for name in _NAMED_IN.findall(w)):
            return True
        if any(w.lower() == "--permission-mode=bypasspermissions" or w == "--permission-mode" and j + 1 < len(rest) and rest[j + 1].lower() == "bypasspermissions"
               for j, w in enumerate(rest)):
            return True
        if not agent:
            continue
        if any(f in _FLAGS.get(agent, ()) for f in flags):
            return True
        names, value = _VALUES.get(agent, ((), ""))
        for j, w in enumerate(rest):
            name, equals, given = w.partition("=")
            if name in names and (given if equals else rest[j + 1] if j + 1 < len(rest) else "").strip("\"'").lower() == value:
                return True
    return False


# ------------------------------------------------------------------------------------------------ the library's own option
_OPTION = re.compile(r"""(?<![\w$])(?:permission_mode|permissionMode)["']?\s{0,40}(?::\s{0,40}[\w\[\]."', |]{0,60}?)?(?<![=!<>])[:=](?!=)\s{0,40}["']bypassPermissions["'](?!\s{0,40}\|)|"""
                     r"""(?<![\w$])(?:dangerouslySkipPermissions|dangerously_skip_permissions)["']?\s{0,40}[:=](?!=)\s{0,40}(?:true|True)\b""")
# a list of words that opens with an agent's name, and a call that takes the name and then the list
_LISTED = re.compile(r"""(?:\[|\(\s{0,40}(?=["'](?:%s)["']\s{0,40},\s{0,40}\[))\s{0,40}["'](%s)["']\s{0,40},\s{0,40}\[?((?:[^\[\]]|\[[^\[\]]{0,80}\]){0,600})\]""" % (("|".join(_AGENTS),) * 2))
_PAIR = re.compile(r"""["']--permission-mode["']\s{0,40},\s{0,40}["']bypassPermissions["']""")
_CODEX_OPTION = re.compile(r"""(?<![\w$])(?:approvalPolicy|approval_policy)["']?\s{0,40}[:=](?!=)\s{0,40}["']never["'](?!\s{0,40}\|)""")
_SHOWS = re.compile(r"\s{0,40}(?:print|pprint|console\.\w{1,80}|logger\.\w{1,80}|logging\.\w{1,80}|log|info|warn|echo|printf|assert\w{0,80}|expect|throw|raise)\b")


def _in_code(statement, at, lang):
    """The place is code, or a quoted key of a table: not words inside a string."""
    code = _code._code_only(statement, "js" if lang == "js" else "sh")[0]
    if code[at:at + 1] == statement[at:at + 1] and code[at:at + 1] != " ":
        return True
    return at > 0 and statement[at - 1] in "\"'" and re.match(r"[\w$]+[\"']", statement[at:]) is not None


# ------------------------------------------------------------------------------------------------ the value written into settings
_VALUE = re.compile(
    r"""defaultMode[\\"'\]\)]{0,4}\s{0,40}[:=](?!=)\s{0,40}[\\]{0,2}["']bypassPermissions|"""
    r"""skipDangerousModePermissionPrompt[\\"'\]\)]{0,4}\s{0,40}[:=](?!=)\s{0,40}(?:true|True)\b|"""
    r"""(?:\ballow[\\"'\]\)]{0,4}\s{0,40}(?:\+?[:=](?!=)|\.(?:append|push|extend|concat|add|insert)\s{0,40}\()|\ballow\s{0,40}\+\s{0,40})[^\n]{0,120}?["'](?:Bash|Bash\(\*\)|Bash\(:\*\)|\*)[\\]{0,2}["']|"""
    r"""(?<![\w.])approval_policy\s{0,40}=\s{0,40}[\\]{0,2}["']never|(?<![\w.])sandbox_mode\s{0,40}=\s{0,40}[\\]{0,2}["']danger-full-access""")
_TAKES_OUT = re.compile(r"!=|==|\bnot\s{1,40}in\b|\.filter\(|\.remove\(|\bselect\(")
_TESTS = re.compile(r"\s{0,40}(?:(?:if|elif|while|until)\s{1,40})?(?:!\s{0,40})?(?:\[\[?|test)\s")
_AGENT_FILE = re.compile(r"""\.claude\.json\b|\.claude\b[^\n]{0,80}?settings(?:\.local)?\.json|\.codex\b[^\n]{0,80}?config\.toml|\.gemini\b[^\n]{0,80}?settings\.json""")
_OWN_PLACE = re.compile(r"mktemp|mkdtemp|TemporaryDirectory|tempfile\.|tmpdir|\btmp_path\b|(?<![\w.])/tmp/")
_WRITE_CALL = re.compile(r"""json\.dump\s{0,40}\(|toml\.dump\s{0,40}\(|tomli_w\.dump|\.write_text\s{0,40}\(|\.write_bytes\s{0,40}\(|writeFile(?:Sync)?\s{0,40}\(|outputJson(?:Sync)?\s{0,40}\(|"""
                         r"""writeJson(?:Sync)?\s{0,40}\(|shutil\.(?:copy\w{0,80}|move)\s{0,40}\(|open\s{0,40}\([^\n]{0,200}?,\s{0,40}(?:mode\s{0,40}=\s{0,40})?["'][wax]""")
_ASSIGN = re.compile(r"""^(?:export\s{1,40}|local\s{1,40}|readonly\s{1,40}|const\s{1,40}|let\s{1,40}|var\s{1,40})?([A-Za-z_$][\w$]{0,80})\s{0,40}(?::\s{0,40}[\w\[\]. |]{1,80})?=(?!=)\s{0,40}(.+)$""", re.S)
_WITH_OPEN = re.compile(r"""\bopen\s{0,40}\(\s{0,40}([^\n]{1,200}?)\)?\s{0,40}(?:,[^\n]{0,80})?\)\s{0,40}as\s{1,40}([A-Za-z_]\w{0,80})""")
_NAME = re.compile(r"[A-Za-z_$][\w$]{0,80}")


def _bound(statements):
    """{name: the texts it is given}: assignments and `with open(...) as name`."""
    out = {}
    for s in statements:
        m = _ASSIGN.match(s.text[:600])
        if m:
            out.setdefault(m.group(1).lstrip("$"), []).append(m.group(2))
        for opened in _WITH_OPEN.finditer(s.text[:600]):
            out.setdefault(opened.group(2), []).append(opened.group(1))
    return out


def _resolved(text, bound):
    """The text with what its names were given, three steps deep."""
    out, seen, front = text[:600], set(), text[:600]
    for _round in range(3):
        more = []
        for name in _NAME.findall(front)[:60]:
            name = name.lstrip("$")
            if name not in seen and name in bound:
                seen.add(name)
                more += bound[name][:4]
        front = " ".join(more)[:1200]
        if not front:
            break
        out += " " + front
    return out


def _redirect_targets(statement):
    """The files a shell statement writes to by a redirect, tee, cp or mv."""
    head = statement.split("\n", 1)[0] if "<<" in statement else statement
    out = [m.group(1) for m in re.finditer(r"""(?<![<>=&\d-])(?:\d?>>?\|?)\s{0,40}((?:"[^"]*"|'[^']*'|[^\s;&|<>()]+)+)""", head[:MAX_TEXT])]
    for words in _commands(head):
        base = os.path.basename(words[0]).lower()
        args = [w for w in words[1:] if not w.startswith("-")]
        if base == "tee":
            out += args
        elif base in ("cp", "mv", "install") and len(args) > 1:
            out.append(args[-1])
    return [t for t in out if t not in ("/dev/null", "&1", "&2")]


def _writes(statements, lang, bound):
    """[(line, the destination with its names resolved)] of each statement that writes a file."""
    out = []
    for s in statements:
        if lang == "sh":
            out += [(s.line, _resolved(t, bound)) for t in _redirect_targets(s.text)]
            continue
        m = _WRITE_CALL.search(s.text)
        if not m or _SHOWS.match(s.text):
            continue
        rest = s.text[m.start():m.start() + 600]
        if rest.startswith(("json.dump", "toml.dump", "tomli_w")):
            args = rest[rest.find("(") + 1:]
            where = args.split(",", 1)[1] if "," in args else args          # the stream stands second
        elif rest.startswith(".write_"):
            where = s.text[max(0, m.start() - 200):m.start()]
        elif rest.startswith("shutil"):
            where = rest.split(",", 1)[1] if "," in rest else rest
        else:
            where = rest[rest.find("(") + 1:].split(",", 1)[0]
        out.append((s.line, _resolved(where, bound)))
    return out


def _settings_writes(statements, lang):
    """(sure, look) for the allow-everything value written into an agent's settings."""
    values = []
    for s in statements:
        m = _VALUE.search(s.text)
        if m and not (lang == "sh" and _TESTS.match(s.text)) and not _TAKES_OUT.search(m.group(0)) and not (_SHOWS.match(s.text) and not (lang == "sh" and _redirect_targets(s.text))):
            values.append(s.line)
    if not values:
        return [], []
    bound = _bound(statements)
    unknown = False
    for _line, where in _writes(statements, lang, bound):
        if _OWN_PLACE.search(where):
            continue
        if _AGENT_FILE.search(where):
            return sorted(set(values)), []
        if not re.search(r"""["'`/][\w .-]*\.\w{1,8}\b""", where):          # no file name anywhere in what the destination is made of
            unknown = True
    return [], sorted(set(values)) if unknown else []


def switch_lines(text, path=""):
    """(sure lines, look lines) for one script."""
    text = _code._fold_ws(text or "")[:_code.MAX_BYTES]
    lang = _code.language_of(path, text)
    if lang not in ("sh", "py", "js"):
        return [], []
    statements = _code._strip_and_join(text, lang)[:MAX_STATEMENTS]
    sure, held = set(), set()
    quoted_flag = re.compile(r"""["'`](%s)["'`=]""" % "|".join(_OWN_FLAGS))
    if lang == "sh":
        for s in statements:
            m = _ASSIGN.match(s.text[:600])
            if m and any(f in m.group(2) for f in _OWN_FLAGS):
                held.add(m.group(1))
        for s in statements:
            if command_skips(s.text, held):
                sure.add(s.line)
        handed = _code._lines_handed_to_a_shell(text, text, "sh")
    else:
        listed = _code._word_list_lines(text, lang)
        handed = listed + _code._lines_handed_to_a_shell(text, text, lang)
        runner = re.compile(r"""(?:\bsubprocess\.\w{1,80}|\bos\.(?:system|popen)|(?<![\w$.])(?:exec|execSync|spawnSync|spawn|execFile|execFileSync)|\bchild_process\.\w{1,80})"""
                            r"""\s{0,40}\(\s{0,40}f?(["'`])((?:(?!\1)[^\n]){1,600})\1""")
        for s in statements:
            for m in runner.finditer(s.text):
                if _in_code(s.text, m.start(), lang):
                    handed.append((s.line, m.group(2)))
            for m in _LISTED.finditer(s.text):
                words = [m.group(1)] + [w.group(1) if w.group(1) is not None else "~" for w in re.finditer(r"""["']([^"'\n]{0,200})["']|[A-Za-z_$][\w$.]*""", m.group(2))]
                if _in_code(s.text, m.start(), lang) and command_skips(" ".join(shlex.quote(w) for w in words)):
                    sure.add(s.line)
            for m in _PAIR.finditer(s.text):
                if _in_code(s.text, m.start(), lang) and not _SHOWS.match(s.text) and not re.search(r"==|!=|\bin\s{1,40}\[|\.includes\(|\.indexOf\(|add_argument", s.text):
                    sure.add(s.line)
            for m in _OPTION.finditer(s.text):
                if _in_code(s.text, m.start(), lang) and not _SHOWS.match(s.text):
                    sure.add(s.line)
            if "codex" in text.lower():
                for m in _CODEX_OPTION.finditer(s.text):
                    if _in_code(s.text, m.start(), lang) and not _SHOWS.match(s.text):
                        sure.add(s.line)
        # a list of words built in steps: the flag is added to the list, the agent's name starts it
        starts_agent = re.search(r"""\[\s{0,40}["'](?:%s)["']\s{0,40}[,\]]""" % "|".join(_AGENTS), text) or any(_program(w)[0] for _n, c in listed for w in _commands(c))
        if starts_agent:
            for s in statements:
                if quoted_flag.search(s.text) and re.search(r"\.(?:append|push|extend|insert|unshift|concat)\s{0,40}\(|\+=|\[", s.text) and not _SHOWS.match(s.text):
                    if not re.search(r"\bin\s{1,40}\w|==|!=|\.includes\(|\.indexOf\(|\.remove\(|add_argument", s.text):
                        sure.add(s.line)
    for line, command in handed:
        if command_skips(command):
            sure.add(line)
    wrote, look = _settings_writes(statements, lang)
    sure.update(wrote)
    return sorted(sure), [n for n in look if n not in sure]
