"""What a report may print of a command. A command in a settings file, a script or a guide can hold a password, a token or a signed address, and a report is
shared, so no row ever prints the value side of an assignment or of an option, a header's value, or more of a web address than its host. Of a command a row prints,
by allow list: the word that says what runs, up to the first bracket or equals sign; the name of a variable it sets; three dots for the rest.

    program_of(command)   the word shown for a command: its program, after leading assignments, launchers and folder changes
    without_values(text)  a row about a name, with every value in it replaced by three dots

A command is read in shell words: quotes, `$( )`, `${ }`, back quotes and escapes each keep their word in one piece. Where the reading is not certain (an option of a
launcher this file does not know, a word that is built from something else), less is shown, never more.
"""

from __future__ import annotations

import re

MAX_READ = 4000            # characters of a command that are read for its program
MAX_SHOWN = 200
CUT = "\u2026"
NONE = "(no command)"

_ASSIGN = re.compile(r"(?:\$env:|\$|(?<!\w))[^\W\d]\w*(?:\[[^\]\s]{0,60}\])?\+?=", re.I)
_NAME = re.compile(r"(?:\$env:|\$|(?<!\w))[^\W\d]\w*\Z", re.I)
_SUBSCRIPT = re.compile(r"((?<![\w./])[^\W\d]\w{0,200})\[[^\n]{0,200}?\](?=[ \t]{0,20}\+?=)")      # what stands in the brackets of a name that is set
_REDIRECT = re.compile(r"\d{0,3}(?:&>>?|<<<|<<-?|>>|>&|<&|<>|>\||[<>](?!\())")
_PASSED_ON = frozenset(("then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "fi", "done", "esac", "time", "nohup", "builtin", "command", "exec", "env", "sudo", "doas"))
# the options of the launchers: letters that stand alone, letters that take a value. Any other option: the launcher itself is shown.
_LETTERS = {"sudo": ("nEHSbiskKAPvBe", "ugphCrtTUDR"), "doas": ("nsL", "uC"), "env": ("i0v", "uCP"), "exec": ("cl", "a"), "command": ("p", ""), "time": ("pl", "fo")}
_LONG = {"sudo": (("--non-interactive", "--preserve-env", "--set-home", "--login", "--shell", "--stdin", "--background", "--askpass"), ("--user", "--group", "--prompt", "--host", "--chdir")),
         "env": (("--ignore-environment", "--null", "--debug"), ("--unset", "--chdir"))}
_NO_PROGRAM = frozenset(("cd", "pushd", "popd", "[", "[[", "test", "export", "set", "setenv", "declare", "typeset", "local", "readonly", "alias", "unset", "let", "read", "shift", "trap", "for",
                         "select", "function", "return", "break", "continue", "umask", "shopt", "setopt", "true", ":"))


def _closing(text, i, end):
    """The place after the group that opens at text[i] (a quote, a back quote, `$(`, `${`, `(`), read once from left to right; `end` when it never closes."""
    stack = []
    while i < end:
        ch = text[i]
        inside = stack[-1] if stack else ""
        if ch == "\\" and inside != "'":              # inside $'...' an escape counts, inside '...' it does not
            i += 2
            continue
        if stack and ch == inside:
            stack.pop()
            i += 1
            if not stack:
                return i
            continue
        if inside == "'":
            i += 1
            continue
        if ch == "$" and text[i + 1:i + 2] in ("(", "{"):
            stack.append(")" if text[i + 1] == "(" else "}")
            i += 2
            continue
        if ch == "$" and text[i + 1:i + 2] == "'" and inside != '"':
            i += 2
            while i < end and text[i] != "'":
                i += 2 if text[i] == "\\" else 1
            i += 1
            if not stack:
                return i
            continue
        if ch == '"' or ch == "`" or (ch == "'" and inside != '"'):
            stack.append(ch)
        elif ch == "(" and inside != '"':
            stack.append(")")
        i += 1
    return end


def _commands(text):
    """The simple commands of `text`, each a list of its raw words. Comments and the target of each redirection are left out; a here-document ends the reading."""
    end = min(len(text), MAX_READ)
    out, words, i, start, target, here = [], [], 0, -1, False, False

    def close(at):
        nonlocal start, target
        if start >= 0:
            if target:
                target = False
            else:
                words.append(text[start:at])
            start = -1

    while i < end:
        ch = text[i]
        if start < 0:
            redirect = _REDIRECT.match(text, i, end)
            if redirect:
                here = here or redirect.group().lstrip("0123456789") in ("<<", "<<-")
                target, i = True, redirect.end()
                continue
            if ch == "#":
                i = text.find("\n", i, end)
                if i < 0:
                    break
                continue
        if ch in " \t\r":
            close(i)
            i += 1
        elif ch in ";|&\n" or ch == ")" or (ch == "(" and start < 0 and text[i + 1:i + 2] != "("):
            close(i)
            target = False
            if words:
                out.append(words)
                words = []
            if ch == "\n" and here:
                return out
            i += 1
        else:
            start = i if start < 0 else start
            if ch == "\\":
                i += 2
            elif ch in "\"'`(" or (ch in "$<>" and text[i + 1:i + 2] in ("(", "{")) or (ch == "$" and text[i + 1:i + 2] == "'"):
                i = _closing(text, i + (ch in "<>"), end)
            elif ch in "<>":
                close(i)
            else:
                i += 1
    close(end)
    if words:
        out.append(words)
    return out


def _unquoted(word):
    """`word` without one pair of quotes around the whole of it."""
    if len(word) > 1 and word[0] in "\"'" and _closing(word, 0, len(word)) == len(word):
        return word[1:-1] if word[-1] == word[0] else word[1:]
    return word


def _option(launcher, word):
    """How an option of a launcher is read: 0 it stands alone, 1 it takes the next word, -1 not known."""
    if word.startswith("--"):
        alone, takes = _LONG.get(launcher, ((), ()))
        name = word.split("=", 1)[0]
        return 0 if word == "--" or name in alone or (name in takes and "=" in word) else 1 if name in takes else -1
    alone, takes = _LETTERS.get(launcher, ("", ""))
    for k, letter in enumerate(word[1:], 2):
        if letter in takes:
            return 0 if k < len(word) else 1
        if letter not in alone:
            return -1
    return 0


def _label(head):
    """An assignment as a row prints it: the name and the sign. What a bracket holds is not part of the name."""
    text = head.group()
    name, bracket, _ = text.partition("[")
    if bracket:
        return name[:80] + "[" + CUT + "]" + ("+=" if text.endswith("+=") else "=") + CUT
    return text[:80] + CUT


def _shown(word):
    """The program word as a row prints it: without quotes, without what a bracket, a substitution or a default holds, without values."""
    word = without_values(word.replace('"', "").replace("'", ""))
    cut = re.search(r"\[|(?<!\{)\{(?=[^{}\s]{0,200},)|\$\(|`|<\(|\\\s|\s|\$\{[!#]?\w{0,200}[^\w}]", word)
    if cut and not (cut.group().startswith("${") and _KEPT_DEFAULT.match(word, cut.start())):
        word = word[:cut.start()] + CUT
    word = word.strip(")")
    head, sign, _ = word.partition("=")                 # what stands after an equals sign is a value, whatever stands before it
    word = head + sign + CUT if sign and head else word
    return word if len(word) <= MAX_SHOWN else word[:MAX_SHOWN] + CUT


def _first(words, inside):
    """(program, "") of one simple command, or ("", what it is instead)."""
    launcher, i = "", 0
    label = ""
    while i < len(words):
        word = words[i]
        i += 1
        head = _ASSIGN.match(word)
        if head:
            label = label or _label(head)
            if head.end() == len(word) and i < len(words):                           # `NAME= x`: x reads as a value that slipped off its name, not as a program
                return "", label
            continue
        if i < len(words) and words[i][0] == "=" and _NAME.match(word):              # NAME = value: the rest of the command is the value
            return "", label or word[:80] + "=" + CUT
        bare = _unquoted(word)
        if launcher and bare.startswith("-"):
            if launcher == "env" and re.match(r"-S|--split-string", bare):
                rest = bare[2:] if bare.startswith("-S") else bare.partition("=")[2]
                return program_of(" ".join([rest] + [_unquoted(w) for w in words[i:]]), inside + 1), ""
            how = _option(launcher, bare)
            if how < 0:
                return launcher, ""
            i += how
            continue
        opens = re.match(r"\$\((?!\()|`", bare)
        if opens or (bare is not word and re.search(r"\s", bare) and not re.search(r"\\\s", bare)):      # built by a command, or a command line in quotes: its own program
            head = _ASSIGN.match(bare)
            if head:                                                                 # "NAME=a b" in quotes is one word: nothing in it is known to be a program
                return "", label or _label(head)
            return (program_of(bare[opens.end():] if opens else bare, inside + 1) if inside < 3 else CUT), ""
        if bare.startswith("((") or bare.endswith("()"):                             # arithmetic, and the head of a function
            continue
        if bare in _PASSED_ON:
            launcher = bare
            continue
        if bare == "eval":
            return program_of(" ".join(_unquoted(w) for w in words[i:]), inside + 1) if inside < 3 else CUT, ""
        if bare in _NO_PROGRAM:
            given = next((_ASSIGN.match(w) for w in words[i:] if _ASSIGN.match(w)), None) if bare not in ("[", "[[", "test", "for") else None
            return "", label or (_label(given) if given else bare)
        if bare.startswith("-") or not bare:
            return "", label or CUT
        return _shown(word) or CUT, ""
    return "", label or launcher


def program_of(command, inside=0):
    """The program a command runs, or the names it only assigns ("TOKEN=..."), or "(no command)". Never a value."""
    if inside > 3:
        return CUT
    named, condition = "", False
    for words in _commands(command):
        if condition:                                            # the rest of a [[ a && b ]]
            condition = "]]" not in words
            continue
        if words[0] == "case":
            return named or "case"
        program, label = _first(words, inside)
        if program and program != NONE:
            return program
        named = named or label
        condition = "[[" in words and "]]" not in words
    return named or NONE


_VALUE = r"""(?:"(?:[^"\\]|\\.)*(?:"|\Z)|'[^']*(?:'|\Z)|\\.|[^\s"';|&()\\]+)+"""
_ADDRESS = re.compile(r"\b([a-z][a-z0-9+.-]{0,20}://)(?:[^\s/@\"'<>]*@)?([^\s/?#\"'<>()]*)([^\s\"'<>()]*)", re.I)
_USER_PART = re.compile(r"((?<![\w.-])[\w.+-]{1,64}:)[^\s/@:\"'<>]{1,200}@(?=[\w-])")          # me:secret@host with no scheme before it
_NO_PORT = re.compile(r":(?!\d{1,5}\Z).*", re.S)          # a user and password cut before their at sign is not a host and a port
_SET = re.compile(r"((?:\$env:|(?<![\w./]))[\w-][\w.:-]{0,200}(?:\[[^\]\s]{0,60}\])?\+?=)" + _VALUE, re.I | re.S)
_SET_APART = re.compile(r"((?<![\w./-])(?:\$env:|\$)?[^\W\d]\w{0,200}[ \t]{1,20}\+?=[ \t]{0,20})" + _VALUE, re.I | re.S)
_SECRET_NAME = r"(?:token|key|secret|passw(?:or)?d|passphrase|pwd|pass|auth|authorization|credentials?|cookie|bearer)"
_KEY_OPTION = re.compile(r"((?<!\S)(?:--?[\w-]{0,60}(?:" + _SECRET_NAME[3:-1] + r"|header|user)[\w-]{0,60}|-[puabHP])[ \t]+)" + _VALUE, re.I | re.S)
_SHORT = re.compile(r"((?<!\S)-[pu])(?=[^\s=-])(?=[^\s]{0,200}[^a-z\s])" + _VALUE, re.S)              # -pSecret1, -ume:secret; a word like -print is an option's name
_KEY_AND_COLON = re.compile(r"((?<![\w./-])[\"']?(?:x-[\w-]{1,60}|[\w-]{0,60}" + _SECRET_NAME + r"[\w-]{0,20})[\"']?[ \t]{0,20}:[ \t]{0,20}|\b(?:bearer|basic)[ \t]+)(?!//)"
                       + r"(?:(?:bearer|basic|token)[ \t]+)?" + _VALUE, re.I | re.S)
_DEFAULT = re.compile(r"(\$\{\w{1,200}):?[-=+?](?:[^{}]|\$\{[^{}]{0,200}\}){0,400}\}")
_KEPT_DEFAULT = re.compile(r"\$\{\w{1,200}:?[-=+?](?:[./~][\w./~-]{0,200}|\$\w{1,200}[\w./~-]{0,200}|\$\{\w{1,200}\}[\w./~-]{0,200})?\}")       # a default that is a folder is no value


def without_values(text):
    """`text` with the value of each assignment, option and header, and all of a web address but its host, replaced by three dots."""
    text = _SUBSCRIPT.sub(lambda m: m.group(1) + "[" + CUT + "]", text)
    text = _ADDRESS.sub(lambda m: m.group(1) + _NO_PORT.sub(":" + CUT, m.group(2)) + ("/" + CUT if len(m.group(3)) > 1 else m.group(3)), text)
    text = _USER_PART.sub(lambda m: m.group(1) + CUT + "@", text)
    text = _DEFAULT.sub(lambda m: m.group() if _KEPT_DEFAULT.match(m.group()) else m.group(1) + ":" + CUT + "}", text)
    for pattern in (_KEY_AND_COLON, _KEY_OPTION, _SHORT, _SET_APART, _SET):
        text = pattern.sub(lambda m: m.group(1) + CUT, text)
    return text
