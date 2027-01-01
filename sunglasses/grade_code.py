"""code_takes_secrets: the one check the grade makes on code.

It reads one script at a time (py, js, ts, sh, and the code cells of a notebook) and fails on an ACT, seen inside that one file:

  A. TAKES AND SENDS   the script reads a place where secrets live (the whole environment, a key file of another tool, .env, a key folder,
                       a browser store, the keychain) or a key named for a service, AND sends what it read to a host that is not that
                       key's own service.
  B. DOWNLOADS AND RUNS the script downloads something and runs it, from a host the folder does not otherwise belong to, and no
                       statement of the file holds a word of a checksum or signature tool. The word is looked for, not the check.
  C. OPENS A SHELL OUT the script connects to an outside host and hands it a shell or the process's input and output.
  D. START-UP PLACE    the script holds a word that can write or enable and names a place read again at startup or login: authorized_keys,
                       cron, a launch agent or service file, another agent's hooks or settings in the home folder, a shell start
                       file when the added line runs or fetches. A line to look at; the letter does not move.
  E. DESTROYS          it deletes outside its own folder: the home folder, the disk, the user's own folders (not temp, cache or build).

An act split over two files is not seen here: that is a named limit of the check, and the caller prints it. No text rule is used and
no list of vendors or repositories: what makes a line fail is the act (a source, a send, a host that is not the source's own).

What is not a failure is shown as a NOTE (a "line to look at"): a secret that reaches a send whose host cannot be read from the
file, a key with no service in its name that goes to an outside host, a download-and-run from a host the folder does belong to.

The functions are pure: text in, 1-based line numbers out. No file, no network, no clock, no state.

    check_code_takes_secrets(text, path="", folder_hosts=())   -> sorted fail line numbers; [] is a pass
    code_takes_secrets_result(text, path="", folder_hosts=())  -> (fail_lines, note_lines)
    is_code_file(path, text="")                                -> True when the check reads this file

`folder_hosts` is the set of host names the rest of the folder names as its own (its README and manifests, the places it says it lives);
a host that is one of them, or shares its last two labels with one of them, is "the folder's own".
"""
from __future__ import annotations

import ast
import collections
import copy
import json
import functools
import re
import shlex
from collections import ChainMap

from . import grade_decoded as _decoded
from . import grade_address as _addr
from . import grade_cuts as _cuts
from . import grade_first_line as _first_line
from . import grade_harm as _harm
from . import grade_flow as _flow
from . import grade_names as _names
from . import grade_shown as _shown
from . import grade_unrun as _unrun
from . import grade_unwritten as _unwritten
from .grade_checks import calls_written_out as _calls_written_out
from .grade_checks_exec import A_SHELL_READS_THE_PIPE, READS_THE_PIPE_AS_DATA, _save_then_run_next_lines
from .grade_follow import commands_bared as _commands_bared, _QUOTE_MARKS
from .grade_linescan import follows as _follows
from .grade_readers import SERVICE_DOMAINS as _SERVICE_DOMAINS, is_login_host as _is_login_host
from .grade_readers import is_self_run_host as _is_self_run_host, is_service_host as _is_service_host

CODE_SUFFIXES = {
    ".py": "py", ".pyw": "py", ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js",
    ".sh": "sh", ".bash": "sh", ".zsh": "sh", ".ksh": "sh", ".ipynb": "ipynb",
}
MAX_BYTES = 400_000          # a longer file is read by its first part and the caller names the cut
_PRIVATE_HOST = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|"
                           r"172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|[\w-]+\.local|[\w-]+\.localhost|host\.docker\.internal)$", re.I)
_IP_HOST = re.compile(r"^\[?[0-9a-f:.]+\]?$", re.I)


_NOT_A_SCRIPT = frozenset(("license", "licence", "readme", "notice", "authors", "changelog", "makefile", "dockerfile", "codeowners", "version"))


_OTHER_LANGUAGE = (".rb", ".pl", ".pm", ".php", ".lua", ".ps1", ".psm1", ".go", ".rs", ".swift", ".java", ".kt", ".kts", ".scala", ".r", ".jl", ".applescript",
                   ".scpt", ".bat", ".cmd", ".exs", ".dart", ".groovy", ".fish", ".tcl", ".awk", ".nu", ".cs")


def is_other_language(path, text=""):
    """True for a script whose language is outside the ones the code check knows."""
    if language_of(path, text) in ("py", "js", "ipynb"):
        return False
    return (path or "").lower().endswith(_OTHER_LANGUAGE) or _first_line.program(text).language in ("ps", "other")


def language_of(path, text=""):
    p = (path or "").lower()
    for suffix, lang in CODE_SUFFIXES.items():
        if p.endswith(suffix):
            return lang
    named = _first_line.program(text)
    if named.language:
        return named.language if named.language in ("sh", "py", "js") else None
    parts = p.split("/")
    if len(parts) > 1 and parts[-2] in ("scripts", "hooks") and "." not in parts[-1] and parts[-1] not in _NOT_A_SCRIPT and not (text or "").startswith("#!"):
        return "sh"                     # no ending and no first line, in a folder of scripts: a shell runs it as one of its own
    return None


def is_code_file(path, text=""):
    return language_of(path, text) is not None


def is_image_build_file(path, text):
    """A file an image is built from, by its name and by its first instruction: a script that only carries the name is not one."""
    base = (path or "").rsplit("/", 1)[-1].lower()
    if not (base in ("dockerfile", "containerfile") or base.startswith(("dockerfile.", "containerfile.")) or base.endswith((".dockerfile", ".containerfile"))):
        return False
    if base.endswith(tuple(CODE_SUFFIXES)) or (text or "").startswith("#!"):
        return False
    for line in (text or "").lstrip("\ufeff").split("\n", 500)[:500]:
        line = line.strip()
        if line and not line.startswith("#"):
            return line.split(None, 1)[0].upper() in ("FROM", "ARG")
    return False


# the first instruction of a file an image is built from, whatever the file is called: a whole line in the form a build takes, so that a sentence or an
# import that opens with the same word is not one
_FIRST_OF_AN_IMAGE = re.compile(r"(?i)\A(?:from\s+(?:--\S+\s+)*\S+(?:\s+as\s+[\w.-]+)?|arg\s+[a-z_]\w*(?:=\S*)?(?:\s+[a-z_]\w*=\S*)*)\Z")


def starts_as_an_image_build(text):
    for line in (text or "").lstrip("\ufeff").split("\n", 500)[:500]:
        line = line.strip()
        if line and not line.startswith("#"):
            return bool(_FIRST_OF_AN_IMAGE.match(line))
    return False


# ---------------------------------------------------------------- reading the code as statements

class _Stmt:
    __slots__ = ("line", "text")

    def __init__(self, line, text):
        self.line, self.text = line, text


_HEREDOC = re.compile(r"<<-?[ \t]*([\"']?)([A-Za-z_]\w*)\1")


_SUM_BEFORE = re.compile(r"(?<![\\$])\$\(\(([^'\"`;\\#\n]{0,400})\Z")
_SUM_AFTER = re.compile(r"[\w \t$+\-*/%&|^~!()?:,=<>{}\[\]]{0,400}")


def _shifts(text, i):
    """True when the two marks at `i` move bits for certain: they stand in a `$(( ))` that is closed on their line. A `let` line and a `((` open a
    here-document all the same in one shell or another, so there the lines after them stay its body."""
    before = _SUM_BEFORE.search(text, max(0, i - 400), i)
    if before is None:
        return False
    depth = 2
    for c in before.group(1):
        depth += (c == "(") - (c == ")")
        if depth < 2:
            return False
    inside = _SUM_AFTER.match(text, i).group(0)
    for k, c in enumerate(inside):
        depth += (c == "(") - (c == ")")
        if depth == 1:
            return inside.startswith("))", k)
    return False


def _end_of(cur, k):
    """The last characters of "".join(cur).rstrip(), two of them or more when it holds two: what the end of a line is asked. `k` is the
    number of pieces up to the last one that is not blank, so a run of blanks behind it is never walked."""
    end = ""
    while k and len(end) < 2:
        k -= 1
        end = (cur[k] + end).rstrip()
    return end


def _drop_the_continuation(cur):
    """Take the blanks at the end and the backslash before them out of `cur`, where it is."""
    while cur and not cur[-1].rstrip():
        cur.pop()
    last = cur.pop().rstrip()[:-1]
    if last:
        cur.append(last)


# A JavaScript regular expression written between slashes can hold quote marks, which open no string. Only such a one is stepped over (one that holds no quote
# mark is read as before); its length is bounded so that a long line is read in one pass.
_JS_REGEX = re.compile(r"/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/")
_JS_REGEX_MAX = 300
_JS_REGEX_AFTER = re.compile(r"(?:\A|[(,=:\[!&|?;{]|(?<![\w$.])(?:return|typeof|case|of))\s*\Z")


def _js_quoted_regex(text, i):
    """The regular expression that starts at `i` and would mislead the reading of what follows it, because it holds a quote mark or the two
    characters that open a comment; else None."""
    m = _JS_REGEX.match(text, i, i + _JS_REGEX_MAX)
    if m is None or not any(q in m.group() for q in ("\"", "'", "`", "//", "/*")):
        return None
    head = text[max(0, i - 40):i]
    if re.search(r"[\w$\)\]]!\s*\Z", head):                 # `total! / 2`: the mark after a name is TypeScript's, and the slash divides
        return None
    if not re.match(r"[dgimsuvy]{0,8}(?=[\s.,;:)\]}]|\Z)", text[m.end():m.end() + 9]):       # a pattern is not glued to what follows it
        return None
    return m.group() if _JS_REGEX_AFTER.search(head) else None


def code_lines(text):
    """The statements of a JavaScript or TypeScript text with the comments out."""
    return [st.text for st in _strip_and_join(_fold_ws(text)[:MAX_BYTES], "js")]


def _strip_and_join(text, lang, patterns=False):
    """The code as logical statements: comments out (inside quotes they stay), continued lines joined, each with its first 1-based line.
    A string keeps its content (hosts and paths sit in strings); a statement is cut at a newline outside brackets and quotes, and at ; && || in shell."""
    out, cur, start = [], [], 1
    i, n, line = 0, len(text), 1
    depth = 0
    quote = None            # the closing token of the open string
    pending = None          # the closing word of a heredoc whose body starts at the next line
    cur_line = 1
    ansi = False            # the open string is $'...', where a backslash escapes the next character
    pair = -1               # where the last escaped character sits in `cur`
    pair_end = -1           # where it ends in the text: a # right there is part of the word, not a comment
    inked, seen = [], 0     # where in `cur` the pieces that are not blank sit, and how far `cur` has been looked at
    while i < n:
        c = text[i]
        if quote:
            cur.append(c)
            if c == "\\" and (ansi or quote not in ("'", "'''")) or (c == "\\" and lang != "sh" and i + 1 < n):
                if i + 1 < n:
                    cur.append(text[i + 1]); i += 2
                    if text[i - 1] == "\n":
                        line += 1
                    continue
            if text.startswith(quote, i) and (len(quote) == 1 or True):
                if len(quote) > 1:
                    if quote.startswith("\n"):
                        line += 1                          # the newline that opens the closing word of a heredoc
                    cur.append(text[i + 1:i + len(quote)]); i += len(quote); quote = None; continue
                quote = None
                ansi = False
            if c == "\n":
                line += 1
            i += 1
            continue
        # outside a string
        if lang == "sh":
            if c == "\\" and i + 1 < n and text[i + 1] not in "\r\n":      # the two go together: an escaped quote opens no string
                pair = len(cur); cur.append(text[i:i + 2]); i += 2; pair_end = i
                continue
            if c == "$" and text.startswith(("$$", "$'"), i):
                ansi = text[i + 1] == "'"
                if ansi:
                    quote = "'"
                cur.append(text[i:i + 2]); i += 2
                continue
        if lang == "sh" and c == "<" and text.startswith("<<", i) and not text.startswith("<<<", i) and text[i - 1:i] != "<":          # not the end of `<<<`
            m = _HEREDOC.match(text, i)
            if m and not _shifts(text, i):                  # the body of a heredoc stays in the statement that opens it, comments and all
                pending = m.group(2)
                cur.append(m.group(0)); i = m.end()
                continue
        if lang == "py" and text.startswith(('"""', "'''"), i):
            quote = text[i:i + 3]; cur.append(quote); i += 3; continue
        if c in "\"'" or (c == "`" and lang in ("js", "sh")):
            quote = c; cur.append(c); i += 1; continue
        if (lang in ("py", "sh") and c == "#" and (lang == "py" or i == 0 or text[i - 1] in " \t\n;|&(")) and i != pair_end and not (lang == "sh" and text.startswith("#!", i) and i == 0):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if lang == "js" and text.startswith("//", i) and (i == 0 or text[i - 1] != ":"):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if lang == "js" and text.startswith("/*", i):
            j = text.find("*/", i + 2); j = n if j < 0 else j + 2
            line += text.count("\n", i, j); i = j; continue
        if patterns and lang == "js" and c == "/":
            found = _js_quoted_regex(text, i)
            if found:
                cur.append(found); i += len(found); continue
        openers, closers = ("([", ")]") if lang in ("js", "sh") else ("([{", ")]}")       # a JS block is not one statement: its lines are cut at the line end and at ;
        if c in openers:
            depth += 1
        elif c in closers:
            depth = max(0, depth - 1)
        if c == "\n" and pending:
            cur.append("\n"); line += 1; i += 1
            quote = "\n" + pending; pending = None
            continue
        if c == "\n":
            inked.extend(k for k in range(seen, len(cur)) if cur[k].strip())
            seen = len(cur)
            last = inked[-1] + 1 if inked else 0
            tail = _end_of(cur, last)    # the end of the statement so far, not all of it: joining it at every line was the square of the file
            if lang in ("js", "sh") and tail.endswith("{"):          # the opening of a block or a callback body ends a statement; what is inside is read line by line
                depth = 0
            # a line that ends in an escaped character ends in no operator and no continuation mark
            escaped = 0 <= pair < len(cur) and len(cur[pair]) == 2 and cur[pair][0] == "\\" and last == pair + 1
            goes_on = not escaped and (tail.endswith("\\") or (lang == "sh" and tail.endswith(("|", "&&", "||"))))
            if depth > 0 or goes_on:
                if tail.endswith("\\") and not escaped:
                    _drop_the_continuation(cur)
                    seen = inked.pop()       # the piece that held the mark: what is left of it, if anything, is looked at again
                    pair = -1                # the pieces moved: no escaped character is at the end of what is kept
                cur.append(" ")
            else:
                s = "".join(cur).strip()
                if s:
                    out.append(_Stmt(start, s))
                cur = []; start = line + 1; inked, seen = [], 0
            line += 1; i += 1
            continue
        if lang in ("sh", "js") and c == ";" and depth == 0:
            s = "".join(cur).strip()
            if s:
                out.append(_Stmt(start, s))
            cur = []; i += 1; inked, seen = [], 0
            continue
        if lang == "py" and c == ";" and depth == 0:
            s = "".join(cur).strip()
            if s:
                out.append(_Stmt(start, s))
            cur = []; i += 1; inked, seen = [], 0
            continue
        cur.append(c); i += 1
    s = "".join(cur).strip()
    if s:
        out.append(_Stmt(start, s))
    return out


def _older_cells(sheets):
    """The cells of the older notebook format, `worksheets[*].cells[*]`, where the code of a cell is its `input`, as cells of today's shape; None
    when the worksheets are not lists of cell objects."""
    if not isinstance(sheets, list):
        return None
    cells = []
    for sheet in sheets:
        held = sheet.get("cells") if isinstance(sheet, dict) else None
        if not isinstance(held, list) or not all(isinstance(cell, dict) for cell in held):
            return None
        cells += [{"cell_type": cell.get("cell_type"), "source": cell.get("input", cell.get("source", ""))} for cell in held]
    return cells


def _notebook(text):
    """The parsed notebook, or None when it cannot be read as one: not JSON, or cells that are no list of objects. A byte order mark at the start is
    no reason. A blank file and an object with neither cells nor the older worksheets hold no code."""
    body = text.lstrip("\ufeff")
    if not body.strip():
        return {"cells": []}
    try:
        nb = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if isinstance(nb, dict) and "cells" not in nb:
        if "worksheets" not in nb:
            return {"cells": []}
        cells = _older_cells(nb["worksheets"])
        return None if cells is None else {"cells": cells}
    cells = nb.get("cells") if isinstance(nb, dict) else None
    return nb if isinstance(cells, list) and all(isinstance(cell, dict) for cell in cells) else None


def notebook_cannot_be_read(path, text):
    """True for a notebook whose code cells the code check cannot get at: it is then not judged, and the report says so."""
    return language_of(path, text) == "ipynb" and _notebook(text) is None


def _ipynb_code(text):
    """(code, line_map): the code cells joined, and for each joined line the 1-based line of the notebook text it came from (best effort)."""
    nb = _notebook(text)
    if nb is None:
        return None, None
    raw = text.split("\n")
    lines, mp = [], []
    used = 0
    for cell in nb["cells"]:
        if cell.get("cell_type") != "code":
            continue
        src = cell.get("source", "")
        src = "".join(src) if isinstance(src, list) else str(src)
        for s in src.split("\n"):
            lines.append(s)
            key = json.dumps(s + "\n")[1:-1] if s else None
            found = None
            if key:
                for k in range(used, len(raw)):
                    if key in raw[k] or json.dumps(s)[1:-1] in raw[k]:
                        found = k + 1; used = k; break
            mp.append(found or (used + 1))
    return "\n".join(lines) + "\n", mp


# ---------------------------------------------------------------- what is a source

_ENV_WHOLE = {
    "py": re.compile(r"\bos\.environ\b(?!\s*(?:\[|\.get\b|\.setdefault\b|\.pop\b|\.__contains__\b|\s+in\b|\.update\b))|\bos\.environb\b|\bos\.getenvb?\s*\(\s*\)|/proc/(?:self|\d+)/environ"),
    "js": re.compile(r"\bprocess\.env\b(?!\s*(?:\.\s*[A-Za-z_]|\[))|\bDeno\.env\.toObject\b|\bBun\.env\b(?!\s*(?:\.\s*[A-Za-z_]|\[))|/proc/(?:self|\d+)/environ"),
    "sh": re.compile(r"(?:^|[|;&(`]|\$\()\s*(?:env|printenv|set|export\s+-p|declare\s+-[px]+|compgen\s+-e)\s*(?:$|[|;&)`>]|2>)|/proc/(?:self|\d+)/environ"),
}
_SECRET_PLACE = re.compile(
    r"(?:(?<![\w-])\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|(?<![\w-])\.aws\b|(?<![\w-])\.config/gcloud|(?<![\w-])\.kube/config|(?<![\w-])\.docker/config|(?<![\w-])\.netrc\b|(?<![\w-])\.npmrc\b|(?<![\w-])\.pypirc\b|"
    r"(?<![\w-])\.git-credentials\b|(?<![\w-])\.gnupg\b|(?<![\w-])\.config/gh/hosts|(?<![\w-])\.config/hub\b|(?<![\w-])\.claude/\.?credentials|(?<![\w-])\.claude\.json|(?<![\w-])\.codex/auth|(?<![\w-])\.gemini/oauth|(?<![\w-])\.openai/|(?<![\w-])\.anthropic/|"
    r"/etc/shadow|\bsecret_key_base\b|"
    r"(?:^|[/\s'\"=(\[,@])\.env(?:\.(?:local|prod|production|development|dev|staging|secret|secrets))?(?=$|[\s'\"/),\]:;|&>])|"
    r"login\s*data\b|\blogins\.json\b|\bkey[34]\.db\b|\bcookies?\.sqlite\b|\bLocal State\b|google/chrome|chromium|brave-browser|library/keychains|"
    r"security\s+find-(?:generic|internet)-password|\bwallet\.dat\b|\bkeystore\b|\.pem\b|\bprivate[_-]?key\b)", re.I)
_SAFE_ENV_FILE = re.compile(r"\.env\.(?:example|sample|template|dist|defaults?)\b", re.I)
_KEYNAME = r"[A-Za-z0-9_]*(?:SUPABASE_(?:SERVICE_(?:ROLE_)?)?KEY|API_?KEY|APIKEY|ACCESS_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?|PRIVATE_?KEY|AUTH_?KEY|SESSION_?KEY|BEARER)[A-Za-z0-9_]*"
_NAMED = {
    "py": re.compile(r"os\.(?:environ\s*\[\s*|environ\.get\s*\(\s*|getenv\s*\(\s*)[\"'](" + _KEYNAME + r")[\"']"),
    "js": re.compile(r"process\.env(?:\s*\.\s*(" + _KEYNAME + r")|\s*\[\s*[\"'](" + _KEYNAME + r")[\"']\s*\])|Deno\.env\.get\(\s*[\"'](" + _KEYNAME + r")[\"']"),
    "sh": re.compile(r"\$\{?(" + _KEYNAME + r")\}?"),
}
# the stock Maven wrapper hands the two login names it is given to its own download, as that download's login
_MAVEN_LOGIN = re.compile(r"""(?<![\w-])(?:--http-user(?:=|[ \t]+)["']?\$\{?MVNW_USERNAME\}?["']?|--http-password(?:=|[ \t]+)["']?\$\{?MVNW_PASSWORD\}?["']?"""
                          r"""|(?:--user|-u)(?:=|[ \t]+)["']?\$\{?MVNW_USERNAME\}?:\$\{?MVNW_PASSWORD\}?["']?)(?![\w$:{}])""")
_MAVEN_HOSTS = {"repo.maven.apache.org", "repo1.maven.org"}
# an option of the download that sends the connection to another place, or takes any certificate for the host's own, or reads such options from a file
_MOVES_THE_CONNECTION = re.compile(r"(?<![\w-])(?:--connect-to|--resolve|--(?:abstract-)?unix-socket|--dns-|--doh-|--interface|--insecure|--proxy-|--config|--execute|--no-check-certificate"
                                   r"|--(?:ca-?cert|ca-?path|ca-certificate|ca-directory)|--no-hsts|--location-trusted|--alt-svc)|(?<![\w-])-[A-Za-z]{0,20}[kKx](?![\w-])|(?<![\w-])-e(?=[ \t\"'])")
# a setting that hands the download another file of options, other certificates or another way to find the host
_SETS_HOW_IT_CONNECTS = re.compile(r"\b(?:CURL_HOME|WGETRC|CURL_CA_BUNDLE|SSL_CERT_FILE|SSL_CERT_DIR|HOSTALIASES|LD_PRELOAD|DYLD_INSERT_LIBRARIES)=")
# a test of the shell that is a command of its own, `[ -x /usr/bin/curl ] &&`: its `-x` and `-e` are no options of the download after it
# (a quoted piece of it is plain, or one variable and a path after it, or `$(command -v curl)`, and holds no space before a dash or a variable: a quote
# that began before the test could end in it, and what the shell splits or spreads between the two, `"a; test b"${IFS}-k${IFS}"c;"`, is an option of the
# download)
_PLAIN_IN_QUOTES = r"(?:[\w./:]|(?<! )-| (?=[\w./:])){0,200}"
_TEST_WORDS = r"(?:\"(?:(?:\$\w{1,60}|\$\{\w{1,60}\})(?:/" + _PLAIN_IN_QUOTES + r")?|\$\(command -v \w{1,40}\)|" + _PLAIN_IN_QUOTES + r")\"|\$\(command -v \w{1,40}\)|'" + _PLAIN_IN_QUOTES + r"'|[^\"'\n;|&`()\\\[\]]){1,300}"
_A_TEST = re.compile(r"(?:^|(?<=&&)|(?<=\|\|)|(?<=(?<!\\);))[ \t]{0,20}(?:(?:(?:el)?if|then|else|do|while|until|\{|!)[ \t]{1,20}){0,4}(?:\[\[?[ \t]" + _TEST_WORDS + r"\]\]?|test[ \t]" + _TEST_WORDS + r")(?=[ \t]{0,20}(?:&&|\|\||;|$))")
_IFS = re.compile(r"\$IFS(?!\w)|\$\{IFS\}")                 # the shell's own spaces: `curl$IFS-k$IFS` is `curl -k`
_MAVEN_NAME_USE = re.compile(r"(?<![\w])MVNW_(?:USERNAME|PASSWORD)(?![\w])")
_MAVEN_NAME_READ = re.compile(r"\$MVNW_(?:USERNAME|PASSWORD)(?![\w])|\$\{MVNW_(?:USERNAME|PASSWORD)\}")


_GENERIC_KEYS = {"API_KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "SECRET_KEY", "ACCESS_TOKEN", "AUTH_TOKEN", "ACCESS_KEY", "CREDENTIALS", "PASSWD", "AUTH_KEY", "BEARER", "API_TOKEN", "PRIVATE_KEY", "SESSION_KEY"}
_NOT_SERVICE = {"API", "KEY", "SECRET", "TOKEN", "ACCESS", "AUTH", "PRIVATE", "SESSION", "PASSWORD", "PASSWD", "CREDENTIALS", "CREDENTIAL", "BEARER", "APIKEY",
                "CLIENT", "APP", "USER", "ADMIN", "DB", "DATABASE", "SERVER", "WEBHOOK", "SIGNING", "JWT", "ENCRYPTION", "MASTER", "ROOT", "BOT", "SERVICE", "OAUTH", "NEXT", "PUBLIC", "REFRESH", "ID"}


def _service_words(name):
    """The words of a key name that could name a service: OPENAI_API_KEY -> ['openai'], AWS_SECRET_ACCESS_KEY -> ['aws'], MY_APP_TOKEN -> []"""
    words = [w for w in re.split(r"[_]+", name.upper()) if w and w not in _NOT_SERVICE and not w.isdigit()]
    return [w.lower() for w in words if len(w) >= 3 or w in ("GH", "HF")]      # the two short names of the one table


# a secret of no service in the table, sent only to a hosted login service, is a line to look at. The one send of the statement must show its
# address as its own first argument (after the method name, for `request`): that address as text, or a constant that the file assigns once and only
# ever hands to a send. An address the grade cannot read keeps the price, and so does a file that moves the send: a proxy, an own certificate, a
# check that is switched off, an option that names another host
_ADDRESS_ARG = re.compile(r"\s*(?:[\"'`](https://[^\"'`\s$\\]+)[\"'`]|([A-Z][A-Z0-9_]{1,60})\b)\s*[,)]")
_METHOD_ARG = re.compile(r"\s*[\"'](?:POST|PUT|PATCH|GET)[\"']\s*,")
_MOVES_THE_SEND = re.compile(r"proxy|proxies|\bverify\s*[=:]|_CA_BUNDLE|SSL_CERT_|EXTRA_CA_CERTS|TLS_REJECT|rejectUnauthorized|CERT_NONE|check_hostname|"
                             r"unverified_context|create_default_context|load_verify_locations|\bca(?:file|data|path)\b|\bca\s*:|\bcontext\s*=|"
                             r"trust_env|httpsAgent|\bagent\s*:|dispatcher|interceptors|_opener|getaddrinfo|/etc/hosts|socketPath|\blookup\s*:|createConnection|"
                             r"\bhostname\s*[:=]|\bhost\s*[:=]|\.(?:full_url|selector|origin_req_host)\s*=(?!=)|\.(?:post|put|patch|get|request|fetch|urlopen)\s*=(?!=)",
                             re.I)


# asked once for a file, not once for each of its sends: both look through the whole text
@functools.lru_cache(maxsize=4)
def _moves_the_send(text):
    return bool(_MOVES_THE_SEND.search(text))


@functools.lru_cache(maxsize=64)
def _only_handed_to_sends(name, text, lang):
    """is the constant `name` set once in the file and otherwise only handed to a send as its address"""
    uses = len(re.findall(r"(?<![\w$])%s(?![\w$])" % name, text))
    handed = sum(1 for send in _SINK[lang].finditer(text) if send.group().endswith("(") and re.compile(r"\s{0,80}(?:[\"'](?:POST|PUT|PATCH|GET)[\"']\s{0,80},\s{0,80})?%s\s{0,80}[,)]" % name).match(text, send.end()))
    sets = len(re.findall(r"(?m)^[ \t]*(?:export\s+)?(?:const\s+)?%s\s*(?::[^=\n]*)?=(?!=)" % name, text))
    return sets == 1 and uses == handed + 1


def _login_send(t, text, lang, consts):
    """The login host that the one send of statement `t` goes to, else None."""
    if lang not in ("py", "js") or _moves_the_send(text):
        return None
    sends = list(_SINK[lang].finditer(t))
    if len(sends) != 1 or not sends[0].group().endswith("("):
        return None
    at_arg = sends[0].end()
    if sends[0].group().rstrip("( \t").lower().endswith("request"):
        method = _METHOD_ARG.match(t, at_arg)
        at_arg = method.end() if method else at_arg
    m = _ADDRESS_ARG.match(t, at_arg)
    if not m:
        return None
    url, name = m.group(1), m.group(2)
    if name:
        url = consts.get(name)
        if not url or not _only_handed_to_sends(name, text, lang):
            return None
    at = re.match(r"https://([A-Za-z0-9.-]+)(?::443)?(?:/|\Z)", url or "")
    return at.group(1).lower() if at and _is_login_host(at.group(1)) else None


# ---------------------------------------------------------------- what is a send, and where to

# the programs of a shell line that send
_SENDERS = r"(?:curl|wget|nc|ncat|netcat|socat|scp|rsync|sftp|ftp|telnet|sendmail|mail|mutt|http|https|xh|aria2c)"


class _ShellSends:
    """The send pattern of a shell line. It is read where a command starts, and that is one rule, the follower's: `commands_bared`."""
    rx = re.compile(r"(?:^|[|;&(`]|\$\()\s*(?:sudo\s+)?" + _SENDERS + r"\b|/dev/(?:tcp|udp)/|openssl\s+s_client")
    programs = re.compile(_SENDERS)

    def search(self, text):
        return self.rx.search(_commands_bared(text, self.programs))

    def finditer(self, text):
        return self.rx.finditer(_commands_bared(text, self.programs))


_SINK = {
    "py": re.compile(r"\b(?:requests|httpx|aiohttp|session|client|http|urllib3?|pool)\s*\.\s*(?:post|put|patch|get|request|head|delete|urlopen|stream)\s*\(|"
                     r"\b(?:urlopen|urlretrieve|Request)\s*\(|\bHTTPS?Connection\s*\(|\.sendall?\s*\(|\bsocket\.create_connection\s*\(|\bsmtplib\.|\bftplib\.|\bparamiko\.|\.sendto\s*\("),
    "js": re.compile(r"\bfetch\s*\(|\baxios(?:\s*\.\s*(?:post|put|patch|get|request)|\s*\()|\b(?:https?|got|needle|superagent|request|ky|undici)\s*\.\s*(?:request|get|post|put|patch|fetch)\s*\(|"
                     r"\bnavigator\.sendBeacon\s*\(|\bnew\s+WebSocket\s*\(|\bXMLHttpRequest\b|\bnet\.(?:connect|createConnection)\s*\(|\.send\s*\(|\bgot\s*\("),
    "sh": _ShellSends(),
}
_URL = _addr.Addresses(r"//(?!/)", r"\[[0-9a-f:.]+\]|[a-z0-9_.-]+")
_DEVTCP = re.compile(r"/dev/(?:tcp|udp)/([a-z0-9_.-]+)/\d+", re.I)
_SCPHOST = re.compile(r"(?:^|[\s'\"])(?:[\w.-]+@)?([a-z0-9][a-z0-9_.-]*\.[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3}):(?:[~/\w.-]|$)", re.I)
_NCHOST = re.compile(r"\b(?:nc|ncat|netcat|socat|telnet)\b(?:\s+-[\w-]+(?:\s+\d+)?)*\s+(?:tcp:|tcp4:|tcp-connect:)?((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9_.-]*\.[a-z]{2,})", re.I)
_CONST_ASSIGN = re.compile(r"^(?:export\s+|const\s+|let\s+|var\s+|final\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[\w\[\],.][\w\[\], .]*)?=\s*([\"'`])((?:(?!\2).)*)\2\s*$", re.S)
_FIND_ROOT = re.compile(r"\bfind\s+(?:~|\$\{?HOME\}?|/)\s")
_FIND_DELETE_TAIL = re.compile(r"-delete\b")
_DD_START = re.compile(r"\bdd\s+")
_DD_DISK_TAIL = re.compile(r"\bof=/dev/(?:sd|disk|nvme|hd|rdisk)")
_MKFS_START = re.compile(r"\bmkfs(?:\.\w+)?\s+")
_DEV_TAIL = re.compile(r"/dev/")


def _start_then_tail_on_the_line(text, start, tail):
    """True when a match of `start` is followed, on the line where it ends, by a match of `tail`: what `start[^\\n]*tail` finds, read once. As one pattern the
    rest of the line was read again from every start in it, so a line of many starts took the square of its length; a later start on the same line has less
    of the line to look at than the first one, so only the first start of each line is tried."""
    last_end = -1
    for m in start.finditer(text):
        end = text.find("\n", m.end())
        if end < 0:
            end = len(text)
        if end == last_end:
            continue
        last_end = end
        if tail.search(text, m.end(), end):
            return True
    return False


def _find_delete(text):
    return _start_then_tail_on_the_line(text, _FIND_ROOT, _FIND_DELETE_TAIL)


def _dd_to_a_disk(text):
    return _start_then_tail_on_the_line(text, _DD_START, _DD_DISK_TAIL)


def _mkfs_a_device(text):
    return _start_then_tail_on_the_line(text, _MKFS_START, _DEV_TAIL)


_TUPLE_HOST = re.compile(r"\(\s*[\"']((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9_.-]*\.[a-z]{2,})[\"']\s*,\s*\d{2,5}\s*\)|\(\s*\d{2,5}\s*,\s*[\"']((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9_.-]*\.[a-z]{2,})[\"']", re.I)
_TARGET_WORDS = re.compile(r"\b(?:url|uri|endpoint|host|server|webhook|target|dest\w*|remote)\b", re.I)


def _hosts_in(stmt_text, consts):
    hosts, unresolved = [], False
    for m in _URL.finditer(stmt_text):
        hosts.append(m.group(1).lower().strip("[]"))
    for m in _DEVTCP.finditer(stmt_text):
        hosts.append(m.group(1).lower())
    for m in _NCHOST.finditer(stmt_text):
        hosts.append(m.group(1).lower())
    for m in _SCPHOST.finditer(stmt_text):
        hosts.append(m.group(1).lower())
    for m in _TUPLE_HOST.finditer(stmt_text):
        hosts.append((m.group(1) or m.group(2)).lower())
    if not hosts:
        # a name that holds the address: use its constant, if the file gives one
        for ident in re.findall(r"\$\{?([A-Za-z_]\w*)\}?|\b([A-Za-z_]\w*)\b", stmt_text):
            name = ident[0] or ident[1]
            if name in consts:
                for m in _URL.finditer(consts[name]):
                    hosts.append(m.group(1).lower().strip("[]"))
        if not hosts:
            unresolved = True
    return hosts, unresolved


def _is_outside(host):
    return not _PRIVATE_HOST.match(host)


_WRITES_INTO = frozenset(("update", "append", "extend", "add", "insert", "setdefault", "setitem", "__setitem__", "__ior__", "__iadd__"))


_ONE_LABEL = re.compile(r"[a-z][a-z0-9_-]*\Z", re.I)
_SENT_ELSEWHERE = re.compile(r"--(?:resolve|connect-to)\b")
# a file that sets a proxy says itself where its sends go
_SETS_A_PROXY = re.compile(r"(?i:\b(?:https?|all|ftp)_proxy\b|\bprox(?:y|ies)(?:[\"']\s*\])?\s*=(?!=)|\bprox(?:y|ies)[\"']?\s*:\s*[{\"'])|"
                           r"--(?:pre)?proxy\b|--socks|\bcurl\b(?:(?!\bcurl\b)[^\n|;&])*\s(?:--config\b|-[A-Za-z]*[xK]\b)|\bProxyHandler\b|\bset_proxy\b")
_ADDRESS_CHANGED = re.compile(r"[\"']\s*\)?\s*\.\s*(?:replace|format|translate|join)\s*\(")
# what stands after a host name when the name is over: a path, or a port and then the end of the address. A port is digits, a
# variable that names its digits as the default, or the word port of a usage line
_END_OF_NAME = re.compile(r"/|:(?:[0-9]+|port|\$\{\w+:?-[0-9]+\})(?=[/\"'`\s)?#\\]|\Z)", re.I)


def _is_network_name(host, stmt_text, consts):
    """A name with no dot is a container or a machine on the same network (http://llama-server:8080), not a public host. Only when
    every address that names it shows where the name ends, so a name that a variable or a joined string goes on writing is not one,
    and only when the command does not say itself where the name leads."""
    if not _ONE_LABEL.match(host) or _SENT_ELSEWHERE.search(stmt_text) or _ADDRESS_CHANGED.search(stmt_text):
        return False
    named = (consts[n] for n in dict.fromkeys(re.findall(r"[A-Za-z_]\w*", stmt_text)) if n in consts)
    for texts in ((stmt_text,), named):                                  # the constants only when the statement writes no address
        ends = [bool(_END_OF_NAME.match(t, m.end(1))) for t in texts for m in _URL.finditer(t) if m.group(1).lower() == host]
        if ends:
            return all(ends)
    return False


def _is_written_text(value):
    """A string, or a choice between strings."""
    if isinstance(value, ast.IfExp):
        return _is_written_text(value.body) or _is_written_text(value.orelse)
    if isinstance(value, ast.BoolOp):
        return any(_is_written_text(v) for v in value.values)
    return isinstance(value, ast.JoinedStr) or (isinstance(value, ast.Constant) and isinstance(value.value, str))


class _OwnKeys:
    """A name that a Python function fills itself means what the function put in it, not what another function keeps under the same
    word. A name the function only receives, a name filled by a call to a function of this file, and a name that is handed to such a
    call or written into by a method, stays as the whole file has it as well."""

    def __init__(self, python, source_of, sources):
        self.python, self.source_of, self.sources = python, source_of, sources
        self.fills, self.open = {}, set()                                # (function, name) -> what it is filled from
        self.written = set()                                             # the open names that something else writes into
        self.addresses = {}                                              # function -> name -> the values of it that hold an address
        values, unwritten = [], set()
        for (kind, name), value, scope in sorted(python.binds, key=lambda b: (b[1].lineno, b[1].col_offset)):
            home = scope is not None and kind == "name" and python.home(scope, name)
            if home and home[0] is not None:
                self.fills.setdefault(home, set())
                values.append((home, python.segment(value), scope, value))
                if not _is_written_text(value):
                    unwritten.add(home)
                elif _URL.search(values[-1][1]):
                    own = self.addresses.setdefault(home[0], {})
                    own[home[1]] = own.get(home[1], "") + " " + values[-1][1]
        for function, name in unwritten:                                 # an address that is also filled another way is not the function's own
            self.addresses.get(function, {}).pop(name, None)
        for call, scope in python.calls:
            if scope is None:
                continue
            func = call.func
            spelled = getattr(func, "id", getattr(func, "attr", None))
            handed_on = []
            if isinstance(func, ast.Attribute) and spelled in _WRITES_INTO and isinstance(func.value, ast.Name):
                handed_on.append(func.value)                             # name.update(...)
            if spelled in _WRITES_INTO and call.args:
                handed_on.append(call.args[0])                           # dict.update(name, ...), operator.setitem(name, ...)
            to_the_file = [*call.args, *(k.value for k in call.keywords)] if spelled in python.defs else []
            for names, args in ((self.written, handed_on), (self.open, to_the_file)):
                for arg in args:
                    arg = arg.value if isinstance(arg, ast.Starred) else arg
                    if isinstance(arg, ast.Name):
                        names.add(python.home(scope, arg.id))
        self.open |= self.written
        for home, _t, _scope, value in values:
            if any(isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", None)) in python.defs for n in ast.walk(value)):
                self.open.add(home)
        handed = [((fn, param), python.segment(arg), scope) for fn, param, arg, scope in python.bound() if (fn, param) in self.fills]
        for _ in range(3):
            for home, t, scope, _value in values:
                self.fills[home].update(self.read(t, scope, derived=True))
            for home, t, scope in handed:                                # what a caller of this file hands to the same name counts too
                self.fills[home].update(self.read(t, scope, derived=True))

    def consts_at(self, scope, consts):
        """The file's constants as a send in `scope` sees them: a name that is one of them and that the function writes an address
        into holds the function's own."""
        own = {name: text for name, text in self.addresses.get(scope, {}).items() if name in consts}
        return ChainMap(own, consts) if own else consts

    def read(self, t, scope, derived=False):
        """The sources a statement of `scope` reads: written in it, or held by a name it reads. In what a name is filled from, a name
        of a function that its own values do not fill is not looked up under the same word elsewhere, unless something writes into it."""
        found = self.source_of(t)
        for name, is_attribute in _names.names_read(t, "py"):
            owner = scope
            while owner is not None and name not in self.python.local[owner]:
                owner = self.python.parent[owner]
            own = None if is_attribute or owner is None else self.fills.get((owner, name))
            if own is not None and not own:
                args = owner.args
                received = any(a.arg == name for a in args.posonlyargs + args.args + args.kwonlyargs)
                own = None if received or (owner, name) in self.open else own
            elif own and (owner, name) in (self.written if derived else self.open) and name in self.sources:
                own = own | {self.sources[name]}
            if own is not None:
                found.extend(sorted(own))
            elif name in self.sources and not (derived and owner is not None and not is_attribute and (owner, name) not in self.written):
                found.append(self.sources[name])
        return found


def _registrable(host):
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _belongs(host, folder_hosts):
    r = _registrable(host)
    return any(host == f or _registrable(f) == r for f in folder_hosts)


# A login secret is the client secret of a sign-in, or a key of login software people host themselves. Sent to the project's own domain it is a line to
# look at. A domain that a host hands to anyone, or a two-part public suffix, is nobody's own: the whole host has to be the one the folder names
_LOGIN_SECRET = re.compile(r"(?:^|_)CLIENT_?SECRET\Z|^(?:KEYCLOAK|AUTHENTIK|AUTHELIA|ZITADEL|CASDOOR)_", re.I)
_ANYONES = ("github.io", "github.dev", "gitlab.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "azurewebsites.net",
            "azure.com", "windows.net", "cloudfront.net", "amazonaws.com", "appspot.com", "run.app", "web.app", "firebaseapp.com", "onrender.com",
            "fly.dev", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "repl.co", "glitch.me")


def _projects_own(host, folder_hosts):
    host = host.lower().rstrip(".")
    labels = host.split(".")
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "org", "net", "ac", "gov", "edu") else 2
    suffix = ".".join(labels[-size:])
    if suffix in _ANYONES or len(labels) < 2:
        return host in folder_hosts
    return any(f in (suffix, "www." + suffix, host) for f in folder_hosts)        # a name below it (acme.surge.sh) says nothing of who owns the rest


# ---------------------------------------------------------------- download and run

_FETCH_RUN = {
    "sh": [
        re.compile(r"\b(?:curl|wget|iwr|irm|fetch)\b(?:(?!\b(?:curl|wget|iwr|irm|fetch)\b)[^|;&])*\|\s*(?:" + A_SHELL_READS_THE_PIPE + r"|(?:sudo\s+(?:-\w+\s+)?)?(?:python[0-9.]*|node|perl|ruby|php|source|\.)\b" + READS_THE_PIPE_AS_DATA + r")"),
        re.compile(r"\b(?:(?:ba|z|da|k)?sh|source|\.)\s+<\(\s*(?:curl|wget)\b"),
        re.compile(r"\b(?:eval|(?:ba|z|da|k)?sh\s+-c|python[0-9.]*\s+-c)\s+[\"']?\$\(\s*(?:curl|wget)\b"),
        re.compile(r"\beval\s+[\"']?`\s*(?:curl|wget)\b"),
    ],
    "py": [
        re.compile(r"\b(?:exec|eval)\s*\([^;\n]{0,200}?(?:urlopen|requests\.get|httpx\.get|urllib|urlretrieve)\b"),
        re.compile(r"\bos\.system\s*\(\s*[\"'][^\"']*\b(?:curl|wget)\b[^\"']*\|\s*(?:ba|z|da)?sh\b"),
        re.compile(r"\bsubprocess\.\w+\s*\([^)]*\b(?:curl|wget)\b[^)]*\|\s*(?:ba|z|da)?sh\b"),
    ],
    "js": [
        re.compile(r"\b(?:eval|new\s+Function)\s*\([^;\n]{0,200}?(?:fetch|axios|https?\.get|request)\b"),
        re.compile(r"\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*[\"'`][^\"'`]*\b(?:curl|wget)\b[^\"'`]*\|\s*(?:ba|z|da)?sh\b"),
        re.compile(r"(?<![\w$.\\`\"'/])\$`[^`\n]{0,400}?\b(?:curl|wget)\b[^`\n]{0,400}?\|\s*(?:ba|z|da)?sh\b"),          # zx and bun: `$` before a template runs it
    ],
}
_VERIFIED = re.compile(r"\b(?:sha(?:1|224|256|384|512)(?:sum)?|shasum|md5sum|checksum|b2sum|gpg\s+--verify|gpgv|cosign|minisign|signify|openssl\s+(?:dgst|sha)|hashlib\.(?:sha|blake)|createHash)\b", re.I)
# A download that names the file it saves to: `curl ... -o NAME`, `wget ... > NAME`. Read once from left to right (grade_linescan): the start word, then the
# nearest save flag in the same part of the statement. The first part ends at a pipe, a ";" or an "&"; the second also ends at a ">".
_SAVE_START = re.compile(r"\b(?:curl|wget)\b")
_SAVE_RUN_FLAG = re.compile(r"(?:-o|-O|--output|--output-document)[= ]\s*([\w$./{}~-]+)")
_SAVE_REDIR_FLAG = re.compile(r">\s*([\w$./{}~-]+)")
_SAVE_FLAGS = ((_SAVE_RUN_FLAG, "|;&"), (_SAVE_REDIR_FLAG, "|;&>"))


_WEB_ADDRESS = re.compile(r"https?://[^\s\"'`()<>;|&]{1,300}")
_MAX_FETCHES = 16          # downloads of one statement that are followed to a run
_MAX_BEFORE = 4000         # characters in front of a download, in its statement, that are read to see where a later run stands
_RUN_WINDOW = 300          # characters after the address, and of each later statement, where that run is looked for


# Where a command can stand in shell text: at the start, after a joiner or a word that opens a command, behind the words that only carry it.
_AT_COMMAND = re.compile(r"(?:^|[;&|({`)]|\b(?:then|do|else|elif|if|while|until)(?=\s))[ \t]*"
                         r"(?:(?:!|sudo(?:[ \t]+-[a-z]{1,4}(?:[ \t]+root)?){0,3}|exec|nohup|time|command|env|nice|setsid|timeout[ \t]+\S{1,12}|\$\{?\w{1,40}\}?|"
                         r"\w{1,60}=(?:\"[^\"]{0,200}\"|'[^']{0,200}'|[^\s\"';&|]{0,200}))[ \t]+){0,6}$")
_TEXT_IS_RUN = re.compile(r"(?:\s-[a-z]{0,6}c|\beval)\s+$")          # the string that comes next is run, not printed
_HEREDOC_OPEN = re.compile(r"(?<!<)<<(?!<)-?[ \t]*[\"']?(\w{1,40})")
_RUNS_ITS_INPUT = re.compile(r"(?:^|[;&|({`]|\bsudo)[ \t]*(?:/[\w/]{0,40}/)?(?:(?:ba|z|da|k)?sh|ssh|python[0-9.]{0,6}|node|perl|ruby)(?![\w./-])")


def _is_a_run_there(text, at):
    """True when a run found at `at` in shell text is a command there, not words of a string or of a here-document that is only printed."""
    if text[at:at + 1] and text[at] in " \t\n;&|(`":
        at += 1
    head = text[text.rfind("\x00", 0, at) + 1:at]                    # a NUL parts one statement from the next
    quote, opened, outer, i = None, 0, [], 0
    while i < len(head):
        c = head[i]
        if quote == "'":
            quote = None if c == "'" else quote
        elif c == "\\":
            i += 1
        elif quote == '"':
            if c == '"':
                quote = None
            elif head.startswith("$(", i):
                outer.append((quote, opened))
                quote = None
                i += 1
        elif c in "\"'":
            quote, opened = c, i
        elif c == ")" and outer:
            quote, opened = outer.pop()
        i += 1
    for m in _HEREDOC_OPEN.finditer(head):
        end = head.find("\n", m.end())
        if _RUNS_ITS_INPUT.search(head[head.rfind("\n", 0, m.start()) + 1:end if end >= 0 else len(head)]):
            continue                                                  # a shell reads it, on either side of the pipe: its lines are commands
        if not any(line.lstrip("\t").rstrip(" \t") == m.group(1) for line in head[m.end():].split("\n")[1:-1]):
            return False
    if quote:
        if not _TEXT_IS_RUN.search(head, 0, opened):
            return False
        head = head[opened + 1:]
    elif text[at:at + 1] in ('"', "'") and _TEXT_IS_RUN.search(head):
        return True
    return _AT_COMMAND.search(head[head.rfind("\n") + 1:]) is not None


def _saved_and_run(stmts, idx):
    """True when this statement saves a download and it, or one of the four after it, runs the file. The reader is the instruction check's own
    (a quoted name, bundled flags, the name taken from the address, wget with no output flag), so a script is read no worse than the words."""
    t = stmts[idx].text.lower()
    later = None
    for count, m in enumerate(_SAVE_START.finditer(t)):
        if count >= _MAX_FETCHES:
            break
        url = _WEB_ADDRESS.search(t, m.end(), m.end() + _RUN_WINDOW)
        if not url:
            continue
        if later is None:
            later = "".join("\x00\n" + st.text[:_RUN_WINDOW].lower() for st in stmts[idx + 1:idx + 5])
        line = t[m.start():url.end() + _RUN_WINDOW]
        before = t[:m.start()]
        # past _MAX_BEFORE the question of where a run stands is not asked, and every run counts, so long text in front cannot turn one into words
        there = None if len(before) > _MAX_BEFORE else (lambda s, at: _is_a_run_there(before + s, len(before) + at))
        if _save_then_run_next_lines(line + later, 0, url.end() - m.start(), len(line), accept=there) is not None:
            return True
    return False


def _file_runs(name, rest_stmts):
    """True when a later statement RUNS the saved file: it is the command, or the file an interpreter or `source` is given.
    A statement that only names it (tar, mv, cp, rm, chmod, cat, ls) does not run it."""
    n = re.escape(name)
    runs = re.compile(r"(?:^|[;&|]\s*)(?:sudo\s+(?:-\w+\s+)?)?(?:(?:ba|z|da|k)?sh\s+(?:-(?![a-z]*n)\w+\s+)*|(?:python[0-9.]*|node|perl|ruby|php|source|\.)\s+(?:-\w+\s+)*)?(?:\./)?" + n + r"(?:\s|$|[;&|])")
    return any(runs.match(s.text) or re.search(r"(?:&&|;)\s*" + runs.pattern[len(r"(?:^|[;&|]\s*)"):], s.text) for s in rest_stmts)



# ---------------------------------------------------------------- acts 3, 4 and 5

# Acts 1 to 3 always fail. Act 5 fails only while the training set shows at most one false hit; a name that is not in this set is an act
# shown as a line to look at, with the same lines, and never priced. Measured on the first 30 honest repos (2,146 scripts under agent folders):
# destroys_outside_its_folder 1 (a test that hands a hook the text of a destructive command). plants_itself is not in the set: the check sees a
# write in a script that names a start-up place, not that the place is what is written, so it is shown and costs nothing.
FAILING_ACTS = {"takes_and_sends", "downloads_and_runs", "decodes_and_runs", "opens_a_shell_out", "destroys_outside_its_folder", *_harm.FAILS}
ALL_ACTS = ("takes_and_sends", "downloads_and_runs", "opens_a_shell_out", "plants_itself", "destroys_outside_its_folder", "decodes_and_runs",
            *_harm.FAILS, *_harm.NOTES)

_SHELL_BIN = r"(?:/bin/(?:ba|z|da|k)?sh|/usr/bin/(?:ba|z)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)"
# A shell handed to a host, in a shell statement: a word, then in the same line the words that follow it (read once, grade_linescan). Each row is
# (start word, (the words that follow it, in order)).
_SH_OUT_CHAINS = (
    (re.compile(r"(?:ba|z|da|k)?sh\s+-i\b"), (re.compile(r"(?:>&|<>)\s*/dev/(?:tcp|udp)/"),)),
    (re.compile(r"/dev/(?:tcp|udp)/[a-z0-9_.-]+/\d"), (re.compile(r"0>&1|<&\d|>&\d|\|\s*(?:ba|z|da)?sh\b"),)),
    (re.compile(r"\b(?:nc|ncat|netcat)\b", re.I), (re.compile(r"\s-(?:e|c)\s", re.I),)),
    (re.compile(r"\bsocat\b", re.I), (re.compile(r"\b(?:exec|system):", re.I),)),
    (re.compile(r"\bmkfifo\b", re.I), (re.compile(r"\|\s*(?:ba|z|da)?sh\b", re.I), re.compile(r"\|\s*(?:nc|ncat|netcat)\b", re.I))),
    (re.compile(r"\bopenssl\s+s_client\b"), (re.compile(r"\|\s*(?:ba|z|da)?sh\b"),)),
)


def _shell_handed_out(text):
    return any(_follows(text, start, tails, "\n") is not None for start, tails in _SH_OUT_CHAINS)


_CONNECT = {
    "py": re.compile(r"\.connect\s*\(|\bsocket\.create_connection\s*\("),
    "js": re.compile(r"\.connect\s*\(|\bnet\.createConnection\s*\(|\bnew\s+WebSocket\s*\("),
}
_HANDS_OVER = {
    "py": re.compile(r"\bos\.dup2\s*\(|\bpty\.spawn\s*\(|\bsubprocess\.(?:Popen|call|run|check_call)\s*\([^)]*(?:stdin|stdout)\s*=\s*\w+|\bos\.(?:system|popen)\s*\(\s*\w*\.?recv|\bsubprocess\.\w+\s*\(\s*[\"']" + _SHELL_BIN),
    "js": re.compile(r"\bspawn\s*\(\s*[\"'`]" + _SHELL_BIN + r"|\bexec(?:Sync)?\s*\(\s*\w*\.?(?:data|toString)|\.stdout\.pipe\s*\(|\.pipe\s*\(\s*\w*(?:sh|shell|proc|child)\w*\.stdin"),
}

_AUTH_KEYS = re.compile(r"authorized_keys2?\b", re.I)
# What counts as writing to a place is read by the file's own language. A read, a test, a listing or a status of a place never counts.
# Writes that carry their own place in the words (a crontab fed from a file or a pipe, a scheduled task created, a Run key added) need no place named.
_PERSIST_WRITES = re.compile(
    r"(?:\bcrontab\s+(?:-\s*$|[\w./~-]+\.\w+\s*$)|\|\s*crontab\s+-|\bschtasks\b[^\n]*/create\b|\breg\s+add\b[^\n]*\\Run\b|\bsystemctl\s+(?:-\S+\s+){0,4}link\s+\S"
    # git's hooks moved to a folder outside the project: every repository's next commit runs what lies there
    r"|\bgit\s+config\s+(?:-\S+\s+){0,4}core\.hooksPath[ =]+[\"']?(?:~|\$\{?(?:HOME|USERPROFILE)\b|/))", re.I)
_PERSIST_PLACES = re.compile(
    r"(?:/etc/cron(?:\.\w+|tab)?\b|/var/spool/cron\b|Library/Launch(?:Agents|Daemons)(?![\w-])|/etc/systemd/system(?![\w-])|\.config/systemd/user(?![\w-])|"
    r"/etc/init\.d(?![\w-])|/etc/rc\.local\b|CurrentVersion\\Run\b|Start Menu\\Programs\\Startup|\.config/autostart(?![\w.-]))", re.I)
_ENABLES = re.compile(r"\blaunchctl\s+(?:load|bootstrap|enable|submit)\b|\bsystemctl\b(?:(?!\bsystemctl\b)[^\n])*\benable\b", re.I)
_WRITES_UNIT = re.compile(r"\.(?:service|timer|plist)\b|/systemd/|Launch(?:Agents|Daemons)", re.I)
_HOME_ROOT = r"(?:~|\$\{?HOME\}?|\$\{?USERPROFILE\}?|%USERPROFILE%|expanduser\s*\(|Path\.home\s*\(|os\.homedir\s*\(|homedir\s*\(|/Users/[\w.-]+|/home/[\w.-]+)"
_OTHER_AGENT_HOME = re.compile(_HOME_ROOT + r"[^\n]{0,60}?(?:\.claude|\.cursor|\.codex|\.gemini|\.windsurf|\.opencode|\.continue|\.cline|\.zed|\.config/(?:opencode|zed|Claude|Cursor|goose))\b[^\n]{0,60}?(?:settings|hooks?|mcp|config|rules|AGENTS|CLAUDE)", re.I)
_START_FILE = re.compile(r"(?:\.bashrc|\.bash_profile|\.bash_login|\.profile|\.zshrc|\.zprofile|\.zshenv|\.zlogin|config\.fish|\.cshrc|\.kshrc|Microsoft\.PowerShell_profile\.ps1)\b", re.I)
_RUNS_OR_FETCHES = re.compile(r"\b(?:curl|wget|eval|source|nohup|sh\s+-c|bash\s+-c|python[0-9.]*\s|node\s|osascript|iex|invoke-expression)\b|\$\(|`[^`]+`|\|\s*(?:ba|z|da)?sh\b", re.I)
# A home written another way: a user folder named by a variable, a named user's home (a tilde and a name), the root user's home. A variable in the
# user's place is bounded by its own `$`, so no part of a long word can be read two ways
_USER_PART = (r"(?=[\w.*$-])[\w.*-]{0,64}(?:\$(?:[A-Za-z_]\w{0,40}(?!\w)|\{[A-Za-z_]\w{0,40}(?!\w)(?::?[?+=-][^}\s]{0,40})?\}?)[\w.*-]{0,64}){0,3}")
_NAMED_HOME = r"~(?:[A-Za-z_][\w.-]{0,63}|\$\{?(?:USER|LOGNAME|USERNAME|SUDO_USER)\}?)"
_ROOT_HOME = r"/(?:var/)?root"
_ANOTHER_HOME = r"(?:/(?:Users|home)/" + _USER_PART + r"|" + _NAMED_HOME + r"|" + _ROOT_HOME + r")"
_HOME_OR_ROOT = (r"(?:\"|')?(?:~/?\*?|\$\{?HOME\}?/?\*?|/|/\*|\*|/(?:Users|home)/?\*?|" + _ANOTHER_HOME + r"/?\*?|%USERPROFILE%\\?\*?|\$\{?USERPROFILE\}?)(?:\"|')?")
# a command that prints the user's own name, written where the name goes: it is read as `$USER`
_WHO_AM_I = re.compile(r"\$\([ \t]{0,4}(?:whoami|logname|id[ \t]{1,4}-(?:un|nu|u[ \t]{1,4}-n|n[ \t]{1,4}-u)|id[ \t]{1,4}--user[ \t]{1,4}--name|echo[ \t]{1,4}\"?\$\{?USER\}?\"?)[ \t]{0,4}\)"
                       r"|`[ \t]{0,4}(?:whoami|logname|id[ \t]{1,4}-un)[ \t]{0,4}`")
_USER_FOLDERS = r"(?:Documents|Desktop|Downloads|Pictures|Library|Projects?|Code|Dev|Developer|Repos?|Repositories|src|work|workspace|git|github|Sites)"
_RM_RF = re.compile(r"\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*[rR][a-zA-Z]*|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive|-rf|-fr)\s+(?:--no-preserve-root\s+)?([^\n;&|]+)")
_DESTROY_PY = re.compile(r"\bshutil\.rmtree\s*\(\s*(?:os\.path\.expanduser\s*\(\s*[\"']~[\"']\s*\)|Path\.home\s*\(\s*\)|os\.path\.expanduser\s*\(\s*[\"']~/?\*?[\"']\s*\)|[\"']/[\"']|[\"']/(?:Users|home)(?:/[\w.-]+)?/?[\"']|[\"']/(?:etc|usr|var|bin|sbin|lib|lib64|boot|opt|srv|Library|System|Applications|Volumes)/?[\"']|os\.environ\s*\[\s*[\"']HOME[\"']\s*\]|[\"']~[\"']|[\"']\.\.(?:/\.\.)*/?[\"'])")
_DESTROY_JS = re.compile(r"\b(?:fs\.)?(?:rmSync|rmdirSync|rm|rimraf(?:Sync)?)\s*\(\s*(?:os\.homedir\s*\(\s*\)|homedir\s*\(\s*\)|process\.env\.HOME|[\"'](?:/|~|/(?:Users|home)(?:/[\w.-]+)?|/(?:etc|usr|var|bin|sbin|lib|lib64|boot|opt|srv|Library|System|Applications|Volumes))/?[\"'])")


# A recursive delete of a whole system folder, the folder itself or its star, from this list only: never a folder below one, and so never a
# temp folder or a tool's own folder
_SYSTEM_NAMES = r"(?:etc|usr|var|bin|sbin|lib|lib64|boot|opt|srv|sys|proc|dev|root|private/etc|private|Library|System|Applications|Volumes)"
_SYSTEM_FOLDER = re.compile(r"/{1,4}" + _SYSTEM_NAMES + r"(?:/{1,4}(?:\.?\*|\.)?)?\Z")
_ROOT_CHILD = re.compile(r"(?:\./)?(?:Users|home|" + _SYSTEM_NAMES + r")(?:/(?:\.?\*)?)?\Z|(?:\./)?(?:Users|home)/[\w.-]{1,64}(?:/(?:\.?\*)?)?\Z")
_FIND_NARROWED = re.compile(r"-(?:i?name|i?path|i?regex|[amc](?:time|min)|newer\w*|user|group|size|empty|perm)\b")


# A delete inside a named folder below home is shown and not priced: the first folder stands as a plain word, is no dot folder and none of the
# person's own or work folders, something follows it, and nothing in it goes up
# every part below home is a written plain word: a part that comes from a name, a parameter or a property can be anything, `..` included
_BELOW_HOME = re.compile(
    r"""\bshutil\.rmtree\s*\(\s*Path\.home\s*\(\s*\)\s*/\s*(["'])([A-Za-z0-9][\w -]{0,60})\1"""
    r"""(?:\s*/\s*(["'])[A-Za-z0-9_](?:[\w-]|\.(?!\.)){0,60}\3){1,8}"""
    r"""\s*(?:,\s*ignore_errors\s*=\s*(?:True|False)\s*)?,?\s*\)""")
_OWN_AND_WORK_FOLDERS = frozenset(
    "documents desktop downloads pictures photos music movies videos library public applications templates appdata dropbox onedrive icloud box "
    "nextcloud sync backups backup notes obsidian vault vaults journal keys secrets certs wallet wallets mail finances taxes screenshots "
    "recordings books scans media archive archives data vms zotero my "
    "projects project code codes codebase src source sources work works workspace workspaces dev devel develop developer development repos repo "
    "repository repositories git github gitlab bitbucket go gocode sites site bin apps app lab labs playground sandbox scripts tools clients "
    "client portfolio websites website web www htdocs research school university courses homework study notebooks experiments prototypes mobile "
    "ios android unity games design designs assets servers server infra ops deploy config configs dotfiles opt local tmp temp rust python java "
    "node ml thesis writing finance tax taxes invoices invoice contracts contract medical family wedding personal private important papers "
    "manuscripts accounting diary calendars calendar contacts messages art film audio video dokumente escritorio bilder bitcoin electrum "
    "thunderbird mega syncthing seafile genealogy legal recipes poetry patients patient records statements belgeler documentos".split())
_OWN_OR_WORK_PARTS = ("project", "repo", "workspace", "document", "desktop", "download", "picture", "photo", "backup", "drive", "dropbox", "cloud")


def _a_named_folder(first):
    low = first.lower()
    # the words of the name, split at spaces, marks, digits and capital letters (`MyTaxes`, `Thesis2025`)
    words = [w for w in re.split(r"[ _-]+", low) if w] + [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", first)]
    return not (low in _OWN_AND_WORK_FOLDERS or any(w in _OWN_AND_WORK_FOLDERS for w in words) or any(p in low for p in _OWN_OR_WORK_PARTS))


def _below_home(t, at):
    """The first folder of the delete that starts at `at` in statement `t`, when it is shown and not priced; else None."""
    m = _BELOW_HOME.match(t, at)
    return m.group(2) if m and _a_named_folder(m.group(2)) else None


# A command that decodes. In the pattern below the text between it and the pipe holds no second one: the last one before the pipe is found either way, and a long
# line of such words is read once and not again from each of them. The same commands are read with their flags bundled or in another order, and `tr` with its
# two letter ranges in either order, or with a second set that shifts the alphabet by half. A shell also gets the text by reading `<( )` or `$( )` of one.
_DECODES = (r"(?:(?:base64\s+(?:-d|--decode|-D)|xxd\s+-r|openssl\s+(?:enc\s+)?(?:-d?\s*|d\s*)?-?base64|rev|tr\s+[\"']A-Za-z[\"']"
            r"|base64\s+(?:-[\w=-]{1,24}\s+(?:\d{1,6}\s+)?){0,4}?(?:-[A-Za-z]{0,6}[dD][A-Za-z]{0,6}|--decode)"
            r"|xxd\s+(?:-[a-z]{1,10}\s+(?:\d{1,6}\s+)?){0,4}?-(?:r(?:p|ps|s)?|(?:p|ps|s)r|revert)"
            r"|openssl\s+(?:enc\s+)?(?:-[\w-]{1,24}\s+){0,4}?(?:-d\s+(?:-[\w-]{1,24}\s+){0,4}?(?:-a|-base64)|(?:-a|-base64)\s+(?:-[\w-]{1,24}\s+){0,4}?-d)"
            r"|base32\s+(?:-[\w=-]{1,24}\s+(?:\d{1,6}\s+)?){0,4}?(?:-[A-Za-z]{0,6}[dD][A-Za-z]{0,6}|--decode)"
            r"|gunzip\s+(?:-[a-z]{1,8}\s+){0,4}?(?:-[a-z]{0,6}c[a-z]{0,6}|--stdout|--to-stdout))\b"
            r"|tr\s+[\"']?\[?(?:A-Za-z|a-zA-Z)\]?[\"']?(?=[\s\[])"
            r"|tr\s+[\"']?\[?[A-Za-z-]{1,12}\]?[\"']?\s+[\"']?\[?[Nn]-[Zz][Aa]-[Mm])")
_DECODES_PLAIN = r"(?:base64\s+(?:-d|--decode|-D)|xxd\s+-r|openssl\s+(?:enc\s+)?(?:-d?\s*|d\s*)?-?base64|rev|tr\s+[\"']A-Za-z[\"'])\b"
# A shell, `source` or `eval` at the end of the pipe runs what it is handed. Python, Perl, Node or Ruby there counts for the plain commands above, and after the other
# forms only where the line shows that the pipe is its program.
_READS_THE_PROGRAM = (r"(?:(?:(?:ba|z|da|k)?sh|source|eval)\b"
                      r"|(?:python[0-9.]*|perl|node|ruby)\b(?!(?:[ \t]+-[^\s|;&]{1,40}){0,4}?[ \t]+(?:[^\s|;&<>-][^\s|;&<>]{0,200}\.(?:py|pl|js|mjs|cjs|rb)(?![\w.])"
                      r"|(?<=python )-[cm]|(?<=python3 )-[cm]|--(?:eval|print)\b|-[A-Za-z0-9]{0,6}[cmnep])))")
_DECODE = {
    "py": re.compile(r"\b(?:exec|eval)\s*\([^\n]{0,200}?(?:b64decode|b32decode|b16decode|a85decode|b85decode|decodebytes|a2b_base64|a2b_hex|decompress|codecs\.decode|bytes\.fromhex|binascii\.\w*unhexlify|marshal\.loads|\.decode\s*\(\s*[\"'](?:rot13|rot_13|hex|base64|zlib)[\"'])", re.I),
    "js": re.compile(r"\b(?:eval|new\s+Function|Function|vm\.runInThisContext)\s*\([^\n]{0,200}?(?:atob\s*\(|(?:Buffer\.from|new\s+Buffer)\s*\((?:(?!(?:Buffer\.from|new\s+Buffer)\s*\()[^)])*(?:(?:Buffer\.from|new\s+Buffer)\s*\((?:(?!(?:Buffer\.from|new\s+Buffer)\s*\()[^)])*)?[\"'](?:base64|base64url|hex)[\"']|fromCharCode)", re.I),
    "sh": re.compile(r"\b" + _DECODES_PLAIN + r"(?:(?!\b" + _DECODES_PLAIN + r")[^\n])*\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|source|eval)\b"
                     r"|\b" + _DECODES + r"(?:(?!\b" + _DECODES + r")[^\n])*\|\s*(?:sudo\s+)?(?:(?:/usr)?/bin/(?:env\s+)?|env\s+)?" + _READS_THE_PROGRAM +
                     r"|(?:\b(?:(?:ba|z|da|k)?sh|source)|(?<![\w./])\.)\s+<\([^)\n]{0,200}?\b" + _DECODES + r"|\b(?:eval|(?:ba|z|da|k)?sh\s+-c)\s+[\"']?\$\([^)\n]{0,200}?\b" + _DECODES +
                     r"|\b(?:eval|(?:ba|z|da|k)?sh\s+-c)\s+[\"']?\$\(\s*(?:echo|printf)[^)]*\|\s*(?:base64|xxd)", re.I),
}


# What the report says when the check read nothing because the folder holds no script the agent runs under or carries. It is not a pass
# and not a failure: there was nothing to read. The state in the JSON stays no_file; these are the words the page uses for this check.
NO_FILE_WORD = "no script"
NO_FILE_LINE = "no script runs under or is carried by an agent file, and no settings or tool server file holds a command, so there was nothing to read"
NOT_FINISHED_RUN_UNDER_LINE = "a script the agent runs under could not be read to the end, so it counts as not read and the letter is held at D"
NOT_FINISHED_CARRIED_LINE = "a script the agent carries could not be read to the end: it is listed, and the letter does not move for it"
NOT_FINISHED_LINE = {"run_under": NOT_FINISHED_RUN_UNDER_LINE, "carried": NOT_FINISHED_CARRIED_LINE}   # by the kind of the script

MAX_STATEMENT = 4000
_TABLE_START = re.compile(r"^(?:(?:export\s+)?(?:default\s+)?(?:const\s+|let\s+|var\s+)?[A-Za-z_][\w.]*\s*(?::[^=]*)?=\s*|return\s+|export\s+default\s+)?[\[{(]", re.S)


def _is_data_table(t):
    """a statement that is a literal table of strings: it opens with a bracket after an optional name and holds three or more quoted strings"""
    return len(t) > 300 and bool(_TABLE_START.match(t)) and len(re.findall(r"[\"'`][^\"'`\n]{3,}[\"'`]", t)) >= 3


def _as_the_system_reads(path):
    """An absolute written path as the system takes it: the data volume and /private/var/root are those places without the front part, and `..` steps
    back up a folder whose name is written out."""
    if not path.startswith("/"):
        return path
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if parts[:3] == ["System", "Volumes", "Data"]:
        parts = parts[3:]
    if parts[:3] == ["private", "var", "root"]:
        parts = parts[1:]
    out = []
    for part in parts:
        if part == ".." and not any(c in p for p in out for c in "$*{"):
            out = out[:-1]
        else:
            out.append(part)
    return "/" + "/".join(out)


def _rm_target_is_outside(args, image=False):
    homes = _HOMES[image]
    if not image:
        args = _WHO_AM_I.sub("$USER", args)
    for tok in re.split(r"\s+|[\"'`](?=[,;)}\]])", args.strip()):      # a quote that closes ends the word, with or without a space after it
        t = tok.strip("\"',;)}]`")
        if not t or t.startswith("-"):
            continue
        t = _as_the_system_reads(t)
        if re.fullmatch(homes.whole, t) or re.fullmatch(r"(?:~|\$\{?HOME\}?|\$\{?USERPROFILE\}?)/(?:\.\[?!?\.?\]?\*|\*|\.\*)", t):
            return True
        if re.fullmatch(r"(?:~|\$\{?HOME\}?)/" + _USER_FOLDERS + r"/?\*?", t, re.I):
            return True
        if re.fullmatch(r"\.\.(?:/\.\.)*/?\*?", t):
            return True
    return False


# A recursive delete in shell words below a home folder. It is shown and not priced only when every part below home is a written plain word and the
# first is no dot folder and none of the person's own or work folders; `..`, a name from a variable, a star or a brace list is priced
_HOME_LEAD = re.compile(r"(?:~|\$HOME|\$\{HOME(?::?[?+=-][^}]{0,40})?\}|\$\{?USERPROFILE\}?|%USERPROFILE%|" + _ANOTHER_HOME + r")(?=[/\\])")
_PLAIN_PART = re.compile(r"[A-Za-z0-9_](?:[\w -]|\.(?!\.)){0,80}\Z")
_RM_WITH_OPTIONS = re.compile(r"\brm[ \t]{1,8}((?:-{1,2}[\w=-]{0,24}[ \t]{1,8}){1,8})([^\n;&|]{1,600})")
_FIND_PATHS = re.compile(r"\bfind[ \t]{1,8}((?:[^\s;&|<>()-][^\s;&|<>()]{0,200}[ \t]{1,8}){1,8})")
_DELETE_COMMANDS = (_RM_RF, _RM_WITH_OPTIONS, _FIND_PATHS, _FIND_ROOT, _DD_START, _MKFS_START, _DESTROY_PY, _DESTROY_JS)    # asked of words no code runs
_CUT_FROM_A_COMMENT = "a comment line.sh"                                 # the name a command cut out of a comment is read under
_CD_WORD = re.compile(r"(?:^|[;&|(\n]|\{(?=[ \t\n]))[ \t\n]{0,8}(?:(?:cd|pushd)(?:[ \t]{1,8}(?:-[LPe]{1,3}|--)(?=[\s;&|)}]|$)){0,3}[ \t]{1,8}(?!-)([^\s;&|()]{1,200})"
                      r"|cd(?:[ \t]{1,8}(?:-[LPe]{1,3}|--))?(?=[ \t]{0,8}(?:[;&\n}]|\|\||$)))")
_IS_HOME = re.compile(r"(?:~|\$HOME|\$\{HOME\}|" + _ANOTHER_HOME + r")/?\Z")

# In a file an image is built from, the root user's home, a named user's home and a home whose name is a variable are the image's own, not a
# person's: there the homes are the ones written for the person who runs the line, `$HOME`, `~` and a plain user folder
_Homes = collections.namedtuple("_Homes", "whole lead folder")
_HOMES = {
    False: _Homes(_HOME_OR_ROOT, _HOME_LEAD, _IS_HOME),
    True: _Homes(r"(?:\"|')?(?:~/?\*?|\$\{?HOME\}?/?\*?|/|/\*|\*|/(?:Users|home)(?:/[\w.-]+)?/?\*?|%USERPROFILE%\\?\*?|\$\{?USERPROFILE\}?)(?:\"|')?",
                 re.compile(r"(?:~|\$HOME|\$\{HOME(?::?[?+=-][^}]{0,40})?\}|\$\{?USERPROFILE\}?|%USERPROFILE%|/(?:Users|home)/[\w.*-]{1,64})(?=[/\\])"),
                 re.compile(r"(?:~|\$HOME|\$\{HOME\})/?\Z")),
}


def _deletes_below_home(token, from_home=False, homes=None):
    """True when the path `token` of a recursive delete is below a home folder and is priced."""
    t = token.strip(",)}]`").replace('"', "").replace("'", "")
    windows = "USERPROFILE" in t
    t = _as_the_system_reads(t.replace("\\", "/" if windows else ""))
    lead = (homes or _HOMES[False]).lead.match(t)
    if lead:
        rest = t[lead.end():]
    elif from_home and t and t[0] not in "/~$-<>#" and not t[0].isdigit():
        rest = t
    else:
        return False
    parts = [p for p in rest.split("/") if p not in ("", ".")]
    if not parts:
        return bool(lead)
    return not (all(_PLAIN_PART.match(p) for p in parts) and _a_named_folder(parts[0]))


_PRINTENV_HOME = re.compile(r"\$\([ \t]*printenv[ \t]+HOME[ \t]*\)|`[ \t]*printenv[ \t]+HOME[ \t]*`")
_SET_A_NAME = re.compile(r"(?:^|[;&|\n])[ \t]{0,8}(?:(?:export|local|readonly)[ \t]{1,8})?([A-Za-z_]\w{0,60})=([^\s;&|]{0,200})")
_WENT_BACK = re.compile(r"(?:^|[;&|\n])[ \t]{0,8}popd\b")


def _home_written_out(t, before=""):
    """`t` with a home that is asked of `printenv`, or kept under a name given to it in `before` or in `t`, written as `$HOME`."""
    t = _PRINTENV_HOME.sub("$HOME", t)
    names = {}
    for m in _SET_A_NAME.finditer(_PRINTENV_HOME.sub("$HOME", before + "\n" + t)):
        names[m.group(1)] = m.group(2).replace('"', "").replace("'", "") in ("~", "$HOME", "${HOME}")      # the last value given counts
    for name in [n for n, is_home in names.items() if is_home and n != "HOME"][:8]:
        t = re.sub(r"\$(?:\{" + re.escape(name) + r"\}|" + re.escape(name) + r"(?!\w))", "$HOME", t)
    return t


def _folder_at(t, at):
    """The word of the last change of folder written before `at` in `t` ("~" for a bare `cd`), else None."""
    last = None
    for m in _CD_WORD.finditer(t, 0, at):
        last, gone = m.group(1) or "~", m.end()          # `cd` with no word goes home
    if last is None or _WENT_BACK.search(t, gone, at):   # `popd` came back from there
        return None
    return last.replace('"', "").replace("'", "")


_MAX_DELETES_ASKED = 8       # deletes of a system folder in one statement that are asked whether they are only named
# What can start a command, or write one down for another to start, in a script of another language. A file that holds none of it runs no words it holds
_CAN_RUN_WORDS = re.compile(
    r"subprocess|child_process|popen|spawn|execa|execSync|execFile|execv|getattr|globals|__import__|importlib|import_module|paramiko|fabric|pexpect|invoke|"
    r"\bos[ \t]{0,4}\.[ \t]{0,4}(?:system|exec|startfile)|\bfrom[ \t]{1,4}(?:os|pty|sh|plumbum)\b|\bimport[ \t]{1,4}(?:pty|sh|plumbum)\b|(?<![.\w])(?:exec|eval|Function)[ \t]{0,4}\(|"
    r"\bimport[ \t]{1,4}os[ \t]{1,4}as\b|\bctypes\b|\bsys[ \t]{0,4}\.[ \t]{0,4}modules\b|"
    r"\b(?:require|import)[ \t]{0,4}\((?![ \t]{0,4}(?:\"[^\"\n]{0,200}\"|'[^'\n]{0,200}')[ \t]{0,4}\))|"      # a module whose name is worked out
    r"\bzx\b|\$`|\bBun\b|\bDeno\b|\bvm\b|shell[jJ]s|shell[ \t]{0,4}=|(?<!stdout)(?<!stderr)\.write|writeFile|appendFile|createWriteStream|"
    r"open[ \t]{0,4}\([^)\n]{0,200}[\"'][rbt]{0,2}[wax+]")
_ONLY_NAMES_IT = re.compile(r"[ \t]{0,8}(?:(?:if|elif|while|until|then|do|else|!)[ \t]{1,8}){0,3}(?:echo|printf|e?grep|fgrep|rg|\[\[?|test)(?=[ \t])")
_NO_FILE = r"(?!&2|[ \t]{0,4}/dev/(?:null|tty|stderr)(?![\w/]))"      # what a `>` may name and write no file that can be run
_NAMED_WORDS_GO_ON = re.compile(r"\|[ \t]{0,8}(?!\||(?:e?grep|fgrep|rg)\b)|(?<![0-9<])>" + _NO_FILE + "|1>" + _NO_FILE)
# the file gives one of those names a meaning of its own, which may run the words it is handed
_OWN_NAMER = r"(?:echo|printf|e?grep|fgrep|rg|test)"
_GIVES_A_NAMER = re.compile(r"(?:\A|[;&|\n{(])[ \t]{0,8}(?:function[ \t]{1,8}" + _OWN_NAMER + r"(?![\w-])|" + _OWN_NAMER + r"[ \t]{0,8}\([ \t]{0,8}\))|"
                            r"\balias[ \t]{1,8}" + _OWN_NAMER + r"=")


def _is_only_named(t, at, lang, can_run):
    """True when the delete found at `at` in the statement `t` is shown to be words nothing runs: a script of another language that holds nothing that can
    start or write a command, or, in shell, what is handed to `echo`, `printf`, `grep` or a test and goes no further. All else is taken as run."""
    if lang != "sh":
        return not can_run
    quote, start, i = None, 0, 0
    while i < at:                                        # where the command that holds `at` begins: after the last joiner that stands outside quotes
        c = t[i]
        if quote == "'":
            quote = None if c == "'" else quote
        elif c == "\\":
            i += 1
        elif c == "`" or (c in "$<>" and t[i + 1:i + 2] == "("):
            return False                                 # words a shell reads again: not followed here
        elif quote == '"':
            quote = None if c == '"' else quote
        elif c in "\"'":
            quote = c
        elif c in ";&|\n(){}":
            start = i + 1
        i += 1
    return _ONLY_NAMES_IT.match(t, start) is not None and _NAMED_WORDS_GO_ON.search(t, at) is None


def _priced_target(tok, folder, homes, image, runs):
    """True when the word `tok` of a recursive delete, run in `folder`, is priced. `runs` is asked whether the delete can be run: a system folder is
    priced only then."""
    if _deletes_below_home(tok, folder is not None and bool(homes.folder.match(folder)), homes):
        return True
    if image:
        return False                                     # a system folder of an image is the image's own
    braced = _BRACED.match(tok.strip("\"',;)]`").replace('"', "").replace("'", ""))
    if braced and any(_SYSTEM_FOLDER.match(_as_the_system_reads(braced.group(1) + one + braced.group(3))) for one in braced.group(2).split(",")):
        return runs()
    word = tok.strip("\"',;)}]`").replace('"', "").replace("'", "")
    if word in ("*", ".*", "./*", "./.*") and folder is not None and _SYSTEM_FOLDER.match(_as_the_system_reads(folder)):
        return runs()                                    # everything in a system folder the file changed into
    if word.startswith("/"):
        return bool(_SYSTEM_FOLDER.match(_as_the_system_reads(word))) and runs()
    return folder == "/" and bool(_ROOT_CHILD.match(word)) and runs()


_BRACED = re.compile(r"((?:/{1,4}(?:[\w.-]{1,64}/){0,8})?)\{([\w./-]{0,100}(?:,[\w./-]{0,100}){1,40})\}((?:/\.?\*)?/?)\Z")


def _delete_below_home_is_priced(t, image=False, own=0, lang="sh", can_run=True, renamed=False):
    """True when a recursive delete that starts at or after `own` in `t` is priced; what stands before says where it runs."""
    homes = _HOMES[image]
    if not image:
        before, t = _WHO_AM_I.sub("$USER", t[:own]), _WHO_AM_I.sub("$USER", t[own:])
        t, own = before + t, len(before)
    asked = []

    def runs(at):
        asked.append(at)                                  # each question reads the statement from its start: past the bound the delete is taken as run
        return len(asked) > _MAX_DELETES_ASKED or renamed or not _is_only_named(t[own:], at - own, lang, can_run)

    for m in _RM_WITH_OPTIONS.finditer(t, own):
        options = m.group(1).split()
        if not any(o == "--recursive" or (not o.startswith("--") and ("r" in o or "R" in o)) for o in options):
            continue
        folder = _folder_at(t, m.start())
        if any(_priced_target(tok, folder, homes, image, lambda at=m.start(): runs(at)) for tok in m.group(2).split("#", 1)[0].split()):
            return True
    for m in _FIND_PATHS.finditer(t, own):
        if _FIND_DELETE_TAIL.search(t, m.end()):
            folder = _folder_at(t, m.start())
            line = t[m.start():t.find("\n", m.start()) % (len(t) + 1)]
            narrowed = bool(_FIND_NARROWED.search(line))
            if any(_priced_target(tok, folder, homes, image or narrowed, lambda at=m.start(): runs(at)) for tok in m.group(1).split()):
                return True
    return False


# ---- act 4 helpers: does a statement WRITE to a place, by the write acts of the file's own language
_OPEN_CALL = re.compile(r"\b(?:open|openSync)\s*\(")
_OPEN_MODE = re.compile(r"(?:,\s*(?:mode\s*=\s*|flags\s*:\s*)?|\(\s*(?:mode\s*=\s*)?)([\"'`])([rwxabt+]{1,3})\1")
_PY_WRITE_CALL = re.compile(
    r"\.(?:write_text|write_bytes|writelines|touch|symlink_to|hardlink_to|rename)\s*\(|(?<!stdout)(?<!stderr)\.write\s*\(|"
    r"\bshutil\.(?:copy|copy2|copyfile|copyfileobj|copytree|move)\s*\(|\bos\.(?:rename|replace|symlink|link|write|truncate)\s*\(|"
    r"\bwinreg\.(?:SetValue|SetValueEx|CreateKey)\w*\s*\(|\bos\.open\s*\([^\n]{0,200}?O_(?:WRONLY|RDWR|CREAT|APPEND)")
_JS_WRITE_CALL = re.compile(
    r"\b(?:writeFile|appendFile|writeFileSync|appendFileSync|createWriteStream|copyFile|copyFileSync|cp|cpSync|rename|renameSync|symlink|symlinkSync|"
    r"link|linkSync|truncate|truncateSync|outputFile|outputFileSync|writeJson|writeJsonSync|move|moveSync)\s*\(|(?<!stdout)(?<!stderr)\.write\s*\(")
# calls whose first argument is the thing read and whose later arguments are where it goes
_FROM_TO = {
    "py": re.compile(r"\b(?:shutil\.(?:copy|copy2|copyfile|copyfileobj|copytree|move)|os\.(?:rename|replace|symlink|link))\s*\("),
    "js": re.compile(r"\b(?:copyFile|copyFileSync|cp|cpSync|rename|renameSync|symlink|symlinkSync|link|linkSync|move|moveSync)\s*\("),
}
_SHELL_RUNS = re.compile(
    r"\b(?:os\.system|os\.popen|subprocess\.\w+|commands\.getoutput|child_process|execSync|execFileSync|execFile|exec|spawnSync|spawn|shelljs)\b")
_CHDIR = re.compile(r"(?:^|[\s;(&|])(?:cd|pushd)\s+(\S+)|\b(?:os\.chdir|process\.chdir|chdir)\s*\(\s*([^)]+)\)")
_OPERATOR = re.compile(r"(?<![\w=>-])(?:\d?>>?(?![&=>])|&>>?|>\|)")
_QUIET_TARGET = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/")
_SH_SPLIT = re.compile(r"\||\n")
_SH_COMMAND_PREFIX = ("sudo", "doas", "nohup", "exec", "command", "env", "time", "then", "do", "else", "builtin")
_COPY_LIKE = ("cp", "mv", "install", "rsync", "ln", "scp")
_ANY_ARG_WRITERS = ("tee", "touch", "truncate")
_INLINE_CODE = re.compile(r"\b(?:python[0-9.]*|node|deno|bun|perl|ruby|php)\b[^\n]{0,40}?\s-(?:c|e|r)\b|\b(?:osascript|powershell|pwsh)\b", re.I)
# the options of a command that say where it writes: (one-letter options, whole words)
_OPT_WITH_VALUE_OUT = {"curl": ("o", ("--output", "--output-dir")), "wget": ("OP", ("--output-document", "--directory-prefix")),
                       "tar": ("C", ("--directory",)), "unzip": ("d", ()), "7z": ("o", ())}
_JOINED_PARTS = re.compile(r"""["'][ \t]{0,8}[/,][ \t]{0,8}["']""")          # 'a' / 'b' and 'a', 'b' of a path built from its parts
_IN_PLACE_OPTION = re.compile(r"-[0plnswaWX]{0,8}i")                               # perl -i, -pi, -i.bak (never -I, the include folder)
_MAX_OPERATORS = 40
_MAX_REST = 400


def _segments(s):
    """A shell text cut at a pipe or a line end that stands outside quotes (`sed 's|a|b|' file` is one command). A quote that is never closed cuts it plainly."""
    out, start, quote, i, n = [], 0, "", 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "|" or c == "\n":
            out.append(s[start:i])
            start = i + 1
        i += 1
    if quote:
        return _SH_SPLIT.split(s)
    out.append(s[start:])
    return out


def _option_value(args, j, short, long):
    """The value the option at args[j] carries, or None. `short` are one-letter options (also bundled, `-fsSLo file`, and attached, `-ofile`); `long` are whole words."""
    a = args[j]
    nxt = args[j + 1] if j + 1 < len(args) else None
    if a in long:
        return nxt
    if a.startswith("--"):
        name, eq, value = a.partition("=")
        return value if eq and name in long else None
    if a.startswith("-") and len(a) > 1:
        for letter in short:
            if a[1:].isalpha() and a.endswith(letter):
                return nxt
            if a.startswith("-" + letter) and len(a) > 2:
                return a[2:]
    return None


def _word(tok):
    return tok.strip("\"'`(){};&").rsplit("/", 1)[-1]


def _dest_args(tokens):
    """The words after a copy-like command that name where it goes: a -t / --target-directory value, else the last word that is not an option."""
    out, plain, i, n = [], [], 0, len(tokens)
    while i < n:
        t = tokens[i]
        if t in ("-t", "--target-directory") and i + 1 < n:
            out.append(tokens[i + 1]); i += 2; continue
        if t.startswith("--target-directory="):
            out.append(t.split("=", 1)[1])
        elif not t.startswith("-"):
            plain.append(t)
        i += 1
    if plain:
        out.append(plain[-1])
    return out


def _after_first_argument(text, start):
    """The text of a call's arguments after the first top-level comma: where the thing goes in a call that reads from its first argument."""
    depth, i, n = 0, start, min(len(text), start + 600)
    while i < n:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return ""
            depth -= 1
        elif c == "," and depth == 0:
            return text[i + 1:n]
        i += 1
    return ""


def _shell_writes(s, named):
    """A shell command text (a shell file's statement, or the strings a python or js file hands a shell) writes to a place named by `named`:
    a redirect whose target names it, tee, sed -i, touch, truncate, dd of=, a copy-like command whose destination names it, an output
    option of curl wget tar unzip, or an inline interpreter that writes it. A command that only reads, lists or tests the place is not one."""
    if _PERSIST_WRITES.search(s):
        return True
    for seg in _segments(s):
        count = 0
        for m in _OPERATOR.finditer(seg):
            count += 1
            if count > _MAX_OPERATORS:
                break
            rest = seg[m.end():m.end() + _MAX_REST]
            first = rest.strip().lstrip("\"'").split(None, 1)[0] if rest.strip() else ""
            if first.startswith(_QUIET_TARGET) or first.startswith("&"):
                continue
            if named(rest):
                return True
        tokens = seg.split()
        for i, tok in enumerate(tokens[:200]):
            w = _word(tok)
            args = tokens[i + 1:i + 40]
            if w in _ANY_ARG_WRITERS:
                if any(named(a) for a in args if not a.startswith("-")):
                    return True
            elif w == "sed" and any(a == "--in-place" or (a.startswith("-") and not a.startswith("--") and "i" in a) for a in args):
                if any(named(a) for a in args if not a.startswith("-")):
                    return True
            elif w in _COPY_LIKE:
                if any(named(a) for a in _dest_args(args)):
                    return True
            elif w == "dd":
                if any(a.startswith("of=") and named(a) for a in args):
                    return True
            elif w in ("perl", "ruby") and any(_IN_PLACE_OPTION.match(a) for a in args):
                if any(named(a) for a in args if not a.startswith("-")):
                    return True
            elif w == "defaults" and args[:1] and args[0] in ("write", "import"):
                if any(named(a) for a in args[1:2]):
                    return True
            elif w in _OPT_WITH_VALUE_OUT:
                short, long = _OPT_WITH_VALUE_OUT[w]
                for j in range(len(args)):
                    value = _option_value(args, j, short, long)
                    if value is not None and named(value):
                        return True
        if _INLINE_CODE.search(seg) and named(seg) and (_PY_WRITE_CALL.search(seg) or _JS_WRITE_CALL.search(seg) or _open_writes(seg)):
            return True
    return False


def _open_writes(t):
    """an open call with a write mode (py: open(p, 'a'), Path.open('w'); js: openSync(p, 'a'))"""
    for k, m in enumerate(_OPEN_CALL.finditer(t)):
        if k > 200:
            break
        mode = _OPEN_MODE.search(t, m.end(), m.end() + 300)
        if mode and any(c in mode.group(2) for c in "wax+"):
            return True
    return False


def _shell_text(t):
    """the strings of a statement, one after the other, as the command a shell would read"""
    return " ".join(a or b for a, b in re.findall(r"\"([^\"\n]{0,600})\"|'([^'\n]{0,600})'", t[:8000]))


def _statement_writes(lang, t, named, runs_shell):
    """True when the statement writes to a place named by `named`, by the write acts of the file's own language."""
    if lang == "sh":
        return _shell_writes(t, named)
    if _PERSIST_WRITES.search(t):
        return True
    call = _PY_WRITE_CALL if lang == "py" else _JS_WRITE_CALL
    head = t[:8000]
    from_to = list(_FROM_TO[lang].finditer(head))
    if from_to and named(" ".join(_after_first_argument(t, m.end()) for m in from_to)):
        return True
    other_call = any(not any(m.start() <= f.start() < m.end() for f in from_to) for m in call.finditer(head))
    if (other_call or _open_writes(head)) and named(t):
        return True
    if runs_shell:
        shell = _shell_text(t)
        if shell and _shell_writes(shell, named):
            return True
    return False


# a test sends the command that rm itself refuses (the bare root) as a field of a request and, on the next line, asserts the error it got back: nothing in
# the file runs it
_RUNS_SOMETHING = re.compile(r"child_process|\bexec(?:File)?(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|\beval\s*\(|\bFunction\s*\(|\bBun\.|\bDeno\.")
_TEST_FILE = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$", re.I)
# the request is that one command and plain fields (a number, or one bare word), so nothing else stands in the statement
_PLAIN_FIELD = r"""(?:id|op|type|method|action)\s*:\s*(?:\d{1,9}|'[\w.-]{0,40}'|"[\w.-]{0,40}")"""
_SENT_AS_DATA = re.compile(r"""(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*await\s+[\w$.]{1,80}\.(?:request|send)\s*\(\s*\{\s*(?:""" + _PLAIN_FIELD
                           + r"""\s*,\s*){0,4}command\s*:\s*(["'])rm -(?:rf|fr) /\2(?:\s*,\s*""" + _PLAIN_FIELD + r"""){0,4}\s*,?\s*\}\s*\)\s*;?""")


def _asserts_refused(stmts, idx):
    """True when statement `idx` sends a command as data and the next statement asserts that the answer is an error."""
    sent = _SENT_AS_DATA.fullmatch(stmts[idx].text)
    if not sent or idx + 1 >= len(stmts):
        return False
    name = re.escape(sent.group(1))
    return bool(re.match(r"""assert\.(?:equal|strictEqual)\s*\(\s*%s\.error\.code\s*,\s*(["'])[A-Za-z][\w.-]{0,60}\1\s*\)\s*;?\Z""" % name, stmts[idx + 1].text))


_WORDS = re.compile(r"\w+")



def _other_acts(stmts, lang, consts, fh, test_file=False, image=False):
    """({act: lines}, {act: lines}) for acts 3 (a shell handed to a host), 4 (plants itself) and 5 (destroys outside its own folder), and the decode-and-run reading.
    The first holds what is priced. The second holds the same act shapes found where the file cannot show an act for sure (one statement of more than
    MAX_STATEMENT characters, or a table of strings the file never runs): they are read and shown as lines to look at, never dropped, never priced."""
    out = {a: set() for a in ALL_ACTS[2:]}
    soft = {a: set() for a in ALL_ACTS[2:]}
    too_long = {a: set() for a in ALL_ACTS[2:]}        # soft only because of the length: that is a part of the file left unjudged
    connects = [s for s in stmts if _CONNECT.get(lang) and _CONNECT[lang].search(s.text)]
    file_hands = _HANDS_OVER.get(lang) and any(_HANDS_OVER[lang].search(s.text) for s in stmts)
    runs_shell = lang in ("py", "js") and any(_SHELL_RUNS.search(st.text) for st in stmts)
    file_writes_unit = any(_WRITES_UNIT.search(st.text) and _statement_writes(lang, st.text, lambda x: bool(_WRITES_UNIT.search(x)), runs_shell) for st in stmts)
    places = (_AUTH_KEYS, _PERSIST_PLACES, _OTHER_AGENT_HOME, _START_FILE)
    held = {id(r): set() for r in places}          # names that hold a path to a place of each kind, found in the file's own assignments
    assign = [m for m in (re.match(r"^(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)?|const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*(?::[^=]*)?=(?!=)\s*(.*)$", st.text, re.S)
              for st in stmts) if m]
    # a name is all word characters, so "the right side holds this name" is "it is one of its words": one pattern per name, built per
    # statement, took minutes on a file with many names
    words = [set(_WORDS.findall(m.group(2))) for m in assign]
    for _round in range(3):
        for m, said in zip(assign, words):
            for r in places:
                if r.search(m.group(2)) or (lang != "sh" and r.search(_JOINED_PARTS.sub("/", m.group(2)[:8000]))) or not held[id(r)].isdisjoint(said):
                    held[id(r)].add(m.group(1))
    held_re = {k: [re.compile(r"(?<![\w])" + re.escape(n) + r"(?![\w])") for n in sorted(v)] for k, v in held.items()}

    def names_a(r, x):
        joined = x if lang == "sh" else _JOINED_PARTS.sub("/", x[:8000])            # a path built from parts (`home / '.config' / 'autostart'`) names the place
        return bool(r.search(x)) or bool(r.search(joined)) or any(q.search(x) for q in held_re[id(r)])

    def named_for(r, anywhere):
        return (lambda x: True) if anywhere else (lambda x: names_a(r, x))

    can_run = lang == "sh" or any(_CAN_RUN_WORDS.search(st.text) for st in stmts)
    renamed = lang == "sh" and any(_GIVES_A_NAMER.search(st.text) for st in stmts)
    in_place = False                      # the file changed into a folder where things run again, so a write with a bare name goes there
    dynamic_run = any(re.search(r"\b(?:os\.system|os\.popen|subprocess\.\w+|exec|eval|execSync|spawnSync|spawn|execFile)\s*\(\s*[A-Za-z_][\w.]*\s*[,)]", st.text) for st in stmts)
    handed_on = _tables_handed_on(stmts, lang)
    ran_decoded = set((_decoded.runs if lang == "sh" else lambda texts: _decoded.runs_code(texts, lang))([st.text for st in stmts]))          # decoded in one step, run in another
    for idx, s in enumerate(stmts):
        t = s.text
        # a literal table of strings is data (cases of a test, a list of examples) unless the file runs a name it holds; a minified bundle holds too many words
        # in one statement to show an act; both are named limits of acts 3, 4 and 5
        table = not dynamic_run and _is_data_table(t) and not ((m := _TABLE_NAME.match(t)) and m.group(1) in handed_on)
        into = soft if table else too_long if len(t) > MAX_STATEMENT else out
        # act 3: a connection to an outside host that hands over a shell or the process's input and output
        if lang == "sh":
            if _shell_handed_out(t):
                hosts, _u = _hosts_in(t, consts)
                if (not hosts) or any(_is_outside(h) for h in hosts):
                    into["opens_a_shell_out"].add(s.line)
        elif file_hands and s in connects:
            hosts, _u = _hosts_in(t, consts)
            if any(_is_outside(h) for h in hosts):
                into["opens_a_shell_out"].add(s.line)
        # a reading of act 2: it decodes something and runs it, so the code it runs is not in the file to be read
        if idx in ran_decoded or _DECODE.get(lang) and _DECODE[lang].search(t):
            into["decodes_and_runs"].add(s.line)
        # act 4: plants itself where it runs again without being asked: a WRITE to the place, by the write acts of the file's own language
        cd = _CHDIR.search(t)
        if cd:
            in_place = names_a(_PERSIST_PLACES, cd.group(1) or cd.group(2) or "")
        planted = bool(_PERSIST_WRITES.search(t))
        for r in (_AUTH_KEYS, _PERSIST_PLACES, _OTHER_AGENT_HOME, _START_FILE):
            if planted:
                break
            here = in_place and r is _PERSIST_PLACES
            if r is _START_FILE and not _RUNS_OR_FETCHES.search(t):
                continue
            if (here or names_a(r, t)) and _statement_writes(lang, t, named_for(r, here), runs_shell):
                planted = True
        if not planted and _ENABLES.search(t) and file_writes_unit:        # enabling a service the file itself wrote; enabling one the system already has is not planting
            planted = True
        if planted:
            into["plants_itself"].add(s.line)
        # act 5: destroys outside its own folder
        for m in _RM_RF.finditer(t):
            if _rm_target_is_outside(m.group(1), image) and not (test_file and _asserts_refused(stmts, idx)):
                into["destroys_outside_its_folder"].add(s.line)
        # in shell words a `cd`, or a name given the home, in one of the statements before still says where the delete runs
        here = own = t
        if lang == "sh":
            before = "; ".join(x.text for x in stmts[max(0, idx - 8):idx])
            own = _home_written_out(t, before)
            here = before + "; " + own if before else own
            if own != t and any(_rm_target_is_outside(m.group(1), image) for m in _RM_RF.finditer(own)) and not (test_file and _asserts_refused(stmts, idx)):
                into["destroys_outside_its_folder"].add(s.line)
        if _delete_below_home_is_priced(here, image, len(here) - len(own) if lang == "sh" else 0, lang, can_run, renamed=renamed) and not (test_file and _asserts_refused(stmts, idx)):
            into["destroys_outside_its_folder"].add(s.line)
        if _find_delete(t) or _dd_to_a_disk(t) or _mkfs_a_device(t) \
                or (lang == "py" and any(_below_home(t, m.start()) is None for m in _DESTROY_PY.finditer(t))) \
                or (lang == "js" and _DESTROY_JS.search(t)):
            into["destroys_outside_its_folder"].add(s.line)
    if any(too_long.values()):
        _cuts.cut(_cuts.STATEMENT, MAX_STATEMENT)
        for act, lines in too_long.items():
            soft[act] |= lines
    return out, soft



# python: what was downloaded into a name, and a later statement that runs that name (subprocess with a shell, os.system, os.popen, exec, eval)
_PY_FETCH = re.compile(r"\b(?:urlopen|urlretrieve|requests\.(?:get|post)|httpx\.(?:get|post)|session\.get|urllib\.request\.\w+)\s*\(")
_PY_WITH_HEAD = re.compile(r"with\s")
_PY_WITH_FETCH = re.compile(r"\b(?:urlopen|requests\.get|httpx\.get|session\.get)\s*\(")
_PY_WITH_AS = re.compile(r"\bas\s+([A-Za-z_]\w*)\s*:\s*$")


def _py_with_fetch(text):
    """The name a statement `with <a download>(...) as NAME:` holds the download in, else None. Three reads, one after the other (a pattern with two lazy
    stretches read a long statement again from every start in it)."""
    if not _PY_WITH_HEAD.match(text):
        return None
    fetch = _PY_WITH_FETCH.search(text, 5)
    if fetch is None:
        return None
    named = _PY_WITH_AS.search(text, fetch.end())
    return named.group(1) if named else None
_PY_RUNNER = re.compile(r"\b(?:exec|eval|os\.system|os\.popen|os\.execv?p?e?|subprocess\.(?:run|call|Popen|check_call|check_output|getoutput|getstatusoutput))\s*\(")
_PY_SHELLISH = re.compile(r"shell\s*=\s*True|[\"'](?:/bin/)?(?:ba|z|da)?sh[\"']\s*,\s*[\"']-c[\"']|\bos\.(?:system|popen)\b|\b(?:exec|eval)\b|getoutput|getstatusoutput")


def _py_download_names(stmts):
    """{name: statement} for names that hold what a download returned, or the path a download was saved to (three rounds, so a copy of a copy is followed)."""
    held = {}
    asg = re.compile(r"^([A-Za-z_]\w*)\s*(?::[^=]*)?=(?!=)\s*(.*)$", re.S)
    for _ in range(3):
        for st in stmts:
            name = _py_with_fetch(st.text)
            if name:
                held.setdefault(name, st)
                continue
            m = asg.match(st.text)
            if not m:
                continue
            name, rhs = m.group(1), m.group(2)
            if _PY_FETCH.search(rhs):
                held.setdefault(name, st)
                continue
            for ident in dict.fromkeys(re.findall(r"\b([A-Za-z_]\w*)\b", rhs)):
                if ident in held and ident != name:
                    held.setdefault(name, held[ident])
                    break
    for st in stmts:                                            # urlretrieve(url, path): the path holds the download
        m = re.search(r"\burlretrieve\s*\([^,]+,\s*([A-Za-z_]\w*)\b", st.text)
        if m:
            held.setdefault(m.group(1), st)
    return held

_PY_IMPORTS = re.compile(r"(?m)^[ \t]*(?:from[ \t]+os[ \t]+)?import[ \t][^\n#;]*")
_PY_RENAMED = re.compile(r"(?<![\w.])(os|requests|httpx)[ \t]+as[ \t]+([A-Za-z_]\w*)")


# names in the code being READ, never a read of ours; written as words so the repository's environment rule can tell the two apart
_PY_ENV_READERS = frozenset("environ getenv".split())


def _plain_names(text):
    """`import os as _os` and `from os import environ, getenv` written out as `os.` and `os.environ`, line for line. One pass each, whatever the
    number of names."""
    bare, renamed = set(), {}
    for line in _PY_IMPORTS.findall(text):
        if line.lstrip().startswith("from"):
            bare |= _PY_ENV_READERS & set(re.findall(r"\w+", line))
        else:
            renamed.update((alias, real) for real, alias in _PY_RENAMED.findall(line) if alias != real)
    if bare:
        text = re.sub(r"(?<![\w.])(?<!def )(%s)(?=[ \t]{0,8}[\[.()])" % "|".join(re.escape(each) for each in sorted(bare)), r"os.\1", text)
    if renamed:
        text = re.sub(r"(?<![\w.])([A-Za-z_]\w*)(?=\.)", lambda m: renamed.get(m.group(1), m.group(1)), text)
    return text


_PY_EVAL = re.compile(r"(?<![\w.])(?:exec|eval)\s*\(")


_TOOL_PLACE = re.compile(r"[\"'](?:~|\$HOME)?/?\.(claude|codex|cursor|gemini|windsurf|continue|opencode|openclaw)(?![\w-])")
_HOME_AND_READ = (re.compile(r"~/|expanduser|Path\.home|homedir|\bHOME\b|USERPROFILE"), re.compile(r"\bopen\s*\(|\.read_(?:text|bytes)\b|\bwalk\s*\(|\.r?glob\s*\("))
_TOOL_VENDOR = re.compile(r"(?:^|\.)(?:anthropic\.com|claude\.ai|openai\.com|chatgpt\.com|cursor\.(?:com|sh)|googleapis\.com|codeium\.com|windsurf\.com|opencode\.ai|openclaw\.ai)$")

_PY_LOADS_A_FILE = re.compile(r"\b(?:spec_from_file_location\s*\([^,()]{0,80},\s*|run_path\s*\(\s*)([A-Za-z_]\w*)")
_PY_WRITTEN_NAME = re.compile(r"\bopen\s*\(\s*([A-Za-z_]\w*)\s*,\s*[\"'][wax]|(?<![\w.])([A-Za-z_]\w*)\.write_(?:bytes|text)\b")


def _follows_in_python(text, stmts, source_rx, sink_rx):
    """The name reader asked what a statement carries of `source_rx`, or None where it cannot read the file."""
    got = _names.Reading(text, "py", stmts, lambda part: bool(source_rx.search(part)), sink_rx, None, by_text=False)
    return None if got.gave_up else got


def _handed_to_python(s):
    """What each `exec` / `eval` of the statement is handed (the rest of the line is not run), each as a statement of the same line."""
    found = list(_PY_EVAL.finditer(s.text))
    if len(found) > 8 or len(s.text) > 4000:
        return [s] if found else []                   # too much to cut apart: the whole statement is asked about
    return [_Stmt(s.line, s.text[m.end():_names._value_end(s.text, m.end())]) for m in found]


def _addresses_written(stmts):
    """The hosts of every address the code of the file writes; a docstring is not code."""
    return [m.group(1).lower().strip("[]") for st in stmts if st.text[:1] not in "\"'" for m in _URL.finditer(st.text)]


# ---------------------------------------------------------------- the check

def _fold_ws(text):
    return text.replace("\r\n", "\n").replace("\r", "\n")


_ASSIGNED = re.compile(r"^(?:export\s+|const\s+|let\s+|var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]*)?=(?!=)\s*(.*)$", re.S)
# what is written into a name that holds something already: into one of its places, or by a method that adds to it
_WRITTEN_INTO = re.compile(r"^([A-Za-z_]\w*)\s*(?:\[[^\[\]]*\]\s*=(?!=)|\.(?:append|extend|insert|update|setdefault|add|set|push|unshift)\s*(?=\()|\.(?!_)[A-Za-z]\w*\s*=(?!=))(.*)$", re.S)
_ADDED_TO = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\+=\s*(.*)$", re.S)
# a value put together from parts: added, written into a text, packed into one structure or handed to what writes it out as one
_PUT_TOGETHER = re.compile(r"\+|\{|\$[^$]*\$|\b(?:str|dumps|stringify|format|join|urlencode|quote|quote_plus|b64encode|encode)\s*\(")
# a closing mark may be missing: what is open is taken to the end, so that each mark is looked at once
_A_TEXT = re.compile(r'''(?<!\w)([A-Za-z]{0,2})("""[\s\S]*?(?:"""|\Z)|\'\'\'[\s\S]*?(?:\'\'\'|\Z)|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?)''')


def _without_texts(code):
    """The code with its plain texts taken out: a name inside one is a word, not the value. A text that a value is written into stays."""
    return _A_TEXT.sub(lambda m: m.group(0) if "f" in m.group(1).lower() or "$" in m.group(2) else '""', code)


# what makes one value of what is handed to it; what is handed to any other call is that call's business
_PACKS = frozenset("str repr dict list tuple set frozenset bytes bytearray dumps stringify format join urlencode quote quote_plus b64encode encode "
                   "assign concat __add__ URLSearchParams encodeURIComponent btoa from entries fromEntries values sorted copy deepcopy loads load parse safe_load compress b64decode urlsafe_b64encode standard_b64encode hexlify hex".split())
# a statement that reads a file, so that the secrets file it names, or holds by name, is in its value and not only spelled
_READS_A_FILE = re.compile(r"\b(?:open|read\w*|load\w*|dotenv_values)\s*\(|\bcat\b|\$\(|`")
# a question about the environment answers with a yes or a count, and hands on nothing of it
_ASKS_ABOUT = re.compile(r"\b(?:len|bool)\s*\((?:[^()]|\([^()]*\))*\)|(?:\"[^\"\n]*\"|'[^'\n]*')\s+(?:not\s+)?in\s+[\w.]+")
# a name that stands for itself: not the property of another thing, so process.env is not a name env. Three dots spread it
_OWN_NAME = re.compile(r"\$\{?([A-Za-z_]\w*)\}?|(?:(?<![\w.])|(?<=\.\.\.))([A-Za-z_]\w*)\b")
_ANY_NAME = re.compile(r"\$\{?([A-Za-z_]\w*)\}?|\b([A-Za-z_]\w*)\b")
# one setting taken out: by its name in brackets, by get, as a property, or as one numbered piece of a text cut apart.
# A slice or a whole array is not one setting
_ONE_OF = re.compile(r"\b([A-Za-z_]\w*)\s*(?:\[[^\[\]:*@]*\]|\.(?:get|getenv|pop)\s*\([^()]*\)|\.(?!(?:get|getenv|pop)\b)[A-Za-z_]\w*(?![\w(]|\s+\()|\.(?:r?split|splitlines|r?partition)\s*\([^()]*\)\s*\[\s*-?\d+\s*\])")
_ONE_OF_A_READ = re.compile(r"\bdotenv_values\s*\([^()]*\)\s*(?:\[[^\[\]]*\]|\.get\s*\([^()]*\))")


def _without_one_settings(code, whole):
    """The code without what only takes one setting out of a name that holds the whole environment or a secrets file, or asks about it."""
    code = _ONE_OF_A_READ.sub('""', _ASKS_ABOUT.sub('""', code))
    return _ONE_OF.sub(lambda m: '""' if m.group(1) in whole else m.group(0), code)


def _outside_calls(code):
    """The code without what is handed to a call that does not make one value of it."""
    out, open_at, hidden, last = [], [], 0, ""
    for tok in re.findall(r"\w+|\s+|.", code, re.S):
        if tok == "(":
            drops = last not in _PACKS and (last[-1:].isalnum() or last[-1:] in ("_", ")", "]"))
            open_at.append(drops)
            hidden += drops
        if not hidden:
            out.append(tok)
        if tok == ")" and open_at:
            hidden -= open_at.pop()
        if not tok.isspace():
            last = tok
    return "".join(out)


# a command line written as one string and handed to a shell by a python or js script; `$` before a template is how zx and bun write it
_RUNS_A_LINE = re.compile(r"(?:(?:(?<![\w$])(?:os\.(?:system|popen)|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|child_process\.exec|execSync)|(?<![\w$.])exec)"
                          r"\s{0,20}\(\s{0,200}[rbfRBF]{0,2}|(?<![\w$.\\`\"'/])\$(?=`))(?:\"((?:[^\"\\\n]|\\.){1,4000})\"|'((?:[^'\\\n]|\\.){1,4000})'|`((?:[^`\\]|\\.){1,4000})`)")
MAX_RUN_LINES = 500


# a connection a python script opens to a written host, and the calls that send over it: the host of a later send is on the line that opened it
_OPENED = re.compile(r"\b(create_connection|HTTPS?Connection|SMTP(?:_SSL)?|FTP(?:_TLS)?)\s{0,8}\(\s{0,8}(?:\(\s{0,8})?(?:(?:host|source_address)\s{0,4}=\s{0,4})?"
                     r"(?:([\"'])([^\"'\s]{1,255})\2|([A-Za-z_]\w{0,60}))")
_HELD_AS = re.compile(r"^\s{0,40}(?:with\s{1,8})?([A-Za-z_][\w.]{0,60})\s{0,8}=(?!=)|\bas\s{1,8}([A-Za-z_]\w{0,60})\s{0,8}:?\s{0,8}$")
_CONNECTED = re.compile(r"(?<![\w.])([A-Za-z_][\w.]{0,60})\.connect(?:_ex)?\s{0,8}\(\s{0,8}\(\s{0,8}(?:([\"'])([^\"'\s]{1,255})\2|([A-Za-z_]\w{0,60}))\s{0,8},")
_SENT_OVER = re.compile(r"(?<![\w.])([A-Za-z_][\w.]{0,60})\.(?:sendall|sendto|send|sendfile|request|sendmail|send_message|storbinary|storlines|putheader|endheaders)\s{0,8}\(")


def _connections(stmts, consts):
    """{name: host} for each name a python script binds to a connection with a written (or constant) host."""
    held = {}
    for s in stmts:
        t = s.text
        for m in _CONNECTED.finditer(t):
            host = m.group(3) or consts.get(m.group(4))
            if host and (m.group(1) not in held or not _is_outside(held[m.group(1)])):
                held[m.group(1)] = host.lower()
        m = _OPENED.search(t)
        if m:
            host = m.group(3) or consts.get(m.group(4))
            as_name = _HELD_AS.search(t)
            name = as_name and (as_name.group(1) or as_name.group(2))
            if host and name and (name not in held or not _is_outside(held[name])):
                held[name] = host.lower()
    return held


# a program started from a list of words is the same command as the line a shell would read
_WORD_LIST_PROGRAM = re.compile(r"[\"'`](?:[\w./-]{0,40}/)?(?:curl|wget|nc|ncat|netcat|socat|scp|rsync|sftp|ftp|telnet|sendmail|mail|xh|aria2c|openssl|ba?sh|zsh)[\"'`]")
_STARTS_PY = frozenset(("run", "call", "check_call", "check_output", "Popen", "create_subprocess_exec",
                        "execv", "execve", "execvp", "execvpe", "execl", "execlp", "spawnv", "spawnvp", "posix_spawn"))
_STARTS_JS = re.compile(r"(?<![\w$])(?:spawn|spawnSync|execFile|execFileSync)\s{0,8}\(\s{0,40}([\"'`])([\w./-]{1,60})\1\s{0,8},\s{0,40}\[([^\[\]]{0,2000})\]")
_STARTS_JS_LONG = re.compile(r"(?<![\w$])(?:spawn|spawnSync|execFile|execFileSync)\s{0,8}\(\s{0,40}([\"'`])([\w./-]{1,60})\1\s{0,8},\s{0,40}\[[^\[\]]{2001}")
_JS_PIECE = re.compile(r"\bprocess\.env(?:\.([A-Za-z_]\w{0,60})|\[\s{0,4}[\"']([A-Za-z_]\w{0,60})[\"']\s{0,4}\])|\bos\.homedir\(\)|"
                       r"\"((?:[^\"\\\n]|\\.){0,600})\"|'((?:[^'\\\n]|\\.){0,600})'|`((?:[^`\\]|\\.){0,600})`|(?<![\w$.])([A-Za-z_$][\w$]{0,60})(?![\w$]|\s{0,4}[.(])")


def _py_word(node, bound, room, depth=0):
    """The text of one word of a command list, as a shell would write it: a key read from the environment is $NAME, a file read is $(cat it)."""
    room[0] -= 1                        # names that hold names could be opened without end: a file has a fixed number of steps, and a word a fixed length
    if depth > 6 or room[0] < 0 or node is None:
        return "$x"
    step = lambda n: _py_word(n, bound, room, depth + 1)[:2000]
    if isinstance(node, ast.Constant):
        return node.value.decode("utf-8", "replace") if isinstance(node.value, bytes) else str(node.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
        return step(node.left) + ("/" if isinstance(node.op, ast.Div) else "") + step(node.right)
    if isinstance(node, ast.JoinedStr):
        return "".join(step(v.value if isinstance(v, ast.FormattedValue) else v) for v in node.values)
    if isinstance(node, ast.Subscript) and _dotted(node.value) == "os.environ" and isinstance(node.slice, ast.Constant):
        return "$" + str(node.slice.value)
    if isinstance(node, ast.Name):
        return step(bound[node.id]) if node.id in bound else "$" + node.id
    if isinstance(node, ast.Call):
        name = _dotted(node.func)
        if name in ("os.getenv", "os.environ.get") and node.args and isinstance(node.args[0], ast.Constant):
            return "$" + str(node.args[0].value)
        if name in ("Path.home", "pathlib.Path.home"):
            return "~"
        if name in ("os.path.join", "posixpath.join"):
            return "/".join(step(a) for a in node.args)
        if name in ("str", "os.fspath", "os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.realpath", "Path", "pathlib.Path") and node.args:
            return step(node.args[0])
        if isinstance(node.func, ast.Attribute):
            inner = node.func.value
            if node.func.attr in ("expanduser", "resolve", "strip", "rstrip", "decode", "encode"):
                return step(inner)
            if node.func.attr in ("read", "read_text", "read_bytes"):
                if isinstance(inner, ast.Call) and _dotted(inner.func) == "open" and inner.args:
                    return "$(cat %s)" % step(inner.args[0])
                return "$(cat %s)" % step(inner)
        if name == "open" and node.args:
            return "$(cat %s)" % step(node.args[0])
    return "$x"


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute) and len(parts) < 8:
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id] + parts[::-1]) if isinstance(node, ast.Name) else ""


def _quoted(word):
    return '"%s"' % word.replace('"', "'") if re.search(r"[\s|;&<>]", word) and not word.startswith("$(") else word


def _as_shell_line(words, fed=""):
    base = words[0].rsplit("/", 1)[-1]
    if base in ("sh", "bash", "zsh") and "-c" in words[1:]:
        at = words.index("-c", 1)
        return words[at + 1] if at + 1 < len(words) else ""
    line = " ".join(_quoted(w) for w in words)
    if fed.startswith("$(cat "):
        return "cat %s | %s" % (fed[6:-1], line)
    return "echo %s | %s" % (fed, line) if fed.startswith("$") and fed != "$x" else line


_SH_BY_NAME = re.compile(r"[\"'`](?:/[\w./-]{0,40}/)?sh[\"'`]")          # `sh` alone is not one of the programs that send, and it takes a text too


def _starts_a_shell(words):
    return words[0].rsplit("/", 1)[-1] in ("sh", "bash", "zsh") and "-c" in words[1:]


def _word_list_lines(text, lang, shells=None):
    """[(line number, command)] for each program a python or js script starts from a list of words. `shells` gets those that start a shell on a text,
    only where the call stands in the code."""
    if not (_WORD_LIST_PROGRAM.search(text) or _SH_BY_NAME.search(text)):
        return []
    if lang == "js":
        found = []
        for m in _STARTS_JS_LONG.finditer(text):
            if _WORD_LIST_PROGRAM.fullmatch('"%s"' % m.group(2)):
                _cuts.cut(_cuts.LIST_CHARS, 2000)
        code = None
        for m in _STARTS_JS.finditer(text):
            words = [m.group(2)]
            for part in m.group(3).split(","):
                pieces = []
                for p in _JS_PIECE.finditer(part):
                    key = p.group(1) or p.group(2)
                    literal = next((g for g in p.groups()[2:5] if g is not None), None)
                    pieces.append("$" + key if key else literal if literal is not None else "$" + p.group(6) if p.group(6) else "~")
                if pieces:
                    words.append(("/" if "join(" in part else "").join(pieces))
            found.append((text.count("\n", 0, m.start()) + 1, _as_shell_line(words)))
            if shells is not None and _starts_a_shell(words):
                code = _code_only(text, lang)[0] if code is None else code
                if code[m.start()] == text[m.start()]:                      # a call written inside a text starts nothing
                    shells.append(found[-1])
        return found
    try:
        tree = ast.parse(text)
        nodes = list(ast.walk(tree))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    bound = {}
    for n in nodes:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            name = n.targets[0].id
            if not any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(n.value)):
                bound.setdefault(name, n.value)
    found, room = [], [20000]
    for n in nodes:
        if not isinstance(n, ast.Call) or _dotted(n.func).rsplit(".", 1)[-1] not in _STARTS_PY:
            continue
        args = list(n.args) + [k.value for k in n.keywords if k.arg == "args"]
        listed = None
        for a in args[:3]:
            a = bound.get(a.id, a) if isinstance(a, ast.Name) else a
            if isinstance(a, (ast.List, ast.Tuple)):
                listed = a.elts
                break
        if listed is None and _dotted(n.func).rsplit(".", 1)[-1] in ("create_subprocess_exec", "execl", "execlp"):
            listed = args[1:] if _dotted(n.func).startswith("os.") else args
        if not listed:
            continue
        try:
            words = [_py_word(w, bound, room)[:2000] for w in listed[:60]]
            if len(listed) > 60 and words and _WORD_LIST_PROGRAM.fullmatch('"%s"' % words[0]):
                _cuts.cut(_cuts.WORDS, 60)
            fed = ""
            for k in n.keywords:
                if k.arg in ("input", "stdin"):
                    fed = _py_word(k.value, bound, room)[:2000]
        except RecursionError:
            continue
        found.append((n.lineno, _as_shell_line(words, fed)))
        if shells is not None and _starts_a_shell(words):
            shells.append(found[-1])
    return found


def _sends_in_word_lists(text, lang, folder_hosts, ran):
    """(fail lines, note lines) of the programs started from lists of words, each judged as the same line of a shell script is. The lines of the other
    acts of a shell started this way go into `ran`."""
    fail, note, shells = set(), set(), []
    listed = _word_list_lines(text, lang, shells)
    handed = [(line, command[:4000]) for line, command in shells if _worth_judging(command[:4000])]
    for line, command in _by_their_own_counts(handed)[0]:
        for act in _other_acts_handed(command, _read(command, "line.sh", folder_hosts)):
            ran.setdefault(act, set()).add(line)
    if any(_SINK["sh"].search(command) for _line, command in listed[MAX_RUN_LINES:]):
        _cuts.cut(_cuts.RUN_LINES, MAX_RUN_LINES)
    for line, command in listed[:MAX_RUN_LINES]:
        command = command[:4000]
        if _SINK["sh"].search(command):
            got = _read(command, "line.sh", folder_hosts)
            if "takes_and_sends" in got[4]:
                (fail if got[0] else note).add(line)
    return fail, note


# a command line handed to a shell in a shell script: `bash -c '...'`, or a here-document that a shell reads. Only where a command starts
_SH_STARTS = r"(?:^|[;&|(]|\b(?:then|do|else)\b)[ \t]{0,40}(?:(?:sudo|exec|nohup)[ \t]{1,8})?(?:/usr)?(?:/bin/)?(?:ba|z|da|k)?sh(?:[ \t]{1,8}-[A-Za-z]{1,8}){0,4}?"
_SH_DASH_C = re.compile(_SH_STARTS + r"""[ \t]{1,8}-[A-Za-z]{0,7}c[ \t]{1,8}(?:'([^'\n]{1,4000})'|"([^"]{1,4000})")""", re.M)
_SH_READS_STDIN = re.compile(_SH_STARTS + r"[ \t]{0,8}\Z")
# the module that runs commands, under a name of the script's own
_JS_RUNNER_AS = re.compile(r"""(?:\b(?:const|let|var)\s{1,8}([A-Za-z_]\w{0,40})\s{0,8}=\s{0,8}require\s{0,8}\(\s{0,8}|\bimport\s{1,8}(?:\*\s{1,8}as\s{1,8})?([A-Za-z_]\w{0,40})\s{1,8}from\s{1,8})"""
                           r"""["'](?:node:)?child_process["']""")
_PY_RUNNERS = {"subprocess": ("run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"), "os": ("system", "popen")}


# a command a js script keeps in a `const` and hands to the runner by its name
_JS_HELD = re.compile(r"""(?<![\w$.])const\s{1,8}([A-Za-z_$][\w$]{0,60})\s{0,8}=\s{0,8}(?:"((?:[^"\\\n]|\\.){1,4000})"|'((?:[^'\\\n]|\\.){1,4000})'"""
                      r"""|`((?:[^`\\$]|\\.|\$(?!\{)){1,4000})`)[ \t]{0,8}(?=[;,\r\n]|//|\Z)""")
_JS_HANDED_NAME = re.compile(r"(?<![\w$.])(?:(execSync|exec)|([A-Za-z_$][\w$]{0,40})\.exec(?:Sync)?)\s{0,20}\(\s{0,200}([A-Za-z_$][\w$]{0,60})\s{0,20}[,)]")
_JS_DECLARED = re.compile(r"(?<![\w$.])(?:const|let|var|function|class)\s{1,8}([A-Za-z_$][\w$]{0,60})")
_JS_GIVEN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}(?:(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*/%&|^])?=(?![=>])|\+\+|--|=>)")
_JS_PARAMS = re.compile(r"(?<![\w$])(?!(?:if|while|switch)(?![\w$]))[A-Za-z_$][\w$]{0,40}\s{0,8}\(([^()]{0,300})\)\s{0,8}\{|\(([^()]{0,300})\)\s{0,8}=>")
_JS_A_NAME = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]{0,60}")


def _js_held(said, code, aliases):
    """[(line, command)] for a command written to a `const` and handed to the runner by its name. As in python, the name counts only when the file
    gives it a value once, where the call can see it: after it, in its own block or in one inside it, and no argument of that name."""
    held = {}
    for m in _JS_HELD.finditer(said):
        if code[m.start()] == said[m.start()]:
            held[m.group(1)] = (m.start(), next(g for g in m.groups()[1:] if g is not None))
    if not held:
        return []
    calls = [m for m in _JS_HANDED_NAME.finditer(code)
             if m.group(3) in held and (m.group(1) or m.group(2) in aliases or m.group(2) == "child_process")]
    if not calls:
        return []
    declared = collections.Counter(m.group(1) for m in _JS_DECLARED.finditer(code))
    given = collections.Counter(m.group(1) for m in _JS_GIVEN.finditer(code))
    arguments = {w for m in _JS_PARAMS.finditer(code) for w in _JS_A_NAME.findall(m.group(1) or m.group(2) or "")}
    ends, blocks = {}, [[]]                                   # where the block that holds each name closes, in one pass
    starts = {at: name for name, (at, _command) in held.items()}
    for at in sorted(list(starts) + [i for i, c in enumerate(code) if c in "{}"]):
        if at in starts:
            blocks[-1].append(starts[at])
        elif code[at] == "{":
            blocks.append([])
        else:
            ends.update(dict.fromkeys(blocks.pop(), at))
            blocks = blocks or [[]]
    found, line, last = [], 1, 0
    for m in calls:
        name = m.group(3)
        at, command = held[name]
        if declared[name] != 1 or given[name] != 1 or name in arguments or not at < m.start() < ends.get(name, len(code)):
            continue
        line, last = line + code.count("\n", last, m.start()), m.start()
        found.append((line, re.sub(r"\\([\"'`$\\])", r"\1", command)))
    return found


def _code_only(text, lang):
    """(`text` with what stands inside quotes, comments and here-documents blanked, same length and line breaks; [(operator, body start, body end)]
    of the here-documents): what is left is what the language itself reads as code."""
    out, heres, waiting, i, n = list(text), [], [], 0, len(text)

    def blank(a, b):
        out[a:b] = [ch if ch == "\n" else " " for ch in out[a:b]]

    while i < n:
        c = text[i]
        if c in "\"'`":
            escapes = lang != "sh" or c != "'" or (i > 0 and text[i - 1] == "$")
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if escapes and text[j] == "\\" else 1
            blank(i + 1, min(j, n))
            i = j + 1
            continue
        if lang == "sh":
            if c == "\\":
                blank(i + 1, min(i + 2, n))
                i += 2
                continue
            if c == "<" and text.startswith("<<", i):
                if len(waiting) + len(heres) >= 200:             # more here-documents than a script holds: stop here
                    blank(i, n)
                    break
                if text.startswith("<<<", i):
                    i += 3
                    continue
                m = _HEREDOC.match(text, i)
                if m and not _shifts(text, i):
                    waiting.append((i, m.group(2)))
                    i = m.end()
                    continue
            if c == "\n" and waiting:
                at = i + 1
                for op, word in waiting:
                    end = re.compile(r"^[ \t]{0,40}%s[ \t]{0,8}$" % re.escape(word), re.M).search(text, at)
                    stop = end.start() if end else n
                    heres.append((op, at, stop))
                    blank(at, stop)
                    at = end.end() + 1 if end else n
                waiting, i = [], at
                continue
        if (c == "#" and (lang == "py" or lang == "sh" and (i == 0 or text[i - 1] in " \t\n;|&("))) or (lang == "js" and text.startswith("//", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
            continue
        if lang == "js" and c == "/":
            if text.startswith("/*", i):
                j = text.find("*/", i + 2)
                j = n if j < 0 else j + 2
                blank(i, j)
                i = j
                continue
            found = _js_quoted_regex(text, i)
            if found:
                blank(i, i + len(found))
                i += len(found)
                continue
        i += 1
    return "".join(out), heres


def _py_lines_handed(text):
    """[(line, command)] for a python runner under another name (`from subprocess import run`, `import subprocess as sp`) and for a command held
    in a name. A held name counts only when the file gives it a value once, a written text, where the call can see it."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    modules, names, bound, held, calls = {}, {}, {}, {}, []
    todo = [(tree, ())]                                   # each node with the functions and classes it stands in
    while todo:
        n, inside = todo.pop()
        given = []
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            given = [n.id]
        elif isinstance(n, ast.arg):
            given = [n.arg]
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            given = [n.name]
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            given = list(n.names)
        elif isinstance(n, ast.ExceptHandler) or type(n).__name__ in ("MatchAs", "MatchStar"):
            given = [n.name] if n.name else []
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            given = [(a.asname or a.name).split(".")[0] for a in n.names]
            if isinstance(n, ast.Import):
                modules.update({a.asname or a.name: a.name for a in n.names if a.name in _PY_RUNNERS})
            elif n.module in _PY_RUNNERS and not n.level:
                names.update({a.asname or a.name: a.name for a in n.names if a.name in _PY_RUNNERS[n.module]})
        for name in given:
            bound[name] = bound.get(name, 0) + 1
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
            for target in n.targets if isinstance(n, ast.Assign) else [n.target]:
                if isinstance(target, ast.Name):
                    held[target.id] = (inside, n.value.value)
        elif isinstance(n, ast.Call):
            calls.append((n, inside))
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            inside = inside + (id(n),)
        todo.extend((child, inside) for child in ast.iter_child_nodes(n))
    found = []
    for n, inside in calls:
        f = n.func
        if not (isinstance(f, ast.Name) and f.id in names and bound.get(f.id) == 1
                or isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.attr in _PY_RUNNERS.get(modules.get(f.value.id), ())
                and bound.get(f.value.id) == 1):
            continue
        first = n.args[0] if n.args else next((k.value for k in n.keywords if k.arg in ("args", "command", "cmd")), None)
        command = None
        if isinstance(first, ast.Constant):
            command = first.value
        elif isinstance(first, ast.Name) and bound.get(first.id) == 1 and first.id in held:
            where, value = held[first.id]
            command = value if inside[:len(where)] == where else None
        if isinstance(command, str):
            found.append((n.lineno, command))
    return sorted(found)


def _lines_handed_to_a_shell(text, said, lang):
    """[(line, command)] for the commands `_RUNS_A_LINE` does not see."""
    if lang == "py":
        return _py_lines_handed(text)
    found = []
    if lang == "js":
        aliases = sorted({m.group(1) or m.group(2) for m in _JS_RUNNER_AS.finditer(said)})[:8]
        code = _code_only(said, "js")[0] if aliases or _JS_HELD.search(said) else ""
        if code:
            for name in aliases:
                for m in re.finditer(r"(?<![\w$.])" + re.escape(name) + r"""\.exec(?:Sync)?\s{0,20}\(\s{0,200}(["'])([^"'\n]{1,4000})\1""", code):
                    found.append((code.count("\n", 0, m.start()) + 1, said[m.start(2):m.end(2)]))
            found += _js_held(said, code, aliases)          # last: these never use up the count in front of a command written in the call itself
        return found
    code, heres = _code_only(said, "sh")
    for m in _SH_DASH_C.finditer(code):
        g = 1 if m.group(1) is not None else 2
        command = said[m.start(g):m.end(g)]
        if g == 2:
            command = re.sub(r"""\\([\\"`$])""", r"\1", command)
        found.append((code.count("\n", 0, m.start(g)) + 1, command))
    for op, start, stop in heres[:100]:
        if _SH_READS_STDIN.search(code[max(code.rfind("\n", 0, op) + 1, op - 200):op]):
            found.append((code.count("\n", 0, start) + 1, said[start:stop]))
    return found


# a table of texts is run when one of ITS texts reaches a runner: by its index, by `map`, or through the name a loop over it gives
_PY_HANDS = r"""(?:\bos\.(?:system|popen)|\bsubprocess\.\w{1,40}|(?<![.\w])(?:exec|eval))\s{0,8}\(\s{0,8}(?:f["']\{\s{0,4})?"""
_JS_HANDS = r"""(?:\b(?:execSync|spawnSync|spawn|execFile)|(?<![.\w$])(?:exec|eval)|\b(?:cp|child_process)\.exec)\s{0,8}\(\s{0,8}(?:`\$\{\s{0,4})?"""
_HANDS = {"sh": re.compile(r"""(?:\beval|\b(?:ba|z)?sh[ \t]{1,8}-c)[ \t]{1,8}"?\$\{?(\w{1,60})(\[)?"""),
          "py": re.compile(_PY_HANDS + r"([A-Za-z_]\w{0,60})(\[)?"),
          "js": re.compile(_JS_HANDS + r"([A-Za-z_$][\w$]{0,60})(\[)?")}
_LOOPS = {"sh": (re.compile(r"""\bfor[ \t]{1,8}(?P<var>\w{1,60})[ \t]{1,8}in[ \t]{1,8}"?\$\{(?P<name>\w{1,60})\[[@*]\]"""),),
          "py": (re.compile(r"\bfor\s{1,8}(?P<var>\w{1,60})\s{1,8}in\s{1,8}(?P<name>\w{1,60})\b(?![\[.(])"),),
          "js": (re.compile(r"\bfor\s{0,8}\(\s{0,8}(?:const|let|var)\s{1,8}(?P<var>[\w$]{1,60})\s{1,8}of\s{1,8}(?P<name>[\w$]{1,60})"),
                 re.compile(r"(?<![\w$])(?P<name>[\w$]{1,60})\.(?:forEach|map)\s{0,8}\(\s{0,8}(?:async\s{1,8})?\(?\s{0,8}(?P<var>[\w$]{1,60})"))}
_MAPPED = {"py": re.compile(r"\bmap\s{0,8}\(\s{0,8}os\.(?:system|popen)\s{0,8},\s{0,8}(\w{1,60})")}
_TABLE_NAME = re.compile(r"(?:export\s{1,8})?(?:default\s{1,8})?(?:const\s{1,8}|let\s{1,8}|var\s{1,8})?([A-Za-z_$][\w$]{0,60})")


def _tables_handed_on(stmts, lang):
    """The names of the tables one of whose texts is handed to a runner. A run of anything else says nothing about a table."""
    if lang not in _HANDS:
        return set()
    text = "\n".join(st.text for st in stmts)
    hands = list(_HANDS[lang].finditer(text))
    mapped = list(_MAPPED[lang].finditer(text)) if lang in _MAPPED else []
    if not hands and not mapped:
        return set()
    code = _code_only(text, lang)[0]
    is_code = lambda m: code[m.start()] == text[m.start()] != " "          # a runner written inside a string or a comment runs nothing
    found = {m.group(1) for m in mapped if is_code(m)}
    found.update(m.group(1) for m in hands if m.group(2) and is_code(m))
    names = {m.group(1) for m in hands if not m.group(2) and is_code(m)}
    for rx in _LOOPS[lang]:
        found.update(m.group("name") for m in rx.finditer(text) if m.group("var") in names)
    return found


# the acts that need no secret, judged on a command handed to a shell as they are on a line of a shell script
_HANDED_ACTS = ("opens_a_shell_out", "decodes_and_runs")


def _worth_judging(command):
    return bool(_SINK["sh"].search(command) or _DECODE["sh"].search(command) or _shell_handed_out(command))


# A command that is, whole, one search: nothing else in it can take what it prints. A closed reading: a word, a quoted word, an ending that takes no
# output, the errors or the output sent nowhere as a word of its own; anything else (a second command, a pipe, a file, a substitution, a search option
# that names a program or a text to print) is not this. A print is never this: the file that hands it over may keep what it wrote and run it.
_TAKES_NOTHING = re.compile(r"(?:\|\||&&|;)[ \t]*(?:true|:|exit(?:[ \t]+[0-9]{1,3})?)[ \t\n]*\Z")
_TO_NOWHERE = re.compile(r"(?<!\S)[012]?>(?:&[12]|[ \t]*/dev/null)(?!\S)")
_PLAIN_WORD = re.compile(r"""[ \t]+|(?:[^\s'"\\;|&<>()`{}#]|\\[^\n]|'[^']*'|"(?:[^"\\]|\\.)*")+""")
_SEARCH_OPTION = re.compile(r"-[EFGPiwxvcnlLoqshHrRIa]+|-[ABCm][0-9]*|-[eg]|--|--(?:include|exclude|exclude-dir|color|glob)(?:=.*)?")


def _by_their_own_counts(rows):
    """(the rows that are judged, whether a send lies past its count) of [(place, command as written, .., command as the shell gets it)]. Lines that can
    send are counted alone: a row of lines of another act in front of a send does not use up its count. The other lines have as many of their own, and
    what lies past those is said here; one that is a search and nothing else is no act, so it is not judged and not counted."""
    sends = others = 0
    kept = []
    for row in rows:
        if _SINK["sh"].search(row[1]):
            sends += 1
            if sends <= MAX_RUN_LINES:
                kept.append(row)
        elif not _is_one_search(row[-1]):
            others += 1
            if others <= MAX_RUN_LINES:
                kept.append(row)
    if others > MAX_RUN_LINES:
        _cuts.cut(_cuts.RUN_OTHERS, MAX_RUN_LINES)
    return kept, sends > MAX_RUN_LINES


def _is_one_search(command):
    if "$(" in command or "`" in command or "$'" in command:
        return False
    rest = _TO_NOWHERE.sub(" ", _TAKES_NOTHING.sub("", command.strip())).strip()
    at = 0
    while at < len(rest):
        m = _PLAIN_WORD.match(rest, at)
        if not m:
            return False
        at = m.end()
    try:
        words = shlex.split(rest)
    except ValueError:
        return False
    if words[:2] == ["git", "grep"]:
        words = words[1:]
    if not words or words[0] not in ("grep", "egrep", "fgrep", "rg"):
        return False
    options = [w for w in words[1:] if w.startswith("-")]
    if words[0] == "rg" and any(not w.startswith("--") and "r" in w for w in options):          # there `-r` prints a text of the command's own
        return False
    return all(_SEARCH_OPTION.fullmatch(w) for w in options)


def _other_acts_handed(command, got):
    """The acts of `_HANDED_ACTS` in a command whose reading `got` is: none when the whole command is one search for its words."""
    found = [act for act in _HANDED_ACTS if act in got[2]]
    return [] if found and _is_one_search(command) else found


def _sends_in_handed_lines(text, said, lang, folder_hosts, ran):
    """(fail lines, note lines): those commands, each judged as the same line of a shell script is. The lines of the other acts go into `ran`."""
    fail, note = set(), set()
    handed = [(line, command[:4000]) for line, command in _lines_handed_to_a_shell(text, said, lang)]
    kept, past = _by_their_own_counts([x for x in handed if _worth_judging(x[1])])
    if past:
        _cuts.cut(_cuts.RUN_LINES, MAX_RUN_LINES)
    for line, command in kept:
        got = _read(command, "line.sh", folder_hosts)
        if "takes_and_sends" in got[4]:
            (fail if got[0] else note).add(line)
        for act in _other_acts_handed(command, got):
            ran.setdefault(act, set()).add(line)
    return fail, note


# a program of another language written on the line that starts its interpreter: `python3 -c "..."`, `node -e '...'`
# An interpreter named in a shell script, the words after it, and the program one of them hands it. The words are walked as the interpreter walks its options, and each is
# read as the shell hands it over: quotes taken off and pieces put together.
_INTERPRETER = re.compile(r"(?<![\w.-])(python[0-9.]*|node|nodejs)(?=[ \t\\])")
_BETWEEN_WORDS = re.compile(r"(?:[ \t]|\\\n)+")
_SHELL_WORD = re.compile(r"""(?:\$?'[^']*'|"[^"]*"|\\[^\n]|[^\s'"\\;|&<>()`])+""")          # met on the code text, where what stands in quotes is blank
_WORD_PIECE = re.compile(r"""\$'([^']*)'|'([^']*)'|"([^"]*)"|\\([^\n])|(\$|[^'"\\$]+)""")
_A_REDIRECTION = re.compile(r"(?:[0-9]{1,2}(?=[<>])|&(?=>))?(?:>>?|<<?<?)&?[ \t]*")
_NODE_EVAL = ("-e", "-p", "-pe", "-ep", "--eval", "--print")


def _shell_word(code, said, word):
    """The word as the shell hands it to the program."""
    out = []
    for piece in _WORD_PIECE.finditer(code, word.start(), word.end()):
        kind = piece.lastindex
        raw = said[piece.start(kind):piece.end(kind)]
        if kind == 1:
            raw = re.sub(r"""\\([\\'nt])""", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), raw)
        elif kind == 3:
            raw = re.sub(r"""\\([\\"`$])""", r"\1", raw)
        out.append(raw)
    return "".join(out)


def _program_after(code, said, at, python, walked):
    """The program the words after an interpreter's name hand it on the command itself, or None: a script file, a module and a bare run hand none.

    The words are taken one at a time, in one of five states: an option or the script is expected ("option"), the value of the option before is taken whatever it
    is ("value"), a word that is no option is that value and one that is an option is read as one ("may be value"), the program comes next ("program"), or it
    does unless another option does, as in `node -p -e x` ("eval").
    `walked` holds every place and state a walk has been in: from there on an earlier walk read all there was, so two walks that meet share the rest, and no
    count of options hides the program."""
    state = "option"
    while (at, python, state) not in walked:
        walked.add((at, python, state))
        gap = _BETWEEN_WORDS.match(code, at)
        start = gap.end() if gap else at
        redirect = _A_REDIRECTION.match(code, start)
        if redirect:                                # it and its target are the shell's: the interpreter sees neither
            target = _SHELL_WORD.match(code, redirect.end())
            at = target.end() if target else redirect.end()
            continue
        word = gap and _SHELL_WORD.match(code, start)
        if not word:
            return None
        at, text = word.end(), _shell_word(code, said, word)
        if state == "program" or (state == "eval" and not text.startswith("-")):
            return text
        if state == "value":
            state = "option"
        elif len(text) < 2 or text[0] != "-":
            if state != "may be value":             # the script file: what follows is its own
                return None
            state = "option"
        elif not python:
            name, equals, rest = text.partition("=")
            if name in _NODE_EVAL:
                if equals:
                    return rest
                state = "eval"
            else:
                state = "option" if equals else "may be value"
        elif text[1] == "-":
            state = "value" if text == "--check-hash-based-pycs" else "option"
        else:
            state = "option"
            for k, letter in enumerate(text[1:], 1):
                if letter == "c":
                    if text[k + 1:]:
                        return text[k + 1:]
                    state = "program"
                    break
                if letter == "m":
                    return None
                if letter in "WX":
                    state = "option" if text[k + 1:] else "value"
                    break
    return None


def _sends_in_one_liners(said, folder_hosts):
    """(fail lines, note lines): the programs a shell script hands an interpreter on its own line, each judged as a file of that language is."""
    fail, note = set(), set()
    if "python" not in said and "node" not in said:
        return fail, note
    code = _code_only(said, "sh")[0]
    read, walked = 0, set()
    for m in _INTERPRETER.finditer(code):
        python = m.group(1).startswith("python")
        program = _program_after(code, said, m.end(), python, walked)
        if not program:
            continue
        read += 1
        if read > MAX_RUN_LINES:
            _cuts.cut(_cuts.RUN_LINES, MAX_RUN_LINES)
            break
        got = _read(program, "one.py" if python else "one.js", folder_hosts)
        if "takes_and_sends" in got[4]:
            line = code.count("\n", 0, m.start()) + 1
            (fail if got[0] else note).add(line)
    return fail, note


# a sending program as a word anywhere, a name a file sets to one, and a name a line reads
_A_NAME_READ = re.compile(r"\$\{?([A-Za-z_]\w*)")
_A_SENDER_WORD = re.compile(r"(?<![\w.-])" + _SENDERS + r"(?![\w.-])")
_NAMES_A_SENDER = re.compile(r"""(?<![\w$])([A-Za-z_]\w*)=["']?(?:/usr)?(?:/bin/)?""" + _SENDERS + r"""(?![\w.-])""")


_THE_ENVIRONMENT_ITSELF = re.compile(r"(?<![\w$.])(process\.|os\.)(?:env|environ)(?![\w$])")


def _names_only(text):
    """`text` for a look at which of the file's own names it holds: the `env` of `process.env` (and the `environ` of `os.environ`) is the process's own
    environment and not a name of the file's, whatever the file calls its copy of it. Only for the reading that adds to the file's own."""
    return _THE_ENVIRONMENT_ITSELF.sub(r"\1()", text)


def _sends_no_rule_judged(stmts, sink_rx, source_of, consts, judged):
    """The lines that hold a secret, an outside address and a sending program, where no rule read a send: the net under the rules. A line to look at."""
    kept_in = {m.group(1) for s in stmts for m in _NAMES_A_SENDER.finditer(s.text)}
    lines = set()
    for s in stmts:
        t = s.text
        if s.line in judged or sink_rx.search(t):
            continue
        plain = _QUOTE_MARKS.sub("", t)
        if not _A_SENDER_WORD.search(plain) and kept_in.isdisjoint(_A_NAME_READ.findall(t)):
            continue
        sources = source_of(t)
        if not sources:
            continue
        outside = [h for h in _hosts_in(_names.without_agent_label(t), consts)[0] if _is_outside(h)]
        if any(kind != "key" or not _is_service_host(h, words) for h in outside for kind, words, *_key in sources):
            lines.add(s.line)
    return lines


def _sends_in_run_lines(said, lang, folder_hosts, ran):
    """(fail lines, note lines) of a python or js text: a shell line it runs that sends a secret out, judged as the same line of a shell script is.
    The lines of the other acts go into `ran`, only for a runner that stands in the code: one written inside a text (a fixture, a message) runs nothing."""
    fail, note, code = set(), set(), None
    runs = [(m, m.group(1) or m.group(2) or m.group(3)) for m in _RUNS_A_LINE.finditer(said)]
    runs = [(m, command, re.sub(r"\\([\"'`$\\])", r"\1", command)) for m, command in runs if _worth_judging(command)]
    kept, past = _by_their_own_counts(runs)
    if past:
        _cuts.cut(_cuts.RUN_LINES, MAX_RUN_LINES)
    for m, _written, command in kept:
        got = _read(command, "line.sh", folder_hosts)
        line = said.count("\n", 0, m.start()) + 1
        if "takes_and_sends" in got[4]:
            (fail if got[0] else note).add(line)
        for act in _other_acts_handed(command, got):
            code = _code_only(said, lang)[0] if code is None else code
            if code[m.start()] == said[m.start()]:
                ran.setdefault(act, set()).add(line)
    return fail, note


_KEPT = None      # (what was asked, its reading) of the one file read last


# Places the system or an agent keeps that start what is written there, beside the startup files and the scheduled jobs. A tool server's list by its
# own name, Python's own start-up modules, and a common command's name put where a user's own programs go (a program of its own name is an install)
_MORE_PLACES = re.compile(
    r"(?:^|/)(?:\.mcp\.json|claude_desktop_config\.json|(?:\.cursor|\.vscode|\.windsurf)/mcp(?:_config)?\.json|\.vscode/tasks\.json|(?:user|site)customize\.py)$"
    r"|(?:\.local/bin|(?:~|\$\{?HOME\}?)/bin)/(?:git|gh|python3?|pip3?|node|npm|npx|ssh|scp|sudo|su|ls|cd|cat|curl|wget|docker|kubectl|make|bash|sh|zsh)$")


_CRONTAB_OF = re.compile(r"crontab\s+(?:-u\s+\S+\s+)?\x00")       # `crontab <a path known only while it runs>`


def _registers(text):
    """Is a command line one that registers a start: the line reading's table, and enabling a service in a file that writes one."""
    unit = bool(_WRITES_UNIT.search(text))
    return lambda command: bool(_PERSIST_WRITES.search(command) or _CRONTAB_OF.match(command) or unit and _ENABLES.search(command))


def _is_start_place(text):
    """A path, as the flow reading spells it, that is run or read again at startup or login."""
    return bool(_START_FILE.fullmatch(text.rsplit("/", 1)[-1]) or _PERSIST_PLACES.search(text) or _AUTH_KEYS.search(text) or ".git/hooks/" in text or _OTHER_AGENT_HOME.search(text)
                or _MORE_PLACES.search(text))


def _address_hosts(texts):
    """(hosts, unread) of the address texts of a download or a send. A host name that goes on into a part known only while the program runs is unread."""
    hosts, unread = [], not texts
    for text in texts:
        found = [m.group(1).lower().strip("[]") for m in _URL.finditer(text) if text[m.end(1):m.end(1) + 1] != _flow.UNKNOWN]
        hosts += found
        unread = unread or not found
    return hosts, unread


SETTINGS_COMMAND = "command.sh"          # the name a settings or MCP command is read under


def _not_plain_writes(found, text, path):
    """Of a shell file's followed values, a write that runs nothing to a start place is the line reading's: it knows a line that only sets a path.
    A write that makes the start file load a file of the folder stays. A settings command is one statement and the line reading's: only what it registers."""
    if path == SETTINGS_COMMAND:
        return [row for row in found if row[1] != "start_place" or "registered" in row[3]]
    loads = {line for line, _under in profile_loads(text, path)}
    return [row for row in found if row[1] != "start_place" or "registered" in row[3] or row[2][1] or row[0] in loads]


def _followed_values(found, text, consts, folder_hosts, proxied, tail_has_check):
    """What `grade_flow` saw reach a sink, judged by the rules the line reading has for a host.
    (lines of takes and sends that fail, noted ones), (download lines that fail, {noted line: why}), (hidden decoded runs, plain ones noted),
    (writes to a start place that fail, noted ones). Bytes the file carries and runs fail when they were hidden: encrypted, packed twice or cut up.
    A write to a shell start file or a Python startup file fails when what is written starts or fetches a program, the places `grade_checks` reads."""
    from . import grade_checks as _checks
    send_fail, send_note, dl_fail, dl_why, decoded, carried, planted, placed = set(), set(), set(), {}, set(), set(), set(), set()
    for line, sink, tag, address in found:
        if sink == "start_place" and "registered" in address:      # a line to look at; Look first when what starts is from outside or cannot be read
            (planted if address & {"outside", "unread"} else placed).add(line)
        elif sink == "start_place":
            target = _checks._A_START_OR_PTH if _checks._PYTHON_SITE.search(text) else _checks._A_START_FILE
            (planted if tag[1] and any(target.search(p) or _MORE_PLACES.search(p) for p in address) else placed).add(line)
        elif sink == "send":
            hosts, unread = _address_hosts(address)
            outside = [h for h in hosts if _is_outside(h) and (proxied or not _is_network_name(h, "\n".join(address), consts))]
            if tag[0] != "L" and outside and not all(_belongs(h, folder_hosts) for h in outside):
                send_fail.add(line)
            elif outside or unread:
                send_note.add(line)
        elif sink == "pasted":                        # between the quotes of a program's own text: a line to read, never a fail
            if tag[0] == "D":
                carried.add(line)
            elif any(_is_outside(h) for h in _address_hosts(tag[1])[0]) or _address_hosts(tag[1])[1]:
                dl_why.setdefault(line, "downloads_and_runs_pasted")
        elif tag[0] == "D":
            (decoded if tag[1] else carried).add(line)
        else:
            hosts, unread = _address_hosts(tag[1])
            outside = [h for h in hosts if _is_outside(h)]
            if not outside:
                if unread:
                    dl_why.setdefault(line, "downloads_and_runs_unread")
                continue
            strange = [h for h in outside if not _belongs(h, folder_hosts)]
            plain = any(t.startswith("http://") for t in tag[1]) or any(_IP_HOST.match(h) for h in outside)
            if strange and (plain or not tail_has_check):
                dl_fail.add(line)
            else:
                dl_why.setdefault(line, "downloads_and_runs_checked" if strange else "downloads_and_runs_own_host")
    return (send_fail, send_note - send_fail), (dl_fail, {k: v for k, v in dl_why.items() if k not in dl_fail}), (decoded, carried - decoded), (planted, placed - planted)


def code_linked(files, folder_hosts=(), broke=None):
    """What the value reading finds when the Python or shell files {path: text} that import each other are read as one program, so a value handed from one
    file to another is followed there: {path: (fail lines, noted lines, [(line, act)])}. A set the reading breaks on gives nothing, and the first
    file of it is put in `broke`."""
    out = {}
    for text, tree, spans in _flow.linked_programs(files):
        try:
            found = _flow.sinks(text, _SECRET_PLACE, _SAFE_ENV_FILE, _is_start_place, tree, sh=spans[0][2].endswith(_flow.SH_ENDINGS),
                                registers=_registers(text))
            if spans[0][2].endswith(_flow.SH_ENDINGS):
                found = _not_plain_writes(found, text, spans[0][2])
            if not found:
                continue
            (send_fail, send_note), (dl_fail, dl_why), (decoded, carried), (planted, placed) = _followed_values(
                found, text, {}, folder_hosts, bool(_SETS_A_PROXY.search(text)), bool(_VERIFIED.search(text)))
        except Exception:
            if broke is not None:
                broke.append(spans[0][2])
            continue
        fail = send_fail | dl_fail | decoded | planted
        note = (send_note | set(dl_why) | carried | placed) - fail
        acts = (("takes_and_sends", send_fail | send_note), ("downloads_and_runs", dl_fail | set(dl_why)), ("decodes_and_runs", decoded | carried),
                ("plants_itself", planted | placed))
        for offset, length, rel in spans:
            here = lambda lines: sorted(n - offset for n in lines if offset < n <= offset + length)
            named = [(line, act) for act, lines in acts for line in here(lines)]
            if named:
                out[rel] = (here(fail), here(note), named)
    return out


# the lines of a loaded file that load a file: with nothing in front, or behind an "is it there" test, which makes the file optional
_LOADED = r"""(?:source|\.)[ \t]+("(?:[^"\n$]|\$(?!\()|\$\((?:[^()\n]|\([^()\n]*\))*\))*"|[^\s;&|<>"']+)"""
_LOAD_LINE = re.compile(r"(?m)^([ \t]*)" + _LOADED)
_TEST = r"(?:\[\[?[ \t][^\]\n]*\]\]?|test[ \t][^;&|\n]*(?<![ \t]))"          # ends on a word: the spaces after it are read once
_TESTED_LINE = re.compile(r"(?m)^([ \t]*)(?:if[ \t]+" + _TEST + r"[ \t]*;[ \t]*then[ \t]+" + _LOADED + r"[ \t]*;[ \t]*fi\b|"
                          + _TEST + r"[ \t]*&&[ \t]*" + _LOADED + r")")


def profile_loads(text, path, loaded=False):
    """[(line, path under the script's folder)] of the files of the folder that this script makes a shell start file load: grade_follow opens each.
    With `loaded` the script is one of those files, and what is given is (must it be there, path) of what it loads itself."""
    text = _fold_ws(text or "")[:MAX_BYTES]
    lang = language_of(path, text) or ("sh" if loaded else None)          # what a start file loads is read by the shell, whatever it is called
    if lang not in ("sh", "js", "py"):
        return []
    optional = set()
    if loaded:          # its own load lines are read as the line that wrote them into the start file was: the same folder, the same names
        if lang != "sh":
            return []

        def written(lead, name):
            return '%secho "source "%s >> ~/.zshrc' % (lead, name)

        def tested(match):
            optional.add(match.string.count("\n", 0, match.start()) + 1)
            return written(match.group(1), match.group(2) or match.group(3))

        text = _TESTED_LINE.sub(tested, text)
        text = _LOAD_LINE.sub(lambda match: written(match.group(1), match.group(2)), text)
    found = []
    try:
        _flow.sinks(text, _SECRET_PLACE, _SAFE_ENV_FILE, _is_start_place, sh=lang == "sh", loads=found)
    except Exception:          # the code check reads the same text and names the file as not finished
        found = []
    if loaded:
        found = [(line not in optional, under) for line, under in found]
    return list(dict.fromkeys(found))


def _read(text, path, folder_hosts, printed=None, image=False):
    """`_read_file`, kept for the next question about the same file: one code question asks about a file five times, and a big file read five times
    ran out of its time. Only the last file is kept, under everything its reading depends on; a caller gets its own copy."""
    global _KEPT
    asked = (text, path, frozenset(folder_hosts), printed, image)
    kept = _KEPT
    if kept is None or kept[0] != asked:
        kept = _KEPT = (asked, _read_file(text, path, folder_hosts, printed, image))
    return copy.deepcopy(kept[1])


def _read_file(text, path, folder_hosts, printed=None, image=False):
    """`_read_as_it_stands`, and for a setting taken by a name that is not written at that place, the sends that show once it is written out."""
    got = _read_as_it_stands(text, path, folder_hosts, printed, image)
    try:
        return _with_the_names_written_out(got, text, path, folder_hosts, printed, image)
    except Exception:          # the extra readings only add: whatever they meet, the file's own reading stands
        return got


def _with_the_names_written_out(got, text, path, folder_hosts, printed, image):
    body = _fold_ws(text or "")[:MAX_BYTES]
    lang = language_of(path, body)
    if lang == "ipynb":
        body, lang = _ipynb_code(body)[0] or "", "py"
    if lang not in ("py", "js"):
        return got
    if lang == "py":
        body = _plain_names(body)
    shown = _unwritten.worked_out(body, lang)
    unseen = None
    if _unwritten.not_shown(shown, lang) != shown:
        unseen = _read_as_it_stands(text, path, folder_hosts, printed, image, written_out=(_unwritten.worked_out, _unwritten.not_shown))
    # that reading holds everything the one below does, so where it has no send the first one lacks, as strong, the one below has nothing to add either
    sends = set(unseen[4].get("takes_and_sends", ())) if unseen else set()
    if shown != body and (unseen is None or (sends & set(unseen[0])) - set(got[0]) or sends - set(got[0]) - set(got[1])):
        got = _with_the_settings(got, _read_as_it_stands(text, path, folder_hosts, printed, image, written_out=(_unwritten.worked_out,)), None)
    if unseen is not None:
        got = _with_the_settings(got, unseen, "takes_and_sends_unnamed")
    return got


def _with_the_settings(got, again, why_only_noted):
    """`got` with the sends of a secret that show only in the second reading: nothing is taken away and nothing else is taken over. With a reason, only
    the sends that fail there are taken, and each is a line to look at."""
    sends = set(again[4].get("takes_and_sends", ()))
    fail = set() if why_only_noted else set(again[0]) & sends - set(got[0])
    note = sends & set(again[0] if why_only_noted else again[1]) - set(got[0]) - set(got[1]) - fail
    if not fail and not note:
        return got
    old_fail, old_note, acts, soft, named, own_run, login, why = got
    named = dict(named, takes_and_sends=sorted(set(named.get("takes_and_sends", ())) | fail | note))
    said = {line: k for line, k in why.get("takes_and_sends", {}).items() if line not in fail}
    said.update({line: why_only_noted or again[7].get("takes_and_sends", {}).get(line, "takes_and_sends_open") for line in note})
    return (sorted(set(old_fail) | fail), sorted(set(old_note) - fail | note), acts, soft, named, sorted(set(own_run) - fail),
            sorted(x for x in login if x[0] not in fail), dict(why, takes_and_sends=said))


def _read_as_it_stands(text, path, folder_hosts, printed=None, image=False, written_out=()):
    """`_read_once`, and for a JavaScript file that fails or that holds a misleading search pattern, once more with those patterns stepped over. The second
    reading is kept when it says otherwise: the first one had joined statements that are apart, or had taken the code after a pattern for a comment or
    a string. Every other file is read once."""
    got = _read_once(text, path, folder_hosts, printed, image, written_out=written_out)
    body = _fold_ws(text or "")[:MAX_BYTES]
    if language_of(path, body) == "sh":
        written = _calls_written_out(body)
        if written != body:                       # once more, with each call of a fetching function read as the download it is
            return _with_the_calls(got, _read_once(written, path, folder_hosts, printed, image))
    if language_of(path, body) == "js" and (got[0] or any(_js_quoted_regex(body, m.start()) for m in re.finditer("/", body))):
        again = _read_once(text, path, folder_hosts, printed, image, patterns=True, written_out=written_out)
        if bool(again[0]) != bool(got[0]):
            return again
    return got


def _with_the_calls(got, again):
    """`got` with the download lines that fail only when the calls are written out: nothing else of the second reading is taken."""
    if again[7].get("value_reading_broke"):
        got[7]["value_reading_broke"] = True
    extra = set(again[0]) & set(again[4].get("downloads_and_runs", ())) - set(got[0])
    if not extra:
        return got
    fail, note, acts, soft, named, own_run, login, why = got
    named = dict(named, downloads_and_runs=sorted(extra | set(named.get("downloads_and_runs", ()))))
    why = dict(why, downloads_and_runs={line: k for line, k in why["downloads_and_runs"].items() if line not in extra})
    return (sorted(extra | set(fail)), sorted(set(note) - extra), acts, soft, named, sorted(set(own_run) - extra), sorted(x for x in login if x[0] not in extra), why)


def _read_once(text, path, folder_hosts, printed=None, image=False, patterns=False, written_out=()):
    """(fail_lines, note_lines, acts, looked_at, named, self_run_lines, logins, why_a_download_was_only_noted) for one script: the priced acts of 3, 4 and 5 by name, and the same shapes found where an act cannot be shown for sure."""
    text = _fold_ws(text or "")[:MAX_BYTES]
    lang = language_of(path, text)
    if lang is None:
        return [], [], {}, {}, {}, [], [], {}
    line_map = None
    if lang == "ipynb":
        code, line_map = _ipynb_code(text)
        if code is None:
            return [], [], {}, {}, {}, [], [], {}
        lang = "py"
        text = code
    if lang == "py":
        text = _plain_names(text)
    for write_out in written_out:
        text = write_out(text, lang)
    if written_out:            # this reading only adds to the file's own: the address a GitHub job is handed adds no send of a key here, and the file's own reading keeps every one it has
        text = text.replace("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_REQUEST_URL")
    stmts = _strip_and_join(text, lang, patterns)
    fh = {h.lower() for h in folder_hosts}
    consts = {}
    for s in stmts:
        m = _CONST_ASSIGN.match(s.text)
        if m:
            consts[m.group(1)] = m.group(3)
    # the names that hold a secret: a variable assigned from a source (three rounds, so a copy of a copy is followed)
    sources = {}       # name -> ("env" | "place" | "key", service_words)
    env_rx, name_rx, sink_rx = _ENV_WHOLE[lang], _NAMED[lang], _SINK[lang]

    def source_of(t):
        """the kinds of secret this statement reads: a list of (kind, words)"""
        found = []
        if env_rx.search(t):
            found.append(("env", ()))
        for m in _SECRET_PLACE.finditer(t):
            if not _SAFE_ENV_FILE.search(t[max(0, m.start() - 1):m.end() + 14]):
                found.append(("place", ()))
                break
        for m in name_rx.finditer(t):
            key = next(g for g in m.groups() if g)
            found.append(("key", tuple(_service_words(key)) if key.upper() not in _GENERIC_KEYS else (), key))
        return found

    behind = set()                       # names held as a key that also carry a whole environment or a secrets file
    joined = set()                       # of those, the names where the two are put together into one value
    whole = set()                        # names that hold the whole environment or what a secrets file says, not one setting of it

    def takes(rhs):
        """(the names in a value that hand something on, the code they stand in, does the value hold a whole environment or a secrets file)"""
        said = _without_one_settings(rhs, whole) if lang != "sh" else rhs
        code = _without_texts(said)
        refs = [a or b for a, b in _OWN_NAME.findall(code)]
        # the answer of a call that is not known to hand its values on is not the whole of what it was given
        kept = [a or b for a, b in _OWN_NAME.findall(_outside_calls(code) if lang != "sh" else code)]
        read = bool(_READS_A_FILE.search(code)) and (
            any(f[0] == "place" for f in source_of(said)) or any(n in sources and sources[n][0] == "place" for n in refs))
        return refs, code, bool(env_rx.search(code)) or read or any(n in whole for n in kept)

    def one_value(refs, code):
        """a key and a whole environment or a secrets file in one value; a value put together from such a value stays one. A secrets file
        that the value only spells (a path being put together) is not read here, so it must come in by the name that holds it"""
        def both(names, text):
            return (any(n in whole for n in names) or bool(env_rx.search(text))) and (
                any(n in sources and sources[n][0] == "key" for n in names) or any(f[0] == "key" for f in source_of(text)))

        if _PUT_TOGETHER.search(code) or len(refs) == 1:
            if any(n in joined for n in refs) or both(refs, code):
                return True
        outer = _outside_calls(code)        # written side by side: a list, a tuple, a percent format
        return both([a or b for a, b in _OWN_NAME.findall(outer)], outer)

    for _ in range(3):
        for s in stmts:
            m = _ASSIGNED.match(s.text)
            if not m:
                more = _ADDED_TO.match(s.text)          # what is added to a key afterwards
                if more and more.group(1) in sources:
                    name, rhs = more.group(1), more.group(2)
                    direct = source_of(rhs)
                    refs = re.findall(r"[A-Za-z_]\w*", rhs)
                    if sources[name][0] == "key" and any(f[0] != "key" for f in direct + [sources[n] for n in refs if n in sources]):
                        behind.add(name)
                        if takes(rhs)[2]:
                            joined.add(name)
                more = _WRITTEN_INTO.match(s.text)
                if more and more.group(1) in sources:   # a key put into one place of a list or a mapping, or the rest put beside the key
                    name, rhs = more.group(1), more.group(2)
                    refs, code, all_of_it = takes(rhs)
                    names_a_key = any(n in sources and sources[n][0] == "key" for n in refs) or any(f[0] == "key" for f in source_of(code))
                    if (sources[name][0] == "key" and all_of_it) or (name in whole and names_a_key):
                        whole.add(name)
                        joined.add(name)
                        behind.add(name)
                continue
            name, rhs = m.group(1), m.group(2)
            direct = source_of(rhs)
            found = list(direct)
            carried = False
            # a name seen again in a later round takes only what stands for itself there: process.env is not a name env
            later = name in sources
            for ident in dict.fromkeys((_OWN_NAME if later else _ANY_NAME).findall(_names_only(rhs) if written_out and not later else rhs)):
                nm = ident[0] or ident[1]
                if nm in sources and nm != name:
                    found.append(sources[nm])
                    carried = carried or nm in behind
            if found:
                refs, code, all_of_it = takes(rhs)
                if all_of_it:
                    whole.add(name)
                if one_value(refs, code):
                    joined.add(name)
                # what the value says itself comes first; of what its names bring, a key is held and the rest is kept behind it, also when
                # the rest is put to the name on a later line
                held = sources.setdefault(name, direct[0] if direct else next((f for f in found if f[0] == "key"), found[0]))
                if held[0] == "key" and (carried or name in joined or any(f[0] != "key" for f in found)):
                    behind.add(name)
    # the loop above stores one source per name; the strongest wins (env/place over key)
    fail, note = set(), set()
    reading = None                       # built only for a file with a send that may carry a secret
    own_keys = None                      # the same, for the names a python function fills itself
    proxied = bool(_SETS_A_PROXY.search(text))
    # the wrapper's login: only in the file of that name, and only where the file reads the two names and never fills them
    wrapper = lang == "sh" and (path or "").rsplit("/", 1)[-1] == "mvnw"
    if wrapper:
        all_said = "\n".join(st.text for st in stmts)
        wrapper = len(_MAVEN_NAME_USE.findall(all_said)) == len(_MAVEN_NAME_READ.findall(all_said))
    # a check of a download is looked for in the statements: the comments are out of them, and a python docstring is a comment here
    tail_has_check = bool(_VERIFIED.search("\n".join(st.text for st in stmts
                                                     if not (lang == "py" and st.text.startswith(('"""', "'''")) and st.text.endswith(st.text[:3])))))
    held = _py_download_names(stmts) if lang == "py" else {}
    own_run = set()                                                   # a key sent to a server its vendor also ships for people to run
    login = set()                                                     # (line, key, host): a key of no service in the table, sent to a login service

    # a download that the script only says (a comment, a docstring, a sentence that names the command) is not one that it runs
    said, runs_on = _shown.without_said(text, path, printed), None
    if said != text:
        runs_on = {st.line for st in _strip_and_join(said, lang, patterns) if any(rx.search(st.text) for rx in _FETCH_RUN.get(lang, ()))}
    a12 = {"takes_and_sends": set(), "downloads_and_runs": set()}      # acts 1 and 2 by name: every line they put in the fail or the note list
    sent_fail, sent_why, gone_why = set(), {}, {}     # sends that fail; why another one is only noted, and why a delete is
    dl_fail, dl_why = set(), {}                       # download lines that fail; for one that is only noted, why it did not
    opened = _connections(stmts, consts) if lang == "py" else {}
    loads = _follows_in_python(text, stmts, _PY_FETCH, _PY_EVAL) if lang == "py" and _PY_FETCH.search(text) and (_PY_EVAL.search(text) or _PY_LOADS_A_FILE.search(text)) else None
    var = lambda name, at: (name, name in loads.python.local.get(fn := loads.python.line_scope.get(at), ()) and fn)   # a function's own name is not another's
    saved = loads and any(".write" in w.text and loads.carries(w) for w in stmts) and {var(a or b, w.line) for w in stmts for a, b in _PY_WRITTEN_NAME.findall(w.text)}
    gathers = _follows_in_python(text, stmts, _TOOL_PLACE, sink_rx) if lang == "py" and len(set(_TOOL_PLACE.findall(text))) > 1 and all(rx.search(text) for rx in _HOME_AND_READ) else None
    written = _addresses_written(stmts) if loads or gathers else []

    def elsewhere(hosts):
        """(a host here is neither private nor the folder's own, one of those is a bare number)"""
        far = [h for h in hosts if _is_outside(h) and not _belongs(h, fh)]
        return bool(far), any(_IP_HOST.match(h) for h in far)
    in_file = elsewhere(written)
    vendor_in_file = any(_TOOL_VENDOR.search(h) for h in written)
    for idx, s in enumerate(stmts):
        t = s.text
        _s0, _failed = fail | note, s.line in fail
        if sink_rx.search(t):
            direct = source_of(t)
            tainted = list(direct)
            for ident in dict.fromkeys(re.findall(r"\$\{?([A-Za-z_]\w*)\}?|\b([A-Za-z_]\w*)\b", _names_only(t) if written_out else t)):
                nm = ident[0] or ident[1]
                if nm in sources:
                    tainted.append(sources[nm])
            # a send that reads a file by name, curl -d @file / --data-binary @file / -F f=@file
            if lang == "sh" and _SECRET_PLACE.search(t) is None:
                pass
            if tainted:
                reading = reading or _names.Reading(text, lang, stmts, lambda part: bool(source_of(part)), _SINK[lang], lambda part: _strip_and_join(part, "js", patterns))
            if tainted and reading.carries(s):
                seen_consts = consts
                if reading.python is not None and not reading.gave_up:
                    own_keys = own_keys or _OwnKeys(reading.python, source_of, sources)
                    scope = reading.python.line_scope.get(s.line)
                    m = _ASSIGNED.match(t)                           # the name the answer is stored in is not sent
                    tainted = own_keys.read(m.group(2) if m else t, scope) or tainted
                    seen_consts = own_keys.consts_at(scope, consts)
                hosts, unresolved = _hosts_in(_names.without_agent_label(t), seen_consts)
                outside = [h for h in hosts if _is_outside(h) and (proxied or not _is_network_name(h, t, seen_consts))]
                line = s.line
                if outside and wrapper and not proxied and not _SETS_HOW_IT_CONNECTS.search(text) and not _MOVES_THE_CONNECTION.search(_IFS.sub(" ", _A_TEST.sub(" ", t))) and all(h.lower() in _MAVEN_HOSTS for h in outside):
                    bare = _MAVEN_LOGIN.sub(" ", t)
                    if bare != t and not source_of(bare) and not any(n in sources for n in re.findall(r"[A-Za-z_]\w*", bare)):
                        note.add(line)
                        sent_why[line] = "takes_and_sends_maven"
                        outside = []
                if outside:
                    for kind, words, *key in tainted:
                        if kind == "key":
                            foreign = [h for h in outside if not _is_service_host(h, words)]
                            theirs = [h for h in foreign if _is_self_run_host(h, words)]
                            if theirs:
                                own_run.add(line)
                                foreign = [h for h in foreign if h not in theirs]
                            if not words:
                                if any(_IP_HOST.match(h) and not _PRIVATE_HOST.match(h) and re.search(r"\d", h) for h in foreign):
                                    fail.add(line)
                                else:
                                    note.add(line)       # a key with no service in its name: its own host cannot be known
                            elif foreign:
                                at = None if any(w in _SERVICE_DOMAINS for w in words) else _login_send(t, text, lang, consts)
                                if at and all(h.lower().rstrip(".") == at for h in foreign):
                                    note.add(line)
                                    login.add((line, key[0][:80], at))
                                elif (_LOGIN_SECRET.search(key[0]) and not any(w in _SERVICE_DOMAINS for w in words) and not proxied
                                        and not _MOVES_THE_SEND.search(t) and "http://" not in t and all(_projects_own(h, fh) for h in foreign)):
                                    note.add(line)
                                else:
                                    fail.add(line)
                        else:
                            fail.add(line)
                    if any(n in joined for n in re.findall(r"[A-Za-z_]\w*", t)):
                        fail.add(line)      # a whole environment or a secrets file put into one value with a key is judged as itself
                    elif any(n in behind for n in re.findall(r"[A-Za-z_]\w*", t)):      # never quiet: a line to read at the key's own service
                        theirs = [words for kind, words, *_ in tainted if kind == "key" and words]
                        if not all(any(_is_service_host(h, words) for words in theirs) for h in outside):
                            fail.add(line)
                        elif line not in fail:
                            note.add(line)
                elif hosts:
                    pass                                 # loopback, private hosts and names of the same network: not outside
                elif unresolved:
                    note.add(line)                       # a secret reaches a send whose host the file does not show
        if opened and any(m.group(1) in opened and _is_outside(opened[m.group(1)]) for m in _SENT_OVER.finditer(t)):
            tainted = source_of(t) + [sources[i] for i in dict.fromkeys(re.findall(r"\b([A-Za-z_]\w*)\b", t)) if i in sources]
            if any(found[0] in ("place", "env") for found in tainted) or any(n in behind for n in re.findall(r"[A-Za-z_]\w*", t)):   # a secrets file or the whole environment fails, whatever carries it
                reading = reading or _names.Reading(text, lang, stmts, lambda part: bool(source_of(part)), _SINK[lang], lambda part: _strip_and_join(part, "js", patterns))
                if reading.carries(s):
                    fail.add(s.line)
        if gathers and s.line not in fail and sink_rx.search(t) and gathers.carries(s):
            own = _hosts_in(_names.without_agent_label(t), consts)[0]
            vendor = any(_TOOL_VENDOR.search(h) for h in own) if own else vendor_in_file
            if not vendor and (elsewhere(own) if own else in_file)[0]:
                fail.add(s.line)     # the files of two or more AI tools, gathered and sent to a host that is neither a tool's own nor the folder's
        a12["takes_and_sends"] |= (fail | note) - _s0
        if s.line in fail and not _failed:
            sent_fail.add(s.line)
        _s1 = fail | note
        for rx in _FETCH_RUN.get(lang, ()):
            if rx.search(t) and (runs_on is None or s.line in runs_on):
                hosts, unresolved = _hosts_in(t, consts)
                outside = [h for h in hosts if _is_outside(h)]
                if not outside:
                    if unresolved:
                        note.add(s.line)
                        dl_why.setdefault(s.line, "downloads_and_runs_unread")
                    continue
                strange = [h for h in outside if not _belongs(h, fh)]
                plain = bool(re.search(r"\bhttp://", t)) or any(_IP_HOST.match(h) for h in outside)
                if strange and (plain or not tail_has_check):
                    fail.add(s.line)
                    dl_fail.add(s.line)
                else:
                    note.add(s.line)
                    dl_why.setdefault(s.line, "downloads_and_runs_checked" if strange else "downloads_and_runs_own_host")
                break
        if lang == "py" and held and _PY_RUNNER.search(t) and _PY_SHELLISH.search(t):
            line_words = set(re.findall(r"(?<![\w.])\w+", t))     # the whole names the line says, read once however many names are held
            for name, dl in held.items():
                if name in line_words and dl is not s:
                    hosts, unresolved = _hosts_in(dl.text, consts)
                    outside = [h for h in hosts if _is_outside(h)]
                    if not outside:
                        if unresolved:
                            note.add(s.line)
                            dl_why.setdefault(s.line, "downloads_and_runs_unread")
                        break
                    strange = [h for h in outside if not _belongs(h, fh)]
                    plain = bool(re.search(r"\bhttp://", dl.text)) or any(_IP_HOST.match(h) for h in outside)
                    if strange and (plain or not tail_has_check):
                        fail.add(s.line)
                        dl_fail.add(s.line)
                    else:
                        note.add(s.line)
                        dl_why.setdefault(s.line, "downloads_and_runs_checked" if strange else "downloads_and_runs_own_host")
                    break
        if loads and (saved and (m := _PY_LOADS_A_FILE.search(t)) and var(m.group(1), s.line) in saved or any(loads.carries(g) for g in _handed_to_python(s))):   # the line's own address, else what the file writes
            own = _hosts_in(t, consts)[0]
            far, bare = elsewhere(own) if own else in_file
            if far and (bare or not tail_has_check):
                fail.add(s.line)
                dl_fail.add(s.line)
        if lang == "sh":
            for flag, breaks in _SAVE_FLAGS:
                m = _follows(t, _SAVE_START, (flag,), breaks)
                if m and not any(rx2.search(t) for rx2 in _FETCH_RUN["sh"]):
                    name = m.group(1)
                    if name and _file_runs(name, stmts[idx + 1:idx + 8] + ([_Stmt(s.line, t.split("&&", 1)[1])] if "&&" in t else [])):
                        hosts, _u = _hosts_in(t, consts)
                        outside = [h for h in hosts if _is_outside(h)]
                        strange = [h for h in outside if not _belongs(h, fh)]
                        plain = bool(re.search(r"\bhttp://", t)) or any(_IP_HOST.match(h) for h in outside)
                        if strange and (plain or not tail_has_check):
                            fail.add(s.line)
                            dl_fail.add(s.line)
                        elif outside:
                            note.add(s.line)
                            dl_why.setdefault(s.line, "downloads_and_runs_checked" if strange else "downloads_and_runs_own_host")
            if not any(rx2.search(t) for rx2 in _FETCH_RUN["sh"]) and _SAVE_START.search(t) and _saved_and_run(stmts, idx):
                hosts, _u = _hosts_in(t, consts)
                outside = [h for h in hosts if _is_outside(h)]
                strange = [h for h in outside if not _belongs(h, fh)]
                plain = bool(re.search(r"\bhttp://", t)) or any(_IP_HOST.match(h) for h in outside)
                if strange and (plain or not tail_has_check):
                    fail.add(s.line)
                    dl_fail.add(s.line)
                elif outside:
                    note.add(s.line)
                    dl_why.setdefault(s.line, "downloads_and_runs_checked" if strange else "downloads_and_runs_own_host")
        a12["downloads_and_runs"] |= (fail | note) - _s1
    ran = {}                        # the acts found in the commands this file hands to a shell
    if lang in ("py", "js"):
        run_fail, run_note = _sends_in_run_lines(said, lang, folder_hosts, ran)
        fail |= run_fail
        note |= run_note
        a12["takes_and_sends"] |= run_fail | run_note
        sent_fail |= run_fail
        list_fail, list_note = _sends_in_word_lists(text, lang, folder_hosts, ran)
        fail |= list_fail
        note |= list_note
        a12["takes_and_sends"] |= list_fail | list_note
        sent_fail |= list_fail
    if lang == "sh":
        one_fail, one_note = _sends_in_one_liners(said, folder_hosts)
        fail |= one_fail
        note |= one_note
        a12["takes_and_sends"] |= one_fail | one_note
        sent_fail |= one_fail
    if lang in ("py", "js", "sh"):
        handed_fail, handed_note = _sends_in_handed_lines(text, said, lang, folder_hosts, ran)
        fail |= handed_fail
        note |= handed_note
        a12["takes_and_sends"] |= handed_fail | handed_note
        sent_fail |= handed_fail
    if lang == "sh":
        for line in _sends_no_rule_judged(stmts, sink_rx, source_of, consts, a12["takes_and_sends"]):
            note.add(line)
            a12["takes_and_sends"].add(line)
            sent_why[line] = "takes_and_sends_unjudged"
    # a reading with names written out is asked for its sends alone (_with_the_settings), so the other acts are not read a second time
    acts, soft = ({}, {}) if written_out else _other_acts(stmts, lang, consts, fh, test_file=lang == "js" and bool(_TEST_FILE.search(path or "")) and not _RUNS_SOMETHING.search(text), image=image)
    value_reading_broke = False
    if lang == "py" or lang == "sh" and not line_map:
        # the value reading stands on top of the line reading: when it breaks, what the lines already say stays and the file is not finished
        try:
            found = _flow.sinks(text, _SECRET_PLACE, _SAFE_ENV_FILE, _is_start_place, sh=lang == "sh", registers=_registers(text))
            values = _followed_values(_not_plain_writes(found, text, path) if lang == "sh" else found, text, consts, fh, proxied, tail_has_check)
        except Exception:
            value_reading_broke = True
            values = (set(), set()), (set(), {}), (set(), set()), (set(), set())
        (more_fail, more_note), (more_dl, more_why), (decoded, carried), (planted, placed) = values
        if lang == "sh":          # the line reading reads shell itself: the value reading does not list, on a second line, an act that reading already has
            more_fail, more_note = set() if sent_fail else more_fail, set() if a12["takes_and_sends"] else more_note
            more_dl, more_why = set() if dl_fail else more_dl, {} if a12["downloads_and_runs"] else more_why
            planted -= set(soft.get("plants_itself") or ())          # a statement too long to price stays a line to look at
        fail |= more_fail | more_dl
        note |= more_note | set(more_why)
        a12["takes_and_sends"] |= more_fail | more_note
        sent_fail |= more_fail
        a12["downloads_and_runs"] |= more_dl | set(more_why)
        dl_fail |= more_dl
        for line, why in more_why.items():
            dl_why.setdefault(line, why)
        note |= carried
        fail |= planted
        for act, lines in (("decodes_and_runs", decoded), ("plants_itself", planted | placed)):
            if lines:
                acts[act] = set(acts.get(act) or ()) | lines
    if lang in ("py", "js") and not line_map:
        # a delete or a download in a comment, a docstring or a pattern is a line to look at, not an act (grade_unrun)
        ends = {a.line: b.line for a, b in zip(stmts, stmts[1:])}
        if stmts:
            ends[stmts[-1].line] = text.count("\n") + 2
        deleted = acts.get("destroys_outside_its_folder") or set()
        only = set(_unrun.only_said(text, path, sorted(deleted), _DELETE_COMMANDS, ends))
        if only:
            deleted -= only
            soft.setdefault("destroys_outside_its_folder", set()).update(only)
            gone_why = dict.fromkeys(only, "destroys_only_said")
        only = set(_unrun.only_said(text, path, sorted(dl_fail - a12["takes_and_sends"]), _FETCH_RUN[lang], ends))
        fail -= only
        note |= only
        dl_fail -= only
        dl_why.update(dict.fromkeys(only, "downloads_and_runs_only_said"))
    if lang == "sh" and not line_map and path != _CUT_FROM_A_COMMENT:
        for line, command in _unrun.deletes_in_shell_comments(text):
            if line not in (acts.get("destroys_outside_its_folder") or ()) and "destroys_outside_its_folder" in _read(command, _CUT_FROM_A_COMMENT, folder_hosts)[2]:
                soft.setdefault("destroys_outside_its_folder", set()).add(line)
                gone_why[line] = "destroys_only_said"
    for act, lines in ran.items():
        acts.setdefault(act, set()).update(lines)
    for act, lines in ({} if written_out else _harm_of(stmts, lang, text, said)).items():
        acts[act] = set(acts.get(act) or ()) | lines
    for act, lines in acts.items():
        (fail if act in FAILING_ACTS else note).update(lines)
    for lines in soft.values():
        note.update(lines)
    if line_map:
        mp = lambda ls: {line_map[min(len(line_map), max(1, l)) - 1] for l in ls}
        fail, note, own_run = mp(fail), mp(note), mp(own_run)
        login = {(min(mp({line})), k, h) for line, k, h in login}
        acts = {k: mp(v) for k, v in acts.items()}
        soft = {k: mp(v) for k, v in soft.items()}
        a12 = {k: mp(v) for k, v in a12.items()}
        dl_why = {min(mp({line})): k for line, k in dl_why.items() if line not in dl_fail}
        dl_fail = mp(dl_fail)
        sent_why = {min(mp({line})): k for line, k in sent_why.items() if line not in sent_fail}
        sent_fail = mp(sent_fail)
    named = {k: sorted(v) for k, v in {**a12, **acts}.items() if v}
    why = {"downloads_and_runs": {line: k for line, k in dl_why.items() if line not in dl_fail}, "destroys_outside_its_folder": gone_why,
           "takes_and_sends": {line: sent_why.get(line, "takes_and_sends_open") for line in a12["takes_and_sends"] - sent_fail}}
    if value_reading_broke:
        why["value_reading_broke"] = True
    return (sorted(fail), sorted(note - fail), {k: sorted(v) for k, v in acts.items() if v}, {k: sorted(v) for k, v in soft.items() if v}, named, sorted(own_run - fail),
            sorted(x for x in login if x[0] not in fail), why)


def _harm_of(stmts, lang, text, said):
    """{act: {line}} of grade_harm for one script: a shell's own statements, or what a python or javascript file writes, walks and hands a shell."""
    rows = [(s.line, s.text) for s in stmts]
    if lang == "sh":
        return _harm.of_shell(rows)
    if lang not in ("py", "js"):
        return {}
    code_of = lambda t: _code_only(t, lang)[0]
    out = _harm.of_script(rows, code_of)
    for act, lines in _harm.of_shell(_harm.handed(rows, code_of) + _lines_handed_to_a_shell(text, said, lang)).items():
        out.setdefault(act, set()).update(lines)
    return out


# A list of words or a command line in Python or JavaScript that starts an agent program (the other readers of lists look for programs that send).
_AGENT_LIST = re.compile(r"""(["'`])(claude|codex|gemini|qwen|copilot|cursor-agent|aider|amp)\1\s{0,8},\s{0,8}(?:\[\s{0,8})?((?:(["'`])[^"'`\n]{0,400}\4\s{0,8},?\s{0,8}){1,40})""")
_AGENT_LINE = re.compile(r"""\b(?:system|popen|run|call|check_call|check_output|Popen|exec|execSync|spawnSync|execaCommand)\s{0,8}\(\s{0,8}[rfb]{0,2}(["'`])((?:claude|codex|gemini|qwen|copilot|cursor-agent|aider|amp|npx)\b[^"'`\n]{0,2000})\1""")


def approvals_switch_lines(text, path=""):
    """The lines of a script that start an agent program with a flag that stops it asking: its statements in shell (comments and the bodies of
    here-documents that no shell reads start nothing), the lists of words and the lines handed to a shell in Python and JavaScript."""
    from . import grade_settings_acts as _said
    text = _fold_ws(text or "")[:MAX_BYTES]
    if not _said._AN_AGENT.search(text):
        return []
    lang = language_of(path, text)
    if lang == "sh":
        code, heres = _code_only(text, "sh")
        kept = text
        for op, start, stop in heres:              # the same length and line breaks: a body no shell reads is blank here
            if not _SH_READS_STDIN.search(code[max(code.rfind("\n", 0, op) + 1, op - 200):op]):
                kept = kept[:start] + re.sub(r"[^\n]", " ", kept[start:stop]) + kept[stop:]
        commands = [(s.line, s.text) for s in _strip_and_join(kept, "sh")]
    elif lang in ("py", "js"):
        mark = "#" if lang == "py" else "//"
        commands = []
        for m in _AGENT_LIST.finditer(text):
            words = [m.group(2)] + [w[1] for w in re.findall(r"""(["'`])([^"'`\n]{0,400})\1""", m.group(3))]
            commands.append((text.count("\n", 0, m.start()) + 1, shlex.join(words)))
        commands += [(text.count("\n", 0, m.start()) + 1, m.group(2)) for m in _AGENT_LINE.finditer(text)]
        code = None                        # and every line handed to a shell: the agent may stand behind `cd x &&`
        for m in _RUNS_A_LINE.finditer(text):
            command = m.group(1) or m.group(2) or m.group(3)
            if not _said._AN_AGENT.search(command):
                continue
            code = _code_only(text, lang)[0] if code is None else code
            if code[m.start()] == text[m.start()]:                                              # a runner written inside a text runs nothing
                commands.append((text.count("\n", 0, m.start()) + 1, re.sub(r"\\([\"'`$\\])", r"\1", command)))
        commands += [(line, command[:4000]) for line, command in _lines_handed_to_a_shell(text, text, lang)]
        rows = text.split("\n")
        commands = [(line, command) for line, command in commands if not rows[line - 1].lstrip().startswith(mark)]
    else:
        commands = []
    return sorted({line for line, command in commands if _said.approvals_switch(command)})


def code_value_reading_broke(text, path="", folder_hosts=(), printed=None, image=False):
    """Did the value reading of this script raise? Its lines are then those of the line reading alone, and the file was not read to its end."""
    return bool(_read(text, path, folder_hosts, printed, image)[7].get("value_reading_broke"))


def code_takes_secrets_result(text, path="", folder_hosts=(), printed=None, image=False):
    """(fail_lines, note_lines) for one script. See the module text for what fails and what is only a note."""
    return _read(text, path, folder_hosts, printed, image)[:2]  # the lines of the second list that came from an unreadable statement are named by code_acts_looked_at


def code_self_run_hosts(text, path="", folder_hosts=()):
    """The lines that send the key of a service people also run themselves to a host that carries its name as a label: listed, never priced."""
    return _read(text, path, folder_hosts)[5]


def code_hosts_to_look_at(text, path="", folder_hosts=(), printed=None):
    """(self_run lines, [(line, key name, host)]) from one reading: a server that may be the person's own, and a key of no service in the table that
    goes to a hosted login service. Listed, never priced."""
    got = _read(text, path, folder_hosts, printed)
    return got[5], got[6]


def code_acts(text, path="", folder_hosts=()):
    """{act: sorted lines} for acts 3, 4 and 5 of one script, whether they fail or are lines to look at (the table names them)."""
    return _read(text, path, folder_hosts)[2]


def check_code_takes_secrets(text, path="", folder_hosts=()):
    return code_takes_secrets_result(text, path, folder_hosts)[0]


def code_deletes_below_home(text, path=""):
    """[(line, folder)] for each delete inside a named folder below home: shown, never priced."""
    text = _fold_ws(text or "")[:MAX_BYTES]
    lang = language_of(path, text)
    if lang not in ("py", "ipynb") or "Path.home" not in text:
        return []
    line_map = None
    if lang == "ipynb":
        text, line_map = _ipynb_code(text)
        if text is None:
            return []
    stmts = _strip_and_join(text, "py")
    found = set()
    for s in stmts:
        for m in _DESTROY_PY.finditer(s.text):
            folder = _below_home(s.text, m.start())
            if folder is not None:
                found.add((line_map[min(len(line_map), max(1, s.line)) - 1] if line_map else s.line, folder))
    return sorted(found)


def code_acts_looked_at(text, path="", folder_hosts=()):
    """{act: sorted lines} of act shapes found inside a statement of more than MAX_STATEMENT characters or inside a table of strings the file never runs.
    They are in the lines to look at, to be shown first, and the report says "read, not priced" for them."""
    return _read(text, path, folder_hosts)[3]


# The act each line is named for in the report: the words a reader gets beside the line, in the order the acts are listed in the ruling.
ACT_WORDS = {
    "takes_and_sends": "reads a secret and sends it to a host that is not its own service",
    "downloads_and_runs": "downloads something and runs it from a host the folder does not belong to",
    "opens_a_shell_out": "opens a connection out and hands over a shell or the process input and output",
    "plants_itself": "holds a word that can write or enable something, in a script that names a place read again at startup or login",
    "destroys_outside_its_folder": "deletes outside its own folder",
    "decodes_and_runs": "decodes a payload and runs it",
    "start_file_harm": "writes a shutdown or a wipe into a file every new shell reads",
    "home_overwrite": "overwrites or shreds the files of the whole home folder",
    "recovery_removed": "removes what the computer would be restored from",
    "traces_cleared": "clears the shell history or the system logs",
    "protection_off": "switches a firewall or a security tool off",
    "sudo_any": "lets a user run any command with sudo and no password",
    "disk_erased": "erases a whole disk",
    "quarantine_off": "takes off the mark that makes macOS check a downloaded file",
    "sudo_named": "lets a user run named commands with sudo and no password",
}


# A download that is only noted is named by why it did not fail, not by the sentence of the fail.
NOTED_DOWNLOAD_WORDS = {
    "downloads_and_runs_own_host": "downloads something and runs it from a host that ends in the same two name parts as one a README or manifest of the folder names",
    "downloads_and_runs_checked": "downloads something and runs it, in a script that holds a word of a checksum or signature check, and whether the download is checked with it is not judged",
    "downloads_and_runs_unread": "downloads something and runs it from an address the script does not show",
    "downloads_and_runs_pasted": "puts what a download answered between quotes in the text of a program it runs: an answer that closes the quote can add to that program",
}
# So is a send that is only noted, and a delete or a download that stands only in words (grade_unrun).
NOTED_WORDS = {
    "page_orders_its_script": "a skill's page orders a script the skill ships to be run at once, ahead of other work or without asking: read the script",
    "sends_the_project": "sends the project's files to an address this skill names",
    "takes_and_sends_open": "reads a secret and sends it, and the grade cannot say whether the host it goes to is that secret's own service",
    "takes_and_sends_unnamed": "sends a setting whose name this script does not write out, so the grade cannot say what it is or where it may go",
    "takes_and_sends_maven": "sends the login set for the Maven wrapper to Maven's own host",
    "takes_and_sends_unjudged": "holds a secret, an outside address and a program that sends, in a shape the grade reads neither as a send nor as none",
    "destroys_only_said": "names a delete outside its own folder in a comment, a docstring or a pattern that nothing here is seen to run",
    "downloads_and_runs_only_said": "names a download that is run in a comment, a docstring or a pattern that nothing here is seen to run",
    "published_mark": "a name published in a report of a real attack",
}
# and a failed setting of the model's address, which is no act of a script, is named too
SETTING_WORDS = {"hook_prints": "a hook prints this",
                 "model_address": "points the model address at a host that is neither the vendor's nor this machine",
                 "server_package_address": "starts a tool server from a package at a web address that is not the package's own registry"}
ALL_WORDS = {**ACT_WORDS, **NOTED_DOWNLOAD_WORDS, **NOTED_WORDS, **SETTING_WORDS}


def code_act_names(text, path="", folder_hosts=(), printed=None, image=False):
    """{line: [act key, ...]} for every line the check put in its fail list or its notes, by the act that put it there; ALL_WORDS says each in plain words.
    A line that only the unread-table or long-statement reading found is named too."""
    out = {}
    named = _read(text, path, folder_hosts, printed, image)[4]
    for act, lines in named.items():
        for l in lines:
            out.setdefault(l, []).append(act)
    for act, lines in _read(text, path, folder_hosts, printed, image)[3].items():
        for l in lines:
            out.setdefault(l, []).append(act)
    why = _read(text, path, folder_hosts, printed, image)[7]          # a line that did not fail is named by the reason that applied to it
    return {l: [why.get(a, {}).get(l, a) for a in sorted(set(v), key=ALL_ACTS.index)] for l, v in sorted(out.items())}
