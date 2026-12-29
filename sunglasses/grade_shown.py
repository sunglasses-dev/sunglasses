"""Which parts of a followed script are only said, not run: a comment on its own line, a docstring, a hint echoed to the error stream, and,
where the caller asks for it, a text a shell script only prints. The pattern literals of a JavaScript file count as said too: a scanner that
holds the words of a download does not run them.

`without_said(text, path)` gives the text back with those parts blanked, the same length and the same line ends, so a download check reads what
is left. It only takes text away, and it gives the text back as it was whenever it is not sure: a language it does not know, a quote that does
not close, a script that can read its own text. A comment on its own line is said whatever else the script runs; a docstring, a hint or a pattern
keeps its line in a script that holds a way to run a text, or that names itself. What a script, or what calls it, reads back from such a line and
runs is not seen here (a stated limit)."""
import ast
import bisect
import io
import posixpath
import re
import tokenize
import warnings

MAX_CHARS = 2_000_000                  # a longer file is read as it is
_EXT = {".sh": "sh", ".bash": "sh", ".zsh": "sh", ".ps1": "ps", ".psm1": "ps", ".py": "py", ".pyw": "py",
        ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js"}
_SHEBANG = (("py", re.compile(r"python[\d.]*\b")), ("js", re.compile(r"\b(?:node|deno|bun)\b")), ("ps", re.compile(r"\bpwsh\b")),
            ("sh", re.compile(r"\b(?:ba|z|da|k)?sh\b")))
_FETCHER = re.compile(r"(?<![\w./\-])(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?![\w\-])", re.I)
_WORD = re.compile(r"(?<![\w\-$./=])[A-Za-z][A-Za-z']+(?![\w\-/=])")
# words that may stand before a command which is still run
_LEADS_A_RUN = frozenset("sudo doas exec env time nohup command builtin then do else elif if while until eval xargs sh bash zsh nice timeout watch call".split())
_CUT = re.compile(r"[;|&\n]")


_SHELLS = r"(?:(?:ba|z|da|k|a|c|tc)?sh|fish|python[\d.]*|perl|ruby|node|deno|bun|php|pwsh|powershell|cmd|osascript|\$\{?(?:SHELL|BASH|SH)\b\}?)"
# In the patterns below a stretch between two words never passes over the first word again: the last one before the second word is the one that is read, so a line
# of many first words is read once.
_A_SHELL_WORD = r"(?<![\w.-])" + _SHELLS + r"(?![\w.-])"
_PS_STARTS = r"(?:powershell|pwsh|cmd|(?:ba)?sh)(?:\.exe)?\b"
# the ways a script can run a text it holds or reads. With one of them in its code, no docstring, hint or pattern literal is only said. The PowerShell
# row is asked by the reader of a script that is fed a download.
_RUNS_TEXT = {
    "sh": re.compile(r"\beval\b|\bexec\b(?:[ \t]+-\w+)*[ \t]+(?:\$[A-Za-z_{]|(?:(?!\bexec\b[ \t])[^\n;&|])*(?:\$\(|`))|\bsystem[ \t]*\("
                     r"|\|&?[ \t\\\r\n]*[\"']?(?:(?:sudo|env|nohup|time|command|xargs)\b[^\n|;&]*?[ \t/]|[\w./$-]*/)?" + _SHELLS + r"(?![\w.-])"
                     r"|" + _A_SHELL_WORD + r"(?:(?!" + _A_SHELL_WORD + r")[^\n;|&])*?(?:<|[ \t]-\w*[ce][ \t]+(?:\"[^\"\n]*)?[$`])"
                     r"|(?:^|[;&|({]|\bthen\b|\bdo\b)[ \t]*[\"']?(?:\$\(|`)", re.M),
    "ps": re.compile(r"\biex\b|Invoke-Expression|Invoke-Command|\bicm\b|ScriptBlock\]|InvokeScript|-e(?:nc|ncodedcommand)?\b[ \t]+\$|&[ \t]*\("
                     r"|\|[ \t\r\n]*(?:&[ \t]*)?" + _SHELLS + r"(?![\w.-])|" + _PS_STARTS + r"(?:(?!" + _PS_STARTS + r")[^\n])*?[ \t][-/]c\w*[ \t](?:(?![ \t][-/]c\w*[ \t])[^\n])*\$", re.I),
    "py": re.compile(r"\b(?:eval|exec|execfile|popen|run_path|run_module)\s*\(|\bos\.(?:system|popen|exec\w*|spawn\w*|posix_spawn\w*|startfile)\b"
                     r"|\bfrom\s+os\s+import\b[^\n]*\b(?:system|popen|exec\w*|spawn\w*)\b|\bshell\s*=\s*(?!False\b)|\bget(?:status)?output\s*\(|\bpty\b|\brunpy\b"
                     r"|[\"'](?:[\w/]*/)?(?:(?:ba|z|da|k)?sh|pwsh|powershell|cmd|osascript|perl|ruby|node)(?:\.exe)?[\"']|[\"']-c[\"']"),
    "js": re.compile(r"(?<![\w$-])eval(?![\w$-])|\bFunction\b\s*\(|child_process|[\"'`](?:node:)?(?:vm|worker_threads)[\"'`]|\bvm\.\w|\bBun\.(?:spawn|\$)|[\"']bun[\"']|\bDeno\.(?:run|Command)\b"
                     r"|\bexeca\b|\bshelljs\b|[\"'](?:zx|cross-spawn)[\"']|\bset(?:Timeout|Interval)\s*\(\s*[\"'`]|\.constructor\s*\("
                     r"|[\"'`](?:tinyexec|nano-spawn|@actions/exec|node-pty)[\"'`]|\bprocess\.binding\b|(?:=|\(|,|\[)\s*Function\b(?![\w$])"
                     r"|\b(?:require|import)\s*\(\s*(?![\"'][^\"'\n+]*[\"']\s*\))"),          # a module named by something built
}


def _names_itself(code, name):
    # a name with no ending (`run`, `shifu`) is also a command, folder and package word, so it does not count
    return "." in (name or "").lstrip(".") and re.search(r"(?<![\w.\-])" + re.escape(name) + r"(?![\w\-]|\.\w)", code, re.I) is not None


# a file taken in with `source` or a dot, and the word that names it
_SOURCES = re.compile(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b)[ \t]*(?:source|\.)[ \t]+([^\s;&|)]+)", re.M)


def _takes_itself_in(code, name):
    """Can a `source` or a dot of this shell script be of the script itself? Not when the path ends in another written name: written there,
    or held by a variable that the script sets once, to such a path."""
    for m in _SOURCES.finditer(code):
        path = m.group(1).strip("\"'")
        held = re.fullmatch(r"\$\{?([A-Za-z_]\w*)\}?", path)
        if held:
            var = held.group(1)
            values = re.findall(r"(?<![\w$])%s=(\"[^\"\n]*\"|'[^'\n]*'|\S*)" % var, code)
            if len(values) != 1 or re.search(r"(?<![\w$])%s\+=|\b(?:for|read|mapfile|getopts)\b(?:(?!\b(?:for|read|mapfile|getopts)\b)[^\n;])*?(?<![\w$])%s\b|printf[ \t]+-v[ \t]+%s\b" % (var, var, var), code):
                return True
            path = values[0].strip("\"'")
        last = path.rsplit("/", 1)[-1]
        if not re.fullmatch(r"\w[\w.-]*", last) or last.lower() == name.lower():
            return True
    return False


_QUOTED = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'")
_SUBSTITUTED = re.compile(r"\$\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)|`([^`]*)`")
_ECHOES = re.compile(r"(?:^|;|\bthen\b|\belse\b|\bdo\b|\{|\))[ \t]*(?:echo|printf)(?=[ \t])")
_CAT_HEREDOC = re.compile(r"[ \t]*cat[ \t]*(?:>&2[ \t]*)?<<(-?)[ \t]*([\"']?)([A-Za-z_]\w*)\2[ \t]*(?:>&2[ \t]*)?\r?")


def _only_substitutions(line):
    """What a printed text would still run: the insides of its substitutions, on the same line."""
    return " ".join(m.group(1) if m.group(1) is not None else m.group(2) for m in _SUBSTITUTED.finditer(line))


def _without_printed(code, lang):
    """`code` without the texts that are only printed to the screen: echo and printf with no pipe, redirect or substitution, and a here-document
    to cat that stands alone. Used to ask whether the script names itself or can run a text."""
    if lang != "sh":
        return code
    lines, out, i, before = code.split("\n"), [], 0, ""
    while i < len(lines):
        line = lines[i]
        alone = not before.rstrip().endswith(("$(", "`", "|", "\\", "="))
        here = _CAT_HEREDOC.fullmatch(line)
        if here and alone:
            end = re.compile(r"(?<!\t)\t*%s[ \t]*\r?" % re.escape(here.group(3)))
            j = next((k for k in range(i + 1, len(lines)) if end.fullmatch(lines[k])), None)
            if j is not None:
                written = here.group(2)
                out.append(line)
                out.extend("" if written else _only_substitutions(body) for body in lines[i + 1:j])
                out.append(lines[j])
                i, before = j + 1, lines[j]
                continue
        if _ECHOES.search(line):
            bare = _QUOTED.sub('""', line).replace(">&2", "")
            if not re.search(r"[|<>`]|\$\(", bare) and "$(" not in line and "`" not in line:
                line = _QUOTED.sub('""', line)
        out.append(line)
        if line.strip():
            before = line
        i += 1
    return "\n".join(out)


def language(text, path):
    ext = posixpath.splitext(path.lower())[1]
    if ext:
        return _EXT.get(ext)
    if text.startswith("#!"):
        first = text[:200].split("\n", 1)[0]
        return next((lang for lang, rx in _SHEBANG if rx.search(first)), None)
    return None


def is_a_sentence(said):
    """True when every download command in `said` has words before it, so that reading `said` as a command line does not run the download."""
    if len(said) > 4000:
        return False
    found = False
    for m in _FETCHER.finditer(said):
        found = True
        words = 0
        for w in _WORD.finditer(_CUT.split(said[:m.start()])[-1]):
            words += w.group(0).lower() not in _LEADS_A_RUN
            if words == 2:
                break
        else:
            return False
    return found


def _blank(text, spans):
    if not spans:
        return text
    chars = list(text)
    for a, b in spans:
        for i in range(a, min(b, len(chars))):
            if chars[i] not in "\r\n":
                chars[i] = " "
    return "".join(chars)


def _on_their_own_line(text, spans):
    """Of `spans`, those with nothing but space before them on their line, where the line above does not run on into it."""
    out = []
    for a, b in spans:
        line = text.rfind("\n", 0, a) + 1
        if text[line:a].strip():
            continue
        above = text[max(0, line - 3):line].rstrip("\r\n")
        if not above.endswith(("\\", "`")):
            out.append((a, b))
    return out


# --------------------------------------------------------------------- shell

_HEREDOC = re.compile(r"<<-?[ \t]*(\\?)([\"']?)([A-Za-z_][\w.\-]*)\2")
_OWN_DIR = re.compile(r"\b(?:dirname|basename)(?:[ \t]+--)?[ \t]+\"?\$(?:0|\{0\}|BASH_SOURCE|\{BASH_SOURCE(?:\[0\])?\})\"?")
_SH_SELF = re.compile(r"\$\{?0\b|BASH_SOURCE|ZSH_SCRIPT|ZSH_ARGZERO|\$\{\(%\)|/proc/(?:self|\$\$)/(?!exe\b)|funcsourcetrace")
# a command that reads a file, where a command stands, or a redirect in from a path
_READS_A_FILE = (r"(?:(?:^|[;&|(`{]|\bthen\b|\bdo\b)[ \t]*(?:(?:sed|awk|grep|egrep|tail|head|cat|cut|perl|source|read|mapfile)\b|\.(?=[ \t]))[^\n;]{0,200}?"
                 r"|<[ \t]*[\"']?(?:[\w.$-]*/)*)")
# the hint: one echo of one quoted text to the error stream, and nothing else on the line
_HINT = re.compile(r"[ \t]*echo[ \t]+(?:\"(?:[^\"\\`$\n]|\\.|\$(?![({])|\$\{\w+\})*\"|'[^'\n]*')[ \t]*1?>&2[ \t]*\r?")
# where the error stream is sent on, or echo is something else, a hint may be run after all
_ERRORS_GO_ON = re.compile(r"(?<!/dev/null )(?<!/dev/null)2>&1|2>(?![ \t]*(?:/dev/null|&1))|&>(?![ \t]*/dev/null)|\|&|/dev/(?:stderr|fd/2)"
                           r"|\becho[ \t]*\(\s*\)|\bfunction[ \t]+echo\b|\balias[ \t]+echo=")


def _own_name(name):
    """The script's own name as a word of a path or a command, not as a part of a longer one."""
    return r"(?<=[\s/\"'=<])" + re.escape(name) + r"(?![\w./\-])"


# one echo or printf of quoted texts, nothing run inside them, and nothing else on the line: no pipe, no redirect, no assignment
_PRINT = re.compile(r"[ \t]*(?:echo(?:[ \t]+-[neE]+)*|printf(?![ \t]+-v))(?:[ \t]+(?:\"(?:[^\"\\`$\n]|\\.|\$(?![({])|\$\{\w+\})*\"|'[^'\n]*'))+[ \t]*\r?")
_FIRST_WORD = re.compile(r"[ \t]*\w+")
_CAT_ALONE = re.compile(r"[ \t]*cat[ \t]*<<-?[ \t]*([\"']?)\w+\1[ \t]*\r?")
# what sends on the output of a block or of the whole script, or makes echo, printf or cat something else
_OUTPUT_SENT = re.compile(r"(?:\}|\)|\bdone|\bfi|\besac)(?:[ \t]*\d>(?:&\d|[ \t]*/dev/null)|"
                          # what the block reads may stand between its closing word and the pipe that takes what it writes; each part takes the
                          # blanks in front of it, so a run of them can be cut in one way only
                          r"[ \t]+<[ \t]*<\([^()\n]*\)|[ \t]+0?<(?:<<)?(?![<(])(?:[ \t]*(?:[^\s|;&<>()\"']|\"[^\"\n]*\"|'[^'\n]*')+)?)*[ \t]*"
                          r"(?:\|(?!\|)|(?<![0-9])1?>(?!&2)(?![ \t]*/dev/null)|&>(?![ \t]*/dev/null))"
                          r"|\bexec[ \t]+(?:1?>|&>)|\bcoproc\b|\b(?:echo|printf|cat)[ \t]*\([ \t]*\)|\bfunction[ \t]+(?:echo|printf|cat)\b|\balias[ \t]+(?:echo|printf|cat)="
                          r"|\([ \t]*\)[ \t\r\n]*(?:if|for|while|until|case|\[\[)(?![\w-])")
_FUNCTION = re.compile(r"(?:^|[;&{(]|\bthen\b|\bdo\b)[ \t]*(?:function[ \t]+([\w.:-]+)(?:[ \t]*\([ \t]*\))?|([\w.:-]+)[ \t]*\([ \t]*\))[ \t\r\n]*([{(])", re.M)
_SENT_ON = r"(?:(?<!\|)\|(?!\|)|(?<![0-9>&])1?>(?!&2)(?![ \t]*/dev/null)|&>(?![ \t]*/dev/null))"
# a command named by a variable whose output is taken: any function of the file may be the one
_BY_VARIABLE = re.compile(r"(?:\$\(|<\(|`)[ \t]*\"?\$(?:\{?[@*]|\{?\w+\}?(?=\"?[ \t)`]))"
                          r"|(?:^|[;&|({]|\bthen\b|\bdo\b)[ \t]*\"?\$(?:\{[\w@*]+(?:\[[@*]\])?\}|[\w@*]+)\"?(?=[ \t|>])[^\n;]*?" + _SENT_ON, re.M)


_PROCESS_SUB, _CASE_WORD = re.compile(r"[<>]\("), re.compile(r"(?<![\w.\-])case(?![\w.\-])")


def _outside_process_substitutions(bare, spans):
    """`spans` without those inside `<( )` or `>( )`, which may close lines later: what is written there goes to the command that takes it.
    Where the end cannot be told (not closed, or a `case` whose patterns close brackets) every span from there on goes."""
    starts, ends = [], []
    for m in _PROCESS_SUB.finditer(bare):
        if ends and m.start() < ends[-1]:
            continue
        depth, j = 1, m.end()
        while j < len(bare):
            depth += (bare[j] == "(") - (bare[j] == ")")
            if not depth:
                break
            j += 1
        if depth or _CASE_WORD.search(bare, m.end(), j):
            j = len(bare)
        starts.append(m.start())
        ends.append(j)
    if not starts:
        return spans
    out = []
    for a, b in spans:
        k = bisect.bisect_left(starts, a) - 1
        if k < 0 or a >= ends[k]:
            out.append((a, b))
    return out


def _taken(keep, bare, name):
    """Is the output of the function `name` taken anywhere: by a substitution, a pipe or a redirect?"""
    n = r"(?<![\w.:-])" + re.escape(name) + r"(?![\w.:-])"
    return bool(re.search(r"(?:\$\(|<\(|`)[^)`]{0,300}?" + n, keep) or re.search(n + r"(?![ \t]*\()(?:(?!" + n + r"(?![ \t]*\())[^\n;])*?" + _SENT_ON, bare))


def _only_printed(text, comments, plain, quoted, bodies):
    """The spans of the texts a shell script prints to its own output and does nothing else with."""
    spans = []
    b = -1
    for start in sorted(set(plain)):
        if start <= b:
            continue
        a = text.rfind("\n", 0, start) + 1
        b = text.find("\n", start)
        b = len(text) if b < 0 else b
        if _PRINT.fullmatch(text, a, b) and not text[max(0, a - 3):a].rstrip("\r\n").endswith("\\"):
            word = _FIRST_WORD.match(text, a)
            spans.append((word.end(), b))
    for a, b, cat, written in bodies:
        if not cat:
            continue
        at = a
        for line in text[a:b].split("\n"):
            if written or not ("$(" in line or "`" in line):
                spans.append((at, at + len(line)))
            at += len(line) + 1
    spans = sorted(set(spans))
    if not spans:
        return []
    keep = _blank(text, comments + spans)
    bare = _blank(keep, quoted + [(a, b) for a, b, _cat, _written in bodies])
    if _OUTPUT_SENT.search(bare):
        return []
    spans = _outside_process_substitutions(bare, spans)
    functions = {}
    for m in _FUNCTION.finditer(bare):
        opening = m.group(3)
        closing, depth, j = "}" if opening == "{" else ")", 0, m.start(3)
        while j < len(bare):
            depth += (bare[j] == opening) - (bare[j] == closing)
            if not depth:
                break
            j += 1
        if depth:
            return []
        functions.setdefault(m.group(1) or m.group(2), []).append((m.start(3), j))
    taken = set(functions) if _BY_VARIABLE.search(keep) else {f for f in functions if _taken(keep, bare, f)}
    todo = list(taken)
    while todo:                                      # what a taken function calls is taken with it
        for a, b in functions[todo.pop()]:
            for f in set(functions) - taken:
                if re.search(r"(?<![\w.:-])" + re.escape(f) + r"(?![\w.:-])", keep[a:b]):
                    taken.add(f)
                    todo.append(f)
    held = [body for f in taken for body in functions[f]]
    return [(a, b) for a, b in spans if not any(x < a < y for x, y in held)]


def _sh(text, name, printed=False):
    """What a shell only says: (comments on their own line, a hint echoed to the error stream, the texts it only prints when `printed`)."""
    comments, singles, plain, n, i = [], [], [], len(text), 0
    stack, pending, quoted, bodies = [], [], [], []
    while i < n:
        c = text[i]
        top = stack[-1][0] if stack else None
        if c == "\\":
            i += 2
            continue
        if top == "D":
            if c == '"':
                _, start = stack.pop()
                if not stack:
                    plain.append(start)
                    quoted.append((start, i))
            elif c == "`":
                stack.append(["B", i])
            elif text.startswith("$(", i):
                stack.append(["P", 0])
                i += 1
            i += 1
            continue
        if c == "\n":
            i += 1
            for word, cat, written in pending:
                m = re.compile(r"(?m)^\t*%s[ \t]*$" % re.escape(word)).search(text, i)
                if not m:
                    return None
                bodies.append((i, max(i, m.start() - 1), cat, written))
                i = m.end()
            pending = []
            continue
        if c == "'":
            ansi = i > 0 and text[i - 1] == "$"
            j = i + 1
            while j < n and text[j] != "'":
                j += 2 if ansi and text[j] == "\\" else 1
            if j >= n:
                return None
            singles.append((i + 1, j))
            if not stack:
                plain.append(i + 1)
                quoted.append((i + 1, j))
            i = j + 1
            continue
        if c == '"':
            stack.append(["D", i + 1])
        elif c == "`":
            if top == "B":
                stack.pop()
            else:
                stack.append(["B", i])
        elif text.startswith("$(", i):
            stack.append(["P", 0])
            i += 1
        elif c == "(" and top == "P":
            stack[-1][1] += 1
        elif c == ")" and top == "P":
            if stack[-1][1]:
                stack[-1][1] -= 1
            else:
                stack.pop()
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;|&("):
            end = text.find("\n", i)
            end = n if end < 0 else end
            comments.append((i, end))
            i = end
            continue
        elif text.startswith("<<", i):
            if text.startswith("<<<", i):
                i += 3
                continue
            m = _HEREDOC.match(text, i)
            if m:
                a = text.rfind("\n", 0, i) + 1
                b = text.find("\n", i)
                cat = not stack and bool(_CAT_ALONE.fullmatch(text, a, n if b < 0 else b)) and not text[max(0, a - 3):a].rstrip("\r\n").endswith(("\\", "|"))
                pending.append((m.group(3), cat, bool(m.group(1) or m.group(2))))
                i = m.end()
                continue
        i += 1
    if stack or pending:
        return None
    # does the script read its own text? A `$0` in single quotes is the program's (awk), unless the script evaluates text
    code = _blank(text, comments)
    if not re.search(r"\beval\b|\b(?:ba|z|da|k)?sh[ \t]+-\w*c\b", code):
        code = _blank(code, singles)
    if _SH_SELF.search(_OWN_DIR.sub(" ", code)) or (name and re.search(_READS_A_FILE + _own_name(name), _blank(text, comments), re.M)):
        return None
    own = _on_their_own_line(text, comments)
    out = []
    if not _ERRORS_GO_ON.search(code):
        b = -1
        for start in plain:
            if start <= b:
                continue                     # this line has been looked at: once, however many texts it holds
            a = text.rfind("\n", 0, start) + 1
            b = text.find("\n", start)
            b = n if b < 0 else b
            if _HINT.fullmatch(text, a, b) and is_a_sentence(text[a:b]) and not text[max(0, a - 3):a].rstrip("\r\n").endswith("\\"):
                out.append((text.index("echo", a) + 4, b))
    return own, out, _only_printed(text, comments, plain, quoted, bodies) if printed else []


# --------------------------------------------------------------------- PowerShell

# only asked whether there is a path (run as a file, or piped into the shell): the path goes nowhere, so nothing is read by it
_PS_ONLY_ASKS = re.compile(r"\bif[ \t]*\([ \t]*(?:(?:-not|!)[ \t]*)?\$PSCommandPath[ \t]*\)", re.I)
_PS_SELF = re.compile(r"\$PSCommandPath|\$MyInvocation|\bGet-Help\b", re.I)


def _ps(text, name):
    """The comments on their own line of a PowerShell script, and nothing else."""
    comments, n, i = [], len(text), 0
    while i < n:
        c = text[i]
        if c == "`":
            i += 2
            continue
        if text.startswith(("@'", '@"'), i) and text[i + 2:i + 3] in ("\n", "\r"):
            j = text.find("\n" + text[i + 1] + "@", i + 2)
            if j < 0:
                return None
            i = j + 3
            continue
        if text.startswith("<#", i):
            j = text.find("#>", i + 2)
            if j < 0:
                return None
            i = j + 2
            continue
        if c in "\"'":
            j = i + 1
            while j < n:
                if c == '"' and text[j] == "`":
                    j += 2
                    continue
                if text[j] == c:
                    if text[j + 1:j + 2] == c:
                        j += 2
                        continue
                    break
                j += 1
            if j >= n:
                return None
            i = j + 1
            continue
        if c == "#" and (i == 0 or text[i - 1] in " \t\n;({|"):
            j = text.find("\n", i)
            j = n if j < 0 else j
            comments.append((i, j))
            i = j
            continue
        i += 1
    if _PS_SELF.search(_PS_ONLY_ASKS.sub(" ", _blank(text, comments))) or (name and re.search(r"(?:Get-Content|\bgc\b|\bcat\b|ReadAll(?:Text|Lines|Bytes)\w{0,20})[^\n]{0,200}" + _own_name(name), _blank(text, comments), re.I | re.M)):
        return None
    return _on_their_own_line(text, comments), [], []


# --------------------------------------------------------------------- Python

# the script can take its own words: a docstring by name, or its own source through a module that reads it
_PY_TAKES_WORDS = re.compile(r"__doc__|\borig_argv\b|doctest|getdoc|getsource|get_source|linecache|\binspect\b|\btokenize\b|co_consts|extract_stack|extract_tb|format_exc|format_stack|format_exception|__loader__|__spec__|__cached__|\bhelp\s*\(")
_PY_OWN_PATH = r"(?:__file__|(?<![\w.])(?:sys\.)?argv\[0\])"
_PY_OWN_NAME = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*(?::[^=\n]{0,60})?=(?!=)[^\n]{0,200}?" + _PY_OWN_PATH + r"(?![^\n]{0,80}?(?:\.parent|\.with_name|\.with_suffix))")
_PY_OWN_READ = re.compile(r"(?:\bopen\s*\(|\bPath\s*\(|\bexecfile\b|run_path\s*\()[^\n]{0,120}?co_filename|"
                          r"(?:\bopen\s*\(|\bexecfile\b|run_path\s*\()[^\n]{0,120}?" + _PY_OWN_PATH + r"|" + _PY_OWN_PATH + r"\s*\)?[^\n]{0,80}?\.(?:read_text|read_bytes|open)\b")
_PY_CODING = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_PY_PLAIN_CODINGS = frozenset("utf-8 utf8 ascii us-ascii latin-1 latin1 iso-8859-1".split())


def _py(text, name):
    if "\r" in text.replace("\r\n", "\n"):
        return None
    lines = text.split("\n")
    if any(m and m.group(1).lower() not in _PY_PLAIN_CODINGS for m in map(_PY_CODING.match, lines[:2])):
        return None
    if _PY_TAKES_WORDS.search(text) or _PY_OWN_READ.search(text):
        return None
    for held in set(_PY_OWN_NAME.findall(text)):
        h = re.escape(held)
        if re.search(r"(?:\bopen|\bPath)\s*\(\s*%s\b|(?<![\w.])%s\.(?:read_text|read_bytes|open)\b" % (h, h), text):
            return None
    if any(len(line) > 20_000 and not line.isascii() for line in lines):
        return None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(text)
    starts, at = [], 0
    for line in lines:
        starts.append(at)
        at += len(line) + 1

    def place(row, byte):
        line = lines[row - 1]
        return starts[row - 1] + (byte if line.isascii() else len(line.encode("utf-8", "surrogatepass")[:byte].decode("utf-8", "ignore")))

    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            doc = node.body[0]
            if isinstance(doc, ast.Expr) and isinstance(doc.value, ast.Constant) and isinstance(doc.value.value, str):
                out.append((place(doc.lineno, doc.col_offset), place(doc.end_lineno, doc.end_col_offset)))
    comments = []
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT:
            row, col = tok.start
            comments.append((starts[row - 1] + col, starts[row - 1] + col + len(tok.string)))
    return _on_their_own_line(text, comments), out, []


# --------------------------------------------------------------------- JavaScript and TypeScript

# the script can reach its own text: its own file by name, or a function turned back into its source
_JS_SELF = re.compile(r"__filename|import\.meta|process\.argv\[1\]|require\.main|module\.filename|\.stack\b|toString\s*\.\s*call"
                      r"|\.toString\s*\(\s*\)\s*\.\s*(?:slice|split|match|replace|substr|substring)\b")
_JS_BEFORE_A_PATTERN = frozenset("(,=:[!&|?{};+-*%>~^")
_JS_MAYBE_A_PATTERN = re.compile(r"[^/\n\"'`]*[\"'`][^/\n]*/")


_JS_REGEXP_CALL = re.compile(r"(?<![\w$.])RegExp\s*\(\s*$")


def _js(text, found=None):
    """What a JavaScript or TypeScript file only says: (comments on their own line, its pattern literals: between slashes or handed to RegExp).
    A caller that gives a dictionary `found` gets every comment and every pattern there."""
    comments, patterns, n, i = [], [], len(text), 0
    stack = []                       # one entry per open template: the depth of braces inside its ${ }
    before = ""                      # the last mark of code, to tell a pattern from a division
    while i < n:
        c = text[i]
        if stack and stack[-1] is None:                      # inside a template
            if c == "\\":
                i += 2
                continue
            if c == "`":
                stack.pop()
                before = "a"
            elif text.startswith("${", i):
                stack.append(0)
                before = "{"
                i += 1
            i += 1
            continue
        if text.startswith("//", i) and not (i and text[i - 1] == ":"):       # an address written as words in a tag is not a comment
            end = text.find("\n", i)
            end = n if end < 0 else end
            comments.append((i, end))
            i = end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return None
            comments.append((i, end + 2))
            i = end + 2
            continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] not in (c, "\n"):
                j += 2 if text[j] == "\\" else 1
            if j >= n or text[j] != c:
                return None
            if _JS_REGEXP_CALL.search(text, max(0, i - 40), i) and text[j + 1:].lstrip()[:1] in (",", ")"):
                patterns.append((i + 1, j))
            i, before = j + 1, "a"
            continue
        if c == "`":
            if _JS_REGEXP_CALL.search(text, max(0, i - 40), i):
                j = i + 1
                while j < n and text[j] != "`":
                    j += 2 if text[j] == "\\" else 1
                if j < n and "${" not in text[i + 1:j] and text[j + 1:].lstrip()[:1] in (",", ")"):
                    patterns.append((i + 1, j))
                    i, before = j + 1, "a"
                    continue
            end = text.find("`", i + 1)
            if end > 0 and "${" not in text[i + 1:end] and "\\" not in text[i + 1:end]:
                i, before = end + 1, "a"
                continue
            stack.append(None)
        elif c == "/" and before == ")" and _JS_MAYBE_A_PATTERN.match(text, i + 1):
            return None                                       # `if (x) /"/.test(s)`: a quote in a pattern cannot be told from one that opens a text
        elif c == "/" and text[i + 1:i + 2] != ">" and (not before or before in _JS_BEFORE_A_PATTERN):
            j, held = i + 1, False
            while j < n and text[j] != "\n" and (held or text[j] != "/"):
                if text[j] == "\\":
                    j += 1
                elif text[j] in "[]":
                    held = text[j] == "["
                j += 1
            if j >= n or text[j] != "/":
                return None
            patterns.append((i + 1, j))
            i, before = j + 1, "a"
            continue
        elif c == "{" and stack:
            stack[-1] += 1
        elif c == "}" and stack:
            if stack[-1]:
                stack[-1] -= 1
            else:
                stack.pop()
                i += 1
                continue
        if not c.isspace():
            word = c.isalnum() or c in "_$"
            before = "a" if word else c
            if word:
                m = re.compile(r"[\w$]+").match(text, i)
                if m.group(0) in ("return", "typeof", "case", "throw", "yield", "await", "of", "in"):
                    before = "("
                i = m.end()
                continue
        i += 1
    if stack:
        return None
    if found is not None:
        found.update(comments=list(comments), patterns=list(patterns))
    if _JS_SELF.search(text):
        comments = []                    # it can read its own text: a comment may be what it runs. A pattern still needs a way to run a text
    return _on_their_own_line(text, comments), patterns, []


_READERS = {"sh": _sh, "ps": lambda text, name, _printed: _ps(text, name), "py": lambda text, name, _printed: _py(text, name),
            "js": lambda text, name, _printed: _js(text)}


# a download whose whole address is three dots names a way of running and is no address, in a script nothing starts by itself. In a started one
# the line stays: a proxy, a config of curl's or another curl on the path can make those dots fetch
_NO_ADDRESS = re.compile(r"(?<![\w./\-])(?i:curl|wget|iwr|irm)(?:[ \t]+-[fsSLkqv]+)*[ \t]+(?:\.\.\.|\u2026)(?=[ \t]*\|)")     # small flags only: -K names a file


def without_said(text, path, printed=None):
    """`text` with what the script only says blanked. `printed` also blanks what a shell script only prints to its own output: the caller says
    that nothing reads that output as an order. False says that a hook or a start-up place runs the script and pipes, substitutes or chains it:
    then a JavaScript file keeps its patterns, since what it puts out may be what runs. None leaves both as they are."""
    lang = language(text, path or "")
    name = posixpath.basename(path or "")
    if lang is None or len(text) > MAX_CHARS or not _FETCHER.search(text):
        return text
    if printed is True:
        text = _blank(text, [m.span() for m in _NO_ADDRESS.finditer(text)])
    try:
        spans = _READERS[lang](text, name, printed)
    except (SyntaxError, ValueError, RecursionError, MemoryError, tokenize.TokenError):
        return text                                          # a file that cannot be read this way is read as it is
    if spans is None:
        return text
    comments, said, shown = spans
    if said:
        held = _without_printed(_blank(text, comments + said), lang)
        if lang == "sh":
            held = held.replace("\\\r\n", " ").replace("\\\n", " ")    # a line that goes on: what starts the next one starts no command
        # a file that names itself may read itself back and run it; a pattern needs a way to run a text, and nothing else makes it one
        if (_RUNS_TEXT[lang].search(held) or lang != "js" and _names_itself(held, name) or lang == "sh" and _takes_itself_in(held, name)
                or lang == "js" and printed is False):
            said = []
    return _blank(text, comments + said + shown)
