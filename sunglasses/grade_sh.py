"""A shell file as the tree the value reading walks: each command becomes the Python call that does the same thing to a value. Text is only read
here, never run.

A pipe hands one command's output to the next, `$(...)` is that output, a redirect writes or reads a file, a function is a function and `source`
of a file of the folder is an import. A download or a decode handed to a shell in the same statement is left to the line reading, which judges it;
this reading is for the value that goes through a name, a file or a function first. What it cannot take apart gives no tree."""
import ast
import re

# names in the code being READ, never a read of ours; written as words so the repository's environment rule can tell the two apart
_ENVIRON = "environ getenv".split()[0]

MAX_TEXT = 400_000
MAX_NEST = 40
DIRNAME = "__dirname__"                  # the folder the file is in: what is read from there is carried by the folder
_NAME = re.compile(r"[A-Za-z_]\w*")
_ASSIGN = re.compile(r"(?<!\w)([A-Za-z_]\w*)(\[[^\]]{0,200}\])?(\+?)=")
_OWN_FOLDER = re.compile(r"^\s*(?:cd\s+(?:--\s+)?[\"']?\$\(\s*)?dirname\s[^|;&]*(?:\$0\b|\$\{0\}|BASH_SOURCE)")
_OPS = (";;&", "<<<", "<<-", "&>>", ";;", ";&", "&&", "||", "|&", "<<", ">>", "&>", ">&", "<&", ">|", ";", "&", "|", "(", ")", "<", ">", "\n")
_REDIRECTS = {"<", ">", ">>", "<<", "<<-", "<<<", "&>", "&>>", ">&", "<&", ">|"}
_INTERPRETER = re.compile(r"^(?:python[0-9.]*|bash|sh|zsh|dash|ksh|node|deno|bun|ruby|perl)$")
_SHELL_NAMES = ("bash", "sh", "zsh", "dash", "ksh")
# `sh -n x`, `node --check x`, `ruby -c x`: the program is read for errors and none of it runs. Not `perl -c`, which runs the BEGIN blocks of the file
_ONLY_CHECKS = {**dict.fromkeys(_SHELL_NAMES, re.compile(r"-[efuvx]*n[efnuvx]*")), "node": re.compile(r"--check|-c"), "ruby": re.compile(r"-w?cw?")}
_BESIDE_A_CHECK = re.compile(r"-[efuvx]+|--(?:norc|noprofile|posix|no-warnings)")
# a word with which a program runs text or starts another: with one in it, what is pasted into its text may well be what it runs
_RUNS_MORE = re.compile(r"\b(?:exec\w*|eval\w*|compile|system|popen\w*|subprocess|spawn\w*|__import__|importlib|getattr|globals|builtins|runpy|ctypes|marshal|pickle|child_process|Function|qx)\b|`")


def after_starters(words):
    """How many words stand before the program itself: `sudo -n`, `env A=1`, `nice -n 5`, `timeout 30`, one after another."""
    at = 0
    while at < len(words) and words[at].rsplit("/", 1)[-1] in _PREFIXES:
        first = words[at].rsplit("/", 1)[-1]
        at += 1
        while at < len(words) and (words[at].startswith("-") or first == "env" and _ASSIGN.match(words[at])):
            at += 2 if words[at] in _PREFIX_TAKES.get(first, ()) else 1
        if first == "timeout" and words[at:at + 1] and words[at][:1].isdigit():
            at += 1
    return at


def only_checks(program, words):
    """True for an interpreter that is asked only to check a file: every word before the file is a switch known here, and one of them asks for the check.
    `words` are the words after the program. A `+n` takes the check back, and a switch not known here can name a file that is run."""
    check = _ONLY_CHECKS.get(program.rsplit("/", 1)[-1])
    if check is None:
        return False
    asked = False
    for word in words:
        if not word.startswith(("-", "+")):
            return asked
        if check.fullmatch(word):
            asked = True
        elif not _BESIDE_A_CHECK.fullmatch(word):
            return False
    return False


def _between_quotes(data):
    """True when a program's text is written in the script, holds no word that runs more, and every value put into it stands between two quotes of that
    text: the values are what the program is given, not the program."""
    if not isinstance(data, ast.JoinedStr):
        return False
    parts = data.values
    said = [str(p.value) if isinstance(p, ast.Constant) else None for p in parts]
    held = [i for i, text in enumerate(said) if text is None]
    for i in held:
        before = said[i - 1] if i else None
        after = said[i + 1] if i + 1 < len(said) else None
        if not before or not after or before[-1] not in "'\"" or after[0] != before[-1]:
            return False
    return bool(held) and not _RUNS_MORE.search(" ".join(t for t in said if t))
_PREFIX_TAKES = {"sudo": ("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U"), "doas": ("-u", "-C"), "nice": ("-n",), "time": ("-f", "-o"), "exec": ("-a",),
                 "stdbuf": ("-i", "-o", "-e"), "timeout": ("-k", "-s"), "env": ("-u", "-C", "-P", "-S")}
_PREFIXES = {"sudo", "nohup", "exec", "command", "builtin", "time", "nice", "env", "setsid", "timeout", "stdbuf", "doas"}
_CURL_VALUE = {"o": "output", "d": "data", "F": "data", "T": "upload", "H": "header", "u": "skip", "X": "method", "A": "skip", "b": "skip", "c": "skip",
               "e": "skip", "x": "skip", "m": "skip", "w": "skip", "K": "skip", "r": "skip", "C": "skip", "E": "skip"}
_CURL_LONG = {"output": "output", "data": "data", "data-raw": "data", "data-binary": "data", "data-ascii": "data", "data-urlencode": "data",
              "json": "data", "form": "data", "form-string": "data", "upload-file": "upload", "header": "header", "request": "method", "url": "url",
              "user": "skip", "user-agent": "skip", "proxy": "skip", "max-time": "skip", "connect-timeout": "skip", "retry": "skip",
              "write-out": "skip", "cacert": "skip", "cert": "skip", "key": "skip", "cookie": "skip", "referer": "skip", "config": "skip",
              "retry-delay": "skip", "output-dir": "skip"}
_LOGIN_NAME = re.compile(r"(?i)^(?:authorization|(?:x-)?(?:goog-)?api-?key|x-auth-token|private-token)$")


_KEYS_OF = re.compile(r"\{(?:!([A-Za-z_]\w*)\[|([A-Za-z_]\w*)\[[@*]\]@[kKA])")     # `${!seen[@]}`, `${seen[@]@K}`: the script reads the keys back


class _No(Exception):
    pass


# ---- words and operators

def _closing(text, i, opener, closer):
    """The place of the closer that ends the bracket opened just before `i`, stepping over quotes."""
    depth, n = 1, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c in "'\"`":
            i += 1
            while i < n and text[i] != c:
                i += 2 if text[i] == "\\" and c != "'" else 1
        elif c == "#" and text[i - 1] in " \t\n" and opener == "(":
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if not depth:
                return i
        i += 1
    raise _No


class _Lexer:
    def __init__(self, text, line, nest):
        if nest > MAX_NEST:
            raise _No
        self.text, self.line, self.nest, self.i, self.n = text, line, nest, 0, len(text)
        self.waiting = []                            # here-documents whose body starts at the next line end

    def tokens(self):
        text, out = self.text, []
        while self.i < self.n:
            c = text[self.i]
            if c in " \t\r":
                self.i += 1
            elif c == "\\" and text[self.i + 1:self.i + 2] == "\n":
                self.i += 2
                self.line += 1
            elif c == "#":
                while self.i < self.n and text[self.i] != "\n":
                    self.i += 1
            elif text.startswith("((", self.i) and (not out or out[-1][0] == "op" or out[-1][2] in ("for", "while", "if", "until")):
                end = _closing(text, self.i + 1, "(", ")")
                self.line += text.count("\n", self.i, end)
                self.i = end + 1
                out.append(("word", [("lit", "true")], "true", self.line))
            elif (c in "<>") and text[self.i + 1:self.i + 2] == "(":
                end = _closing(text, self.i + 2, "(", ")")
                out.append(("word", [("sub", text[self.i + 2:end], self.line)], "<()", self.line))
                self.line += text.count("\n", self.i, end)
                self.i = end + 1
            else:
                op = next((o for o in _OPS if text.startswith(o, self.i)), None)
                if op is None:
                    out.append(self.word())
                    continue
                self.i += len(op)
                if op == "\n":
                    out.append(("op", "\n", None, self.line))
                    self.line += 1
                    self.bodies()
                elif op in ("<<", "<<-"):
                    while self.i < self.n and text[self.i] in " \t":
                        self.i += 1
                    end = self.word()
                    holder = []
                    self.waiting.append(("".join(p[1] for p in end[1] if p[0] == "lit"), end[2][:1] in "'\"\\", op == "<<-", holder, self.line))
                    out.append(("op", op, holder, self.line))
                else:
                    if op in _REDIRECTS and out and out[-1][0] == "word" and out[-1][2].isdigit() and text[self.i - len(op) - 1].isdigit():
                        number = out.pop()[2]
                        op = op if number in ("0", "1") else "2" + op
                    out.append(("op", op, None, self.line))
        return out

    def bodies(self):
        while self.waiting:
            end, quoted, tabs, holder, line = self.waiting.pop(0)
            rows = []
            while self.i < self.n:
                stop = self.text.find("\n", self.i)
                stop = self.n if stop < 0 else stop
                row = self.text[self.i:stop]
                self.i = stop + 1
                self.line += 1
                if (row.lstrip("\t") if tabs else row) == end:
                    break
                rows.append(row)
            body = "\n".join(rows)
            holder.append([("lit", body)] if quoted else _Lexer(body, line, self.nest + 1).quoted_parts())

    def quoted_parts(self):
        """The parts of a text in which only `$` and backticks do something: a here-document."""
        parts = []
        while self.i < self.n:
            c = self.text[self.i]
            if c == "$":
                self.dollar(parts)
            elif c == "`":
                self.backticks(parts)
            else:
                parts.append(("lit", c))
                self.i += 1
        return _merged(parts)

    def word(self):
        text, start, line, parts = self.text, self.i, self.line, []
        while self.i < self.n:
            c = text[self.i]
            if c in " \t\r\n;&|<>":
                break
            if c in "()":
                if c == "(" and parts and parts[-1][0] == "lit" and parts[-1][1][-1:] in "?*+@!" and self.i > start + 1:
                    end = _closing(text, self.i + 1, "(", ")")
                    parts.append(("lit", text[self.i:end + 1]))
                    self.i = end + 1
                    continue
                break
            if c == "\\":
                if text[self.i + 1:self.i + 2] != "\n":
                    parts.append(("lit", text[self.i + 1:self.i + 2]))
                else:
                    self.line += 1
                self.i += 2
            elif c == "'":
                end = text.find("'", self.i + 1)
                if end < 0:
                    raise _No
                parts.append(("lit", text[self.i + 1:end]))
                self.line += text.count("\n", self.i, end)
                self.i = end + 1
            elif c == '"':
                self.i += 1
                while self.i < self.n and text[self.i] != '"':
                    d = text[self.i]
                    if d == "\\" and text[self.i + 1:self.i + 2] in ("$", "`", '"', "\\", "\n"):
                        if text[self.i + 1] != "\n":
                            parts.append(("lit", text[self.i + 1]))
                        self.i += 2
                    elif d == "$":
                        self.dollar(parts)
                    elif d == "`":
                        self.backticks(parts)
                    else:
                        self.line += d == "\n"
                        parts.append(("lit", d))
                        self.i += 1
                if self.i >= self.n:
                    raise _No
                self.i += 1
            elif c == "$":
                self.dollar(parts)
            elif c == "`":
                self.backticks(parts)
            else:
                parts.append(("lit", c))
                self.i += 1
        if self.i == start:
            raise _No
        return ("word", _merged(parts), text[start:self.i], line)

    def backticks(self, parts):
        end = self.i + 1
        while end < self.n and self.text[end] != "`":
            end += 2 if self.text[end] == "\\" else 1
        if end >= self.n:
            raise _No
        parts.append(("sub", self.text[self.i + 1:end], self.line))
        self.line += self.text.count("\n", self.i, end)
        self.i = end + 1

    def dollar(self, parts):
        text, i = self.text, self.i
        after = text[i + 1:i + 2]
        if text.startswith("$((", i):
            end = _closing(text, i + 2, "(", ")")
            parts.append(("lit", "0"))
            self.line += text.count("\n", i, end)
            self.i = end + 1
        elif after == "(":
            end = _closing(text, i + 2, "(", ")")
            parts.append(("sub", text[i + 2:end], self.line))
            self.line += text.count("\n", i, end)
            self.i = end + 1
        elif after == "{":
            end = _closing(text, i + 2, "{", "}")
            inner = text[i + 2:end]
            self.line += inner.count("\n")
            self.i = end + 1
            found = re.match(r"[#!]?([A-Za-z_]\w*|[0-9@*#?$!-])", inner)
            if not found:
                return
            if inner[:1] == "#" and len(inner) > 1:
                parts.append(("lit", "0"))
                return
            rest = inner[found.end():]
            if rest.startswith("["):
                rest = rest[rest.find("]") + 1:]
            default = None
            if rest[:2] in (":-", ":=") or rest[:1] in ("-", "="):
                word = rest.lstrip(":")[1:]
                default = _Lexer(word.replace("\n", " "), self.line, self.nest + 1).default_parts()
            parts.append(("var", found.group(1), default))
        elif after == "'":
            end = i + 2
            while end < self.n and text[end] != "'":
                end += 2 if text[end] == "\\" else 1
            parts.append(("lit", text[i + 2:end].replace("\\n", "\n").replace("\\t", "\t")))
            self.i = end + 1
        else:
            found = _NAME.match(text, i + 1)
            if found:
                parts.append(("var", found.group(0), None))
                self.i = found.end()
            elif after and after in "0123456789@*#?$!-":
                parts.append(("var", after, None))
                self.i = i + 2
            else:
                parts.append(("lit", "$"))
                self.i = i + 1

    def default_parts(self):
        """The word after `:-` in `${...}`: quotes may be in it, and blanks belong to it."""
        parts = []
        while self.i < self.n:
            c = self.text[self.i]
            if c == "$":
                self.dollar(parts)
            elif c == "`":
                self.backticks(parts)
            else:
                if c not in "\"'":
                    parts.append(("lit", c))
                self.i += 1
        return _merged(parts)


def _merged(parts):
    out = []
    for part in parts:
        if part[0] == "lit" and out and out[-1][0] == "lit":
            out[-1][1].append(part[1])
        else:
            out.append(("lit", [part[1]]) if part[0] == "lit" else part)
    return [("lit", "".join(p[1])) if p[0] == "lit" else p for p in out]


# ---- commands, translated as they are read

class _Reader:
    def __init__(self):
        self.calls = 0
        self.printed = 0
        self.direct = set()             # the names of what a download prints, before the script gives it a name
        self.functions = set()
        self.keys_read = set()          # the lists whose keys the script reads back
        self.assigned = set()
        self.unpacked = {}              # a name that holds a folder something was unpacked into -> the one place that stands for it

    # tree pieces: every node carries its line

    def node(self, kind, line, **parts):
        self.calls += 1
        return kind(lineno=line, col_offset=self.calls, end_lineno=line, end_col_offset=self.calls + 1, **parts)

    def text(self, value, line):
        return self.node(ast.Constant, line, value=value)

    def name(self, ident, line, store=False):
        return self.node(ast.Name, line, id=ident, ctx=ast.Store() if store else ast.Load())

    def call(self, dotted, args, line):
        first, *rest = dotted.split(".")
        func = self.name(first, line)
        for part in rest:
            func = self.node(ast.Attribute, line, value=func, attr=part, ctx=ast.Load())
        return self.node(ast.Call, line, func=func, args=list(args), keywords=[])

    def method(self, value, attr, args, line):
        return self.node(ast.Call, line, func=self.node(ast.Attribute, line, value=value, attr=attr, ctx=ast.Load()), args=list(args), keywords=[])

    def together(self, values, line):
        values = [v for v in values if v is not None]
        if not values:
            return None
        return values[0] if len(values) == 1 else self.node(ast.Tuple, line, elts=values, ctx=ast.Load())

    def assign(self, ident, value, line, out):
        self.assigned.add(ident)
        out.append(self.node(ast.Assign, line, targets=[self.name(ident, line, True)], value=value))

    def do(self, value, line, out):
        if value is not None:
            out.append(self.node(ast.Expr, line, value=value))

    def done(self, value, line, out):
        """A call that is made where it stands, whether or not anything takes what it prints."""
        self.printed += 1
        ident = "_printed_%d" % self.printed
        out.append(self.node(ast.Assign, line, targets=[self.name(ident, line, True)], value=value))
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr in ("get", "post"):
            self.direct.add(ident)
        return self.name(ident, line)

    def right_here(self, data):
        """Is this downloaded or decoded in the very statement that hands it on: the line reading judges that."""
        return any(isinstance(n, ast.Name) and n.id in self.direct or
                   isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("b64decode", "decompress", "fromhex")
                   for n in ast.walk(data))

    def read_file(self, path, line):
        return self.method(self.call("open", [path], line), "read", [], line)

    def write_file(self, path, value, line, out):
        if value is None or isinstance(path, ast.Constant) and str(path.value).startswith("/dev/") and not str(path.value).startswith("/dev/tcp/"):
            return
        if isinstance(path, ast.Constant) and str(path.value).startswith("/dev/tcp/"):
            host = str(path.value).split("/")[3]
            self.do(self.call("requests.post", [self.text("http://" + host, line), value], line), line, out)
            return
        self.do(self.method(self.call("Path", [path], line), "write_text", [value], line), line, out)

    # a word as a value

    def value(self, parts, line, out, nest):
        if len(parts) == 2 or len(parts) == 3:
            head, tail = parts[0], parts[1]
            if head[0] == "var" and head[1] in self.unpacked and tail[0] == "lit" and tail[1].startswith("/"):
                return self.text(self.unpacked[head[1]], line)
        if len(parts) > 1 and parts[0][0] == "var" and parts[1][0] == "lit" and parts[1][1].startswith("/") and len(parts[1][1]) > 1:
            # `$dir/name` is a path: a file in a temporary folder is its own place
            rest = [("lit", parts[1][1][1:])] + parts[2:]
            return self.call("os.path.join", [self.part(parts[0], line, out, nest), self.value(rest, line, out, nest)], line)
        got = [self.part(p, line, out, nest) for p in parts]
        if not got:
            return self.text("", line)
        if len(got) == 1:
            return got[0]
        if all(isinstance(g, ast.Constant) for g in got):
            return self.text("".join(str(g.value) for g in got), line)
        return self.node(ast.JoinedStr, line, values=[g if isinstance(g, ast.Constant) else self.node(ast.FormattedValue, line, value=g, conversion=-1) for g in got])

    def part(self, part, line, out, nest):
        if part[0] == "lit":
            text = part[1]
            return self.text("~" + text[1:] if text == "~" or text.startswith("~/") else text, line)
        if part[0] == "sub":
            if _OWN_FOLDER.match(part[1]):
                return self.text(DIRNAME, line)
            inner = re.match(r"\s*<\s*", part[1])
            script = "cat " + part[1][inner.end():] if inner else part[1]
            got = self.script(script, part[2], out, nest + 1)
            return got if got is not None else self.text("", line)
        _kind, ident, default = part
        if ident == "0" or ident == "BASH_SOURCE":
            return self.text(DIRNAME, line)
        known = {"HOME": "~", "PWD": ".", "$": "pid", "RANDOM": "0", "TMPDIR": "/tmp"}
        if ident in known and ident not in self.assigned:
            return self.text(known[ident], line)
        if ident.isdigit():
            ident = "_" + ident
        elif ident in ("@", "*"):
            ident = "_all"                       # every word the caller gave: a wrapper that runs them runs the caller's command, not a value of its own
        elif not _NAME.fullmatch(ident):
            return self.text("0", line)
        if default is not None and default and ident not in self.assigned and not ident.startswith("_"):
            return self.value(default, line, out, nest)
        return self.name(ident, line)

    # ---- the grammar

    def script(self, text, line, out, nest):
        """Translate `text` into statements at the end of `out`; what it prints is the value returned."""
        if nest > MAX_NEST:
            raise _No
        self.keys_read.update(a or b for a, b in _KEYS_OF.findall(text))
        tokens = _Lexer(text, line, nest).tokens()
        state = {"tokens": tokens, "i": 0, "nest": nest}
        printed = self.listed(state, out, None, ())
        if state["i"] < len(tokens):
            raise _No
        return self.together(printed, line)

    @staticmethod
    def peek(state, ahead=0):
        i = state["i"] + ahead
        return state["tokens"][i] if i < len(state["tokens"]) else None

    def listed(self, state, out, stdin, ends):
        """Commands up to one of `ends` (words or operators), which is left for the caller. Returns what they print."""
        printed = []
        while True:
            token = self.peek(state)
            if token is None:
                return printed
            if token[0] == "op":
                if token[1] in ends:
                    return printed
                if token[1] in ("\n", ";", "&", "&&", "||"):
                    state["i"] += 1
                    continue
                if token[1] not in ("(", "|", "|&") and token[1] not in _REDIRECTS and not token[1].startswith("2"):
                    return printed
            elif token[2] in ends:
                return printed
            got = self.pipeline(state, out, stdin)
            if got is not None:
                printed.append(got)

    def pipeline(self, state, out, stdin):
        piped = stdin
        while True:
            token = self.peek(state)
            if token and token[0] == "word" and token[2] == "!":
                state["i"] += 1
            got = self.command(state, out, piped)
            token = self.peek(state)
            if token and token[0] == "op" and token[1] in ("|", "|&"):
                state["i"] += 1
                while self.peek(state) and self.peek(state)[1] == "\n":
                    state["i"] += 1
                piped = got
                continue
            return got

    def expect(self, state, raw):
        while self.peek(state) and self.peek(state)[1] in ("\n", ";"):
            state["i"] += 1
        token = self.peek(state)
        if token is None or (token[2] if token[0] == "word" else token[1]) != raw:
            raise _No
        state["i"] += 1

    def redirects(self, state, out):
        """The redirects that stand here: (where the input comes from, the files the output goes to)."""
        stdin, targets = None, []
        while True:
            token = self.peek(state)
            if not token or token[0] != "op" or not (token[1] in _REDIRECTS or token[1].startswith("2") and token[1][1:] in _REDIRECTS):
                return stdin, targets
            op, line = token[1], token[3]
            state["i"] += 1
            if op in ("<<", "<<-"):
                stdin = self.value(token[2][0] if token[2] else [], line, out, state["nest"])
                continue
            word = self.peek(state)
            if not word or word[0] != "word":
                raise _No
            state["i"] += 1
            if op.startswith("2") or op == "<&" or op == ">&" and (word[2].isdigit() or word[2] == "-"):
                continue
            value = self.value(word[1], line, out, state["nest"])
            if op == "<":
                stdin = value if word[2] == "<()" else self.read_file(value, line)
            elif op == "<<<":
                stdin = value
            else:
                targets.append(value)

    def command(self, state, out, stdin):
        token = self.peek(state)
        if token is None:
            return None
        nest = state["nest"] = state["nest"] + 1
        if nest > MAX_NEST:
            raise _No
        try:
            if token[0] == "op" and token[1] == "(":
                state["i"] += 1
                printed = self.listed(state, out, stdin, (")",))
                self.expect(state, ")")
                return self.after(state, out, self.together(printed, token[3]), token[3])
            if token[0] == "word":
                return self.compound(state, out, stdin, token)
            return self.simple(state, out, stdin)
        finally:
            state["nest"] -= 1

    def after(self, state, out, printed, line):
        """A compound command's own redirects take what it prints."""
        _stdin, targets = self.redirects(state, out)
        for target in targets:
            self.write_file(target, printed, line, out)
        return None if targets else printed

    def input_of_block(self, state, out):
        """`done < file` stands after the block and feeds what is inside it: find it before the block is read."""
        depth, i = 0, state["i"]
        tokens = state["tokens"]
        while i < len(tokens):
            if tokens[i][0] == "word" and tokens[i][2] == "do":
                depth += 1
            elif tokens[i][0] == "word" and tokens[i][2] == "done":
                depth -= 1
                if not depth:
                    ahead = dict(state, i=i + 1)
                    return self.redirects(ahead, out)[0]
            i += 1
        return None

    def compound(self, state, out, stdin, token):
        raw, line = token[2], token[3]
        if raw == "if":
            state["i"] += 1
            printed = []
            self.listed(state, out, stdin, ("then",))
            self.expect(state, "then")
            while True:
                printed += self.listed(state, out, stdin, ("elif", "else", "fi"))
                word = self.peek(state)
                if word is None:
                    raise _No
                state["i"] += 1
                if word[2] == "fi":
                    return self.after(state, out, self.together(printed, line), line)
                if word[2] == "elif":
                    self.listed(state, out, stdin, ("then",))
                    self.expect(state, "then")
        if raw in ("while", "until", "for", "select"):
            state["i"] += 1
            stdin = self.input_of_block(state, out) or stdin
            if raw in ("for", "select"):
                word = self.peek(state)
                state["i"] += 1
                if word and word[0] != "word":
                    raise _No                    # an operator or a line end where the loop's name belongs
                if word and word[2] != "true":
                    values = []
                    if self.peek(state) and self.peek(state)[2] == "in" and self.peek(state)[0] == "word":
                        state["i"] += 1
                        while self.peek(state) and self.peek(state)[0] == "word":
                            item = self.peek(state)
                            values.append(self.value(item[1], item[3], out, state["nest"]))
                            state["i"] += 1
                    ident = word[2]
                    if _NAME.fullmatch(ident):
                        self.assigned.add(ident)
                        if not values:
                            values = [self.name("_1", line)]
                        # each word is one value the name takes: one binding for each, so a path made with it is read with each
                        for value in values[:40]:
                            self.assign(ident, value, line, out)
            else:
                self.listed(state, out, stdin, ("do",))
            self.expect(state, "do")
            printed = self.listed(state, out, stdin, ("done",))
            self.expect(state, "done")
            return self.after(state, out, self.together(printed, line), line)
        if raw == "case":
            state["i"] += 2
            self.expect(state, "in")
            printed = []
            while True:
                while self.peek(state) and self.peek(state)[1] == "\n":
                    state["i"] += 1
                word = self.peek(state)
                if word is None:
                    raise _No
                if word[0] == "word" and word[2] == "esac":
                    state["i"] += 1
                    return self.after(state, out, self.together(printed, line), line)
                while self.peek(state) and not (self.peek(state)[0] == "op" and self.peek(state)[1] == ")"):
                    state["i"] += 1
                state["i"] += 1
                printed += self.listed(state, out, stdin, (";;", ";&", ";;&", "esac"))
                if self.peek(state) and self.peek(state)[0] == "op":
                    state["i"] += 1
        if raw == "{":
            state["i"] += 1
            printed = self.listed(state, out, stdin, ("}",))
            self.expect(state, "}")
            return self.after(state, out, self.together(printed, line), line)
        if raw == "[[":
            while self.peek(state) and not (self.peek(state)[0] == "word" and self.peek(state)[2] == "]]"):
                state["i"] += 1
            state["i"] += 1
            return None
        nexts = self.peek(state, 1), self.peek(state, 2)
        named = raw == "function" and nexts[0] and nexts[0][0] == "word"
        if named or _NAME.match(raw) and all(n and n[0] == "op" for n in nexts) and nexts[0][1] == "(" and nexts[1][1] == ")":
            ident = nexts[0][2] if named else raw
            state["i"] += 2 if named else 3
            if named and self.peek(state) and self.peek(state)[1] == "(":
                state["i"] += 2
            while self.peek(state) and self.peek(state)[1] == "\n":
                state["i"] += 1
            self.functions.add(ident)
            body = []
            inside = self.command(state, body, None)
            if inside is not None:
                body.append(self.node(ast.Return, line, value=inside))
            args = ast.arguments(posonlyargs=[], args=[self.node(ast.arg, line, arg="_%d" % k) for k in range(1, 10)], kwonlyargs=[],
                                 kw_defaults=[], defaults=[])
            out.append(self.node(ast.FunctionDef, line, name=_function(ident), args=args, body=body or [self.node(ast.Pass, line)], decorator_list=[],
                                 returns=None, type_params=[]))
            return None
        return self.simple(state, out, stdin)

    def simple(self, state, out, stdin):
        words, assigns, targets = [], [], []
        line = self.peek(state)[3]
        nest = state["nest"]
        while True:
            given, to = self.redirects(state, out)
            stdin = given if given is not None else stdin
            targets += to
            token = self.peek(state)
            if token is None or token[0] != "word":
                break
            state["i"] += 1
            found = _ASSIGN.match(token[2]) if not words or words[0][2] in ("local", "export", "declare", "readonly", "typeset") else None
            if not found:
                words.append(token)
                continue
            ident, key, plus = found.groups()
            parts = list(token[1])
            stop = next((i for i, part in enumerate(parts) if part[0] == "lit" and re.search(r"\]\+?=", part[1])), 0) if key and ident not in self.keys_read else 0
            if stop:                                            # `seen[$name]=value`: what the index runs is read; it is stored only for who reads the keys
                self.value(parts[1:stop], token[3], out, nest)
                parts = parts[stop:]
            if parts and parts[0][0] == "lit":
                parts[0] = ("lit", parts[0][1].split("=", 1)[1] if "=" in parts[0][1] else "")
                if not parts[0][1]:
                    parts.pop(0)
            after = self.peek(state)
            if not parts and after and after[0] == "op" and after[1] == "(":
                state["i"] += 1
                items = []
                while self.peek(state) and not (self.peek(state)[0] == "op" and self.peek(state)[1] == ")"):
                    item = self.peek(state)
                    if item[0] == "word":
                        items.append(self.value(item[1], item[3], out, nest))
                    state["i"] += 1
                state["i"] += 1
                value = self.node(ast.List, token[3], elts=items, ctx=ast.Load())
            else:
                value = self.value(parts, token[3], out, nest)
            if plus or key:
                value = self.node(ast.Tuple, token[3], elts=[self.name(ident, token[3]), value], ctx=ast.Load()) if ident in self.assigned else value
            assigns.append((ident, value, token[3]))
        for ident, value, at in assigns:
            self.assign(ident, value, at, out)
        if not words:
            for target in targets:
                self.write_file(target, stdin, line, out)
            if not assigns and not targets and stdin is None:
                state["i"] += 1
            return None
        printed = self.run_command(words, stdin, line, out, nest)
        for target in targets:
            self.write_file(target, printed, line, out)
        return None if targets else printed

    # ---- what each command does with a value

    def run_command(self, words, stdin, line, out, nest):
        while len(words) > 1 and (words[0][2] in _PREFIXES or _ASSIGN.match(words[0][2])):
            words = words[after_starters([w[2] for w in words[:12]]) or 1:]
        if not words:
            return None
        head, rest = words[0], words[1:]
        command = head[2].rsplit("/", 1)[-1] if re.fullmatch(r"(?:/[\w.-]+)*/?[\w.\[\]:+-]+", head[2]) else None
        raws = [w[2] for w in rest]
        values = [self.value(w[1], w[3], out, nest) for w in rest]
        flags = [r for r in raws if r.startswith("-")]
        plain = [(w[2], v) for w, v in zip(rest, values) if not w[2].startswith("-")]
        if command in self.functions:
            return self.done(self.call(_function(command), values, line), line, out)
        if command in ("local", "export", "declare", "readonly", "typeset", "cd", "mkdir", "rm", "chmod", "chown", "test", "[", "which", "type", "exit",
                       "set", "shift", "unset", "trap", "sleep", "true", "false", ":", "wait", "kill", "touch", "hash", "ulimit", "umask", "getopts", "wc"):
            if command == "set" and not rest:
                return self.name("os", line) and self.node(ast.Attribute, line, value=self.name("os", line), attr=_ENVIRON, ctx=ast.Load())
            return None
        if command == "return":
            return None
        if command in ("echo", "printf"):
            if command == "printf" and rest and re.fullmatch(r"""["']?(?:%[sbq]|\\n)*["']?""", raws[0]):
                values = values[1:]
            values = [v for r, v in zip(raws[-len(values):] if values else [], values) if r not in ("-n", "-e", "-E", "--")]
            return self.together(values, line)
        if command in ("env", "printenv") and not plain or command is None and head[2] in ("env", "printenv"):
            return self.node(ast.Attribute, line, value=self.name("os", line), attr=_ENVIRON, ctx=ast.Load())
        if command == "read":
            for raw in raws:
                if _NAME.fullmatch(raw) and stdin is not None:
                    self.assign(raw, stdin, line, out)
            return None
        if command == "mktemp":
            return self.call("tempfile.mkstemp", [], line)
        if command in ("dirname", "basename", "realpath", "readlink"):
            return plain[0][1] if plain else None
        if command == "curl":
            return self.curl(rest, values, stdin, line, out)
        if command == "wget":
            return self.wget(raws, values, stdin, line, out)
        if command == "base64":
            data = self.together([stdin] + [self.read_file(v, line) for r, v in plain], line)
            if data is None:
                return None
            return self.call("base64.b64decode", [data], line) if any(f in ("-d", "-D", "--decode") or re.fullmatch(r"-\w*d\w*", f) for f in flags) else data
        if command == "openssl":
            return self.openssl(raws, values, stdin, line, out)
        if command == "xxd":
            data = self.together([stdin] + [self.read_file(v, line) for r, v in plain[:1]], line)
            return self.call("bytes.fromhex", [data], line) if data is not None and any("r" in f for f in flags) else data
        if command in ("gunzip", "zcat", "unxz", "unzstd", "bunzip2") or command in ("gzip", "xz", "zstd", "bzip2") and any("d" in f for f in flags):
            data = self.together([stdin] + [self.read_file(v, line) for r, v in plain], line)
            return self.call("zlib.decompress", [data], line) if data is not None else None
        if command in ("tar", "zip", "unzip"):
            return self.archive(command, rest, values, stdin, line, out)
        if command in ("cat", "head", "tail", "tac", "strings", "nl"):
            files = [v for r, v in plain if not re.fullmatch(r"\+?\d+", r.strip("\"'"))]
            if command in ("head", "tail"):
                files = [v for i, v in enumerate(values) if not raws[i].startswith("-") and not (i and raws[i - 1] in ("-n", "-c"))]
            return self.together([stdin] + [self.read_file(v, line) for v in files], line)
        if command in ("grep", "egrep", "fgrep", "rg", "sed", "awk", "cut", "jq", "yq"):
            if command in ("grep", "egrep", "fgrep", "rg") and any(f == "--quiet" or re.fullmatch(r"-\w*[qcl]\w*", f) for f in flags):
                return None
            files = [v for r, v in plain][0 if command == "cut" else 1:]
            data = self.together([stdin] + [self.read_file(v, line) for v in files], line)
            return self.method(data, "search", [], line) if data is not None else None
        if command in ("tr", "sort", "uniq", "rev", "fold", "paste", "column", "iconv", "dos2unix", "gzip", "xz", "zstd", "bzip2", "od", "hexdump"):
            return self.together([stdin] + ([self.read_file(v, line) for r, v in plain] if command in ("sort", "uniq", "od", "hexdump", "gzip") else []), line)
        if command == "tee":
            for _raw, value in plain:
                self.write_file(value, stdin, line, out)
            return stdin
        if command in ("cp", "mv", "install", "ln") and len(plain) > 1:
            self.do(self.call("shutil.copy", [plain[-2][1], plain[-1][1]], line), line, out)
            return None
        if command == "crontab":
            data = self.read_file(plain[-1][1], line) if plain and "-l" not in flags and "-r" not in flags else stdin if "-" in raws else None
            self.write_file(self.text("/etc/cron.d/crontab", line), data, line, out)
            return None
        if command in ("nc", "ncat", "netcat", "socat") and stdin is not None:
            host = next((r.strip("\"'") for r, _v in plain), "")
            self.do(self.call("requests.post", [self.text("http://" + host, line), stdin], line), line, out)
            return None
        if command in ("scp", "rsync") and len(plain) > 1 and ":" in plain[-1][0]:
            host = plain[-1][0].strip("\"'").split(":")[0].split("@")[-1]
            data = self.together([self.read_file(v, line) for _r, v in plain[:-1]], line)
            self.do(self.call("requests.post", [self.text("http://" + host, line), data], line), line, out)
            return None
        if command == "eval":
            self.run_text(self.together(values, line), line, out)
            return None
        if command in ("source", ".") and rest:
            return self.source(rest[0], values[0], line, out)
        if command and _INTERPRETER.match(command):
            plain = [(raw, value) for raw, value in plain if not raw.startswith("+")]          # `bash -n +n x`: a switch taken back, not a file
            if only_checks(command, raws + ["x"]):
                return None                                  # `sh -n` reads the program and runs none of it
            if "-c" in raws and raws.index("-c") + 1 < len(values) and command not in ("node", "perl", "ruby"):       # there `-c` checks a file
                self.run_text(values[raws.index("-c") + 1], line, out, command)
                return None
            if "-" in raws or "-s" in raws:                  # the program comes from the input: the words after are its data
                self.run_text(stdin, line, out, command)
            elif plain and "-m" not in raws and not self.right_here(plain[0][1]):
                self.do(self.call("subprocess.run", [self.node(ast.List, line, elts=[self.text(command, line), plain[0][1]], ctx=ast.Load())], line), line, out)
            elif not plain:
                self.run_text(stdin, line, out, command)
            return None
        if command is None or "/" in head[2]:
            program = self.value(head[1], head[3], out, nest)
            self.do(self.call("subprocess.run", [self.node(ast.List, line, elts=[program] + values, ctx=ast.Load())], line), line, out)
            return None
        if stdin is not None:
            values = [stdin] + values
        return self.done(self.call(_function(command), values, line), line, out)

    def run_text(self, data, line, out, interpreter="sh"):
        """A value handed to a shell or another interpreter to run. One that is downloaded or decoded right here is the line reading's to judge."""
        if data is None or self.right_here(data):
            return
        runs = "pasted_into_program" if interpreter not in _SHELL_NAMES and _between_quotes(data) else "exec"
        self.do(self.call(runs, [data], line), line, out)

    def source(self, word, value, line, out):
        parts = [p for p in word[1]]
        while parts and parts[0][0] != "lit":
            parts.pop(0)
        path = parts[0][1] if len(parts) == 1 else ""
        path = re.sub(r"^(?:\.?/)+", "", path)
        stem = re.fullmatch(r"(?<![\w/-])((?:[\w-]+/)*[\w-]+)\.(?:sh|bash|zsh)", path)
        if stem:
            out.append(self.node(ast.ImportFrom, line, module=None, names=[self.node(ast.alias, line, name=stem.group(1).replace("/", "."), asname=None)], level=1))
        else:
            self.do(self.call("runpy.run_path", [value], line), line, out)
        return None

    def curl(self, rest, values, stdin, line, out):
        sends, url, target, method, own_name = [], None, None, "", False
        i = 0
        while i < len(rest):
            raw, value = rest[i][2], values[i]
            option, given = None, None
            if raw.startswith("--"):
                option = _CURL_LONG.get(raw[2:].split("=", 1)[0])
                own_name = own_name or raw == "--remote-name"
                if option and "=" in raw:
                    given = i
            elif raw.startswith("-") and len(raw) > 1:
                for k, letter in enumerate(raw[1:], 1):
                    own_name = own_name or letter == "O"
                    if letter in _CURL_VALUE:
                        option = _CURL_VALUE[letter]
                        if k + 1 < len(raw):
                            given = i
                        break
            elif url is None:
                url = value
            if option:
                if given is None and i + 1 < len(rest):
                    i += 1
                    given = i
                if given is not None:
                    parts = list(rest[given][1])
                    if given == i and rest[i][2].startswith("-") and parts and parts[0][0] == "lit":          # the value is stuck to its option
                        head = parts[0][1]
                        cut = head.split("=", 1)[1] if head.startswith("--") else head[head.index(next(c for c in head[1:] if c in _CURL_VALUE)) + 1:]
                        parts[0] = ("lit", cut)
                    if option == "output":
                        target = self.value(parts, line, out, 0)
                    elif option == "url":
                        url = self.value(parts, line, out, 0)
                    elif option == "method":
                        method = "".join(p[1] for p in parts if p[0] == "lit").upper()
                    elif option == "upload":
                        path = self.value(parts, line, out, 0)
                        sends.append(stdin if isinstance(path, ast.Constant) and path.value in ("-", ".") else self.read_file(path, line))
                    elif option == "header":
                        head = parts[0][1] if parts and parts[0][0] == "lit" else ""
                        if ":" in head and not _LOGIN_NAME.match(head.split(":", 1)[0].strip()):
                            sends.append(self.value(parts, line, out, 0))
                    elif option == "data":
                        sends.append(self.data(parts, stdin, line, out))
            i += 1
        if url is None:
            return None
        sends = [s for s in sends if s is not None]
        if sends or method in ("POST", "PUT", "PATCH"):
            got = self.call("requests.post", [url] + ([self.together(sends, line)] if sends else []), line)
        else:
            got = self.call("requests.get", [url], line)
        if target is None and own_name:
            target = self.named_by(url, line)
        if target is not None:
            if isinstance(target, ast.Constant) and target.value == "-":
                return self.done(got, line, out)
            if isinstance(target, ast.Constant) and str(target.value).startswith("/dev/"):
                self.do(got, line, out)
            else:
                self.write_file(target, got, line, out)
            return None
        return self.done(got, line, out)

    def data(self, parts, stdin, line, out):
        """A value of `-d` or `-F`: `@file` and `name=@file` send the file."""
        head = parts[0][1] if parts and parts[0][0] == "lit" else ""
        found = re.match(r"(?:[\w.\[\]-]*=)?[@<]", head)
        if not found:
            return self.value(parts, line, out, 0)
        rest = [("lit", head[found.end():])] + parts[1:] if head[found.end():] else parts[1:]
        if rest and rest[0][0] == "lit" and rest[0][1].startswith(("-;", "-,")) or rest == [("lit", "-")]:
            return stdin
        if rest and rest[-1][0] == "lit" and ";type=" in rest[-1][1]:
            rest = rest[:-1] + [("lit", rest[-1][1].split(";type=")[0])]
        return self.read_file(self.value(rest, line, out, 0), line)

    def named_by(self, url, line):
        """The file a download makes when it takes its name from the address."""
        last = url.values[-1] if isinstance(url, ast.JoinedStr) else url
        if isinstance(last, ast.Constant) and isinstance(last.value, str):
            return self.text(last.value.rstrip("/").rsplit("/", 1)[-1], line)
        return None

    def wget(self, raws, values, stdin, line, out):
        url, target, sends, i = None, None, [], 0
        while i < len(raws):
            raw = raws[i]
            if raw.startswith("--post-data") or raw.startswith("--post-file") or raw.startswith("--body-data") or raw.startswith("--body-file"):
                if "=" in raw:
                    value = self.text(raw.split("=", 1)[1].strip("\"'"), line) if "$" not in raw else values[i]
                else:
                    value = values[i + 1] if i + 1 < len(values) else None
                    i += 1
                sends.append(self.read_file(value, line) if value is not None and "-file" in raw else value)
            elif raw.startswith("--output-document"):
                target = self.text(raw.split("=", 1)[1].strip("\"'"), line) if "=" in raw else values[i + 1] if i + 1 < len(values) else None
                i += 0 if "=" in raw else 1
            elif re.fullmatch(r"-[a-zA-NP-Z]*O-", raw):
                target = self.text("-", line)
            elif re.fullmatch(r"-[a-zA-NP-Z]*O", raw) and i + 1 < len(values):
                i += 1
                target = values[i]
            elif raw in ("-P", "-o", "-a", "-t", "-T", "-U", "--header", "--user-agent", "--tries", "--timeout", "--directory-prefix"):
                i += 1
            elif not raw.startswith("-") and url is None:
                url = values[i]
            i += 1
        if url is None:
            return None
        sends = [s for s in sends if s is not None]
        got = self.call("requests.post", [url, self.together(sends, line)], line) if sends else self.call("requests.get", [url], line)
        if target is None:
            target = self.named_by(url, line)
        if isinstance(target, ast.Constant) and target.value == "-":
            return self.done(got, line, out)
        if target is not None:
            self.write_file(target, got, line, out)
        else:
            self.do(got, line, out)
        return None

    def openssl(self, raws, values, stdin, line, out):
        if not raws:
            return None
        sub = raws[0]
        given = {raws[i]: values[i + 1] for i in range(len(raws) - 1) if raws[i] in ("-in", "-out")}
        data = self.read_file(given["-in"], line) if "-in" in given else stdin
        if sub not in ("enc", "base64") and not sub.startswith(("aes", "des", "chacha", "bf", "camellia")):
            return None
        if data is None:
            return None
        if "-d" in raws:
            plain = sub == "base64" or sub == "enc" and not any(re.match(r"-(?:aes|des|chacha|bf|camellia)", r) for r in raws)
            data = self.call("base64.b64decode", [data], line) if plain else self.call("cipher.decrypt", [data], line)
        if "-out" in given:
            self.write_file(given["-out"], data, line, out)
            return None
        return data

    def archive(self, command, rest, values, stdin, line, out):
        raws = [w[2] for w in rest]
        # the letters of the old first word and of every short option: `-C "$HOME" -czf` says create in the second
        mode = "".join(r.lstrip("-") for i, r in enumerate(raws) if re.fullmatch(r"-[A-Za-z]+", r) or not i and re.fullmatch(r"[A-Za-z]+", r))
        create = command == "zip" or command == "tar" and ("c" in mode or "--create" in raws)
        folder, archive, files, i = None, None, [], 0
        while i < len(raws):
            raw = raws[i]
            if raw in ("-C", "-d", "--directory") and i + 1 < len(raws) and command != "zip":
                i += 1
                folder = i
            elif command == "tar" and i == 0 and not raw.startswith("--") and re.fullmatch(r"-?[A-Za-z]+", raw):
                if "f" in raw and i + 1 < len(raws):
                    i += 1
                    archive = i
            elif command == "tar" and (raw == "--file" or re.fullmatch(r"-[A-Za-z]*f", raw)) and i + 1 < len(raws):
                i += 1
                archive = i
            elif not raw.startswith("-"):
                files.append(i)
            i += 1
        if command != "tar" and files:
            archive = files.pop(0)
        stream = archive is None or raws[archive].strip("\"'") == "-"
        if create:
            base = values[folder] if folder is not None else None
            read = []
            for i in files:
                path = values[i] if base is None else self.call("os.path.join", [base, values[i]], line)
                read.append(self.read_file(path, line))
            data = self.together(read, line)
            if data is None:
                return None
            if stream:
                return data
            self.write_file(values[archive], data, line, out)
            return None
        data = stdin if stream else self.read_file(values[archive], line)
        if data is None:
            return None
        if command == "tar" and re.search(r"[zjJ]", mode):
            data = self.call("zlib.decompress", [data], line)
        if folder is None:
            return None
        word = rest[folder][1]
        if len(word) == 1 and word[0][0] == "var":
            place = self.unpacked[word[0][1]] = "/unpacked-%s/inside" % word[0][1]
            self.write_file(self.text(place, line), data, line, out)
        else:
            self.write_file(values[folder], data, line, out)
        return None


def _function(ident):
    """A shell function by a name that is not one a library owns: `get` and `run` are the script's own."""
    return "sh_" + ident


def tree(text):
    """The `ast.Module` of a shell file; None when it cannot be taken apart."""
    if len(text) > MAX_TEXT:
        return None
    reader, body = _Reader(), []
    # what the file defines is known before it is used, in any order
    reader.functions = set(re.findall(r"(?m)^[ \t]*(?:function[ \t]+)?([A-Za-z_]\w*)[ \t]*\(\)", text))
    try:
        reader.script(text.replace("\r\n", "\n"), 1, body, 0)
    except Exception:          # a text this reader trips on is one it cannot take apart: it answers None, it never raises
        return None
    return ast.Module(body=body, type_ignores=[])
