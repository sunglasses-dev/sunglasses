"""A second reading of a send that the secrets check is about to name: does it carry anything? The check holds names widely (for the whole
file, every word of a statement). This reading can only take a line away, never add one, and it says "yes, it carries" whenever it cannot
tell. Text is only read here, never run.

It counts the names a statement really reads: not the words of a quoted text (the fields of an f-string or a template are code and
do count), not the keyword of a call, not the name the statement itself assigns, and in Python only the names of the function it is in.
A js send that only stands inside a text is a text. An address in a User-Agent text is who is calling, and the call goes elsewhere."""
import ast
import re
from bisect import bisect_right

_WORD = re.compile(r"\$\{?([A-Za-z_]\w*)\}?|\b([A-Za-z_]\w*)\b")
_PY_PREFIX = re.compile(r"(?<![\w.])(?:[rR]?[fF][rR]?)$")
_ASSIGN = re.compile(r"^(?:export\s+|const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*(?::[^=]*)?=(?!=)\s*(.*)$", re.S)
_CALLED = re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*\(")
# the file can reach a name by its text, or run a text: then what is quoted cannot be set aside
_BY_TEXT = {
    "py": re.compile(r"(?<![\w.])(?:locals|globals|vars|eval|exec)\s*\(|\bgetattr\s*\(\s*[^,()]{1,80},\s*(?![\"'])|__dict__"),
    "js": re.compile(r"(?<![\w.])eval\s*\(|\bnew\s+Function\b|\bvm\.run|\b(?:window|globalThis|global|self)\s*\["),
}
_JS_RUNS_TEXT = re.compile(r"child_process|\bexecSync\b|\bspawn(?:Sync)?\s*\(|\bexecFile|(?<![\w.])exec\s*\(|\.(?:evaluate|addScriptTag|executeJavaScript)\s*\(|<script")
_AGENT_KEY = re.compile(r"(?i)\buser[-_]?agent\b[\"']?\]?\s*[:=,]\s*")
_AGENT_OPTION = re.compile(r"(?<!\S)(?:-A|--user-agent)(?:\s+|=)")
# a method of this name on another object is nearly always the library's, not a function of this file
_LIBRARY_NAMES = {"get", "post", "put", "patch", "delete", "head", "request", "open", "read", "write", "load", "loads", "dump", "dumps", "join",
                  "format", "items", "keys", "values", "append", "add", "update", "run", "urlopen", "replace", "split", "strip"}
ROUNDS = 8
MAX_BINDS = 4000                  # a file larger than these keeps the first reading as it is
MAX_CALLS = 3000
MAX_SAME_NAME = 4
MAX_PART = 20000


def _close_of(t, i, quote):
    """The index of the closing quote of a string opened before `i`, or -1."""
    n = len(t)
    while i < n:
        if t[i] == "\\":
            i += 2
            continue
        if t.startswith(quote, i):
            return i
        i += 1
    return -1


def _fields(t, a, b, opener):
    """The parts of the string t[a:b] that are code: {..} of an f-string, ${..} of a template."""
    out, i = [], a
    while i < b:
        if t[i] == "\\":
            i += 2
            continue
        if opener == "{" and t.startswith("{{", i):
            i += 2
            continue
        if t.startswith(opener, i):
            depth, j = 0, i + len(opener)
            while j < b and not (t[j] == "}" and depth == 0):
                depth += (t[j] == "{") - (t[j] == "}")
                j += 1
            out.append((i, j + 1))
            i = j + 1
            continue
        i += 1
    return out


def text_spans(t, lang, patterns=None):
    """[(start, end)] of the parts of a py or js statement that are quoted text or comment, not code. A quote that does not close marks
    nothing. `patterns` takes the spans that are js patterns."""
    spans, i, n = [], 0, len(t)
    before = ""                                       # the last sign that is not a space: a "/" after an operator starts a js pattern
    unclosed = set()                                  # quotes already known to have no end further on
    while i < n:
        c = t[i]
        if lang == "py" and c == "#":
            j = t.find("\n", i)
            j = n if j < 0 else j
            spans.append((i + 1, j))
            i = j
            continue
        if lang == "js" and c == "/" and t[i + 1:i + 2] in ("/", "*") and t[i - 1:i] != ":":
            end = t.find("\n" if t[i + 1] == "/" else "*/", i + 2)
            end = n if end < 0 else end
            spans.append((i + 2, end))
            i = end + (2 if t[i + 1] == "*" else 0)
            continue
        if lang == "js" and c == "/" and (not before or before in "(,=:[!&|?{};+-*%<>~^") and t[i + 1:i + 2] not in ("/", "*"):
            j, in_class = i + 1, False
            while j < min(n, i + 500) and t[j] != "\n" and (t[j] != "/" or in_class):
                if t[j] == "\\":
                    j += 1
                elif t[j] in "[]":
                    in_class = t[j] == "["
                j += 1
            if j < n and t[j] == "/":
                spans.append((i + 1, j))
                if patterns is not None:
                    patterns.append((i + 1, j))
                i, before = j + 1, "a"
                continue
        if c == '"' or c == "'" or (c == "`" and lang == "js"):
            quote = t[i:i + 3] if lang == "py" and t[i:i + 3] in ('"""', "'''") else c
            j = -1 if quote in unclosed else _close_of(t, i + len(quote), quote)
            if j >= 0 and lang == "js" and c != "`" and re.search(r"(?<!\\)\n", t[i:j]):
                i += 1                                    # a js quote does not run on to another line: this one opens nothing
                continue
            if j < 0:
                unclosed.add(quote)
                i += len(quote)
                continue
            a = i + len(quote)
            code = []
            if lang == "py" and _PY_PREFIX.search(t, max(0, i - 3), i):
                code = _fields(t, a, j, "{")
            elif c == "`":
                code = _fields(t, a, j, "${")
            at = a
            for x, y in code:
                spans.append((at, x))
                at = y
            spans.append((at, j))
            i, before = j + len(quote), "a"
            continue
        if not c.isspace():
            before = c
        i += 1
    return [(a, b) for a, b in spans if b > a]


def _inside(spans, starts, at):
    k = bisect_right(starts, at) - 1
    return k >= 0 and at < spans[k][1]


def names_read(t, lang):
    """[(name, is_attribute)] that the statement reads."""
    spans = text_spans(t, lang)
    starts = [a for a, _b in spans]
    out = []
    for m in _WORD.finditer(t):
        at, name = m.start(), m.group(1) or m.group(2)
        if _inside(spans, starts, at):
            continue
        head = t[max(0, at - 200):at].rstrip()[-1:]
        if lang == "py":
            tail = t[m.end():m.end() + 3].lstrip()
            if tail.startswith("=") and not tail.startswith("==") and head in ("(", ","):
                continue                              # the keyword of a call names a parameter, not a value
        out.append((name, head == "."))
    return out


def without_agent_label(t):
    """The statement with the text of a User-Agent taken out: an address in it says who is calling, not where the call goes."""
    for rx in (_AGENT_KEY, _AGENT_OPTION):
        at = 0
        while True:
            m = rx.search(t, at)
            if not m:
                break
            header = re.search(r"([\"'])\s*$", t[max(0, m.start() - 4):m.start()])
            if header and m.group(0).rstrip().endswith(":") and not m.group(0).rstrip().rstrip(":").rstrip().endswith(("\"", "'", "]")):
                end = _close_of(t, m.end(), header.group(1))           # -H "User-Agent: ...": the rest of that string
                end = len(t) if end < 0 else end
            else:
                end = _value_end(t, m.end())
            t = t[:m.end()] + t[end:]
            at = m.end()
    return t


def _value_end(t, i):
    """Where the value that starts at `i` ends: the next comma, closing bracket, pipe or ";" that stands outside it."""
    depth, n = 0, len(t)
    spaced = t[max(0, i - 1):i] in (" ", "=")
    while i < n:
        c = t[i]
        if c in "\"'`":
            j = _close_of(t, i + 1, c)
            i = n if j < 0 else j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if not depth:
                break
            depth -= 1
        elif not depth and (c in ",;|\n" or (spaced and c == " " and t[i + 1:i + 2] in ("-", "h"))):
            break
        i += 1
    return i


def without_pattern_quotes(t):
    """A js statement with the quote marks inside its patterns blanked: a quote there opens no text."""
    found = []
    text_spans(t, "js", found)
    chars = list(t)
    for a, b in found:
        for i in range(a, b):
            if chars[i] in "\"'`":
                chars[i] = " "
    return "".join(chars)


class _GiveUp(Exception):
    pass


class _Python:
    """The functions of a Python file: which one each line is in, which names are its own, who calls whom, what comes back."""

    def __init__(self, text, tree=None):
        tree = ast.parse(text) if tree is None else tree
        self.tree = tree
        self.lines = [ln.encode("utf-8", "replace") for ln in text.split("\n")]
        self.parent, self.local, self.glob, self.line_scope, self.defs = {}, {}, {}, {}, {}
        self.binds, self.calls, self.returns = [], [], []     # ((kind, name), value, scope); (call, scope); (function, value)
        self.methods, self.passed_on, self.called_names, self.loops = set(), set(), set(), set()     # loops: the values that are gone through one by one
        called, nonlocals = set(), []
        stack = [(tree, None, None)]                          # (node, function it is in, class it is in)
        while stack:
            node, fn, cls = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if fn is not None:
                    self.local[fn].add(node.name)
                self.parent[node] = fn
                args = node.args
                every = args.posonlyargs + args.args + args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x]
                self.local[node], self.glob[node] = {a.arg for a in every}, set()
                for n in range(node.lineno, node.end_lineno + 1):
                    self.line_scope[n] = node                 # a function inside is popped later and writes over its own lines
                self.defs.setdefault(node.name, []).append(node)
                if cls:
                    self.methods.add(node.name)
                    if node.name == "__init__":
                        self.defs.setdefault(cls, []).append(node)
                positional = args.posonlyargs + args.args
                named = positional[len(positional) - len(args.defaults):] if args.defaults else []
                for a, value in list(zip(named, args.defaults)) + [(a, v) for a, v in zip(args.kwonlyargs, args.kw_defaults) if v is not None]:
                    self.binds.append((("param", a.arg), value, node))
                if any(not (isinstance(d, ast.Name) and d.id in ("staticmethod", "classmethod", "property")) for d in node.decorator_list):
                    self.passed_on.add(node.name)
                fn, cls = node, None
            elif isinstance(node, ast.ClassDef):
                cls = node.name
            elif isinstance(node, ast.Global) and fn is not None:
                self.glob[fn].update(node.names)
            elif isinstance(node, ast.Nonlocal) and fn is not None:
                nonlocals.append((fn, node.names))
            elif isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Store) and fn is not None:
                    self.local[fn].add(node.id)
                elif isinstance(node.ctx, ast.Load) and id(node) not in called:
                    self.passed_on.add(node.id)
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and id(node) not in called:
                self.passed_on.add(node.attr)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    self._bind(target, node.value, fn)
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value is not None:
                self._bind(node.target, node.value, fn)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                self._bind(node.target, node.iter, fn)
                self.loops.add(id(node.iter))
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                self._bind(node.optional_vars, node.context_expr, fn)
            elif isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)) and fn is not None and node.value is not None:
                self.returns.append((fn, node.value))
            elif isinstance(node, ast.Call):
                called.add(id(node.func))
                self.calls.append((node, fn))
                name = getattr(node.func, "id", getattr(node.func, "attr", None))
                self.called_names.add(name)
                on_other = isinstance(node.func, ast.Attribute) and not (isinstance(node.func.value, ast.Name) and node.func.value.id in ("self", "cls"))
                if on_other and name in _LIBRARY_NAMES:
                    self.passed_on.add(name)                  # it may be a method of this file: who calls it is not shown
            stack.extend((child, fn, cls) for child in reversed(list(ast.iter_child_nodes(node))))
        for fn in self.local:
            self.local[fn] -= self.glob[fn]
        for fn, names in nonlocals:
            self.local[fn] -= set(names)
        if len(self.binds) > MAX_BINDS or len(self.calls) > MAX_CALLS or any(len(v) > MAX_SAME_NAME for v in self.defs.values()):
            raise _GiveUp

    def _bind(self, target, value, scope):
        if isinstance(target, ast.Name):
            self.binds.append((("name", target.id), value, scope))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for one in target.elts:
                self._bind(one, value, scope)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, value, scope)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            chain = target
            while isinstance(chain, (ast.Attribute, ast.Subscript)):
                base = chain.value
                if isinstance(base, ast.Name):
                    if base.id not in ("self", "cls"):
                        self.binds.append((("name", base.id), value, scope))
                    elif isinstance(chain, ast.Attribute):
                        self.binds.append((("attr", chain.attr), value, scope))
                chain = base

    def segment(self, node):
        a, b = node.lineno - 1, node.end_lineno - 1
        part = list(self.lines[a:b + 1])
        part[-1] = part[-1][:node.end_col_offset]
        part[0] = part[0][node.col_offset:]
        text = b"\n".join(part)
        if len(text) > MAX_PART:
            raise _GiveUp
        return text.decode("utf-8", "replace")

    def home(self, scope, name):
        """The key a name filled in `scope` is stored under: the nearest function that owns the name, else the file."""
        while scope is not None and name not in self.glob[scope]:
            if name in self.local[scope]:
                return (scope, name)
            scope = self.parent[scope]
        return (None, name)

    def seen(self, held, scope, name):
        while scope is not None:
            if name in self.local[scope]:
                return (scope, name) in held
            scope = self.parent[scope]
        return (None, name) in held

    def bound(self):
        """(function, parameter, argument, scope of the call) for every argument a call of this file gives a function of this file."""
        for call, scope in self.calls:
            func = call.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if isinstance(func, ast.Attribute) and not (isinstance(func.value, ast.Name) and func.value.id in ("self", "cls")):
                name = name if name in self.methods and name not in _LIBRARY_NAMES else None
            for fn in self.defs.get(name, ()):
                args = fn.args
                params = [a.arg for a in args.posonlyargs + args.args]
                if params[:1] in (["self"], ["cls"]):
                    params = params[1:]
                every = params + [a.arg for a in args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x]]
                for i, arg in enumerate(call.args):
                    if isinstance(arg, ast.Starred):
                        for p in every:
                            yield fn, p, arg.value, scope
                    elif i < len(params):
                        yield fn, params[i], arg, scope
                    elif args.vararg:
                        yield fn, args.vararg.arg, arg, scope
                for kw in call.keywords:
                    if kw.arg is None:
                        for p in every:
                            yield fn, p, kw.value, scope
                    elif kw.arg in every:
                        yield fn, kw.arg, kw.value, scope
                    elif args.kwarg:
                        yield fn, args.kwarg.arg, kw.value, scope


class Reading:
    """carries(statement): False only when this reading finds nothing secret that the statement sends."""

    def __init__(self, text, lang, stmts, is_source, sink_rx, split, by_text=True):
        self.lang, self.is_source, self.sink_rx, self.split = lang, is_source, sink_rx, split
        self.parts = {}
        self.held, self.attrs, self.returned, self.python, self.gave_up = set(), set(), set(), None, False
        try:
            if lang not in _BY_TEXT or by_text and _BY_TEXT[lang].search(text):   # by_text False: the question is about the `exec` itself
                raise _GiveUp                                 # a shell script, or a file that reaches names by their text
            if lang == "py":
                self.python = _Python(text)
                self._follow_python()
            else:
                self._follow_js([part for s in stmts for part in self._parts(s.text)])
        except (_GiveUp, SyntaxError, ValueError, RecursionError, MemoryError):
            self.gave_up = True

    def _reads_a_held_name(self, t, scope, assigned=None):
        for name, is_attribute in names_read(t, self.lang):
            if name == assigned:
                continue
            if self.python is None:
                if (None, name) in self.held:
                    return True
            elif is_attribute:
                if name in self.attrs or (None, name) in self.held:
                    return True
            elif self.python.seen(self.held, scope, name):
                return True
        return bool(self.returned) and any(n in self.returned for n in _CALLED.findall(t))

    def _holds(self, t, scope, assigned=None):
        return self.is_source(t) or self._reads_a_held_name(t, scope, assigned)

    def _follow_js(self, stmts):
        """The names that hold a secret, file wide as the first reading has them, read without the quoted words."""
        for _ in range(ROUNDS):
            before = len(self.held)
            for text in stmts:
                m = _ASSIGN.match(text)
                if m and (None, m.group(1)) not in self.held and self._holds(m.group(2), None, m.group(1)):
                    self.held.add((None, m.group(1)))
            if len(self.held) == before:
                return
        raise _GiveUp

    def _follow_python(self):
        py = self.python
        parts = [(kind, name, scope, py.segment(value), scope) for (kind, name), value, scope in py.binds]
        parts += [("param", param, fn, py.segment(arg), scope) for fn, param, arg, scope in py.bound()]
        parts += [("returned", fn.name, None, py.segment(value), fn) for fn, value in py.returns]
        if len(parts) > MAX_BINDS * 2:
            raise _GiveUp
        for _ in range(ROUNDS):
            before = len(self.held) + len(self.attrs) + len(self.returned)
            for kind, name, owner, t, scope in parts:
                if not self._holds(t, scope):
                    continue
                if kind == "attr":
                    self.attrs.add(name)
                elif kind == "returned":
                    self.returned.add(name)
                elif kind == "param":
                    self.held.add((owner, name))
                else:
                    self.held.add(py.home(scope, name))
            # a function whose caller is not shown: used as a value, any name of the same spelling may be passed to it; else one of the file
            names = {n for _owner, n in self.held}
            for spelled, fns in py.defs.items():
                passed = spelled in py.passed_on
                if not passed and spelled in py.called_names:
                    continue
                for fn in fns:
                    args = fn.args
                    for a in args.posonlyargs + args.args + args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x]:
                        if a.arg not in ("self", "cls") and ((None, a.arg) in self.held or passed and a.arg in names):
                            self.held.add((fn, a.arg))
            if len(self.held) + len(self.attrs) + len(self.returned) == before:
                return
        raise _GiveUp

    def _parts(self, t):
        """The statements a js statement really is. A quote inside a pattern can glue the rest of a file into one."""
        if "\n" not in t:
            return [t]
        got = self.parts.get(t)
        if got is None:                                    # one long statement can hold many sends: it is cut once
            got = self.parts[t] = [part.text for part in self.split(without_pattern_quotes(t))] or [t]
        return got

    def carries(self, stmt):
        if self.gave_up:
            return True
        if self.lang == "js":
            sends = [part for part in self._parts(stmt.text) if self.sink_rx.search(part)] or [stmt.text]
            return any(self._carries_one(part, stmt.line) for part in sends)
        return self._carries_one(stmt.text, stmt.line)

    def _carries_one(self, t, line):
        if self.lang == "js" and not _JS_RUNS_TEXT.search(t):
            found = list(self.sink_rx.finditer(t))
            spans = text_spans(t, "js")
            starts = [a for a, _b in spans]
            if found and all(_inside(spans, starts, m.start()) for m in found):
                return False                                  # every send of the statement is only a text
        if self.is_source(t):
            return True
        scope = self.python.line_scope.get(line) if self.python else None
        m = _ASSIGN.match(t)
        return self._reads_a_held_name(m.group(2) if m else t, scope)
