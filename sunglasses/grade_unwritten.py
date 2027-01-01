"""A setting taken by a name that is not written at the place it is taken, written out in the plain form, line for line, so the reader of a script judges
it as it judges the plain form.

`worked_out` writes out what the file itself shows: a name held in a variable or a constant, glued or formatted from quoted pieces, or a member of a
written list; the settings taken one at a time over the environment's own names; and a setting the script wrote itself. `not_shown` writes out what is
left, where the name comes from outside the file, as a setting of no particular name. The caller reads these texts on top of the file as it stands and
only adds lines from them, so nothing here can make a reading softer.

The file chooses what is worked out here, so every part of the work has a ceiling, and what is past a ceiling is written as a name that is not shown: a line
to look at, never silence."""
import ast
import functools
import re

# the words this module looks for in the scripts it reads; this package reads none of them for itself
_PY_ENV_WORDS = frozenset("environ getenv putenv".split())
_ENV, _GETENV, _PUTENV = sorted(_PY_ENV_WORDS)
# a key of a service no host belongs to: the second reading fails it exactly where it goes to a host the file shows to be outside, and the caller makes
# that a line to look at, which is all an unseen name can carry
A_NAME_NOT_SHOWN = "UNSEEN_API_KEY"
_WHOLE = {"py": "os.%s" % _ENV, "js": "process.%s" % "env"}
_AS_WHOLE = {"py": "dict(%s)" % _WHOLE["py"], "js": "{ ...%s }" % _WHOLE["js"]}
MAX_NAMES = 32        # the names one expression can be; a list or a variable with more is a name the file does not show
MAX_KEYS = 24         # JavaScript: the variables in brackets that are worked out in one file, each of them once
MAX_WORK = 20000      # Python: the steps of working names out in one file
MAX_WRITTEN = 64      # the settings the script wrote itself that are kept
MAX_ADDED = 400       # the names that may be written out in one file, over all its places
_NO_NAME = "_()"      # a name no script can give a value to: what stands in the brackets where a ceiling is reached
_HELD = "_set_by_this_script_"
_A_NAME = re.compile(r"\w{1,120}")


def _one(lang, name):
    return "%s[\"%s\"]" % (_WHOLE[lang], name)


def _several(lang, names):
    written = [_one(lang, name) for name in names if _A_NAME.fullmatch(name)][:MAX_NAMES]
    if not written:
        return None
    if len(written) == 1:
        return written[0]
    return ("(%s)" if lang == "py" else "[%s]") % ", ".join(written)


class _Room:
    """the names still free to be written out in this file; a place past them is written as a name that is not shown"""
    def __init__(self, lang):
        self.left, self.none = MAX_ADDED, "%s[%s]" % (_WHOLE[lang], _NO_NAME)
        self.whole = _WHOLE[lang]

    def fit(self, new):
        self.left -= new.count(self.whole)
        return new if self.left >= 0 else self.none


def _filled(shape, values, percent):
    """[text and value, in turn] for a shape that holds only plain places (%s, or {} and {0}), or None; no width, attribute or index is followed"""
    if percent:
        pieces = shape.split("%s")
        if shape.count("%") != len(pieces) - 1 or len(pieces) - 1 != len(values):
            return None
        return [x for at, piece in enumerate(pieces) for x in ([values[at - 1]] if at else []) + [[piece]]]
    parts = re.split(r"\{(\d{0,2})\}", shape)
    out = [[parts[0]]]
    if any(brace in piece for piece in parts[::2] for brace in "{}"):
        return None
    for turn, (number, piece) in enumerate(zip(parts[1::2], parts[2::2])):
        at = int(number) if number else turn
        if at >= len(values):
            return None
        out += [values[at], [piece]]
    return out


def _joined(choices):
    """every text that one of each of `choices` glued in turn can be, or None where they are more than the ceiling or longer than a name"""
    out = [""]
    for got in choices:
        if not got or len(out) * len(got) > MAX_NAMES:
            return None
        out = [before + after for before in out for after in got]
        if max(map(len, out)) > 120:
            return None
    return out


def _put(text, spans):
    """`text` with each (start, end, new) written in, keeping every line where it was; of two that overlap the later one in the text stands"""
    last, pieces = len(text), []
    for start, end, new in sorted(spans, reverse=True):
        if end <= last:
            pieces += [text[end:last], "\n" * (text.count("\n", start, end) - new.count("\n")), new]
            last = start
    pieces.append(text[:last])
    return "".join(reversed(pieces))


def _in_a_shell_text(segment, held):
    """`$NAME` of a setting the script wrote, in a quoted text a shell may be given, as the shell would read what was written"""
    for name, what in held.items():
        if what and name in segment:
            segment = re.sub(r"\$(?:%s(?!\w)|\{%s\})" % (re.escape(name), re.escape(name)), lambda m, to=what: to, segment)
    return segment


# -------------------------------------------------------------------- Python

class _Python:
    def __init__(self, text):
        self.text = text
        self.nodes = list(ast.walk(ast.parse(text)))
        self.lines = text.split("\n")
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line) + 1)
        self.given, self.loops, self.fields, self.unknown = {}, {}, {}, set()
        self.held, self.work, self.walked, self.places = {}, 0, {}, None
        for node in self.nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._gives(target, node.value)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self._gives(node.target, node.value)
            elif isinstance(node, ast.NamedExpr):
                self._gives(node.target, node.value)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                self.unknown.add(node.target.id)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                self._walks(node.target, node.iter)
            elif isinstance(node, ast.arg):
                self.unknown.add(node.arg)
            if isinstance(node, ast.ClassDef):
                for inner in node.body:
                    if isinstance(inner, ast.Assign) and len(inner.targets) == 1 and isinstance(inner.targets[0], ast.Name):
                        self.fields.setdefault(inner.targets[0].id, []).append(inner.value)

    def _gives(self, target, value):
        if isinstance(target, ast.Name):
            self.given.setdefault(target.id, []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            same = isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
            for at, each in enumerate(target.elts):
                if isinstance(each, ast.Name):
                    if same:
                        self.given.setdefault(each.id, []).append(value.elts[at])
                    else:
                        self.unknown.add(each.id)

    def _walks(self, target, over):
        if isinstance(target, ast.Name):
            self.loops.setdefault(target.id, []).append((over, None))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for at, each in enumerate(target.elts):
                if isinstance(each, ast.Name):
                    self.loops.setdefault(each.id, []).append((over, at))

    def span(self, node):
        def at(row, col):
            line = self.lines[row - 1]
            if not line.isascii():
                col = len(line.encode("utf-8", "replace")[:col].decode("utf-8", "replace"))
            return self.starts[row - 1] + col
        return at(node.lineno, node.col_offset), at(node.end_lineno, node.end_col_offset)

    def source(self, node):
        start, end = self.span(node)
        return self.text[start:end]

    def is_env(self, node):
        return (isinstance(node, ast.Attribute) and node.attr == _ENV and isinstance(node.value, ast.Name) and node.value.id == "os"
                or isinstance(node, ast.Name) and node.id == _ENV)

    def taken(self):
        """[(node, the expression for the name)] for every place a setting is taken out of the environment"""
        if self.places is not None:
            return self.places
        out = self.places = []
        for node in self.nodes:
            if isinstance(node, ast.Subscript) and self.is_env(node.value) and isinstance(node.ctx, ast.Load):
                out.append((node, node.slice))
            elif isinstance(node, ast.Call) and node.args:
                call = node.func
                if (isinstance(call, ast.Attribute) and (call.attr in ("get", "pop") and self.is_env(call.value)
                                                         or call.attr == _GETENV and isinstance(call.value, ast.Name) and call.value.id == "os")
                        or isinstance(call, ast.Name) and call.id == _GETENV):
                    out.append((node, node.args[0]))
        return out

    def names(self, node, deep=0):
        """the texts this expression can be, as far as the file shows them, or None"""
        if isinstance(node, ast.Constant):
            return [node.value] if isinstance(node.value, str) and len(node.value) <= 120 else None
        self.work += 1
        if deep > 4 or self.work > MAX_WORK:
            return None
        if isinstance(node, ast.Name):
            if (node.id, deep) not in self.held:
                self.held[node.id, deep] = None          # a name given from itself is not shown
                self.held[node.id, deep] = self.held_by(node.id, deep)
            return self.held[node.id, deep]
        if isinstance(node, ast.Attribute):
            held = self.fields.get(node.attr, ())
            return self.names(held[0], deep + 1) if len(held) == 1 else None
        if isinstance(node, ast.IfExp):
            one, other = self.names(node.body, deep + 1), self.names(node.orelse, deep + 1)
            return one + other if one and other and len(one) + len(other) <= MAX_NAMES else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return _joined([self.names(part, deep + 1) for part in (node.left, node.right)])
        if isinstance(node, ast.JoinedStr):
            if len(node.values) > MAX_NAMES:
                return None
            return _joined([self.names(part.value if isinstance(part, ast.FormattedValue) else part, deep + 1) for part in node.values])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            shape, parts, percent = node.left, node.right.elts if isinstance(node.right, ast.Tuple) else [node.right], True
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" and not node.keywords:
            shape, parts, percent = node.func.value, node.args, False
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("upper", "lower") and not node.args:
            got = self.names(node.func.value, deep + 1)
            return [getattr(str, "upper")(n) if node.func.attr == "upper" else str.lower(n) for n in got] if got else None
        else:
            return None
        forms = self.names(shape, deep + 1)
        if not forms or len(forms) != 1 or len(parts) > MAX_NAMES:
            return None
        pieces = _filled(forms[0], [self.names(part, deep + 1) for part in parts], percent)
        return _joined(pieces) if pieces else None

    def held_by(self, name, deep):
        """the texts a variable can hold, from everything the file gives it, or None"""
        given, loops = self.given.get(name, ()), self.loops.get(name, ())
        if name in self.unknown or len(given) > MAX_NAMES or len(loops) > MAX_NAMES:
            return None
        got = []
        for value in given:
            got.append(self.names(value, deep + 1))
        for over, at in loops:
            got.append(self.members(over, at, deep + 1))
        if not got or not all(got):
            return None
        out = list(dict.fromkeys(text for each in got for text in each))
        return out if len(out) <= MAX_NAMES else None

    def members(self, over, at, deep):
        """the texts a walk over `over` gives its name (the `at`-th of them when each step is unpacked), or None"""
        self.work += 1
        if deep > 4 or self.work > MAX_WORK:
            return None
        items = False
        if isinstance(over, ast.Call) and isinstance(over.func, ast.Name) and over.func.id in ("list", "sorted", "tuple", "set", "reversed") and over.args:
            return self.members(over.args[0], at, deep + 1)
        if isinstance(over, ast.Call) and isinstance(over.func, ast.Name) and over.func.id == "enumerate" and over.args:
            return self.members(over.args[0], None, deep + 1) if at == 1 else None
        if isinstance(over, ast.Call) and isinstance(over.func, ast.Attribute) and over.func.attr in ("items", "keys", "values"):
            kind, over = over.func.attr, over.func.value
            while isinstance(over, ast.Name) and len(self.given.get(over.id, ())) == 1 and deep < 4:
                over, deep = self.given[over.id][0], deep + 1
            if not isinstance(over, ast.Dict) or None in over.keys:
                return None
            items = kind == "items"
            each = list(over.values) if kind == "values" or items and at == 1 else list(over.keys)
            at = None
        elif isinstance(over, ast.Name) and len(self.given.get(over.id, ())) == 1 and over.id not in self.unknown:
            return self.members(self.given[over.id][0], at, deep + 1)
        elif isinstance(over, (ast.List, ast.Tuple, ast.Set)):
            each = list(over.elts)
        elif isinstance(over, ast.Dict) and None not in over.keys:
            each = list(over.keys)
        else:
            return None
        if at is not None:
            each = [one.elts[at] if isinstance(one, (ast.Tuple, ast.List)) and at < len(one.elts) else None for one in each]
        if len(each) > MAX_NAMES:
            return None
        got = [self.names(one, deep + 1) if one is not None else None for one in each]
        if not got or not all(got):
            return None
        out = list(dict.fromkeys(name for one in got for name in one))
        return out if len(out) <= MAX_NAMES else None

    def walks_the_environment(self, node):
        """is `node` a name that steps over the environment's own names"""
        if not isinstance(node, ast.Name):
            return False
        if node.id not in self.walked:
            self.walked[node.id] = self._walks_it(node.id)
        return self.walked[node.id]

    def _walks_it(self, name):
        for over, at in self.loops.get(name, ()):
            while isinstance(over, ast.Call) and isinstance(over.func, ast.Name) and over.func.id in ("list", "sorted", "tuple", "set", "reversed", "iter") and over.args:
                over = over.args[0]
            if isinstance(over, ast.Call) and isinstance(over.func, ast.Attribute) and over.func.attr in ("keys", "items") and not over.args:
                over = over.func.value
            elif isinstance(over, ast.Call) and isinstance(over.func, ast.Name) and over.func.id == "dict" and len(over.args) == 1:
                over = over.args[0]
            if self.is_env(over) and at in (None, 0):
                return True
        return False


def _py_worked_out(text):
    file = _Python(text)
    spans, written, held, taken_out = [], {}, {}, []
    for node in file.nodes:          # what the script writes into the environment itself
        pairs = []
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Subscript) and file.is_env(node.targets[0].value):
            key = file.names(node.targets[0].slice)
            if key and len(key) == 1 and _A_NAME.fullmatch(key[0]) and (key[0] in written or len(written) < MAX_WRITTEN):
                spans.append(file.span(node.targets[0]) + (_HELD + key[0],))
                written[key[0]] = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
            if node.func.attr == "update" and file.is_env(node.func.value) and isinstance(node.args[0], ast.Dict):
                pairs = [(k, v) for k, v in zip(node.args[0].keys, node.args[0].values) if k is not None]
            elif node.func.attr == _PUTENV and len(node.args) == 2:
                pairs = [(node.args[0], node.args[1])]
        said = []
        for key, value in pairs:
            key = file.names(key)
            if key and len(key) == 1 and _A_NAME.fullmatch(key[0]) and (key[0] in written or len(written) < MAX_WRITTEN):
                said.append("%s%s = (%s)" % (_HELD, key[0], file.source(value).replace("\n", " ")))
                written[key[0]] = value
        if said:
            spans.append(file.span(node) + ("; ".join(said),))
    keys = {id(node): key for node, key in file.taken()}
    for name, value in written.items():
        key = file.names(keys[id(value)]) if id(value) in keys else None
        source = file.source(value)
        held[name] = "$%s" % key[0] if key and len(key) == 1 else "$(env)" if re.search(r"\b%s\b(?![ \t]*[\[.])|\(%s\b" % (_WHOLE["py"].replace(".", r"\."), _WHOLE["py"].replace(".", r"\.")), source) else None
    room = _Room("py")
    for node, key in file.taken():
        if file.walks_the_environment(key):
            taken_out.append(file.span(node) + (_AS_WHOLE["py"],))
            continue
        got = file.names(key)
        if got and len(got) == 1 and got[0] in written:
            taken_out.append(file.span(node) + (_HELD + got[0],))
        elif got and not isinstance(key, ast.Constant):
            new = _several("py", got)
            if new:
                taken_out.append(file.span(node) + (room.fit(new),))
        elif file.work > MAX_WORK and not isinstance(key, ast.Constant):
            taken_out.append(file.span(node) + (room.none,))
    if any(held.values()):
        for node in file.nodes:
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "$" in node.value:
                source = file.source(node)
                new = _in_a_shell_text(source, held)
                if new != source:
                    taken_out.append(file.span(node) + (new,))
    # a setting that is written and never taken again goes nowhere by that: the file is left as it is, and is not read a second time for it
    return _put(text, spans + taken_out) if taken_out else text


def _py_not_shown(text):
    file = _Python(text)
    # asked only whether it is there (`not ...`, `... is None`): the value goes nowhere from that place
    asked = {id(node.operand) for node in file.nodes if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not)}
    asked |= {id(node.left) for node in file.nodes if isinstance(node, ast.Compare)
              and all(isinstance(other, ast.Constant) and other.value is None for other in node.comparators)}
    spans = [file.span(node) + (_one("py", A_NAME_NOT_SHOWN),) for node, key in file.taken()
             if id(node) not in asked and not isinstance(key, ast.Constant) and not file.walks_the_environment(key) and file.names(key) is None]
    return _put(text, spans)


# -------------------------------------------------------------------- JavaScript and TypeScript (no parser here: the written words)

_JS_QUOTED = re.compile(r"[ \t]{0,8}([\"'])(\w{1,120})\1[ \t]{0,8}")
_JS_TAKES = re.compile(r"\bprocess\.env[ \t]{0,8}(?:\?\.)?\[")
_JS_APART = re.compile(r"\b(?:const|let|var)[ \t]{1,8}\{([^{}]{1,600})\}[ \t\n]{0,8}=[ \t\n]{0,8}process\.env\b(?![ \t]{0,8}[.\[])[ \t]{0,8};?")
_JS_WRITES = re.compile(r"\bprocess\.env(?:\.([A-Za-z_]\w{0,120})|\[[ \t]{0,8}[\"'](\w{1,120})[\"'][ \t]{0,8}\])(?=[ \t]{0,8}=(?!=)[ \t]{0,8}([^;\n]{0,400}))")
_JS_GLUED = re.compile(r"[ \t]{0,8}(?:[\"']\w{0,120}[\"'][ \t]{0,8}\+[ \t]{0,8}){1,8}[\"']\w{0,120}[\"'][ \t]{0,8}")
_JS_LIST = r"\[([^\[\]]{0,800})\]"


def _js_list(text, said):
    """the quoted names of a list written in place or held by a name, or None"""
    said = said.strip()
    if not said.startswith("["):
        if not re.fullmatch(r"[A-Za-z_$][\w$]{0,80}", said):
            return None
        held = re.search(r"\b(?:const|let|var)[ \t]{1,8}" + re.escape(said) + r"(?![\w$])[ \t]{0,8}(?::[^=\n]{0,120})?=[ \t\n]{0,8}" + _JS_LIST, text)
        if not held:
            return None
        said = "[%s]" % held.group(1)
    names = re.findall(r"[\"'](\w{1,120})[\"']", said)
    return names if names and len(names) <= MAX_NAMES and not re.sub(r"[\"']\w{0,120}[\"']|[\[\],\s]|//[^\n]{0,200}|\bas[ \t]+const\b", "", said) else None


def _js_namer(text):
    """`_js_name` over one text: each expression is worked out once, and only MAX_KEYS of the variables; for the rest the kind is past, written out as not shown"""
    held, variables = {}, [0]

    def name(key):
        key = key.strip()
        if key not in held:
            held[key] = (None, [])
            if re.fullmatch(r"[A-Za-z_$][\w$]{0,80}", key):
                variables[0] += 1
                if variables[0] > MAX_KEYS:
                    held[key] = ("past", [])
                    return held[key]
            held[key] = _js_name(text, key, name)
        return held[key]
    return name


def _js_name(text, key, name):
    """("one" | "all" | None, names) for the expression between the brackets"""
    key = key.strip()
    if _JS_GLUED.fullmatch(key):
        return "one", ["".join(re.findall(r"[\"'](\w{0,120})[\"']", key))]
    if key.startswith("`") and key.endswith("`"):
        out = key[1:-1]
        for held in re.findall(r"\$\{[ \t]{0,8}([A-Za-z_$][\w$]{0,80})[ \t]{0,8}\}", out)[:8]:
            kind, names = name(held)
            if kind != "one" or len(names) != 1:
                return None, []
            out = out.replace("${%s}" % held, names[0])
        return ("one", [out]) if _A_NAME.fullmatch(out) else (None, [])
    if not re.fullmatch(r"[A-Za-z_$][\w$]{0,80}", key):
        return None, []
    word = re.escape(key)      # a word, so escaped it is itself; the pattern-time walk rebuilds from this
    every = r"(?:Object\.keys\([ \t]{0,8}process\.env[ \t]{0,8}\)|Reflect\.ownKeys\([ \t]{0,8}process\.env[ \t]{0,8}\))"
    if (re.search(r"\bfor[ \t]{0,8}\([ \t]{0,8}(?:const|let|var)?[ \t]{0,8}" + word + r"[ \t]{1,8}(?:in[ \t]{1,8}process\.env\b|of[ \t]{1,8}" + every + r")", text)
            or re.search(every + r"[ \t\n]{0,8}(?:\.[a-z]{1,12}\((?:[^()\n]|\([^()\n]{0,80}\)){0,120}\)[ \t\n]{0,8}){0,3}\.[A-Za-z]{1,12}\([ \t]{0,8}(?:async[ \t]{1,8})?\(?[ \t]{0,8}"
                         + word + r"(?![\w$])", text)):
        return "all", []
    walked = (re.search(r"\bfor[ \t]{0,8}\([ \t]{0,8}(?:const|let|var)[ \t]{1,8}" + word + r"[ \t]{1,8}of[ \t]{1,8}(" + _JS_LIST + r"|[A-Za-z_$][\w$]{0,80})", text)
              or re.search(r"(" + _JS_LIST + r"|\b[A-Za-z_$][\w$]{0,80})[ \t\n]{0,8}(?:as[ \t]{1,8}const[ \t]{0,8}\)?)?\.(?:map|forEach|filter|reduce|flatMap|find|some|every)"
                           r"\([ \t]{0,8}(?:async[ \t]{1,8})?\(?[ \t]{0,8}" + word + r"(?![\w$])", text))
    if walked:
        names = _js_list(text, walked.group(1))
        return ("one", names) if names else (None, [])
    given = re.findall(r"(?<![\w$.])" + word + r"[ \t]{0,8}(?::[ \t]{0,8}string[ \t]{0,8})?=(?![=>])[ \t]{0,8}([^;\n]{0,200})", text)
    taken_in = re.search(r"(?:\(|,)[ \t]{0,8}" + word + r"[ \t]{0,8}(?::[^,()=\n]{0,80})?(?:,[^()\n]{0,160})?\)[ \t]{0,8}(?::[^={\n]{0,80})?(?:=>|\{)|(?<![\w$])" + word + r"[ \t]{0,8}=>", text)
    if given and not taken_in and len(given) <= MAX_NAMES:
        names = [m.group(2) for m in (_JS_QUOTED.fullmatch(each) for each in given) if m]
        if len(names) == len(given):
            return "one", names
    return None, []


def _js_taken(text):
    """[(start, end, the expression between the brackets)] for every place a setting is taken by a name in brackets that is not a written one"""
    out = []
    for m in _JS_TAKES.finditer(text):
        deep, at = 1, m.end()
        while at < len(text) and at - m.end() < 200 and text[at] != "\n":
            deep += {"[": 1, "]": -1}.get(text[at], 0)
            if not deep:
                break
            at += 1
        if deep or _JS_QUOTED.fullmatch(text, m.end(), at) or re.compile(r"[ \t]{0,8}=(?![=>])").match(text, at + 1):
            continue
        out.append((m.start(), at + 1, text[m.end():at]))
    return out


def _js_apart(text):
    """`const { A, B: b, ...rest } = process.env` written out as one setting each"""
    spans = []
    for m in _JS_APART.finditer(text):
        said = []
        for piece in m.group(1).split(","):
            piece = piece.split("=")[0].strip()
            name, _, other = piece.partition(":")
            name, other = name.strip().strip("\"'"), other.strip()
            if piece.startswith("..."):
                said.append("const %s = %s;" % (piece[3:].strip(), _WHOLE["js"]))
            elif _A_NAME.fullmatch(name) and re.fullmatch(r"[\w$]{0,80}", other):
                said.append("const %s = %s.%s;" % (other or name, _WHOLE["js"], name))
        if said:
            spans.append((m.start(), m.end(), " ".join(said)))
    return spans


def _js_worked_out(text):
    spans, taken_out, written = [], _js_apart(text), {}
    for m in _JS_WRITES.finditer(text):
        name = m.group(1) or m.group(2)
        if name not in written and len(written) >= MAX_WRITTEN:
            continue
        written[name] = m.group(3)
        spans.append((m.start(), m.end(), _HELD + name))
    if written:
        names_of = "(" + "|".join(re.escape(said) for said in sorted(written)) + ")"
        for m in re.finditer(r"\bprocess\.env(?:\." + names_of + r"(?!\w)|\[[ \t]{0,8}[\"']" + names_of + r"[\"'][ \t]{0,8}\])(?![ \t]{0,8}=(?!=))", text):
            taken_out.append((m.start(), m.end(), _HELD + (m.group(1) or m.group(2))))
    name_of, room = _js_namer(text), _Room("js")
    for start, end, key in _js_taken(text):
        kind, names = name_of(key)
        if kind == "past":
            taken_out.append((start, end, room.none))
        elif kind == "all":
            taken_out.append((start, end, _AS_WHOLE["js"]))
        elif kind == "one":
            new = _HELD + names[0] if len(names) == 1 and names[0] in written else _several("js", names)
            if new:
                taken_out.append((start, end, room.fit(new)))
    held = {}
    for name, value in written.items():
        one = re.fullmatch(r"[ \t]{0,8}process\.env(?:\.(\w{1,120})|\[[\"'](\w{1,120})[\"']\])[ \t]{0,8}", value)
        held[name] = "$%s" % (one.group(1) or one.group(2)) if one else "$(env)" if re.search(r"\bprocess\.env\b(?![ \t]{0,8}[.\[])", value) else None
    if any(held.values()):
        for m in re.finditer(r"\"(?:[^\"\\\n]|\\.){0,2000}\"|'(?:[^'\\\n]|\\.){0,2000}'", text):
            new = _in_a_shell_text(m.group(0), held)
            if new != m.group(0):
                taken_out.append((m.start(), m.end(), new))
    return _put(text, spans + taken_out) if taken_out else text


def _js_not_shown(text):
    # `!process.env[name]` asks only whether it is there: the value goes nowhere from that place
    name_of = _js_namer(text)
    return _put(text, [(start, end, _one("js", A_NAME_NOT_SHOWN)) for start, end, key in _js_taken(text)
                       if not text[max(start - 8, 0):start].rstrip().endswith("!") and name_of(key)[0] in (None, "past")])


def _read_as(text, lang, py, js):
    if (lang == "py" and not any(word in text for word in _PY_ENV_WORDS)) or (lang == "js" and _WHOLE["js"] not in text):
        return text
    try:
        return js(text) if lang == "js" else py(text)
    except Exception:          # whatever the file's words meet here, its own reading stands
        return text


@functools.lru_cache(maxsize=4)
def worked_out(text, lang):
    """the text with every setting whose name the file shows written as the plain form; the same text when there is none"""
    return _read_as(text, lang, _py_worked_out, _js_worked_out) if lang in _WHOLE else text


@functools.lru_cache(maxsize=4)
def not_shown(text, lang):
    """the text with every setting whose name the file does not show written as one of no particular name; the same text when there is none"""
    return _read_as(text, lang, _py_not_shown, _js_not_shown) if lang in _WHOLE else text
