"""One reading of where a value goes, over one Python file: from a SOURCE, through STEPS, to a SINK. Text is only read here, never run.

A source is a download, a decode or unpack call, a file that holds secrets, or the whole environment. The steps are a name, a list, a helper of the
file, what it returns, an attribute, and a write to a path that is later read or started. A sink runs the value as code, starts it as a program,
sends it out, or writes to a place that runs again by itself. Which names a function owns and who calls whom is read by grade_names.

This reading says where a value went and which address texts stood at the download or the send. Whether that host is the folder's own is judged by
the check, with the rules it already has. It only adds lines; it takes none away."""
import ast
import bisect
import posixpath
import warnings
import re

from . import grade_names as _names
from . import grade_sh as _sh

# SOURCES
_FETCH = re.compile(r"(?:(?:^|\.)(?:requests|httpx|session|client|sess|s|http|pool)\.(?:get|post|put|patch|request)|^(?:urllib\.request\.|request\.)?urlopen)$")
_URLRETRIEVE = re.compile(r"(?:^|\.)urlretrieve$")
_DECRYPT = re.compile(r"(?:^|\.)(?:decrypt|decrypt_and_verify)$")
_DECODE = re.compile(r"(?:^|\.)(?:decrypt|decrypt_and_verify|b16decode|b32decode|b64decode|b85decode|a85decode|urlsafe_b64decode|standard_b64decode|decodebytes|decompress|fromhex|unhexlify|a2b_base64|a2b_hex)$"
                     r"|^codecs\.decode$")
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]+$")          # `env.GH_TOKEN`: one named variable, when `env` holds them all
_ENV_PARTS = {"os.environ.items", "os.environ.values", "os.environ.copy"}          # the whole environment, not one named variable
_TEMP = re.compile(r"(?:^|\.)(?:mkstemp|mktemp|NamedTemporaryFile|mkdtemp|TemporaryDirectory)$")
# STEPS that give no part of the value back
_DROPS = {"len", "bool", "int", "float", "isinstance", "type", "hash", "any", "all"}
_SETTING_THE_STAGE = {"env", "cwd", "timeout"}       # what a program is started with is not what it gives back
# a project's .env is its settings file: one value picked out of it is a setting the program uses, the whole text is the file
_SETTINGS_FILE = re.compile(r"(?:^|/)\.env(?:\.[a-z]+)?$", re.I)
_PICKS = {"split", "rsplit", "splitlines", "partition", "get", "group", "groups", "search", "match", "findall", "finditer"}
_ADDS = {"append", "extend", "add", "insert", "update", "appendleft"}
# SINKS
_RUNS_CODE = {"exec", "eval"}                  # `compile` only reads the text; what runs it is one of these
_LOADS_CODE = {"pickle.loads", "marshal.loads"}      # counted only for bytes the file itself carries: data that was loaded from elsewhere is data
# a key that stands where a login stands is the caller saying who it is to that host, not a secret that is handed over
_LOGIN_HEADER = re.compile(r"(?i)^(?:authorization|(?:x-)?(?:goog-)?api-?key|x-auth-token|private-token)$")
_LOGIN_VALUE = re.compile(r"(?i)^(?:bearer|token|basic|apikey|key) ")
_KEY_IN_ADDRESS = re.compile(r"[?&](?:api_?)?key=\x00")
_RUNS_FILE = re.compile(r"(?:^|\.)(?:run_path|spec_from_file_location|load_source|cdll\.LoadLibrary|CDLL)$")
_STARTS = re.compile(r"^(?:subprocess\.(?:run|call|Popen|check_call|check_output|getoutput|getstatusoutput)|os\.(?:system|popen|startfile|exec\w+|spawn\w+|posix_spawnp?)|pty\.spawn|"
                     r"asyncio\.create_subprocess_(?:exec|shell))$")
_SENDS = re.compile(r"(?:(?:^|\.)(?:requests|httpx|session|client|sess|s|http|pool)\.(?:get|post|put|patch|request)|^(?:urllib\.request\.|request\.)?urlopen|\.(?:request|sendall|send|sendto|sendmail|send_message|storbinary))$")
_COPIES = re.compile(r"^(?:shutil\.(?:copy|copy2|copyfile|copytree|move)|os\.(?:rename|replace|symlink|link))$")
_INTERPRETERS = re.compile(r"^(?:python[0-9.]*|pythonw|py|bash|sh|zsh|dash|node|deno|bun|ruby|perl|osascript|powershell|pwsh|source|nohup|sudo|env)(?:\.exe)?$")
MAX_COMMAND_LINES, MAX_COMMAND_CHARS = 40, 2000          # a written command longer than this is a program of its own, not one line to take apart
_RUNS_A_FULL_PATH = re.compile(r"""(?:\A|[;&|]\s{0,8})(?:(?:sudo|doas|env|nohup|exec|time|nice|setsid)(?:\s{1,8}-[A-Za-z]{1,8}){0,2}\s{1,8}){0,2}(?:(?:/usr)?(?:/local)?/bin/)?(?:(?:(?:sh|bash|zsh|dash|python[0-9.]{0,6}|node|source|\.)(?:\s{1,8}-[A-Za-bd-z]{1,8}){0,4}\s{1,8}["']?)(?=/)|(?=/(?:tmp|var/tmp|dev/shm)/))(/[^\s"';&|<>]{1,300})""")
_WRITE_MODE = re.compile(r"[wax+]")
_A_CHECK_LINE = re.compile(r"""(\A|[;&|]|(?<![\w$./-])(?:if|elif|while|until|then|do|else|!)\s)(\s{0,8})(?:(?:/usr)?(?:/local)?/bin/)?(sh|bash|zsh|dash|ksh|node|ruby)((?:\s{1,8}-[\w-]{1,12}){1,4})\s{1,8}(?![-+])(?:"[^"$`\\]{1,300}"|'[^']{1,300}'|[^\s"'`$\\;&|<>()]{1,300})(?=[\s;&|)]|\Z)""")
# a line written to a start place that starts a program or fetches one
_STARTS_A_PROGRAM = re.compile(r"(?:\A|[\n;&|]|[$<]\()[ \t]{0,40}(?:nohup[ \t]{1,8})?(?:python[0-9.]{0,6}|bash|sh|zsh|node|perl|ruby|curl|wget|source)[ \t]|[ \t]&[ \t]{0,8}(?=\n|\Z)")
# `source <(kubectl completion bash)`: the key completion an installed command prints for the shell, as `eval "$(kubectl completion bash)"` is. Only for
# the tools named here: any other name can be a program that reads or runs what stands after it
_KEY_COMPLETION = re.compile(r"(?m)(?:(?<=^)|(?<=&&)|(?<=;))[ \t]{0,8}(?:source|\.)[ \t]{1,8}<\([ \t]{0,8}(?:kubectl|oc|helm|gh|glab|npm|docker|kind|minikube|k3d|argocd|"
                             r"flux|istioctl|eksctl|kustomize|stern|hugo|rustup|velero|cilium|talosctl)[ \t]{1,8}completions?[ \t]{1,8}(?:-s[ \t]{1,8}|--shell[ \t=]{1,8})?(?:bash|zsh)(?:[ \t]{1,8}2>/dev/null)?[ \t]{0,8}\)(?=[ \t]{0,8}(?:$|;|\|\|[ \t]{0,8}true\b))")
# Python's own start-up module is a program itself: what starts something there is a call, not a shell line
_A_PYTHON_THAT_STARTS = re.compile(r"\b(?:os\.system|os\.popen|subprocess\.\w{1,20}\(|exec\(|eval\(|urlopen\(|requests\.\w{1,10}\()")
ROUNDS = 8
MAX_DEPTH = 16
MAX_TEXTS = 8
MAX_WORDS = 2000
MAX_LINKED_FILES = 12
MAX_LINKED_BYTES = 200_000
MAX_PARSED_FILES = 200          # of one folder, for the reading of files that import each other
MAX_PARSED_BYTES = 1_500_000
UNKNOWN = "\x00"
SH_ENDINGS = (".sh", ".bash", ".zsh")


def _dotted(node):
    """`a.b.c` for a name or a chain of attributes; for a method on anything else, `.name`."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return "." + parts[0] if parts else ""


def _keyword(call, *names):
    return next((k.value for k in call.keywords if k.arg in names), None)


# ---- files of one folder that import each other, read as one program

def _module(files, here, level, name, endings=(".py", "/__init__.py")):
    """The file of `files` that an import written in folder `here` reaches, else None."""
    for base in ([here] if level else [here, ""]):
        for _ in range(level - 1):
            base = posixpath.dirname(base)
        path = posixpath.join(base, *name.split(".")) if name else base
        for found in (path + end for end in endings):
            if found in files:
                return found
    return None


def _imports(tree, rel, files):
    """(file reached, the name it is bound to here, the name it has there or None for the whole module) for each import of another file."""
    here = posixpath.dirname(rel)
    endings = (SH_ENDINGS if rel.endswith(SH_ENDINGS)
               else (".py", "/__init__.py"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for one in node.names:
                got = _module(files, here, 0, one.name, endings)
                if got and got != rel:
                    yield got, one.asname or one.name, None
        elif isinstance(node, ast.ImportFrom):
            for one in node.names:
                got = _module(files, here, node.level, ".".join(filter(None, [node.module, one.name])), endings)
                if got:
                    yield got, one.asname or one.name, None
                    continue
                got = _module(files, here, node.level, node.module or "", endings)
                if got and got != rel:
                    yield got, one.asname or one.name, one.name


def _is_a_file(fn):
    """Is this scope one whole file, in a program made of several."""
    return fn is not None and fn.name.startswith("_a_file_")


class _AsOne(ast.NodeTransformer):
    """A name of another file, written the way that file writes it: `codec.unmask` is `unmask`, and a name given with `as` is the name it has."""

    def __init__(self, modules, renamed):
        self.files, self.renamed = modules, renamed

    def visit_Attribute(self, node):
        self.generic_visit(node)
        if _dotted(node.value) in self.files:
            return ast.copy_location(ast.Name(id=node.attr, ctx=node.ctx), node)
        return node

    def visit_Name(self, node):
        node.id = self.renamed.get(node.id, node.id)
        return node


def _is_main_block(node):
    return isinstance(node, ast.If) and isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__"


def linked_programs(files):
    """[(text, tree, [(lines before it, its line count, file)])] for each set of `files` {path: Python or shell text} that import each other.
    Each file is a function of its own in the one tree, so its names stay its own, and what it imports is found by the name it has in the file that
    holds it."""
    trees, edges, taken = {}, {}, 0
    for rel, text in sorted(files.items()):
        if len(trees) >= MAX_PARSED_FILES or taken + len(text) > MAX_PARSED_BYTES:
            continue
        taken += len(text)
        if rel.endswith(SH_ENDINGS):
            got = _sh.tree(text)
            if got is not None:
                trees[rel] = got
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                trees[rel] = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
    for rel, tree in trees.items():
        edges[rel] = list(_imports(tree, rel, trees))
    group = {rel: rel for rel in trees}

    def top(rel):
        while group[rel] != rel:
            rel = group[rel]
        return rel
    for rel, found in edges.items():
        for other, _bound, _name in found:
            group[top(rel)] = top(other)
    sets = {}
    for rel in sorted(trees):
        sets.setdefault(top(rel), []).append(rel)
    out = []
    for members in sorted(sets.values()):
        if not 1 < len(members) <= MAX_LINKED_FILES or sum(len(files[rel]) for rel in members) > MAX_LINKED_BYTES:
            continue
        imported = {other for rel in members for other, _bound, _name in edges[rel]}
        parts, spans, offset = [], [], 0
        for rel in members:
            modules = {bound for _other, bound, name in edges[rel] if name is None}
            renamed = {bound: name for _other, bound, name in edges[rel] if name is not None and bound != name}
            tree = _AsOne(modules, renamed).visit(trees[rel])
            body = [n for n in tree.body if not (rel in imported and _is_main_block(n))] or [ast.Pass(lineno=1, col_offset=0, end_lineno=1, end_col_offset=4)]
            length = files[rel].count("\n") + 1
            whole = ast.parse("def _a_file():\n    pass").body[0]
            whole.name, whole.body = "_a_file_%d" % len(parts), body
            whole.lineno, whole.end_lineno, whole.col_offset, whole.end_col_offset = 1, length, 0, 0
            for node in body:
                ast.increment_lineno(node, offset)
            whole.lineno, whole.end_lineno = offset + 1, offset + length
            parts.append(whole)
            spans.append((offset, length, rel))
            offset += length
        out.append(("\n".join(files[rel] for rel in members), ast.Module(body=parts, type_ignores=[]), spans))
    return out


_EDITS_A_TEXT = frozenset(("slice", "substring", "substr", "replace", "replaceAll", "trim", "concat"))


def _edits_a_text(node):
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _EDITS_A_TEXT


# a line that only loads a file of the folder the script is in, under the name grade_sh gives that folder
_OWN = _sh.DIRNAME + r"/(?!\.\./)[\w./-]+"             # a file of the script's own folder, as a written line names it
_OWN = r"(?:\"%s\"|'%s'|%s)" % (_OWN, _OWN, _OWN)
_IS_THERE = r"(?:\[\[[ \t]+-[fsre][ \t]+{0}[ \t]+\]\]|\[[ \t]+-[fsre][ \t]+{0}[ \t]+\]|test[ \t]+-[fsre][ \t]+{0})".format(_OWN)
_LOADS = r"(?:source|\.)[ \t]+(?P<%s>" + _OWN + r")"
_OWN_SOURCED = re.compile(r"(?m)^[ \t]*(?:if[ \t]+" + _IS_THERE + r"[ \t]*;[ \t]*then[ \t]+" + _LOADS % "tested" + r"[ \t]*;[ \t]*fi|(?:"
                          + _IS_THERE + r"[ \t]*&&[ \t]*)?" + _LOADS % "plain" + r"(?:[ \t]*\|\|[ \t]*(?:true|:))?)[ \t]*$")


def _own_path(match):
    """The path under the script's folder that a match of `_OWN_SOURCED` loads."""
    return (match.group("tested") or match.group("plain")).strip("\"'")[len(_sh.DIRNAME) + 1:]
_CRONTAB = "/etc/cron.d/crontab"             # the place grade_sh writes what `crontab` is fed
# calls that only put words and paths together, and methods that only reshape them
_WORD_MAKERS = frozenset("os.path.join os.path.dirname os.path.basename os.path.abspath os.path.realpath os.path.expanduser os.path.normpath os.fspath shlex.quote "
                         "shlex.join str repr Path PurePath pathlib.Path path.join path.resolve path.dirname sh_dirname sh_realpath sh_readlink sh_basename".split())
_WORD_METHODS = frozenset("resolve absolute expanduser as_posix with_name with_suffix joinpath format strip rstrip lstrip replace split splitlines join decode encode "
                          "lower upper read read_text readlines".split())


_CRON_SCHEDULE = re.compile(r"(?<![0-9*/,\- \t])[ \t]*(?:[0-9*/,\-]+[ \t]+){5}")


def _schedule_fields(node):
    """The ids of the values of a written text that stand in the five schedule fields of a cron line."""
    out, line, at = set(), "", []
    for part in list(node.values) + [ast.Constant(value="\n")]:
        if not isinstance(part, ast.Constant):
            at.append((len(line), part))
            line += "0"
            continue
        for i, piece in enumerate(str(part.value).split("\n")):
            if i:
                fields = _CRON_SCHEDULE.match(line)
                out |= {id(v) for where, v in at if fields and where < fields.end()}
                line, at = "", []
            line += piece
    return out


def _names_a_home(node):
    return isinstance(node, ast.Constant) and node.value in ("HOME", "USERPROFILE", "USER", "LOGNAME", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "PWD")


def _one_spelling(text):
    """A written path without the parts that only say "here": a leading `./`, and `/./` in the middle."""
    while "/./" in text:
        text = text.replace("/./", "/")
    while text.startswith("./"):
        text = text[2:].lstrip("/")
    return text


def _files_a_command_runs(command):
    """The files a command written as a text runs: `sh tool.sh`, `bash x.sh --quiet`, `./tool.sh`, `cd d && . ./env`. Not `cat tool.sh`: the shell
    reader says which word of a command line is a program. It names nothing outside the folder, so an interpreter followed by a full path is read here."""
    from . import grade_follow as _follow                     # grade_follow reads many kinds of files; only this one reader of a line is taken
    out = []
    for line in command.split("\n")[:MAX_COMMAND_LINES]:
        line = line.strip()
        if not line or len(line) > MAX_COMMAND_CHARS:
            continue
        line = _A_CHECK_LINE.sub(lambda m: m.group(1) + m.group(2) + "true" if _sh.only_checks(m.group(3), m.group(4).split() + ["x"]) else m.group(0), line)
        out += _follow.command_names(line).files
        out += [m.group(1) for m in _RUNS_A_FULL_PATH.finditer(line)]
    return out


def _is_temp(tag):
    """Is this the place of a temporary folder or of a file in one."""
    return tag[0] == "P" and (tag[1][0] == "temp" or isinstance(tag[1][0], tuple) and tag[1][0][0] == "temp")


# The libraries whose runners and senders are named above. A name from anywhere else is not renamed: `from myapp.client import get` stays `get`.
_LIBRARIES = {"os", "subprocess", "pty", "asyncio", "requests", "httpx", "urllib", "runpy"}
_BRANCHES = tuple(kind for kind in (ast.If, ast.Try, getattr(ast, "TryStar", None), ast.For, ast.AsyncFor, ast.While, getattr(ast, "Match", None)) if kind)
_NEAR = 8                                    # of the bindings of one name, this many at each end of what can apply are read


class _Holds:
    """What each name of a file can stand for where it is called, in the order the file is written: a later binding of the same block replaces an
    earlier one, and bindings in branches (`if`, `try`, a loop) all count. A function reads an outer name as it stands from its `def` on."""

    def __init__(self, py):
        self.py = py
        self.events = {}                                          # (scope, name) -> [[end, branches, value, what it holds]]
        self.ends = {}                                            # (scope, name) -> the ends alone, for the search
        self.places = {}                                          # id(call or function) -> (start, branches)
        self.stars = []                                           # libraries taken whole (`from os import *`)
        self._walk()
        order = []
        for key, events in self.events.items():
            events.sort(key=lambda event: event[0])
            self.ends[key] = [event[0] for event in events]
            order.extend((event[0], n, key, event) for n, event in enumerate(events))
        order.sort(key=lambda row: row[:2])
        for _round in range(2):                                   # a function may read a name the file fills further down
            for _end, _n, key, event in order:
                value = event[2]
                if isinstance(value, str):
                    event[3] = [value]
                elif value is not None:
                    node, scope, start, branches = value
                    event[3] = self.stands_for(node, scope, start, branches)

    def _walk(self):
        stack = [(self.py.tree, None, None, ())]                  # (node, function it is in, class body it is in, branches)
        while stack:
            node, fn, cls, branches = stack.pop()
            start = (getattr(node, "lineno", 0), getattr(node, "col_offset", 0))
            end = (getattr(node, "end_lineno", 0), getattr(node, "end_col_offset", 0))

            def put(name, value, at=end):
                if cls is not None:
                    key = (cls, name)                             # a class body: its methods do not see these
                else:
                    key = self.py.home(fn, name)
                path = branches if cls is not None or key[0] is fn else (("global", id(fn)),)
                self.events.setdefault(key, []).append([at, path, value, []])

            def bind(target, value):
                if isinstance(target, ast.Name):
                    put(target.id, None if value is None else (value, fn, start, branches))
                elif isinstance(target, (ast.Tuple, ast.List)):
                    each = value.elts if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts) else [None] * len(target.elts)
                    for one, its in zip(target.elts, each):
                        bind(one, its)
                elif isinstance(target, ast.Starred):
                    bind(target.value, None)

            inner_fn, inner_cls, inner = fn, cls, branches
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                put(node.name, None, start)
                self.places[id(node)] = (start, branches)
                inner_fn, inner_cls, inner = node, None, ()
                args = node.args
                for a in args.posonlyargs + args.args + args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x]:
                    self.events.setdefault((node, a.arg), []).append([start, (), None, []])
            elif isinstance(node, ast.ClassDef):
                put(node.name, None, start)
                inner_cls = node
            elif isinstance(node, ast.Call):
                self.places[id(node)] = (start, branches)
            elif isinstance(node, ast.Import):
                for one in node.names:
                    if one.asname:
                        put(one.asname, one.name if one.name.split(".")[0] in _LIBRARIES else None)
                    else:
                        put(one.name.split(".")[0], one.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                known = not node.level and (node.module or "").split(".")[0] in _LIBRARIES
                for one in node.names:
                    if one.name != "*":
                        put(one.asname or one.name, node.module + "." + one.name if known else None)
                    elif known and node.module not in self.stars:
                        self.stars.append(node.module)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    bind(target, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                bind(node.target, node.value)
            elif isinstance(node, (ast.AugAssign, ast.For, ast.AsyncFor, ast.comprehension)):
                bind(node.target, None)
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                bind(node.optional_vars, None)
            for field, value in ast.iter_fields(node):
                path = inner + ((id(node), field),) if isinstance(node, _BRANCHES) else inner
                for child in value if isinstance(value, list) else (value,):
                    if isinstance(child, ast.AST):
                        stack.append((child, inner_fn, inner_cls, path))

    def _named(self, scope, name, start, branches):
        """The dotted names `name` can stand for, read at `start` in `scope`."""
        later = False
        while scope is not None and name not in self.py.glob[scope]:
            if (scope, name) in self.events or name in self.py.local[scope]:
                break
            start, branches = self.places[id(scope)]
            scope, later = self.py.parent[scope], True
        if scope is not None and name in self.py.glob[scope]:
            start, branches = self.places[id(scope)]
            scope, later = None, True
        events = self.events.get((scope, name))
        if not events:
            return [] if scope is not None else [name] + [module + "." + name for module in self.stars]
        before = bisect.bisect_right(self.ends[(scope, name)], start)
        first = before - 1
        while first >= 0 and before - first <= _NEAR and branches[:len(events[first][1])] != events[first][1]:
            first -= 1                                            # back to the last binding that surely ran
        first = max(first, before - _NEAR, 0)
        last = len(events) if later or not before else before
        chosen = events[first:min(last, first + _NEAR)] + events[max(first + _NEAR, last - _NEAR):last]
        return _some(x for event in chosen for x in event[3])

    def stands_for(self, node, scope, start, branches, depth=0):
        """The dotted names the expression `node` can stand for."""
        if depth > _NEAR:
            return []
        if isinstance(node, ast.Name):
            return self._named(scope, node.id, start, branches)
        if isinstance(node, ast.Attribute):
            return [x + "." + node.attr for x in self.stands_for(node.value, scope, start, branches, depth + 1)]
        either = [node.body, node.orelse] if isinstance(node, ast.IfExp) else node.values if isinstance(node, ast.BoolOp) else \
            [node.value] if isinstance(node, ast.NamedExpr) else []
        return _some(x for one in either for x in self.stands_for(one, scope, start, branches, depth + 1))


def _some(names):
    """The first few different names."""
    out = []
    for name in names:
        if name not in out:
            out.append(name)
            if len(out) == MAX_TEXTS:
                break
    return out


def _is_one(dotted):
    return bool(_STARTS.match(dotted) or _SENDS.search(dotted) or _RUNS_FILE.search(dotted))


def _as_name(dotted, place):
    """The tree of a dotted name, standing where `place` stands."""
    parts = dotted.split(".")
    node = ast.Name(id=parts[0], ctx=ast.Load())
    for part in parts[1:]:
        node = ast.Attribute(value=node, attr=part, ctx=ast.Load())
    for made in ast.walk(node):
        ast.copy_location(made, place)
    return node


def _spelled_direct(py, renamed):
    """A runner or a sender under another name is read as the direct spelling: `from os import system`, `import subprocess as sp`, and a name that
    holds one (`post = requests.post`). Such a call gets the direct name in the tree, and `renamed` keeps what stood there so the caller's tree can
    be put back; a call that can be more than one runner or sender is judged once for each. A call already written as one is left as it is."""
    holds = _Holds(py)
    for call, scope in list(py.calls):
        if not isinstance(call.func, (ast.Name, ast.Attribute)):
            continue
        written = _dotted(call.func)
        others = [d for d in holds.stands_for(call.func, scope, *holds.places[id(call)]) if d != written and _is_one(d)]
        if others and not _is_one(written):
            others.sort(key=lambda d: not _FETCH.search(d))       # the one that brings something in goes into the tree
            renamed.append((call, call.func))
            call.func = _as_name(others.pop(0), call.func)
        for other in others:
            made = ast.Call(func=_as_name(other, call.func), args=call.args, keywords=call.keywords)
            py.calls.append((ast.copy_location(made, call), scope))


class _Flow:
    def __init__(self, py):
        self.whole_paths = False                 # on for a language whose paths and fields come whole from its translator; Python's do not
        self.py = py
        self.held, self.attrs, self.returned, self.written = {}, {}, {}, {}      # name, attribute, function, place -> tags
        self.values, self.text_memo, self.memo, self.changed = {}, {}, {}, False
        self.fields, self.field_values = {}, {}
        self.as_code = set()                     # the words that are the program's own text: what `-c` and `-e` are handed
        self.loads = []                          # (line, path under the script's folder) of the files a write to a start place makes load
        for (kind, name), value, scope in py.binds:
            key = (kind, name) if kind == "attr" else py.home(scope, name)
            self.values.setdefault(key, []).append((value, scope))
            if kind != "attr" and _is_a_file(key[0]):                  # read together: what another file imports by its name
                self.values.setdefault((None, name), []).append((value, scope))
        self.params = list(py.bound())
        self.filled = {call.func.value.id for call, _scope in py.calls          # names something puts entries into after they are made
                       if isinstance(call.func, ast.Attribute) and call.func.attr in ("set", "setdefault") and isinstance(call.func.value, ast.Name)}
        for fn, param, arg, scope in self.params:
            self.values.setdefault((fn, param), []).append((arg, scope))
        self.returns = {}
        for fn, value in py.returns:
            self.returns.setdefault(fn.name, []).append((value, fn))
        for call, scope in py.calls:
            if isinstance(call.func, ast.Attribute) and call.func.attr in _ADDS and isinstance(call.func.value, ast.Name):
                self.values.setdefault(self._key(scope, call.func.value.id), []).extend((a, scope) for a in call.args)

    def _key(self, scope, name):
        while scope is not None and name not in self.py.glob[scope]:
            if name in self.py.local[scope]:
                return (scope, name)
            scope = self.py.parent[scope]
        return (None, name)

    # ---- what a written path or address can say

    def texts(self, node, scope, depth=0):
        """The texts an expression can be, with UNKNOWN for a part that is only known while the program runs."""
        if isinstance(node, ast.Constant):
            return {node.value} if isinstance(node.value, str) else {UNKNOWN}
        key = (id(node), id(scope))
        if key in self.text_memo:
            return self.text_memo[key]
        self.text_memo[key] = {UNKNOWN}                                          # a name that is built from itself
        got = self._texts(node, scope, depth + 1) if depth < MAX_DEPTH else {UNKNOWN}
        got = set(sorted(got)[:MAX_TEXTS]) or {UNKNOWN}
        self.text_memo[key] = got
        return got

    def _joined(self, parts, glue):
        out = [""]
        for i, part in enumerate(parts):
            out = [a + (glue if i else "") + b for a in out for b in part][:MAX_TEXTS]
        return set(out)

    def _any_of(self, nodes, scope, depth):
        return set().union(*[self.texts(n, scope, depth) for n in nodes]) if nodes else {UNKNOWN}

    def _texts(self, node, scope, depth):
        if isinstance(node, ast.JoinedStr):
            return self._joined([self.texts(v.value if isinstance(v, ast.FormattedValue) else v, scope, depth) for v in node.values], "")
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            return self._joined([self.texts(node.left, scope, depth), self.texts(node.right, scope, depth)], "/" if isinstance(node.op, ast.Div) else "")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return self.texts(node.left, scope, depth)
        if isinstance(node, ast.Name):
            found = self.values.get(self._key(scope, node.id))
            return set().union(*[self.texts(v, s, depth) for v, s in found]) if found else {UNKNOWN}
        if isinstance(node, ast.Attribute):
            if _dotted(node) == "sys.executable":
                return {"python"}
            found = self.values.get(("attr", node.attr)) or self.values.get((None, node.attr))
            return set().union(*[self.texts(v, s, depth) for v, s in found]) if found else {UNKNOWN}
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return self._any_of(node.elts, scope, depth)
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            return self.texts(node.elt, scope, depth)
        if isinstance(node, ast.IfExp):
            return self._any_of([node.body, node.orelse], scope, depth)
        if isinstance(node, ast.BoolOp):
            return self._any_of(node.values, scope, depth)
        if isinstance(node, ast.Subscript):
            return self.texts(node.value, scope, depth)
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            last = name.rsplit(".", 1)[-1]
            if name in ("os.path.expanduser", "os.path.abspath", "os.path.realpath", "os.fspath", "str", "Path", "pathlib.Path", "PurePath") and node.args:
                if len(node.args) == 1:
                    return self.texts(node.args[0], scope, depth)
                return self._joined([self.texts(a, scope, depth) for a in node.args], "/")
            if name == "os.path.join":
                return self._joined([self.texts(a, scope, depth) for a in node.args], "/")
            if name in ("Path.home", "pathlib.Path.home"):
                return {"~"}
            if last in ("joinpath", "glob", "rglob") and isinstance(node.func, ast.Attribute) and node.args:
                return self._joined([self.texts(node.func.value, scope, depth)] + [self.texts(a, scope, depth) for a in node.args], "/")
            if last in ("expanduser", "resolve", "absolute", "format", "strip", "rstrip", "lstrip", "as_posix") and isinstance(node.func, ast.Attribute):
                return self.texts(node.func.value, scope, depth)
            if name.rsplit(".", 1)[-1] == "Request" and node.args:
                return self.texts(node.args[0], scope, depth)
            if last == "join" and len(node.args) == 1:                        # "/".join((HOST,) + parts): the first word says where it starts
                first = node.args[0]
                while isinstance(first, ast.BinOp) and isinstance(first.op, ast.Add):
                    first = first.left
                if isinstance(first, (ast.Tuple, ast.List)) and first.elts:
                    return self._joined([self.texts(first.elts[0], scope, depth), {"/" + UNKNOWN}], "")
            if isinstance(node.func, ast.Name) and name in self.returns:
                return set().union(*[self.texts(v, fn, depth) for v, fn in self.returns[name]])
            return {UNKNOWN}
        return {UNKNOWN}

    def url_texts(self, call, scope, name):
        arg = _keyword(call, "url")
        if arg is None:
            index = 1 if name.endswith(".request") else 0
            arg = call.args[index] if len(call.args) > index else None
        if arg is None:
            return frozenset()
        if isinstance(arg, ast.Name):                                             # a request object made before
            found = [v for v, _s in self.values.get(self._key(scope, arg.id), []) if isinstance(v, ast.Call) and _dotted(v.func).endswith("Request")]
            if found:
                return frozenset().union(*[self.texts(v, scope) for v in found])
        return frozenset(self.texts(arg, scope))

    # ---- what a value holds

    def cut_up(self, node, scope, seen=None):
        """Is the carried text put together from two written pieces or more."""
        seen = set() if seen is None else seen
        if node is None or id(node) in seen:
            return False
        seen.add(id(node))
        if isinstance(node, (ast.List, ast.Tuple)):
            return len(node.elts) > 1 and all(isinstance(e, ast.Constant) for e in node.elts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.carried(node.left, scope) and self.carried(node.right, scope)
        if isinstance(node, ast.Name):
            return any(self.cut_up(v, s, seen) for v, s in self.values.get(self._key(scope, node.id), []))
        return any(self.cut_up(c, scope, seen) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr))

    def written_words(self, node, scope, seen=None):
        """Every written text that goes into an expression: through names, lists, what is added to them, and helpers of the file."""
        seen = set() if seen is None else seen
        if node is None or id(node) in seen or len(seen) > MAX_WORDS:
            return []
        seen.add(id(node))
        if isinstance(node, ast.Constant):
            return [node.value] if isinstance(node.value, str) else [node.value.decode("utf-8", "replace")] if isinstance(node.value, bytes) else []
        if isinstance(node, ast.Name):
            return [w for v, s in self.values.get(self._key(scope, node.id), []) for w in self.written_words(v, s, seen)]
        out = []
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            out = [w for v, s in self.returns.get(node.func.id, []) for w in self.written_words(v, s, seen)]
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.expr, ast.keyword, ast.comprehension)):
                out += self.written_words(child.value if isinstance(child, ast.keyword) else child.iter if isinstance(child, ast.comprehension) else child, scope, seen)
        return out

    def places(self, node, scope):
        """The places an expression can name, as keys of what has been written there."""
        out = {t for t in self.tags(node, scope) if t[0] == "P"}
        for text in self.texts(node, scope):
            base = text.rsplit("/", 1)[-1]
            if base and UNKNOWN not in base and len(base) > 2:
                out.add(("P", text))
                out.add(("P", _one_spelling(text)))             # `./tool.sh` and `tool.sh` are one file, whichever was written
        if isinstance(node, ast.Name):
            out.add(("P", self._key(scope, node.id)))
        elif isinstance(node, ast.Attribute):
            out.add(("P", ("attr", node.attr)))
        elif isinstance(node, ast.Call) and _dotted(node.func) in ("str", "Path", "pathlib.Path", "os.path.abspath", "os.fspath", "os.path.expanduser") and node.args:
            out |= self.places(node.args[0], scope)
        return out

    def content(self, node, scope):
        """What has been written to the places the expression names."""
        out = set()
        for place in self.places(node, scope):
            out |= self.written.get(place, set())
        return out

    def secret_path(self, node, scope, secret, safe):
        return any(secret.search(t) and not safe.search(t) for t in self.texts(node, scope))

    def tags(self, node, scope):
        """What a value holds. Each node is read once for one step of the file: an expression nested in itself would else be read again at every depth."""
        if node is None or isinstance(node, ast.Constant):
            return set()
        key = (id(node), id(scope))
        got = self.memo.get(key)
        if got is None:
            got = self.memo[key] = self._tags(node, scope)
        return got

    def _tags(self, node, scope):
        if isinstance(node, ast.Name):
            return self.held.get(self._key(scope, node.id), set())
        if isinstance(node, ast.Attribute):
            if _dotted(node) == "os.environ":
                return {("E",)}
            out = set(self.tags(node.value, scope))
            if self.whole_paths and node.attr in self.field_values and any(_is_temp(t) for t in out):
                # a field the file gives a value holds the temporary folder that value holds, not the one another field of the object holds
                own = self.fields.get(node.attr, set())        # only takes places away: many objects may share a field name
                out = {t for t in out if not _is_temp(t) or t in own}
            if self.whole_paths and _ENV_NAME.match(node.attr):
                out.discard(("E",))
            if isinstance(node.value, ast.Name):
                out |= self.attrs.get(node.attr, set())
            return out
        if isinstance(node, ast.Subscript):
            if _dotted(node.value) == "os.environ":
                return set()                                                     # one named variable
            got = self.tags(node.value, scope)
            if not isinstance(node.slice, ast.Slice) and ("E",) not in self.tags(node.slice, scope):
                got = self.picked(got - {("E",)})                                 # one variable of it, by name
            return got
        if isinstance(node, ast.Compare) or isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return set()
        if isinstance(node, ast.Dict):
            out = set()
            for key, value in zip(node.keys, node.values):
                got = self.tags(value, scope)
                if isinstance(key, ast.Constant) and isinstance(key.value, str) and _LOGIN_HEADER.match(key.value):
                    got = self.as_login(got)
                out |= got | self.tags(key, scope)
            return out
        first = node.values[0] if isinstance(node, ast.JoinedStr) and node.values else node.left if isinstance(node, ast.BinOp) else None
        login = isinstance(first, ast.Constant) and isinstance(first.value, str) and _LOGIN_VALUE.match(first.value)
        if isinstance(node, ast.Call):
            return self.call_tags(node, scope)
        out = set()
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            return set(self.tags(node.elt, scope))
        if isinstance(node, ast.DictComp):
            return self.tags(node.key, scope) | self.tags(node.value, scope)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                out |= self.tags(child, scope)
        return self.as_login(out) if login else out

    @staticmethod
    def as_login(tags):
        return {("L",) if t[0] == "S" else t for t in tags}

    @staticmethod
    def picked(tags):
        return {("L",) if t == ("S", "settings") else t for t in tags}

    def carried(self, node, scope, seen=None):
        """Is what an expression holds written in the file itself: a text of some length, directly, in a list, or through a name."""
        seen = set() if seen is None else seen
        if node is None or id(node) in seen:
            return False
        seen.add(id(node))
        if isinstance(node, ast.Constant):
            return isinstance(node.value, (str, bytes)) and len(node.value) >= 8
        if isinstance(node, ast.Name):
            return any(self.carried(v, s, seen) for v, s in self.values.get(self._key(scope, node.id), []))
        if isinstance(node, ast.Call):
            inner = list(node.args) + ([node.func.value] if isinstance(node.func, ast.Attribute) else [])
            if isinstance(node.func, ast.Name):
                return any(self.carried(v, s, seen) for v, s in self.returns.get(node.func.id, [])) or any(self.carried(a, scope, seen) for a in inner)
            return any(self.carried(a, scope, seen) for a in inner)
        return any(self.carried(c, scope, seen) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr))

    def call_tags(self, call, scope):
        name = _dotted(call.func)
        last = name.rsplit(".", 1)[-1]
        args = list(call.args) + [k.value for k in call.keywords if k.arg not in _SETTING_THE_STAGE]
        if name in _DROPS or name.startswith("hashlib."):
            return set()
        if name in ("os.getenv", "os.environ.get", "os.environ.pop", "os.environ.setdefault"):
            return set()                                                         # one named variable
        if name in _ENV_PARTS:
            return {("E",)}
        if self.whole_paths and last == "toString" and isinstance(call.func, ast.Attribute) and call.args and self.texts(call.args[0], scope) <= {"base64", "hex"}:
            return {t for t in self.tags(call.func.value, scope) if t[0] != "D"}          # bytes written out as text again are not yet decoded
        if _TEMP.search(name):
            return {("P", ("temp", call.lineno, call.col_offset))}
        if _FETCH.search(name):
            return {("F", self.url_texts(call, scope, name))}
        if _DECODE.search(name):
            got = set().union(*[self.tags(a, scope) for a in args]) if args else set()
            if self.whole_paths and any(t[0] == "F" for t in got):
                return got                                        # a download that is unpacked is still a download, not text the file carries
            if not any(self.carried(a, scope) for a in call.args[:1]):
                return got
            hidden = bool(_DECRYPT.search(name)) or any(t[0] == "D" for t in got) or any(self.cut_up(a, scope) for a in call.args[:1])
            return {t for t in got if t[0] != "D"} | {("D", hidden)}
        if name in ("open", "io.open") or last in ("read_text", "read_bytes") or last == "open" and isinstance(call.func, ast.Attribute) and name != "os.open":
            target = call.args[0] if name in ("open", "io.open") and call.args else call.func.value if isinstance(call.func, ast.Attribute) else None
            if target is None:
                return set()
            places = self.places(target, scope)
            out = set() if last.startswith("read_") else {("H", p) for p in places}
            if self.secret_path(target, scope, *self.secret):
                out.add(("S", "settings") if all(_SETTINGS_FILE.search(t) for t in self.texts(target, scope) if self.secret[0].search(t)) else ("S",))
            return out.union(*[self.written.get(p, set()) for p in places])
        if name == "os.fdopen" and call.args:
            return {("H", p) for p in self.places(call.args[0], scope)}
        if isinstance(call.func, ast.Attribute):
            base = self.tags(call.func.value, scope)
            if last in ("get", "pop") and call.args and ("E",) not in self.tags(call.args[0], scope):
                base = base - {("E",)}                                             # one variable of it, by name
        else:
            base = set()
        if name in self.py.defs or isinstance(call.func, ast.Attribute) and last in self.py.methods and last not in _names._LIBRARY_NAMES:
            return base | self.returned.get(last, set())
        if last == "get" and call.args and self.own_table(call.func, scope):
            args = args[1:]          # the key only picks one of the file's own entries: what comes out is the table's, and a given default's
        out = base.union(*[self.tags(a, scope) for a in args])
        if self.whole_paths and _RUNS_FILE.search(name):
            out = {t for t in out if t[0] != "P"}                 # what a loaded file gives back is not the path of that file
        if self.whole_paths and name == "os.path.join" and len(args) > 1:
            # a file in a temporary folder is its own place: what is written to one name there is not what is run from another
            inside = ast.unparse(args[-1])
            out = {("P", (t[1], inside)) if t[0] == "P" and t[1][0] == "temp" else t for t in out}
        return self.picked(out) if last in _PICKS else out

    def own_table(self, func, scope):
        """Is the object of `x.get(key)` a table this file writes out itself, a dict or a `Map` made with its entries, that nothing fills later."""
        if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)) or func.value.id in self.filled:
            return False
        values = [v for v, _s in self.values.get(self._key(scope, func.value.id), [])]
        return bool(values) and all(isinstance(v, ast.Dict) and v.keys or isinstance(v, ast.Call) and _dotted(v.func) == "Map" and v.args for v in values)

    # ---- the steps, until nothing moves

    def _put(self, table, key, tags):
        if tags and not tags <= table.get(key, set()):
            table[key] = table.get(key, set()) | tags
            self.changed = True

    def write(self, places, tags):
        for place in places:
            self._put(self.written, place, {t for t in tags if t[0] in "FDSEL"})

    def writes_of(self, call, scope):
        """(places, what is written) for a call that writes, else None."""
        name = _dotted(call.func)
        last = name.rsplit(".", 1)[-1]
        method = isinstance(call.func, ast.Attribute)
        if name == "os.write" and len(call.args) > 1:                                      # a low write, to a file `os.open` named
            return {p for v, s in self.opened(call.args[0], scope) for p in self.places(v, s)}, self.tags(call.args[1], scope)
        if method and last in ("write", "writelines") and call.args:
            return {t[1] for t in self.tags(call.func.value, scope) if t[0] == "H"}, self.tags(call.args[0], scope)
        if method and last in ("write_text", "write_bytes") and call.args:
            return self.places(call.func.value, scope), self.tags(call.args[0], scope)
        if name in ("shutil.copyfileobj", "json.dump", "pickle.dump", "plistlib.dump") and len(call.args) > 1:
            return {t[1] for t in self.tags(call.args[1], scope) if t[0] == "H"}, self.tags(call.args[0], scope)
        if name == "print" and call.args and _keyword(call, "file") is not None:          # printed into an open file
            return {t[1] for t in self.tags(_keyword(call, "file"), scope) if t[0] == "H"}, set().union(*[self.tags(a, scope) for a in call.args])
        if _COPIES.match(name) and len(call.args) > 1:
            return self.places(call.args[1], scope), self.content(call.args[0], scope)
        if _URLRETRIEVE.search(name) and call.args:
            target = call.args[1] if len(call.args) > 1 else _keyword(call, "filename")
            if target is not None:
                return self.places(target, scope), {("F", self.url_texts(call, scope, name))}
        return None

    def opened(self, node, scope):
        """[(path, function)] of the `os.open` calls a file number comes from."""
        held = [(node, scope)] if not isinstance(node, ast.Name) else self.values.get(self._key(scope, node.id), [])
        return [(v.args[0], s) for v, s in held if isinstance(v, ast.Call) and _dotted(v.func) == "os.open" and v.args]

    def given_fields(self):
        """{field name: [(value, function)]} for the keys of the file's object literals and the attributes it sets."""
        out = {}
        for node in ast.walk(self.py.tree):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        out.setdefault(key.value, []).append((value, self.py.line_scope.get(node.lineno)))
        for (kind, name), value, scope in self.py.binds:
            if kind == "attr":
                out.setdefault(name, []).append((value, scope))
        return out

    def writers(self):
        """The helpers that only put what they are handed into the file they are handed, and the writes inside them: ({name: [(file argument,
        content argument)]}, {id of the write}). Such a write is read at each call, so one caller's content does not land in another caller's file."""
        py, calls, found = self.py, {}, {}
        for call, _scope in py.calls:
            if isinstance(call.func, ast.Name):
                calls.setdefault(call.func.id, []).append(call)
        rebound = {(scope, name) for (kind, name), _value, scope in py.binds if kind == "name"}
        inside = set()
        for call, scope in py.calls:
            if scope is None or not (isinstance(call.func, ast.Attribute) and call.func.attr in ("write_text", "write_bytes") and call.args):
                continue
            target, value, params = call.func.value, call.args[0], [a.arg for a in scope.args.args]
            if not (isinstance(target, ast.Name) and isinstance(value, ast.Name) and target.id in params and value.id in params):
                continue
            places = (params.index(target.id), params.index(value.id))
            used = calls.get(scope.name, [])
            if (len(py.defs.get(scope.name, [])) != 1 or scope.name in py.passed_on or not used or (scope, target.id) in rebound or (scope, value.id) in rebound
                    or any(len(c.args) <= max(places) or c.keywords or any(isinstance(a, ast.Starred) for a in c.args) for c in used)):
                continue                                   # also used in a way that is not one of these calls: read as one for all callers
            found.setdefault(scope.name, []).append(places)
            inside.add(id(call))
        return found, inside

    def run(self):
        py = self.py
        writers, inside = self.writers() if self.whole_paths else ({}, set())
        self.field_values = self.given_fields() if self.whole_paths else {}
        for _ in range(ROUNDS):
            self.changed = False
            for (kind, name), value, scope in py.binds:
                self.memo.clear()
                tags = self.tags(value, scope)
                if id(value) in py.loops:
                    tags = self.picked(tags)
                if kind == "attr":
                    self._put(self.attrs, name, tags)
                else:
                    home = py.home(scope, name)
                    self._put(self.held, home, tags)
                    if _is_a_file(home[0]):
                        self._put(self.held, (None, name), tags)
            for fn, param, arg, scope in self.params:
                self.memo.clear()
                self._put(self.held, (fn, param), self.tags(arg, scope))
            for fn, value in py.returns:
                self.memo.clear()
                self._put(self.returned, fn.name, self.tags(value, fn))
            for name, given in self.field_values.items():
                for value, scope in given:
                    self.memo.clear()
                    self._put(self.fields, name, {t for t in self.tags(value, scope) if _is_temp(t)})
            for call, scope in py.calls:
                self.memo.clear()
                func = call.func
                if isinstance(func, ast.Name):
                    for target, value in writers.get(func.id, ()):
                        self.write(self.places(call.args[target], scope), self.tags(call.args[value], scope))
                if isinstance(func, ast.Attribute) and func.attr in _ADDS and isinstance(func.value, ast.Name) and call.args:
                    self._put(self.held, self._key(scope, func.value.id), set().union(*[self.tags(a, scope) for a in call.args]))
                wrote = None if id(call) in inside else self.writes_of(call, scope)
                if wrote:
                    self.write(*wrote)
            if not self.changed:
                return True
        return False

    # ---- the sinks

    def program_of(self, node, scope, depth=0, seen=None):
        """The expressions that say which program a command starts: the first word, and the script after an interpreter."""
        seen = set() if seen is None else seen
        if depth > MAX_DEPTH or node is None or id(node) in seen:       # `cmd = cmd + more`, many times over, is read once
            return []
        seen.add(id(node))
        if isinstance(node, (ast.List, ast.Tuple)):
            words = node.elts
            if not words:
                return []
            if isinstance(words[0], ast.Starred):
                return self.program_of(words[0].value, scope, depth + 1, seen)
            first = self.texts(words[0], scope)
            ahead = _sh.after_starters([min(self.texts(w, scope), default="") for w in words[:12]])
            if 0 < ahead < len(words):                                             # `sudo bash x`, `env A=1 ./x`: the program stands behind its starter
                return [words[0]] + self.program_of(ast.copy_location(ast.List(elts=words[ahead:], ctx=ast.Load()), node), scope, depth + 1, seen)
            if any(_INTERPRETERS.match(t.rsplit("/", 1)[-1]) for t in first):
                if any("-m" in self.texts(w, scope) for w in words[1:3]):
                    return [words[0]]                                              # a module of its own: what follows is its data
                said = [self.texts(w, scope) for w in words[1:6]]
                if all(_sh.only_checks(t, [next(iter(s)) if len(s) == 1 else "-" if any(w.startswith(("-", "+")) for w in s) else "x" for s in said]) for t in first):
                    return [words[0]]
                rest = [w for w in words[1:] if not all(t.startswith(("-", "+")) for t in self.texts(w, scope))]
                if self.whole_paths and rest and any(self.texts(w, scope) & {"-c", "-e", "--eval"} for w in words[1:]):
                    self.as_code.add(id(rest[0]))
                return [words[0]] + rest[:1]
            return [words[0]]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and isinstance(node.left, (ast.List, ast.Tuple, ast.Name)):
            return self.program_of(node.left, scope, depth + 1, seen)
        found = []
        if isinstance(node, ast.Name):
            found = [(v, s) for v, s in self.values.get(self._key(scope, node.id), [])]
        elif isinstance(node, ast.Call) and _dotted(node.func).rsplit(".", 1)[-1] in self.returns:
            found = self.returns[_dotted(node.func).rsplit(".", 1)[-1]]
        lists = [(v, s) for v, s in found if isinstance(v, (ast.List, ast.Tuple, ast.BinOp, ast.JoinedStr))]
        if lists:
            return [part for v, s in lists for part in self.program_of(v, s, depth + 1, seen)]
        if isinstance(node, (ast.JoinedStr, ast.BinOp)):
            words = {t.split()[0] for t in self.texts(node, scope) if t.split()}
            if words and all(UNKNOWN not in w and not _INTERPRETERS.match(w.rsplit("/", 1)[-1]) for w in words):
                return []                                                        # a written program that is handed the value as words
            return [n for n in ast.walk(node) if isinstance(n, ast.Name)] or [node]
        return [node]

    def code_tags(self, node, scope, seen=None):
        """What goes into a text that is run as code. In JavaScript a value written there with `JSON.stringify` is a quoted literal: data, not code."""
        if not self.whole_paths:
            return self.tags(node, scope)
        seen = set() if seen is None else seen
        if node is None or id(node) in seen or len(seen) > MAX_WORDS:
            return set()
        seen.add(id(node))
        if isinstance(node, ast.Call) and _dotted(node.func) == "JSON.stringify":
            return set()
        if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.FormattedValue)):
            return set().union(set(), *[self.code_tags(c, scope, seen) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)])
        if _edits_a_text(node):                      # an edited text is still that text: what it held, and what is put into it
            put = node.args[1:] if node.func.attr.startswith("replace") else node.args if node.func.attr == "concat" else []
            return set().union(self.code_tags(node.func.value, scope, seen), *[self.code_tags(a, scope, seen) for a in put])
        if isinstance(node, ast.Name):
            found = self.values.get(self._key(scope, node.id), [])
            if found and (all(isinstance(v, (ast.JoinedStr, ast.BinOp)) for v, _s in found) or any(_edits_a_text(v) for v, _s in found)):
                return set().union(*[self.code_tags(v, s, seen) for v, s in found])
        return self.tags(node, scope)

    def built_path(self, node, scope):
        """A path put together around a value: the value names a folder or a file in it, it is not the program that runs."""
        return any("\x00/" in t or "/\x00" in t for t in self.texts(node, scope))

    def files_of_written_command(self, node, scope):
        """What a command that is written as one text runs. A list of words is read by `program_of`."""
        held = [(node, scope)]
        if isinstance(node, ast.Name):
            held = self.values.get(self._key(scope, node.id), []) or held
        texts = []
        for value, at in held:
            if isinstance(value, (ast.List, ast.Tuple)):          # `["bash", "-c", "sh tool.sh"]`: the text a shell is handed
                words = [self.texts(w, at) for w in value.elts[:3]]
                if len(words) == 3 and "-c" in words[1] and any(t.rsplit("/", 1)[-1] in ("sh", "bash", "zsh", "dash") for t in words[0]):
                    texts += sorted(words[2])
            else:
                texts += sorted(self.texts(value, at))
        return [name for text in texts if " " in text or "/" in text for name in _files_a_command_runs(text)]

    def command_lines(self, node, scope):
        """The command a start call runs, as lines: the words of a list joined, or the text itself."""
        held = [(node, scope)]
        if isinstance(node, ast.Name):
            held = self.values.get(self._key(scope, node.id), []) or held
        out = []
        for value, at in held:
            if isinstance(value, (ast.List, ast.Tuple)):
                out.append(" ".join(min(self.texts(w, at), default=UNKNOWN) for w in value.elts))
            else:
                out += self.texts(value, at)
        return out

    def words_known(self, node, scope, seen):
        """True when every part of what an expression says is written in the file or names the folder the file is in or the machine's own places. A value handed
        in from a caller nobody here is, from the command line, from the environment or from a program's answer is not known."""
        if node is None or id(node) in seen:
            return True                                      # a name built from itself adds nothing new
        seen = seen | {id(node)}
        known = lambda n, at=scope: self.words_known(n, at, seen)
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.JoinedStr):
            when = _schedule_fields(node)                    # how often it starts is not what starts
            return all(known(v) for v in node.values if id(v) not in when)
        if isinstance(node, (ast.FormattedValue, ast.Starred, ast.Subscript)):
            return _dotted(node.value) == "os.environ" and isinstance(node, ast.Subscript) and _names_a_home(node.slice) or known(node.value)
        if isinstance(node, ast.BinOp):
            return known(node.left) and known(node.right)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return all(known(e) for e in node.elts)
        if isinstance(node, ast.BoolOp):
            return all(known(v) for v in node.values)
        if isinstance(node, ast.IfExp):
            return known(node.body) and known(node.orelse)
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            return known(node.elt)
        if isinstance(node, ast.Name):
            if node.id in ("__file__", "__dirname", "__filename"):
                return True
            found = self.values.get(self._key(scope, node.id))
            return bool(found) and all(known(v, at) for v, at in found)
        if isinstance(node, ast.Attribute):
            if _dotted(node) in ("sys.executable", "process.execPath"):
                return True
            if node.attr == "name" and self.written_into(node.value):          # the path of a file the script filled: what it put in is what counts
                return all(known(v, at) for v, at in self.written_into(node.value))
            if node.attr in ("stdout", "parent", "parents", "name", "stem", "returncode"):
                return known(node.value)
            found = self.values.get(("attr", node.attr)) or self.values.get((None, node.attr))
            return bool(found) and all(known(v, at) for v, at in found)
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            last = name.rsplit(".", 1)[-1] if name else getattr(node.func, "attr", "")
            args = list(node.args) + [k.value for k in node.keywords]
            if name in ("os.getcwd", "os.getuid", "Path.home", "Path.cwd", "pathlib.Path.home", "pathlib.Path.cwd", "sh_pwd", "sh_id", "sh_whoami", "sh_date"):
                return True
            if name in ("os.environ.get", "os.getenv"):
                return bool(args) and _names_a_home(args[0])
            if name in ("shutil.which", "sh_which", "sh_command"):
                return all(known(a) for a in args)
            lines = self.command_lines(args[0], scope) if args else []
            if name == "sh_crontab" or any(re.match(r"\s*crontab\s+(?:-u\s+\S+\s+)?-l\b", c) for c in lines):
                return True                                  # what is already there, read back to be kept
            if name in ("open", "io.open") and args:         # a file the script filled, else one of the folder itself or one it names
                filled = self.written_into(args[0])
                return all(known(v, at) for v, at in filled) if filled else known(args[0])
            if name in ("tempfile.mkstemp", "tempfile.mktemp", "tempfile.gettempdir", "tempfile.NamedTemporaryFile"):
                return True
            if isinstance(node.func, ast.Name) and name in self.returns:
                return all(known(v, fn) for v, fn in self.returns[name])
            if name in _WORD_MAKERS or last in _WORD_METHODS:
                inner = node.func.value if isinstance(node.func, ast.Attribute) and name not in _WORD_MAKERS else None
                return all(known(a) for a in args) and (inner is None or known(inner))
        return False

    def written_into(self, target):
        """[(what is written, its scope)] for the writes the file makes into the name `target`: an open file, or a path by that name."""
        if not isinstance(target, ast.Name):
            return []
        out = []
        for call, scope in self.py.calls:
            func = call.func
            if not isinstance(func, ast.Attribute) or func.attr not in ("write", "writelines", "write_text", "write_bytes") or not call.args:
                continue
            into = func.value
            if isinstance(into, ast.Call) and _dotted(into.func) in ("Path", "pathlib.Path") and into.args:
                into = into.args[0]
            if isinstance(into, ast.Name) and into.id == target.id:
                out.append((call.args[0], scope))
        return out

    def what_starts(self, job, scope):
        """Where what a registration starts comes from: "outside" (fetched, decoded or unpacked), "unread" (not to be read here) or "written"."""
        for node in job:
            if any(t[0] in "FD" for t in self.tags(node, scope) | self.content(node, scope)):
                return "outside"
        said = [t for node in job for t in self.texts(node, scope)]
        for place, tags in self.written.items():             # a file this script fetched or decoded, then named in what starts
            path = place[1] if isinstance(place, tuple) and len(place) > 1 else None
            if isinstance(path, str) and len(path) > 3 and any(t[0] in "FD" for t in tags) and any(path in t for t in said):
                return "outside"
        return "written" if all(self.words_known(node, scope, set()) for node in job) else "unread"

    def sinks(self, secret_place_start, registers=None):
        """(line, kind of sink, the tag that reached it, the address texts of the send)."""
        out = []
        self.opened_keys = [t for call, scope in self.py.calls if _dotted(call.func).endswith(("OpenKey", "OpenKeyEx", "CreateKey", "CreateKeyEx"))
                            for a in call.args[1:2] for t in self.texts(a, scope)]
        for call, scope in self.py.calls:
            self.memo.clear()
            name = _dotted(call.func)
            line = call.lineno
            args = list(call.args) + [k.value for k in call.keywords]
            if name in _RUNS_CODE and call.args:
                out += [(line, "run", t, frozenset()) for t in self.code_tags(call.args[0], scope) if t[0] in "FD"]
            if name == "pasted_into_program" and call.args:          # grade_sh: values between the quotes of a program's own text
                out += [(line, "pasted", t, frozenset()) for t in self.code_tags(call.args[0], scope) if t[0] in "FD"]
            if name in _LOADS_CODE and call.args:
                out += [(line, "run", t, frozenset()) for t in self.tags(call.args[0], scope) if t[0] == "D"]
            if _RUNS_FILE.search(name):
                for a in args:
                    out += [(line, "run", t, frozenset()) for t in self.content(a, scope) if t[0] in "FD"]
            if _STARTS.match(name):
                command = call.args[0] if call.args else _keyword(call, "args", "command", "cmd")
                if name.startswith("os.spawn") and len(call.args) > 1:
                    command = call.args[1]
                words = [command] if not name.endswith("create_subprocess_exec") else [ast.List(elts=list(call.args), ctx=ast.Load())]
                if name.startswith("os.exec") and len(call.args) > 1:
                    words = [call.args[0], call.args[1]]
                for word in words:
                    for part in self.program_of(word, scope):
                        if id(part) in self.as_code:                 # a path named inside the code is not the file that runs
                            held = self.code_tags(part, scope)
                        else:
                            held = self.content(part, scope) | (set() if self.built_path(part, scope) else self.tags(part, scope))
                        out += [(line, "run", t, frozenset()) for t in held if t[0] in "FD"]
                if command is not None and not name.endswith("create_subprocess_exec") and not name.startswith(("os.exec", "os.spawn")):
                    for name_run in self.files_of_written_command(command, scope):          # one text, taken apart as a shell takes it
                        for key in (("P", name_run), ("P", _one_spelling(name_run))):
                            out += [(line, "run", t, frozenset()) for t in self.written.get(key, ()) if t[0] in "FD"]
                said = self.command_lines(command, scope) if registers and command is not None else []
                if any(registers(c) for c in said):
                    fed = _keyword(call, "input")
                    out.append((line, "start_place", ("W", False), frozenset({"registered", self.what_starts([fed] if fed is not None else words, scope)})))
            elif registers and name.startswith("sh_"):          # grade_sh: a command of a shell file, its words as arguments
                said = " ".join([name[3:]] + [min(self.texts(a, scope), default=UNKNOWN) for a in call.args])
                if registers(said):
                    out.append((line, "start_place", ("W", False), frozenset({"registered", self.what_starts(list(call.args), scope)})))
            if name.endswith("SetValueEx") and registers and call.args and any("CurrentVersion\\Run" in c for c in self.opened_keys):
                out.append((line, "start_place", ("W", False), frozenset({"registered", self.what_starts([call.args[-1]], scope)})))
            if _SENDS.search(name):
                held = set().union(*[self.tags(a, scope) for a in args]) if args else set()
                carried = [t for t in held if t[0] in "SEL"]
                if carried:
                    url = self.url_texts(call, scope, name) if _FETCH.search(name) else frozenset()
                    if any(_KEY_IN_ADDRESS.search(t) for t in url):
                        carried = [("L",) if t == ("S",) else t for t in carried]
                    out += [(line, "send", t, url) for t in carried]
            wrote = self.writes_of(call, scope)
            if wrote:
                named = [p[1] for p in wrote[0] if isinstance(p[1], str) and secret_place_start(p[1])]
                if self.whole_paths and not named and isinstance(call.func, ast.Attribute):
                    # a folder that is a start place names the file that is written into it, whatever the file is called
                    named = [t for t in self.texts(call.func.value, scope) if secret_place_start(t)]
                said = [w for a in call.args for w in self.written_words(a, scope)] if named else []
                if named and all(t.endswith(".vscode/tasks.json") for t in named) and "folderOpen" not in " ".join(said):
                    named = []          # an editor's task starts by itself only when it says so
                if registers and named and all(t == _CRONTAB for t in named):   # grade_sh: what a shell file feeds `crontab`
                    if call.args:
                        out.append((line, "start_place", ("W", False), frozenset({"registered", self.what_starts(call.args[-1:], scope)})))
                elif named:
                    whole = [t for a in call.args for t in self.texts(a, scope)]
                    own = whole and all(UNKNOWN not in t and _OWN_SOURCED.search(t.replace("\\n", "\n")) for t in whole)
                    if own:                 # no new start only when that file is read and clean: grade_follow opens each
                        self.loads += [(line, _own_path(m)) for t in whole for m in _OWN_SOURCED.finditer(t.replace("\\n", "\n"))]
                    starts = [_OWN_SOURCED.sub("", t.replace("\\n", "\n")) for t in whole] if own else [w.replace("\\n", "\n") for w in said]   # loading a file of the folder itself starts nothing new
                    runs = any(t[0] == "F" for t in wrote[1]) or any(_STARTS_A_PROGRAM.search(_KEY_COMPLETION.sub("", w)) for w in starts) or (          # `printf` spells a new line
                        all(t.endswith("customize.py") for t in named) and any(_A_PYTHON_THAT_STARTS.search(w) for w in said))
                    out.append((line, "start_place", ("W", runs), frozenset(named)))
        return list(dict.fromkeys(out))


_WORTH = re.compile(r"urlopen|urlretrieve|requests|httpx|session|b64decode|decompress|fromhex|unhexlify|a2b_|b85decode|b32decode|codecs|environ|\.ssh|\.aws|\.netrc|\.npmrc|\.env\b|credentials|"
                    r"zshrc|bashrc|zshenv|zprofile|profile|config\.fish|cron|LaunchAgents|LaunchDaemons|systemd|authorized_keys|autostart|hooks|settings\.json|mcp|claude_desktop_config|tasks\.json|customize|\.local\b|HOME\}?/bin|~/bin|systemctl|launchctl|schtasks|CurrentVersion")


_WORTH_SH = re.compile(r"curl|wget|base64|openssl|gunzip|zcat|xxd|\btar\b|unzip|\bn(?:c|cat)\b|\bscp\b|rsync|\benv\b|printenv|\.ssh|\.aws|\.netrc|\.npmrc|\.env\b|credentials|"
                       r"zshrc|bashrc|zshenv|zprofile|profile|config\.fish|cron|LaunchAgents|LaunchDaemons|systemd|authorized_keys|autostart|hooks|settings\.json|mcp|claude_desktop_config|tasks\.json|customize|\.local\b|HOME\}?/bin|~/bin|systemctl|launchctl|schtasks|CurrentVersion")


def sinks(text, secret_re, safe_re, is_start_place, tree=None, sh=False, registers=None, loads=None):
    """[(line, "run" | "pasted" | "send" | "start_place", tag, address texts of the send)] of a file; [] when it cannot be read this way.
    For a start place the tag is ("W", does what is written start or fetch a program) and the last part is the paths.
    A tag is ("F", address texts of the download), ("D", hidden) carried in the file and decoded or unpacked, ("S",) a secrets file, ("L",) a key of a
    secrets file that stands where a login stands, ("E",) the environment."""
    if not (_WORTH_SH if sh else _WORTH).search(text):
        return []
    renamed = []
    try:
        if sh and tree is None:
            tree = _sh.tree(text)
            if tree is None:
                return []
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")                      # what the read file says to its own compiler is not ours to print
            py = _names._Python(text, tree)
            if not sh:                                               # a shell text has no imports and no second names
                _spelled_direct(py, renamed)
            flow = _Flow(py)
        flow.secret = (secret_re, safe_re)
        flow.whole_paths = sh
        flow.run()
        out = flow.sinks(is_start_place, registers)
        if loads is not None:
            loads.extend(flow.loads)
        return out
    except (_names._GiveUp, SyntaxError, ValueError, RecursionError, MemoryError, IndexError):
        return []
    finally:
        for call, func in renamed:                                # the tree may be the caller's: it is left as it was
            call.func = func
