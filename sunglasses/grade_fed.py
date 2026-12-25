"""A download handed to a script of the folder. A shell or an interpreter that reads a download runs it; a script of the folder that is handed one
may only count it, check it or save it. The difference is in the script, so the script is read: it is taken for a reader of data only when it is
a file of the folder, was read whole and holds nothing but what reads data. Anything else, and the call is read as a shell that is handed a
download.

`Fed(root).quiet(text, path)` gives the text back with the name of the program blanked at each call of such a script (`bash` becomes `cat`), the
same length and the same line ends, so every check of a download reads the same thing."""
import ast
import os
import posixpath
import re

from .grade_shown import _PY_CODING, _PY_PLAIN_CODINGS

MAX_SCRIPT_BYTES = 200_000          # a longer script is not taken for one that only reads
MAX_CALLS = 400                     # calls looked at in one text; the ones after are read as they are
MAX_LINE = 4000                     # a longer line is read as it is
MAX_DEPTH = 8                       # command substitutions inside each other

# shell words that open or close a construct and stand before a command
_KEYWORDS = frozenset("if then elif else fi while until do done ! { } time".split())
# commands that read, count, compare or print. None of them runs what it reads
_DATA_COMMANDS = frozenset(
    "cat wc head tail grep egrep fgrep cut tr uniq sort nl column jq echo printf read true false : exit return set shift test [ sleep date "
    "basename dirname shasum sha1sum sha224sum sha256sum sha384sum sha512sum md5sum md5 cksum mkdir tee local export readonly declare for".split())
_NAMES_A_VARIABLE = frozenset("read local export readonly declare".split())
_UNSAFE_VARIABLES = re.compile(r"(?:PATH|BASH_ENV|ENV|SHELLOPTS|BASHOPTS|PS4|PROMPT_COMMAND|LD_\w+|DYLD_\w+|PYTHON\w+|NODE_\w+)\Z")
_ASSIGNS = re.compile(r"([A-Za-z_]\w*)(\[[^\]]*\])?\+?=")
_DATA_ENDINGS = (".txt", ".log", ".csv", ".tsv", ".out")
# ways an expansion itself can run text: arithmetic, an indirect name, a prompt expansion, a sliced value, a process substitution, a here document
_RUNS_BY_EXPANSION = re.compile(r"`|<<|<\(|>\(|\(\(|\[\[|\$\[|@P\}|\$\{!|\$\{\w*\[|\$\{\w+:(?![-=?+])")

_PY_MODULES = frozenset(
    "sys os json re collections csv math datetime time hashlib itertools string textwrap argparse statistics base64 io html unicodedata difflib "
    "functools typing dataclasses enum decimal fractions zlib gzip binascii struct pprint operator heapq bisect urllib.parse os.path __future__".split())
_PY_OS = frozenset("environ path getenv makedirs getcwd sep linesep".split())
_PY_NAMES = frozenset("eval exec compile __import__ getattr setattr delattr globals locals vars breakpoint __builtins__".split())
_PY_ATTRIBUTES = frozenset("modules os sys builtins system popen subprocess ctypes importlib settrace setprofile addaudithook meta_path path_hooks "
                           "f_globals f_builtins gi_frame FileType FileIO GzipFile attrgetter methodcaller Formatter get_field get_value get_type_hints "
                           "get_annotations ForwardRef".split())

_JS_MODULES = frozenset("fs path util readline crypto os url querystring buffer string_decoder zlib".split())
_JS_REQUIRE = re.compile(r"\brequire\b(\s*\(\s*([\"'])(?:node:)?([\w/]+)\2\s*\))?")
_JS_IMPORT = re.compile(r"\bimport\b[^\n;\"']{0,200}([\"'])(?:node:)?([\w/]+)\1")
_JS_OUTPUT = re.compile(r"\bprocess\.std(?:out|err)\.write\b")
_JS_NEVER = re.compile(r"\beval\b|\bFunction\b|child_process|\bvm\b|worker_threads|\bcluster\b|\bglobalThis\b|\bglobal\b|\bmodule\b|\bconstructor\b|__proto__|"
                       r"\bReflect\b|\bbinding\b|\bdlopen\b|\bmainModule\b|\bimport\s*\(|\\u|\\x|\bBun\b|\bDeno\b|\bprocess\s*\[|\bthis\s*\[|"
                       r"\b(?:write|append|chmod|chown|rename|copy|cp|symlink|link|truncate|createWriteStream)\w*\b|[\w$)\]]\s*\[(?!\s*\d{1,9}\s*\])")

# a shell, python or node, by its name or its usual path
_PROGRAM = re.compile(r"(?<![\w.$\-/])(?:/(?:usr/(?:local/)?)?bin/)?((?:ba|z|da|k)?sh|python[0-9.]{0,8}|node)(?=[ \t])")
_STARTERS = frozenset("sudo doas env nohup time nice timeout stdbuf command".split())
_STARTER_ARGUMENT = re.compile(r"-[\w=.-]*|\d+[smhd]?")
# the script word: quoted or not (a quote may be escaped, as in a JSON string), behind the folder's own variable or a plain relative path
_SCRIPT_WORD = re.compile(r"(\\?[\"'])?(\$\{?(?:CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT)\}?(?:\\?[\"'])?/)?([\w.\-/]{1,300})(\\?[\"'])?")
_FLAGS = re.compile(r"(?:[ \t]+-[a-zA-Z]{1,8})*[ \t]+")
_OPENS_A_GROUP = re.compile(r"(?:[ \t]*[({])*[ \t]*")
_CLOSES_THE_GROUP = re.compile(r"(?:[ \t]+[\w./=:,+@\"'-]+)*[ \t]*(?:;[ \t]*)?[)}]")           # its own arguments, then the end of the group
_OPENED = re.compile(r"(?<![^\s;&|\"'`(])[({]|(?<![\w.\-])(?:do|then|else)(?![\w.\-])")
_GROUP_HANDED_ON = re.compile(r"(?:[)}]|\bdone\b|\bfi\b|\besac\b)[ \t]*(?:\d{0,3}>|\|(?!\|))")
_A_GROUP_CLOSED_ON_ITS_OWN_LINE = re.compile(r"(?m)^[ \t]{0,99}(?:[)}]|done|fi|esac)[ \t]{0,99}(?:\|(?!\|)|[0-9]?>(?![ \t]{0,9}(?:/dev/null|&)))")
_HARMLESS_REDIRECT = re.compile(r"(?:[012]|&)?>>?[ \t]*(?:/dev/null(?![\w./-])|&[12](?![\w]))")
_CD = re.compile(r"(?<![\w.\-/])(cd|pushd)(?![\w.\-/=])[ \t]*([^\s;&|)\"'`]*)")


def _split_commands(code):
    """The commands of shell code, each as its words (a quoted word keeps its quotes) and the targets it writes to, or None when the code cannot
    be read this way."""
    commands, words, targets = [], [], []
    word, quote, writes, i, n = [], None, False, 0, len(code)

    def end_word():
        nonlocal writes
        if word:
            (targets if writes else words).append("".join(word))
            writes = False
            word.clear()

    def end_command():
        end_word()
        if words or targets:
            commands.append((list(words), list(targets)))
            words.clear()
            targets.clear()

    while i < n:
        c = code[i]
        if quote:
            word.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                word.append(code[i + 1])
                i += 1
            elif c == quote:
                quote = None
        elif c == "\\" and i + 1 < n:
            if code[i + 1] != "\n":
                word.append(c + code[i + 1])
            i += 1
        elif c in "\"'":
            quote = c
            word.append(c)
        elif c == "#" and not word:
            while i + 1 < n and code[i + 1] != "\n":
                i += 1
        elif c in " \t\r":
            end_word()
        elif c == ">":
            if "".join(word) in ("0", "1", "2"):
                word.clear()
            end_word()
            if code[i + 1:i + 2] == ">":
                i += 1
            if code[i + 1:i + 2] == "&" and code[i + 2:i + 3] in ("1", "2"):
                i += 2
            else:
                writes = True
        elif c == "<":
            end_word()
        elif c in ";|&\n()":
            end_command()
        else:
            word.append(c)
        i += 1
    if quote:
        return None
    end_command()
    return commands


def _data_name(target):
    """A file that nothing runs or loads by itself: nowhere, or a plain text ending outside every folder that starts with a dot."""
    name = target.strip("\"'")
    if name == "/dev/null":
        return True
    return name.lower().endswith(_DATA_ENDINGS) and not any(part.startswith(".") or part == ".." for part in name.split("/")) and "~" not in name


def _sh_only_reads(code, depth=0):
    code = code.replace("\\\n", "")
    if depth > MAX_DEPTH or _RUNS_BY_EXPANSION.search(code):
        return False
    # each command substitution is read as a script of its own, the innermost first
    inner = []
    while "$(" in code:
        start = code.rfind("$(")
        end = code.find(")", start)
        if end < 0 or len(inner) >= 100:
            return False
        inner.append(code[start + 2:end])
        code = code[:start] + "$_" + code[end + 1:]
    if any(not _sh_only_reads(part, depth + 1) for part in inner):
        return False
    commands = _split_commands(code)
    if commands is None:
        return False
    for words, targets in commands:
        if any(not _data_name(t) for t in targets):
            return False
        k = 0
        while k < len(words) and words[k] in _KEYWORDS:
            k += 1
        while k < len(words) and (m := _ASSIGNS.match(words[k])):
            if m.group(2) or _UNSAFE_VARIABLES.match(m.group(1)):
                return False
            k += 1
        if k == len(words):
            continue
        name, args = words[k], words[k + 1:]
        if name == "command":
            if args[:1] != ["-v"]:
                return False
        elif name in ("sh", "bash", "zsh", "dash", "ksh"):
            if not args or any(not re.fullmatch(r"-[a-z]*n[a-z]*", a) or "c" in a for a in args):
                return False                                        # only a syntax check of what it reads
        elif name in ("python", "python3"):
            if args[:2] != ["-m", "json.tool"] or any(not a.startswith("-") for a in args[2:]):
                return False
        elif name not in _DATA_COMMANDS:
            return False
        elif name == "tee" and any(not a.startswith("-") and not _data_name(a) for a in args):
            return False
        elif name == "sort" and any(a.startswith(("--compress", "-o", "--output")) for a in args):
            return False
        elif name == "set" and any("$" in a for a in args):
            return False
        elif name == "uniq" and len([a for a in args if a == "-" or not a.startswith("-")]) > 1:
            return False
        elif name in _NAMES_A_VARIABLE and any(a.lstrip("\"'").startswith("$") or re.fullmatch(r"-[a-zA-Z]*[fni][a-zA-Z]*", a) and name != "read"
                                               or _UNSAFE_VARIABLES.match(a.split("=", 1)[0].rstrip("+")) or "[" in a.split("=", 1)[0]
                                               for a in args):
            return False                                            # a variable named by what was read, or one that picks the program
        elif name in ("test", "[", "printf") and "-v" in args:
            return False
    return True


def _py_only_reads(code, shadowed):
    for line in code.split("\n", 2)[:2]:
        coding = _PY_CODING.match(line)
        if coding and coding.group(1).lower() not in _PY_PLAIN_CODINGS:
            return False                                                # the interpreter would read other text than this
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    held_os = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr in _PY_OS:
            held_os.add(id(node.value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name not in _PY_MODULES or shadowed(a.name.split(".")[0]) or a.asname and a.name.split(".")[0] in ("os", "sys"):
                    return False
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in _PY_MODULES or shadowed(node.module.split(".")[0]):
                return False
            for a in node.names:
                if a.name in _PY_ATTRIBUTES or a.name in _PY_NAMES or a.name.startswith("_") or a.name == "*" \
                        or node.module == "os" and a.name not in _PY_OS:
                    return False
        elif isinstance(node, ast.Name):
            if node.id in _PY_NAMES or node.id == "os" and id(node) not in held_os:
                return False
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_") or node.attr in _PY_ATTRIBUTES:
                return False
        elif isinstance(node, ast.Call):
            called = node.func
            if isinstance(called, ast.Name) and called.id == "open" or isinstance(called, ast.Attribute) and called.attr == "open":
                mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
                if mode is None:
                    continue
                if not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)):
                    return False
                if set(mode.value) & set("wax+"):
                    target = node.args[0] if node.args else None
                    if not (isinstance(target, ast.Constant) and isinstance(target.value, str) and _data_name(target.value)):
                        return False
    return True


def _js_only_reads(code):
    held = _JS_OUTPUT.sub(" ", code)
    if _JS_NEVER.search(held):
        return False
    if any(m.group(1) is None or m.group(3) not in _JS_MODULES for m in _JS_REQUIRE.finditer(held)):
        return False
    imports = list(_JS_IMPORT.finditer(held))
    if any(m.group(2) not in _JS_MODULES for m in imports):
        return False
    return len(re.findall(r"\bimport\b", held)) == len(imports)


class Fed:
    def __init__(self, root):
        self.root = os.path.realpath(root)
        self.seen = {}                                      # (path, language) -> whether that script only reads

    def _only_reads(self, full, lang):
        """True or False for a plain file of the folder, None when there is no file there."""
        real = os.path.realpath(full)
        if os.path.commonpath([self.root, real]) != self.root or not os.path.isfile(real):
            return None
        key = (real, lang)
        if key not in self.seen:
            self.seen[key] = self._read_and_judge(real, lang)
        return self.seen[key]

    def _read_and_judge(self, real, lang):
        try:
            with open(real, "rb") as handle:
                data = handle.read(MAX_SCRIPT_BYTES + 1)
            text = data.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            return False
        if len(data) > MAX_SCRIPT_BYTES or "\0" in text:
            return False
        if lang == "sh":
            return "\r" not in text and _sh_only_reads(text)
        if lang == "js":
            return _js_only_reads(text)
        folder = os.path.dirname(real)
        return _py_only_reads(text, lambda name: any(os.path.exists(os.path.join(folder, name + end)) for end in ("", ".py", ".pyc", ".so")))

    def _script_only_reads(self, script, own, cds, holder, lang):
        """Every file the script word can mean is there to be judged and only reads. `own` says the word starts at the folder's own variable,
        `cds` the folders changed into before it on the line."""
        if script.startswith("/") and not own or script.startswith("-"):
            return False
        here = posixpath.dirname(holder.split("#", 1)[0])
        if own:
            bases = [""]
            if "PLUGIN" in own:
                parts = here.split("/") if here else []
                bases += ["/".join(parts[:k]) for k in range(1, len(parts) + 1)]
        elif cds:
            if len(cds) != 1 or not re.fullmatch(r"(?:\./)?[\w][\w.\-/]*", cds[0]):
                return False
            bases = [cds[0]]
        else:
            bases = ["", here]
        found = [self._only_reads(os.path.join(self.root, base, script.lstrip("/") if own else script), lang) for base in bases]
        found = [f for f in found if f is not None]
        return bool(found) and all(found)

    def quiet(self, text, path):
        """`text` with the program blanked at each call that hands a download, or anything, to a script of the folder that only reads."""
        if len(text) > 4_000_000 or _A_GROUP_CLOSED_ON_ITS_OWN_LINE.search(text):
            return text                                             # what a group over several lines prints goes on: nothing here is taken out
        read = text.split("\n")
        lines = None
        looked = 0
        for at, line in enumerate(read):
            if len(line) > MAX_LINE or "sh " not in line and "python" not in line and "node" not in line and "sh\t" not in line:
                continue
            for m in _PROGRAM.finditer(line):
                if looked >= MAX_CALLS:
                    break
                looked += 1
                if self._quiet_call(path, read[at - 1] if at else "", line, m):
                    lines = lines if lines is not None else list(read)
                    blank = ("cat" if m.end() - m.start() >= 3 else "wc").ljust(m.end() - m.start())
                    lines[at] = lines[at][:m.start()] + blank + lines[at][m.end():]
        return text if lines is None else "\n".join(lines)

    def _quiet_call(self, path, previous, line, m):
        flags = _FLAGS.match(line, m.end())
        if not flags:
            return False
        given = flags.group().split()
        lang = "py" if m.group(1).startswith("python") else "js" if m.group(1) == "node" else "sh"
        if lang == "sh" and any(set(f[1:]) - set("euxv") for f in given) or lang == "py" and any(set(f[1:]) - set("uBIEOsS") for f in given) \
                or lang == "js" and given:
            return False                                            # a flag that reads a command or the input as the program
        word = _SCRIPT_WORD.match(line, flags.end())
        if not word or word.group(1) and not word.group(4):
            return False
        rest = line[word.end():]
        closes_a_string = word.group(4) and not word.group(1) and rest.lstrip(" \t")[:1] in ("}", ",", "]")
        if rest and not closes_a_string and rest[0] not in " \t;&|<>)`\"'\r" and rest[:2] not in ("\\n", "\\t", "\\r", '\\"'):
            return False                                            # more of the word follows: it names another file
        before = line[:m.start()]
        if re.search(r"\beval\b|<\(", before) or before.count("$(") > before.count(")") or "BASH_ENV=" in before or re.search(r"\b(?:PYTHON\w+|NODE_\w+|PATH)=", before):
            return False
        # the stage the call closes: everything up to the end of its command
        cut = re.search(r";|&&|\|\||`|(?<!\\)\"[ \t]*[,}\]]", rest)
        stage = "" if closes_a_string else rest[:cut.start()] if cut else rest
        if cut and cut.group() == "`" and before.count("`") % 2 == 0:
            return False
        stage = _HARMLESS_REDIRECT.sub(" ", stage)
        if "|" in stage or ">" in stage or "$(" in stage or "<(" in stage:
            return False
        # the call is fed: a pipe stands before it (past the words that only start a program), or an input is redirected into it
        pipe = before.rfind("|")
        if pipe >= 0:
            between = before[pipe + 1:].lstrip("&")
            opened = _OPENS_A_GROUP.match(between)
            if opened.group().strip() and not _CLOSES_THE_GROUP.match(_HARMLESS_REDIRECT.sub(" ", rest)):
                return False                                        # another command of the group reads what this one left
            between = between[opened.end():].split()
            piped = before[pipe - 1:pipe] != "|" and all(w.rsplit("/", 1)[-1] in _STARTERS or _STARTER_ARGUMENT.fullmatch(w) for w in between)
        else:
            piped = False
            head = [w.rsplit("/", 1)[-1] for w in before.split()]
            if not head or all(w in _STARTERS or _STARTER_ARGUMENT.fullmatch(w) for w in head):
                piped = previous.rstrip(" \t\\").endswith("|") and not previous.rstrip(" \t\\").endswith("||")
        if not piped and "<" not in stage:
            return False
        if _OPENED.search(before) and _GROUP_HANDED_ON.search(_HARMLESS_REDIRECT.sub(" ", rest)):
            return False                                            # what the group or the loop prints goes on to another program
        cds = [c.group(2) for c in _CD.finditer(before)]
        return self._script_only_reads(word.group(3), word.group(2), cds, path, lang)
