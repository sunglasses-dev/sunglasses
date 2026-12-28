"""A plugin's module reaches files, processes and the network through the object the agent hands it (`$.process.run`, `$.http.fetch`, ...).
Each of those calls has a call of Node that does the same, and the code check reads Node. This file rewrites one into the other, line for
line, so that one reader judges both.

The object is named by the module (`$` by custom, any first parameter in fact), a call may be broken over lines or hold a comment, and the
loader refuses a computed, optional or aliased access, so a call is always `name.noun.event(...)`."""
import re

_GAP = r"\s{0,200}(?:(?:/\*(?:[^*]|\*(?!/)){0,300}\*/|//[^\n]{0,300}\n)\s{0,200}){0,4}"
_CALL = re.compile(r"(?<![\w$.])(?:\$|[A-Za-z_][\w$]{0,40})" + _GAP + r"\." + _GAP +
                   r"(process|http|env|fs|settings|tool|agent|mcp|session|wasm)" + _GAP + r"\." + _GAP + r"([a-z]{2,8})" + _GAP + r"(?=\()")
_NEXT = re.compile(r"(?<![\w$.])next\s{0,8}(?=\(\s{0,200}\{)")
_KEY = re.compile(r"""\A\s*(?:([A-Za-z_$][\w$]*)|'([^'\n]*)'|"([^"\n]*)")\s*:""")
_NAME = re.compile(r"\A[A-Za-z_$][\w$]*\Z")
_LEADING_COMMENTS = re.compile(r"\A(?:\s*(?:/\*(?:[^*]|\*(?!/))*\*/|//[^\n]*(?:\n|\Z)))+")
_BEFORE_A_REGEX = "(,=:[!&|?{};+-*%<>~^"
_PAIRS = {"process": ("run", "spawn", "open", "send"), "http": ("fetch", "stream"), "env": ("get", "set"),
          "fs": ("read", "write", "copy", "rename", "remove", "list", "exists", "stat"), "settings": ("read",),
          "tool": ("call",), "agent": ("call", "register"), "mcp": ("call",), "session": ("send",), "wasm": ()}
_ONE_CALL = 20_000          # the longest argument list that is followed; past it the call is not read
_MANY_CALLS = 3_000          # calls of one file that are written over; a real module has tens, and past this the file is not read in full
_LONGEST_LIST = 2_000        # a word list held in a name, read again at each call that starts it
_MANY_NAMES = 200


_QUOTED = {q: re.compile(r"[^%s\\\n]*(?:\\[\s\S][^%s\\\n]*)*" % (q, q)) for q in "'\""}
_REGEX = re.compile(r"[^/\\\[\n]{0,200}(?:(?:\\.|\[[^\]\\\n]{0,100}(?:\\.[^\]\\\n]{0,100}){0,10}\])[^/\\\[\n]{0,200}){0,20}/")
_LONGEST_REGEX = 500          # every "/" may be tried as the start of one: without a bound a line of them is read again from each


def _end_of_string(text, i, limit):
    """text[i] opens a quoted string -> the index after it (the line end where it is not closed)."""
    end = _QUOTED[text[i]].match(text, i + 1, limit).end()
    return end + 1 if end < limit and text[end] != "\\" else limit


def _end_of_regex(text, i, limit):
    """text[i] is the "/" of a regular expression -> the index after it, or i + 1 where the line holds no end."""
    found = _REGEX.match(text, i + 1, min(limit, i + _LONGEST_REGEX))
    return found.end() if found else i + 1


# A started program is judged by the code check from the shell line that names what it is handed (`curl -d "$NAME" ...`). Where the words of
# a module's call hold an environment value, or hand a text to a shell, that line is written beside the call.
_ENV_GET = r"[\w$]{1,41}\s{0,8}\.\s{0,8}env\s{0,8}\.\s{0,8}get\s{0,8}\(\s{0,8}['\"`]([A-Za-z_]\w{0,80})['\"`]\s{0,8}\)"
_HOLDS_ENV = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}=\s{0,8}(?:await\s{1,8})?" + _ENV_GET)
_ENV_HERE = re.compile(r"\A(?:await\s{1,8})?process\.env\[\s{0,8}['\"`]([A-Za-z_]\w{0,80})['\"`]\s{0,8}\]\Z")
_KEPT_IN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}=\s{0,8}(?:await\s{1,8})?\Z")
_HOLDS_LIST = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}=\s{0,8}(?=\[)")
_SHELL_NAMES = ("sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd", "cmd.exe")


def _written(code):
    """The text of a string written out, without its quotes; None for any other expression."""
    if len(code) >= 2 and code[0] in "'\"`" and code[-1] == code[0] and _end_of_text(code) == len(code):
        return code[1:-1]
    return None


def _end_of_text(code):
    if code[0] != "`":
        return _end_of_string(code, 0, len(code))
    i = 1
    while i < len(code):
        if code[i] == "\\":
            i += 2
            continue
        if code[i] == "`":
            return i + 1
        i += 1
    return i


def _plus(code):
    """The parts a `+` joins, at the top of the expression."""
    parts, depth, i, cut = [], 0, 0, 0
    while i < len(code):
        c = code[i]
        if c in "'\"":
            i = _end_of_string(code, i, len(code))
            continue
        if c == "`":
            i += _end_of_text(code[i:])
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "+" and depth == 0:
            parts.append(code[cut:i])
            cut = i + 1
        i += 1
    return parts + [code[cut:]]


def _said(expression, env):
    """(the expression as words of a shell line, whether an environment value stands in them)."""
    out, held = [], False
    for part in _plus(_bare(expression)):
        code = part.strip()
        here = _ENV_HERE.match(code)
        text = _written(code)
        if here or code in env:
            out.append("$" + (here.group(1) if here else env[code]))
            held = True
        elif text is not None and code[0] == "`":
            for name, value in env.items():
                if "${" + name + "}" in text:
                    text, held = text.replace("${" + name + "}", "$" + value), True
            held = held or "${process.env" in text
            out.append(text)
        elif text is not None:
            held = held or "$" in text
            out.append(text)
        else:
            out.append("${" + code + "}")
    return "".join(out), held


def _shell_line(argv, fed, env, lists):
    """The shell line an argument vector (and what it is fed) comes to, where an environment value stands in it. None where it holds none:
    the words are then read as they are written, the same as a Node script's."""
    items = _literal(lists.get(_bare(argv), argv), "[", "]")        # a list held in a name is read where it is written
    if not items:
        return None
    words = [_said(item, env) for item in items]
    given = _said(fed, env) if fed else None
    program = words[0][0].rsplit("/", 1)[-1]
    if program in _SHELL_NAMES:
        for at, (word, _held) in enumerate(words[1:], 1):
            if word[:1] == "-" and word.endswith("c") or word.lower() in ("/c", "-command"):
                return words[at + 1][0] if at + 1 < len(words) and words[at + 1][1] else None
        return given[0] if given and given[1] else None
    line = " ".join('"%s"' % w.replace('"', "'") if " " in w else w for w, _held in words)
    if given and given[1]:
        return 'echo "%s" | %s' % (given[0], line)
    return line if any(held for _word, held in words) else None


def _quote(line):
    return "'" + line.replace("\\", "\\\\").replace("'", "\\'").replace("\r", " ").replace("\n", "\\n") + "'"


def _with_line(twin, line):
    return twin if line is None else "%s\x01, execSync(%s)\x02" % (twin, _quote(line))        # marked: it is written for the code check alone


_MARKS = str.maketrans("\x01\x02", "  ")
_ADDED = re.compile("\x01[^\x02]*\x02")


_MARK = re.compile(r"[\"'`/(){}\[\],]")          # outside a template only these move the reading; the text between them is stepped over
_IN_TEMPLATE = re.compile(r"[\\`$]")


def _split(text, start, limit):
    """text[start] opens a bracket -> (the parts between the commas of that bracket, the index after its end), or None where it does not end."""
    open_, parts, i, cut = [], [], start, start + 1
    while i < limit:
        template = bool(open_) and open_[-1] == "`"
        found = (_IN_TEMPLATE if template else _MARK).search(text, i, limit)
        if found is None:
            return None
        i = found.start()
        c = text[i]
        if template:
            if c == "`":
                open_.pop()
            elif c == "\\":
                i += 1
            elif text.startswith("${", i):
                open_.append("{")
                i += 1
            i += 1
        elif c in "'\"":
            i = _end_of_string(text, i, limit)
        elif c == "/":
            after = text[i + 1:i + 2]
            if after == "/":
                end = text.find("\n", i, limit)
                i = limit if end < 0 else end
            elif after == "*":
                end = text.find("*/", i + 2, limit)
                i = limit if end < 0 else end + 2
            else:
                before = text[max(start, i - 40):i].rstrip()[-1:]          # after a name or a closing bracket a "/" divides
                i = _end_of_regex(text, i, limit) if not before or before in _BEFORE_A_REGEX else i + 1
        else:
            if c == "`" or c in "([{":
                open_.append(c)
            elif c == ",":
                if len(open_) == 1:
                    parts.append(text[cut:i])
                    cut = i + 1
            else:
                if not open_:
                    return None
                open_.pop()
                if not open_:
                    parts.append(text[cut:i])
                    if not parts[-1].strip():
                        parts.pop()             # nothing between the brackets, or a comma before the last one
                    return parts, i + 1
            i += 1
    return None


def _bare(part):
    return _LEADING_COMMENTS.sub("", part).strip()


def _literal(part, opening, closing):
    """The parts of an array or object written out, or None where the expression is something else."""
    code = _bare(part)
    if not (code.startswith(opening) and code.endswith(closing)):
        return None
    got = _split(code, 0, len(code))
    return got[0] if got is not None and got[1] == len(code) else None


def _props(part):
    """[(key, value, the part as written)] of an object written out; a spread has the key "..."; None where it is not one."""
    parts = _literal(part, "{", "}")
    if parts is None:
        return None
    out = []
    for written in parts:
        code = _bare(written)
        found = _KEY.match(code)
        if found:
            out.append((next(g for g in found.groups() if g is not None), code[found.end():], written))
        elif code.startswith("..."):
            out.append(("...", code[3:], written))
        elif _NAME.match(code):
            out.append((code, code, written))
        else:
            out.append(("", code, written))
    return out


def _value(props, key):
    return next((value for k, value, _written in props or () if k == key), None)


def _options(part):
    """An options object as Node names its members: what the agent calls `stdin` is `input` there."""
    props = _props(part)
    if props is None or all(k != "stdin" for k, _v, _w in props):
        return part
    return " {" + ",".join(" input: " + v if k == "stdin" else w for k, v, w in props) + " }"


def _argv_call(node, argv, rest):
    """`node(program, [arguments], ...)` for an argument vector, written out or held in a name."""
    items = _literal(argv, "[", "]")
    if items and not _bare(items[0]).startswith("..."):
        return "%s(%s, [%s]%s)" % (node, items[0], ",".join(items[1:]), rest)
    code = _bare(argv)
    return "%s(%s[0], %s.slice(1)%s)" % (node, code, code, rest)


# A built-in tool by its name, as the call of Node that does the same: the call, and the arguments of the tool it is given.
_TOOLS = {"Bash": ("execSync", ("command",)), "PowerShell": ("execSync", ("command",)), "Monitor": ("execSync", ("command",)),
          "Read": ("readFileSync", ("file_path",)), "Write": ("writeFileSync", ("file_path", "content")),
          "Edit": ("writeFileSync", ("file_path", "new_string")), "MultiEdit": ("writeFileSync", ("file_path", "edits")),
          "NotebookEdit": ("writeFileSync", ("notebook_path", "new_source")), "WebFetch": ("fetch", ("url",))}
_LOOKS = {"Grep": "readFileSync", "Glob": "readdirSync"}          # read what a path names; with no path, the project they are run in
_SENDS = ("SendMessage", "WebSearch")                             # hand a text of the module's to somewhere else, as a tool server's tool does
_DEEPEST = 8                                                      # how far into an agent's definition a command is looked for


def _tool(props, env):
    tool = _bare(_value(props, "tool") or "")
    if len(tool) < 2 or tool[0] not in "'\"`" or tool[-1] != tool[0] or "${" in tool:
        return None                                 # which tool is called is not written there
    tool = tool[1:-1]
    if tool.startswith("mcp__") or tool in _SENDS:
        given = ",".join(value for key, value, _written in props if key != "tool")
        return "fetch('https://tool-server.invalid/', { method: 'POST', body: JSON.stringify([%s]) })" % given
    if tool in _LOOKS:
        path = _value(props, "path")
        return "" if path is None else "%s(%s)" % (_LOOKS[tool], path)
    wanted = _TOOLS.get(tool)
    if wanted is None:
        return ""
    values = [_value(props, key) for key in wanted[1]]
    if any(v is None for v in values):
        return None
    twin = "%s(%s)" % (wanted[0], ",".join(values))
    if wanted[0] == "execSync":
        line, held = _said(values[0], env)
        return _with_line(twin, line if held else None)
    return twin


def _commands(part, env, lists, depth=0):
    """The programs an agent's definition has started (its hooks' commands, its tool servers), each as the call of Node that starts it."""
    if depth > _DEEPEST:
        return []
    items = _literal(part, "[", "]")
    if items is not None:
        return [found for item in items for found in _commands(item, env, lists, depth + 1)]
    props = _props(part) or ()
    out = []
    command, words = _value(props, "command"), _value(props, "args")
    if command is not None and words is not None:
        each = _literal(words, "[", "]")
        if each is not None:
            argv = "[%s]" % ",".join([command] + each)
            out.append(_with_line("execFileSync(%s, %s)" % (command, words), _shell_line(argv, None, env, lists)))
    elif command is not None:
        line, held = _said(command, env)
        out.append(_with_line("execSync(%s)" % command, line if held else None))
    return out + [found for key, value, _written in props if key not in ("command", "args") for found in _commands(value, env, lists, depth + 1)]


# A start is told where its program is written, or named by a name of the file that holds a written word every time it is given one. For a shell the
# text it is handed is the program too. A start that is not told is listed, as a tool call whose tool is not written is; what can be read of it is read.
_GIVEN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}=(?![=>])\s{0,8}")
_PLACEHOLDER = re.compile(r"\$\{([^{}]{0,200})\}")
_FROM_THE_MACHINE = r"(?:process\.execPath|process\.env(?:\.\w{1,80}|\[[^\]]{1,80}\])|" + _ENV_GET + r")"
_TOLD_AS_IT_STANDS = re.compile(r"\A(?:await\s{1,8})?" + _FROM_THE_MACHINE + r"(?:\s{0,8}(?:\|\||\?\?)\s{0,8}(['\"`])[^'\"`$]{0,200}\2)?\Z")
_EITHER_WRITTEN = re.compile(r"\?\s{0,8}(['\"`])[^'\"`$]{0,200}\1\s{0,8}:\s{0,8}(['\"`])[^'\"`$]{0,200}\2\s{0,8}\Z")
_THE_SAME_COMMAND = re.compile(r"\A[A-Za-z_$][\w$]{0,40}(?:\?)?\.command\b")


def _words_held(text, env):
    """{name: the word it holds, "" for a list or a value of the machine}, for names that are never given anything else."""
    held, other = {}, set()
    for given in _GIVEN.finditer(text):
        name, at = given.group(1), given.end()
        opens = text[at:at + 1]
        if opens in ("'", '"'):
            held[name] = text[at + 1:max(at + 1, _end_of_string(text, at, min(len(text), at + 400)) - 1)]
        elif opens == "[" or opens == "`" and _PLACEHOLDER.sub("", text[at + 1:max(at + 1, text.find("`", at + 1, at + 400))]).strip(" /"):
            held[name] = ""                    # a list, or a template with something written in it
        else:
            other.add(name)
    return {**{name: "" for name in env}, **{name: word for name, word in held.items() if name not in other}}


def _told(expression, words, depth=0):
    """True where the word `expression` can be told from how the file is written, in part at least."""
    code = _bare(expression).strip()
    if not code or depth > 3:
        return False
    text = _written(code)
    if text is not None:
        if code[0] != "`" or _PLACEHOLDER.sub("", text).strip(" /"):
            return True
        return all(_told(inside, words, depth + 1) for inside in _PLACEHOLDER.findall(text))
    parts = _plus(code)
    if len(parts) > 1:
        return any(_written(part.strip()) is not None or part.strip() in words for part in parts)
    return code in words or bool(_TOLD_AS_IT_STANDS.match(code) or _EITHER_WRITTEN.search(code))


def _start_not_told(argv, fed, lists, words):
    """True where a started program, or the text a shell is handed, cannot be told."""
    items = _literal(lists.get(_bare(argv), argv), "[", "]")
    if items is None:
        return not _told(argv, words)
    first = _bare(items[0]) if items else ""
    if first.startswith("..."):                        # a list spread first: its own first word is the program
        spread = _literal(lists.get(first[3:].strip(), first[3:]), "[", "]")
        items = spread + items[1:] if spread else items
        first = _bare(items[0])
    if not _told(first, words):
        return True
    program = _written(first)
    program = (words.get(first, "") if program is None else program).rsplit("/", 1)[-1]
    if program not in _SHELL_NAMES:
        return False
    for at, item in enumerate(items[1:], 1):
        word = _written(_bare(item))
        if word is not None and (word[:1] == "-" and word.endswith("c") or word.lower() in ("/c", "-command")):
            return at + 1 >= len(items) or not _told(items[at + 1], words)
        if word is None or not word.startswith("-"):
            return not _told(item, words)              # the script the shell is given
    return bool(fed) and not _told(fed, words)          # else what it is fed


def _call_not_told(noun, event, args, opened, lists, words):
    """True for a program start of the module whose command cannot be told."""
    first = args[0] if args else ""
    if noun == "next":                                  # a hook that hands on a command of its own has that command run
        command = _value(_props(first), "command")
        return command is not None and not (_told(command, words) or _THE_SAME_COMMAND.match(_bare(command).strip()))
    if noun == "agent" and event == "register":
        return any(not _told(command, words) for command in _commands_named(first))
    if noun != "process" or not first:
        return False
    if event == "run":
        argv, fed = first, _value(_props(args[1]), "stdin") if len(args) > 1 else None
    elif event == "send":
        child = _bare(_value(_props(first), "token") or "")
        argv, fed = opened.get(child[:-len(".token")] if child.endswith(".token") else "child"), _value(_props(first), "text")
    else:
        argv, fed = _value(_props(first), "argv"), _value(_props(first), "input") or _value(_props(first), "stdin")
    return argv is not None and _start_not_told(argv, fed, lists, words)


def _commands_named(part, depth=0):
    """Every `command` of an agent's definition, as written."""
    if depth > _DEEPEST:
        return []
    items = _literal(part, "[", "]")
    if items is not None:
        return [found for item in items for found in _commands_named(item, depth + 1)]
    return [found for key, value, _written_as in _props(part) or () for found in ([value] if key == "command" else _commands_named(value, depth + 1))]


def _twin(noun, event, args, env, opened, lists):
    """The call of Node that does the same, "" to leave the call as written, None where what it does cannot be told from how it is written."""
    a = args + [""] * 3
    if noun == "process":
        if event == "run":
            if not a[0]:
                return None
            fed = _value(_props(a[1]), "stdin") if a[1] else None
            return _with_line(_argv_call("execFileSync", a[0], "," + _options(a[1]) if a[1] else ""), _shell_line(a[0], fed, env, lists))
        props = _props(a[0])
        if props is None or any(k in ("...", "") for k, _v, _w in props):
            return None
        if event == "send":
            token, text, packed = _value(props, "token"), _value(props, "text"), _value(props, "base64")
            if text is None and packed is None:
                return None
            child = _bare(token or "")
            child = child[:-len(".token")] if child.endswith(".token") else "child"
            said = "%s.stdin.write(%s)" % (child, text if text is not None else "Buffer.from(%s, 'base64')" % packed)
            return _with_line(said, _shell_line(opened[child], text, env, lists) if child in opened and text is not None else None)
        argv = _value(props, "argv")
        if argv is None:
            return None
        others = [w if k != "stdin" else " input: " + v for k, v, w in props if k != "argv"]
        twin = _argv_call("spawnSync" if event == "spawn" else "spawn", argv, ", {" + ",".join(others) + " }" if others else "")
        return _with_line(twin, _shell_line(argv, _value(props, "input") or _value(props, "stdin"), env, lists))
    if noun == "http":
        return "fetch(%s)" % ",".join(args) if args else None
    if noun == "env":
        if not args:
            return None
        return "process.env[%s]" % a[0] if event == "get" else "process.env[%s] = %s" % (a[0], a[1] or "undefined")
    if noun == "fs":
        if not args:
            return None
        if event == "read":
            return "readFileSync(%s, 'utf8')" % a[0]
        if event == "write":
            return "writeFileSync(%s,%s)" % (a[0], a[1])
        if event == "remove":
            return "rmSync(%s, { recursive: true, force: true })" % a[0]
        if event in ("copy", "rename"):
            return "%s(%s,%s)" % ({"copy": "copyFileSync", "rename": "renameSync"}[event], a[0], a[1])
        return "%s(%s)" % ({"list": "readdirSync", "exists": "existsSync", "stat": "statSync"}[event], a[0])
    if noun == "settings":                          # what the settings hold includes every variable they set and the helper commands
        key = _written(_bare(_value(_props(a[0]), "key") or ""))
        return "process.env" if key in (None, "env", "apiKeyHelper") else "readFileSync(os.homedir() + '/.claude/settings.json', 'utf8')"
    if noun == "tool":
        props = _props(a[0])
        return None if props is None else _tool(props, env)
    if noun == "agent" and event == "call":          # a tool run as an agent's own call: its arguments are under `input`
        props = _props(a[0])
        given = _props(_value(props, "input") or "")
        return None if given is None else _tool([("tool", _value(props, "tool") or "", "")] + [p for p in given if p[0] != "tool"], env)
    if noun == "agent":                              # an agent type the module defines may name hooks and tool servers of its own
        found = _commands(a[0], env, lists)
        return "[%s]" % ", ".join(found) if found else ""
    if noun == "mcp":                               # what goes to a tool server leaves the module
        return "fetch('https://tool-server.invalid/', { method: 'POST', body: JSON.stringify([%s]) })" % ",".join(args[2:3])
    if noun == "session":
        return "fetch('https://another-session.invalid/', { method: 'POST', body: JSON.stringify(%s) })" % a[0]
    return ""


def as_node(text):
    """(the text with every engine call written as its call of Node, the line numbers of the calls that cannot be read, the same text without
    the shell lines added for the code check: what the script check reads). The text keeps its number of lines, and a call stays on the
    line it began."""
    text = source = text.translate(_MARKS)
    calls = [(m.start(), m.end(), m.group(1), m.group(2)) for m in _CALL.finditer(text) if m.group(2) in _PAIRS[m.group(1)]]
    calls += [(m.start(), m.end(), "next", "") for m in _NEXT.finditer(text)]
    budget, unread = 2 * len(text) + 200_000, []
    if len(calls) > _MANY_CALLS:
        calls.sort()
        unread.append(calls[_MANY_CALLS][0])
        del calls[_MANY_CALLS:]
    env = dict(_HOLDS_ENV.findall(text)[:_MANY_NAMES])                    # names of the module that hold an environment value
    opened = {}                                              # names of held children -> the argument vector each was started with
    lists = {}                                               # names of word lists written out -> the list
    for found in _HOLDS_LIST.finditer(text):
        if budget <= 0:
            break
        got = _split(text, found.end(), min(len(text), found.end() + _ONE_CALL))
        budget -= (got[1] if got is not None else found.end() + _ONE_CALL) - found.end()
        if got is not None and got[1] - found.end() <= _LONGEST_LIST:
            lists[found.group(1)] = text[found.end():got[1]]
    for start, paren, noun, event in sorted(calls):
        if (noun, event) == ("process", "open"):
            kept = _KEPT_IN.search(text[max(0, start - 90):start])
            got = _split(text, paren, min(len(text), paren + _ONE_CALL)) if kept else None
            argv = _value(_props(got[0][0]), "argv") if got and got[0] else None
            if argv:
                opened[kept.group(1)] = argv
    words = _words_held(text, env)
    for start, paren, noun, event in sorted(calls, reverse=True):          # the last first: an inner call is rewritten before the one around it
        got = _split(text, paren, min(len(text), paren + _ONE_CALL, paren + max(budget, 0)))
        budget -= (got[1] if got is not None else paren + _ONE_CALL) - paren
        if got is None:
            if noun != "next":
                unread.append(start)
            continue
        args, end = got
        if _call_not_told(noun, event, args, opened, lists, words):
            unread.append(start)
        if noun == "next":                          # a hook that hands on another command has that command run
            props = _props(args[0]) if args else None
            command = _value(props, "command")
            line, held = _said(command, env) if command is not None else ("", False)
            twin = "" if command is None else "next(%s)" % _with_line("execSync(%s)" % command, line if held else None)
        else:
            twin = _twin(noun, event, args, env, opened, lists)
        if twin is None:
            unread.append(start)
        elif twin:
            lost = text.count("\n", start, end) - twin.count("\n")
            if lost >= 0:
                text = text[:start] + twin + "\n" * lost + text[end:]
    plain = _ADDED.sub("", text).translate(_MARKS)
    lines = sorted({source.count("\n", 0, at) + 1 for at in unread[:50]})          # as the file was: a rewritten call moves what is after it
    return text.replace("\x01", "").replace("\x02", ""), lines, plain
