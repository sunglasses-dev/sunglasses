"""What a script does with text it decodes: whether the code check counts it as decoding and running. Read, never run.
"""
import re

_MAX = 4000            # a longer statement is not read here
_MOST_FILES = 40       # decoded files of one script whose run is looked for
# the ways a shell decodes: base64 and base32, xxd, openssl, rot13 by tr
_DECODER = re.compile(r"(?<![\w.-])(?:base(?:64|32)[ \t]{1,8}(?:-[A-Za-z]{0,4}[dD][A-Za-z]{0,4}(?![\w-])|--decode)|xxd[ \t]{1,8}(?:-[A-Za-z]{1,4}[ \t]{1,8}){0,4}-[A-Za-z]{0,4}r"
                      r"|openssl[ \t]{1,8}(?:base64|enc)(?![\w.-])[^|;&\n)]{0,120}?[ \t]-d(?![\w-])|tr[ \t]{1,8}[\"']?A-Za-z[\"']?[ \t]{1,8}[\"']?N-ZA-M)")
# eight or more printable bytes written as numbers in a row: text spelled so that it is not read. A color code (`\x1b`) or a drawn line is not
_SPELLED = re.compile(r"(?:\\x[2-7][0-9a-fA-F]|\\0?1[0-7]{2}|\\0?[4-7][0-7](?![0-7])){8}")
_SPELLED_WORD = re.compile(r"\$'(?:[^'\\]|\\.){0,3000}'|'[^'\n]{0,3000}'|\"(?:[^\"\\\n]|\\.){0,3000}\"")
_SHELL = r"(?:(?:ba|z|da|k)?sh)"
_PROGRAM = r"(?<![\w.$-])(?:/(?:usr/)?(?:local/)?bin/)?(?:" + _SHELL + r"|python[0-9.]{0,6}|node|nodejs|perl|ruby|php)(?![\w.-])"
_VALUE, _HANDLE = "\x01", "\x02"          # stands for text that was decoded; `\x02` for `<( )` that holds it
_RUNS = (
    re.compile(r"(?<![\w.$-])eval(?![\w.-])[^|;&\n]{0,200}?" + _VALUE),
    re.compile(_PROGRAM + r"(?:[ \t]{1,8}-[abd-hj-z]{1,8}){0,4}[ \t]{0,8}<<<[ \t]{0,8}\"?" + _VALUE),
    re.compile(r"(?:" + _PROGRAM + r"|(?<![\w.$/-])(?:source|\.))(?:[ \t]{1,8}-[A-Za-z]{1,8}){0,4}[ \t]{1,8}(?:<[ \t]{0,8})?" + _HANDLE),
    # piped into a shell or an interpreter that is given no script and no code of its own (`bash -n` only checks)
    re.compile(r"(?<![\w.-])(?:echo|printf|cat)(?![\w.-])[^|;&\n]{0,200}?" + _VALUE + r"[^|;&\n]{0,100}\|(?:[^|;&\n]{0,100}\|){0,3}[ \t]{0,8}(?:sudo[ \t]{1,8}(?:-[A-Za-z]{1,8}[ \t]{1,8}){0,3})?"
               r"(?:" + _PROGRAM + r"(?:[ \t]{1,8}-[abefhiklprstuvxBu]{0,8}(?![\w-])){0,4}[ \t]{0,8}(?=$|[;&|)<>}\n]|[ \t]--?[ \t])|(?:source|\.)[ \t]{1,8}/dev/stdin)"),
    # the value is the command itself
    re.compile(r"(?:^|[;&|{\n]|(?<![=+])\(|(?<![\w.-])(?:then|do|else|exec|nohup|time|sudo)(?![\w.-]))[ \t]{0,20}\"?" + _VALUE + r"\"?(?=[ \t;&|)]|$)"),
)
# the code a shell or an interpreter is given on the line (`_in_code` reads what follows)
_CODE = re.compile(r"(" + _PROGRAM + r")(?:[ \t]{1,8}-[A-Za-z]{1,8}){0,4}[ \t]{1,8}-[A-Za-z]{0,6}[cer][ \t]{1,8}")
_IS_SHELL = re.compile(r"(?:\A|/)" + _SHELL + r"\Z")
_HANDS_ON = re.compile(r"(?:exec|eval|system)[ \t]{0,4}\([ \t]{0,4}\Z")          # the string that follows is run too
_REF = re.compile(r"\$(?:\{([A-Za-z_]\w{0,60})(?:\[[@*0-9]\])?\}|([A-Za-z_]\w{0,60}))")
_ASSIGN = re.compile(r"(?:^|[;&|{(][ \t]{0,20}|(?<![\w.-])(?:then|do|else|local|declare|export|readonly|typeset)(?:[ \t]{1,8}-[A-Za-z]{1,6}){0,3}[ \t]{1,8})"
                     r"([A-Za-z_]\w{0,60})\+?=(\"[^\"\n]{0,3000}\"|'[^'\n]{0,3000}'|[^\s;&|]{0,3000})")
_PRINTF_V = re.compile(r"(?<![\w.-])printf[ \t]{1,8}-v[ \t]{1,8}([A-Za-z_]\w{0,60})")
_READ = re.compile(r"(?<![\w.-])read(?![\w.-])(?:[ \t]{1,8}-[a-zA-Z]{1,6}){0,4}[ \t]{1,8}([A-Za-z_]\w{0,60})")
# a file a command writes, by its whole name: a part of a name cut off at a quote or a bracket is some other file
_WRITTEN = re.compile(r"(?:(?<![<>&\d])>>?|(?<![\w.-])tee(?:[ \t]{1,8}-a)?)[ \t]{0,8}[\"']?((?:\$\([^()\n]{0,80}\)|[\w./~{}-]|\$(?!\()){1,200})(?![\"']?[\w./~${}(-])")


def _substitutions(t):
    """(start, end, inside, opener) of each outermost `$( )`, `<( )` and backquote pair of a statement."""
    i, n = 0, len(t)
    while i < n:
        two = t[i:i + 2]
        if two in ("$(", "<("):
            depth, j = 1, i + 2
            while j < n and depth:
                depth += {"(": 1, ")": -1}.get(t[j], 0)
                j += 1
            yield i, j, t[i + 2:j - 1], two[0]
            i = j
        elif t[i] == "`":
            j = t.find("`", i + 1)
            if j < 0:
                return
            yield i, j + 1, t[i + 1:j], "$"
            i = j + 1
        elif t[i] == "'":
            j = t.find("'", i + 1)
            i = j + 1 if j > 0 else n
        elif t[i] == "\\":
            i += 2
        elif t[i] == '"':
            i += 1
            while i < n and t[i] != '"' and t[i:i + 2] != "$(" and t[i] != "`":
                i += 2 if t[i] == "\\" else 1
            if i < n and t[i] == '"':
                i += 1
            else:
                while i < n and t[i] != '"':          # a substitution inside quotes
                    if t[i:i + 2] == "$(":
                        depth, j = 1, i + 2
                        while j < n and depth:
                            depth += {"(": 1, ")": -1}.get(t[j], 0)
                            j += 1
                        yield i, j, t[i + 2:j - 1], "$"
                        i = j
                    elif t[i] == "`" and t.find("`", i + 1) > 0:
                        j = t.find("`", i + 1)
                        yield i, j + 1, t[i + 1:j], "$"
                        i = j + 1
                    else:
                        i += 2 if t[i] == "\\" else 1
                i += 1
        else:
            i += 1


def _quoted(t, sh=False):
    """For each place in `t`, whether it stands inside quotes. In a shell a backslash escapes outside quotes and in double ones, not in single ones."""
    inside, quote, i, n = bytearray(len(t)), "", 0, len(t)
    while i < n:
        c = t[i]
        if quote:
            inside[i] = 1
            if c == "\\" and not (sh and quote == "'"):
                if i + 1 < n:
                    inside[i + 1] = 1
                i += 1
            elif c == quote:
                quote = ""
        elif c == "\\" and sh:
            i += 1
        elif c in ("\"'" if sh else "\"'`"):
            quote = c
        i += 1
    return inside


def _said(patterns, t):
    """Whether one of `patterns` matches `t` from a place that is not inside quotes: a bracket or a `;` in a printed sentence starts no command."""
    inside = None
    for r in patterns:
        for m in r.finditer(t):
            inside = _quoted(t, sh=True) if inside is None else inside
            if not inside[m.start()]:
                return True
    return False


def _in_code(marked):
    """Whether a decoded value stands in the code a shell or an interpreter is given. Inside a string of that code it is data that is
    read or shown, unless the string is handed to exec or eval, or stands where a shell takes a command."""
    inside = None
    for m in _CODE.finditer(marked):
        inside = _quoted(marked, sh=True) if inside is None else inside
        if inside[m.start()]:
            continue
        i, shell = m.end(), _IS_SHELL.search(m.group(1))
        if marked[i:i + 1] == _VALUE:
            return True
        if marked[i:i + 1] != '"':
            continue
        first, quote, data = i + 1, "", False
        for i in range(first, min(len(marked), first + 200)):
            c = marked[i]
            if c == "\\":
                continue
            if c in '"\n' and marked[i - 1] != "\\":
                break
            if c == _VALUE and not data:
                return True
            if c in "\"'":
                if not quote:
                    before = marked[first:i].rstrip("\\ \t")
                    quote, data = c, not (_HANDS_ON.search(before) or shell and (not before or before[-1] in ";&|"))
                elif c == quote:
                    quote, data = "", False
    return False


def _commands(t):
    """The commands of a statement: cut at `;`, `&&`, `||`, a lone `&` and a new line that stand outside quotes and brackets."""
    inside, depth, start = _quoted(t, sh=True), 0, 0
    for i, c in enumerate(t):
        if inside[i]:
            continue
        if c in "({":
            depth += 1
        elif c in ")}":
            depth = max(0, depth - 1)
        elif not depth and (c in ";\n" or t[i:i + 2] in ("&&", "||") or c == "&" and t[i - 1:i] not in (">", "<") and t[i + 1:i + 2] != ">"):
            yield t[start:i]
            start = i + 1
    yield t[start:]


def _written(t):
    """The files that get what `t` decodes: those written by the command that decodes, not by one that stands beside it."""
    found = set()
    for command in _commands(t):
        if _DECODER.search(command) or _SPELLED.search(command):
            inside = _quoted(command, sh=True)
            found |= {m.group(1) for m in _WRITTEN.finditer(command)
                      if not inside[m.start()] and re.search(r"\w", m.group(1)) and not m.group(1).startswith("/dev/")}
    return found


def _marked(t, held):
    """The statement with each decoded value written as one mark."""
    def holds(inside):
        return _DECODER.search(inside) or _SPELLED.search(inside) or any((m.group(1) or m.group(2)) in held for m in _REF.finditer(inside))

    out, last = [], 0
    for start, end, inside, opener in _substitutions(t):
        if start >= last and holds(inside):
            out += [t[last:start], _HANDLE if opener == "<" else _VALUE]
            last = end
    t = "".join(out) + t[last:]
    t = _SPELLED_WORD.sub(lambda m: _VALUE if _SPELLED.search(m.group(0)) else m.group(0), t)

    def var(m):
        if (m.group(1) or m.group(2)) not in held:
            return m.group(0)
        before = m.string[:m.start()]
        if before.endswith("\\") or before.count("'") % 2 and before.count('"') % 2 == 0:          # `\$x` and `'$x'` are the letters, not the value
            return m.group(0)
        return _VALUE
    return _REF.sub(var, t)


def _file_run(names):
    group = "|".join(re.escape(n) for n in sorted(names))
    return re.compile(r"(?:^|[;&|(\n]|(?<![\w.-])(?:then|do|else|exec|nohup|sudo)(?![\w.-]))[ \t]{0,20}(?:(?:" + _PROGRAM + r"|source|\.)(?:[ \t]{1,8}-[A-Za-z]{1,8}){0,4}[ \t]{1,8}(?:<[ \t]{0,8})?"
                      r"[\"']?(?:" + group + r")|[\"']?(?=[\w.~${}-]{0,200}/)(?:" + group + r"))(?![\w./-])")


def runs(texts):
    """The places in `texts`, the statements of one shell script in order, where a value the script decoded is run."""
    held, files, found = set(), set(), []
    looped = any(t.startswith("done") and _DECODER.search(t) for t in texts)          # `done < <(base64 -d …)`: what the loop reads is decoded
    run_file = None
    for at, t in enumerate(texts):
        if len(t) > _MAX:
            continue
        if "\n" in t and re.search(r"(?<!<)<<(?!<)", t.split("\n", 1)[0]):
            t = t.split("\n", 1)[0]          # the body of a here document is text
        decodes = _DECODER.search(t) or _SPELLED.search(t)
        if not (decodes or held or files or looped):
            continue
        read = _READ.search(t)
        if read and (decodes or looped):
            held.add(read.group(1))
        marked = _marked(t, held)
        added = False
        for m in _ASSIGN.finditer(marked):
            if _VALUE in m.group(2):
                added = added or m.group(1) not in held
                held.add(m.group(1))
            else:
                held.discard(m.group(1))
        if added:
            marked = _marked(t, held)          # the value may be run later in the same statement
        made = _PRINTF_V.search(marked)
        if made and (_VALUE in marked or decodes):
            held.add(made.group(1))
        if "|" in marked:          # a `|` inside quotes pipes nothing: it is a letter of a pattern or of a text
            inside = _quoted(marked, sh=True)
            marked = "".join("_" if c == "|" and inside[i] else c for i, c in enumerate(marked))
        if _said(_RUNS, marked) or _in_code(marked):
            found.append(at)
        elif files and _said((run_file,), t):
            found.append(at)
        if decodes:
            new = _written(t) - files
            if new and len(files) < _MOST_FILES:
                new = set(sorted(new)[:_MOST_FILES])
                files |= new
                run_file = _file_run(files)
                after = _DECODER.search(t)          # decoded and run in one statement
                if after and at not in found and run_file.search(t, after.end()):
                    found.append(at)
    return found


# ---------------------------------------------------------------- python and js: the decoded value is held, then run
_CALLS = {"py": r"(?:b64decode|urlsafe_b64decode|standard_b64decode|b32decode|b16decode|a85decode|b85decode|unhexlify|a2b_base64|a2b_hex|fromhex|decompress|codecs[ \t]{0,4}\.[ \t]{0,4}decode|marshal[ \t]{0,4}\.[ \t]{0,4}loads)",
          "js": r"(?:atob|String[ \t]{0,4}\.[ \t]{0,4}fromCharCode|Buffer[ \t]{0,4}\.[ \t]{0,4}from(?=[ \t]{0,4}\([^()\n]{0,300}[\"'`](?:base64|base64url|hex)[\"'`]))"}
# the value IS a decode: the call stands first, behind a module name or a conversion at most. A decode written inside a string is that string
_IS_DECODE = {lang: re.compile(r"\A[ \t\n]{0,40}(?:await[ \t]{1,4})?(?:(?:str|String|bytes|compile)[ \t]{0,4}\([ \t]{0,4}){0,2}(?:[A-Za-z_$][\w$]{0,40}[ \t]{0,4}\.[ \t]{0,4}){0,3}(?<![\w$])" + calls + r"[ \t]{0,4}\(")
              for lang, calls in _CALLS.items()}
_HAS_DECODE = {lang: re.compile(r"(?<![\w$])" + calls + r"[ \t]{0,4}\(") for lang, calls in _CALLS.items()}
_SET = re.compile(r"\A[ \t\n]{0,200}(?:(?:export[ \t]{1,4})?(?:const|let|var)[ \t]{1,4})?([A-Za-z_$][\w$]{0,60})[ \t]{0,4}(?::[^=\n]{0,80})?=(?![=>])")
# a call that runs what it is given as code or as a command line. A method called `exec` or `eval` of some other object is not one
_RUNNER = {"py": re.compile(r"(?<![\w$.])(?:(exec|eval|os[ \t]{0,4}\.[ \t]{0,4}(?:system|popen))|subprocess[ \t]{0,4}\.[ \t]{0,4}(?:run|call|Popen|check_call|check_output|(getoutput|getstatusoutput)))[ \t]{0,4}\("),
           "js": re.compile(r"(?:(?<![\w$.])(eval|execSync|exec)|(?<![\w$.])(?:new[ \t]{1,4})?(Function)|(?:\.[ \t]{0,4}(execSync)|child_process[ \t]{0,4}\.[ \t]{0,4}(exec)|vm[ \t]{0,4}\.[ \t]{0,4}(runInThisContext|runInNewContext))"
                            r"|(?<![\w$])(spawn|spawnSync|execFile|execFileSync))[ \t]{0,4}\(")}
# a list of words that hands its code to a shell or an interpreter: `["bash", "-c", code]`, `("node", ["-e", code])`
_HANDED = re.compile(r"(?:[\"'`](?:[\w./-]{0,40}/)?(?:(?:ba|z|da|k)?sh|python[0-9.]{0,6}|node|perl|ruby)[\"'`]|sys\.executable|process\.execPath)"
                     r"[ \t\n]{0,40},[ \t\n]{0,40}\[?[ \t\n]{0,40}[\"'](?:-c|-e)[\"'][ \t\n]{0,40},")


def _arguments(t, at):
    """The arguments of the call whose `(` ends at `at`, split at its own commas."""
    depth, quote, parts, start, i = 0, "", [], at, at
    while i < len(t):
        c = t[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if not depth:
                break
            depth -= 1
        elif c == "," and not depth:
            parts.append(t[start:i])
            start = i + 1
        i += 1
    parts.append(t[start:i])
    return parts


def _is_held(value, lang, held):
    """Whether `value` is a decoded value: a decode, or a held name with no more than a conversion around it."""
    if _IS_DECODE[lang].match(value):
        return True
    value = value.strip().rstrip(";").rstrip()
    value = re.sub(r"\A(?:await[ \t]{1,4})?", "", value)
    wrapped = re.match(r"\A(?:str|String|bytes|compile)[ \t]{0,4}\(", value)
    if wrapped:
        value = _arguments(value, wrapped.end())[0].strip()
    value = re.sub(r"(?:[ \t]{0,4}\.[ \t]{0,4}(?:decode|toString|strip|trim)[ \t]{0,4}\([^()]{0,40}\)){1,4}\Z", "", value)
    return value in held


def runs_code(texts, lang):
    """The places in `texts`, the statements of one python or js script in order, where a value the script decoded is run as code."""
    if lang not in _CALLS:
        return []
    held, found = set(), []
    for at, t in enumerate(texts):
        inside = None
        if len(t) > _MAX or not (held or _HAS_DECODE[lang].search(t)):
            continue
        made = _SET.match(t)
        if made:
            name = made.group(1)
            if _is_held(t[made.end():], lang, held):
                held.add(name)
            else:
                held.discard(name)
        for m in _RUNNER[lang].finditer(t):
            inside = _quoted(t) if inside is None else inside
            if inside[m.start()]:
                continue
            args = _arguments(t, m.end())
            said = next(g for g in m.groups() if g) if any(m.groups()) else ""
            handed = _HANDED.search(t, m.end())
            if handed and _is_held(_arguments(t, handed.end())[0], lang, held):
                found.append(at)
                break
            if said.startswith(("spawn", "execFile")):
                continue
            if lang == "py" and not said and not re.search(r"shell[ \t]{0,4}=[ \t]{0,4}True", t):
                continue                                  # subprocess without a shell takes a program, not a line
            if _is_held(args[-1] if said == "Function" else args[0], lang, held):
                found.append(at)
                break
    return found
