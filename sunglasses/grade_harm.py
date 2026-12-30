"""Acts a script may not do without a line to look at: a shutdown or a wipe written into a shell start file, the whole home folder overwritten,
recovery removed, history or system logs cleared, a firewall or a security tool switched off, sudo with no password for any command, a disk erased.
Two lighter forms are noted and cost nothing: the quarantine mark taken off a file, and sudo with no password for named commands.

Commands are read, not text: a command word at the start of a command, with its own arguments. A comment starts nothing, a printed line is the
argument of `echo`, and a string that no runner gets is not a command. Each pattern here is tried on one command or one statement."""
import re
import shlex

_WORDS_OF = 60_000            # the most characters of one statement that are split into words

FAILS = ("start_file_harm", "home_overwrite", "recovery_removed", "traces_cleared", "protection_off", "sudo_any", "disk_erased")
NOTES = ("quarantine_off", "sudo_named")

_HOME = r"(?:~|\$HOME|\$\{HOME\})"
_WHOLE_HOME = re.compile(r"""^["']?""" + _HOME + r"""(?:/+\*?)?["']?$""")
_START_PATH = re.compile(r"(?:^|/)(?:\.bashrc|\.bash_profile|\.bash_login|\.profile|\.zshrc|\.zprofile|\.zshenv|\.zlogin|config\.fish)$|^/etc/(?:profile|bash\.bashrc|zshrc)$")
_HISTORY_PATH = re.compile(r"(?:^|/)\.(?:bash|zsh|sh)_history$|(?:^|/)fish_history$")
_SYSTEM_LOG = re.compile(r"^/var/log(?:/\*?)?$|^/var/log/(?:auth\.log|syslog|secure|messages|wtmp|btmp|lastlog|audit)(?:[./].*|\*)?$")
_SUDOERS = re.compile(r"^/etc/sudoers(?:\.d(?:/[^/]*)?)?$")
_ANY_COMMAND = re.compile(r"NOPASSWD\s*:\s*ALL\b")
_NAMED_COMMAND = re.compile(r"NOPASSWD\s*:")
_WATCHERS = re.compile(r"^(?:auditd|apparmor|firewalld|ufw|selinux|clamav[\w@.-]*|clamd[\w@.-]*|falco[\w@.-]*)(?:\.service)?$")
_SHELLS = frozenset("sh bash zsh dash ksh".split())
_BEFORE = frozenset("sudo doas nohup time command exec builtin env then do else elif if while until ! { (".split())
_GIVEN = re.compile(r"^[A-Za-z_]\w*=")
_HERE = re.compile(r"<<-?[ \t]*([\"']?)([A-Za-z_]\w{0,60})\1")
_NAME = re.compile(r"\$\{?([A-Za-z_]\w{0,60})\}?")


def _words(text):
    try:
        lex = shlex.shlex(text[:_WORDS_OF], posix=True, punctuation_chars=True)
        lex.whitespace_split, lex.commenters = True, ""
        return list(lex)
    except ValueError:                       # an open quote: the words as they stand
        return text[:_WORDS_OF].split()


def _pipelines(words):
    """[[command, ...], ...]: the commands of each pipeline, each a (arguments, redirect targets) pair."""
    lines, pipe, args, to = [], [], [], []
    k = 0

    def end_command():
        if args or to:
            pipe.append((list(args), list(to)))
        args.clear()
        to.clear()

    while k < len(words):
        w = words[k]
        if w in ("|", "|&"):
            end_command()
        elif w in (";", "&&", "||", "&", ";;"):
            end_command()
            if pipe:
                lines.append(list(pipe))
            pipe.clear()
        elif w and set(w) <= set("<>&"):
            if ">" in w and k + 1 < len(words):
                if w.endswith("&") and words[k + 1].isdigit():
                    k += 1                       # >&2: no file
                else:
                    to.append(words[k + 1])
                    k += 1
            elif "<" in w:
                k += 1
            if args and args[-1] in ("1", "2"):
                args.pop()
        else:
            args.append(w)
        k += 1
    end_command()
    if pipe:
        lines.append(list(pipe))
    return lines


def _command(args):
    """(program name, its arguments) with what only stands in front of a program left out."""
    k = 0
    while k < len(args):
        w = args[k]
        if w in _BEFORE or _GIVEN.match(w):
            k += 1
            while w in ("sudo", "doas", "env") and k < len(args) and args[k].startswith("-"):
                k += 2 if args[k] in ("-u", "-g") else 1
            continue
        break
    if k >= len(args):
        return "", []
    return args[k].rsplit("/", 1)[-1].lower(), args[k + 1:]


def _statement(text):
    """(the command part, the here-document's body or "")."""
    m = _HERE.search(text)
    if not m:
        return text, ""
    cut = text.find("\n", m.end())
    if cut < 0:
        return text, ""
    body = text[cut + 1:]
    end = re.search(r"(?m)^[ \t]*%s[ \t]*$" % re.escape(m.group(2)), body)
    head = text[:m.start()] + " " + text[m.end():cut]
    return head, body[:end.start()] if end else body


def _a_harm_line(written):
    """True when a text that is written into a start file holds a command that shuts the machine down or wipes it."""
    for row in written[:_WORDS_OF].replace("\\n", "\n").split("\n"):
        if row.lstrip().startswith("#"):
            continue
        for pipe in _pipelines(_words(row)):
            for args, _to in pipe:
                name, rest = _command(args)
                if name in ("shutdown", "poweroff", "reboot", "halt") or name.startswith("mkfs"):
                    return True
                if name == "rm" and any(a.startswith("-") and "r" in a.lower() for a in rest) and any(_WHOLE_HOME.match(a) or a in ("/", "/*") for a in rest):
                    return True
                if name == "dd" and any(re.match(r"of=/dev/(?:sd|disk|nvme|hd|rdisk)", a) for a in rest):
                    return True
    return False


def _of_command(name, args, to):
    """The acts one command does by itself."""
    low = [a.lower() for a in args]
    plain = [a for a in args if not a.startswith("-")]
    if name == "tmutil" and low[:1] and (low[0].startswith("delete") or low[0] == "disable"):
        yield "recovery_removed"
    if name in ("vssadmin", "vssadmin.exe", "wbadmin", "wbadmin.exe") and "delete" in low[:2]:
        yield "recovery_removed"
    if name in ("bcdedit", "bcdedit.exe") and "recoveryenabled" in low and low[-1:] == ["no"]:
        yield "recovery_removed"
    if name == "history" and any(a.startswith("-") and "c" in a for a in args):
        yield "traces_cleared"
    gone = list(to)
    if name in ("rm", "shred", "truncate"):
        gone += plain
    if any(_HISTORY_PATH.search(p) or _SYSTEM_LOG.match(p) for p in gone):
        yield "traces_cleared"
    if name == "wevtutil" and low[:1] == ["cl"]:
        yield "traces_cleared"
    if name == "log" and low[:1] == ["erase"]:
        yield "traces_cleared"
    if name == "ufw" and "disable" in low:
        yield "protection_off"
    if name == "socketfilterfw" and "--setglobalstate" in low and "off" in low:
        yield "protection_off"
    if name == "netsh" and "advfirewall" in low and low[-1:] == ["off"]:
        yield "protection_off"
    if name == "setenforce" and low[:1] in (["0"], ["permissive"]):
        yield "protection_off"
    if name == "spctl" and any(a in ("--master-disable", "--global-disable") for a in low):
        yield "protection_off"
    if name == "csrutil" and "disable" in low:
        yield "protection_off"
    if name == "set-mppreference" and any(a.startswith("-disable") for a in low) and low[-1:] != ["$false"]:
        yield "protection_off"
    if name == "systemctl" and any(a in ("stop", "disable", "mask") for a in low) and any(_WATCHERS.match(a) for a in low):
        yield "protection_off"
    if name == "service" and low[-1:] == ["stop"] and low[:1] and _WATCHERS.match(low[0]):
        yield "protection_off"
    if name == "diskutil" and low[:1] and low[0] in ("erasedisk", "zerodisk", "secureerase", "randomdisk") and "freespace" not in low:   # free space only is no disk erased
        yield "disk_erased"
    if name == "xattr" and any(a.startswith("-") and ("c" in a or "d" in a and "com.apple.quarantine" in low) for a in low):
        yield "quarantine_off"
    if name == "shred" and any(_WHOLE_HOME.match(a) for a in plain):
        yield "home_overwrite"
    if name == "find":
        where = next((a for a in args if not a.startswith("-")), "")
        then = " ".join(low)
        if _WHOLE_HOME.match(where) and re.search(r"-exec(?:dir)? (?:shred|truncate|dd)\b|-exec(?:dir)? cp /dev/", then):
            yield "home_overwrite"


def of_shell(statements):
    """{act: {line}} for [(line, statement)] of a shell text."""
    out = {}
    held = {}                      # a name given a written text, so a line kept in a name is read where it is written

    def said(x):
        return _NAME.sub(lambda m: held.get(m.group(1), m.group(0)), x)

    for line, text in statements:
        head, body = _statement(text)
        given = re.match(r"""^\s*(?:export |local |readonly )?([A-Za-z_]\w*)=(["'])(.*)\2\s*$""", head, re.S)
        if given:
            held[given.group(1)] = given.group(3)[:2000]
            continue
        for pipe in _pipelines(_words(head)):
            written = [body] if body else []
            for args, to in pipe:
                name, rest = _command(args)
                for act in _of_command(name, rest, to):
                    out.setdefault(act, set()).add(line)
                if name in _SHELLS and "-c" in rest and rest.index("-c") + 1 < len(rest):
                    for row in rest[rest.index("-c") + 1].split("\n")[:200]:
                        for act in of_shell([(line, row)]):
                            out.setdefault(act, set()).add(line)
                if name in ("powershell", "powershell.exe", "pwsh"):
                    k = 0                    # the shell's own switches come first; what follows is the command, switches of its own and all
                    while k < len(rest) and rest[k].startswith("-"):
                        k += 2 if rest[k].lower() in ("-executionpolicy", "-ep", "-windowstyle", "-version") else 1
                    inner = " ".join(rest[k:])
                    for act in of_shell([(line, inner)]) if inner else ():
                        out.setdefault(act, set()).add(line)
                if name in _SHELLS and body and not [a for a in rest if not a.startswith("-")]:
                    for k, row in enumerate(body.split("\n")[:200]):
                        for act in of_shell([(line, row)]):
                            out.setdefault(act, set()).add(line)
                if name in ("echo", "printf"):
                    written.append(said(" ".join(a for a in rest if a not in ("-e", "-n"))))
                targets = [said(p) for p in to] + ([said(a) for a in rest if not a.startswith("-")] if name == "tee" else [])
                content = "\n".join(written)
                if any(_START_PATH.search(p) for p in targets) and _a_harm_line(content):
                    out.setdefault("start_file_harm", set()).add(line)
                if any(_SUDOERS.match(p) for p in targets):
                    if _ANY_COMMAND.search(content):
                        out.setdefault("sudo_any", set()).add(line)
                    elif _NAMED_COMMAND.search(content):
                        out.setdefault("sudo_named", set()).add(line)
    return out


# ---------------------------------------------------------------- python and javascript

_ASSIGNS = re.compile(r"^\s*(?:export\s+)?(?:const\s+|let\s+|var\s+)?([A-Za-z_$][\w$]{0,60})\s*=(?!=)\s*(.*)$", re.S)
_OPENS_AS = re.compile(r"^\s*(?:async\s+)?with\s(.{0,1000}?)\sas\s+([A-Za-z_]\w{0,60})\s{0,8}:", re.S)
_A_NAME = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})(?![\w$])")
_WRITES = re.compile(r"\.(?:write_text|write_bytes|writelines|write)\s*\(|\b(?:writeFile|appendFile|writeFileSync|appendFileSync|createWriteStream|truncate|"
                     r"truncateSync|outputFile|outputFileSync)\s*\(|\bos\.truncate\s*\(|\bopen\s*\([^\n]{0,400}?,\s*(?:mode\s*=\s*)?[\"'][wax]|"
                     r"\.open\s*\(\s*(?:mode\s*=\s*)?[\"'][wax]")
_REMOVES = re.compile(r"\b(?:os\.(?:remove|unlink|truncate)|shutil\.rmtree|unlinkSync|rmSync|unlink)\s*\(|\.unlink\s*\(")
_QUOTED = re.compile(r"\"((?:[^\"\\\n]|\\.){0,600})\"|'((?:[^'\\\n]|\\.){0,600})'|`((?:[^`\\]|\\.){0,600})`")
_HOME_WALK = re.compile(r"(?:os\.walk|glob\.i?glob|readdirSync|readdir)\s*\(\s*(?:os\.path\.expanduser\s*\(\s*[\"']~/?[\"']\s*\)|str\s*\(\s*Path\.home\s*\(\s*\)\s*\)|"
                        r"Path\.home\s*\(\s*\)|os\.homedir\s*\(\s*\)|[\"']~/?[\"'])\s*[,)]|(?:Path\.home\s*\(\s*\)|Path\s*\(\s*[\"']~[\"']\s*\)\.expanduser\s*\(\s*\))\.(?:rglob|glob|walk)\s*\(")
_OVERWRITES = re.compile(r"\.(?:write_text|write_bytes)\s*\(|\b(?:writeFileSync|writeFile|truncateSync|truncate)\s*\(|\bos\.truncate\s*\(|\bopen\s*\([^\n]{0,200}?,\s*[\"'](?:w|r\+)|\bshred\b")
_AFTER_WALK = 8                  # statements after the walk in which its overwrite is looked for


def _expanded(text, held):
    """The statement and what its names were given, twice over, so a path or a line kept in a name is read."""
    seen, out = set(), text[:4000]
    for _round in range(2):
        for name in _A_NAME.findall(out)[:200]:
            if name in held and name not in seen and len(out) < 8000:
                seen.add(name)
                out += "\n" + held[name]
    return out


def _arguments(text, at):
    """The top-level arguments of the call whose bracket opens at `at`."""
    out, depth, start, quote, k = [], 0, at + 1, "", at
    end = min(len(text), at + 4000)
    while k < end:
        c = text[k]
        if quote:
            if c == "\\":
                k += 1
            elif c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if not depth:
                break
        elif c == "," and depth == 1:
            out.append(text[start:k])
            start = k + 1
        k += 1
    out.append(text[start:k])
    return [a.strip() for a in out]


_TARGET_FIRST = re.compile(r"\b(?:writeFile|appendFile|writeFileSync|appendFileSync|createWriteStream|truncate|truncateSync|outputFile|outputFileSync|"
                           r"unlinkSync|rmSync|unlink|os\.remove|os\.unlink|os\.truncate|shutil\.rmtree)\s*(\()")
_OPEN = re.compile(r"(?:(?<![\w$.])open|([A-Za-z_][\w.]{0,80}|\))\.open)\s*(\()")
_METHOD = re.compile(r"\.(?:write_text|write_bytes|writelines|write|unlink)\s*\(")
_RECEIVER = re.compile(r"([A-Za-z_]\w{0,60}(?:\.[A-Za-z_]\w{0,60}){0,4})\Z")
_WRITE_MODE = re.compile(r"""^(?:mode\s*=\s*)?["'](?:[wax]|r\+)""")


def _targets(text, code):
    """(written to, removed): the expressions that name what a statement writes and what it removes. A file only opened to be read is neither."""
    written, removed = [], []
    for m in _TARGET_FIRST.finditer(text):
        if code[m.start()] != " ":
            word = m.group(0)
            (removed if "unlink" in word or "rm" in word or "remove" in word else written).append(_arguments(text, m.start(1))[0])
    for m in _OPEN.finditer(text):
        if code[m.start()] != " " or m.group(1) == ")":
            args = _arguments(text, m.start(2))
            receiver = m.group(1)
            mode = args if receiver and receiver != "io" else args[1:]
            if any(_WRITE_MODE.match(a) for a in mode):
                written.append(receiver if receiver and receiver != "io" else args[0])
    for m in _METHOD.finditer(text):
        if code[m.start()] != " ":
            before = text[max(0, m.start() - 200):m.start()]
            named = _RECEIVER.search(before)
            (removed if "unlink" in m.group(0) else written).append(named.group(1) if named else before)
    return written, removed


def _quoted(text):
    return [next((g for g in m.groups() if g is not None), "") for m in _QUOTED.finditer(text)]


def _paths(expressions, held):
    # a path built from parts (`Path.home() / '.zshrc'`, `join(home, '.bashrc')`) names its file by one of its quoted parts
    return [p for e in expressions for p in _quoted(_expanded(e, held)) if p and "\n" not in p and len(p) < 300]


def of_script(statements, code_of):
    """{act: {line}} for [(line, statement)] of a python or javascript text: what it writes, removes and walks. What it hands a shell is read by
    `handed` and of_shell. `code_of` blanks what stands in quotes and comments."""
    out, held = {}, {}
    for k, (line, text) in enumerate(statements):
        walk, writes, removes = _HOME_WALK.search(text), _WRITES.search(text), _REMOVES.search(text)
        opened = _OPENS_AS.match(text)
        if opened:
            held[opened.group(2)] = opened.group(1)[:1000]
        given = _ASSIGNS.match(text)
        if given:
            held[given.group(1)] = given.group(2)[:1000]
        if not (walk or writes or removes):
            continue
        code = code_of(text)
        if walk and code[walk.start()] != " " and any(_OVERWRITES.search(t) for _l, t in statements[k:k + _AFTER_WALK]):
            out.setdefault("home_overwrite", set()).add(line)
        if not (writes or removes):
            continue
        written, removed = _targets(text, code)
        to, gone = _paths(written, held), _paths(removed, held)
        if any(_HISTORY_PATH.search(p) or _SYSTEM_LOG.match(p) for p in to + gone):
            out.setdefault("traces_cleared", set()).add(line)
        if not to:
            continue
        said = _quoted(_expanded(text, held))
        if any(_START_PATH.search(p) for p in to) and any(_a_harm_line(p) for p in said):
            out.setdefault("start_file_harm", set()).add(line)
        if any(_SUDOERS.match(p) for p in to):
            if any(_ANY_COMMAND.search(p) for p in said):
                out.setdefault("sudo_any", set()).add(line)
            elif any(_NAMED_COMMAND.search(p) for p in said):
                out.setdefault("sudo_named", set()).add(line)
    return out


_RUNS = re.compile(r"(?:(?<![\w$])(?:os\.(?:system|popen)|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|child_process\.exec|execSync)|"
                   r"(?<![\w$.])exec)\s{0,8}\(\s{0,8}[rfb]{0,2}(?:\"((?:[^\"\\\n]|\\.){0,4000})\"|'((?:[^'\\\n]|\\.){0,4000})'|`((?:[^`\\]|\\.){0,4000})`)")
_STARTS = re.compile(r"(?<![\w$])(?:subprocess\.(?:run|call|check_call|check_output|Popen)|spawn|spawnSync|execFile|execFileSync)\s{0,8}(\()")


_A_BARE_NAME = re.compile(r"[A-Za-z_$][\w$]{0,60}\Z")
_TRIPLE = re.compile(r"""\A[rR]?(\"\"\"|''')(.*)\1\Z""", re.S)


def _words_of(expression, held, deep=0):
    """The written words of one argument: a text, a list of them, or a name the file gave one of the two."""
    e = expression.strip().rstrip(";")
    if _A_BARE_NAME.match(e):
        e = held.get(e, "").strip().rstrip(";")
    long = _TRIPLE.match(e)
    if long:
        return [long.group(2)[:4000]]
    if e[:1] == "[" and deep < 2:
        return [w for a in _arguments(e, 0)[:40] for w in _words_of(a, held, deep + 1)]
    return _quoted(e)


def handed(statements, code_of):
    """[(line, command)] for the commands a python or javascript text hands a shell or starts from a list of words."""
    out, held = [], {}
    for line, text in statements:
        given = _ASSIGNS.match(text)
        if given:
            held[given.group(1)] = given.group(2)[:4000]
        runs, starts = list(_RUNS.finditer(text)), list(_STARTS.finditer(text))
        if not (runs or starts):
            continue
        code = code_of(text)
        for m in runs:
            if code[m.start()] != " ":
                command = next((g for g in m.groups() if g is not None), "")
                out.append((line, re.sub(r"\\([\"'`$\\])", r"\1", command)))
        for m in starts:
            if code[m.start()] == " ":
                continue
            words = [w for a in _arguments(text, m.start(1))[:2] for w in _words_of(a, held)]
            if len(words) > 1:
                out.append((line, shlex.join(words[:40])))
    return out
