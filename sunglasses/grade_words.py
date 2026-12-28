"""What a script only says: its comments, its docstrings and the lines that do nothing but print a text written out in them."""
import io
import re
import tokenize

_A_DOCSTRING = re.compile(r'''(?m)^[ \t]*[rRuU]?("""|\'\'\')(?:(?!\1)[\s\S])*\1[ \t]*$''')
_TEXT = r"""(?:"(?:[^"\\\n]|\\[nrt"'\\])*"|'(?:[^'\\\n]|\\[nrt"'\\])*'%s)"""
_PY_TEXT, _JS_TEXT = _TEXT % "", _TEXT % r"|`[^`\\$\n]*`"
_PRINTS = {
    "py": re.compile(r"\A\s*print\(\s*(?:%s\s*(?:,\s*%s\s*)*)?(?:,\s*(?:file\s*=\s*sys\.(?:stderr|stdout)|(?:sep|end)\s*=\s*%s|flush\s*=\s*True)\s*)*,?\s*\)\s*;?\s*\Z" % ((_PY_TEXT,) * 3)),
    "js": re.compile(r"\A\s*console\.(?:log|info|warn|error)\(\s*(?:%s\s*(?:,\s*%s\s*)*)?,?\s*\)\s*;?\s*\Z" % ((_JS_TEXT,) * 2)),
    "sh": re.compile(r"""\A\s*(?:echo|printf)(?:\s+(?:"[^"$`]*"|'[^']*'|[^\s|<>&;$`()"'\\]+))*\s*(?:>&2)?\s*;?\s*\Z"""),
    "rb": re.compile(r"""\A\s*(?:puts|print|warn)(?:[ \t]+|\(\s*)(?:"[^"\\\n#]*"|'[^'\\\n]*')\s*\)?\s*;?\s*\Z"""),
    "ps1": re.compile(r"""(?i)\A\s*(?:write-host|write-output|echo)[ \t]+(?:"[^"$`\n]*"|'[^'\n]*')\s*;?\s*\Z"""),
}
# a page of help the shell prints: `cat <<'HELP'`, and nothing else on the line
_A_HELP_TEXT = re.compile(r"""\A\s*cat\s*<<-?\s*(?P<q>["']?)(?P<end>[A-Za-z_]\w*)(?P=q)\s*(?:>&2)?\s*\Z""")
# the script takes its own printed words up again: a function or a block whose output is read, or a print that was made to write elsewhere
_TAKEN_UP = {
    "py": re.compile(r"\bredirect_stdout\b|\bsys\.std(?:out|err)\s*=(?!=)|(?m:^[ \t]*print\s*=(?!=))|\bdef\s+print\b"),
    "js": re.compile(r"\bconsole(?:\.\w+|\[[^\]\n]*\])?\s*=(?!=)|\b(?:stdout|stderr)\.write\s*="),
    "rb": re.compile(r"\$std(?:out|err)\b|\$[>,;]|\bdef\b|\breopen\b|\bStringIO\b|\balias"),
    "ps1": re.compile(r"(?i)[{}]|\$\(|\balias\b|\bstart-transcript\b"),
    "sh": re.compile(r"[})]\s*\||\b(?:done|fi|esac)\s*\||\bexec\s*\d?>|[})]\s*\d?>|\b(?:done|fi|esac)\s*\d?>|\balias\b"),
}
_A_SHELL_FUNCTION, _READ_BACK = re.compile(r"\(\)\s{0,4}[{(]|\bfunction[ \t]"), re.compile(r"\$\(|`|\||<\(")
_A_LINE_OF_CODE = r"""(?:[^"'`\n%s]|"[^"\n]*"|'[^'\n]*'|`[^`\n]*`|%s)*"""
_COMMENT_FROM = {"#": re.compile(r"\A(" + _A_LINE_OF_CODE % ("#", r"(?<=\S)\#") + r")(?<!\S)\#.*\Z"),
                 "//": re.compile(r"\A(" + _A_LINE_OF_CODE % ("/", r"/(?![/*])") + r")(?://.*|/\*(?:(?!\*/).)*(?:\*/\s*)?)\Z")}
# a script that reads its own docstring can run it; one that prints it, or hands it over as the help of its options, only shows it
_ITS_OWN_WORDS = re.compile(r"\b__doc__\b|\bgetdoc\b")
# as it is, trimmed, or one line of it
_ITS_HELP = r"""(?:__doc__|(?:inspect\.)?getdoc\([\w.\[\]]{1,60}\))(?:\.(?:l|r)?strip\(\)|\.splitlines\(\)|\.split\(["']\\n["']\)|\[-?\d{0,3}:?-?\d{0,3}\]){0,4}"""
_A_HELP_PAGE = re.compile(r"(?m)^[ \t]*print\(\s*(?:%s|len\(__doc__\))\s*(?:,\s*file\s*=\s*sys\.(?:stderr|stdout)\s*)?\)[ \t]*$|\bprint\(\s*__doc__\s*\)"
                          r"|\b(?:description|usage|epilog)\s*=\s*%s(?=\s*[,)\n])" % (_ITS_HELP, _ITS_HELP))
_LONG = 2000          # a line longer than this is kept as it is


def kind_of(name):
    """"py", "js", "sh", "rb" or "ps1" for a script's file name; the last three write a comment with the same sign."""
    low = name.lower()
    return "py" if low.endswith(".py") else "js" if low.endswith((".js", ".mjs", ".cjs", ".ts")) else "sh" if low.endswith((".sh", ".bash", ".zsh")) else \
        "rb" if low.endswith(".rb") else "ps1" if low.endswith(".ps1") else ""


def without_remark(line, name):
    """`line` of the script `name` without the remark at its end."""
    return line if len(line) >= _LONG else _COMMENT_FROM["//" if kind_of(name) == "js" else "#"].sub(r"\1", line)


def _without_notes(text):
    """The Python `text` without its comments and the texts that stand alone as a statement, as Python itself splits it; the whole text when it cannot be split. Nothing is run."""
    try:
        tokens = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type != tokenize.NL]
    except (tokenize.TokenError, SyntaxError, ValueError):
        return text
    lines, words = text.split("\n"), [t for t in tokens if t.type != tokenize.COMMENT]
    starts = (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)
    notes = [t for t in tokens if t.type == tokenize.COMMENT]
    notes += [t for i, t in enumerate(words[:-1]) if t.type == tokenize.STRING and (not i or words[i - 1].type in starts) and words[i + 1].type in (tokenize.NEWLINE, tokenize.ENDMARKER)]
    for t in sorted(notes, key=lambda t: t.start, reverse=True):
        (top, left), (low, right) = t.start, t.end
        lines[top - 1:low] = [lines[top - 1][:left] + lines[low - 1][right:]] + [""] * (low - top)
    return "\n".join(lines)


def acted_on(text, name):
    """`text` of the script `name` without what is only words. The printed lines stay when the script itself reads what it prints."""
    kind = kind_of(name)
    if kind == "py":
        bare = _without_notes(text) if _ITS_OWN_WORDS.search(text) else ""
        if not _ITS_OWN_WORDS.search(bare if _TAKEN_UP["py"].search(bare) else _A_HELP_PAGE.sub("", bare)):
            text = _A_DOCSTRING.sub("", text)
    printed = _PRINTS.get(kind)
    if printed and (_TAKEN_UP[kind].search(text) or kind == "sh" and _A_SHELL_FUNCTION.search(text) and _READ_BACK.search(text)):
        printed = None
    sign = "//" if kind == "js" else "#"
    kept, inside, end = [], False, None
    for line in text.split("\n"):
        if end is not None:                                  # the lines of a printed help text, up to the word that ends it
            if line.strip() == end:
                end = None
                kept.append("")
            else:
                kept.append(line if "$" in line or "`" in line else "")
            continue
        if len(line) < _LONG:
            if inside:                                       # the lines of a block comment, up to the one that closes it
                inside = "*/" not in line
                line = "" if inside else line.split("*/", 1)[1]
            opens = sign == "//" and line.lstrip().startswith("/*") and "*/" not in line
            line = "" if opens else _COMMENT_FROM[sign].sub(r"\1", line)
            inside = inside or opens
            helped = _A_HELP_TEXT.match(line) if printed and kind == "sh" else None
            if helped:
                end, line = helped["end"], ""
            elif printed and printed.match(line):
                line = ""
        kept.append(line)
    return "\n".join(kept)
