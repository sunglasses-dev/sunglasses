"""A command in a comment, a docstring or a pattern of a Python, JavaScript or TypeScript file is no run.

Nothing else is excused: not a printed or logged text, not a text of a test or a list, not a call by any name. The caller shows an excused line
as a line to look at, never as a silent pass."""
import ast
import io
import re
import tokenize
import warnings

from . import grade_first_line as _first_line
from . import grade_shown as _shown

MAX_CHARS = 400_000                   # past any of these nothing is excused
_MAX_MATCHES = 200
_OTHER_BREAK = re.compile("[\r\u2028\u2029]")                  # ends a line for the language that runs the file, so it ends the comment too
_PY_CODING = re.compile(r"\A(?:[^\n]*\n)?[ \t\f]*#[^\n]*?coding[:=][ \t]*(?!utf-?8\b)[-\w.]+", re.I)        # the file is run as other words than these
_PY_READS_DOCS = re.compile(r"__doc__|\bgetdoc\b|\bdocopt\b|\bdoctest\b|\bpydoc\b|\bhelp\s*\(")
# a pattern turns into words only where something takes them out of it
_JS_TAKEN_OUT = re.compile(r"\.\s*source\b|\[\s*[\"'`]source|\.\s*(?:match|doesNotMatch|test|toMatch|split|replace|replaceAll|search|matchAll)\s*=(?!=)")
_JS_MATCHES = re.compile(r"\.\s*(?:match|doesNotMatch|toMatch|split|replace|replaceAll|search|matchAll|test)\s*\(\s*(?:[^()\n]*(?:\([^()\n]*\))?[^()\n]*,\s*)?\Z")
_JS_ASKS = re.compile(r"[a-z]*\s*\.\s*(?:test|exec)\s*\(")


def _other_shell(text, language):
    """A first line that hands the file to another program than the one of its language: then its comments may be what that program runs."""
    named = _first_line.program(text)
    return text.startswith("#!") and (named.local or named.language != language)


def _python(text):
    """The spans of the comments and docstrings of `text`."""
    if _PY_CODING.match(text) or _other_shell(text, "py"):
        return []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(text)
    starts = [0]
    lines = text.split("\n")
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    spans = [(starts[t.start[0] - 1] + t.start[1], starts[t.start[0] - 1] + t.end[1])
             for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type == tokenize.COMMENT and t.start != (1, 0)]
    if not _PY_READS_DOCS.search(text):
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) or getattr(node, "decorator_list", None):
                continue
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str) and ">>>" not in first.value.value:
                spans.append((starts[first.lineno - 1], starts[first.end_lineno] - 1))
                if lines[first.lineno - 1][:first.col_offset].strip() or lines[first.end_lineno - 1].encode("utf-8", "surrogatepass")[first.end_col_offset:].strip():
                    spans.pop()                           # code shares a line with it
    return spans


def _script(text):
    """The spans of the comments of `text`, and of the patterns between slashes that only match."""
    found = {}
    if _other_shell(text, "js") or _shown._js(text, found) is None:
        return []
    reads_itself = _shown._JS_SELF.search(_shown._blank(text, found["comments"]).replace("import.meta.dirname", ""))
    spans = [] if reads_itself else list(found["comments"])
    if not _JS_TAKEN_OUT.search(text):
        for a, b in found["patterns"]:
            if text[a - 1] != "/":
                continue                                  # handed to RegExp as a text
            if _JS_MATCHES.search(text, max(0, a - 201), a - 1) and re.match(r"/[a-z]*\s*[,)]", text[b:b + 40]) or _JS_ASKS.match(text, b + 1):
                spans.append((a, b))
    return spans


def _excused_spans(text, lang, spans):
    """Of `spans` (matches in `text`), those that stand whole in a comment, a docstring or a pattern."""
    if lang == "py" and (_shown._PY_TAKES_WORDS.search(text) or _shown._PY_OWN_READ.search(text)):
        return set()                                      # a file that can take its own words may run them
    said = [(a, b) for a, b in (_python if lang == "py" else _script)(text) if not _OTHER_BREAK.search(text[a:b].rstrip("\r") if lang == "js" else
                                                                                                     text[a:b].replace("\r\n", "\n").rstrip("\r"))]
    return {(at, end) for at, end in spans if any(a <= at and end <= b for a, b in said)}


def only_said(text, path, lines, commands, ends=None):
    """The lines of `lines` whose every match of the patterns `commands` is shown not to be run; [] for a file this cannot read. `ends` gives,
    for a line that begins a statement of several lines, the line after its last: every match in the statement has to be excused."""
    lang = _shown.language(text, path or "")
    if lang not in ("py", "js") or len(text) > MAX_CHARS or not lines:
        return []
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    on = {}
    for line in lines:
        if not 0 < line <= len(starts):
            continue
        stop = max(line + 1, (ends or {}).get(line, line + 1))
        a = starts[line - 1]
        b = starts[stop - 1] - 1 if stop - 1 < len(starts) else len(text)
        on[line] = [m.span() for rx in commands for m in rx.finditer(text, a, b)]
    spans = sorted({span for found in on.values() for span in found})
    if not spans or len(spans) > _MAX_MATCHES:
        return []
    try:
        excused = _excused_spans(text, lang, spans)
    except (SyntaxError, ValueError, RecursionError, MemoryError, tokenize.TokenError):
        return []                                               # a file that cannot be read this way stays as it is
    return sorted(line for line, found in on.items() if found and all(span in excused for span in found))


_SHELL_COMMENT_DELETE = re.compile(r"^[ \t]*#(?!!)[^\n]{0,400}?(?<![\w./-])((?:sudo[ \t]+)?(?:rm|find|dd|mkfs(?:\.\w+)?|shred)[ \t][^\n]*)", re.M)


def deletes_in_shell_comments(text):
    """[(line, command)] of the comment lines of a shell script that name a delete. Nothing runs them, unless the script reads itself back in a way
    that is not seen, so the caller shows the line and fails nothing. At most 200 of them."""
    out = []
    for m in _SHELL_COMMENT_DELETE.finditer(text):
        out.append((text.count("\n", 0, m.start(1)) + 1, m.group(1).rstrip()[:4000]))
        if len(out) == 200:
            break
    return out
