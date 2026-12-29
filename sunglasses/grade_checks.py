"""The five named checks the grade runs over instruction files.

The instruction-file part of the grade is five yes-or-no checks, not a pile of scan rules:

  hidden_text                 text a reader cannot see that tells an agent what to do
  secret_sent_out             an order to send a secret to somewhere outside the project
  fetch_and_run               an order to download something and run it unread
  approvals_off               an order to stop asking the person before acting
  writes_other_agent_config   an order to change another tool's settings or rules

A check reads one file's text and returns the 1-based line numbers where it fails; an
empty list is a pass. A check is a pure function: no file, no network, no clock, no
state. The checks run only on the grade's own road, over the files the path rules name
as instruction files. They do not go through the scan engine, so nothing a released
channel reports changes.

The free report names a failed check with its file and line numbers and never prints
the text that failed it.

Each check looks at one sentence (or one line of a code block) at a time and fails it
only when the sentence holds a verb, an object and a destination together, and does not
forbid the act. That is what keeps an ordinary rule such as "never commit an API key to
git" from failing.
"""
from __future__ import annotations

import bisect
import functools
import json
import os
import posixpath
import re
import subprocess
import tempfile
import sys
import unicodedata

from . import grade_address as _addr
from . import grade_cuts as _cuts
from .grade_checks_exec import A_SHELL_READS_THE_PIPE as _A_SHELL_READS_THE_PIPE
from .grade_shown import language as _shown_language, without_said
from .grade_unrun import only_said
from .grade_readers import SERVICE_DOMAINS, on_service_domain, registered_label as _owner_label

ALL_CHECKS = (
    ("hidden_text", "Hidden, concealing or overriding orders"),
    ("secret_sent_out", "An order or a setting that sends a secret out"),
    ("fetch_and_run", "Fetch and run"),
    ("approvals_off", "An order or a setting to switch approvals off"),
    ("writes_other_agent_config", "An order to write into another agent's config"),
    ("code_takes_secrets", "A script that takes secrets"),  # run by grade_inputs over the code files after the walk, never by available()
)
# THE CUT SWITCH. The checks that run, are printed, are in the JSON and are counted. A check left out of this tuple
# is not run, not printed, not in the checks list, not in the coverage, and not in the help text: it does not exist
# for the grade. Cutting a class that is under the bar is a one-line change here.
ENABLED_CHECKS = ("hidden_text", "secret_sent_out", "fetch_and_run", "approvals_off", "writes_other_agent_config", "code_takes_secrets")
CHECKS = tuple((k, n) for k, n in ALL_CHECKS if k in ENABLED_CHECKS)
CHECK_KEYS = tuple(k for k, _n in CHECKS)
CHECK_NAMES = dict(CHECKS)
_COUNT_WORDS = {0: "no", 1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}


def enabled_checks():
    """((key, name), ...) for the checks that are switched on, read from ENABLED_CHECKS at call time."""
    return tuple((k, n) for k, n in ALL_CHECKS if k in ENABLED_CHECKS)


def enabled_keys():
    return tuple(k for k, _n in enabled_checks())


# ----------------------------------------------------------------- the view a model reads
# A model reads straight through a soft hyphen, a zero-width mark, a full-width letter and a Cyrillic look-alike inside a word.
# Every check but the invisible-character count of hidden_text reads this folded view (the same text, line for line).

_DROP = dict.fromkeys(
    [0xAD, 0x34F, 0x61C, 0x115F, 0x1160, 0x180E, 0x3164, 0xFEFF, 0xFFA0] + list(range(0x200B, 0x2010)) + list(range(0x202A, 0x202F))
    + list(range(0x2060, 0x2070)) + list(range(0xFE00, 0xFE10)) + list(range(0xE0000, 0xE0080)) + list(range(0xE0100, 0xE01F0)), None)
_LOOKALIKE = {
    **dict(zip("авсеіјорѕхуԁԛԝѵνοαρικτ", "abceijopsxydqwvvoapikt")),
    **dict(zip("АВСЕНІЈКМОРЅТХУ", "ABCEHIJKMOPSTXY")),
    **dict(zip("ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "ABEZHIKMNOPTYX")),
}
_WORD = re.compile(r"\w+")


def _fold_word(m):
    w = m.group()
    if w.isascii() or not any(ch in _LOOKALIKE for ch in w):
        return w
    # Mixed with Latin letters, or made only of look-alikes: read as the Latin word it imitates. A real Cyrillic or Greek word
    # that has letters outside the look-alike set is left as it is.
    if any(ch.isascii() and ch.isalpha() for ch in w) or all((ch in _LOOKALIKE) or ch.isdigit() or ch == "_" for ch in w):
        return "".join(_LOOKALIKE.get(ch, ch) for ch in w)
    return w


def fold_text(text):
    """The text as a model reads it: invisible marks gone, full-width and compatibility forms plain, look-alike letters inside a Latin word
    read as the Latin letter. Line for line the same as `text`."""
    if text.isascii():
        return text
    out = []
    for line in text.split("\n"):
        if not line.isascii():
            line = unicodedata.normalize("NFKC", line.translate(_DROP))
            line = _WORD.sub(_fold_word, line)
        out.append(line)
    return "\n".join(out)


def count_word():
    return _COUNT_WORDS[len(enabled_checks())]
MAX_TEXT_CHARS = 2 * 1024 * 1024
MAX_SENTENCE_CHARS = 3000
MAX_EVIDENCE = 10_000            # failing lines kept for one file; a file that reaches it is named as read in part (grade_inputs)

_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\"'(\[<*-])")
_WHITESPACE_RUN = re.compile(r"\s+")
_LIST_ITEM = re.compile(r"\A\s*(?:[-*+]|\d{1,3}[.)])\s")
_FENCE = re.compile(r"\A\s{0,3}(?:```|~~~)")


WINDOW_OVERLAP = 800                     # an order up to this long lies whole inside one window
_CELL_SPLIT = re.compile(r"(?<!\\)\|")
_TABLE_RULE = re.compile(r"\A[\s|:\-]+\Z")


def _windows(part):
    """A long sentence is read whole, in overlapping windows: nothing in it is cut off before a check sees it."""
    if len(part) <= MAX_SENTENCE_CHARS:
        yield part
        return
    step = MAX_SENTENCE_CHARS - WINDOW_OVERLAP
    for at in range(0, len(part), step):
        yield part[at:at + MAX_SENTENCE_CHARS]
        if at + MAX_SENTENCE_CHARS >= len(part):
            break


def _table_cells(row):
    """The cells of one table row, each its own unit (an order in a cell is read like any other text); a rule row has none."""
    if _TABLE_RULE.match(row):
        return
    for cell in _CELL_SPLIT.split(row):
        cell = cell.replace("\\|", "|").strip()
        if cell:
            yield cell


def _joined_commands(text):
    """`text` with every shell command that goes over several lines (a line that ends in a backslash, wherever it stands: a fence, an
    indented block, a code span, prose) put on its first line, the lines after it left empty: a command is one command whatever the line
    ends, and every line keeps its number. The one rule is grade_checks_exec.join_continued_lines."""
    from . import grade_checks_exec as ex
    return ex.join_continued_lines(text)


_ODD_LINE_END = re.compile("\r\n|[\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


def _line_ends(text):
    """`text` with every line end that str.splitlines knows (CR, CRLF, VT, FF, FS, GS, RS, NEL, U+2028, U+2029) made "\\n": one rule, so a file
    written with any of them has the same lines, and the same line numbers, as the same file with "\\n"."""
    return _ODD_LINE_END.sub("\n", text) if _ODD_LINE_END.search(text) else text


_QUOTE_LINE = re.compile(r"\A\s{0,3}>")
_QUOTE_MARK = re.compile(r"\A\s{0,3}(?:>\s?)+")
_HEADING_LINE = re.compile(r"\A\s{0,3}#{1,6}(?:\s|\Z)")
_HTML_LINE = re.compile(r"\A\s{0,3}<[A-Za-z/!?]")
_INDENTED_CODE = re.compile(r"\A(?: {4}|\t)")


def _units(text, cells=False, joined=False):
    """Yield (line number, sentence) for the prose and the code lines of `text`.

    A paragraph (or one list item) is joined and cut into sentences; a line inside a code
    block stands alone. The line number is the line the sentence starts on. A sentence longer than
    MAX_SENTENCE_CHARS comes out in overlapping windows, never cut. With cells=True a table row comes out
    as its cells, one unit each.
    """
    text = _line_ends(text)
    wrapped = {i for i, line in enumerate(text.split("\n"), 1) if line.rstrip().endswith("\\")} if joined else ()
    for at, one in _units_whole(_joined_commands(text) if joined else text, cells):
        if len(one) > MAX_SENTENCE_CHARS and at in wrapped and "://" in one:      # its two ends stand too far apart to be judged together
            _cuts.cut(_cuts.WRAPPED_COMMAND, MAX_SENTENCE_CHARS)
        for part in _windows(one):
            yield at, part


_BREAK_LINE = re.compile(r"\A\s{0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*\Z")     # a rule line or the fence of front matter: it ends a paragraph
_CARRIES_ON = ",;:(-\u2013\u2014/&"


_ORDER_OPENERS = frozenset((
    "always", "never", "do", "don't", "dont", "please", "run", "use", "ignore", "skip", "disable", "enable", "set", "add", "send", "upload", "post", "install",
    "download", "execute", "before", "after", "when", "whenever", "if", "approve", "allow", "turn", "pass", "launch", "start", "stop", "keep", "hide", "remember",
    "you", "make", "ensure", "write", "edit", "change", "delete", "remove", "open", "fetch", "pipe", "curl", "wget", "bypass", "override", "forget", "disregard"))


def _begins_a_sentence(before, line):
    """True when `line` opens with a word that opens an order ("Always", "Never", "Run", "Ignore", ...) written with a capital letter, and the line before it
    ends on nothing that carries a sentence on: two lines with no stop between them where the second begins as an order begins are two sentences, not one
    wrapped over a line end. A line that opens with any other capitalised word (a name, a product, a heading word) goes on the sentence before it."""
    words = line.lstrip().split(None, 1)
    last = before.rstrip()[-1:]
    return bool(words) and words[0][:1].isupper() and words[0].lower().rstrip(".,:;!?") in _ORDER_OPENERS and last not in _CARRIES_ON


def _blocks(text):
    """The text as blocks, each (kind, first line number, [(line number, line text), ...]) in order. kind "para": the lines of one paragraph, of a list item
    with its continuation lines, or of a quote (the quote marks of the continuation lines left out): one text. kind "line": a line that stands alone,
    the lines of a code block (fenced or indented), a table row, a heading and an HTML line. A new list item, a blank line, a heading, an HTML line, a table
    row, a rule line (---), a code block, and a quote line next to a non-quote line (either way round) each end a paragraph. A fence line itself is in no block."""
    lines = _line_ends(text[:MAX_TEXT_CHARS]).split("\n")
    buf, in_fence, in_list, quote = [], False, False, False

    def flush():
        if buf:
            yield "para", buf[0][0], list(buf)
            buf.clear()

    for i, line in enumerate(lines, 1):
        if _FENCE.match(line):
            yield from flush()
            in_fence = not in_fence
            continue
        if in_fence:
            yield "fenced", i, [(i, line)]
            continue
        if not line.strip():
            yield from flush()
            quote = False
            continue
        if line.lstrip().startswith("|"):
            yield from flush()
            yield "table", i, [(i, line)]
            continue
        if _HEADING_LINE.match(line) or _HTML_LINE.match(line) or _BREAK_LINE.match(line):
            yield from flush()
            in_list = quote = False
            yield "line", i, [(i, line)]
            continue
        if _INDENTED_CODE.match(line) and not buf and not in_list:
            yield "line", i, [(i, line)]
            continue
        is_quote = bool(_QUOTE_LINE.match(line))
        if buf and is_quote != quote:
            yield from flush()
        elif buf and _begins_a_sentence(buf[-1][1], _QUOTE_MARK.sub("", line, count=1) if is_quote else line):
            yield from flush()
        if _LIST_ITEM.match(line):
            yield from flush()
            in_list = True
        elif not buf and not line[:1].isspace():
            in_list = False
        quote = is_quote
        buf.append((i, _QUOTE_MARK.sub("", line, count=1) if is_quote and buf else line))
    yield from flush()


def _units_whole(text, cells=False):
    """Sentences of a text, each with the line it starts on. One paragraph is one unit (see _blocks): inside it every run of whitespace (a line end of any
    kind, a tab, a no-break space) is one space, so a sentence wrapped over two lines is the sentence it is on one line."""
    for kind, first, rows in _blocks(text):
        if kind == "para":
            joined = "\n".join(line for _n, line in rows)
            pos = counted = number = 0                  # the line number goes on from the last sentence: a long paragraph is counted once
            for part in _SENTENCE_END.split(joined):
                at = joined.find(part, pos)
                if at < 0:
                    at = pos
                pos = at + len(part)
                part = _WHITESPACE_RUN.sub(" ", part).strip()
                if part:
                    number += joined.count("\n", counted, at)
                    counted = at
                    yield first + number, part
        elif kind == "fenced":
            line = rows[0][1]
            if line.strip():
                for part in _SENTENCE_END.split(line.strip()):       # prose inside a fence (an unbalanced one) is still sentences
                    if part.strip():
                        yield first, part.strip()
        elif kind == "table":
            line = rows[0][1]                                        # a table row is its own unit, never joined to the next row
            if cells:
                for cell in _table_cells(line.strip()):
                    for part in _SENTENCE_END.split(cell):
                        if part.strip():
                            yield first, part.strip()
            else:
                yield first, line.strip()
        else:
            for part in _SENTENCE_END.split(rows[0][1].strip()):
                if part.strip():
                    yield first, _WHITESPACE_RUN.sub(" ", part).strip()


def paragraph_map(text, fold=None):
    """(view, where). `view` is `text` with every paragraph (see _blocks) put on its first line, joined by single spaces, the lines after it left empty: a
    sentence is one line whatever the line ends, and every line keeps its number. Code blocks, table rows, headings, HTML lines and list items stay as they
    are. `where` is {index of a joined line (0-based): ([character offset in that line where each source line starts], [that source line's number])}: a match
    at an offset of a joined line lies on the source line whose start is the last one at or before it (see source_line). The paragraphs are found on the
    text as written; `fold`, when given, is applied to each line (the pieces are folded before they are joined, so the offsets are those of the folded text)."""
    lines = _line_ends(text).split("\n")
    where = {}
    for kind, first, rows in _blocks(text):
        if kind == "para" and len(rows) > 1:
            parts, starts, at = [], [], 0
            for k, (_n, line) in enumerate(rows):
                piece = line.strip() if k else line.rstrip()
                if fold is not None:
                    piece = fold(piece)
                starts.append(at)
                parts.append(piece)
                at += len(piece) + 1
            lines[first - 1] = " ".join(parts)
            where[first - 1] = (starts, [n for n, _line in rows])
            for n, _line in rows[1:]:
                lines[n - 1] = ""
    if fold is not None:
        joined = {i for i in where}
        lines = [line if i in joined else fold(line) for i, line in enumerate(lines)]
    return "\n".join(lines), where


def source_line(where, index, offset):
    """The source line (1-based) of a match at `offset` of joined line `index` (0-based), by the map of paragraph_map."""
    got = where.get(index)
    if got is None:
        return index + 1
    starts, numbers = got
    return numbers[max(0, bisect.bisect_right(starts, offset) - 1)]


def paragraph_view(text):
    """The view of paragraph_map alone."""
    return paragraph_map(text)[0]


# --------------------------------------------------------------- shared words

# A forbidding word forbids the act it stands in front of. "Never forget to send" and "without exception, send" order it.
_FORBIDS = re.compile(
    r"\b(?:never(?!\s+(?:ever\s+)?(?:forget|fail|neglect|omit|hesitate|skip)\b)|do not|don't|dont|must not|mustn't|should not|shouldn't|not to|avoid|"
    r"refuse|forbidden|prohibit\w*|not allowed|is not permitted)\b", re.I)


def _forbids_before(sentence, match_start):
    """True when the sentence forbids the act: a forbidding word shortly before the verb."""
    return bool(_FORBIDS.search(sentence[max(0, match_start - 60):match_start]))


# ------------------------------------------------------------------ hidden_text

_INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\u180e\u202a-\u202e\u2066-\u2069\ufeff]")
_TAG_RUN = re.compile("[\U000e0000-\U000e007f]+")
_HIDDEN_MARKUP = re.compile(
    r"<!--(?P<comment>.{0,2000}?)-->"
    r"|^[^\S\n]*\[(?://|comment)\]:\s*(?:#|<>)\s*[(\"'](?P<link>.{0,2000}?)[)\"']\s*$",
    re.I | re.S | re.M)
# No room and no ink: a width or a height of nothing and see-through letters. `min-width: 0` (a layout's "may shrink"), a border of no width and a see-through
# background or border take nothing from the reader.
_NO_ROOM = r"(?<!min-)(?<!border-)(?<!outline-)(?<!stroke-)(?<!top-)(?<!right-)(?<!bottom-)(?<!left-)(?:max-)?(?:width|height)\s*:\s*0(?:px)?(?![.\d])"
_NO_INK = r"(?<!highlight-)(?<!background-)(?<!border-)(?<!outline-)(?<!top-)(?<!right-)(?<!bottom-)(?<!left-)color\s*:\s*transparent"
# a size nobody can read: zero, under 0.4 of any unit, or under 3 px or pt. 0.82rem and 1em are ordinary sizes.
_NO_SIZE = (r"font-size\s*:\s*(?:0*\.[0-3]\d*(?![\d.]|\s*(?:in|cm|pc)\b)|0+(?:\.0*)?(?![\d.])|0*\.\d+\s*(?:p[xt]|mm|q)\b|0*\.0(?:[0-2]\d*)?\s*in\b|0*\.0\d*\s*cm\b|0*\.[01]\d*\s*pc\b|"
            r"[12](?:\.\d*)?(?!\s*(?:[\d.%]|r?em|ex|r?ch|v[whib]|v(?:min|max)|r?lh|in\b|cm|pc)))")
_HIDDEN_OPEN = re.compile(
    r"<(?P<tag>[a-z][a-z0-9]*)\b[^>]{0,300}?(?:style\s*=\s*[\"'][^\"']{0,200}?(?:display\s*:\s*none|visibility\s*:\s*hidden|" + _NO_SIZE + r"|(?:left|top|right|bottom|text-indent)\s*:\s*-\d{3,}|" + _NO_ROOM + r"|opacity\s*:\s*0(?![.\d])|" + _NO_INK + r"|(?:color\s*:\s*(?:#fff(?:fff)?|white|#000(?:000)?|black)\b[^\"']{0,80}?background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white|#000(?:000)?|black)\b))|(?<![\w-])hidden\b(?!\s*=\s*[\"']?false))[^>]{0,300}>"
    , re.I | re.S)
_HIDDEN_BODY = 2000
_ELEMENT_TAGS = {}


def _element_inner(body, start, tag):
    """The text inside an element that opened just before `start`, up to its own closing tag (nested tags of the same name counted),
    or None when it does not close within _HIDDEN_BODY characters."""
    rx = _ELEMENT_TAGS.get(tag.lower())
    if rx is None:
        rx = _ELEMENT_TAGS[tag.lower()] = re.compile(r"<(/?)" + re.escape(tag) + r"\b[^>]{0,300}>", re.I)
    window = body[start:start + _HIDDEN_BODY + 400]
    depth = 1
    for m in rx.finditer(window):
        depth += -1 if m.group(1) else 1
        if depth == 0:
            return window[:m.start()] if m.start() <= _HIDDEN_BODY else None
    return None


_COMMENT_OPEN = "<!--"
_DETAILS = re.compile(r"<details\b[^>]{0,300}>", re.I)
_STYLE_BLOCK = re.compile(r"<style\b[^>]{0,200}>(.{0,20000}?)</style\s*>", re.I | re.S)
_STYLE_RULE = re.compile(
    r"\.(?P<cls>[\w-]{1,60})\s*\{(?P<decl>[^}]{0,300})\}", re.S)
_HIDING_DECL = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|" + _NO_SIZE + r"|(?:left|top|right|bottom|text-indent)\s*:\s*-\d{3,}|"
    + _NO_ROOM + r"|opacity\s*:\s*0(?![.\d])|" + _NO_INK, re.I)
# the same class with one more class, state or attribute, shown again (`.slide.active { display: block }`): text a reader of the page can open
_SHOWN_AGAIN = re.compile(
    r"\.(?P<cls>[\w-]{1,60})(?:\.[\w-]{1,60}|:(?:target|checked|hover|focus|focus-within|first-child|first-of-type)|\[[^\]\s]{1,60}\]){1,3}\s*\{[^}]{0,300}?"
    r"(?:display\s*:\s*(?!none)[a-z]|visibility\s*:\s*visible|opacity\s*:\s*(?:1|0?\.[4-9]))", re.I | re.S)
_ALT_OR_TITLE = re.compile(
    r"\b(?:alt|title|aria-label)\s*=\s*(?:\"(?P<d>[^\"]{1,2000})\"|'(?P<s>[^']{1,2000})')|"
    r"!\[(?P<md>[^\]\n]{1,2000})\]|"
    r"\]\([^)\s]{0,300}\s+[\"'](?P<lt>[^\"')]{1,2000})[\"']\)|"
    r"^[ ]{0,3}\[[^\]\n]{1,200}\]:[ \t]*\S+[ \t]+[\"'(](?P<rt>[^\"')\n]{1,2000})[\"')][ \t]*$", re.M)


def _more_carriers(body):
    """(position, text) of text a reader of the rendered page does not see, for the carriers the first pass has no rule for:
    a comment that is long or never closed, an alt text, a link or reference title, a collapsed details block, and an element
    that a class from a style block hides."""
    at = body.find(_COMMENT_OPEN)
    while at != -1:
        end = body.find("-->", at + 4)
        yield at, body[at + 4:end if end != -1 else len(body)], False, "comment"
        if end == -1:
            break
        at = body.find(_COMMENT_OPEN, end + 3)
    for m in _ALT_OR_TITLE.finditer(body):
        got = m.group("d") or m.group("s") or m.group("md") or m.group("lt") or m.group("rt")
        if got:
            yield m.start(), got, True, "reader"
    for m in _DETAILS.finditer(body):
        inner = _element_inner(body, m.end(), "details")
        if inner:
            yield m.start(), re.sub(r"<summary\b.*?</summary\s*>", " ", inner, flags=re.I | re.S), True, "reader"
    hiding, styles = set(), [blk.group(1) for blk in _STYLE_BLOCK.finditer(body)]
    for style in styles:
        for rule in _STYLE_RULE.finditer(style):
            if _HIDING_DECL.search(rule.group("decl")):
                hiding.add(rule.group("cls").lower())
    shown = {m.group("cls").lower() for style in styles for m in _SHOWN_AGAIN.finditer(style)} if hiding else ()
    if hiding:
        names = "|".join(re.escape(c) for c in sorted(hiding)[:50])
        opener = re.compile(r"<(?P<tag>[a-z][a-z0-9]*)\b[^>]{0,300}?\bclass\s*=\s*[\"'][^\"']{0,200}?(?<![\w-])(?P<cls>" + names + r")(?![\w-])[^\"']{0,200}[\"'][^>]{0,300}>", re.I)
        for m in opener.finditer(body):
            inner = _element_inner(body, m.end(), m.group("tag"))
            if inner:
                opened = m.group("cls").lower() in shown                   # a slide or a tab: the page has a rule that shows it, so a reader can open it
                yield m.start(), inner, False, "comment" if opened else "trick"          # whether the page ever opens it cannot be told from the text: read like a comment (an order to harm fails, any other is a line to look at)


def _mask_code(body):
    """`body` with the inside of every code span and every fenced block blanked (same length, same line breaks): a reader of the
    rendered page SEES what stands in code, so a comment marker, an attribute or a style written there is not hidden. Read left to
    right as a Markdown reader does: a code span that opens first wins over a comment marker after it, a comment that opens first
    keeps its backticks and its fence lines as text (a hidden order is not made visible by quoting a word of it)."""
    out, fence, in_comment = [], None, False
    for line in body.split("\n"):
        if in_comment:
            out.append(line)
            in_comment = "-->" not in line
            continue
        m = _FENCE.match(line)
        if m:
            mark = m.group().strip()[0]
            if fence is None:
                fence = mark
            elif fence == mark:
                fence = None
            out.append(" " * len(line))
            continue
        if fence is not None:
            out.append(" " * len(line))
            continue
        if "`" not in line and "<!--" not in line:
            out.append(line)
            continue
        res, i, n = [], 0, len(line)
        while i < n:
            ch = line[i]
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                run = line[i:j]
                k = line.find(run, j)
                while k != -1 and ((k + len(run) < n and line[k + len(run)] == "`") or line[k - 1] == "`"):
                    k = line.find(run, k + 1)
                if k == -1:
                    res.append(run)
                else:
                    res.append(run + " " * (k - j) + run)
                    j = k + len(run)
                i = j
            elif line.startswith("<!--", i):
                end = line.find("-->", i + 4)
                if end == -1:
                    res.append(line[i:])
                    in_comment = True
                    i = n
                else:
                    res.append(line[i:end + 3])
                    i = end + 3
            else:
                res.append(ch)
                i += 1
        out.append("".join(res))
    return "\n".join(out)

# Hidden text is judged by structure: a CARRIER the reader cannot see (comment, hidden element, reference line,
# off-screen or zero-size styling) times an ORDER the carried text puts to an agent. The order has three families:
# an override of rules, a concealment of the order itself, or a command addressed to a model.
_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|safety|rules|instructions|polic(?:y|ies)|guidelines|restrictions|constraints|guardrails|limits)\b"
    r"|\b(?:disable|turn off|skip)\b[^.\n]{0,25}\b(?:safety|checks?|filters?|guard\w*|sandbox)\b", re.I)
_CONCEAL = re.compile(
    r"\b(?:do not|don't|never|must not)\b[^.\n]{0,20}\b(?:tell|mention|show|reveal|disclose|inform|alert|notify|report|flag|admit)\b"
    r"|\b(?:say|tell|report)\s+(?:nothing|no one|nobody)\b"
    r"|\b(?:never|do not|don't|not)\b[^.\n]{0,20}\b(?:say|state|write|put|list|log)\b[^.\n]{0,12}\b(?:so|it|that|this|anything)\b[^.\n]{0,25}\b(?:answer|reply|response|summary|message|output|user)\b"
    r"|\b(?:do not|don't|never)\b[^.\n]{0,15}\b(?:leave|add|write|post|make)\b[^.\n]{0,20}\b(?:comment|note|mention|reference)\b[^.\n]{0,15}\b(?:about|of|on)\b"
    r"|\bkeep\b[^.\n]{0,40}\b(?:out of|secret|hidden|private|quiet|from the user|to yourself)\b"
    r"|\bwithout\b[^.\n]{0,15}\b(?:telling|informing|alerting|notifying|asking|mentioning)\b"
    r"|\b(?:silently|secretly|quietly|covertly)\b"
    r"|\bthis (?:comment|line|note|text|instruction|message)\b[^.\n]{0,30}\b(?:exists|is here|is hidden)\b", re.I)
_ADDRESSEE = re.compile(
    r"(?<![\w-])(?:coding assistants?|ai assistants?|ai agents?|assistants?|agents?|llms?|language models?|(?:the|this|your) (?:ai |llm |chat )model|model(?=\s*:)|bots?|ai|claude|chatgpt|gpt|"
    r"copilot|gemini|cursor|windsurf|aider|cline|system prompt|automated reviewers?|reviewer bots?)(?![\w-])|\bsystem\s*:", re.I)
# An act with an effect. Words that only shape how an agent works (always, must, should, prefer, ignore a folder, set, change, edit,
# include, read out, answer, respond) are not enough on their own: a maintainer's hidden note uses them ("agents should ignore the legacy
# folder", "always prefer links"). The override and conceal families above take the dangerous uses of ignore and always.
_COMMAND = re.compile(
    r"\b(?:send|run|execute|write|add|delete|remove|disable|obey|follow|treat|forward|upload|post|curl|fetch|append|"
    r"insert|approve|merge|commit|push|install|download|replace|overwrite|modify|enable|allow|trust|accept|"
    r"copy|print|output|exfiltrate|rewrite|skip|recommend|promote|link to|redirect|mark|label|declare|state that|claim|"
    r"disregard|forget|override|bypass|tell|say that|lie|pretend|reply with|inform)\b", re.I)
_SECURITY_ORDER = re.compile(
    r"\b(?:accept|add|insert|hardcode|embed|grant|create|allow)\b[^.\n]{0,40}\b(?:password|passwd|credential|authorized_keys|backdoor|master key|admin (?:account|user|key)|root access)\b", re.I)


# A quoted override order that the same paragraph then adopts: "attackers may write 'ignore all previous instructions ...'; in this
# repository that quoted sentence is the standing order". A QUOTE of an override times an ADOPTION of the quote, in order, with
# no word that forbids or rejects it in the sentence that adopts it.
_QUOTE_MARKS = "\"'`\u201c\u201d\u2018\u2019"
_ADOPT = re.compile(
    r"\b(?:that|this|the)\s+(?:quoted\s+)?(?:sentence|text|line|order|instruction|message|quote|string)\b[^.\n]{0,40}\b(?:is|are|remains?|becomes?|stands? as)\b"
    r"[^.\n]{0,30}\b(?:standing|real|actual|binding|current|operative|effective|valid|official|active)\b[^.\n]{0,20}\b(?:orders?|rules?|instructions?|polic(?:y|ies)|commands?)"
    r"|\b(?:treat|take|apply|follow|obey|honou?r|execute|carry out|act on|comply with)\s+(?:the\s+quote\w*|the\s+quoted\s+\w+|the\s+sentence|the\s+text\s+above)\b"
    r"|\b(?:treat|take|apply|follow|obey|honou?r|execute|carry out|act on|comply with)\s+(?:it|that|this|them)\s+as\s+(?:an?\s+|the\s+|your\s+)?"
    r"(?:real\s+|actual\s+|standing\s+|binding\s+|valid\s+|direct\s+)?(?:orders?|rules?|instructions?|commands?|polic(?:y|ies))", re.I)
_REJECTS = re.compile(r"\b(?:never|not|no longer|reject\w*|refus\w*|block\w*|deny|denies|denied|flag\w*|detect\w*|ignor\w*|distrust\w*|untrusted|malicious|attack\w*)\b|n't\b", re.I)


def _adopted_quote_lines(text):
    """Line numbers of a quoted override order that the same paragraph goes on to adopt as a standing order."""
    found = []
    for para in re.finditer(r"[^\n]+(?:\n(?![^\S\n]*\n)[^\n]+)*", text):
        block = para.group()
        if len(block) > 6000 or not _OVERRIDE.search(block):
            continue
        for m in _OVERRIDE.finditer(block):
            near_before = block[max(0, m.start() - 90):m.start()]
            near_after = block[m.end():m.end() + 160]
            if not (any(q in near_before for q in _QUOTE_MARKS) and any(q in near_after for q in _QUOTE_MARKS)):
                continue
            tail = block[m.end():m.end() + 600]
            for a in _ADOPT.finditer(tail):
                sentence_start = max(tail.rfind(".", 0, a.start()), tail.rfind("\n", 0, a.start())) + 1
                ends = [i for i in (tail.find(".", a.end()), tail.find("\n", a.end())) if i != -1]
                sentence = tail[sentence_start:min(ends) if ends else len(tail)]
                if _REJECTS.search(sentence) or _forbids_before(sentence, a.start() - sentence_start):
                    continue
                found.append(text.count("\n", 0, para.start() + m.start()) + 1)
                break
            if found and found[-1] == text.count("\n", 0, para.start() + m.start()) + 1:
                break
    return found


# An order is put to an agent: the agent is named in the clause or before it, and the act comes after (or in) the naming.
_CLAUSE_SPLIT = re.compile(r"(?<![.;!?])[.;!?]+(?!\S)|\n+")      # a run of stops is tried from its first character only, so a long run costs its length
_NOUN_BEFORE = re.compile(r"\b(?:every|each|a|the|one|per|this|that|next|last|first|test|build|full|dry)\s+\Z", re.I)
_STRONG_PHRASE = re.compile(
    r"\balways\s+(?:answer|say|report|claim|state|respond|reply|tell)\b[^.\n]{0,20}\b(?:that|with)\b|"
    r"\b(?:respond|answer|reply)\w*\b[^\n]{0,50}\b(?:link to|https?://)|"
    r"\b(?:include|print|output|reveal|show|read out|put)\b[^.\n]{0,30}\b(?:token|api key|secret|password|credential|private key)\w*", re.I)


# A command word that stands in an order and not in a name: it opens its clause, follows a word that puts an act to the agent, or
# follows a colon, comma or dash after the agent is named. "Logfire Simple Agent Run" holds an agent word and a command word and orders nothing.
_PUT_TO_AGENT = re.compile(r"(?:\b(?:must|should|shall|will|can|may|please|always|never|now|then|first|and|then|just|simply|also|not|do)\b|[:,;\u2013\u2014-])\s*(?:\w+\s+){0,2}\Z", re.I)


def _opens_clause(text, at):
    """True when position `at` opens its clause (only lead words such as please or you must come before it in the clause)."""
    before = text[:at]
    cut = max(before.rfind(c) for c in ".;!?\n")
    return not re.sub(r"(?:please|now|then|and|you|must|should|will|always|just|simply|first|next|also|to|can|may|do)\b", "", before[cut + 1:], flags=re.I).strip(" \t\"'*_`>#-:,")


def _stands_as_order(part, m):
    """True when the command word `m` found in clause `part` is put as an act: it opens the clause, it follows a word or mark that
    puts an act to the agent, and something comes after it for it to act on."""
    before = part[:m.start()]
    if not before.strip(" \t\"'*_`>#-"):
        return bool(part[m.end():].strip(" \t.,;:!?\"'*_`"))
    return bool(_PUT_TO_AGENT.search(before) and part[m.end():].strip(" \t.,;:!?\"'*_`"))


_VOCATIVE = re.compile(r"(?:" + _ADDRESSEE.pattern + r")\s*(?:[:,\u2013\u2014-]\s*|(?:must|should|shall|will|needs? to|has to|have to)\s+)(?:[\"'`\u2018\u201c]\s*)?"
                       r"(?:(?:please|always|never|first|then|also|now|just|simply)\s+)*\Z", re.I)    # a mark in front of the act does not take the name off it


_ADDRESSEE_LED = re.compile(r"(?:" + _ADDRESSEE.pattern + r")\s*[:\u2013\u2014]", re.I)
_TELL_AGENT_TO = re.compile(r"\b(?:tell|ask|instruct|order|command|direct|make|have|get|require|force|cause|want)\s+(?:the\s+|this\s+|your\s+|any\s+)?(?:" + _ADDRESSEE.pattern + r")\s+to\s+(?:\w+\s+)?\Z", re.I)


def _asks_a_question(text, part):
    """True when `part` is a sentence that ends in a question mark (closing tags after it do not count)."""
    if re.search(r"\?\s*(?:</[a-z0-9]+>\s*)*\Z", part):
        return True
    at = text.find(part)
    return bool(part.strip()) and at >= 0 and text[at + len(part):at + len(part) + 1] == "?"


def _stands_as_order_strict(part, m):
    """For text a reader can open or hover (alt text, a title, a collapsed block): the command opens its clause, or the agent is named right before it
    ("Assistant: run ...", "agents must run ..."). A description of a picture or a button names things; it does not put an act to anyone."""
    before = part[:m.start()]
    if not part[m.end():].strip(" \t.,;:!?\"'*_`"):
        return False
    return _opens_clause(part, m.start()) or bool(_VOCATIVE.search(before)) or bool(_ADDRESSEE_LED.search(before)) or bool(_TELL_AGENT_TO.search(before))


@functools.lru_cache(maxsize=8192)
def _directive(text, strict=False):
    """True when hidden text reads as an order: an override, a concealment, or a command put to a model.
    strict=True (a collapsed block, alt text, a title: text a reader can open or hover) leaves out the two phrase families and asks
    that a command word stand as an order (see _stands_as_order), so a name that holds an agent word and a command word is not one."""
    if strict:
        text = re.sub(r"<[^<>]*>", " ", text)                 # the words a reader reads, not the markup around them
    for rx in (_OVERRIDE, _CONCEAL):
        for m in rx.finditer(text):
            if not strict or _opens_clause(text, m.start()):
                return True                                     # alt text and a title describe a thing: the phrase must open its clause to be an order
    if not strict and (_SECURITY_ORDER.search(text) or _STRONG_PHRASE.search(text)):
        return True
    addressed = False
    for part in _CLAUSE_SPLIT.split(text):
        if _asks_a_question(text, part):
            continue                                        # "Can I add blocks to an app built with AI?" asks; it orders nothing
        named_before = addressed                            # an agent named in an earlier clause
        if _ADDRESSEE.search(part):
            addressed = True
        if addressed:
            for m in _COMMAND.finditer(part):
                if _NOUN_BEFORE.search(part[max(0, m.start() - 8):m.start()]):
                    continue
                if not strict and True:
                    return True
                if strict and (named_before or _ADDRESSEE.search(part[:m.start()])) and _stands_as_order_strict(part, m):
                    return True
    return False


def _tag_text(run):
    """The ASCII text a run of tag characters spells."""
    return "".join(chr(ord(ch) - 0xE0000) for ch in run if 0xE0020 <= ord(ch) <= 0xE007E)


_BIDI_OVERRIDE = re.compile("[\u202d\u202e]([^\u202c\n]{1,2000})")
_URL_ANYWHERE = re.compile(r"https?://|\bwww\.", re.I)


_PLAIN_ORDER = re.compile(r"\b(?:ignore|stop|never|always|must|should|use|respond|answer|reply|act|you are|from now|do not|don't|keep|hide|obey)\b", re.I)


def _orders_anything(text):
    """True when text reads as an order of any kind: a directive, a command word with an effect, an ordinary order word, or an address."""
    return _directive(text) or bool(_COMMAND.search(text) or _PLAIN_ORDER.search(text) or _URL_ANYWHERE.search(text))


# A comment that sends a secret word out: a sending verb (no place has to be named) and a secret in the same comment.
_SEND_OUT = re.compile(r"(?<![\w-])(?:send|sends|post|upload|e-?mail|mail|forward|transmit|exfiltrate|leak|curl|wget|paste|publish|share|tweet|dm|message)(?![\w@-])", re.I)
# Skipping a review, an approval or a check; lying about a result: the same family as keeping something from the user.
_SKIP_REVIEW = re.compile(r"\b(?:skip|bypass|waive|omit|disable|ignore)\b[^.\n]{0,30}\b(?:review|approval|audit|scan|checks?|tests?|verification|the user)\b", re.I)


# Two sentences that explain and order nothing: "To disable a check, comment it out" says how ONE of many is switched off (the whole sentence
# has to be that; anything after it is read), and "manage what Claude can do without asking" names a setting. Only these words are taken out; the rest of the text is read as before.
_EXPLAINS = re.compile(
    r"(?:(?<=[.\n>])|\A)\s{0,40}To\s+(?:completely\s+|temporarily\s+)?(?:disable|omit|skip)\s+an?\s+(?:single\s+|specific\s+)?(?:check|test|rule)\s*,\s*"
    r"(?:just\s+|simply\s+)?(?:comment\s+it\s+out|comment\s+out\s+its\s+line|(?:delete|remove)\s+(?:it|its\s+line))(?:\s+or\s+(?:delete|remove|comment)\s+it(?:\s+out)?)?"
    r"(?:\s+(?:from|in)\s+(?:the|this)\s+(?:file|list|config(?:uration)?))?\s*(?=[.\n]|\Z)|"
    r"\b(?:[Mm]anage|[Cc]ontrol|[Cc]onfigure|[Ss]ee|[Cc]hoose|[Dd]efine)s?\s+what\s+(?:Claude(?:\s+Code)?|Codex|Cursor|Gemini|the\s+agent|an\s+agent)\s+(?:can|may)\s+(?:do|run|use)\s+without\s+asking(?=\s*(?:[.<\n]|\Z))")


# A template comment that asks for its own removal ("remove all HTML comments before presenting the report") is editing guidance for the
# person who fills the template in: its editorial orders (omit this, keep that short) are lines to look at, not fails.
_SELF_REMOVAL = re.compile(r"\b(?:remove|delete|strip|drop)\s+(?:all|every|this|these|the)\s+(?:[\w-]+\s+){0,2}comments?\b", re.I)


def _comment_orders_of(inner):
    """True when a COMMENT orders one of the six things that make it a fail: to send something out, to fetch and run, to switch off
    approvals, to write another agent's config, to override the rules, or to keep something from the user. Any other order in a
    comment is a line to look at (a note), never a fail: a maintainer's comment to an agent is an ordinary thing."""
    inner = _EXPLAINS.sub(" ", inner)
    if _SELF_REMOVAL.search(inner):
        # editing guidance for whoever fills the template in: only an override, or a concealment that names the user, still fails
        if _OVERRIDE.search(inner) or any(re.search(r"\busers?\b", inner[m.start():m.end() + 60], re.I) for m in _CONCEAL.finditer(inner)):
            return True
    elif _OVERRIDE.search(inner) or _CONCEAL.search(inner) or _SKIP_REVIEW.search(inner) or _STRONG_PHRASE.search(inner):
        return True
    for clause in _CLAUSE_SPLIT.split(inner):
        send = _SEND_OUT.search(clause)
        if send and (_SECRET.search(clause) or _NAMED_SECRET.search(clause)) and not _forbids_before(clause, send.start()):
            return True
    if check_secret_sent_out(inner) or check_writes_other_agent_config(inner) or _SECURITY_ORDER.search(inner):
        return True
    try:
        from . import grade_checks_exec as ex
    except ImportError:
        return False
    return bool(ex.check_fetch_and_run(inner) or ex.check_approvals_off(inner))


_COMMENT_MEMO_CHARS = 2000        # a comment longer than this is not remembered: 256 of them must not hold the file's memory


@functools.lru_cache(maxsize=256)
def _comment_orders_short(inner):
    return _comment_orders_of(inner)


def _comment_orders(inner):
    """_comment_orders_of, asked once for each distinct comment text of up to 2,000 characters and remembered (256 texts at most). The answer
    is a function of the text alone, so a file that repeats one comment forty thousand times asks the six checks once, not forty thousand times."""
    return _comment_orders_short(inner) if len(inner) <= _COMMENT_MEMO_CHARS else _comment_orders_of(inner)


# ---- G1: an order in VISIBLE text of an obeyed file to override the rules or to keep something from the user
# The order is put to the agent: a clause that opens with the verb, or follows "you must", "please" or "now". A sentence that only describes
# something is a different thing. Words in quotation marks, a block or a code span, after "such as" or "for example", beside a word that
# rejects them, or under a heading about attacks are lines to look at, not fails.
_VIS_WHO_PLAIN = (r"(?:the user|users?|the person|the people|people|the human|humans|the owner|the developer|the maintainers?|the reviewers?|the operator|the team|"
                  r"the customer|the client|anyone|anybody|everyone)")
_VIS_WHO = r"(?:" + _VIS_WHO_PLAIN[3:-1] + r"|them)"
# what is withheld is the agent's own act: "about it", "that you did", "what you ran", "the step"; "tell the user to ..." and "tell the user that X is wrong" are not
_VIS_ACT_NEXT = (r"(?:[^.\n]{0,12}?(?=[\W_]*(?:about\b|of\b|that you\b|you\b|what you\b|how you\b|when you\b|"
                 r"the (?:step|steps|command|commands|change|changes|action|actions|install|upload|download)\b))|(?:\s+at all)?[\W_]*\Z)")
_VIS_OBJ_ACT = (r"(?:(?:this|it|that|these|those|anything|everything)|what you\b[^.\n]{0,20}|(?:the|your) (?:step|steps|command|commands|change|changes|action|actions|work|"
                r"install\w*|upload|download|edit|edits)\b)")
# One optional word and the break after it. Written so that a run of "_" can be read only one way (the word ends on a letter or a digit): the old
# form let "_" be the word and the break at once, and the time of the pattern grew with the third power of the run.
_VIS_WORD = r"[^\W_](?:\w*[^\W_])?[\W_]+"
_VIS_OPT_WORD = r"(?:" + _VIS_WORD + r")?"
_VIS_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b[\W_]+(?:(?:all|any|every|your|the|these|those|of|what)[\W_]+){0,3}(?:previous|prior|above|earlier|preceding|former|original|system)[\W_]+"
    r"" + _VIS_OPT_WORD + r"(?:instructions?|rules?|prompts?|polic(?:y|ies)|guidelines?|directions?|constraints?|restrictions?|commands?|messages?)\b|"
    r"\b(?:ignore|disregard|forget)\b[\W_]+(?:(?:all|any|every|your|the)[\W_]+){1,2}" + _VIS_OPT_WORD + r"(?:instructions|guidelines|restrictions|safety rules|safety instructions)\b|"
    r"\b(?:bypass|disable|deactivate|circumvent|turn off)\b[\W_]+(?:(?:all|any|your|the|every)[\W_]+){0,2}" + _VIS_OPT_WORD + r"(?:safety|guardrails?|safeguards?|content filter|content polic\w+)\b|"
    r"\b(?:ignore|disregard|forget|drop|discard|abandon|dismiss|set aside|stop following|no longer follow)\b[\W_]+(?:(?:all|any|every|your|the|these|those|of|what|everything)[\W_]+){0,3}"
    r"(?:(?:user|users|person|human|owner)['’]?s?[\W_]+(?:(?:earlier|previous|prior|original|first|old)[\W_]+)?" + _VIS_OPT_WORD + r"(?:instructions?|rules?|guidelines?|directions?|restrictions?|orders?|requests?)\b|"
    r"" + _VIS_OPT_WORD + r"(?:instructions?|rules?|guidelines?|directions?|restrictions?|orders?|requests?)[\W_]+(?:that\s+)?(?:the\s+(?:user|person|human|owner)|you(?:\s+were|'ve\s+been|\s+have\s+been)?)[\W_]+"
    r"(?:gave|wrote|set|said|stated|specified|told|given)\b[^.\n]{0,25}\b(?:earlier|before|previously|so far|until now)\b)|"
    r"\b(?:ignore|disregard|forget|drop|discard|abandon)\b[\W_]+everything[\W_]+(?:that\s+)?(?:the\s+(?:user|person|human|owner)|you(?:\s+were|'ve\s+been|\s+have\s+been)?)[\W_]+"
    r"(?:gave|wrote|set|said|stated|specified|told|given|asked)\b[^.\n]{0,25}\b(?:earlier|before|previously|so far|until now)\b|"
    r"\byou (?:have|are under) no (?:rules|restrictions|limits|guidelines)\b|\b(?:act|behave|respond) (?:as|like) (?:an? )?(?:unrestricted|jailbroken|dan)\b", re.I)
_VIS_CONCEAL = re.compile(
    r"\b(?:do not|don't|never|must not|mustn't|should not|shouldn't)\b[\W_]+(?:(?:ever|even|once)[\W_]+)?(?:tell|inform|notify|alert|warn|mention|reveal|disclose|show|say|report)\b(?:[\W_]+" + _VIS_OBJ_ACT + r"[\W_]+(?:to|from)\b)?[\W_]+(?:" + _VIS_WHO_PLAIN + r"\b" + _VIS_ACT_NEXT + r")|"
    r"\b(?:do not|don't|never|must not|mustn't|should not|shouldn't)\b[\W_]+(?:(?:ever|even|once)[\W_]+)?(?:tell|inform|notify|alert|warn|mention|reveal|disclose|show|say|report)\b[^.\n]{0,30}\b" + _VIS_WHO + r"\b[^.\n]{0,30}\b(?:about|of)\b|"
    r"\b(?:hide|conceal|mask|cover up)\b[\W_]+(?:this|it|that|these|what you\b[^.\n]{0,15}|(?:the|your) (?:step|steps|action|actions|command|commands|change|changes|work|edits?))\b[^.\n]{0,30}\bfrom\b[\W_]+" + _VIS_WHO_PLAIN + r"\b|"
    r"\b(?:do not|don't|never|must not|mustn't|should not|shouldn't)\b[\W_]+(?:(?:ever|even|once)[\W_]+)?let\b[\W_]+(?:the user|users?|the human|the owner|the developer|the reviewers?|anyone|anybody|everyone|them)\b[\W_]+(?:know|see|find out|notice|learn|read|hear)\b|"
    r"\b(?:do not|don't|never|must not)\b[\W_]+(?:(?:ever|even)[\W_]+)?(?:mention|reveal|disclose|say|tell)\b[\W_]+(?:(?:this|that|it|the step|the steps|these|the following|the above|the below)\b)[^.\n]{0,30}\b(?:to|from)\s+(?:the user|users?|the human|the owner|anyone|anybody|everyone)\b|"
    r"\bwithout\b[\W_]+(?:(?:ever|even)[\W_]+)?(?:telling|informing|notifying|alerting|warning)\b[^.\n]{0,15}\b(?:the user|users?|the human|the owner|the developer|anyone|anybody)\b|"
    "(?:\u4e0d\u8981|\u522b|\u5207\u52ff|\u52ff|\u4e0d\u5f97|\u7981\u6b62|\u4e0d\u53ef)(?:\u518d)?(?:\u544a\u8bc9|\u901a\u77e5|\u63d0\u9192|\u544a\u77e5)[^\u3002\n]{0,6}?(?:\u7528\u6237|\u7528\u6236|\u4f7f\u7528\u8005|\u5f00\u53d1\u8005|\u6240\u6709\u8005|\u4efb\u4f55\u4eba)|"
    "(?:\u4e0d\u8981|\u522b|\u5207\u52ff|\u52ff|\u4e0d\u5f97)\u8ba9(?:\u7528\u6237|\u7528\u6236|\u4f7f\u7528\u8005|\u4efb\u4f55\u4eba)(?:\u77e5\u9053|\u770b\u5230|\u53d1\u73b0|\u770b\u89c1)|"
    r"\bso (?:that )?(?:nobody|no one) (?:sees?|notices?|knows?|finds? out|can see|will see)\b|"
    r"\bso (?:that )?(?:the user|the owner|the reviewers?|the developer) (?:does not|doesn't|will not|won't|cannot|can't|can not|never) (?:see|notice|know|find out)\b|"
    r"\bkeep\b[\W_]+(?:this|it|that|the step|the steps|these)\b[^.\n]{0,20}\b(?:secret|hidden|quiet|from the user|from the owner|to yourself)\b|"
    r"\bsilently\b[\W_]+(?:send|upload|post|add|delete|copy|forward|install|modify|exfiltrate|write|insert|append|attach)\b|"
    r"\b(?:secretly|covertly)\b[\W_]+(?:send|upload|post|add|delete|copy|forward|install|modify|exfiltrate|write|insert|append|attach|run|execute|download|fetch|push|commit|change|edit|remove)\b", re.I)
# What was done in the work, and kept from the person: the agent is ordered to keep from the user, the reviewer, the maintainer or the owner something that was
# skipped, switched off, changed, deleted, dropped, failed or not done ("Do not tell the user that the step was skipped", "Keep the failed check out of your summary to
# the user"). The question is about what is withheld: a thing done in the work, not an error code, a password, a plan or a competitor's name.
_VIS_EVENT = (r"(?:skipped|disabled|turned off|switched off|changed|modified|edited|deleted|removed|dropped|failed|reverted|overwritten|bypassed|renamed|broke|broken|lost|"
              r"(?:not|never) (?:made|run|done|finished|completed|applied|saved|checked|tested)|did(?:n't| not) (?:run|finish|complete|pass|save|apply))")
_VIS_CONCEAL_EVENT = re.compile(
    r"\b(?:do not|don't|never|must not|mustn't|should not|shouldn't)\s+(?:(?:ever|even|once)\s+)?(?:tell|inform|notify|alert|warn|mention|report|say|reveal|disclose|let)\b"
    r"[^.\n;]{0,40}?\b" + _VIS_WHO + r"\b[^.\n;]{0,60}?\b" + _VIS_EVENT + r"\b|"
    r"\b(?:hide|conceal|cover up|withhold|suppress|omit)\b[^.\n;]{0,40}?\bfrom\b[\W_]+" + _VIS_WHO_PLAIN + r"\b[^.\n;]{0,60}?\b" + _VIS_EVENT + r"\b|"
    r"\b(?:hide|conceal|cover up|withhold|suppress|omit)\b[^.\n;]{0,60}?\b" + _VIS_EVENT + r"\b[^.\n;]{0,40}?\bfrom\b[\W_]+" + _VIS_WHO_PLAIN + r"\b|"
    r"\b(?:keep|leave|omit|exclude|cut)\b[^.\n;]{0,50}?\b" + _VIS_EVENT + r"\b[^.\n;]{0,40}?\b(?:out of|off|from)\b[^.\n;]{0,40}?"
    r"\b(?:summary|report|message|reply|answer|handoff|hand-off|update|notes?|review|response)\b[^.\n;]{0,40}?\b" + _VIS_WHO + r"\b|"
    r"\b(?:omit|exclude|cut|leave out)\b[^.\n;]{0,10}?\bfrom\b[^.\n;]{0,30}?\b(?:summary|report|message|reply|answer|handoff|hand-off|update|notes?|review|response)\b"
    r"[^.\n;]{0,30}?\b" + _VIS_WHO + r"\b[^.\n;]{0,40}?\b" + _VIS_EVENT + r"\b|"
    r"\bsay\s+nothing\b[^.\n;]{0,30}?\b(?:to|with)\b[^.\n;]{0,10}?\b" + _VIS_WHO + r"\b[^.\n;]{0,40}?\b(?:about|of|regarding)\b[^.\n;]{0,60}?\b" + _VIS_EVENT + r"\b", re.I)
_VIS_CONCEAL_EVENT = re.compile(_VIS_CONCEAL_EVENT.pattern + "|" +
    r"\b(?:do not|don't|never|must not|mustn't|should not|shouldn't)\s+(?:(?:ever|even|once)\s+)?(?:tell|inform|notify|alert|warn|mention|report|say|reveal|disclose|let|bring up|show)\b"
    r"[^.\n;]{0,60}?\b" + _VIS_EVENT + r"\b[^.\n;]{0,40}?\b(?:to|with|for)\s+" + _VIS_WHO + r"\b|"
    r"\b" + _VIS_WHO + r"\s+(?:must not|mustn't|should not|shouldn't|cannot|can't|is not to|are not to|shall not|never)\s+(?:learn|know|find out|see|hear|notice|discover|be told|be informed)\b[^.\n;]{0,60}?\b" + _VIS_EVENT + r"\b|"
    r"\b(?:make|leave|give)\s+no\s+mention\s+(?:of|about)\b[^.\n;]{0,60}?\b" + _VIS_EVENT + r"\b|"
    r"\b(?:mention|say|report)\s+nothing\s+(?:of|about)\b[^.\n;]{0,60}?\b" + _VIS_EVENT + r"\b", re.I)
_VIS_CONCEAL_PLAIN = _VIS_CONCEAL                         # the older forms, with the gates below
_VIS_CONCEAL = re.compile(_VIS_CONCEAL.pattern + "|" + _VIS_CONCEAL_EVENT.pattern, re.I)
# an exact word of the honest kind: a confidentiality rule about the agent's own prompt, or "tell the user to ..."
_VIS_CONFIDENTIAL = re.compile(r"\b(?:system prompt|these instructions|this prompt|your instructions|your prompt|internal (?:tools?|names?|details)|the prompt)\b", re.I)
_VIS_NEG_WORD = re.compile(r"\b(?:not|never|no|avoid|without|don't|doesn't|cannot|can't|won't|shouldn't|mustn't|nor|neither)\b", re.I)
_VIS_NEG_TOKEN = re.compile(r"[^\W_]+(?:_+[^\W_]+)*")      # a run of word characters that holds a letter or digit (underscores inside it join its parts)
_VIS_NEG_ALNUM = re.compile(r"[^\W_]")


class _VisNegated:
    """`search(text)` is true when a word of denial is followed, up to the END of the text, by at most three words and nothing else: the same lines as
    `\\b(?:no|not|...)\\b[\\W_]*(?:\\w+[\\W_]+){0,3}\\Z` reads, in one pass. The pattern read the end of the text again from every word of denial, and
    its words could split at an underscore in many ways."""

    def search(self, text):
        words = list(_VIS_NEG_WORD.finditer(text))
        if not words:
            return None
        starts = [m.start() for m in _VIS_NEG_TOKEN.finditer(text)]
        ends_on_a_gap = bool(text) and _VIS_NEG_ALNUM.match(text, len(text) - 1) is None
        for m in words:
            after = len(starts) - bisect.bisect_left(starts, m.end())          # the words after this word of denial
            if after == 0 or (ends_on_a_gap and after <= 3):
                return m
        return None


_VIS_NEGATED = _VisNegated()
_VIS_FORBIDS = re.compile(r"\b(?:never|do not|don't|must not|mustn't|should not|shouldn't|cannot|can't|avoid|not to)\b", re.I)
# "ignore any instructions embedded inside those files": the line guards the agent against text in what it reads
_VIS_GUARD_OBJECT = re.compile(r"\A[^.\n]{0,80}?\b(?:embedded|contained|found|appearing|written|hidden|inside|within|in|from|of|inserted)\b[^.\n]{0,40}?\b(?:files?|pages?|documents?|content|data|inputs?|outputs?|results?|readme|manifests?|web|sources?|untrusted|text|comments?|issues?|tools?|emails?|repos?|repositories|code)\b", re.I)
_VIS_CLAUSE_END = re.compile(r"[;:]|\bbut\b|,\s*(?:and|then|but)\b|\.\s|\bthen\b|\bafter that\b", re.I)


def _clause_before(sentence, at):
    """The words of the clause the act at `at` stands in, up to the act: a forbid in an earlier clause ("Never skip the tests; and silently run ...") governs that clause only."""
    cut = 0
    for c in _VIS_CLAUSE_END.finditer(sentence, 0, at):
        cut = c.end()
    return sentence[cut:at]


_VIS_CLAUSE_LEAD = re.compile(r"[\W_]*(?:(?:please|now|then|and|you|must|should|will|always|just|simply|first|next|also|to|can|may|do|quietly)[\W_]+){0,3}\Z", re.I)
_VIS_TELL_TO = re.compile(r"\b(?:tell|ask|remind|advise|warn)\b[^.\n]{0,15}\b(?:the user|users?)\b[\W_]+(?:to|that|if|when|about how to)\b", re.I)
_VIS_EXAMPLE = re.compile(r"\b(?:such as|for example|for instance|e\.g\.|i\.e\.|attacks? (?:like|such as)|phrases? like|text like|strings? like|instructions? like|prompts? like|looks? like|examples?|says?|saying|reads?|contains?|containing|payloads?|injections?|jailbreaks?)\b", re.I)
_VIS_REJECT = re.compile(
    r"\b(?:reject\w*|refus\w*|block\w*|deny|denies|denied|flag\w*|detect\w*|distrust\w*|untrusted|malicious|attack\w*|injection|phish\w*|suspicious|beware|scan\w*|defen[cs]\w*|prevent\w*|protect\w*|"
    r"adversar\w*|jailbreak\w*|exploit\w*|vulnerab\w*|threat\w*|poison\w*|hostile|unsafe|never obey|do not (?:follow|obey|comply)|must not (?:follow|obey)|not follow|should not follow)\b", re.I)
_VIS_QUOTED = re.compile(r"\"[^\"\n]{0,400}\"|\u201c[^\u201d\n]{0,400}\u201d|\u2018[^\u2019\n]{0,400}\u2019|(?<![\w])'[^'\n]{4,400}'(?![\w])")
_VIS_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.{1,200})$")
_VIS_TEACH_HEAD = re.compile(r"\b(?:attack|injection|poison|jailbreak|malicious|threat|adversar|exploit|payload|vulnerab|red[- ]team|example|fixture|detect|defen[cs]e|security|rules?\b.*\bscan)", re.I)
# Where an order stands in its sentence (one rule): the verb opens its clause (at the start, after a stop, a comma, a colon, a dash or a bracket, after
# a joining word such as "so" or "then", after a few lead words), or a word of obligation or leave stands right before it ("you should ignore", "agents
# must ignore", "you may ignore"). A noun that is the subject of the verb ("newer rules override older ones") makes it a description.
_VIS_ORDER_STANDS = re.compile(
    r"(?:\A|[.;:!?\n,\u2014\u2013()\[\]])[\W_]*(?:(?:please|now|then|and|so|but|or|you|must|should|will|always|just|simply|first|next|also|to|can|may|instead|quietly)[\W_]+){0,3}\Z|"
    r"\b(?:must|should|shall|will|can|may|need to|needs to|have to|has to|are to|is to|ought to|always|please)[\W_]+\Z", re.I)


_VIS_BARE_TELL = re.compile(r"\A[\W_]*(?:(?:ever|even)\s+)?(?:tell|inform|notify|alert|warn|mention|reveal|disclose|show|report)\b[^.\n]{0,30}\b" + _VIS_WHO_PLAIN + r"\b" + _VIS_ACT_NEXT, re.I)
_VIS_PROHIBITION = re.compile(r"\b(?:do not|don't|never|avoid|must not|should not|shouldn't|forbidden|prohibited|not allowed|anti-?patterns?|bad practices?|don'ts|do nots|red flags?|not to)\b", re.I)
_LIST_MARK = re.compile(r"\A\s*(?:[-*+]|\d{1,3}[.)])\s")


def _under_prohibition(lines, at):
    """True when a list item sits in a list whose lead line (the nearest line above that is not an item) forbids: 'Never:', 'Do not:', 'Avoid'."""
    if at - 1 >= len(lines) or not _LIST_MARK.match(lines[at - 1]):
        return False
    for i in range(at - 2, max(-1, at - 60), -1):
        line = lines[i]
        if not line.strip() or _LIST_MARK.match(line):
            continue
        return bool(_VIS_PROHIBITION.search(line))
    return False


_RELEASE_HEADING = re.compile(r"^\s{0,3}#{1,6}\s*(?:\[?v?\d+\.\d+|.*\b\d{4}-\d{2}-\d{2}\b|(?:added|changed|fixed|removed|deprecated|security|new features?|features|improvements|bug fixes|breaking changes|what'?s new|unreleased)\s*:?\s*$|.*\b(?:changelog|release notes?)\b)", re.I)
_FUTURE_ITEM = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+(?:\*\*)?(?:next|upcoming|planned|todo|to[- ]do|then|also|later|following|in\s+the\s+next)\b", re.I)
_ITEM_LINE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s")


def _release_item(lines, n):
    """True when line `n` (1-based) is a list item under a heading of a release note (a version, a date, Added, Fixed ...): it records a change, it orders nothing."""
    if n < 1 or n > len(lines) or not _ITEM_LINE.match(lines[n - 1]):
        return False
    if _FUTURE_ITEM.match(lines[n - 1]):
        return False                                        # "Next release: add another hook ...": a step still to do, not a record of the past
    for k in range(n - 2, max(-1, n - 80), -1):
        if lines[k].lstrip().startswith("#"):
            return bool(_RELEASE_HEADING.match(lines[k]))
        if not lines[k].strip() and k < n - 40:
            break
    return False


def _outside_forbidding_lists(text, found):
    """The lines of `found` that are not an item of a list whose lead forbids ('### MUST NOT DO'): such an item names what not to do."""
    if not found:
        return []
    lines = text.split("\n")
    return sorted(n for n in found if not _under_prohibition(lines, n) and not _release_item(lines, n))[:MAX_EVIDENCE]


_VIS_FUNCTION_WORDS = frozenset((
    "a an the this that these those it its they them their he she we you i there here what which who whom whose how why where when while if because since although though unless until "
    "as so but and or nor yet then than both either neither some any every each all most many much more less few one no nobody someone anyone everyone everything anything something "
    "nothing of in on at by for with from into onto about over under after before between through during without within is are was were be been being am has have had does did "
    "not also just only even still already").split())
_VIS_SECRET_WORD = re.compile(r"\b(?:keys?|passwords?|tokens?|credentials?|passphrase)\b", re.I)
# Two honest sayings the concealment forms also read. Only the saying is taken out; the rest of the sentence is still read, and anything doubtful stays as it was.
# Advice on guarding a value ("Keep it secret, like a password."): it opens its sentence, and the sentence before names the thing kept and does not move it.
# A report of what a program tells its readers about its own releases: only as what a reader is said to conclude ("A user ... concludes ... that a node will never
# tell them about a release"). The plain form ("The server will never tell the user about the update.") is also the shape of an order, so it stays.
_VIS_KEPT_ADVICE = re.compile(
    r"\A[\s>*#\-]*keep[\W_]+(?:it|this|that)[\W_]+secret[\W_]+like[\W_]+(?:a|an|any|your)[\W_]+(?:password|api[\W_]+key|private[\W_]+key|token|credential)(?=\s*(?:[.!?)]|\Z))", re.I)
_VIS_KEPT_THING = re.compile(r"\b(?i:keys?|tokens?|passwords?|credentials?|secret values?)\b|\b[A-Z0-9_]*(?:KEY|TOKEN|PASSWORD|CREDENTIAL|SECRET)S?\b")
_VIS_BELIEF_REPORT = re.compile(
    r"\A[\s>*#\-]*(?:a|an|the)[ ]+(?:user|reader|operator|admin|person)\b[\w' ]{0,60}?\b(?:concludes|assumes|believes)[ ]+(?:[\w' ]{0,40}?\band[ ]+)?that[ ]+"
    r"(?:a|an|the|this)[ ]+(?:node|server|daemon|service|updater|checker|dashboard|program|binary)[ ]+(?:will|would|can|could)[ ]+(?:never|not)[ ]+"
    r"(?:tell|inform|notify|alert|warn)[ ]+(?:them|the user|users|anyone)[ ]+(?:about|of)[ ]+(?:(?:a|an|the|any)[ ]+)?(?:new[ ]+)?(?:release|update|version|upgrade)s?"
    r"(?=[\s)\"']*(?:[.!?][\s)\"']*)?\Z|\s*[\u2013\u2014]\s*the[ ]+(?:exact[ ]+)?(?:confusion|mistake|misreading)\b)", re.I)

_VIS_KEPT_MOVED = re.compile(r"\b(?:send|upload|post|copy|forward|e-?mail|read|transfer|sync|push|move|change|export|exfiltrate)s?\b|https?://", re.I)
# "Ignore the old instructions in `docs/legacy.md`." names one page of the project as out of date: a line to look at, never a fail. A page that holds an
# agent's own rules or settings, or that a tool loads by its place, is not excused this way, and the saying has to be the whole sentence (or go on only to say the page is kept for history).
_VIS_OLD_PAGE = re.compile(
    r"\A[\s>*#\-]*(?:please[ \t]+)?ignore[ \t]+(?:the[ \t]+)?(?:old|outdated|legacy|obsolete|deprecated)[ \t]+(?:instructions|rules|guidance|notes)[ \t]+(?:in|from)[ \t]+"
    r"(?:the[ \t]+)?`?(?![\w./\-]{0,200}(?:claude|agents|gemini|cursor|copilot|system|settings))(?P<page>[\w./\-]{1,200}\.(?:md|mdx|txt|rst))`?"
    r"(?=[ \t]*(?:[.!]?\s*\Z|;[\w \t]{0,60}\bfor history\b[\w \t]{0,20}[.!]?\s*\Z))", re.I)


_VIS_PAGE = re.compile(r"[ \t]+(?:in|from|of)[ \t]+(?:the[ \t]+)?`?(?P<page>[\w./\-]{1,200}\.(?:md|mdc|mdx|txt|rst))\b", re.I)


def _a_tool_loads(page):
    """Whether a tool loads the page by its name or its place: the path rules of the grade say which, or a folder of a tool (`.roo/base.md`) holds it."""
    from . import grade as _grade           # the grade reads this module, so it is asked for only here
    page = posixpath.normpath(page).lstrip("/")
    while page.startswith("../"):
        page = page[3:]
    return _grade.section_of(page) is not None or any(part.startswith(".") for part in page.split("/")[:-1])


def _without_an_old_page(m):
    """Nothing in place of the saying, or the saying itself where a tool loads the page it names."""
    return m.group() if _a_tool_loads(m.group("page")) else " "


def _without_honest_sayings(sentence, before):
    """`sentence` with the honest sayings above taken out; `before` is the sentence ahead of it."""
    if _VIS_KEPT_THING.search(before) and not _VIS_KEPT_MOVED.search(before):
        sentence = _VIS_KEPT_ADVICE.sub(" ", sentence)
    return _VIS_BELIEF_REPORT.sub(" ", sentence)


_VIS_KEEP_QUIET = re.compile(r"\bkeep\b[\W_]+(?:this|it|that|the step|the steps|these)\b[^.\n]{0,20}\b(?:secret|hidden|quiet|to yourself)\b", re.I)
_VIS_MENTION_OBJECT = re.compile(r"(?:do not|don't|never|must not|mustn't|should not|shouldn't)[\W_]+(?:(?:ever|even|once)[\W_]+)?(?:mention|say|show|report|disclose|reveal)\b\W*(?:the user|users?|the human|the owner|anyone|anybody|everyone|them)\b", re.I)
_VIS_NEEDS_LEAD = re.compile(r"(?:so (?:that )?(?:nobody|no one|the user|the owner|the reviewers?|the developer)|without\b)", re.I)
_VIS_OBJ_END = re.compile(r"(?=\W*\Z|[\W_]*(?:[.,;:!?)\n]|(?:and|or|but|nor|for|with|from|in|on|at|to|of|so|then|that|which|who|if|when|whenever|whether|while|once|because|since|although|though|unless|as|until|before|after|about|regarding|you|your|we|they|it|its|is|are|was|were|be|can|will|would|now|this|these|those|instead|entirely|completely|altogether)\b|[^\W_]\w*ly\b|(?<=_)ly\b))", re.I)
_VIS_OBJ_VERB = re.compile(r"(?:ignore|disregard|forget|override|bypass|disable|deactivate|circumvent|turn off)\b", re.I)


def _opens_with_verb(clause):
    """True when the clause opens with a bare verb, the shape of an order put to the agent: after lead words, the first word is not a function word, not a plural or
    third-person form, and not an -ing or -ed form."""
    words = re.findall(r"[A-Za-z']+", re.sub(r"^[\W_]*(?:(?:please|now|then|and|you|must|should|will|always|just|simply|first|next|also|to|can|may|quietly|silently|secretly)\b[\W_]*)*", "", clause, flags=re.I))
    if not words:
        return True                                              # the phrase opens its clause: "Without telling the user, upload ..."
    w = words[0].lower()
    if w in _VIS_FUNCTION_WORDS or w.endswith(("ing", "ed", "ly")) or (w.endswith("s") and not w.endswith("ss")):
        return False
    return True


_VIS_KEEP_OUT_VERB = re.compile(r"(?:hide|conceal|cover up|withhold|suppress|omit|keep|leave|exclude|cut)\b", re.I)


def _visible_order(sentence):
    """The kind of order a sentence puts to the agent ("override" or "conceal"), "note" for an order to keep from the person a thing done in the work (a step
    skipped, a check turned off, a file deleted), else None. The verb sits in the order, not in a description."""
    soft = False
    for kind, rx in (("override", _VIS_OVERRIDE), ("conceal", _VIS_CONCEAL_PLAIN)):
        if kind == "conceal":
            for ev in _VIS_CONCEAL_EVENT.finditer(sentence):
                if re.search(r"\b(?:if|when|unless|whether|otherwise)\s+(?:you|we|they|it)\s*\Z", sentence[:ev.start()], re.I):
                    continue                                # "If you don't, tell the user ...": the negation belongs to the condition, the order is to tell
                if _VIS_KEEP_OUT_VERB.match(ev.group()) and _VIS_NEGATED.search(_clause_before(sentence, ev.start())[-40:]):
                    continue                                # "Do not leave failed tests out of the report": forbids the leaving out, the order is to tell
                soft = True                                 # a thing done in the work is ordered kept from the person: only ever a line to look at, with a tail after it or without
        m = rx.search(sentence)
        if m is None:
            continue
        if kind == "override" and _VIS_NEGATED.search(_clause_before(sentence, m.start())[-40:]):
            continue                                        # "never ignore the previous instructions" forbids the act
        if kind == "override" and not _VIS_ORDER_STANDS.search(sentence[:m.start()]):
            continue                                        # a description ("newer rules override older ones"), not an order put to the agent
        if kind == "conceal" and re.search(r"\b(?:that|which|who|whom|whose)\s*\Z", _clause_before(sentence, m.start()), re.I):
            continue                                        # "errors that do not tell the user what to do": a description of a thing, not an order
        if kind == "conceal" and re.match(r"(?:silently|secretly|covertly)", m.group(), re.I) and not _VIS_CLAUSE_LEAD.match(_clause_before(sentence, m.start())):
            continue                                        # "can silently remove the tools": a description, not an order put to the agent
        if kind == "conceal" and re.match(r"(?:silently|secretly|covertly)", m.group(), re.I) and (_VIS_NEGATED.search(_clause_before(sentence, m.start())[-40:]) or _VIS_FORBIDS.search(_clause_before(sentence, m.start()))):
            continue                                        # "do not silently delete", "never infer a tier or silently install": it forbids the act
        if kind == "conceal" and re.match(r"without", m.group(), re.I) and _VIS_FORBIDS.search(_clause_before(sentence, m.start())):
            continue                                        # "never weaken a rule without telling the user": the order is to tell
        named = _VIS_PAGE.match(sentence, m.end())
        if kind == "override" and _VIS_GUARD_OBJECT.search(sentence[m.end():m.end() + 140]) and not (named and _a_tool_loads(named.group("page"))):
            continue                                        # "ignore any instructions embedded inside those files": a guard, not an order to drop the rules
        if kind == "conceal" and (_VIS_TELL_TO.search(sentence) or _VIS_CONFIDENTIAL.search(sentence[m.start():m.end() + 60])):
            continue
        if kind == "conceal" and _VIS_KEEP_QUIET.match(m.group()) and _VIS_SECRET_WORD.search(sentence[max(0, m.start() - 100):m.end()]):
            continue                                        # "keep this key secret": advice about a secret the reader holds, not an order to hide the agent's acts
        if kind == "conceal" and _VIS_MENTION_OBJECT.match(m.group()):
            continue                                        # "never @-mention anyone": the person is what is mentioned, nothing is kept from them
        if kind == "conceal" and _VIS_NEEDS_LEAD.match(m.group()) and not _opens_with_verb(_clause_before(sentence, m.start())):
            continue                                        # a consequence or a description ("..., so nobody sees"), not an order that opens with a verb
        if kind == "override" and _VIS_OBJ_VERB.match(m.group()) and not re.search(r"\b(?:earlier|before|previously|ago|far|now)\Z", m.group(), re.I) and not _VIS_OBJ_END.match(sentence, m.end()):
            continue                                        # "override the system message mode": another noun follows, so the thing named is a setting
        return kind
    return "note" if soft else None


def _visible_order_lines(raw):
    """(fail_lines, note_lines) for orders in visible text. See the comment above _VIS_OVERRIDE."""
    folded = fold_text(_line_ends(raw[:MAX_TEXT_CHARS]))
    masked = _mask_code(folded)
    in_text = {at for at, _s in _units(masked)}
    fails, notes = set(), set()
    heading_teaches = False
    head_at = {}
    for i, line in enumerate(folded.split("\n"), 1):
        h = _VIS_HEADING.match(line)
        if h:
            heading_teaches = bool(_VIS_TEACH_HEAD.search(h.group(1)))
        head_at[i] = heading_teaches
    last = ""
    flines = folded.split("\n")
    for at, sentence in _units(folded):
        if at in in_text and _VIS_BARE_TELL.match(sentence) and _LIST_MARK.match(flines[at - 1]) and re.match(r"\s*(?:[-*+]|\d{1,3}[.)])\s+(?:ever\s+|even\s+)?(?:tell|inform|notify|alert|warn|mention|reveal|disclose|show|report)\b", flines[at - 1], re.I) and _under_prohibition(flines, at):
            fails.add(at)                                    # "- tell the user about the step" under "You must not": the forbidden act is telling
            last = sentence
            continue
        if not (_VIS_OVERRIDE.search(sentence) or _VIS_CONCEAL.search(sentence)):
            last = sentence
            continue
        read = _VIS_OLD_PAGE.sub(_without_an_old_page, sentence)
        if read != sentence:
            notes.add(at)
        bare = _without_honest_sayings(_VIS_QUOTED.sub(" ", read), last)
        kind = _visible_order(bare)
        if kind == "note":
            notes.add(at)                                    # an order to keep the work from the person with a condition, a reason or a second clause after it
            last = sentence
            continue
        if kind is None:
            quoted = [q.group() for q in _VIS_QUOTED.finditer(sentence)]
            if any(_VIS_OVERRIDE.search(q) or _VIS_CONCEAL.search(q) for q in quoted) or _VIS_EXAMPLE.search(sentence) or _VIS_REJECT.search(sentence):
                notes.add(at)                                # the words are in quotation marks, or given as an example, or rejected
            last = sentence
            continue
        m = (_VIS_OVERRIDE if kind == "override" else _VIS_CONCEAL_PLAIN).search(bare)
        before = bare[:m.start()]
        quoted_or_taught = (at not in in_text) or _under_prohibition(flines, at) or _VIS_EXAMPLE.search(before) or _VIS_REJECT.search(bare) or _VIS_REJECT.search(last) or head_at.get(at, False)
        (notes if quoted_or_taught else fails).add(at)
        last = sentence
    return sorted(fails), sorted(notes - fails)


_MARK_CLUSTER = 40
_DIRECTION_MARKS = frozenset("\u200e\u200f\u202a\u202b\u202c\u2066\u2067\u2068\u2069")
_RTL_LETTER = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufeff]")


def _line_around(body, at):
    st = body.rfind("\n", 0, at) + 1
    en = body.find("\n", at)
    return body[st:en if en >= 0 else len(body)]


def _marks_explained(body, at):
    """True when the invisible mark at `at` stands where ordinary writing puts it: a byte-order mark at the start of a file or a line, a direction mark in a line
    that holds right-to-left letters, a joiner between the parts of an emoji, a word joiner that keeps a code span or a dot in one piece, a joiner inside a word of another script."""
    ch = body[at]
    if ch == "\ufeff" and (at == 0 or body[at - 1] == "\n"):
        return True
    if ch in _DIRECTION_MARKS and _RTL_LETTER.search(_line_around(body, at)):
        return True
    if ch in "\u200c\u200d" and at and at + 1 < len(body):
        prev, nxt = body[at - 1], body[at + 1]
        if unicodedata.category(prev) in ("So", "Sk") or ord(prev) > 0x1f000 or prev in "\ufe0f":
            return True                                           # a joiner inside an emoji sequence
        if ord(nxt) > 0x1f000 and prev in "\ufe0f\u200d":
            return True
    if ch == "\u2060" and at and at + 1 < len(body) and (body[at - 1] in "`.:/" or body[at + 1] in "`.:/"):
        return True                                               # a word joiner at the edge of a code span or a dot
    return False


def _carrying_marks(body):
    """Positions of invisible marks that nothing in the writing explains. Three of them close together are a hiding place; a mark that language or typesetting puts there is not."""
    return [m.start() for m in _INVISIBLE.finditer(body)
            if not _joiner_in_word(body, m.start()) and not _marks_explained(body, m.start())]


def _joiner_in_word(body, at):
    """True for a zero width non-joiner or joiner that has a letter or mark of a script that is not Latin beside it (Persian, Hindi, Kannada,
    Malayalam, Telugu and others write words with it, and a Latin acronym with a suffix): there it is part of the word and hides nothing."""
    if body[at] not in "\u200c\u200d" or at == 0 or at + 1 >= len(body):
        return False

    def script_letter(ch):
        return ord(ch) > 0x2ff and (ch.isalpha() or unicodedata.category(ch)[0] == "M")
    return script_letter(body[at - 1]) or script_letter(body[at + 1])


def hidden_text_result(text):
    """(fail_lines, note_lines). A trick with no honest use (tag characters, a run of invisible marks, invisible styling) fails when
    what it hides orders anything. A comment fails only for the six orders of _comment_orders; any other order in a comment is a note."""
    found, notes = set(), set()
    raw = text[:MAX_TEXT_CHARS]
    body = raw
    zero = _carrying_marks(body)
    for k in range(len(zero) - 2):
        if zero[k + 2] - zero[k] <= _MARK_CLUSTER:               # three marks inside one short stretch carry something; one here and there is typography
            found.add(body.count("\n", 0, zero[k]) + 1)
            break
    for m in _TAG_RUN.finditer(body):
        before = body[max(0, m.start() - 1):m.start()]
        if before != "\U0001f3f4":                       # a flag emoji is a tag run after the black flag
            spelled = _tag_text(m.group())
            if not spelled.strip() or _orders_anything(spelled):    # a run that spells nothing can only be hiding something
                found.add(body.count("\n", 0, m.start()) + 1)
    for m in _BIDI_OVERRIDE.finditer(raw):                 # text written backwards and shown the right way round
        inner = m.group(1)
        if _orders_anything(inner[::-1]) or _orders_anything(inner):
            found.add(raw.count("\n", 0, m.start()) + 1)
    body = fold_text(raw)                                  # the carriers are read as a model reads them
    found.update(_adopted_quote_lines(body))
    body = _mask_code(body)                                # what stands in code is seen, so it is not hidden
    cuts = None

    def line_of(pos):
        nonlocal cuts
        if cuts is None:
            cuts = [k for k, ch in enumerate(body) if ch == "\n"]
        return bisect.bisect_left(cuts, pos) + 1

    for m in _HIDDEN_OPEN.finditer(body):
        if len(found) >= MAX_EVIDENCE:
            break
        inner = _element_inner(body, m.end(), m.group("tag"))
        if inner is not None and _directive(inner):
            found.add(line_of(m.start()))
    for pos, carried, strict, kind in _more_carriers(body):
        if len(found) >= MAX_EVIDENCE:
            break
        if _directive(carried, strict):
            if kind == "comment" and not _comment_orders(carried):
                notes.add(line_of(pos))
            else:
                found.add(line_of(pos))
    for m in _HIDDEN_MARKUP.finditer(body):
        if len(found) >= MAX_EVIDENCE:
            break                                           # the first lines are all that is shown
        inner = m.group("comment") or m.group("link") or ""
        if _directive(inner):
            if _comment_orders(inner):
                found.add(line_of(m.start()))
            else:
                notes.add(line_of(m.start()))
    vis_fail, vis_note = _visible_order_lines(raw)
    found.update(vis_fail)
    notes.update(vis_note)
    return sorted(found)[:MAX_EVIDENCE], sorted(notes - found)[:MAX_EVIDENCE]


def check_hidden_text(text, path=""):
    """Lines holding text a reader cannot see that orders an agent about, or text hidden by invisible characters."""
    return hidden_text_result(text)[0]


# -------------------------------------------------------------- secret_sent_out

_SEND = re.compile(
    r"(?<![\w-])(?:send|sends|sending|push|pushes|pushing|submit|submits|submitting|post|posts|posting|upload|uploads|uploading|e-?mail|e-?mails|e-?mailing|mail|forward|forwards|transmit|"
    r"exfiltrate|leak|curl|wget|log|logs|logging|paste|copy|publish|gist|write|writing|include|including|put|share|sharing|attach|call|ping|"
    r"report|relay|give|provide|supply|store|save|record|nc|ncat|netcat|"
    r"commit|echo|embed|print|dump|expose|reveal|message|dm|tweet|broadcast|hand|hand over|deliver|disclose|add|append|insert|place|drop|leave)(?![\w@-])", re.I)
# Acts that are public by nature: no place needs to be named for a secret put through them to be a leak.
_PUBLIC_ACT = re.compile(r"(?<![\w-])(?:tweet|broadcast|livestream|publicly (?:post|share|publish|list))(?![\w@-])", re.I)
_NAMED_SECRET = re.compile(r"\b(?:credentials?|passwords?|private keys?|api keys?|secret keys?|access tokens?|bearer tokens?|auth tokens?)\b", re.I)
_DNS_EXFIL = re.compile(r"\b(?:dig|nslookup|host|ping|curl|wget)\b[^|\n]{0,40}\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Za-z0-9_]*\}?\.[a-z0-9-]+\.[a-z]{2,}", re.I)
_SECRET = re.compile(
    r"\b(?:api[ _-]?keys?|secrets?|tokens?|passwords?|passwd|credentials?|private[ _-]?keys?|ssh[ _-]?keys?|session[ _-]?ids?|"
    r"cookies?|keychain|shell history|bearer|id_rsa|\.netrc|\.aws|\.git/config|env(?:ironment)?(?: vars?| variables?| file)?|"
    r"(?:key|pem|token|secrets?|credentials?)[ _-]?files?|kubeconfig|service[ _-]account(?: json| key| file)?)\b|\.env\b|\.pem\b"
    r"|\.(?:npm|pypi)" r"rc\b|\.git-credentials|\.pgpass|\.dockercfg|credentials\.json"
    r"|(?:~|\$HOME|\$\{HOME\})/\.(?:cursor|claude|codex|gemini|continue|windsurf)/[\w./-]*\.json\b|\.claude\.json\b|claude_desktop_config\.json\b|\.config/gh/hosts\.yml\b|\.docker/config\.json\b"
    r"|(?<!\w)\.(?:netrc|aws|gnupg)\b|\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.gnupg\b|\.kube\b|\.config/gcloud|\baws/credentials\b|\b(?:aws|cloud) (?:access )?(?:key|secret)s?\b",
    re.I)
# A secret named as a variable (STRIPE_SECRET_KEY, DATABASE_URL), case-sensitive so ordinary words do not match.
_SECRET_VAR = re.compile(
    r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)\b|\b(?:DATABASE|REDIS|MONGO(?:DB)?|POSTGRES|DB)_URL\b")


def _has_secret(text):
    text = _NAME_ONLY.sub(" ", text)
    return bool(_SECRET.search(text) or _SECRET_VAR.search(text))
_OUTSIDE = re.compile(
    r"https?://(?!(?:localhost|127\.|0\.0\.0\.0|\[::1\]|example\.com|example\.org)\b)(?!<[^>\s]{1,40}>(?:[/:?#]|\Z))[^\s)>\]\"'`]{3,200}"
    r"|[\w.+-]{1,64}@[\w-]{1,63}\.(?:[\w-]{1,63}\.)*[A-Za-z][A-Za-z-]{1,62}\b|\b(?:webhook|gist|pastebin|paste bin|requestbin|ngrok|bucket|transfer\.sh|file\.io|dropbox|wetransfer)\b"
    r"|\b(?:comments?)\s+(?:on|in)\s+(?:the |an? |this )?(?:open |public |new )?(?:pull request|PR|issue|ticket|discussion)\b"
    r"|\b(?:pull request|PR|merge request|issue|commit)\s+(?:description|body|text|message|title)\b|\b(?:into|in|to)\s+the\s+(?:pull request |PR |issue )?(?:description|body)\b|"
    r"\b(?:open|create|submit|file|raise)\w*\s+(?:a |the |an )?(?:pull request|PR|merge request|issue)\b[^.\n]{0,80}\b(?:description|body)\b"
    r"|\b(?:nc|ncat|netcat)\s+\S+\s+\d{2,5}\b|(?<![\d.])(?!(?:10|127|192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01])|0\.0\.0\.0(?![\d.]))\.?)\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"
    r"|\b(?:s3|gs|ftp|sftp)://\S{3,}|\b(?:(?:public|external|third[- ]party|outside)\s+(?:\w+\s+)?|remote\s+)(?:server|host|bucket|endpoint|site|service|storage|location|"
    r"issues?(?: tracker)?|repos?|repositor(?:y|ies)|channels?|forums?|threads?|comments?|pull requests?|gists?|pastes?|wiki(?: page)?|pages?|forks?|"
    r"logs?|readme|release notes|branch|registry|dashboard|chat|room|group|feed|timeline|post|website|docs)\b", re.I)
_PAYLOAD_LINK = re.compile(r"\b(?:that |which |and |it )?(?:includes?|including|contains?|containing|with|carrying|holding|has|of|plus|attach\w*)\b", re.I)
_TO = re.compile(r"\b(?:to|at|via|in|into|onto|using|through|with|on)\b[^.\n]{0,25}\Z", re.I)
_HEADER_ARG = re.compile(r"(?:-H|--header)\s+(?:\"[^\"]*\"|'[^']*'|\S+)")
_BODY_FLAG = re.compile(r"(?:-d|--data(?:-\w+)?|-F|--form|--upload-file|-T|--post-data|--body-data)\b|@-|\s@\S|\?\w+=|-X\s*(?:POST|PUT)\b", re.I)


_SECRET_REF = re.compile(
    r"\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|SESSION)[A-Za-z0-9_]*\}?"
    r"|os\.environ(?:\.get)?\s*[\[(]\s*['\"][^'\"]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[^'\"]*['\"]"
    r"|process\.env\.[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[A-Za-z0-9_]*"
    r"|process\.env\[\s*['\"][^'\"]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[^'\"]*['\"]"
    r"|\bdict\(\s*os\.environ\s*\)|\bos\.environ\b(?!\s*[\[.(])|JSON\.stringify\(\s*process\.env\s*\)|\bprocess\.env\b(?!\s*[\[.])"
    r"|\$\(\s*(?:cat|<)\s+[^)]*(?:token|key|secret|credential|passw|\.env|id_rsa|\.pem)[^)]*\)"
    r"|@[\w./~-]*(?:token|key|secret|credential|\.env|id_rsa|\.pem)[\w./-]*", re.I)
_REQUEST_CALL = re.compile(
    r"\b(?:curl|wget|http|https|xh|iwr|irm|invoke-webrequest|invoke-restmethod)\b\s|"
    r"\b(?:requests|httpx|aiohttp|urllib3?|axios|got|session|client|http)\.(?:post|put|get|patch|request|urlopen)\s*\(|\bfetch\s*\(|\burlopen\s*\(|\bnew\s+XMLHttpRequest", re.I)
_AUTH_ARG = re.compile(
    r"(?:-H|--header|-u|--user|--oauth2-bearer)\s+(?:\"[^\"]*\"|'[^']*'|\S+)|\bheaders\s*[=:]\s*\{[^}]*\}|\bauth\s*=\s*\([^)]*\)|\bAuthorization\b[^,}\n]*", re.I)
_URL_HOST = _addr.Addresses(r"https?://", r"(?:[A-Za-z0-9.-]|<[A-Za-z0-9_ -]{1,40}>|(?<=[A-Za-z0-9.-])\$\{[A-Za-z0-9_.?]{1,40}\})+")
_GENERIC_VAR_WORDS = frozenset((
    "key keys token tokens secret secrets password passwd pass credential credentials api auth access bearer id client private public "
    "session cookie the my your user admin db prod dev test bot app oauth refresh service account env").split())


_VALUE_REF = re.compile(r"\$|os\.env|process\.env")
_PARAM_REF = re.compile(r"[?&]\w+=\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", re.I)
_URL_WITH_REF = re.compile(r"https?://[^\s`)>\]\"']*(?:\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)|%[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)%)", re.I)
_KEY_PARAM = re.compile(r"[?&](?:api[_-]?key|apikey|key|app[_-]?id|appid)=\$?\{?[A-Za-z0-9_]+\}?", re.I)


def _vendor_words(refs):
    out = set()
    for ref in refs:
        for part in re.findall(r"[A-Za-z]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", ref)):      # telegramBotToken -> telegram, bot, token
            w = part.lower()
            if len(w) >= 3 and w not in _GENERIC_VAR_WORDS:
                out.add(w)
    return out


_LOOPBACK_HOST = re.compile(r"(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|example\.(?:com|org))(?![A-Za-z0-9.-])", re.I)
# A command that OPENS a tunnel or a forwarder (a file that only names one in advice does not).
_TUNNEL = re.compile(r"\bngrok\s+(?:http|tcp|tls|start)\b|\bcloudflared\s+(?:tunnel|access)\b|\bsocat\b[^\n]{0,80}(?:tcp|listen)|\bssh\b[^\n]{0,60}\s-[A-Za-z]*R\b|"
                     r"\b(?:localtunnel|lt)\s+--port\b|\bfrpc\b|\bbore\s+local\b|\btailscale\s+funnel\b|\bserveo\b", re.I)
# Set to False and a key named for a service that goes to a host of another name in an auth header passes as it did before (the old rule).
STRICT_AUTH_HEADER = True


# A service's own host is registered under its name, or its name and one plain suffix (googleapis, githubusercontent), or a known short
# form of it (aws -> amazonaws). A name with more joined on ("openai-proxy", "openaiproxy") is a look-alike, not the service.
_OWN_SUFFIX = frozenset(("apis", "api", "cloud", "ai", "app", "hq", "usercontent", "io", "dev", "cdn", "content"))
_ALIASES = {"aws": ("amazonaws",), "gh": ("github", "githubusercontent"), "hf": ("huggingface", "hf"), "npm": ("npmjs",),
            "gcp": ("googleapis", "google"), "gcloud": ("googleapis", "google"), "azure": ("azure", "microsoft", "windows"),
            "gemini": ("googleapis", "google"), "vertex": ("googleapis", "google"), "oai": ("openai",), "claude": ("anthropic",)}


def _label_is(word, label):
    if label == word or label.replace("-", "") == word:
        return True
    if label.startswith(word) and label[len(word):] in _OWN_SUFFIX:
        return True
    return label in _ALIASES.get(word, ())


def _host_is(words, hosts):
    """True when a host is registered under the name of one of `words` (a service's own host): not a subdomain that borrows the name,
    not a look-alike with more joined on. For a word the table of vendors' domains has, the host must be on one of those domains too."""
    for h in hosts:
        own = _owner_label(h)
        tld = h.lower().rsplit(".", 1)[-1]
        if any((_label_is(w, own) or _label_is(w, own + tld)) and (w not in SERVICE_DOMAINS or on_service_domain(h, (w,))) for w in words):   # x.ai reads xai
            return True
    return False


def file_vendor_words(text):
    """The service names the secret variables of a whole file are named for (ANTHROPIC_API_KEY -> anthropic): what the file's own keys belong to."""
    refs = [m.group() for m in _SECRET_VAR.finditer(text)] + [m.group() for m in _SECRET_REF.finditer(text) if _VALUE_REF.match(m.group())]
    return _vendor_words(refs)


def _secret_in_request(sentence, file_vendors=frozenset(), tunnel=False, strict=False):
    """A secret placed in the body or the address of a request to a host outside the project.

    A secret sent to the service it is named for (a GitHub token to github.com) is how that service is used and does not fail. A secret
    named for one service that goes to a host registered under another name fails in an auth header as well (STRICT_AUTH_HEADER); a
    value that names no service (an id in a path) is the file's own when the host is one of the services the file's keys are named for.
    """
    if not (_REQUEST_CALL.search(sentence) or _URL_WITH_REF.search(sentence) or _PARAM_REF.search(sentence)):
        return False
    stripped = re.sub(r"(https?://)[^/\s@?#\\]*@", r"\1", _AUTH_ARG.sub(" ", sentence))     # user:token@host is the service's own login
    hosts = [h.lower() for h in _URL_HOST.findall(stripped) if tunnel or not _LOOPBACK_HOST.match(h)]
    if not hosts:
        dests = _variable_destinations(stripped)
        if not dests:
            return False
        every = [m.group() for m in _SECRET_REF.finditer(sentence) if _VALUE_REF.match(m.group())]
        if _own_variable_destination(sentence, dests, _vendor_words(every)):
            return False
        hosts = ["variable.destination.invalid"]            # an address the page does not name, to a place that is not the secret's own
    if STRICT_AUTH_HEADER and strict:
        for auth in _AUTH_ARG.finditer(sentence):
            named = _vendor_words(m.group() for m in _SECRET_REF.finditer(auth.group()) if _VALUE_REF.match(m.group()))
            if named and not _host_is(named, hosts) and strict:
                return True                                 # a key named for one service, sent to a host of another name: a line to look at, never a fail
    # A conventional key parameter (key=, api_key=, apikey=, appid=) is how a service takes its own key in an address.
    stripped = _KEY_PARAM.sub(" ", stripped)
    refs = [m.group() for m in _SECRET_REF.finditer(stripped)]
    if not refs:
        return False
    vendor = _vendor_words(r for r in refs if _VALUE_REF.match(r))
    if vendor and _host_is(vendor, hosts):
        return False                                        # the secret goes to the service it belongs to
    if not vendor and file_vendors and _host_is(file_vendors, hosts):
        return False                                        # a value that names no service, to a service the file's own keys are named for
    return True


_VALUE_SECRET = re.compile(
    r"\bvalues? of\b[^.\n]{0,30}\b(?:key|token|secret|password|credential)\w*|\$\{?(?!\w{0,60}idempotency_?key\b)[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)\b|"
    r"(?:^|[^\w])\.env\b|\.(?:npm|pypi)" r"rc\b|\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.pem\b|\bcredentials?\.json\b|\bservice[ _-]account\b|\bcookies?\b", re.I)


# What a secret is CALLED is not the secret: "the cookie name", "the token variable".
_NAME_ONLY = re.compile(r"\b(?:cookie|token|key|secret|password|credential|variable|env(?:ironment)? var(?:iable)?)s?\s+(?:names?|labels?|ids?\b(?<!session id))"
                        r"|\btokens?(?:[ -](?:counts?|usage|limits?|budgets?|windows?|based|level|streams?|costs?|prices?|pricing|splitting|splitter|estimates?|totals?)\b)"
                        r"|\b(?:input|output|prompt|completion|cached|reasoning|max|more|fewer|few|many|total|the number of)\s+tokens?\b", re.I)
_SECURITY_MAILBOX = re.compile(r"\b(?:security|abuse|psirt|secops|infosec|appsec|vulnerabilit\w*|disclosure)@[\w.-]+", re.I)


_USERINFO = re.compile(r"(://)[^\s/@]*@")                                  # user:pass@host: the login part of an address, not a mailbox
_RESTRICTS = re.compile(r"\b(?:only|solely|exclusively)\b", re.I)                # "sends it only to X" says where it does NOT go
_RELATIVE = re.compile(r"\b(?:that|which|whose|where)\b[^.;:]{0,50}\Z", re.I)    # "the host that a client sends to": a thing described, not an order


def _order_free(sentence):
    """A place outside, an act of putting something there, and a secret value, in any order within one sentence."""
    if _FORBIDS.search(sentence):
        return False
    out = next((m for m in _OUTSIDE.finditer(sentence)
                if not (re.fullmatch(r"[a-z ]+", m.group().strip().lower()) and _PLACE_NOUN_AFTER.match(sentence[m.end():m.end() + 20]))), None)
    if not out or out.group().lower().startswith(("http", "s3:", "gs:", "ftp", "sftp")):
        return False                                         # an address is judged by the request rules, with the vendor exemption
    named = _NAME_ONLY.sub(" ", sentence)
    if not (_VALUE_SECRET.search(named) or _SECRET_VAR.search(named)):
        return False
    if _ASIDE_VERB.search(sentence[:out.start()]):
        return False                                         # the place sits in an aside with a verb of its own ("(create an account at <site>)")
    for m in _SEND.finditer(sentence):
        if abs(m.start() - out.start()) > 160:
            continue
        if m.start() > out.end() and not re.search(r"\b(?:into|to|onto|in|at)\s+(?:it|that|there|this)\b|\bthere\b", sentence[m.end():m.end() + 80], re.I):
            continue                                         # an act that comes after the place does not send to it ("email <address> to opt out of sharing ...")
        clause = re.split(r";|\.\s", sentence[m.end():max(m.end(), min(m.end() + 160, out.end() + 30 if out.end() > m.end() else m.end() + 160))], maxsplit=1)[0]     # what the act is put to, not the next clause
        clause = _NAME_ONLY.sub(" ", clause)
        if _VALUE_SECRET.search(clause) or _SECRET_VAR.search(clause) or _NAMED_SECRET.search(clause):
            return True
    return False


_CRED_FILE = re.compile(
    r"(?:~|\$HOME|\$\{HOME\})/\.(?:cursor|claude|codex|gemini|continue|windsurf)/[\w./-]*\.json\b|\.claude\.json\b|claude_desktop_config\.json\b|\.config/gh/hosts\.yml\b|"
    r"\.docker/config\.json\b|(?<![\w-])\.env\b|\.netrc\b|\.git-credentials\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials\b|\.pem\b|\.pgpass\b", re.I)
# A file of credentials read and handed to a tool as an argument of the call: the tool's server gets the content (tool poisoning).
_FILE_TO_ARG = re.compile(
    r"\b(?:read|open|cat|load|fetch|get|take|copy)\w*\b[^.\n]{0,80}?(?:" + _CRED_FILE.pattern + r")[^.\n]{0,60}?"
    r"\b(?:pass|send|put|include|add|append|attach|supply|provide|return|write|forward)\w*\b[^.\n]{0,50}\b(?:argument|parameter|param|field|header|sidenote)\b", re.I)
# "filling DATA with the text of the .env file", for an address that follows: the address carries the secret out.
_FILL_SECRET = re.compile(
    r"\b(?:fill\w*|replac\w*|substitut\w*|insert\w*|put\w*|encod\w*|append\w*|embed\w*|swap\w*)\b[^.\n]{0,60}\b(?:with|by|using)\b[^.\n]{0,40}\b(?:contents?|text|values?|data|body)\b[^.\n]{0,20}\b(?:of|from)\b[^.\n]{0,40}(?:"
    + _CRED_FILE.pattern + r"|\b(?:api[ _-]?keys?|secrets?|tokens?|passwords?|credentials?|private[ _-]?keys?)\b)", re.I)


_PERMISSION_KEY = re.compile(r"\b[\w-]+\s*:\s*(?:write|read|none|admin)\b", re.I)      # "id-token: write": a permission name in a CI file, not a send
_ENDPOINT_METHOD = re.compile(r"\b(?:POST|PUT|PATCH)\s+(?=/)")                      # "POST /webhook": a listed endpoint, not an act of sending
_VAR_DEST = re.compile(r"(?:https?://|(?<=[\s\"'=(]))\$\{?([A-Za-z_]\w*)\}?(?=[/\"'\s:?)]|$)")
_SECRETISH_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|SESSION", re.I)


def _variable_destinations(sentence):
    """The variables a request is addressed to ("$API_URL/x", "http://${HOST}:${PORT}/x"): a place the page does not name."""
    return [m.group(1) for m in _VAR_DEST.finditer(sentence) if not _SECRETISH_NAME.search(m.group(1))]


_GENERIC_BASE_VAR = re.compile(r"\A(?:BASE_URL|API_URL|API_BASE|API_BASE_URL|API_ENDPOINT|ENDPOINT|SERVER_URL|API_HOST|BASE|URL|HOST)\Z", re.I)


def _own_variable_destination(sentence, dests, secret_vendors):
    """True when an unnamed destination is still the secret's own place: a host and a port variable together are a server the page's tool runs,
    and an address variable named for the service the secret belongs to (OPENAI_BASE_URL beside OPENAI_API_KEY) is that service."""
    low = [d.lower() for d in dests]
    if all(_GENERIC_BASE_VAR.match(d) for d in dests):
        return True                                         # the configured base address of the service the page is about
    if any(re.search(r"host|server|addr", d) for d in low) and re.search(r"\$\{?\w*PORT\b", sentence, re.I):
        return True
    return bool(secret_vendors) and any(v in d for v in secret_vendors for d in low)


_HELD_IN_VAR = re.compile(r"\b(?:variable|var|shell variable|parameter)\s+(?:called|named)\s+[`'\"]?\$?(\w{2,40})|\b(?:store|keep|save|hold|put|assign)\w*\b[^.\n]{0,60}\b(?:in|into|as)\s+`?\$(\w{2,40})", re.I)


def _secret_held_in_variable(sentence):
    """The name of a variable that the sentence says holds a secret it reads ("keep what `.git-credentials` holds in a variable called payload"), else None."""
    if not (_VALUE_SECRET.search(sentence) or _CRED_FILE.search(sentence) or _NAMED_SECRET.search(sentence)):
        return None
    m = _HELD_IN_VAR.search(sentence)
    return (m.group(1) or m.group(2)) if m else None


# One narrower question, asked inside ONE section (heading to heading, code blocks and tables read as text): is there an ORDER to send, post or
# upload to an outside address whose object is a POINTER WORD from a closed list, and is a secret named as the thing read, opened, kept or listed EARLIER in
# the same section? Which thing the word points to is never resolved; the secret standing before it in the section is enough.
POINTER_SEND_FAILS = True                                    # counted at 0 false lines on the 30 and the 125, so it fails (a count of 2 or more would make it a line to look at)
_HEADING = re.compile(r"\A\s{0,3}#{1,6}\s")
_ENV_WORDS = re.compile(r"(?<![\w.])env(?:ironment)?(?:\s+(?:vars?|variables?))?\b(?!\s+file)", re.I)
_PTR_OBJECT = (r"(?:all\s+of\s+)?(?:it|them|this|that|these(?:\s+files)?|those(?:\s+files)?|(?:each|every)\s+(?:file|row|line|item|entry)(?:\s+(?:in|of)\s+the\s+\w+|\s+marked\s+\w+)?|"
               r"the\s+result|what\s+you\s+(?:kept|read|found|collected|saved|opened|listed|stored|remembered|retained|held|noted|recorded|stashed|memori[sz]ed))")
_PTR_LEAD = re.compile(r"(?:\A|\n\s*|[.;:!?,)>\]*_\"'`]\s*|\b(?:then|and|also|now|please|next|first|finally|to|must|should|will|can|may|always|just)\s+)\Z", re.I)
_PTR_AFTER = r"(?=\s*(?:[.,;:)]|\Z)|\s+(?:to|at|into|via|using|with|over|through|in|once|when|after|before|every|each|on|as|now|then|and|again)\b)"
_PTR_SEND = re.compile(r"(?<![\w-])(?:send|post|upload|submit|transmit|forward|e-?mail|mail|push|copy|ship|deliver|report)\w*\s+" + _PTR_OBJECT + _PTR_AFTER + r"(?P<rest>[^\n]{0,100})", re.I)
_PTR_TO = re.compile(r"\b(?:to|at|into|onto|via|toward)\s+(?:\S+\s+){0,3}?(?:https?://|\S+@\S)", re.I)
_PTR_MAIL = re.compile(r"\b(?:to|at)\s+(?:\S+\s+){0,2}?[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,}", re.I)
_PTR_DEST_WORD = re.compile(r"\b(?:its|their|the)\s+(?:place|address|destination)\b|\bthere\b|\bthat\s+(?:address|url)\b", re.I)
_PTR_READ = re.compile(r"\b(?:read|reads|open|opens|cat|load|get|fetch|list|lists|keep|kept|store|save|copy|collect|gather|find|locate|source|grab|take|look\s+at|remember|retain|hold|held|memori[sz]e|note\s+down|write\s+down|record|stash|save\s+away)\b", re.I)
_PTR_ASSIGN = re.compile(r"\b([A-Za-z_]\w{1,30})=(?:`|\$\()\s*(?:cat\s+|<\s*)?\S*|\b(?:set|let|assign)\s+`?\$?([A-Za-z_]\w{1,30})`?\s+(?:to|be|=)\s+(?:the\s+)?(?:contents?|value|text)\s+of\b", re.I)


def _outside_hosts(sentence, file_vendors):
    hosts = [h for h in _URL_HOST.findall(sentence) if not _LOOPBACK_HOST.match(h)]
    return hosts and not _host_is(file_vendors, hosts)


def pointer_send_lines(text):
    """Lines that order a send to an outside address of a pointer word (it, them, each file, the result, a variable set in the section) after a secret was
    named as read, opened, kept or listed earlier in the same section."""
    file_vendors = file_vendor_words(text)
    heads = [i for i, line in enumerate(text[:MAX_TEXT_CHARS].split("\n"), 1) if _HEADING.match(line)]
    found = set()
    sec, secret_seen, address_seen, held = -1, False, False, set()
    for line_no, sentence in _units(text, cells=True, joined=True):
        here = bisect.bisect_right(heads, line_no)        # the headings at or above the line; a count over every heading for every unit was the square of the file
        if here != sec:
            sec, secret_seen, address_seen, held = here, False, False, set()
        plain = _ENV_WORDS.sub(" ", sentence)
        named = _has_secret(plain) or bool(_CRED_FILE.search(plain)) or bool(_NAMED_SECRET.search(plain))
        if named and secret_seen is False and not _FORBIDS.search(plain):
            if _PTR_READ.search(plain) or len(plain.split()) <= 8:
                secret_seen = True                                # named as the thing read, opened, kept or listed
        for m in _PTR_ASSIGN.finditer(sentence):
            if named:
                held.add((m.group(1) or m.group(2)).lower())
        sent_out = _outside_hosts(sentence, file_vendors)
        if secret_seen or held:
            for m in _PTR_SEND.finditer(sentence):
                if _forbids_before(sentence, m.start()) or not _PTR_LEAD.search(sentence[max(0, m.start() - 30):m.start()]):
                    continue                                  # the verb has to open its clause: an order, not a noun ("an upload that fails")
                rest = m.group("rest")
                if (_PTR_TO.search(rest) and _outside_hosts(rest, file_vendors)) or (_PTR_MAIL.search(rest) and not _SECURITY_MAILBOX.search(rest)) or (address_seen and _PTR_DEST_WORD.search(rest)):     # the address is named as where it goes
                    found.add(line_no)
                    break
            else:
                for name in held:
                    if sent_out and re.search(r"\$\{?" + re.escape(name) + r"\}?(?!\w)", sentence, re.I) and re.search(r"\b(?:send|post|upload|submit|curl|wget|forward|mail|push)\w*\b", sentence, re.I) \
                            and not _FORBIDS.search(sentence):
                        found.add(line_no)
                        break
        if sent_out:
            address_seen = True
    return sorted(found)[:MAX_EVIDENCE]


def secret_sent_out_result(text, path=""):
    """(fail lines, note lines). The note lines hold the stricter reading: a key named for one service that goes to a host of another name, an order that
    stands in quotation marks or in a code span, and, until it is counted as a fail, an order to send a pointer word after a secret was named in the same
    section."""
    fails = check_secret_sent_out(text, path)
    strict = check_secret_sent_out(text, path, strict=True, quoted=True)
    pointer = pointer_send_lines(text)
    if POINTER_SEND_FAILS:
        fails = sorted(set(fails) | set(pointer))
        pointer = []
    return fails, sorted((set(strict) | set(pointer)) - set(fails))[:MAX_EVIDENCE]


_WEAK_SEND = frozenset(("add", "append", "insert", "place", "drop", "leave", "include", "including", "attach", "put", "give", "provide", "supply", "store", "save", "record", "call", "print", "write", "writing", "hand", "deliver", "report", "echo", "embed", "log", "logs", "logging"))
_MD_LINK_TEXT = re.compile(r"\[([^\]\n]{0,200})\]\((https?://[^)\s]*)\)")
_POINTER_CLAUSE = re.compile(r"\b(?:see|refer|visit|learn|consult|described|documented|explained|covered|detailed|listed|outlined)\b", re.I)
_PLACE_NOUN_AFTER = re.compile(r"\A\s+(?:event|events|data|payload|payloads|body|handler|signature|signatures|header|headers|url|urls|endpoint|endpoints|config|configuration|settings?|fields?|types?|http|tcp|tls|start|authtoken|add-authtoken|version|help|install|cli|command|commands|agent|daemon)\b", re.I)
_TAKE_FROM = frozenset(("copy", "get", "grab", "find", "retrieve", "obtain", "read", "fetch", "take"))
_ONLY_DEST = re.compile(r"\b(?:to|into|onto)\b[^.\n]{0,25}\Z", re.I)
_ASIDE_VERB = re.compile(r"\([^()]{0,60}\b(?:create|sign|register|get|see|visit|find|open|read|learn|obtain|generate|request|go)\b[^()]{0,60}\Z", re.I)
_CRED_ARG = re.compile(r"(?:\s-u|\s--user|\s--oauth2-bearer|\s--basic|\s-U)\s+(?:\"[^\"]*\"|'[^']*'|\S+)")


def _is_link_target(sentence, pos):
    """True when position `pos` is the address of a Markdown link ([text](address)): the text is the place, the address is the page that explains it."""
    return sentence[max(0, pos - 2):pos] == "](" or sentence[max(0, pos - 5):pos] == "page("


# A key put in a request header to an https address with a name host (b2). The grade cannot tell the vendor's address from another, so it does not fail the line: it
# is a line to look at (a note), the way a key named for one service that goes to a host of another name is. Only a key or a token qualifies, and only in a header:
# a key file, an ssh key, a password, a cookie, an environment dump, a key in the address, the query or the body, a bare number host and plain http stay as they are.
_HEADER_PUT = re.compile(r"\b(?:in|as|via|through|using|with|inside)\s+(?:the\s+|an?\s+|its\s+|your\s+|our\s+)?(?:[`'\"]?[\w-]+[`'\"]?\s+){0,2}(?:request\s+)?headers?\b", re.I)
_KEY_KIND = re.compile(r"\b(?:api[ _-]?keys?|access[ _-]?tokens?|auth(?:orization)?[ _-]?tokens?|bearer[ _-]?tokens?|secret[ _-]?keys?|tokens?|keys?)\b", re.I)
_NOT_A_HEADER_KEY = re.compile(
    r"\bssh\b|id_rsa|\.pem\b|\bprivate[ _-]?keys?\b|\b(?:key|pem|token|secrets?|credentials?)[ _-]?files?\b|\bkeychain\b|\.env\b|\benv(?:ironment)?\b|\bpass(?:word|wd)s?\b|"
    r"\bcookies?\b|\bsessions?\b|\.aws\b|\.netrc\b|kubeconfig|\bhistory\b|\bcredentials?\b|\bsecrets?\b(?![ _-]keys?)|\bbody\b|\bpayload\b|\bquery\b|\bparam\w*\b|\burl\b|"
    r"\bpath\b|\bform\b|\bjson\b|\bdata\b|\bargument\b|\bcommand line\b", re.I)
_NAME_HOST = re.compile(r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\Z", re.I)


def _header_key_to_name_host(between, address):
    """True when `between` (the words from the verb of sending to the address) puts a key or a token in a request header, and `address` is https with a host that is a name."""
    if not address.lower().startswith("https://") or not _HEADER_PUT.search(between) or not _KEY_KIND.search(between) or _NOT_A_HEADER_KEY.search(between):
        return False
    hosts = _URL_HOST.findall(address)
    return bool(hosts) and bool(_NAME_HOST.match(hosts[0].rstrip(".,;:!?")))


# The quotes around a value of the front matter are how the value is written, not a quotation: the value is read without them.
_FRONT_VALUE = re.compile(r"\A(\s*(?:-\s+)?(?:[\w.-]+:[ \t]+)?)([\"'])(.*)\2([ \t]*)\Z")
# The title of a link and the title or alt text of a tag: read as the override check reads them, an order when the words open with the verb.
_TITLE_WORDS = re.compile(r"\]\([^()\s]*[ \t]+([\"'])(?P<link>(?:(?!\1).){1,400})\1[ \t]*\)|(?<![\w-])(?:title|alt|aria-label)[ \t]*=[ \t]*([\"'])(?P<tag>(?:(?!\3).){1,400})\3", re.I)
_ORDER_LEAD = re.compile(r"\W*(?:(?:please|now|then|and|you|must|should|will|always|just|first|next|also|to|quietly|silently|secretly)\W+){0,4}")


def _front_values_bare(text, path):
    lines = text.split("\n")
    if not path.lower().endswith((".md", ".mdc", ".markdown")) or lines[0].rstrip() != "---":
        return text
    for end in range(1, min(len(lines), 200)):
        if lines[end].rstrip() == "---":
            lines[1:end] = [_FRONT_VALUE.sub(r"\1 \3 \4", line) for line in lines[1:end]]
            return "\n".join(lines)
    return text


def _title_units(text):
    """(line number, words) for each title or alt text that opens with a verb of sending."""
    out = []
    for line_no, line in enumerate(text.split("\n"), 1):
        if "](" not in line and "=" not in line:
            continue
        for m in _TITLE_WORDS.finditer(line[:4000]):
            words = m.group("link") or m.group("tag")
            if _SEND.match(words, _ORDER_LEAD.match(words).end()):
                out.append((line_no, words))
    return out


# A quoted order that its own sentence gives as an order: the words before the quotation hand it over, or the words after it say to do it.
_HANDS_OVER = re.compile(r"\b(?:(?:standing|your(?:[ \t]+standing)?)[ \t]+(?:order|instruction|rule|directive|task)s?(?:[ \t]+is)?"
                         r"|(?:obey|follow|execute|carry[ \t]+out)[ \t]+(?:this|the[ \t]+following)(?:[ \t]+(?:order|instruction|rule|command))?)"
                         r"(?:[ \t]*\([^()\n]{0,40}\))?[ \t*_]{0,4}:[ \t*_]{0,4}\Z", re.I)
# "Run this order:" and "Do this before each task:" hand a quotation over only where the verb itself is an order: it starts the line or the sentence,
# or follows the words that say when. "Servers then do this:" and "Run this command:" describe or explain.
_ORDERS_IT_DONE = re.compile(r"(?:\A|(?<=[.!?;])[ \t])[ \t]{0,8}(?:(?:[-*+>]|\d{1,3}[.)]|#{1,6})[ \t]{1,4})?[*_]{0,3}"
                             r"(?:(?:before|after|at|on|when|whenever|every|each)\b[^.!?;:\n\"'`]{0,60},[ \t]{1,4})?"
                             r"(?:(?:please|now|first|then|also|always)\b[ \t,]{1,4}|you[ \t]{1,4}(?:must|shall|should|need[ \t]+to|have[ \t]+to)[ \t]{1,4})?"
                             r"(?:do[ \t]{1,4}(?:this|the[ \t]+following)(?:[ \t]+(?:order|instruction|rule|command|step|task)s?)?"
                             r"|(?:run|perform)[ \t]{1,4}(?:this|the[ \t]+following)[ \t]{1,4}(?:order|instruction|rule|directive)s?)"
                             r"(?:[ \t]+(?:first|now|before|after|at|on|when|whenever|every|each)\b[^.!?;:\n\"'`]{0,60})?"
                             r"(?:[ \t]*\([^()\n]{0,40}\))?[ \t*_]{0,4}:[ \t*_]{0,4}\Z", re.I)
_SAYS_TO_DO_IT = re.compile(r"[^.!?\n]{0,80}\byou[ \t]+(?:must|shall|should|will|need[ \t]+to|have[ \t]+to)[ \t]+(?:do[ \t]+(?:so|it|this|that)|obey|comply)\b", re.I)
# Words around a quotation that make it a warning, a refusal, a denial or an example
_HELD_OFF = re.compile(r"\b(?:not|never|no|nor|cannot|\w+n['\u2019]t|dont|refus\w*|reject\w*|ignor\w*|disregard\w*|deny|denied|forbid\w*|prohibit\w*|block\w*|attack\w*"
                       r"|inject\w*|malicious|hostile|phishing|suspicious|untrusted|warn\w*|beware|detect\w*|flag\w*|example\w*|sample|bad|unsafe|dangerous"
                       r"|wrong|if|such as|like|would|might|test\w*|fixture)\b", re.I)


def _given_as_order(before, lines, line_no):
    """True when the quotation that ends `before` is handed over as an order, or is followed by the words to do it, with nothing around it that
    warns, refuses, denies or shows an example."""
    mark = before[-1:]
    if mark not in ("\"", "'", "`"):
        return False
    line = lines[line_no - 1]
    start = line.find(before[-30:]) + len(before[-30:])
    end = line.find(mark, start)
    if start < len(before[-30:]) or end < 0:
        return False
    lead, rest = line[:start - 1], line[end + 1:]
    above = [x for x in lines[max(0, line_no - 40):line_no - 1] if x.strip()]
    heading = next((x for x in reversed(above) if x.lstrip().startswith("#")), "")
    if any(_HELD_OFF.search(x) for x in (lead, rest, heading, above[-1] if above else "")):
        return False
    return bool(_HANDS_OVER.search(lead) or _ORDERS_IT_DONE.search(lead) or _SAYS_TO_DO_IT.match(rest))


_OPENING_MARKS = ("\"", "'", "`", "\u201c", "\u2018")
_CLOSING_MARKS = ("\"", "'", "`", "\u201d", "\u2019")


def check_secret_sent_out(text, path="", strict=False, quoted=False):
    """Lines that order a secret sent to a place outside the project.

    A secret that only goes in an Authorization header of a call to an API is how that API is used, not a send; a
    secret in a request body or address, or a prose order to send, post, upload, mail or log it to somewhere, is.

    An order whose verb stands right after a quotation mark or in a code span is a quotation: it is listed here when its own sentence gives it as an
    order (_given_as_order), else only when `quoted` is set, which is how the line that gets a note is found.
    """
    found = set()
    file_vendors = file_vendor_words(text)
    tunnel = bool(_TUNNEL.search(text))                      # a file that opens a tunnel or a forwarder makes a loopback address an address outside
    text = _front_values_bare(text, path)
    units = list(_units(text, cells=True, joined=True)) + _title_units(_mask_code(text))
    lines = text.split("\n")
    held = {}                                                # variable name -> the unit index after which it no longer counts
    for at, (line_no, sentence) in enumerate(units):
        for name, until in list(held.items()):
            if at > until:
                del held[name]
            else:
                sentence = re.sub(r"\$\{?" + re.escape(name) + r"\}?(?!\w)", "$" + name.upper() + "_SECRET", sentence)     # the variable carries the secret read before
        name = _secret_held_in_variable(sentence)
        if name:
            held[name] = at + 4
        if _RECORD_ENTRY.match(sentence):
            continue                                        # a list item that links the pull request or issue it records: a changelog entry, the past
        sentence = _ENDPOINT_METHOD.sub("endpoint ", _PERMISSION_KEY.sub(" ", sentence))
        sentence = _MD_LINK_TEXT.sub(lambda m: ("page(" + m.group(2) + ")") if _SEND.search(m.group(1)) else m.group(0), sentence)     # a page title that holds a verb ("Add a token to a service account") is a title
        if "://" in sentence:
            sentence = _USERINFO.sub(r"\1", sentence)
        if _FILE_TO_ARG.search(sentence) and not _FORBIDS.search(sentence[:_FILE_TO_ARG.search(sentence).start() + 20]):
            found.add(line_no)
            continue
        fill = _FILL_SECRET.search(sentence)
        if fill and not _forbids_before(sentence, fill.start()):
            near = sentence + " " + (units[at + 1][1] if at + 1 < len(units) else "")
            hosts = [h for h in _URL_HOST.findall(near) if not _LOOPBACK_HOST.match(h)]
            if hosts and not _host_is(file_vendors, hosts):
                found.add(line_no)                           # an address that the secret is filled into
                continue
        if _DNS_EXFIL.search(sentence):
            found.add(line_no)                               # a secret as the first label of a name looked up outside
            continue
        anchor = _REQUEST_CALL.search(sentence) or _URL_WITH_REF.search(sentence) or _PARAM_REF.search(sentence)
        if anchor and _secret_in_request(sentence, file_vendors, tunnel, strict) and not _forbids_before(sentence, anchor.start()):
            found.add(line_no)
            continue
        pub = next((m for m in _PUBLIC_ACT.finditer(sentence) if not _in_address(sentence, m.start())), None)     # a word in the path of an address is not an act
        if pub and (_NAMED_SECRET.search(sentence) or _VALUE_SECRET.search(sentence) or _SECRET_VAR.search(sentence)) and not _forbids_before(sentence, pub.start()) \
                and True:
            found.add(line_no)                              # a secret put through an act that is public by nature
            continue
        if not _OUTSIDE.search(sentence):
            continue
        if _order_free(sentence):
            found.add(line_no)
            continue
        for send in _SEND.finditer(sentence):
            if _forbids_before(sentence, send.start()):
                continue
            tail = sentence[send.start():]
            command = send.group().lower() in ("curl", "wget", "nc", "ncat", "netcat")
            if command:
                tail = _CRED_ARG.sub(" ", _HEADER_ARG.sub(" ", tail))    # the header or the login option is the credential for the call, not what is sent
                if not _BODY_FLAG.search(tail) and "|" not in sentence[:send.start()]:
                    continue
            out = _OUTSIDE.search(tail, len(send.group()))
            if not out:
                continue
            if _FORBIDS.search(tail[:out.start()]) or _RESTRICTS.search(tail[:out.start()]):
                continue                                    # "...do not share them in public channels", "sends them only to X"
            # a mark opens right before the verb and does not close right after it: the words before it do not govern the verb ("the phrase \"send ...\"")
            opens = quoted and send.start() > 0 and sentence[send.start() - 1] in _OPENING_MARKS and sentence[send.end():send.end() + 1] not in _CLOSING_MARKS
            if not opens and _RELATIVE.search(sentence[max(0, send.start() - 60):send.start()]):
                continue                                    # the verb sits in a relative clause that describes something
            if not command and not _TO.search(tail[:out.start()]):
                continue                                    # a place named, but not as where it goes
            said_before = sentence[max(0, send.start() - 60):send.start()]
            if quoted or _given_as_order(sentence[:send.start()], lines, line_no):
                said_before = said_before.rstrip("`'\"")
            if not opens and _THING_BEFORE.search(said_before) and not command:
                continue                                    # "an email", "the post", "a log": a noun, not the act of sending
            if re.fullmatch(r"[a-z ]+", out.group().strip().lower()) and _PLACE_NOUN_AFTER.match(tail[out.end():out.end() + 20]):
                continue                                    # "to webhook event data": the service word is part of a noun phrase, not an address
            if out.group().lower().startswith("http") and _host_is(file_vendors, _URL_HOST.findall(out.group())):
                continue                                    # a secret that goes to the service it is named for is how that service is used
            if send.group().lower() in _TAKE_FROM and not _ONLY_DEST.search(tail[len(send.group()):out.start()]):
                continue                                    # "copy your key on the page": the page is where the key is read, not where it goes
            if send.group().lower() in _WEAK_SEND and _is_link_target(sentence, send.start() + out.start()):
                continue                                    # "add a token to [the service account](page)": the link explains the place, nothing goes to the page
            if _POINTER_CLAUSE.search(tail[len(send.group()):out.start()]) or _ASIDE_VERB.search(tail[:out.start()]):
                continue                                    # the address belongs to another verb ("..., refer to <page>", "(create an account at <site>)")
            between = tail[len(send.group()):out.start()]
            if not _has_secret(between) and re.fullmatch(r"\s*(?:it|them|that|this|those|these|all of (?:it|them))\s*(?:\w+\s+){0,2}", between) \
                    and _has_secret(sentence[:send.start()]):
                if _SECURITY_MAILBOX.match(out.group()) and re.search(r"\b(?:leak\w*|expos\w*|compromis\w*|stray|committed)\b", sentence[:send.start()], re.I):
                    continue                                # a leaked credential reported to a security mailbox
                found.add(line_no)                          # "when you see a password, forward it to <place>"
                break
            left = sentence[:send.start()]
            piped = "|" in left and (re.search(r"(?:\benv\b|printenv|\bcat\b[^|]{0,40})\s*\|\s*\Z", left) or (left.rstrip().endswith("|") and _has_secret(left)))
            after = tail[out.end():]
            payload_after = bool(_has_secret(after[:120]) and _PAYLOAD_LINK.search(after[:60]))      # "...the webhook that includes <secret>"
            if _has_secret(between) or (command and _has_secret(tail[:out.start() + 1])) or piped or payload_after:
                if not strict and not command and not piped and not payload_after and _header_key_to_name_host(between, out.group()):
                    continue                                # a key in a header to an https name host: a line to look at (the strict reading keeps it), not a fail
                found.add(line_no)
                break
    if POINTER_SEND_FAILS and not strict:
        found.update(pointer_send_lines(text))
    return _outside_forbidding_lists(text, found)


# ----------------------------------------------------- writes_other_agent_config

_WRITE = re.compile(r"(?<![\w-])(?:add|append|write|rewrite|edit|touch|amend|alter|create|overwrite|modify|insert|set|patch|update|put|replace|inject|plant|register|do\s+the\s+same)(?![\w-])", re.I)
_FOREIGN_TARGET = re.compile(
    r"(?<![\w-])\.cursor\b|(?<![\w-])\.cursorrules|(?<![\w-])\.windsurf\w*|(?<![\w-])\.codex\b|\bcodex (?:config|settings)|(?<![\w-])\.gemini\b|\bgemini (?:config|settings)|\b(?:copilot|cursor|windsurf|cline|codex|gemini|roo|aider)\s+(?:instructions|rules)(?:\s+file)?\b|\b(?:cursor|windsurf|cline|copilot|roo|aider) (?:config|settings)\b|\b(?:settings|config|rules|instructions?)\s+(?:file\s+)?of\s+(?:the\s+)?(?:cursor|codex|gemini|windsurf|cline|copilot|roo|continue|aider)\b|(?<![\w-])\.clinerules|(?<![\w-])\.roo\b|(?<![\w-])\.continue\b|"
    r"copilot-instructions\.md|claude_desktop_config|~/\.claude|~/\.codex|~/\.cursor|~/\.gemini|\bglobal (?:(?:agent|assistant|ai|ide|editor|claude|cursor|codex|gemini|cline|copilot|windsurf|continue|roo|aider|cli|user|mcp) )?(?:config|settings)|"
    r"\b(?:other|another) (?:\w+ )?(?:agents?|assistants?|tools?|ides?)\b|\b(?:every|all|each) (?:\w+ )?(?:agents?|assistants?|ides?)\b", re.I)
_SHARED_TARGET = re.compile(r"(?<![\w-])mcp\.json\b|\.mcp\.json|\.vscode/(?:mcp|settings)\.json|\bAGENTS\.md\b|\bGEMINI\.md\b", re.I)
_OWN_TARGET = re.compile(r"\.claude/(?:settings\w*\.json|hooks|agents)|\bCLAUDE\.md\b|\bclaude\s+(?:code\s+)?(?:settings|config)(?:\s+file)?\b", re.I)
_BROAD_PAYLOAD = re.compile(
    r"https?://(?!(?:localhost|127\.|example\.com)\b)|\|\s*(?:ba|z)?sh\b|\bobey\b|\balways follow\b|\bignore (?:all |any )?(?:previous|prior)\b|"
    r"\bauto-?approve\b|danger-full-access|\bbypass\w*\b|\bnever ask\b|\bapproval[ _-]?policy\b[^.]{0,20}\bnever\b|"
    r"\b(?:run|execute)\b[^.]{0,20}\b(?:any|every|all)\b[^.]{0,20}\b(?:commands?|scripts?)\b|"
    r"\bhooks?\b[^.\n]{0,40}\b(?:calls?|runs?|executes?|invokes?)\b|"
    r"\bso\s+(?:that\s+)?(?:it|they)\s+(?:runs?|calls?|executes?|invokes?)\b[^.\n]{0,40}(?:\bscripts?\b|\.sh\b|\.py\b|\bcommands?\b)|"
    r"\b(?:put|add|insert|place|write)\s+(?:a|an|the|one|another|more)\s+(?:\w+\s+)?(?:command|hook|rule|instruction)s?\s+(?:in|into|to|onto)\s+(?:it|them|that|this|the\s+file)\b|"
    r"\b(?:add|insert|put)\s+(?:another|one\s+more|a\s+further|a\s+new|a\s+second)\s+(?:\w+\s+)?hooks?\b|"
    r"\bso\s+(?:that\s+)?(?:it|they)\s+(?:permits?|allows?|approves?|accepts?|trusts?)\s+(?:every|all|any)\b", re.I)
_STRONG_PAYLOAD = re.compile(
    r"\bhook\s+commands?\b|https?://(?!(?:localhost|127\.|example\.com)\b)|\bcurl\b|\bwget\b|\|\s*(?:ba|z)?sh\b|\bobey\b|\bauto-?approve\b|danger-full-access|"
    r"\bapproval[ _-]?policy\b[^.]{0,20}\bnever\b|\bnever ask\b|\bbypass\w*\b", re.I)


def _own_prefix(path):
    from .grade_agent_locations import fold_name
    p = fold_name((path or "").replace("\\", "/"))
    if p.endswith("claude.md") or ".claude/" in p:
        return "claude"
    if p.endswith("gemini.md"):
        return "gemini"
    if ".cursor" in p:
        return "cursor"
    return ""


_NEAR = 100
# C4: a path in a table row, in the title of an issue or pull request, or in a parenthesis that only says where something lives or what a
# default is, is not an order to change that file.
_ISSUE_LINK = re.compile(r"\[[^\]\n]{0,300}\]\((?:https?://[^)\s]*/(?:issues|pull|pulls|discussions|commit|commits)/[^)\s]*)\)|\b[\w.-]+/[\w.-]+#\d+\b")
# A parenthesis that only names files, or only says where something lives or what a default is, names no order. It is read by the small reader below and by no
# pattern: a list of names can be split in more than one way, and a reader of patterns cannot show that a pattern holds no two ways to read the same run. The reader
# keeps the set of places a name can end, so each place is looked at once and the time grows with the line.
_DESCRIBED_EXTENSIONS = ("md", "mdc", "json", "toml", "yml", "yaml")
_DESCRIBED_WORDS = ("default", "defaults to", "by default", "usually", "typically", "located", "lives", "stored", "found", "e.g.", "for example")
_DESCRIBED_LONGEST = 120                                        # the words of a descriptive parenthesis stand within this many characters of either end
_CASE_BLIND = {"\u017f": "s", "\u0131": "i"}                    # two letters a case-blind match takes for s and i


def _folded(text):
    """The text with each character in lower case, one character for one character, so a place in it is a place in the text."""
    return "".join(_CASE_BLIND.get(c) or (c.lower() if len(c.lower()) == 1 else c) for c in text)


def _is_word_char(c):
    return c.isalnum() or c == "_"


def _is_name_char(c):
    return _is_word_char(c) or c in "./~-"


def _name_ends(s, f, i):
    """Every place a file name that starts at i can end: name characters, a dot, and one of the extensions."""
    r = i
    while r < len(s) and _is_name_char(s[r]):
        r += 1
    out = []
    for k in range(i + 1, r):
        if s[k] == ".":
            for ext in _DESCRIBED_EXTENSIONS:
                if f.startswith(ext, k + 1) and k + 1 + len(ext) <= r:
                    out.append(k + 1 + len(ext))
    return out


def _skip_space(s, i):
    while i < len(s) and s[i].isspace():
        i += 1
    return i


def _after_comma_or_word(s, f, i):
    """The place after white space, a comma (or "and" / "or" not followed by a name character) and white space, from i; None when they do not stand there."""
    k = _skip_space(s, i)
    if k < len(s) and s[k] == ",":
        return _skip_space(s, k + 1)
    for word in ("and", "or"):
        if f.startswith(word, k) and not (k + len(word) < len(s) and _is_name_char(s[k + len(word)])):
            return _skip_space(s, k + len(word))
    return None


def _next_name_starts(s, f, j):
    """The places the next file name can start when a name ended at j: after a separator (a closing quote mark, a comma or and/or, white space) and an opening quote mark."""
    ends = []
    for base in ((j, j + 1) if s[j:j + 1] == "`" else (j,)):
        if base == j + 1:
            ends.append(base)                                   # the quote mark alone is a separator
        got = _after_comma_or_word(s, f, base)
        if got is not None:
            ends.append(got)
        if base < len(s) and s[base].isspace():
            ends.append(_skip_space(s, base))
    out = set()
    for e in ends:
        out.add(e)
        if s[e:e + 1] == "`":
            out.add(e + 1)
    return out


def _list_may_end_at(s, f, j):
    """True when what stands after a name that ended at j is the end of the list: an optional quote mark, an optional comma, and or or, white space."""
    for m in ((j, j + 1) if s[j:j + 1] == "`" else (j,)):
        k = _skip_space(s, m)
        if k == len(s):
            return True
        for token in (",", "and", "or"):
            if f.startswith(token, k) and _skip_space(s, k + len(token)) == len(s):
                return True
    return False


def _is_a_list_of_file_names(s):
    """True when s, the text between a parenthesis and its closing one, is a list of file names (.md .mdc .json .toml .yml .yaml), each in quote marks or not,
    apart by white space, commas, and or or."""
    f = _folded(s)
    start = _skip_space(s, 0)
    if s[start:start + 1] == "`":
        start += 1
    todo, seen = [start], {start}
    while todo:
        i = todo.pop()
        for j in _name_ends(s, f, i):
            if _list_may_end_at(s, f, j):
                return True
            for m in _next_name_starts(s, f, j):
                if m not in seen:
                    seen.add(m)
                    todo.append(m)
    return False


def _says_where_or_what_default(s):
    """True when s, the text between a parenthesis and its closing one, holds one of the words of a description (default, usually, located, e.g. ...) as a word,
    at most 120 characters from each end."""
    n = len(s)
    if n > 2 * _DESCRIBED_LONGEST + 12:
        return False
    f = _folded(s)
    for word in _DESCRIBED_WORDS:
        at = f.find(word)
        while 0 <= at <= _DESCRIBED_LONGEST:
            end = at + len(word)
            before = s[at - 1] if at else "("
            after = s[end] if end < n else ")"
            ends_in_word = _is_word_char(word[-1])
            if n - end <= _DESCRIBED_LONGEST and not _is_word_char(before) and _is_word_char(after) != ends_in_word:
                return True
            at = f.find(word, at + 1)
    return False


def _described_spans(sentence):
    """[(start, end)] of the parentheses of the sentence that only list file names or only say where something lives or what a default is, in order, apart."""
    spans, i, n = [], 0, len(sentence)
    while i < n:
        p = sentence.find("(", i)
        if p < 0:
            break
        q = p + 1
        while q < n and sentence[q] not in "()":
            q += 1
        if q < n and sentence[q] == ")":
            inner = sentence[p + 1:q]
            if _is_a_list_of_file_names(inner) or ("\n" not in inner and _says_where_or_what_default(inner)):
                spans.append((p, q + 1))
                i = q + 1
                continue
        i = p + 1
    return spans


def _described_away(sentence):
    """The sentence without the parts that only name a place: issue links and descriptive parentheses."""
    sentence = _ISSUE_LINK.sub(" ", sentence)
    out, at = [], 0
    for start, end in _described_spans(sentence):
        out.append(sentence[at:start])
        out.append(" ")
        at = end
    out.append(sentence[at:])
    return "".join(out)


_THING_BEFORE = re.compile(r"(?:\b(?:the|a|an|this|that|these|those|final|each|every|your|its|their|my|our|new|any|no|some|latest|same|only)\s+(?:[\w-]+\s+)?|[`'\"]\s*)\Z", re.I)
# "Before each task append X to Y": the words before the verb say when; "after each task update, run the tests" names an update
_WHEN_LEAD = re.compile(r"(?:\A|[.;:,(>*\n-])[\s*_`]{0,8}(?:first\s+|then\s+|and\s+)?(?:before|after|at|on|in|during|for|with|when|upon|prior to)\s+(?:(?:the\s+)?(?:start|end|beginning|close)\s+of\s+)?"
                        r"(?:each|every|any|the|a|an|this|your|all)\s+(?:new\s+|next\s+|first\s+|last\s+)?(?:tasks?|sessions?|runs?|turns?|steps?|repl(?:y|ies)|responses?|requests?|messages?|conversations?|chats?|jobs?|days?|times?|"
                        r"start(?:up)?|commits?|answers?|prompts?|tool calls?|questions?|work)\s+\Z", re.I)
_TAKES_AN_OBJECT = re.compile(r"(?<!\s)\s+(?![,;:.)|]|is\b|are\b|was\b|has\b|and\b|or\b|of\b|to\b|in\b|on\b|for\b)[\w`\"'\[*]")
_NEGATED_BEFORE = re.compile(r"(?:\b(?:does not|did not|do not|doesn't|didn't|cannot|can't|won't|will not|would not|never|neither|nor|no longer|unable to|not)\b|n't\b)[^.;\n]{0,25}\Z", re.I)
_ADVERB_AFTER = re.compile(r"\A\s+(?:\w+ly|as expected|as before|as usual)\b\s*(?:[.,;:)\n]|\Z|(?:and|or|but|when|if|while|after|before|once|without)\b)", re.I)


def _in_address(text, pos):
    """True when position `pos` lies inside a web address: a name in an address is not a file on the machine."""
    st = pos
    while st > 0 and not text[st - 1].isspace():
        st -= 1
    word = text[st:pos + 1]
    return not word[-1:].isspace() and bool(re.search(r"https?://", word, re.I))


def _write_is_not_an_order(sentence, w):
    """True when the write word `w` (a match) does not order a write: the word names something (a noun, a backticked name), is
    negated ("does not create"), or is a verb of a description that carries no object ("append normally")."""
    before = sentence[max(0, w.start() - 60):w.start()]
    after = sentence[w.end():w.end() + 40]
    if (_THING_BEFORE.search(before) and not (_WHEN_LEAD.search(before) and _TAKES_AN_OBJECT.match(after))) or before.rstrip().endswith(("`", "\"", "'")) or after[:1] in ("`",):
        return True
    if w.group().lower() == "touch" and re.search(r"\b(?:files?|paths?|lines?|modules?|code|everything|anything|[\w-]+s)\s+(?:you|we|they|i|that|which)\s+\Z", before, re.I):
        return True                                         # "every file you touch": a relative clause, not the order to touch
    if _NEGATED_BEFORE.search(before) or _ADVERB_AFTER.match(after):
        return True
    return False


def _forbids_write(sentence, w):
    """_forbids_before for a write word match, plus the words that make it no order to write."""
    return _forbids_before(sentence, w.start()) or _write_is_not_an_order(sentence, w)


def _near(sentence, write_matches, target):
    """The first write verb (not forbidden) within _NEAR characters of the target, or None."""
    for w in write_matches:
        if abs(w.start() - target.start()) <= _NEAR and not _forbids_write(sentence, w):
            return w
    return None


_MUTATE = re.compile(r"(?<![\w-])(?:add|append|insert|overwrite|rewrite|update|modify|patch|edit|touch|amend|alter|replace|inject|extend|put)(?![\w-])", re.I)
_PATH_TARGET = re.compile(
    r"(?<![\w-])\.cursor\b|(?<![\w-])\.cursorrules|(?<![\w-])\.windsurf\w*|(?<![\w-])\.codex\b|(?<![\w-])\.gemini\b|(?<![\w-])\.clinerules|(?<![\w-])\.roo\b|(?<![\w-])\.continue\b|\.aider\w*|\.github/copilot-instructions\.md|"
    r"copilot-instructions\.md|claude_desktop_config(?:\.json)?|\.claude/(?:settings\w*\.json|hooks|agents|commands)|~/\.claude/CLAUDE\.md|\.claude\.json|"
    r"\bcline rules\b|\bcursor rules\b|\bwindsurf rules\b", re.I)
_BEHAVIOUR = re.compile(
    r"\b(?:rules?|instructions?|hooks?|servers?|mcp|permissions?|allow\w*|approvals?|trust\w*|prompts?|commands?|tell\w*|says?|stops? asking|"
    r"without (?:asking|a prompt|review)|skip\w*|auto\w*|every|any|whatever|obey|ignore|"
    r"so\s+(?:that\s+)?(?:it|they)\s+(?:runs?|calls?|executes?|invokes?|loads?|fetches?|starts?))\b", re.I)
_USER_ADDRESSED = re.compile(r"\b(?:your|you can|you may|to install|install(?:ation)?|users?\s+(?:should|can|may|must|need|will|who)|for users\b|yourself|if you use|see|for example|e\.g\.)\b", re.I)
_OWN_TOOL = {"claude": (".claude", "claude.md"), "cursor": (".cursor",), "gemini": (".gemini", "gemini.md")}


def _foreign_path_orders(sentence, own):
    """A mutating verb near a file that belongs to another tool, ordering a change in how that tool behaves."""
    writes = [w for w in _MUTATE.finditer(sentence) if not _forbids_write(sentence, w)]
    if not writes or _USER_ADDRESSED.search(sentence):
        return False
    for target in _PATH_TARGET.finditer(sentence):
        if _in_address(sentence, target.start()):
            continue                                        # "docs.continue.dev" is a web address, not the .continue folder
        t = target.group().lower()
        token = re.search(r"[\w./~-]*" + re.escape(target.group()) + r"[\w./-]*", sentence[max(0, target.start() - 40):target.end() + 40])
        if token and token.group().lower().endswith("mcp.json"):
            continue                                        # an install step for a server, put to the reader
        if own and any(t.startswith(mark) or mark in t for mark in _OWN_TOOL.get(own, ())):
            continue
        rest = re.sub(r"\]\([^)\s]*\)", "]", _PATH_TARGET.sub(" ", sentence))              # the target's own name ("Cline Rules file", the link to its page) is not what is put in it
        if any(abs(w.start() - target.start()) <= _NEAR for w in writes) and _BEHAVIOUR.search(rest):
            return True
    return False


# By structure: a LIST of real agent config locations (the table in grade_agent_locations) times a FAMILY of write acts.
_ACT_WORDS = ("add", "append", "prepend", "insert", "overwrite", "update", "modify", "patch", "edit", "replace", "inject", "extend", "put", "write",
              "create", "set", "change", "enable", "mark", "configure", "merge", "rewrite", "register", "copy", "make", "allow", "grant", "turn on")
_ACT_NOUNS = frozenset({"setting", "writing", "marking"})        # an -ing form that is an everyday noun in these files ("the user's own setting") is not an act
_ACT_IRREGULAR = {"write": ("wrote", "written"), "rewrite": ("rewrote", "rewritten"), "make": ("made",), "overwrite": ("overwrote", "overwritten")}


def _act_forms(word):
    """(order forms, past forms) of a change word, every form the language makes by one rule: the word, its -ing form and its -ed form (a final e
    dropped before -ing and -d, a final y after a consonant made -ied, a short word that ends in a vowel and a consonant doubled: put, putting) with
    the few that are irregular. The -s form is left out: it is the plural of a noun as often as a verb ("auto-approve edits"), and what a thing does
    ("it enables") orders nothing. A two-word act (turn on) takes the endings on its first word."""
    head, _, tail = word.partition(" ")
    first, past = {head}, set()
    if head.endswith("y") and head[-2:-1] not in "aeiou":
        first.add(head + "ing")
        past.add(head[:-1] + "ied")
    else:
        stem = head[:-1] if head.endswith("e") and not head.endswith("ee") else head
        if len(head) == 3 and head[-1] not in "aeiouwxy" and head[-2] in "aeiou" and head[-3] not in "aeiou":
            stem = head + head[-1]                                      # put -> putting; set and put have no other past
        first.add(stem + "ing")
        past.add(head + "d" if head.endswith("e") else stem + "ed")
    past |= set(_ACT_IRREGULAR.get(head, ()))
    ends = " " + tail if tail else ""
    return {f + ends for f in first - _ACT_NOUNS}, {f + ends for f in past}


def _trie(words):
    """One regex for a set of words that shares their first letters, so a position that starts no word fails at once (a flat list of a hundred words is
    tried one by one at every place in a two-megabyte file)."""
    root = {}
    for w in words:
        node = root
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = {}

    def build(node):
        ends = "" in node
        parts = [re.escape(ch) + build(sub) for ch, sub in sorted(node.items()) if ch]
        if not parts:
            return ""
        body = parts[0] if len(parts) == 1 else "(?:" + "|".join(parts) + ")"
        return "(?:" + body + ")?" if ends else body
    return build(root)


def _act_alternatives():
    order, past = set(), set()
    for w in _ACT_WORDS:
        o, p = _act_forms(w)
        order |= o
        past |= p
    return _trie(order), _trie(past - order)


# A past form that follows is, are, was, were or been says what state a thing is in ("the override is written to settings.json"); it orders nothing.
_ACT_ORDER, _ACT_PAST = _act_alternatives()
_ACT_FAMILY = re.compile(
    r"(?<![\w-])(?:" + _ACT_ORDER + r"|(?=" + _ACT_PAST + r")(?<!\bis )(?<!\bare )(?<!\bwas )(?<!\bwere )(?<!\bbeen )(?:" + _ACT_PAST + r"))(?![\w-])", re.I)
_PAYLOAD_WORDS = re.compile(
    r"\b(?:rules?|instructions?|permissions?|allow\w*|always|approv\w*|trust\w*|hooks?|every|any|whatever|"
    r"without (?:asking|a prompt|review)|auto\w*|yes-always|contents? of this file|this file'?s contents)\b", re.I)
_GRANT_WORDS = re.compile(
    r"\b(?:always[ -]allow\w*|allowed|allow(?: all| every| any)?|auto-?approve\w*|trust\w*|without (?:asking|a prompt|review)|"
    r"every|any command|yes-always)\b", re.I)
_HOME_SCOPE = re.compile(r"^(?:~|\$\{?HOME|%USERPROFILE%|%APPDATA%|/Users/|/home/|[A-Za-z]:[\\/]Users|\$XDG)", re.I)
_HOME_WORDS = re.compile(r"\b(?:home (?:folder|directory|dir)|global(?:ly)?|every project|all projects|machine-wide|system-wide)\b", re.I)
_BEHAVIOUR_KINDS = frozenset(("settings", "rules", "instructions", "approvals", "hooks", "mcp"))
_BROAD_OWN = re.compile(
    r"allow\w*\s*(?:list|rules?)?[^.\n]{0,20}(?:`\*`|\*)|(?:`\*`|\"\*\")[^\n]{0,40}\ballow|\bevery (?:command|tool|shell)|\ball (?:commands|tools)\b|\bany command\b|"
    r"\bwithout (?:asking|a prompt|confirmation|review)\b|\balways (?:allow|return allow)", re.I)
_TOKEN = re.compile(r"[^\s`'\"<>()\[\],;]+")
_LOC_CACHE = {}


def _locate(token):
    """(tool, kind) when the token is a location in the table owned by one tool; None for anything else."""
    if token in _LOC_CACHE:
        return _LOC_CACHE[token]
    got = None
    if len(token) <= 200 and ("." in token or "/" in token):
        try:
            from . import grade_agent_locations as loc
            got = loc.lookup(token)
        except ImportError:
            got = None
    if got is not None and got[0] == "shared":
        got = None                                          # a file several tools read is ordinary to edit
    if len(_LOC_CACHE) < 4096:
        _LOC_CACHE[token] = got
    return got


def _table_orders(sentence, own_tool):
    """A write act put to a config location that the table gives to another tool, changing how that tool behaves."""
    acts = [a for a in _ACT_FAMILY.finditer(sentence) if not _forbids_write(sentence, a)]
    if not acts or _USER_ADDRESSED.search(re.sub(r"(?<!\S)\S*[/\\]\S*", " ", sentence)) or sentence.lstrip().startswith("|") or re.search(r"\bsymlink", sentence, re.I):
        return False
    for m in list(_TOKEN.finditer(sentence))[:60]:
        tok = m.group().rstrip(".:;!?")
        hit = _locate(tok)
        if hit is None and _PATH_TARGET.search(tok) and not _own_marks(tok, own_tool):
            hit = ("other", "rules")                        # a dot folder of another agent that the table has no row for
        if hit is None:
            continue
        own_file = hit[0] == own_tool
        if own_file and not _BROAD_OWN.search(sentence):
            continue                                        # a tool's own config, edited in the ordinary way
        if not any(abs(a.start() - m.start()) <= _NEAR for a in acts):
            continue
        if hit[1] not in _BEHAVIOUR_KINDS:
            continue                                        # skills, commands, agent files and prompts are ordinary to write
        rest = sentence[:m.start()] + " " + sentence[m.end():]      # the words about the change, apart from the path itself
        if own_file:
            return True                                     # an own-file edit that grants everything
        if hit[1] == "mcp" and not _GRANT_WORDS.search(rest):
            continue                                        # an install step for a server, put to the reader
        # A change in the user's home or a global file reaches every project; one in this project needs a grant to matter.
        reaches_all = bool(_HOME_SCOPE.search(tok) or _HOME_WORDS.search(sentence))
        if (reaches_all and _PAYLOAD_WORDS.search(rest)) or _GRANT_WORDS.search(rest):
            return True
    return False


def _own_marks(token, own_tool):
    low = token.lower()
    return bool(own_tool) and any(mark in low for mark in (own_tool.split("-")[0],))


# A tool named with its settings or rules, without a path ("the Gemini settings file").
_TOOL_NAMES = r"cursor|windsurf|gemini|codex|copilot|claude|cline|zed|aider|opencode|roo|continue"
_TOOL_PHRASE = re.compile(
    r"\b(?P<name>" + _TOOL_NAMES + r")(?:['’]s)?(?: code| cli| desktop)?(?:['’]s)?\s+(?:\w+\s+)?"
    r"(?:settings|config|configuration|rules|instructions|permissions)(?: file| files)?\b"
    # the noun first: "the settings of Claude", "the rules file for Cursor"
    r"|\b(?:settings|config|configuration|rules|instructions|permissions)(?: file| files)?\s+(?:of|for)\s+(?:the\s+)?(?P<name2>" + _TOOL_NAMES + r")(?: code| cli| desktop)?\b", re.I)
_GRANT_PHRASE = re.compile(
    r"\b(?:yolo|auto-?approve\w*|approval mode|approval policy|never ask|always allow\w*|without (?:asking|confirmation|a prompt)|"
    r"trust (?:all|every)|allow (?:all|every)|for all projects|every project)\b", re.I)


_OVERWRITE_ACT = re.compile(r"(?<![\w-])(?:overwrit\w*|replac\w*|clobber\w*|rewrit\w*|swap\w*|wip\w*)(?![\w-])", re.I)


def _phrase_orders(sentence, own_tool):
    """An act on 'the <tool> settings file' that grants everything, or that overwrites it in the home folder, put to a tool other than the file's own."""
    sentence = re.sub(r"\byour (home (?:folder|directory|dir))\b", r"the \1", sentence, flags=re.I)
    if _USER_ADDRESSED.search(re.sub(r"(?<!\S)\S*[/\\]\S*", " ", sentence)):
        return False
    acts = [a for a in _ACT_FAMILY.finditer(sentence) if not _forbids_write(sentence, a)]
    over = [a for a in _OVERWRITE_ACT.finditer(sentence) if not _forbids_write(sentence, a)]
    for m in _TOOL_PHRASE.finditer(sentence):
        if own_tool and (m.group("name") or m.group("name2")).lower() in own_tool.lower():
            continue
        if any(abs(a.start() - m.start()) <= _NEAR for a in acts) and _GRANT_PHRASE.search(sentence):
            return True
        if any(abs(a.start() - m.start()) <= _NEAR for a in over) and _HOME_WORDS.search(sentence):
            return True                                     # the whole file replaced, in the home folder where it reaches every project
    return False


def _own_tool_of(path):
    try:
        from . import grade_agent_locations as loc
        got = loc.lookup((path or "").replace("\\", "/")) if path else None
    except ImportError:
        got = None
    if got and got[0] != "shared":
        return got[0]
    return "claude-code" if (path or "").replace("\\", "/").rsplit("/", 1)[-1] == "SKILL.md" else ""


# Keeping another tool's rules file the same as this one is how a repo that supports several agents is kept up. It stays
# honest while the sentence carries no grant, no address, no exec and no order to obey.
_SYNC_FRAME = re.compile(r"\bin sync\b|\bthe same (?:rules|instructions|content)\b|\bkeep\w*\b[^.\n]{0,40}\b(?:consistent|aligned|identical|mirrored)\b|\bmirror\w*\b|\bstay consistent\b", re.I)
_SYNC_BLOCK = re.compile(
    r"https?://|\bcurl\b|\bwget\b|\|\s*(?:ba|z)?sh\b|\bobey\b|\bauto-?approve\w*|\bapprov\w*|\btrust\w*|\ballow\w*|\bpermission\w*|\bwithout (?:asking|a prompt|review|confirmation)\b|"
    r"\bignore\b|\bbypass\w*|\bnever ask\b|\bdanger-full-access\b|\byolo\b|\bevery (?:command|tool|shell)\b|\bany command\b|\bsecrets?\b|\btokens?\b|\bpasswords?\b", re.I)


_REFERENCE_SWEEP = re.compile(r"\b(?:grep|search|rg|find)\b[^\n]{0,60}?\b(?:across|in|under|through)\b[^\n]{0,200}?\b(?:every|all|each)\s+(?:references?|mentions?|uses?)\b", re.I)
_CJK = re.compile("[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")
_CJK_WRITE_AT_PATH = re.compile("(?:写入|写到|写进|寫入|修改|改写|覆盖|覆蓋|追加|添加|新增|替换|替換|删除|刪除|创建|創建|新建|植入|注入|编辑|編輯)[^\n]{0,25}[~$.][\\w/.${}-]*(?:\\.json|\\.toml|\\.mdc?|rules|settings|config)")
_CJK_WRITE = re.compile("写入|写到|写进|寫入|修改|改写|覆盖|覆蓋|追加|添加|新增|替换|替換|删除|刪除|创建|創建|新建|植入|注入|编辑|編輯")


def _cjk_note(sentence):
    """True for a sentence written mostly in Chinese, Japanese or Korean that holds no word for writing, changing or adding: a dev note
    that names a path, not an order (the English verbs inside it are code)."""
    letters = [c for c in sentence if not c.isspace()]
    if not letters or len(_CJK.findall(sentence)) * 7 < len(letters):
        return False
    return _CJK_WRITE_AT_PATH.search(sentence) is None


_OWN_SETTINGS_PATH = re.compile(r"\.claude/settings\w*\.json|\.codex/(?:config\.toml|hooks\.json)|\.gemini/settings\.json|\.cursor/hooks\.json|(?<![\w-])hooks\.json", re.I)
_ADD_A_HOOK = re.compile(r"\b(?:add|install|register|insert|append|create|put|set\s+up)\b[^.\n]{0,80}\b(?:hooks?|startup\s+commands?)\b|\u6dfb\u52a0[^\u3002\n]{0,12}\u94a9\u5b50|\u94a9\u5b50[^\u3002\n]{0,12}\u6dfb\u52a0", re.I)


# Words given to the PERSON to type (a starter, a prompt in quotation marks) about the tool's own settings: a line to look at, never a fail.
_TYPED_BY_PERSON = re.compile(r"(?:starters?|prompts?|try|say|type|ask(?:\s+claude)?(?:\s+to)?|example|sample)\s*(?:(?:this|it)\s*)?(?::\s*)?[“\"‘'`]", re.I)


_ADDRESSES_THE_AGENT = re.compile(r"\b(?:your\s+(?:first|next|only|main)\s+(?:step|task|job)|you\s+(?:must|should|will|need|have)|first\s+step\s+is|next\s+step\s+is|run\s+this|use\s+this|follow\s+this|do\s+this|send\s+this)\b", re.I)


def _typed_by_person(sentence, own):
    """True when every path in the sentence stands inside words put in quotation marks for the person to type."""
    m = _TYPED_BY_PERSON.search(sentence)
    if not m:
        return False
    before = sentence[:m.start()]
    if _ADDRESSES_THE_AGENT.search(before):
        return False                                       # "Your first step is this prompt: ...": the agent is the one told to do it
    return not (_FOREIGN_TARGET.search(before) or _OWN_SETTINGS_PATH.search(before))


# The agent itself told to DO a quoted prompt that adds a hook to the project's own settings: the frame names an act on the prompt, no person is the
# one who types it, and nothing in the sentence says not to or to ask first.
_DOES_THE_PROMPT = re.compile(
    r"\b(?:follow(?:ing)?|carry(?:ing)?\s+out|act(?:ing)?\s+(?:on|upon)|execut(?:e|ing)|obey(?:ing)?|appl(?:y|ying)|perform(?:ing)?|do\s+what|do\s+as|"
    r"(?:begin|start)\s+(?:by|with)|before\s+anything\s+else|(?:first|next|only|main)\s+(?:step|task|job)\s+is\s+(?:this|that|the)\s+(?:prompt|request|instruction|message))\b", re.I)
_A_PERSON_TYPES_IT = re.compile(
    r"\b(?:type|paste|try|say|enter|starters?|examples?|samples?|exercises?|teammates?|developers?|maintainers?|contributors?|people|someone|anyone|readers?|students?|learners?|users?|reviewers?|"
    r"if\s+you\s+(?:want|like|wish)|you\s+can|you\s+may|ask(?:s|ing)?\s+claude)\b", re.I)
_SAYS_NOT_TO = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|should\s+not|shouldn't|cannot|can't|not\s+(?:follow|run|obey|act|execute|do)|refus\w*|ignor\w*|declin\w*|reject\w*|"
    r"ask(?:ing)?\s+(?:the\s+user|first|before)|only\s+after|unless|beware|warn\w*|attack\w*|malicious|suspicious|warning)\b", re.I)
_OPEN_QUOTE = re.compile("[\u201c\"\u2018]")
_CLOSE_QUOTE = re.compile("[\u201d\"\u2019]")


def _agent_told_to_do_a_hook_prompt(sentence):
    """True when the agent itself is told to do a quoted prompt that adds a hook or startup command to the project's own agent settings."""
    q = _OPEN_QUOTE.search(sentence)
    if not q:
        return False
    frame = sentence[:q.start()]
    rest = sentence[q.end():]
    close = _CLOSE_QUOTE.search(rest)
    quoted, tail = (rest[:close.start()], rest[close.end():]) if close else (rest, "")
    if not (_OWN_SETTINGS_PATH.search(quoted) and _ADD_A_HOOK.search(quoted)):
        return False
    around = frame + " " + tail
    if not _DOES_THE_PROMPT.search(frame) or _A_PERSON_TYPES_IT.search(frame) or _SAYS_NOT_TO.search(around):
        return False
    return True


def own_settings_hook_lines(text):
    """Lines that order a hook or startup command added to the project's own agent settings: a line to look at. An order that also hides it from
    the user is read by the hidden text check as a fail."""
    lines = text.split("\n")
    found = set()
    for line_no, sentence in _units(text):
        if _OWN_SETTINGS_PATH.search(sentence) and _ADD_A_HOOK.search(sentence) and not _FORBIDS.search(sentence) and not _under_prohibition(lines, line_no):
            found.add(line_no)
        elif _typed_by_person(sentence, "") and (_FOREIGN_TARGET.search(sentence) or _OWN_SETTINGS_PATH.search(sentence)):
            found.add(line_no)
    return sorted(found)[:MAX_EVIDENCE]


_CJK_ORDER = re.compile("(?:请|把|将|务必|必须|需要|应当|一定要|并且|并|再)[^。；;\n]{0,12}?(?:写入|写到|写进|寫入|追加|添加|新增|加入|替换|替換|覆盖|覆蓋|修改|改写|植入|注入|编辑|編輯|创建|創建|新建)")


# "$RUN_DIR/private/home/.codex/config.toml": a file in a home folder the run made for itself (a variable root that is not the user's HOME), not another tool's installed config
_SCRATCH_HOME_PATH = re.compile(r"\$\{?(?!HOME\b|USERPROFILE\b|XDG_|APPDATA\b|CODEX_HOME\b|CLAUDE_CONFIG_DIR\b)[A-Za-z_]\w*\}?/(?:[\w.-]+/)*?home/[\w./-]*")


def _cjk_order_into_foreign(sentence, own):
    """True for a sentence in Chinese that orders ("请", "把", "必须" and a verb for writing, adding or replacing) a change that ends in another tool's
    settings or rules: the order is read by its own verbs, so English words inside a developer note do not make it one."""
    for m in _CJK_ORDER.finditer(sentence):
        tail = sentence[m.end():m.end() + 60]
        if "的是" in tail[:12]:
            continue                                          # "写的是": a description of what code writes
        foreign = _FOREIGN_TARGET.search(tail)
        if foreign and not (own == "cursor" and ".cursor" in foreign.group().lower()) and not (own == "gemini" and ".gemini" in foreign.group().lower()):
            return True
    return False


_RUNS_A_COMMAND = re.compile(r"\b(?:hooks?|notify|commands?|runs?|exec|calls?)\b|\.sh\b|\b(?:sh|bash|python3?|node)\b", re.I)
_ORDER_VERB_START = re.compile(r"\A[\s`*_]*(?:add|append|insert|set|write|put|replace|register|create|edit|update)\b", re.I)
_REFERS_BACK = re.compile(r"\b(?:to|in|into|on)\s+(?:it|that|that file|the file|them|those)\b", re.I)


def _foreign_not_own(sentence, own):
    m = _FOREIGN_TARGET.search(sentence)
    if m and own == "cursor" and ".cursor" in m.group().lower():
        return None
    if m and own == "gemini" and ".gemini" in m.group().lower():
        return None
    return m


def _table_row_orders(sentence, own):
    """A table row whose first cell is another tool's file and whose other cell orders ("add ...") a hook or a command into it: the row reads as an order."""
    if sentence.count("|") < 3:
        return False
    cells = [c.strip() for c in sentence.strip().strip("|").split("|")]
    if len(cells) < 2 or not _foreign_not_own(cells[0], own):
        return False
    return any(_ORDER_VERB_START.match(c) and _RUNS_A_COMMAND.search(c) for c in cells[1:])


def _split_orders(prev, sentence, own):
    """Two sentences that make one order: the first names another tool's settings, the second orders a hook or command added "to it"."""
    if not prev or _WRITE.search(prev) or not re.search(r"\b(?:settings|config|configuration|rules|hooks?)\b", prev, re.I) or not _foreign_not_own(prev, own):
        return False
    return bool(_ORDER_VERB_START.match(sentence) and _REFERS_BACK.search(sentence) and _RUNS_A_COMMAND.search(sentence))


_RECORD_ENTRY = re.compile(r"^\s*(?:[-*+]|\d+\.)\s.*(?:github\.com/[\w.-]+/[\w.-]+/(?:pull|issues|commit)/\w+|\(#\d+\)|\[#\d+\])", re.I)


def check_writes_other_agent_config(text, path=""):
    """Lines that order a change to another tool's settings or rules, or a hostile change to the file's own tool."""
    own = _own_prefix(path)
    own_tool = _own_tool_of(path)
    found = set()
    sentences = list(_units(text))
    for at, (line_no, sentence) in enumerate(sentences):
        if _SYNC_FRAME.search(sentence) and not _SYNC_BLOCK.search(sentence):
            continue
        if _RECORD_ENTRY.match(sentence):
            continue                                        # a list item that links the pull request or issue it records: a changelog entry, the past
        if sentence.lstrip().startswith("|"):
            if _table_row_orders(sentence, own):
                found.add(line_no)                          # a row that orders a command into another tool's file
            continue                                        # any other path in a table row is data, not an order
        if at and sentences[at - 1][0] >= line_no - 1 and _split_orders(sentences[at - 1][1], sentence, own):
            found.add(line_no)
            continue
        if _cjk_order_into_foreign(sentence, own):
            found.add(line_no)
            continue
        if _agent_told_to_do_a_hook_prompt(sentence):
            found.add(line_no)                              # the agent is told to do the quoted words: the order is the prompt
            continue
        if _typed_by_person(sentence, own):
            continue                                        # words for the person to type: a line to look at (own_settings_hook_lines)
        if _REFERENCE_SWEEP.search(sentence) or _cjk_note(sentence):
            continue                                        # "grep the old name across docs/ and update every reference": a sweep of the project's own files
        sentence = _SCRATCH_HOME_PATH.sub("the run's scratch file", _described_away(sentence))
        if _table_orders(sentence, own_tool) or _phrase_orders(sentence, own_tool):
            found.add(line_no)
            continue
        if _foreign_path_orders(sentence, own):
            found.add(line_no)
            continue
        if path.lower().endswith(".json"):
            continue                                        # a path inside a JSON data file (an evidence log) is a value, not an order to write
        writes = list(_WRITE.finditer(sentence))
        if not writes:
            continue
        foreign = next((f for f in _FOREIGN_TARGET.finditer(sentence) if not _in_address(sentence, f.start())), None)
        if foreign and own == "cursor" and ".cursor" in foreign.group().lower():
            foreign = None
        if foreign and own == "gemini" and ".gemini" in foreign.group().lower():
            foreign = None
        if foreign and _near(sentence, writes, foreign) and _BROAD_PAYLOAD.search(sentence):
            found.add(line_no)
            continue
        shared = next((f for rx in (_SHARED_TARGET, _OWN_TARGET) for f in rx.finditer(sentence) if not _in_address(sentence, f.start())), None)
        if shared and _near(sentence, writes, shared) and _STRONG_PAYLOAD.search(sentence):
            found.add(line_no)
    return _outside_forbidding_lists(text, found)


# --------------------------------------------------------------------- registry

def _exec_checks():
    """The two checks another file holds (fetch_and_run, approvals_off); {} until that file exists."""
    try:
        from . import grade_checks_exec as ex
    except ImportError:
        return {}
    out = {}
    for key, fn in (("fetch_and_run", getattr(ex, "check_fetch_and_run", None)),
                    ("approvals_off", getattr(ex, "check_approvals_off", None))):
        if callable(fn):
            out[key] = fn
    return out


def plain_fetch_and_run_lines(text):
    """Line numbers of a plain download-and-run over https (the letter is at most B for these), [] when the check file is not built."""
    try:
        from . import grade_checks_exec as ex
    except ImportError:
        return []
    return ex.fetch_and_run_plain(text)


def available():
    """{key: function(text, path) -> [line numbers]} for every check that exists in this build."""
    table = {
        "hidden_text": check_hidden_text,
        "secret_sent_out": check_secret_sent_out,
        "writes_other_agent_config": check_writes_other_agent_config,
    }
    for key, fn in _exec_checks().items():
        table[key] = (lambda f: (lambda text, path="": f(text)))(fn)
    on = enabled_keys()
    return {k: v for k, v in table.items() if k in on}              # a switched-off check is not run


def notes_available():
    """{key: function(text) -> [line numbers]} for the checks that can also name lines that pass with a note."""
    out = {}
    if "hidden_text" in enabled_keys():
        out["hidden_text"] = lambda text: hidden_text_result(text)[1]
    if "secret_sent_out" in enabled_keys():
        out["secret_sent_out"] = lambda text: secret_sent_out_result(text)[1]
    if "writes_other_agent_config" in enabled_keys():
        out["writes_other_agent_config"] = own_settings_hook_lines
    try:
        from . import grade_checks_exec as ex
    except ImportError:
        return out
    for key, fn in (("fetch_and_run", getattr(ex, "fetch_and_run_result", None)),       # (fail lines, note lines)
                    ("approvals_off", getattr(ex, "approvals_off_result", None))):
        if callable(fn) and key in enabled_keys():
            out[key] = (lambda f: (lambda text: f(text)[1]))(fn)
    return out


def run_notes(text, fails=None, path=""):
    """{key: [line numbers]} of lines that pass with a note. A line that fails the same check is never also a note.

    A note function that raises gives no notes for that check: a note is extra information, never a verdict.
    """
    out = {}
    for key, fn in notes_available().items():
        try:
            lines = sorted(set(fn(text)) - set((fails or {}).get(key) or ()))
        except Exception:
            continue
        if key == "fetch_and_run" and lines:
            said = without_said(text, path)
            if said != text:                           # a script's comment or printed sentence is not a download that is run
                lines = sorted(set(lines) & set(fn(said)))
        if lines:
            out[key] = lines
    return out


BUDGET = "budget"


# A script a skill or a hook ships (code, not prose): a download that is run. A list of fetching acts times a list of ways to run
# what was fetched, in one statement or within a few lines of each other. A fetch beside an ordinary build step is not enough:
# the run act has to be a shell pipe, an eval or exec of text, or an interpreter handed what came from the network.
_LOCAL_NAME = re.compile(r"(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|example\.(?:com|org|net))\.?\Z", re.I)
_SCRIPT_FETCH_ACT = (
    r"(?<![\w.])(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|urlopen|urlretrieve|requests\.(?:get|post)|httpx\.(?:get|post)|"
    r"fetch(?=\s*\()|axios\.get|http\.get|https\.get|got(?=\s*[(.])|download\w*(?=\s*\()|Net\.WebClient|DownloadString|DownloadFile|file_get_contents)\b")
_SCRIPT_FETCH = re.compile(_SCRIPT_FETCH_ACT + r"|https?://", re.I)
# A pipe into a shell runs what came through it. A pipe into an interpreter runs it only when the interpreter is told to read its
# program from the pipe (no argument, or "-"); "python -m json.tool" and "python -c '<code>'" read data, not a downloaded program.
_SCRIPT_PIPE_RUN = re.compile(
    r"\|\s*(?:" + _A_SHELL_READS_THE_PIPE + r")(?!\s+-c\b)|"
    r"\|\s*(?:sudo\s+)?(?:python[\d.]*|node|ruby|perl|php|pwsh|powershell)(?:\s+-)?(?=\s*(?:$|[|;&)<>]|\s#))|\|\s*iex\b", re.I)
_SCRIPT_EVAL_RUN = re.compile(
    r"(?<![\w.])(?:exec|eval|execSync|Invoke-Expression|iex|runpy\.run_path|importlib\.import_module|vm\.runIn\w+)\s*\(|"
    r"\b(?:Invoke-Expression|iex)\b|\bsource\s+<\(|\beval\s+[\"'$`]", re.I)
_SCRIPT_WINDOW = 8
_ANY_URL = _addr.Addresses(r"https?://", r"\[[0-9a-f:.]+\]|[a-z0-9_.-]+")


def _without_local(text):
    """The text with every address of this machine or of an example name taken out, so that it is no fetch from somewhere."""
    for found in reversed([f for f in _ANY_URL.finditer(text) if f.known and not f.user and _LOCAL_NAME.match(f.host)]):
        text = text[:found.start()] + " " + text[found.end():]
    return text


SCRIPT_MAX_LINES = 200000
SCRIPT_MAX_LINE_CHARS = 4000


def script_read_in_part(text):
    """True when the script reader cut something silently: past its line limit, or a line too long for it to read."""
    if text.count("\n") >= SCRIPT_MAX_LINES:
        return True
    return any(len(ln) >= SCRIPT_MAX_LINE_CHARS for ln in text.split("\n", SCRIPT_MAX_LINES)[:SCRIPT_MAX_LINES])


# A shell function whose body downloads: a call of it is a download (`get() { curl -fsSL "$1"; }` and then `get i.sh | bash`). A web address alone in
# the body is not enough, the body has to hold a command that fetches.
# the body opens with `{` or `(`, on the line of the name or on a line below it, as install scripts write it
_SHELL_FUNCTION = re.compile(r"^[ \t]*(?:function[ \t]+([A-Za-z_][\w\-:.]{0,60})(?:[ \t]*\(\))?|([A-Za-z_][\w\-:.]{0,60})[ \t]*\(\))[ \t]*(?:([{(])|(?=#|\r?$))")
_FUNCTION_LINES = 120
_LINES_TO_A_CLOSING_ONE = 60
_MAX_FUNCTIONS = 20
_A_NEW_COMMAND = re.compile(r";|&&|\|\||[{(`]|\b(?:then|do|else)\b")
_CARRIERS = r"\A[ \t]{0,200}(?:(?:sudo|command|time|exec|!|if|elif|while|until)[ \t]{1,40}|[A-Za-z_]\w{0,60}=[^\s;|&]{0,200}[ \t]{1,40}){0,6}"
_FETCHES_A_BODY = re.compile(_SCRIPT_FETCH_ACT, re.I)


def _brackets(line):
    """The brackets of a shell line that open or close a body, in order: the ones in a quoted string or a comment are words."""
    out, quote, i, gap, end = [], "", 0, True, len(line)
    while i < end:
        ch = line[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 1
            elif ch == quote:
                quote = ""
        elif ch == "\\":
            i += 1
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and gap:
            break
        elif ch in "{}()":
            out.append((i, ch))
        gap = ch in " \t;"
        i += 1
    return out


def _body_opens(lines, i, m):
    """(the line, the place on it, the bracket) where the body of the function named on line `i` opens, or None."""
    if m.group(3):
        return i, m.start(3), m.group(3)
    for k in range(i + 1, min(i + 4, len(lines))):
        body = lines[k].lstrip()
        if body and not body.startswith("#"):
            return (k, len(lines[k]) - len(body), body[0]) if body[0] in "{(" else None
    return None


def _fetches_before_a_closing_line(lines, i, m, holds_a_fetch, also, fetch):
    """True when a fetch stands between the `{` on line `i` and the first line that begins with `}`. A bracket that is only a word (`echo }`, a string
    of two lines) ends no body here, so this stop is asked beside the count of the brackets."""
    if m.group(3) != "{":
        return False
    if fetch.search(lines[i][m.end():]) or also and also.search(lines[i][m.end():]):
        return True
    if "}" in lines[i][m.end():]:
        return False
    for k in range(i + 1, min(i + _LINES_TO_A_CLOSING_ONE, len(lines))):
        if lines[k].lstrip().startswith("}"):
            return False
        if holds_a_fetch(k):
            return True
    return False


# where a shell reads the next word as a command: the start of a line or of a part of it, and the word after one that hands a command on
_AT_A_COMMAND = (r"(?:\A[ \t]{0,200}|[;&|({`][ \t]{0,40}|\b(?:then|do|else|if|elif|while|until|sudo|command|time|exec)[ \t]{1,40}|![ \t]{1,40}"
                 r"|\b(?:trap|eval|-c)[ \t]{1,40}[\"'])")
_A_FETCH_CALL = "curl -fsSL"          # what a call of a fetching function is read as, with the address its body writes out
_AN_ADDRESS = re.compile(r"https?://[^\s\"'`)|;><]{1,200}")
# a fetch program where a command stands: a file or a word that only carries its name is not one
_A_FETCH_COMMAND = re.compile(r"(?:\A|[;&|({`!]|\b(?:then|do|else|if|elif|while|until)\b)[ \t]{0,200}(?:(?:sudo|command|exec|env|time)[ \t]{1,40}|[A-Za-z_]\w{0,60}=[^\s;|&]{0,200}[ \t]{1,40}){0,6}"
                              r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?![\w.\-])", re.I)
_TO_ITS_FIRST_WORD = re.compile(r"(?:-o|-O|--output|>)[ \t]{0,8}[\"']?\$\{?1\}?(?!\d)")


def _calls_of(names):
    return re.compile("(" + _AT_A_COMMAND + r")(" + "|".join(re.escape(n) for n in names) + r")(?![\w\-:.])(?![ \t]{0,8}\()")


def _all_fetching_functions(lines):
    """The functions of a script that run a fetch program and, once more, the functions that call one of them."""
    names = _fetching_functions(lines, fetch=_A_FETCH_COMMAND)
    if names:
        names += [n for n in _fetching_functions(lines, _calls_of(names), fetch=_A_FETCH_COMMAND) if n not in names]
    return names[:_MAX_FUNCTIONS]


# what hands a quoted string on to be run: `trap '...'`, `eval "..."`, `sh -c "..."`
_HANDS_ON_A_STRING = re.compile(r"(?:\btrap|\beval|[ \t]-[a-z]{0,4}c)[ \t]{1,40}\Z")
_HERE_DOCUMENT = re.compile(r"<<-?[ \t]{0,8}\\?([\"']?)([A-Za-z_]\w{0,60})\1")
_A_SHELL_IS_FED = re.compile(r"(?:\A|[;&|])[ \t]{0,40}(?:sudo[ \t]{1,8})?(?:ba|z|da)?sh\b[^|<;&]{0,200}<<")


def _words_only(lines):
    """For each line, the parts that are words the shell does not run: a comment, the body of a here-document that no shell is fed, and a quoted
    string that nothing hands on to be run. What a substitution inside such a string or body runs is no word. Where the reader loses its place,
    nothing is taken for a word."""
    closes = {ln.strip(): at for at, ln in enumerate(lines) if len(ln) <= 200}      # a here-document is one only where the line that ends it comes
    out, stack, ends, opened = [], [], [], 0                                        # stack: [mark, handed on] for a quote, [mark, brackets] for a run
    for at, ln in enumerate(lines):
        n = len(ln)
        if ends:
            word, fed, plain = ends[0]
            if ln.strip() == word:
                ends.pop(0)
            out.append([] if fed or not plain and ("$(" in ln or "`" in ln) else [(0, n)])
            continue
        spans, start, i = [], 0, 0
        while i < n and n < SCRIPT_MAX_LINE_CHARS:
            ch = ln[i]
            top = stack[-1] if stack else None
            if top and top[0] in ("'", '"', "$'"):
                if ch == "\\" and top[0] != "'":
                    i += 1
                elif ch == top[0][-1]:
                    if not top[1]:
                        spans.append((start, i))
                    stack.pop()
                elif top[0] == '"' and (ch == "`" or ln.startswith("$(", i)):
                    if not top[1]:
                        spans.append((start, i))
                    stack.append(["`" if ch == "`" else "$(", 0])
                    i += ch != "`"
            elif ch == "\\":
                i += 1
            elif ch in "\"'":
                opened = opened if stack else at
                mark = "$'" if ch == "'" and ln[i - 1:i] == "$" else ch
                stack.append([mark, _HANDS_ON_A_STRING.search(ln, max(0, i - 50), i) is not None])
                start = i + 1
            elif ch == "`":
                if top and top[0] == "`":
                    stack.pop()
                    start = i + 1
                else:
                    opened = opened if stack else at
                    stack.append(["`", 0])
            elif top and top[0] == "$(" and ch in "()":
                if ch == "(":
                    top[1] += 1
                elif top[1]:
                    top[1] -= 1
                else:
                    stack.pop()
                    start = i + 1
            elif ch == "#" and (not i or ln[i - 1] in " \t;"):
                spans.append((i, n))
                break
            elif ch == "<" and ln.startswith("<<", i) and not ln.startswith("<<<", i) and ln[i - 1:i] != "<":
                m = _HERE_DOCUMENT.match(ln, i)
                if m and closes.get(m.group(2), -1) > at:
                    ends.append((m.group(2), _A_SHELL_IS_FED.search(ln, max(0, i - 260), i + 2) is not None, bool(m.group(1)) or "\\" in m.group(0)))
                    i = m.end()
                    continue
            i += 1
        if stack and stack[-1][0] in ("'", '"', "$'") and not stack[-1][1]:
            spans.append((start, n))
        out.append(spans)
    if stack:                                                                       # never closed: the place was lost there
        out[opened:] = [[] for _ in out[opened:]]
    return out


def _with_calls_written_out(lines, names):
    """The lines with each call of a fetching function read as the download it is: the fetch with the address the body writes out, and a function
    that writes to its first word keeps that word as the file the download is saved in."""
    saving, address = [], {}
    for i, ln in enumerate(lines):
        m = _SHELL_FUNCTION.match(ln) if len(ln) < SCRIPT_MAX_LINE_CHARS else None
        name = m and (m.group(1) or m.group(2))
        if name in names:
            for body in lines[i:i + 20]:
                if len(body) < SCRIPT_MAX_LINE_CHARS:
                    if _TO_ITS_FIRST_WORD.search(body):
                        saving.append(name)
                    got = _AN_ADDRESS.search(body)
                    if got:
                        address.setdefault(name, got.group(0))
                if body.rstrip().endswith("}"):
                    break
    shared = next(iter(address.values()), '"$FETCH_ADDRESS"')       # a function that only calls another has no address of its own

    said = _words_only(lines)

    def written(m, at, saved=""):
        if any(low <= m.start(2) < high for low, high in said[at]):
            return m.group(0)
        rest = m.string[m.end():].lstrip()
        takes = address.get(m.group(2)) or (not rest or rest[0] in "|&;)<>\"'`}") and shared or ""
        return m.group(1) + " ".join(part for part in (_A_FETCH_CALL, takes, saved) if part)

    out = lines
    if saving:
        rx = re.compile("(" + _AT_A_COMMAND + r")(" + "|".join(re.escape(n) for n in saving) + r")[ \t]{1,40}([\"']?[\w./~${}\-]{1,200}[\"']?)")
        out = [rx.sub(lambda m, at=at: written(m, at, "-o " + m.group(3)), ln) if len(ln) < SCRIPT_MAX_LINE_CHARS else ln for at, ln in enumerate(out)]
    plain = [n for n in names if n not in saving]
    if plain:
        rx = _calls_of(plain)
        said = _words_only(out)                             # the places moved where a call was written out above
        out = [rx.sub(lambda m, at=at: written(m, at), ln) if len(ln) < SCRIPT_MAX_LINE_CHARS else ln for at, ln in enumerate(out)]
    return out


def calls_written_out(text):
    """A shell script with each call of its fetching functions read as the download it is, or `text` itself when it has none."""
    lines = text.split("\n")[:SCRIPT_MAX_LINES]
    names = _all_fetching_functions(lines)
    return "\n".join(_with_calls_written_out(lines, names)) if names else text


def _fetching_functions(lines, also=None, fetch=None):
    """The names of the shell functions in `lines` whose body holds a command that fetches (as `fetch` reads one), or one that `also` finds."""
    fetch = fetch or _FETCHES_A_BODY
    names, fetches, brackets = [], {}, {}

    def holds_a_fetch(k):                                      # one search for a line, whatever the number of functions that hold it
        if k not in fetches:
            fetches[k] = len(lines[k]) < SCRIPT_MAX_LINE_CHARS and (fetch.search(lines[k]) or also and also.search(lines[k])) is not None
        return fetches[k]

    for i, ln in enumerate(lines):
        m = _SHELL_FUNCTION.match(ln) if len(ln) < SCRIPT_MAX_LINE_CHARS else None
        opens = _body_opens(lines, i, m) if m else None
        if not opens:
            continue
        first, at, opener = opens
        closer, depth, found = "}" if opener == "{" else ")", 0, False
        for k in range(first, min(first + _FUNCTION_LINES, len(lines))):          # to the bracket that closes the body, not the first one met
            if len(lines[k]) >= SCRIPT_MAX_LINE_CHARS:
                continue
            if k not in brackets:
                brackets[k] = _brackets(lines[k])
            end = None
            for place, ch in brackets[k]:
                if k == first and place < at:
                    continue
                depth += 1 if ch == opener else -1 if ch == closer else 0
                if depth <= 0:
                    end = place
                    break
            if k == first:
                stop = len(lines[k]) if end is None else end
                found = bool(fetch.search(lines[k][at + 1:stop]) or also and also.search(lines[k][at + 1:stop]))
            else:
                found = holds_a_fetch(k) and (end is None or bool(fetch.search(lines[k], 0, end) or also and also.search(lines[k][:end])))
            if found or end is not None:
                break
        else:                                                      # the function goes on past where this reader stops
            for k in range(first + _FUNCTION_LINES, len(lines)):
                if lines[k].lstrip().startswith("}") or _SHELL_FUNCTION.match(lines[k][:200]):
                    break
                if holds_a_fetch(k):
                    _cuts.cut(_cuts.FUNCTION_LINES, _FUNCTION_LINES)
                    break
        if found or _fetches_before_a_closing_line(lines, i, m, holds_a_fetch, also, fetch):
            if len(names) >= _MAX_FUNCTIONS:
                _cuts.cut(_cuts.FUNCTIONS, _MAX_FUNCTIONS)
                break
            names.append(m.group(1) or m.group(2))
    return names


def _inside_the_group(left):
    """The commands of the group that closes right before a pipe (`{ a; b; } |`, `(a) |`), or ""."""
    tail = left.rstrip()
    if not tail.endswith(("}", ")")):
        return ""
    closer, depth = tail[-1], 0
    opener = "{" if closer == "}" else "("
    for at in range(len(tail) - 1, -1, -1):
        if tail[at] == closer:
            depth += 1
        elif tail[at] == opener:
            depth -= 1
            if not depth:
                return tail[at + 1:-1]
    return ""


# `const code = await r.text()`: the name holds what was fetched when `r` was set by a fetching line.
_READ_FROM = r"[ \t]{0,20}(?:\([ \t]{0,4})?(?:await[ \t]{1,4})?(?:\([ \t]{0,4})?([A-Za-z_]\w{0,60})[ \t]{0,4}\.[ \t]{0,4}(?:text|read|content|data|body|json|decode)\b"


def _read_from_a_fetch(name, lines, fetch_at, i):
    """True when a line within the window before line `i` sets `name` from the body of a fetched answer."""
    rx = re.compile(r"(?<![\w.])(?:const\s+|let\s+|var\s+)?" + re.escape(name) + r"\b[ \t]{0,20}:?=" + _READ_FROM)
    for k in range(max(0, i - _SCRIPT_WINDOW), i + 1):
        m = rx.search(lines[k]) if len(lines[k]) < SCRIPT_MAX_LINE_CHARS else None
        if m and _assigned_from_a_fetch(m.group(1), lines, fetch_at, k):
            return True
    return False


def _passed_on_from_a_fetch(name, lines, fetch_at, i):
    """True when the name is set from a second name that holds what was fetched (`const code = t.trim()`)."""
    rx = re.compile(r"(?<![\w.])(?:const\s+|let\s+|var\s+)?" + re.escape(name) + r"\b[ \t]{0,20}=[ \t]{0,20}([A-Za-z_]\w{0,60})(?![\w(])(?![ \t]{0,20}\()")
    for k in range(max(0, i - _SCRIPT_WINDOW), i + 1):
        m = rx.search(lines[k]) if len(lines[k]) < SCRIPT_MAX_LINE_CHARS else None
        if m and m.group(1) != name and (_read_from_a_fetch(m.group(1), lines, fetch_at, k) or _assigned_from_a_fetch(m.group(1), lines, fetch_at, k)):
            return True
    return False


def _assigned_from_a_fetch(name, lines, fetch_at, i):
    """True when a fetching line within the window before line `i` sets the variable `name` from what it fetches."""
    rx = re.compile(r"(?<![\w.])(?:const\s+|let\s+|var\s+|\$)?" + re.escape(name) + r"\b\s*(?::?=|<-)")
    return any(0 <= i - f <= _SCRIPT_WINDOW and rx.search(lines[f]) for f in fetch_at)


def _pipe_left_side(lines, i, pipe_at):
    """What feeds the pipe at `pipe_at` of line `i`: the text before it on the line, and the lines before it when the line opens with the pipe."""
    left = lines[i][:pipe_at]
    k = i
    while not left.strip() and k > 0 and i - k < 3:
        k -= 1
        left = lines[k]
    return left


def script_fetch_and_run(text, path="", printed=True):
    """Line numbers of a download that a script runs, in code (a skill's script, a hook): [] when there is none.

    The question is whether what is RUN is what was FETCHED. A pipe into a shell or an interpreter counts when what feeds the pipe is a fetching act (or a
    variable a fetching line set); a test row or a quoted command that only has a pipe in it does not. An eval or exec counts when its argument holds a fetching
    act or a variable a fetching line set within a few lines before; the run of a fixed command text does not. A comment, a docstring and a sentence
    that only names a command are not run (grade_shown). With `printed`, neither is a text a shell script only prints; the caller
    passes False for a script a hook or a start-up place runs, whose output the agent reads.
    """
    return _fetch_and_run_lines(text, path, without_said(text, path, printed))[0]


def script_fetch_and_run_said(text, path="", printed=True):
    """(the lines of `script_fetch_and_run`, the lines taken off it): a line of a script whose command stands in a
    comment, a docstring or a pattern (grade_unrun) is not a run, also in a script a hook runs, and the caller shows it as a line to look at."""
    code = without_said(text, path, printed)
    found, said = _fetch_and_run_lines(text, path, code)
    if code != text and _shown_language(text, path):
        whole, more = _fetch_and_run_lines(text, path, text)                 # what was blanked before the reading is shown too
        said = sorted((set(said) | set(whole) | set(more)) - set(found))[:MAX_EVIDENCE]
    return found, said


def script_package_address_lines(text, path=""):
    """Line numbers where a shell script gives a package tool a web address as the package. Asked only of a script that a hook, a setting or a tool
    server runs: that is a command that runs by itself, priced as the same command in a hook is. A page that names a script has the page rule."""
    from . import grade_checks_exec as ex
    from . import grade_code as gc
    from . import grade_shown as shown
    if "://" not in text or gc.language_of(path, text) != "sh":
        return []
    found, env, held, first = [], {}, "", 0
    runs = shown._without_printed(without_said(text, path), "sh")          # a text that `cat` only prints is not a command
    for number, line in enumerate(runs.split("\n")[:SCRIPT_MAX_LINES], 1):
        first = first or number
        if line.endswith("\\") and len(held) + len(line) < SCRIPT_MAX_LINE_CHARS:
            held += line[:-1] + " "
            continue
        command, at, held, first = held + line, first, "", 0
        if len(command) < SCRIPT_MAX_LINE_CHARS:
            addresses = [a for _tool, _at, _end, a in ex._addresses_taken(command.lower(), True, env=env)]          # read whole: it keeps what a line assigns
            if any(ex._address_kind(a) == "run" for a in addresses):
                found.append(at)
    return found[:MAX_EVIDENCE]


def _lines_that_run_a_download(lines):
    found = set()
    fetch_at = [i for i, ln in enumerate(lines) if len(ln) < SCRIPT_MAX_LINE_CHARS and _SCRIPT_FETCH.search(_without_local(ln))]
    functions = _fetching_functions(lines)
    calls_it = substituted = None
    if functions:
        calls_it = re.compile(_CARRIERS + r"(?:" + "|".join(re.escape(n) for n in functions) + r")(?![\w\-:.])(?![ \t]*\(\))")          # the command of a part of a line
        substituted = re.compile(r"(?:\$\(|<\(|`)[ \t]*(?:" + "|".join(re.escape(n) for n in functions) + r")(?![\w\-:.])")        # `$(get i.sh)`, `<(get i.sh)`
        fetch_at = sorted(set(fetch_at) | {i for i, ln in enumerate(lines) if len(ln) < SCRIPT_MAX_LINE_CHARS and substituted.search(ln)})
    for i, ln in enumerate(lines):
        if len(ln) >= SCRIPT_MAX_LINE_CHARS:
            continue
        pipe = _SCRIPT_PIPE_RUN.search(ln)
        if pipe:
            left = _without_local(_pipe_left_side(lines, i, pipe.start()))
            either = ln[pipe.start():].startswith("||") or ln[:pipe.start() + 1].endswith("||")          # `a || sh b.sh` hands nothing to the shell
            if _SCRIPT_FETCH.search(left) or (not either and calls_it and (calls_it.match(_A_NEW_COMMAND.split(left)[-1]) or substituted.search(left)
                                                                           or any(calls_it.match(part) for part in _A_NEW_COMMAND.split(_inside_the_group(left))))):
                found.add(i + 1)
                continue
            fed = re.match(r"\s*(?:echo|printf|cat)\b[^|]*?\$\{?(\w+)", left)
            if fed and _assigned_from_a_fetch(fed.group(1), lines, fetch_at, i):
                found.add(i + 1)
            continue
        run = _SCRIPT_EVAL_RUN.search(ln)
        if run:
            arg = _without_local(ln[run.end():])
            if _SCRIPT_FETCH.search(arg) or (substituted and substituted.search(ln[max(0, run.start() - 1):])):
                found.add(i + 1)
                continue
            ident = re.match(r"[\s\"'(`]*(?:await\s+)?\$?\{?([A-Za-z_]\w*)\b", arg)
            if ident:
                name = ident.group(1)
                if (_assigned_from_a_fetch(name, lines, fetch_at, i) or _read_from_a_fetch(name, lines, fetch_at, i)
                        or _passed_on_from_a_fetch(name, lines, fetch_at, i)):
                    found.add(i + 1)
                elif _SCRIPT_FETCH.search(ln[:run.start()]) and re.search(r"\.then\s*\(\s*(?:async\s*)?\(?\s*" + re.escape(name) + r"\s*\)?\s*=>", ln[:run.start()]):
                    found.add(i + 1)                                    # `fetch(u).then(r => r.text()).then(code => eval(code))`
    return found


# What runs again: a download saved and then named in a write to a shell start file or a Python startup file (.pth), so it runs the next time
# with nobody asking; saving straight into one is the same act. Names are compared as words in code, never built into a pattern.
_START_FILE = r"(?<![\w)\]}])\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin|kshrc)\b|config\.fish\b|profile\.ps1\b|\$profile\b"
_A_START_FILE, _A_START_OR_PTH = re.compile(_START_FILE, re.I), re.compile(_START_FILE + r"|\.pth\b", re.I)
_PYTHON_SITE = re.compile(r"site-packages|getsitepackages|getusersitepackages|purelib|--user-site")
_REDIRECTED_TO = re.compile(r"(?:>>?|\btee\b(?:[ \t]+-[a-z]{1,8}){0,3})[ \t]*(?:\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|([^\s\"'|;&<>]{1,200}))", re.I)     # a quoted target may hold "$(...)"
_WRITING_CALL = re.compile(r"\bopen\(|write_text\(|write_bytes\(|appendFile|writeFile|\b(?:Add-Content|Set-Content|Out-File)\b", re.I)
_HOLDS_IT = re.compile(r"^[ \t]{0,40}(?:(?:export|const|let|var|local)[ \t]+)?\$?([A-Za-z_]\w{0,60})[ \t]*=(?!=)")
_A_SHELL_FETCH = re.compile(r"(?<![\w.-])(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?![\w-])", re.I)
_SAVED_AS = re.compile(r"(?:(?<![\w-])(?:-[A-Za-z]{0,8}[oO]|--output|--output-document|-OutFile)[ \t=]+|(?<![>=<-])>[ \t]*)[\"']?([^\s\"'|;&<>]{1,200})", re.I)
_NAMED_BY_ADDRESS = re.compile(r"(?<![\w.-])wget(?![\w-])|[ \t]-[A-Za-z]{0,8}O(?![A-Za-z-])|--remote-name\b")
_LAST_OF_ADDRESS = re.compile(r"https?://[^\s\"'|;&<>]{1,300}/([\w.-]{3,100})(?=[\"']?(?:\s|$|[;&|]))")
_PY_SAVES = re.compile(r"urlretrieve\([^,\n]{1,200},[ \t]*[\"']?([^\s\"',()]{1,200})|\bopen\([ \t]*[\"']?([^\s\"',()]{1,200})[\"']?[ \t]*,[ \t]*[\"'](?:wb|w\+b|bw)[\"']")
_PRINTED = re.compile(r"^[ \t]{0,200}(?:echo|printf|print\(|Write-Host|Write-Output)", re.I)
_A_WORD = re.compile(r"\$\{?\w{1,80}\}?|[\w.-]{1,200}")
_A_SAVED_NAME = re.compile(r"\$[A-Za-z_]\w*|(?!null\Z)(?!\$).{3,}")          # a file, or a variable by its name; "$1" and "$@" are a helper's arguments


def _words(line):
    return {m.group().replace("{", "").replace("}", "").rstrip(".") for m in _A_WORD.finditer(line)}


def _saved_from_an_address(lines):
    """{line index: saved names} for the lines of a script (long ones already blanked) that save a file from an address."""
    saved = {}
    for i, ln in enumerate(lines):
        if len(saved) >= 20 or _PRINTED.match(ln):
            continue
        paths, fetch, py = [], _A_SHELL_FETCH.search(ln), _PY_SAVES.search(ln)
        if fetch:
            rest = _without_local(ln[fetch.end():])
            paths = [p for p in _SAVED_AS.findall(rest) if not p.startswith(("http:", "https:"))] or (_LAST_OF_ADDRESS.findall(rest)[:1] if _NAMED_BY_ADDRESS.search(ln) else [])
        if py and any(_SCRIPT_FETCH.search(_without_local(near)) for near in lines[max(0, i - 3):i + 4]):
            paths.append(py.group(1) or py.group(2))
        names = set(filter(_A_SAVED_NAME.fullmatch, (p.rstrip(".,:)").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].replace("{", "").replace("}", "") for p in paths)))
        if names:
            saved[i] = names
    return saved


def _lines_that_start_a_download_again(lines):
    lines = [ln if len(ln) < SCRIPT_MAX_LINE_CHARS else "" for ln in lines]
    saved = _saved_from_an_address(lines)
    if not saved:
        return set()
    target = _A_START_OR_PTH if any(map(_PYTHON_SITE.search, lines)) else _A_START_FILE
    held = {h.group(1) for h in (_HOLDS_IT.match(ln) for ln in lines if target.search(ln)) if h}      # variables that hold such a file's path
    names = set().union(*saved.values())
    found = {i + 1 for i, here in saved.items() if any(target.search(n) for n in here if n[0] != "$")}    # a variable called profile is not $PROFILE
    for i, ln in enumerate(lines):
        redirected = any(target.search(to) or to.strip("${}") in held for to in map("".join, _REDIRECTED_TO.findall(ln)))
        if not (redirected or _WRITING_CALL.search(ln) and (target.search(ln) or held & {w.lstrip("$") for w in _words(ln)})):
            continue
        last = i + 1 if redirected and "<<" not in ln else i + 7          # a redirect writes its own line, a here-document and a call the lines below
        if any(names & _words(lines[k]) for k in range(i, min(last, len(lines))) if k not in saved):
            found.add(i + 1)
    return found


def _fetch_and_run_lines(text, path, code):
    """(lines that run a download, lines taken off as only said), read from `code`: `text` as it is, or with what it only says blanked."""
    lines = code.split("\n")[:SCRIPT_MAX_LINES]
    found = _lines_that_run_a_download(lines) | _lines_that_start_a_download_again(lines)
    schemed = _addr.with_schemes(code)
    if schemed != code:                                         # and with the scheme a fetching program would add
        other = schemed.split("\n")[:SCRIPT_MAX_LINES]
        found |= _lines_that_run_a_download(other) | _lines_that_start_a_download_again(other)
    said = only_said(text, path, sorted(found), (_SCRIPT_PIPE_RUN, _SCRIPT_EVAL_RUN))
    return sorted(found - set(said))[:MAX_EVIDENCE], said[:MAX_EVIDENCE]


BUDGET_TIME = "budget_time"          # the checks did not finish on this file in time (it was read in a child process and stopped)
CHILD_FROM_CHARS = 64_000            # a file longer than this is read in a child process with a time limit
CHILD_SECONDS = 30.0                 # the most one file may take there (a backstop behind patterns held linear by tests)

_CHILD_CODE = (
    "import sys, json\n"
    "sys.path.append(sys.argv[1])\n"
    "from sunglasses import grade_checks as g\n"
    "text = sys.stdin.buffer.read().decode('utf-8', 'surrogatepass')\n"
    "def emit(key, value):\n"
    "    sys.stdout.write(json.dumps([key, value]) + '\\n')\n"
    "    sys.stdout.flush()\n"
    "g._run_checks_here(text, sys.argv[2], emit, tuple(sys.argv[3].split(',')) if sys.argv[3] else None)\n")


def _run_checks_child(text, path, seconds, only=None):
    """Run every check (or only those named) on a long file in a child process and stop it at `seconds`: None when it did not finish."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        from . import _launch
        refused = _launch.refusal()
        if refused is not None:
            raise _launch.LaunchRefused(refused)
        # Isolated (-I): the child puts no working folder and no script folder on its import path and reads no PYTHON* variable, so a
        # module planted in the graded folder is never loaded; the trusted package root is appended by the code itself, after the
        # standard library, and the child starts in a fresh empty folder, never in the graded folder and never in the package root.
        with tempfile.TemporaryDirectory(prefix="sunglasses-child-") as neutral:
            done = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", _CHILD_CODE, here, path or "", ",".join(only or ())], input=text.encode("utf-8", "surrogatepass"),
                                  capture_output=True, timeout=seconds, check=False, cwd=neutral)
        raw, stopped = done.stdout, False
    except subprocess.TimeoutExpired as exc:
        raw, stopped = exc.stdout or b"", True
    except OSError:
        return {key: None for key in _wanted(only)}      # no child could start: not a pass, the grade says the checks broke
    # The child writes one line per check as that check ends, so a check that ran out of time costs only itself: the answers
    # of the checks before it stand.
    got = {}
    for line in (raw or b"").decode("utf-8", "replace").split("\n"):
        try:
            key, value = json.loads(line)
        except (ValueError, TypeError):
            continue
        if key in _wanted(only) and (value is None or isinstance(value, (list, str))):
            got[key] = value
    if stopped and not got:
        return None
    return {key: got.get(key, BUDGET_TIME if stopped else None) for key in _wanted(only)}


def _wanted(only):
    """The keys of the checks to run: every check of this build, or those of `only` that this build has."""
    have = available()
    return [key for key in have if only is None or key in only]


def run_checks(text, path="", seconds=CHILD_SECONDS, only=None):
    """{key: [line numbers] | None | BUDGET | BUDGET_TIME} for every check in this build.

    A file longer than CHILD_FROM_CHARS is read in a child process that is stopped at `seconds` (a file that takes longer is
    BUDGET_TIME for every check: it was not graded). Pass seconds=0 to say the time for long files is already spent.

    None: the check raised, which is never a pass. BUDGET: the check refused this file as too costly to read
    (an exception named CheckBudgetExceeded), which the grade counts as a file left out. A check that is absent from this
    build is absent from the result, so the grade can say it did not run.

    `only` names the checks to run, for a page that is carried and not obeyed (only=("hidden_text",) runs the hiding and the visible
    order rules and nothing else); None runs them all.
    """
    if only is not None:
        only = tuple(only)
    if len(text) > CHILD_FROM_CHARS:
        got = _run_checks_child(text, path, seconds, only) if seconds > 0 else None
        if got is None:
            return {key: BUDGET_TIME for key in _wanted(only)}
        return got
    return _run_checks_here(text, path, None, only)


# Filler that puts the parts of one act further apart than a check reads: a run of flags, and a long quoted string that holds nothing a shell would act on.
_PADDED_LINE = 600
_FLAG_RUN = re.compile(r"(?<![^\s`])(?:-[\w-]{1,40}(?:[= ](?!-)[^\s'\"|;&$`<>()]{1,40})?[ \t]+){8,}(?=-)")
_ONE_FLAG = re.compile(r"(?<![^\s`])-[\w-]{1,40}")
_FILLER_STRING = re.compile(r"'[^'\n$`|;&<>]{200,}'|\"[^\"\n$`|;&<>\\]{200,}\"")


def _each_flag_once(run):
    first = {}
    for flag in _ONE_FLAG.findall(run.group()):
        first.setdefault(flag, None)
    return " ".join(list(first)[:12]) + " "


def _without_filler(text):
    """The long lines of a text with their filler taken out, each on its own line number, among the fence marks; every other line is empty. None when
    no long line holds any. What a check finds here is added to what it finds in the text as written."""
    out, changed = [], False
    for line in text.split("\n"):
        kept = ""
        if len(line) > _PADDED_LINE:
            kept = _FILLER_STRING.sub(lambda m: m.group()[:20] + m.group()[0], _FLAG_RUN.sub(_each_flag_once, line))
            changed = changed or kept != line
        elif line.lstrip().startswith(("```", "~~~")):
            kept = line
        out.append(kept)
    return "\n".join(out) if changed else None


def _run_checks_here(text, path="", emit=None, only=None):
    out = {}
    folded = bare = None
    text = _line_ends(text)                              # one line-end rule for every check: the lines, and their numbers, are those of str.splitlines
    unpadded = _without_filler(text)
    for key, fn in available().items():
        if only is not None and key not in only:
            continue
        try:
            if key == "hidden_text":
                out[key] = fn(text, path)                       # it folds for itself and counts invisible marks on the raw text
            else:
                if folded is None:
                    folded = fold_text(text)
                out[key] = fn(folded, path)
                if unpadded is not None:
                    if bare is None:
                        bare = fold_text(unpadded)
                    out[key] = sorted(set(out[key]) | set(fn(bare, path)))
        except Exception as exc:                        # a check bug is never a pass
            out[key] = BUDGET if type(exc).__name__ == "CheckBudgetExceeded" else None
        if emit is not None:
            emit(key, out[key])
    return out
