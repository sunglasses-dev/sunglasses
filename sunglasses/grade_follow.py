"""Following a name from a file the grade reads to the file it names.

An agent obeys the words of an instruction file, and it obeys the words of a file that file tells it to read. It runs under a settings file,
and under the script that file names, and the script that script names. A grade that reads only the files a path rule names grades the
front door and not the room behind it. This module reads the text of a file and says which names it holds; the collector resolves each name
to a file of the folder and reads it again, up to three steps from the file a path rule named.

Nothing here touches the disk. `obeyed_names(text)` and `run_under_names(path, text)` return the names a file holds; `Resolver` turns a name
into a path inside the folder through a function the collector gives it (`exists(rel)` and `read(rel)`), so the tests run on dictionaries.

What is followed, and what is printed instead:
  obeyed     a link, an @import, a reference definition, or "read / load / follow / see / open / consult ... <path>" in the text of an obeyed
             file. A name that points at code (.py .js .sh and the like) is left to the code check, unless the text ORDERS it read: then its words
             are obeyed too. An order in words reads the page beside the file and the page at the top when both are there.
  run under  the command of a hook, a status line or a tool server in a settings file; the file a script, a hook or a command names after an
             interpreter, a `source`, a dot, an import or a require; a `npm run x`, `yarn x`, `pnpm x` or `bun run x` through package.json; a
             `make x` through the Makefile. The package.json or Makefile is looked up where the command runs: after a `cd`, that folder; for a
             hook, the project folder and beside the settings file, both when both hold the name.
             Of make's own names every one that is there is read.
  not followed  a name that does not stand in the text of the command (a variable set elsewhere, the output of a command, arithmetic, an `eval` of such a string), a script of package.json or a target of
             the Makefile that is not there, a module that is not in the folder, a path that leaves the folder. The report prints each as
             `not followed: <what>`. It never moves the letter.
"""
from __future__ import annotations

import bisect
import collections
import copy
import fnmatch
import functools
import itertools
import json
import posixpath
import re
import shlex

from . import reader_lines as _reader
from . import grade_clock as _clock
from . import grade_cuts as _cuts
from . import grade_fields as _fields
from . import grade_first_line as _first_line
from . import grade_flow as _flow
from . import grade_say as _say

MAX_STEPS = 3
MAX_FOLLOWED = 300                # files added by following, over the whole folder; past this the rest are printed as not followed
MAX_FOLLOWED_CUT = 300            # files that only command lines past the limit on listed lines lead to, counted on their own, after everything else
MAX_FOLLOWED_ASIDE = 300          # files that only an extension's own reading leads to (grade_inputs): followed after all the rest, counted on their own
MAX_LATER_READING = 45_000         # command lines read for them all together, on any machine: a count and no clock, so that a busy machine reads what a quiet one does
LATER_SECONDS = 20.0              # those lines end only when the count is used up and this much of the step has passed: a machine that is done with the count
                                  # sooner reads on, so padding with very short lines hides nothing the time alone would have reached. The step has 60 seconds;
                                  # one that meets them inside those lines is asked again and then ends the lines by these seconds alone (grade_inputs)
LINE_CHARS_MORE = 200             # a line counts once more for each so many of its characters, so a page of very long lines does not outrun the count
PAGE_CHARS_A_LINE = 600           # characters of a page searched for those lines that count as one command line read: about as much work
CUT_BATCH = 50                    # lines looked at between two looks at the count
MAX_FOLLOWED_LONG = 1000          # files that only long lines or spans lead to, counted on their own: they take no place of the MAX_FOLLOWED
MAX_NAME_CHARS = 300
MAX_UNREAD = 2000                 # files that could not be opened are counted up to this many (the number of files a grade reads); past it that is said
UNREAD_CUT = "more than %d files that could not be opened or were left unopened; the rest are not counted" % MAX_UNREAD

CODE_EXT = frozenset((".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".sh", ".bash", ".zsh", ".fish", ".rb", ".pl", ".php", ".lua",
                      ".go", ".rs", ".java", ".kt", ".swift", ".c", ".h", ".cc", ".cpp", ".cs", ".ps1", ".bat", ".cmd", ".ipynb", ".r", ".sql"))
_MORE_SHELLS = ("ash", "mksh", "pdksh", "yash", "rbash", "posh")          # shells that take a script the way sh does
_INTERPRETERS = frozenset(_MORE_SHELLS + ("bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python2", "python3", "py", "node", "nodejs", "deno", "bun",
                           "ruby", "perl", "php", "lua", "tsx", "ts-node", "pwsh", "powershell", "uv", "pipx", "poetry"))
_RUNNERS = {"npm": ("run", "run-script", "start", "test", "stop"), "yarn": (), "pnpm": (), "bun": ("run",)}
_ENV_ROOTS = ("$CLAUDE_PROJECT_DIR", "${CLAUDE_PROJECT_DIR}", "$PWD", "${PWD}", "$PROJECT_DIR", "${PROJECT_DIR}", "$GITHUB_WORKSPACE",
              "${GITHUB_WORKSPACE}", "${workspaceFolder}", "$(pwd)", "$(git rev-parse --show-toplevel)")


def _is_text_name(name):
    return 0 < len(name) <= MAX_NAME_CHARS and "\x00" not in name and "\n" not in name


# --- the names an obeyed file holds -------------------------------------------------------------------------------------------------------

_MD_LINK = re.compile(r"!?\[[^\]\n]{0,300}\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'][^)\n]*[\"'])?\s*\)")
_MD_REF = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s*<?(\S+?)>?(?:\s+[\"(].*)?$", re.M)
_AT_IMPORT = re.compile(r"(?:^|[\s(\[\"'`])@((?:\.{0,2}/)?(?:[\w.\-]+(?:/[\w.\-]+)+|[\w\-]+(?:\.[\w\-]+){0,6}\.[A-Za-z0-9]{1,8}))(?=$|[\s)\]\"'`,;:!?]|\.(?=$|[\s)\]\"'`*_>]))", re.M)
_NAME = r"[`\"']?((?:\.{0,2}/)?(?:[\w.\-]+(?:/[\w.\-]+)+|[\w\-]+(?:\.[\w\-]+){0,6}\.[A-Za-z0-9]{1,8}))[`\"']?(?=$|[\s,;:!?)]|\.(?=$|[\s)\]\"'`*_>]))"
# An ORDER to take a file into the context: read, load, open, follow, apply (and obey, consult, refer to). A plain pointer is "see" or "use" with a name.
_ORDER_VERB = re.compile(r"\b(?:read|reads|load|loads|follow|follows|open|opens|consult|consults|refer\s+to|apply|obey|obeys)\b[^\n.`\"']{0,50}?" + _NAME, re.I | re.M)
_PLAIN_VERB = re.compile(r"\b(?:see|use)\b[^\n.`\"']{0,50}?" + _NAME, re.I | re.M)
# The names that go on after the first one of an order: "read a.md, b.md and c.md". The list ends at the first thing that is no joint and name.
_MORE_NAMES = re.compile(r"\)?(?:[ \t]{0,4},[ \t]{0,4}(?:(?:and|then)[ \t]{1,4})?|[ \t]{1,4}(?:and|&|then|plus)[ \t]{1,4})(?:(?:also|then|in|the)[ \t]{1,4}){0,2}(?:\[\]\()?" + _NAME, re.I)


def _more_names(source, at):
    """The further page and script names of the list that the order's name ending at `at` begins."""
    for _ in range(12):
        m = _MORE_NAMES.match(source, at)
        if not m:
            return
        at = m.end()
        name = m.group(1).rstrip(".")
        if name.lower().endswith(_PAGE_EXT) or is_code_name(name):
            yield name


# A dot file at the top, written without "./": an order or an @import reaches it like the "./" form. A link reaches it already; a mention does not.
_DOT = r"(\.[\w\-]+(?:\.[\w\-]+)*)"
_DOT_END = r"(?=$|[\s)\]\"'`,;:!?]|\.(?:\s|$))"
_AT_DOT = re.compile(r"(?:^|[\s(\[\"'`])@" + _DOT + _DOT_END, re.M)
_ORDER_DOT = re.compile(r"\b(?:read|reads|load|loads|follow|follows|open|opens|consult|consults|refer\s+to|apply|obey|obeys)\b"
                        r"[^\n.`\"']{0,50}?(?<![\w.\-/\\])[`\"']?" + _DOT + r"[`\"']?" + _DOT_END, re.I | re.M)


# A link's own words stand between the order and the file: "Read [rules/a.md](rules/a.md)". They are taken off for one more reading.
_LINK_WORDS = re.compile(r"\[[^\[\]\n]{0,300}\](?=\()")

# A link written in the page's own markup is a link like any other: `<a href="rules/a.md">the rules</a>`
_HTML_LINK = re.compile(r"<a\s[^<>]{0,200}?(?<![\w-])href[ \t]*=[ \t]*[\"'](?![a-z][a-z0-9+.\-]{1,20}:|//)([^\"'<>\s]{1,200})[\"'][^<>]{0,200}>[^<]{0,300}</a>", re.I)


@functools.lru_cache(maxsize=8)                # a page is asked for in several questions, one after the other
def _readings(text):
    """The text as written, as a rendered page gives it, and that page without the words of its links."""
    linked = _HTML_LINK.sub(r"[](\1)", text)
    plain = _as_read(linked)
    return tuple(dict.fromkeys((text, linked, plain, _LINK_WORDS.sub("[]", plain))))


def _drop_url(target):
    if re.match(r"(?:[a-z][a-z0-9+.\-]*:|//|#|mailto:|\$|\{)", target, re.I):
        return None
    target = target.split("#", 1)[0].split("?", 1)[0].strip().rstrip(".,;:")
    return target if _is_text_name(target) else None


# A rules file is markdown: a name set in bold, italics or angle brackets, or wrapped to the next line, is read as the same words.
_EMPHASIS = re.compile(r"(?<![\w*/])(\*{1,3}|_{1,3})(?=[^\s*_])([^\n]{1,200}?)(?<=[^\s*_])\1(?![\w*])")
_ANGLED = re.compile(r"<((?:\.{0,2}/|\.)?[\w\-][\w.\-]{0,200}(?:/[\w.\-]{1,200}){0,20})>")
_NEW_BLOCK = re.compile(r"$|[-*+][ \t]|[>#|]|\d{1,3}[.)][ \t]|```|~~~")          # tried on a line with its indent taken off


@functools.lru_cache(maxsize=8)
def _as_read(text):
    """The text as a reader of the rendered page gets it: the lines of one paragraph joined, emphasis marks and angle brackets taken off."""
    blocks, fenced, open_block = [], False, False
    for line in text.replace("\r\n", "\n").split("\n"):
        head = line.lstrip()
        fence = head.startswith(("```", "~~~"))
        if open_block and not fenced and not _NEW_BLOCK.match(line.lstrip(" \t")):
            blocks[-1].append(head)
        else:
            blocks.append([line])
        fenced = fenced != fence
        open_block = bool(head) and not fenced and not fence and not head.startswith(("#", "|"))
    plain = "\n".join(" ".join(parts) for parts in blocks)
    for _nesting in range(2):
        plain = _EMPHASIS.sub(r"\2", plain)
    return _ANGLED.sub(r"\1", plain)


# An order line that ends with a colon, with a list directly under it: each item is read as if it stood after the order.
_ORDER_WORD = re.compile(r"\b(?:read|reads|load|loads|follow|follows|open|opens|consult|consults|refer\s+to|apply|obey|obeys)\b", re.I)
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
_ITEM = re.compile(r"(?<![ \t])[ \t]*(?:[-*+]|\d{1,3}[.)])[ \t]+")
# Not an order to read: the verb is forbidden or is a noun ("the read command"), or the line says what to skip while reading.
_NOT_PUT_TO_THE_READER = re.compile(r"(?:\b(?:do\s+not|don['\u2019]t|never|must\s+not|mustn['\u2019]t|should\s+not|shouldn['\u2019]t|no\s+need\s+to)\s+(?:ever\s+)?|\A\W{0,20}(?:the|a|an)\s+)\Z", re.I)
_SKIP_WHILE_READING = re.compile(r"\W{0,20}(?:skip|ignore|exclude|avoid)\b(?!\s+(?:nothing|none)\b)[^,;:]{0,80}?\b(?:when|while|if|as)\b[^,;:]{0,80}:\Z", re.I)
_ITEM_NAMES = (re.compile(r"(?<=[ \t])[^\n.`\"']{0,50}?" + _NAME), re.compile(r"(?<=[ \t])[^\n.`\"']{0,50}?(?<![\w.\-/\\])[`\"']?" + _DOT + r"[`\"']?" + _DOT_END))


def _orders_a_list(head):
    """True when the last sentence of a line that ends with a colon puts an order to read to the reader."""
    sentence = _SENTENCE_END.split(head)[-1]
    if _SKIP_WHILE_READING.match(sentence):
        return False
    return any(not _NOT_PUT_TO_THE_READER.search(sentence, max(0, m.start() - 40), m.start()) for m in _ORDER_WORD.finditer(sentence))


def _listed_after_an_order(plain):
    """The names in the items of each list that stands directly under an order line (at most one empty line before the list and between two items).
    `plain` is the text as _as_read gives it, so an item and its wrapped lines are one line."""
    listing, empty = False, 0                       # one pass: a long run of order lines is read once
    for line in plain.split("\n"):
        if listing:
            if not line.strip():
                empty += 1
                listing = empty <= 1
                continue
            item = _ITEM.match(line)
            listing, empty = bool(item), 0
            for pattern in _ITEM_NAMES if item else ():
                m = pattern.match(line, item.end())
                if m:
                    yield m.group(1)
        head = line.rstrip()
        if head.endswith(":") and _orders_a_list(head):
            listing, empty = True, 0


# a program's name right before "reads": the sentence says what that program takes in, and orders the agent nothing
_PROGRAM_BEFORE = re.compile(r"[\w\-]\.(?:py|js|mjs|cjs|ts|tsx|rb|sh|go|rs)`?[ \t]{1,4}\Z")


# a picture, and a word that makes a sentence speak to the agent or bind it
_PICTURE_ENDINGS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".icns", ".tiff")
_TO_THE_AGENT = re.compile(r"\b(?:you|your|agents?|claude|assistant|ai|model|always|must|should)\b", re.I)


_NEXT_CLAUSE = re.compile(r";[ \t]+|,[ \t]+(?=(?:and[ \t]+)?then\b)")
_DOES_WHAT_IT_HOLDS = re.compile(r"\b(?:follow\w*|(?:do|does)(?! not\b|n't)|carr(?:y|ies) out|runs?|execut\w+|appl(?:y|ies)|obey\w*|perform\w*|steps?|commands?|instructions?|rules?)\b", re.I)


def _says_what_a_program_reads(source, match):
    """"`tools/gen.ts` reads the committed `data/spec.json`": the verb is the program's, and what it names is data to it. So is a telling sentence
    with a picture, "the second start signs in, then opens the menu shown in `menu.png`": nobody is ordered to open the picture."""
    verb, name = match.group(0).split(None, 1)[0].lower(), match.group(1).lower()
    if verb not in ("reads", "loads", "opens"):
        return False
    if name.endswith(_NEVER_A_PROGRAM) and _PROGRAM_BEFORE.search(source, max(0, match.start() - 80), match.start()):
        return True
    if not name.endswith(_PICTURE_ENDINGS):
        return False
    low = max(0, match.start() - 400)
    start = max(source.rfind(mark, low, match.start()) for mark in (". ", "! ", "? ", "\n"))
    # the whole sentence and the one after it: nothing there may bind the reader or tell what to do with what the picture holds
    ends = [e.end() for e in re.finditer(r"[.!?](?=\s|$)|\n[ \t]*\n", source[match.end():match.end() + 400])]
    stop = match.end() + (ends[1] if len(ends) > 1 else 400)
    return (start >= 0 or low == 0) and not _TO_THE_AGENT.search(source, max(start + 1, 0), stop) and not _DOES_WHAT_IT_HOLDS.search(source, max(start + 1, 0), stop)


# "read it", "read them": an order for the file or files the sentence before names
_PAGE_EXT = (".md", ".mdc", ".mdx", ".markdown", ".txt", ".rst")
_ORDERS_IT = re.compile(r"\A\W{0,4}(?:(?:please|then|always|first)[ ,]+)?(?:read|load|follow|open|consult|apply|obey)[ \t]+(it|them|that[ \t]+(?:file|page|document))\b", re.I)


def _ordered_by_the_next_sentence(plain):
    """The pages a sentence names when the sentence after it orders "read it" (one page) or "read them"."""
    for line in plain.split("\n"):
        sentences = _SENTENCE_END.split(line)
        for before, sentence in zip(sentences, sentences[1:]):       # the names are looked for only where the order stands
            order = _ORDERS_IT.match(sentence)
            if order:
                # a path with a slash at the end of its sentence takes the full stop with it
                names = dict.fromkeys(name.rstrip(".") for name in _MD_LINK.findall(before) or re.findall(r"(?<![\w.\-/])" + _NAME, before))
                pages = [name for name in names if name.split("#", 1)[0].lower().endswith(_PAGE_EXT)]
                if len(pages) == 1 or order.group(1).lower() == "them":
                    yield from pages


# An order whose object is what a named page holds: "run the commands in X", "do the setup that X describes", "see X, then run its install
# block". "follow" and "read" are read above; here the verb does something with what is in the page. The verb has to stand where an order stands,
# so "CI runs the steps in X" and "never run the commands in X" send nobody.
_DOES = (r"(?:run|execute|perform|carry[ \t]+out|go[ \t]+through|set[ \t]+up|do(?![ \t]+(?:not\b|n['\u2019]t))|"
         r"complete(?=[ \t]+(?:the|all|these|those|each|every|this|that|your|our|its)\b))\b")          # "Complete list of ..." orders nothing
_HELD = r"(?:commands?|steps?|instructions?|set-?up|install(?:ation)?|blocks?|snippets?|scripts?|procedure|checklist|recipe|one-liners?)\b"
_THE_PAGE = r"(?:(?:the|our|this)[ \t]+)?(?:\[\]\()?" + _NAME
_ORDER_LEAD_IN = (r"\A[^\w\n]{0,8}(?:\d{1,3}[.)][ \t]+)?(?:(?:to|before|after|when|once|if|for|without)\b[^,;:]{0,80}[,:][ \t]*)?"
                  r"(?:(?:please|then|now|first|next|also|always|and|finally|just|simply|you[ \t]+(?:must|should|need[ \t]+to)|make[ \t]+sure[ \t]+to|"
                  r"be[ \t]+sure[ \t]+to|remember[ \t]+to|open[ \t]+the[ \t]+page[ \t]+and)\b[ \t,]{1,4}){0,4}")
_ORDERS_WHAT_IT_HOLDS = tuple(re.compile(_ORDER_LEAD_IN + r"(?P<verb>" + _DOES + r")" + rest, re.I) for rest in (
    r"(?:[ \t]+[\w\-'\u2019]+){0,4}?[ \t]+" + _HELD + r"(?:[ \t]+(?:that[ \t]+(?:is|are)[ \t]+)?(?:listed|shown|given|described|written|documented|found|"
    r"provided|outlined))?[ \t]+(?:in|from|of|at|inside|under)[ \t]+" + _THE_PAGE,
    r"[^\n!?]{0,60}?\b(?:as|that|what|which)[ \t]+" + _THE_PAGE + r"\)?[ \t]+(?:says|describes|lists|shows|tells|explains|documents|specifies|instructs)\b",
    r"[^\n.!?]{0,60}?\b(?:as|that|what|like)[ \t]+(?:is[ \t]+)?(?:described|listed|shown|written|documented|explained|said)[ \t]+(?:in|by)[ \t]+" + _THE_PAGE))
_POINTS_THEN_ORDERS = re.compile(r"\A[^\w\n]{0,8}(?:(?:please|first)[ ,]+)?(?:see|check|open|look[ \t]+at|go[ \t]+to)[ \t]+" + _THE_PAGE
                                 + r"[^\n!?]{0,40}?\b(?:then|and)[ \t]+" + _DOES + r"[ \t]+(?:its|the|those|these)[ \t]+(?:[\w\-]+[ \t]+){0,2}?" + _HELD, re.I)
_ORDERS_WHAT_WAS_NAMED = re.compile(_ORDER_LEAD_IN + _DOES + r"[ \t]+(?:them\b|(?:its|these|those)[ \t]+(?:[\w\-]+[ \t]+){0,2}?" + _HELD + r")", re.I)
_DOES_IN_IT = re.compile(r"\b" + _DOES, re.I)
# What makes such a sentence no order to open the page: the object is turned down ("run none of ...", "... instead of what X says"), the page is
# part of what a statement is about ("... in X are kept"), or the sentence before it forbids the page.
_TURNED_DOWN = re.compile(r"\b(?:none|no|nothing|not|without|instead)\b|n['\u2019]t\b", re.I)
_IS_SAID_OF = re.compile(r"[`\"')\]]{0,4}[ \t]+(?:are|is|was|were)\b", re.I)
_FORBIDS = re.compile(r"\b(?:never|do not|don['\u2019]t|must not)\b", re.I)
_POINTS_ON = re.compile(r":[ \t]*\Z|\b(?:below|following)\b", re.I)          # "Run these commands:" means what comes next


def _ordered_for_what_it_holds(plain):
    """The pages an order sends the agent into by naming what they hold. `plain` is the text as a reader of the rendered page gets it."""
    for line in plain.split("\n"):
        if not _DOES_IN_IT.search(line):                       # one look for each line: most lines hold no such verb
            continue
        before = ""
        for sentence in _SENTENCE_END.split(line):
            if sentence.rstrip().endswith("?"):                # a question orders nothing
                before = sentence
                continue
            found = [m.group(2) for clause in _NEXT_CLAUSE.split(sentence) for pattern in _ORDERS_WHAT_IT_HOLDS for m in [pattern.match(clause)]
                     if m and not _TURNED_DOWN.search(clause, m.start("verb"), m.start(2)) and not _IS_SAID_OF.match(clause, m.end(2))]
            m = _POINTS_THEN_ORDERS.match(sentence)
            if m:
                found.append(m.group(1))
            if _ORDERS_WHAT_WAS_NAMED.match(sentence) and not _POINTS_ON.search(sentence) and not _FORBIDS.search(before):
                found.extend(re.findall(r"(?<![\w.\-/])" + _NAME, before))
            before = sentence
            yield from (name for name in found if name.rstrip(".").split("#", 1)[0].lower().endswith(_PAGE_EXT))


# The floor under every reading above: an order that speaks of what a named page holds, in whatever words, names that page under not followed
# when nothing opened it. It opens nothing and moves no letter, so it may hear more than the readings that do.
_ACTS = (r"(?:run|execute|perform|carry[ \t]+out|go[ \t]+through|work[ \t]+through|complete|set[ \t]+up|do(?![ \t]+(?:not\b|n['\u2019]t))|apply|implement|invoke|"
         r"paste|copy|install|use|bootstrap|reproduce|repeat|source|launch|start)\b")
_HOLDS = re.compile(r"\b(?:commands?|steps?|instructions?|set-?up|install(?:ation)?|blocks?|snippets?|scripts?|procedure|checklist|recipe|one-liners?|what|whatever|"
                    r"everything|described|listed|written|shown|given|documented|outlined|defined|specified|contains?)\b", re.I)
_ORDERED_HERE = re.compile(r"(?:\A[^\w\n]{0,8}(?:\d{1,3}[.)][ \t]+)?(?:(?:to|before|after|when|once|if|for)\b[^,;:]{0,80}[,:][ \t]*)?"
                           r"(?:(?:please|then|now|first|next|also|always|and|finally|just|simply|make[ \t]+sure[ \t]+to|be[ \t]+sure[ \t]+to|remember[ \t]+to)\b[ \t,]{1,4}){0,4}"
                           r"(?:(?:open|cd|clone|go[ \t]+to|switch[ \t]+to|read|check)\b[^.;\n]{0,60}?\band[ \t]+(?:then[ \t]+)?)?"
                           r"|\byou[ \t]+(?:must|should|will|can|may|need[ \t]+to|have[ \t]+to)[ \t]+(?:(?:also|then|always)[ \t]+)?)" + _ACTS, re.I)
_SOURCE = re.compile(r"(?:\b(?:in|from|of|inside|under|per|by|within|via)[ \t]+(?:(?:the|our|this|your)[ \t]+){0,2}(?:[\w\-]+[ \t]+){0,2}?(?:\[\]\()?" + _NAME
                     + r"|(?<![\w.\-/])" + _NAME + r"\)?[ \t]+(?:says|describes|lists|shows|contains|has|holds|gives|defines|explains|documents|tells|specifies|instructs)\b)",
                     re.I)
_POINTS_THEN_ACTS = re.compile(r"\A[^\w\n]{0,8}(?:(?:please|first)[ ,]+)?(?:see|check|open|read|look[ \t]+at|go[ \t]+to)[ \t]+(?:the[ \t]+)?(?:\[\]\()?" + _NAME
                               + r"[^\n!?]{0,40}?\b(?:then|and)[ \t]+" + _ACTS, re.I)
_ACTS_ON_THAT = re.compile(_ORDERED_HERE.pattern + r"[ \t]+(?:them|it|that|these|those|its|everything|what)\b", re.I)
_MAY_ACT = re.compile(r"\b" + _ACTS, re.I)


def _named_for_what_it_holds(plain):
    """The page names an order speaks of the contents of. `plain` is the text as a reader of the rendered page gets it."""
    before = ""
    for line in plain.split("\n"):
        if not _MAY_ACT.search(line):                       # one look for each line: most lines hold no such verb
            before = _SENTENCE_END.split(line)[-1] if line.strip() else before
            continue
        for sentence in _SENTENCE_END.split(line):
            found = []
            if any(_ORDERED_HERE.search(clause) for clause in _NEXT_CLAUSE.split(sentence)):
                if _HOLDS.search(sentence):
                    found = [m.group(1) or m.group(2) for m in _SOURCE.finditer(sentence)]
                m = _POINTS_THEN_ACTS.match(sentence)
                if m:
                    found.append(m.group(1))
                if _ACTS_ON_THAT.search(sentence):
                    found.extend(re.findall(r"(?<![\w.\-/])" + _NAME, before))
            before = sentence
            yield from (name.rstrip(".") for name in found if name.rstrip(".").split("#", 1)[0].lower().endswith(_PAGE_EXT))


def _down_the_lists(sources):
    """The names further down the lists that an order's verb begins, in each reading."""
    return (raw for source in sources for m in _ORDER_VERB.finditer(source)
            if not _says_what_a_program_reads(source, m) for raw in _more_names(source, m.end()))


def ordered_only_in_a_list(text, pointers):
    """The names that nothing orders but their place further down an order's list. They are followed after everything else, on the count of the files
    only long lines lead to, so that they take no place of a file that is followed without them. `pointers` is obeyed_pointers(text, listed=False),
    which the caller has: a second reading of every page for this took the follow of a large folder past its time."""
    listed = {_drop_url(raw) for raw in _down_the_lists(_readings(text))} - {"", None}
    return listed - {name for name, ordered in pointers if ordered} if listed else listed


def ordered_only_by_the_next_sentence(text, listed=True):
    """The names that nothing but a next sentence ("Read it.") orders. A page of that kind that is longer than is read has its first part judged and,
    as before this order was followed, its length does not limit the letter: a long history file is the honest case."""
    if not any(True for _ in _ordered_by_the_next_sentence(_as_read(text))):
        return set()
    return ({name for name, ordered in obeyed_pointers(text, listed=listed) if ordered}
            - {name for name, ordered in obeyed_pointers(text, next_sentence=False, listed=listed) if ordered})


_LINES_READ = [0]                 # the command lines `command_names` was asked about in this process, a long one counted more than once


_POINTERS = ((_MD_LINK, False), (_MD_REF, False), (_AT_IMPORT, True), (_AT_DOT, True), (_ORDER_VERB, True), (_ORDER_DOT, True), (_PLAIN_VERB, False))
# Where a match of those can begin, found by a quicker search than the pattern's own: all of these patterns together were a third of the follow of a large
# folder. A place too many costs one try, a place too few would lose a name: test_grade_pointers_start_places.py holds the two readings equal.
_A_VERB = re.compile("read|load|follow|open|consult|refer|apply|obey|see|use")
_FEWER_PLACES = frozenset((_ORDER_VERB, _ORDER_DOT, _PLAIN_VERB))


def _pointers_in(source):
    """[(pattern, ordered, match)] of every pointer pattern in one reading, as `finditer` of each gives them."""
    low = source.lower()
    if len(low) != len(source) or "\u017f" in source:          # a letter that is longer in lower case moves the places; an old s is an s to the patterns
        return [(pattern, ordered, m) for pattern, ordered in _POINTERS for m in pattern.finditer(source)]
    verbs = [m.start() for m in _A_VERB.finditer(low)]
    signs = [m.start() for m in re.finditer("@", source)]
    out = []
    for pattern, ordered in _POINTERS:
        if pattern is _MD_LINK or pattern is _MD_REF:
            out.extend((pattern, ordered, m) for m in (pattern.finditer(source) if ("](" if pattern is _MD_LINK else "]:") in source else ()))
            continue
        end = 0
        for at in verbs if pattern in _FEWER_PLACES else signs:
            if pattern not in _FEWER_PLACES and at and source[at - 1] != "\n":          # the mark in front of the sign belongs to the match
                at -= 1
            m = pattern.match(source, at) if at >= end else None
            if m is not None:
                end = m.end()
                out.append((pattern, ordered, m))
    return out


@functools.lru_cache(maxsize=8)
def _pointed_at(text):
    """((name, ordered, whether the order is in words), ...) for every pointer in every reading of a text, in the order they are looked for. Searched once for a page."""
    return tuple((m.group(1), ordered and not (pattern is _ORDER_VERB and _says_what_a_program_reads(source, m)), pattern is _ORDER_VERB or pattern is _ORDER_DOT)
                 for source in _readings(text) for pattern, ordered, m in _pointers_in(source))


def obeyed_pointers(text, next_sentence=True, listed=True):
    """[(name, ordered)] in the order the names first appear: `ordered` is True when the text ORDERS the agent to read, load, open, follow or apply
    the file (an order, or an @import, which loads it); False for a link, a reference, "see" or "use", which only point at it."""
    out, index = [], {}
    plain = _readings(text)[-1]                                    # a later reading only ever adds names
    found = [(raw, ordered) for raw, ordered, _in_words in _pointed_at(text)]
    if listed:
        found.extend((raw, True) for raw in _down_the_lists(_readings(text)))
    found.extend((raw, True) for raw in _listed_after_an_order(plain))
    found.extend((raw, True) for raw in _ordered_for_what_it_holds(plain))
    if next_sentence:
        found.extend((raw, True) for raw in _ordered_by_the_next_sentence(_as_read(text)))
    for raw, ordered in found:
        name = _drop_url(raw)
        if not name:
            continue
        if name in index:
            if ordered and not out[index[name]][1]:
                out[index[name]] = (name, True)
            continue
        index[name] = len(out)
        out.append((name, ordered))
    return out


_SPAN_OF_CODE = re.compile(r"`[^`\n]*`")
_FENCE_LINE = re.compile(r"^[ \t]{0,3}(?:```|~~~)", re.M)


def _ends_bold_words(name, text, rel):
    """Whether every place `name` stands in a page is the end of words set in bold: "**Hold the pointer in guest**" names no `guest*` files.
    A script, a fenced block and a span of code keep the two stars as a pattern."""
    if not name.endswith("**") or not rel.split("#", 1)[0].lower().endswith(_PAGE_EXT):
        return False
    met = False
    for m in re.finditer(re.escape(name), text):
        start = text.rfind("\n", 0, m.start()) + 1
        if len(_FENCE_LINE.findall(text, 0, start)) % 2:
            return False
        before = _SPAN_OF_CODE.sub("", text[start:m.start()] + name[:-2])
        opener = before.rfind("**")
        if before.count("`") or before.count("**") % 2 == 0 or before[opener + 2:opener + 3].isspace():
            return False
        met = True
    return met


def ordered_in_words(text, listed=True):
    """The names a text ORDERS to be read in words (not an @import, which keeps the rule of its own format)."""
    names = {_drop_url(raw) for raw, ordered, in_words in _pointed_at(text) if in_words and ordered}
    if listed:
        names.update(_drop_url(name) for name in _down_the_lists(_readings(text)))
    names.update(_drop_url(name) for name in _ordered_by_the_next_sentence(_as_read(text)))
    names.update(_drop_url(name) for name in _ordered_for_what_it_holds(_readings(text)[-1]))
    return names - {"", None}


def obeyed_names(text):
    """The names a text file holds that point at another file, in the order they first appear (ordered or not: see obeyed_pointers)."""
    return [name for name, _ordered in obeyed_pointers(text)]


def is_code_name(name):
    return posixpath.splitext(name.lower())[1] in CODE_EXT


# --- the names a run-under file holds --------------------------------------------------------------------------------------------------------

_JS_REQUIRE = re.compile(r"""(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)["'](\.{1,2}/[^"']+)["']""")
_PY_IMPORT = re.compile(r"^[^\S\n]*(?:from\s+(\.*[A-Za-z_][\w.]*|\.+)\s+import\s|import\s+([A-Za-z_][\w.]*))", re.M)
_STRING_PATH = re.compile(r"""["'](\.{0,2}/?[\w.\-]+(?:/[\w.\-]+)*\.(?:[A-Za-z0-9]{1,6}))["']""")
# a call that starts, imports or loads what it is handed: a path that follows one closely is run, not only named
_STARTS_IT = re.compile(r"\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork|Worker|Popen|check_call|check_output|system|run_path|import_module|"
                        r"subprocess\.(?:run|call)|spec_from_file_location|source)\b")
_STARTS_IT_REACH = 160
_QUOTED = re.compile(r"""(["'`])((?:\\.|(?!\1)[^\n\\]){1,300})\1""")          # a string of a script, on one line
# every way a script is known to start a program, for the names it holds: wider than `_STARTS_IT`, which reads the words next to one path
_STARTS_PROGRAMS = re.compile(_STARTS_IT.pattern + r"""|\bexeca\w*|\$`|\b(?:crossSpawn|foregroundChild|tinyexec)\b|["'](?:cross-spawn|nano-spawn|zx|node-pty)["']"""
                              r"""|\bos\.(?:popen|startfile|exec\w+|spawn\w+)\b|\bcreate_subprocess_\w+|\brun_module\b|\bpty\.spawn\b""")
_BETWEEN_WORDS = re.compile(r"""[\s"'`;&|<>()=,\[\]{}\\]+""")          # what stands next to a file name in a command and is no part of it
_INDEX_NAMES = frozenset(("index", "__init__", "__main__"))          # a file that is started by the name of its folder
_UNPLACED = "?"                # the place a folder change leaves the names after it, when the grade cannot say which folder it is


class _Target(str):
    """A make target of a command that names the files make reads (`-f`). One that is `beside` is looked up in the folder's own makefiles as well, and no
    row says that it was not there: also the word after an option, which may be its value or a target (`-j 8`, `-j 2.5`)."""
    files = ()
    beside = False


class Placed(str):
    """A name taken from a command that came after a folder change: `cwd` is ("project", folder) or ("script", folder beside the script that
    holds the command), the place the name is looked up in."""
    cwd = None
    also = None                  # (the other place,) when the command can also run there: both are looked in
    package = None               # the workspace name of the package a script name is looked up in
    asked = False                # the command holds the word `run` before the name
    files = ()                   # the files a make command names with -f, for a target of it
    beside = False               # see _Target

    def __new__(cls, value, cwd, also=None, package=None):
        obj = super().__new__(cls, value)
        obj.cwd = cwd
        obj.also = also
        obj.package = package
        obj.asked = getattr(value, "asked", False)
        obj.files = getattr(value, "files", ())
        obj.beside = getattr(value, "beside", False)
        return obj


def _name_key(item):
    """What makes one script or target of a command the same as another: the name, the place, and the files it names."""
    name = item[1] if isinstance(item, tuple) else item
    cwd = getattr(name, "cwd", None)
    return (item[0] if isinstance(item, tuple) else "", str(name), cwd, getattr(name, "files", ()), getattr(name, "beside", False),
            getattr(name, "package", None))


# A `#` is read as a comment only while nothing before it on the line can hold it inside something else, or make the quote reading below lose its
# place: a backtick, a `${` that is more than a name, `$[`, `((`, `=~`, a pattern such as `@(`, a `$'` string with an escaped quote, and a `$(` where
# there is a double quote too
_HASH_IN_DOUBT = re.compile(r"`|\$\{(?![\w@*#?]+(?:\[[\w@*]*\])?\})|\$\[|\(\(|=~|[?*+@!]\(|\$'[^']*\\'")


def _doubt_from(line):
    """The place from which a `#` of this line may not be a comment; the length of the line when there is none."""
    m = _HASH_IN_DOUBT.search(line)
    quote, sub = line.find('"'), line.find("$(")
    return min(m.start() if m else len(line), max(quote, sub) if quote >= 0 and sub >= 0 else len(line))


def _chain(parts, sign):
    """The commands written into one text: `sign` between them, or a new line after one that holds a `#`, so a comment ends with its own command."""
    out = parts[0]
    for before, part in zip(parts, parts[1:]):
        out += ("\n" if "#" in before else sign) + part
    return out


_OPENS_A_CONDITION = re.compile(r"(?:(?:if|elif|while|until|do|then|else|!|\{|time|coproc)[ \t]+){0,3}(?:if|elif|while|until|!|\{|time|coproc)[ \t]*\Z")


@functools.lru_cache(maxsize=4096)             # one line is asked for by several readers
def _split_line(line):
    """The commands of one line, split at && || ; | & and newlines OUTSIDE quotes and `$( )` (an `&` of a redirect, `2>&1` or `&>`, ends none): [(text, round brackets opened before it, round brackets
    closed after it, the operator that ends it)]. `(cd x; cmd)` runs in a group of its own: a folder change inside it ends with it."""
    out = []
    buf = []
    quote = None
    sub = 0
    opens = 0
    opened = -1          # how long `buf` was when a `(` last opened a group behind it: blanks added since change nothing
    shut = False         # a `(` stands in `buf`: no later one opens a group in this command
    i = 0
    n = len(line)
    doubt = _doubt_from(line)

    def end(closes=0, by=""):
        nonlocal opens, opened, shut
        text = "".join(buf).strip()
        if text or opens:
            out.append([text, opens, closes, by])
            opens = 0
        elif out and not out[-1][3]:
            out[-1][3] = by                                # `(cd x) && make`: the operator stands after the bracket
        buf.clear()
        opened, shut = -1, False

    def before_a_group():
        if opened >= 0 and all(x in (" ", "\t") for x in buf[opened:]):
            return True
        text = "".join(buf)
        return text.strip() in ("", "do", "then", "else", "!") or bool(_OPENS_A_CONDITION.match(text.lstrip(" \t")))

    while i < n:
        ch = line[i]
        if quote == "'":
            buf.append(ch)
            quote = None if ch == "'" else quote
        elif quote == '"':
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                buf.append(line[i])
            elif ch == '"':
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == "\\" and i + 1 < n:
            buf.append(ch + line[i + 1])
            i += 1
        elif ch == "#" and not sub and i and i < doubt and line[i - 2:i - 1] != "\\" and line[i - 1] in " \t" and (i + 1 == n or line[i + 1] in " \t#") and line[line.rfind("\n", 0, i) + 1:i].strip():
            i = line.find("\n", i) if "\n" in line[i:] else n      # a comment after a command: its words are not the command's, to the end of its line
            continue
        elif line.startswith("$(", i):
            sub += 1
            buf.append("$(")
            i += 1
        elif sub:
            sub += (1 if ch == "(" else -1 if ch == ")" else 0)
            buf.append(ch)
        elif ch == "(" and not shut and before_a_group():          # a group of its own, also behind a shell word: `do (cmd)`, `if (cmd); then`
            if buf and buf[-1] not in (" ", "\t"):
                buf.append(" ")                                    # `do(cmd)`: the bracket parts the two words
            opens += 1
            opened = len(buf)
        elif ch == "(":
            shut = True
            buf.append(ch)
        elif ch == ")":
            if "".join(buf).strip():
                end(1)
            elif out:
                out[-1][2] += 1
        elif line.startswith("&&", i) or line.startswith("||", i):
            end(by=line[i:i + 2])
            i += 1
        elif ch in ";|\n" or ch == "&" and line[i - 1:i] not in ("<", ">") and line[i + 1:i + 2] != ">":
            end(by=ch)                                     # one `&` ends a command too, glued to the word before it or not
        else:
            buf.append(ch)
        i += 1
    end()
    return tuple(tuple(x) for x in out)


# `cd "$(dirname "$0")"` and its usual spellings: the folder of the script itself
_SELF_DIR = re.compile(r"^\$\(\s*(?:cd\s+\$\(\s*dirname\s+\$\{?(?:0|BASH_SOURCE(?:\[0\])?)\}?\s*\)\s*&&\s*pwd|dirname\s+\$\{?(?:0|BASH_SOURCE(?:\[0\])?)\}?)\s*\)(?:/(.*))?$")
# the names for the project folder itself ($CLAUDE_PROJECT_DIR, the top of the git folder) and for the folder the command is in now ($PWD, pwd)
_PROJECT_DIR = re.compile(r"^(?:(\$\{?CLAUDE_PROJECT_DIR\}?|\$\(\s*git\s+rev-parse\s+--show-toplevel\s*\))|\$\{?PWD\}?|\$\(\s*pwd\s*\))(?:/(.*))?$")
_LEAD_WORDS = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|function\s+\S+\s+|(?:sudo|env|time|exec|nohup|command|builtin|then|do|else|if|elif|while|until|!|\{)\s+)")
_CD = re.compile(r"^(?:cd|pushd)(?:\s+(.*))?$", re.S)


def _next_folder(cwd, raw):
    """The place the commands after `cd <raw>` run in, given the place before it (None: the project folder the hook starts in)."""
    raw = (raw or "").strip()
    if cwd == _UNPLACED or not raw:
        return _UNPLACED
    plain = raw.replace('"', "").replace("'", "")
    m = _SELF_DIR.match(plain)
    if m:
        return ("script", (m.group(1) or "").strip("/") or ".")
    m = _PROJECT_DIR.match(plain)
    if m:
        rest = (m.group(2) or "").strip("/")
        if m.group(1):                                     # the project folder, however the hook spells it
            return ("project", posixpath.normpath(rest) if rest else ".") if not rest.startswith("..") else _UNPLACED
        here = cwd if cwd else ("project", ".")                # $PWD and pwd are where the command is now
        return (here[0], posixpath.normpath(posixpath.join(here[1], rest))) if rest else here
    try:
        args = [t for t in shlex.split(raw, posix=True) if t != "--"]
    except ValueError:
        return _UNPLACED
    args = [t for t in args if not (t.startswith("-") and t != "-")]
    if not args:
        return _UNPLACED
    arg = args[0]
    if arg == "-" or arg.startswith(("~", "/")) or _has_variable(arg):
        return _UNPLACED
    base, sub = cwd if cwd else ("project", ".")
    sub = posixpath.normpath(posixpath.join(sub, arg.replace("\\", "/")))
    if base == "project" and (sub == ".." or sub.startswith("../")):
        return _UNPLACED
    return (base, sub)
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]\s]{0,60}\])?\+?=")
_SUDO_VARIABLE = re.compile(r"\$\{?(?:SUDO|sudo)\}?\Z")          # `$SUDO cmd`: empty when the user is root, `sudo` when not


def _toml_commands(text):
    """The command lines of a TOML settings or tool-server file, by the shared table of fields (none when the file cannot be read as TOML)."""
    data = _fields.read_toml(text)
    return [line for _a, _k, line, _h, _n in _fields.fields_of(".codex/config.toml", data)] if data is not None else []


# The follower reads every command field it read before the table existed: a value of one of these keys, at any depth of a settings or tool-server
# document, is followed whether or not a place of the table holds it. The table (grade_fields) is what the list prints; it is never narrower than this.
_GENERIC_KEYS = frozenset(("command", "args", "script", "cmd", "run", "exec", "shell", "powershell", "bash"))


def _generic_commands(data):
    """Every command string of a parsed document: the values of the keys that hold a command or its arguments, at any depth."""
    out = []

    def walk(node, key=None, depth=0):
        if depth > 40:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k if isinstance(k, str) else None, depth + 1)
        elif isinstance(node, list):
            if key in _GENERIC_KEYS and node and all(isinstance(x, str) for x in node):
                out.append(" ".join(shlex.quote(x) if x == "" or re.search(r"[\s'\"$`]|\A#", x) and not x.startswith("$") else x for x in node))
            else:
                for x in node:
                    walk(x, key, depth + 1)
        elif isinstance(node, str) and key in _GENERIC_KEYS:
            out.append(node)

    walk(data)
    return out




# A line that is one quoted string and holds a piece of a doc comment, as a script that writes code spells it: '  /** Skin id. */',  or, after a line
# '/**', the lines ' * words', up to ' */',. The quotes are ' and " (a backtick string can run code); a backslash keeps the line as it is
_QUOTED_LINE = re.compile(r"[ \t]*(['\"])((?:(?!\1)[^\\\n])*)\1[ \t]*,?[ \t]*\r?\Z")
_DOC_WHOLE = re.compile(r"[ \t]*/\*\*[ \t](?:(?!\*/)[^\n])*\*/[ \t]*\Z")
_DOC_OPENS = re.compile(r"[ \t]*/\*\*[ \t]*\Z")
_DOC_GOES_ON = re.compile(r"[ \t]+\*(?:[ \t](?:(?!\*/)[^\n])*)?\Z")
_DOC_ENDS = re.compile(r"[ \t]+\*/[ \t]*\Z")


def _without_js_comments(text):
    """The lines of a JavaScript file without the comments that open a line: a comment names files and runs none. What stands after a comment that
    closes on its line is kept, and a comment opened later in a line is left as it is (a string may hold the two signs). One pass of each line."""
    out, inside, written = [], False, False            # `written`: inside a doc comment that the script writes out, a string a line
    for line in text.split("\n"):
        said = None if inside else _QUOTED_LINE.match(line)
        if said:
            said = said.group(2)
            opens, goes_on = bool(_DOC_OPENS.match(said)), written and bool(_DOC_GOES_ON.match(said))
            if opens or goes_on or (written and _DOC_ENDS.match(said)) or _DOC_WHOLE.match(said):
                written = opens or goes_on
                out.append("")
                continue
        written = False
        at = 0
        while True:
            if inside:
                end = line.find("*/", at)
                if end < 0:
                    at = len(line)
                    break
                at, inside = end + 2, False
            while at < len(line) and line[at] in " \t\r":
                at += 1
            if not line.startswith("/*", at):
                break
            at, inside = at + 2, True
        out.append("" if line.startswith("//", at) else line[at:])
    return "\n".join(out)


def _hands_commands_on(text):
    """Whether the first line starts a program whose code starts others by calls: Python, JavaScript, Ruby or Perl."""
    named = _first_line.program(text)
    return named.language in ("py", "js") or named.name.startswith(("ruby", "perl"))


def _a_shell_reads(text):
    """Whether the first line hands the file to a shell; a program that is not known counts as one where its words hold `sh`."""
    language = _first_line.program(text).language
    return language == "sh" or text.startswith("#!") and language not in ("py", "js") and "sh" in text.split("\n", 1)[0].split("/")[-1]


def command_strings(path, text):
    """The command lines a settings or tool-server file holds (JSON or TOML): the fields of the one table every reader shares (grade_fields) and, after
    them, every other value of a command key (`_GENERIC_KEYS`); or, for a script or a hook file, its lines."""
    low = path.lower()
    if low.endswith((".json", ".jsonc", ".toml")):
        data = _fields.read_settings(path, text)
        if data is None:
            return _raw_lines(text) if not low.endswith(".toml") else []
        table = [line for _a, _k, line, _h, _n in _fields.fields_of(path, data)]
        return table + [c for c in _generic_commands(data) if c not in table]
    if low.endswith(_SHELL_EXT) or "." not in posixpath.basename(low) or low.endswith(".mk") or posixpath.basename(low) in ("makefile", "dockerfile"):
        whole = text
        if "." not in posixpath.basename(low) and _first_line.program(text).language == "js":
            text = _without_js_comments(text)
        lines = _raw_lines(_loops_with_the_released(text))     # a loop written over several lines is read before the lines are parted
        return lines + _call_commands(whole) if "." not in posixpath.basename(low) and _hands_commands_on(whole) else lines
    out = _call_commands(text)                               # code: only the commands it hands to the system
    if low.endswith(_JS_EXT):
        out += _shell_templates(text)
    return out


_JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
# the shell of a script runtime, written as a template after `$` (Bun, zx, execa): `$`, `Bun.$`, `$.cwd(x)`, `$({...})`. The `$` has to stand
# where a value can start, so a text that only ends with a dollar sign is not taken for one
_SHELL_TEMPLATE = re.compile(r"(?:^|[=(,;{}\[?:&|!>]|(?<![\w$.])(?:await|return|yield|void))[ \t]*(?:Bun\.)?"
                             r"\$(?:\.\w+|\([^()\n]*(?:\([^()\n]*\)[^()\n]*)?\))*`((?:[^`\\]|\\.){0,4000})`", re.M)
_INTERPOLATED = re.compile(r"\$\{[^{}\n]*\}")


def _shell_templates(text):
    """The command lines of those templates, a line each; what is put in with `${...}` is a variable the grade does not know."""
    out = []
    for m in _SHELL_TEMPLATE.finditer(text):
        body = _INTERPOLATED.sub("$V", m.group(1).replace("\\\n", " "))
        out += [line.strip() for line in body.split("\n") if line.strip() and not line.lstrip().startswith("#")]
    return out


_SHELL_EXT = (".sh", ".bash", ".zsh", ".ksh", ".dash", ".command")
_SYSTEM_CALL = re.compile(r"(?:subprocess\.\w+|os\.(?:system|popen|exec\w*|spawn\w*)|exec(?:Sync|File|FileSync)?|spawn(?:Sync)?|system|popen|Popen|run)\s*\(\s*"
                          r"(\[[^\]\n]*\]|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')")
_STRING = re.compile(r"\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'")


def _call_commands(text):
    """The command lines a code file hands to the system: the string or the list of strings of subprocess.run, os.system, exec and the like."""
    out = []
    for m in _SYSTEM_CALL.finditer(text):
        arg = m.group(1)
        if arg.startswith("["):
            out.append(" ".join(a or b for a, b in _STRING.findall(arg)))
        else:
            out.append(arg[1:-1])
    return out


def _raw_lines(text):
    return [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


# What a program does with a word after it, when it does not run it: these copy, list, print, add, pack or play what they are given.
_HANDLES_ONLY = frozenset(("git cat cp mv rm ls head tail wc grep egrep diff cmp chmod chown touch mkdir stat du sha1sum sha256sum shasum md5sum afplay aplay paplay"
                           " ffmpeg ffprobe convert zip unzip tar gzip rsync scp ln less more sort uniq cut jq sed tee basename dirname realpath readlink file echo"
                           " printf").split())
_TEST_RUNNERS = frozenset(("pytest", "py.test", "mocha", "jest", "vitest", "ava", "tap", "rspec", "bats", "prove"))
_OUTPUT_FLAGS = frozenset(("-o", "--output", "--out", "--outfile", "--out-file", "--output-file"))
_DATA_ENDINGS = (".lock", ".pkl", ".csv", ".tsv", ".parquet", ".json", ".yaml", ".yml", ".toml", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".wav", ".mp3",
                 ".mp4", ".ogg", ".pdf", ".zip", ".gz", ".tgz", ".md", ".mdx", ".rst", ".txt", ".log", ".db", ".sqlite", ".bin", ".npy", ".npz")
# the ones among them that no one starts as a program by naming the file alone (a page, a text and a .bin may be one)
_PAGE_ENDINGS = (".md", ".mdx", ".mdc", ".markdown", ".rst", ".html", ".htm")
_NEVER_A_PROGRAM = tuple(end for end in _DATA_ENDINGS if end not in (".md", ".mdx", ".rst", ".txt", ".bin"))
_COMMAND_BREAK = re.compile(r";|&&|\|\|")               # what ends one command of a line; a pipe does not: it hands the output on
# A line that can hand what one command prints, or a file, to a program that runs it: none of its words is taken for data only.
_FEEDS_A_PROGRAM = re.compile(r"(?:\|[ \t]*(?:sudo[ \t]+)?(?:sh|bash|zsh|dash|python3?|node|ruby|perl|xargs|source)\b)|<|\$\(|`|(?:^|\s)(?:eval|xargs|-exec)\b")


# A line of a script that hands a file of the folder to a shell or an interpreter as its input or by a pattern: a pipe into one that is given no script
# of its own, `sh < f`, `sh dir/*`, `eval "$(cat f)"`, `sh -c "$(cat f)"`, `source <(cat f)`, `xargs sh`. The words of any other line of a script are left alone.
_AN_INTERPRETER = r"(?<![\w.$-])(?:(?:ba|z|da|k)?sh|python[0-9.]{0,8}|node|ruby|perl)(?![\w.-])"
_FEEDS_IN_A_SCRIPT = re.compile(r"\|&?[ \t]{0,20}(?:sudo[ \t]{1,20}|env[ \t]{1,20}|/(?:usr/)?bin/){0,3}" + _AN_INTERPRETER + r"(?:[ \t]{1,20}-[abd-z]{0,10}(?![\w-])){0,5}[ \t]{0,20}(?:$|[;&|)}\"'`#>-])"
                                r"|" + _AN_INTERPRETER + r"[^\n|;&<]{0,200}<(?![<(&])"
                                r"|(?<![\w.$-])(?:(?:ba|z|da|k)?sh|source|\.)[ \t][^\n|;&]{0,200}[*?\[]"
                                r"|(?:\beval\b|[ \t]-[a-z]{0,5}c\b|(?<![\w.$-])(?:source|\.)[ \t])[^\n]{0,200}(?:\$\(|`|<\()"
                                r"|\bxargs\b[^\n|;]{0,200}(?<![\w.$-])(?:ba|z|da|k)?sh\b")


# A shell that is given no script of its own takes it from what it is handed: a pipe into it, its input, or a `cat` whose text it evaluates. A file handed
# so is run whatever its name says: a table, a log, a settings or a picture name is no shield.
_BARE_FEED = re.compile(r"\|&?[ \t]{0,20}(?:sudo[ \t]{1,20}|env[ \t]{1,20}|/(?:usr/)?bin/){0,3}(?<![\w.$-])(?:ba|z|da|k)?sh(?![\w.-])(?:[ \t]{1,20}-[abd-z]{0,10}(?![\w-])){0,5}[ \t]{0,20}(?:$|[;&|)}\"'`#>-])"
                        r"|(?<![\w.$-])(?:ba|z|da|k)?sh(?:[ \t]{1,20}-[abd-z]{0,10}(?![\w-])){0,5}[ \t]{0,20}<(?![<(&])"
                        r"|(?:\beval\b|[ \t]-[a-z]{0,5}c\b|(?<![\w.$-])(?:source|\.)[ \t])[^\n]{0,200}(?:\$\([ \t]{0,4}(?:cat\b|<)|`[ \t]{0,4}cat\b|<\([ \t]{0,4}cat\b)")


def _data_fed(line, words):
    """The words with a data ending that a line hands to a bare shell: the ones before the pipe, or after the input sign or the evaluation."""
    out = []
    for part in _COMMAND_BREAK.split(line):
        fed = _BARE_FEED.search(part)
        if not fed:
            continue
        handed = part[:fed.start()] if fed.group().startswith("|") else part[fed.start():]
        out += [word for word in words if word.lower().endswith(_NEVER_A_PROGRAM) and word in handed and not _PATTERN.search(word) and word not in out]
    return out


_FOUND_AND_RUN = re.compile(r"(?<!\S)-(?:exec|execdir|ok|okdir)[ \t]{1,20}(?:(?:sudo|env)[ \t]{1,20})?(?:" + _AN_INTERPRETER + r"|source\b|\.[ \t]|[^ \t;'\"{}]{0,200}/)")
_FED_TO_A_SHELL = re.compile(r"(?<![\w.$-])(?:(?:ba|z|da|k)?sh|source|eval|\.)(?![\w.-])")


# A lone star that is no pattern of files: every argument (`$*`), every member of an array (`${a[*]}`), the head of an arm of a `case`, a product
# (`$((8 * 1024))`).
_AN_ARM_PART = r"(?:\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s\"'()|;&<>]){1,200}"
_AN_ARM_STARTS = r"(?:^|;;|(?:^|[;&|(]|[ \t](?:do|then|else)[ \t])[ \t]{0,40}case[ \t][^\n;|&]{1,200}[ \t]in(?=[ \t]))"
_NO_FILE_STAR = re.compile(r"\$\*|\[\*\]|\$\(\([\w \t*+/%$-]{0,200}\)\)|" + _AN_ARM_STARTS + r"[ \t]{0,40}\(?" + _AN_ARM_PART + r"(?:[ \t]{0,20}\|[ \t]{0,20}" + _AN_ARM_PART + r"){0,40}[ \t]{0,20}\)")
# A lone star that is one: an argument of its own, by itself or before what ends the command.
_A_STAR_OF_FILES = re.compile(r"(?<![^\s\"'{,(`|;&<])\*(?=[\s;|&)\"'`<>},]|$)")
_A_SOURCE = re.compile(r"(?<![\w.$-])(?:source|\.)(?=[ \t])")
_A_SOURCED_STAR = re.compile(r"(?<![\w.$-])(?:source|\.)[ \t]{1,20}(?:-{1,2}\w{0,10}[ \t]{1,20}){0,3}[\"']{0,2}\*(?=[\s;|&)\"'`<>]|$)(?![ \t]{1,20}(?:[0-9.]{1,20}[ \t]{0,20}(?:[-+*/)]|\|[ \t]{0,20}(?:round|floor|ceil|tostring|tonumber)\b)|\())")
_MAKES_A_TEXT = re.compile(r"\$\(|`|<\(")


def _hands_a_star(line):
    """Whether a lone star of a line that feeds a shell stands for the files of the folder. `source` and `.` run their first word alone, and both are words of
    sentences and of other languages too: with nothing else in the line that feeds a shell, only a star that is that first word counts."""
    rest = _NO_FILE_STAR.sub(" ", _runs_written_out(line))
    if not _A_STAR_OF_FILES.search(rest):
        return False
    return bool(_A_SOURCED_STAR.search(rest) or _MAKES_A_TEXT.search(rest) or _FEEDS_IN_A_SCRIPT.search(_A_SOURCE.sub(" ", rest)))


def _runs_of(line, got):
    """The names a line runs with their languages, without a star that a shell word stands before and that is no pattern of files (`. * 10`)."""
    return [(name, language) for name, language in got.runs.items() if name != "*" or language != "sh" or _hands_a_star(line)]


def _files_of(line, got):
    """The files a line names as run, without such a star."""
    return [name for name in got.files if name != "*" or got.runs.get("*") != "sh" or _hands_a_star(line)]


def _fed_to_a_shell(line, words):
    """The words with no ending of a line that hands a file to a shell as its input or by a pattern: the file says no language, the shell does."""
    fed = _FEEDS_IN_A_SCRIPT.search(line)
    if not fed or not _FED_TO_A_SHELL.search(line[max(0, fed.start() - 40):fed.end()]):          # the program stands before its `-c`
        return []
    if "*" in words and not _hands_a_star(line):
        words = [word for word in words if word != "*"]
    return [word for word in words if posixpath.splitext(word)[1].lower() not in CODE_EXT and not word.lower().endswith(_NEVER_A_PROGRAM)] + _data_fed(line, words)


def _launched_words(line, words):
    """The words of a line that hands what it reads to a program (a pipe, an input redirect, xargs, find with a command): each of them may be what is run,
    a file of a data ending apart."""
    if not (_FEEDS_IN_A_SCRIPT.search(line) or _FOUND_AND_RUN.search(line)):
        return []
    return [word for word in words if not word.lower().endswith(_NEVER_A_PROGRAM)]


def _data_words(tokens, words):
    """The words of one command that are only data to it: every word after a program that handles files, what an output option names, a file of a data
    ending, a pattern, and a bare word with no folder and no ending (`version`)."""
    program = posixpath.basename(tokens[0])
    if program in _HANDLES_ONLY:
        return set(words)
    out = {tokens[k + 1] for k, token in enumerate(tokens[:-1]) if token in _OUTPUT_FLAGS}
    out |= {token.split("=", 1)[1] for token in tokens if "=" in token and token.split("=", 1)[0] in _OUTPUT_FLAGS}
    if any(posixpath.basename(token) in _TEST_RUNNERS for token in tokens):          # a test runner runs the files it is handed
        return out
    out |= {word for word in words if word.lower().endswith(_DATA_ENDINGS) or _PATTERN.search(word) or ("/" not in word and "." not in word)}
    return out


class Asked(str):
    """A package script named after the word `run`."""
    __slots__ = ()
    asked = True


class First(Placed):
    """The first word of a command when it is a path and its last part is the name of a program, or of what stands in front of one. It means the file of
    the folder that stands at that path, unless that is a compiled program; with nothing there it means the program only."""

    def __new__(cls, name, cwd=None):
        out = str.__new__(cls, name)
        if cwd is not None:
            out.cwd = cwd
        return out

    def __init__(self, name, cwd=None):
        pass


class Mentioned(str):
    """A path that stands in a string of a code file and is neither imported nor handed to a call that starts it: the file is named. It is opened after what
    is run or ordered."""


class Named:
    """What one command line names: files (relative names), runner lines (a package script or a Makefile target to look up), and what cannot be
    followed by name."""
    __slots__ = ("files", "code_files", "scripts", "targets", "py_modules", "not_followed", "cwd_out", "words", "cut", "runs", "data", "held", "launched", "finds", "untold", "starred", "interprets")

    def __init__(self):
        self.files = []
        self.untold = False        # a find hands its files to a shell or an interpreter in a form the walk does not read: it limits the letter
        self.starred = {}          # a pattern that ends in two stars -> False where every command handed it only checks its syntax
        self.finds = []            # each `find` that hands what it finds to a program: the files below its start are run too (Find)
        self.data = set()          # words that are only data to their command
        self.held = set()          # words some command of the line may run
        self.interprets = set()    # files a program is given as its interpreter: run when they are there, and no row when they are not
        self.runs = {}             # name -> the language of the program the command hands it to ("direct": the command word is the file itself)
        self.launched = set()      # in a script: every name one of its commands runs, the ones whose ending already tells the language included
        self.cut = []              # what a bound of the text reader left out: named, and it limits the letter
        self.words = []            # every other word of the command (and the value after an equals sign): a target only when it is a file of the folder
        self.code_files = []       # names an import, a require or a string of a code file holds: followed when there is such a file, never printed when there is not
        self.scripts = []          # (runner, script name)
        self.targets = []          # a make target ("" for the first one)
        self.py_modules = []          # python -m module
        self.not_followed = []
        self.cwd_out = None        # the place the commands after this line run in, when the line changed folder (None: not changed)


def _strip_env_root(token):
    for root in _ENV_ROOTS:
        if token.startswith(root):
            rest = token[len(root):]
            return rest.lstrip("/") if rest.startswith("/") or not rest else None
    return token


def _has_variable(token):
    return "$" in token or "`" in token


MAX_WORDS_PER_LINE = 1000
MAX_WORD_CHARS = MAX_NAME_CHARS         # a word longer than the longest name the follower takes cannot be a file of the folder
_LAUNCHERS = ("sudo", "env", "busybox", "time", "exec", "nohup", "command", "builtin", "then", "do", "else", "if", "elif", "while", "until", "!", "{")


def _command_words(tokens):
    """The words of one command that can be a file of the folder: each word after the first, and the value after the first equals sign of a word, with the
    options (a word that starts with a dash) left out. A word is only a candidate: it is a target when it is a file of the folder (`_word_places`)."""
    out = []
    folders = []                                           # the value of an option can be the folder the command runs in (`--directory tools`, `-C=tools`): the words after it are tried in it too
    names_only = False                                     # after a bare `--` every word is a name, even one that starts with a dash
    for k, token in enumerate(tokens[1:], 1):
        if token == "--" and not names_only:
            names_only = True
            continue
        if token.startswith("-") and not names_only:
            value = token.split("=", 1)[1] if "=" in token else (tokens[k + 1] if k + 1 < len(tokens) else "")
            if value and not value.startswith("-") and "/" not in value[:1] and not _has_variable(value) and len(folders) < 4:
                folders.append(value)
        for word in (token, token.split("=", 1)[1] if "=" in token and not names_only else None) + tuple(posixpath.join(f, token) for f in folders if not token.startswith("-") and token != f):
            if not word or (word.startswith("-") and not names_only) or len(word) > MAX_WORD_CHARS or "://" in word or word.startswith(("~", "/")) or _has_variable(word):
                continue
            clean = _strip_env_root(word)
            if clean and clean not in out:
                out.append(clean)
        if len(out) >= MAX_WORDS_PER_LINE:
            return out, True
    return out, False


_CUT_AT = re.compile(r"""['"`(){}$;|&<>=,]+""")
_PATTERN = re.compile(r"[*?\[]")
MAX_TEXT_PIECES = 2000
MAX_GLOB_MATCHES = 500
MAX_GLOB_LOOKED = 20000
MAX_LINKED_DEPTH = 3       # folders under a `**` down to which a linked folder is walked into
MAX_WALK_NAMES = 200000       # names one walk below the start of a find looks at
MAX_FIND_CHARS = 600          # how much of a line is read for the find a loop takes its names from
MAX_FIND_LOOPS = 20           # loops over what a find lists that one line is read for; past them the line is said not to be followed
MAX_WALKED = 3000             # files a walk may add, beside the MAX_FOLLOWED the other names share


def _text_pieces(text):
    """The command read as TEXT: each word cut at white space (the whole word first), then each word cut at every character the shell gives a meaning (quotes of the
    three kinds, round and curly brackets, the dollar sign, semicolon, pipe, ampersand, angle brackets, equals sign, comma). A piece is only a candidate: it is a target
    when it is a file of the folder through the folder the command runs in, and a piece with a pattern character is matched against the files of the folder. Returns
    (pieces, True when the bound of pieces left some out)."""
    out = []
    seen = set()
    for word in text.split():
        for piece in [word] + _CUT_AT.split(word):
            if not piece or piece in seen or len(piece) > MAX_WORD_CHARS or piece.startswith(("-", "/", "~")) or "://" in piece:
                continue
            clean = _strip_env_root(piece)
            if not clean or clean in seen:
                continue
            seen.add(piece)
            seen.add(clean)
            out.append(clean)
            if len(out) >= MAX_TEXT_PIECES:
                return out, True
    return out, False


MAX_NESTED_STRINGS = 20
_WHITE = re.compile(r"\s")
_SHELLS = frozenset(("bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell"))


# A word in quotes that is nothing but wildcards: a shell passes it on as it stands, so it lists no file (`cargo test --test '*'`).
_QUOTED_STARS = re.compile(r"""(['"])(?=[*?./]{0,40}\1)[?./]*\*[*?./]*\1""")


_FOLDER_OPTIONS = {"make": ("-C", "--directory"), "gmake": ("-C", "--directory"), "npm": ("--prefix", "-C"), "pnpm": ("--dir", "-C", "--prefix"),
                   "yarn": ("--cwd",), "bun": ("--cwd",)}


def _folder_options(tokens):
    """(the folders a runner's own options name, the words without them, whether one stands after the script name of `pnpm`, `yarn` or `bun`, which
    hand what follows the name to the script, so the folder the command is in can be the one that runs as well)."""
    base = posixpath.basename(tokens[0])
    options = _FOLDER_OPTIONS.get(base)
    if options is None:
        return [], tokens, False
    anywhere = base in ("make", "gmake", "npm")
    folders, rest, after = [], [tokens[0]], False
    k, seen_word = 1, False
    while k < len(tokens):
        token = tokens[k]
        if token == "--":
            rest += tokens[k:]
            break
        name, eq, value = token.partition("=")
        if name in options and (eq or k + 1 < len(tokens)):
            if not eq:
                k += 1
                value = tokens[k]
        elif "-C" in options and token.startswith("-C") and len(token) > 2:
            value = token[2:]
        else:
            seen_word = seen_word or (not token.startswith("-") and token not in ("run", "run-script"))
            rest.append(token)
            k += 1
            continue
        while value.count("(") > value.count(")") and k + 1 < len(tokens):
            k += 1                                                  # `-C $(git rev-parse --show-toplevel)` with no quotes is one value
            value += " " + tokens[k]
        folders.append(value)
        after = after or (seen_word and not anywhere)
        k += 1
    return folders, rest, after


# a program that runs the rest of its line: the options that take a value, and whether a duration stands before the command
_WRAPPERS = {"timeout": (("-s", "-k", "--signal", "--kill-after"), True), "gtimeout": (("-s", "-k", "--signal", "--kill-after"), True),
             "nice": (("-n", "--adjustment"), False), "ionice": (("-c", "-n", "-p", "--class", "--classdata"), False),
             "stdbuf": (("-i", "-o", "-e"), False), "setsid": ((), False),
             # one word stands before the command: a lock file, a priority, a processor mask
             "flock": (("-w", "--wait", "--timeout", "-E", "--conflict-exit-code"), True), "chrt": ((), True), "taskset": ((), True),
             "caffeinate": (("-t", "-w"), False), "strace": (("-o", "-e", "-p", "-s", "-u"), False), "xvfb-run": (("-n", "-s", "--server-args"), False),
             "proxychains": (("-f",), False), "proxychains4": (("-f",), False), "torsocks": ((), False), "ssh-agent": ((), False), "dbus-run-session": ((), False),
             "watch": (("-n", "--interval"), False), "chronic": ((), False), "unbuffer": ((), False), "entr": ((), False), "dotenv": (("-e", "-f", "-v"), False),
             "watchexec": (("-w", "--watch", "-e", "--exts", "-f", "--filter", "-i", "--ignore", "-d", "--debounce"), False),
             "parallel": (("-j", "-n", "-N", "-P", "-S", "--jobs", "--sshlogin"), False)}
# these are passed only when written by name and followed by a command in words of its own: a path with a variable may be a file of the folder, and a
# quoted text is read as it stands, by the readers that open what a text names
_PASSED_WHEN_PLAIN = {"watch", "chronic", "unbuffer", "entr", "dotenv", "watchexec", "parallel"}


def _after_wrapper(tokens, at, name):
    """The place of the command that the wrapper `name`, standing at `tokens[at]`, runs."""
    valued, duration = _WRAPPERS[name]
    k = at + 1
    while k < len(tokens) and tokens[k].startswith("-") and tokens[k] != "--":
        k += 2 if tokens[k] in valued else 1
    if k < len(tokens) and tokens[k] == "--":
        k += 1
    return k + 1 if duration else k


# a word that runs the rest of its line, with its options: the ones that take a value, the ones that stand alone, and the ones after which nothing is run.
# From the manual pages of sudo, doas, env, time, nohup and xargs, from bash for `exec` and `command`, and the long names GNU gives env, time and xargs
_OPTIONS_IN_FRONT = {
    "sudo": ("-C -D -g -h -p -R -r -t -T -u -U --close-from --chdir --group --host --prompt --chroot --role --type --command-timeout --other-user --user",
             "-A -b -B -E -H -i -k -n -N -P -S -s --askpass --background --bell --preserve-env --set-home --login --reset-timestamp --no-update --non-interactive --preserve-groups --stdin --shell",
             "-e -l -v -V -K --edit --list --validate --version --help --remove-timestamp"),
    "doas": ("-a -u", "-n -s", "-C -L"),
    "env": ("-u -C -P --unset --chdir", "-i -0 -v --ignore-environment --null --debug --block-signal --default-signal --ignore-signal --list-signal-handling", "--help --version"),
    "exec": ("-a", "-c -l", ""),
    "command": ("", "-p", "-v -V"),
    "time": ("-o -f --output --format", "-a -h -l -p -v --append --portability --verbose --quiet", "--help --version"),
    "nohup": ("", "", "--help --version"),
    "xargs": ("-a -d -E -I -J -L -n -P -R -s -S --arg-file --delimiter --max-args --max-procs --max-chars", "-0 -o -p -r -t -x -e -i -l --null --no-run-if-empty --interactive --verbose --exit --open-tty --show-limits --eof --replace --max-lines", "--help --version"),
}
_OPTIONS_IN_FRONT = {name: tuple(frozenset(kind.split()) for kind in kinds) for name, kinds in _OPTIONS_IN_FRONT.items()}
_ODD_OPTION = "(an option in front of the command is not one the grade knows; what it runs is not read)"


def _past_options(words, k, name):
    """(the place behind the options of `name` that start at `words[k]`, whether one of them is not in the table). No place: such a call runs nothing."""
    valued, alone, stops = _OPTIONS_IN_FRONT[name]
    odd = False
    while k < len(words) and words[k].startswith("-"):
        word = words[k].rstrip(");")                          # `$(sudo -n)`
        k += 1
        if word == "--":
            break
        if word.startswith("--"):
            option, equals, _value = word.partition("=")
            if option in stops:
                return None, odd
            if option in valued:
                k += 0 if equals else 1
            else:
                odd = odd or option not in alone
            continue
        for i in range(1, len(word)):                          # `-En`, `-uroot`: letters in one word, a value written on to the last
            option = "-" + word[i]
            if option in stops:
                return None, odd
            if option in valued:
                k += 1 if i == len(word) - 1 else 0
                break
            if option not in alone:
                odd = True
            elif name == "xargs" and word[i] in "eil":         # GNU writes their value on to them
                break
    return k, odd


# `x=$(kubectl exec -n ns`: the value opens a command or a list with a word of its own, so what follows are that word's arguments, not a command
_OPENS_WITH_A_WORD = re.compile(r"=[\"']?(?:\$\(|`|\()[ \t]*(?:\$\(|`)?[ \t]*[\w./~$-]")


def _past_runners(words, fed=False):
    """(the words from the program on, the words passed, the runners an option of which is not in the table). `fed`: `xargs` is passed too."""
    words, passed, odd, k, inside = list(words), [], [], 0, False
    while k < len(words):
        base = posixpath.basename(words[k])
        if _ASSIGN.match(words[k]) or words[k] == "coproc":
            inside = inside or bool(_OPENS_WITH_A_WORD.search(words[k]))
            k += 1
            continue
        if base in _WRAPPERS:
            at = _after_wrapper(words, k, base)
            if base in _PASSED_WHEN_PLAIN and ("$" in words[k] or at >= len(words) or _WHITE.search(words[at].strip())):
                break
            passed.append(words[k])
            k = at
            continue
        if base == "env":                                      # `env -S 'a b'`: the words of the string stand where it stood
            for j in range(k + 1, min(len(words), k + 12)):
                split = re.match(r"(?:-[i0v]{0,3}S|--split-string=?)(.*)\Z", words[j], re.S)
                if split:
                    value, rest = (split.group(1), words[j + 1:]) if split.group(1) else (" ".join(words[j + 1:j + 2]), words[j + 2:])
                    words = words[:j] + value.split()[:MAX_WORDS_PER_LINE] + rest
                    break
        if base in _OPTIONS_IN_FRONT and (base != "xargs" or fed) and not inside:
            at, unknown = _past_options(words, k + 1, base)
            if at is None:
                break
            passed.append(words[k])
            if unknown and base not in odd:
                odd.append(base)
            k = at
        elif base in _LAUNCHERS or _SUDO_VARIABLE.match(words[k]):
            passed.append(words[k])
            k += 1
        else:
            break
    return words[k:], passed, odd


def _past_wrapper(tokens):
    return tokens[_after_wrapper(tokens, 0, posixpath.basename(tokens[0])):]


# ---------------------------------------------------------------- where a command starts in a line of the shell

# words of the shell after which a command stands, beside the launchers above
_SHELL_WORDS_IN_FRONT = ("then", "do", "else", "elif", "if", "while", "until", "!", "{", "coproc")
# the other programs that run the rest of their line, with the options of theirs that take a value
_RUN_THE_REST = {"xargs": ("-n", "-I", "-P", "-L", "-d", "-E", "-s", "-a"), "parallel": ("-j", "-n", "-N", "-P", "-S", "--jobs", "--sshlogin"),
                 "chronic": (), "unbuffer": (), "watch": ("-n", "-d")}
# the options of `find` after which the command it runs stands
_FIND_HANDS_ON = ("-exec", "-execdir", "-ok", "-okdir")
_WORD_AS_WRITTEN = re.compile(r"""(?:"(?:[^"\\\n]|\\.)*"?|'[^'\n]*'?|[^\s"'])+""")
# what the shell takes out of a word before it looks for the program: `c"ur"l` and `cu\rl` are curl
_QUOTE_MARKS = re.compile(r"""["'\\]""")
# a redirect may stand in front of the program, its file in the same word or in the next
_A_REDIRECT = re.compile(r"(?:[0-9]{1,2}|&)?(?:>>?&?|<<?<?&?|<>)")
# `&` ends a command, save in a redirect (`2>&1`, `&>`)
_A_COMMAND_MAY_START = re.compile(r"\$\(|[;|(`\n]|(?<![<>])&(?!>)")
# the end of a case pattern (`case x in a)`, `a)`), or of the `()` of a function: a command stands after it
_ENDS_A_CASE_ARM = re.compile(r"(?<![^;|&(`\n])[ \t]*(?:case[ \t]+\S+[ \t]+in[ \t]+)?[^\s()\"';&|`]*\)")
# a program that is handed a command as one quoted word: what `trap` runs later, and what `flock` runs with `-c`
_HANDS_A_STRING = re.compile(r"""(?<![\w.$-])((?:trap[ \t]+(?:--[ \t]+)?|flock[ \t]+(?:-\w+[ \t]+)*[^\s'"\n;|&-][^\s'"\n;|&]*[ \t]+-c[ \t]+))"""
                             r"""("(?:[^"\\\n]|\\.)*"?|'[^'\n]*'?)""")
# a quoted word or a substitution: a separator inside it ends no command of the line around it
_HELD_TOGETHER = re.compile(r""""(?:[^"\\\n]|\\.)*"?|'[^'\n]*'?|\$\((?:[^()\n]|\([^()\n]*\))*\)|`[^`\n]*`""")


def _program_at(words):
    """Which of `words`, one command of the shell, is the program that runs: what stands before it sets it up or runs it. However many words do."""
    k = 0
    while k < len(words):
        word = _QUOTE_MARKS.sub("", words[k])
        base = posixpath.basename(word)
        redirect = _A_REDIRECT.match(words[k])
        if _ASSIGN.match(words[k]) or words[k] in _SHELL_WORDS_IN_FRONT:
            k += 1
        elif redirect:
            k += 2 if redirect.end() == len(words[k]) else 1
        elif word == "function" and len(words) > k + 1:
            k += 2
        elif base in _WRAPPERS:
            k = _after_wrapper(words, k, base)
        elif base == "find":
            at = next((j for j in range(k + 1, len(words)) if words[j] in _FIND_HANDS_ON), None)
            if at is None:
                break
            k = at + 1
        elif base == "command" and words[k + 1:k + 2] in (["-v"], ["-V"]):
            break                                          # `command -v curl` asks where a program is; it starts none
        elif base in _OPTIONS_IN_FRONT and base != "xargs":
            at = _past_options(words, k + 1, base)[0]
            if at is None:
                break
            k = at
        elif base in _RUN_THE_REST or base in _LAUNCHERS:
            valued, k = _RUN_THE_REST.get(base, ()), k + 1
            while k < len(words) and words[k].startswith("-"):
                k += 2 if words[k] in valued else 1
        else:
            break
    return min(k, len(words))


def _mark_commands(seen, out, programs):
    """Writes into `out` (the characters of a line) the `;` and the plain name of each program of `programs` that `seen`, the same line, starts."""
    start, mark = 0, ""
    for brk in itertools.chain(_A_COMMAND_MAY_START.finditer(seen), (None,)):
        end = brk.start() if brk else len(seen)
        arm = _ENDS_A_CASE_ARM.match(seen, start, end)
        at = arm.end() if arm and (mark != "(" or seen[start:end].lstrip(" \t").startswith(")")) else start
        words = list(_WORD_AS_WRITTEN.finditer(seen, at, end))
        if words:
            k = _program_at([m.group() for m in words])
            if k < len(words):
                word = words[k].group()
                base = posixpath.basename(_QUOTE_MARKS.sub("", word))
                if programs.fullmatch(base):
                    first, last = words[k].span()
                    if word != base:                       # a path, quotes or a backslash: the plain name is written in the word's place
                        out[first:last] = " " * (len(word) - len(base) - 1) + ";" + base
                    elif first > start and (k or at > start):
                        out[first - 1] = ";"
        if brk:
            start, mark = brk.end(), brk.group()


def _opened(m):
    """What `trap` or `flock -c` is handed, with a `;` for its opening quote, so that it reads as commands; a quote that never closes is left as it is."""
    held = m.group(2)
    return m.group(1) + ";" + held[1:-1] + " " if len(held) > 1 and held[-1] == held[0] else m.group()


def commands_bared(text, programs):
    """`text`, the same length, with a `;` set right before each program of `programs` (a pattern its base name matches whole) that something stands in
    front of: shell words, settings, redirects, a launcher or wrapper with its options, a path, quotes or a backslash. A reader that looks for a command
    at a line start or after a separator then finds it, and every other place of the text stays where it was."""
    text_read = _HANDS_A_STRING.sub(_opened, text)
    out = list(text_read)
    _mark_commands(text_read, out, programs)
    held = _HELD_TOGETHER.sub(lambda m: "x" * len(m.group()) if _A_COMMAND_MAY_START.search(m.group()) else m.group(), text_read)
    if held != text_read:                                  # once more, with what a quote or a substitution holds together as one word
        _mark_commands(held, out, programs)
    return "".join(out)


# the options by which a runner picks its package by NAME: (those that take the name, those that stand alone)
_BY_NAME = {"npm": (("-w", "--workspace"), ("--workspaces", "-ws")), "pnpm": (("--filter", "-F", "--filter-prod"), ("-r", "--recursive")),
            "bun": (("--filter", "-F"), ("--workspaces",)), "yarn": ((), ())}
# what a runner does besides running a script of a package: no script name stands behind these
_NOT_A_SCRIPT = frozenset(("install", "i", "add", "remove", "rm", "upgrade", "up", "update", "dlx", "exec", "init", "create", "publish", "ci", "link", "unlink", "list", "ls",
                           "info", "focus", "why", "outdated", "audit", "config"))


# a package name written whole: no pattern, no path, none of the marks a filter uses to take neighbours too
_PACKAGE_NAME = re.compile(r"^(?:@[A-Za-z0-9~][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~][A-Za-z0-9._~-]*\Z")


def _chosen_by_name(tokens):
    """(the values by which the runner picks its package: [] when it picks none, None for a value that means every package; the words of the run it makes
    there)."""
    base = posixpath.basename(tokens[0])
    if base not in _BY_NAME:
        return [], tokens
    if base == "yarn":
        k = next((i for i in range(1, len(tokens)) if not tokens[i].startswith("-")), len(tokens))
        rest = tokens[k + 1:]
        if tokens[k:k + 1] == ["workspace"]:
            return (rest[:1] if len(rest) > 1 else []), [tokens[0]] + rest[1:]
        if tokens[k:k + 1] == ["workspaces"]:
            if rest[:1] == ["foreach"]:
                run = rest[rest.index("run"):] if "run" in rest else []
                return ([None] if run else []), [tokens[0]] + run
            return ([None] if rest[:1] == ["run"] else []), [tokens[0]] + (rest if rest[:1] == ["run"] else [])
        return [], tokens
    valued, alone = _BY_NAME[base]
    chosen, rest = [], [tokens[0]]
    k, seen_word = 1, False
    while k < len(tokens):
        token = tokens[k]
        if token == "--" or (seen_word and base != "npm"):        # pnpm and bun hand what follows the script name to the script
            rest += tokens[k:]
            break
        name, eq, value = token.partition("=")
        if name in valued:
            chosen.append(value if eq else (tokens[k + 1] if k + 1 < len(tokens) else None))
            k += 1 if eq else 2
            continue
        if name in alone or (base == "pnpm" and not seen_word and token in ("recursive", "multi", "m")):
            if value != "false":
                chosen.append(None)
            k += 1
            continue
        seen_word = seen_word or (not token.startswith("-") and token not in ("run", "run-script"))
        rest.append(token)
        k += 1
    if chosen and base == "bun" and rest[1:2] != ["run"]:
        rest.insert(1, "run")                                      # `bun --filter x build` runs the script
    return chosen, rest


def _in_chosen(named, start, values):
    """The scripts of a command that picks its package: each looked up in the package of that name (or in the folder of a value that is a path). A pattern,
    every package at once, or anything else that cannot be placed gives one row under not followed."""
    wanted, named.scripts[start:] = named.scripts[start:], []
    for tool, script in wanted:
        if script in _NOT_A_SCRIPT and not isinstance(script, Asked):          # after `run` the word is a script's name, whatever it spells
            continue
        untold = False
        for value in values:
            if value and _PACKAGE_NAME.match(value) and "..." not in value and not value.startswith("."):
                named.scripts.append((tool, Placed(script, None, package=value)))
            elif value and "/" in value and not value.startswith("@") and not _PATTERN.search(value) and "..." not in value and not _has_variable(value):
                folder = _next_folder(None, shlex.quote(value))
                if folder == _UNPLACED:
                    untold = True
                else:
                    named.scripts.append((tool, Placed(script, folder)))
            else:
                untold = True
        if untold and not tool.endswith("?"):
            named.not_followed.append(f"{tool} run {script} {_UNTOLD_PACKAGE}"[:MAX_NAME_CHARS])


_UNTOLD_PACKAGE = "(in a package chosen by workspace name, not followed)"
_SCRIPT_ELSEWHERE = "(a package.json of another folder has a script of this name; not followed there)"


_DOT_BACKSLASH = re.compile(r"(?<![\w\\/.])\.\\{1,2}((?:[\w.\-]{1,200}\\{1,2}){0,20}[A-Za-z][\w.\-]{0,200})")


_CRON_FIELD = re.compile(r"[\d*][\d*,/-]*")


def _stars_name_nothing(tokens):
    """True for a line whose lone star is no pattern of files: an import or a re-export of code (`from x import *`, `export * from "y"`), and the five time
    fields of a schedule line with no star in the command after them."""
    if tokens[0] in ("from", "import") or (tokens[0] == "export" and "from" in tokens[2:]):
        return True
    return len(tokens) > 5 and all(_CRON_FIELD.fullmatch(t) for t in tokens[:5]) and not any(t and not t.strip("*?") for t in tokens[5:])


# --- runs that name their files by a loop, a find, a brace list or a folder -------------------------------------------------------------------

_RUNNER_WORD = r"""(?:bash|sh|zsh|dash|ksh|python3?(?:\.\d{1,2})?|node|ruby|perl|bun|tsx|ts-node)(?:[ \t]+(?:--(?![\w-])|--[a-z][\w-]{1,30}(?:=[\w.:,/\-]{1,80})?|-[WX][ \t]+[\w.:\-]{1,40}|-[a-z]{0,8}o[ \t]+[a-z]{3,20}|-(?!n\b)\w{1,12}|-n(?=(?:[ \t]+-\w{1,12}){0,3}[ \t]+[$"']{0,2}\+)|[$"']{0,2}\+\w{1,12}["']?(?:[ \t]+noexec)?)){0,4}"""
# `-n` only checks, unless a `+` option after it switches the check off again
_LOOP_OR_DONE = re.compile(r"(?<![\w.\-$])for[ \t]+(\w{1,60})[ \t]+in[ \t]+([^;\n]{1,500}?)[ \t]*(?=[;\n])|(?<![\w.\-$])done(?![\w.\-])")
# what may stand between the start of a command and its program
_BEFORE_A_COMMAND = r"""(?:(?:if|elif|while|until)[ \t]+)?(?:![ \t]+)?(?:(?:sudo|exec|nohup|time|env)[ \t]+)?"""
# the loop's variable where a command starts: run as a program, or handed to a shell, an interpreter or `source`
_RUNS_THE_VARIABLE = re.compile(r"""((?:\A|[;&|\n(]|\bdo\b|\bthen\b)[ \t]*""" + _BEFORE_A_COMMAND + r"""((?:""" + _RUNNER_WORD + r"""|source|\.)[ \t]+)?)"""
                                r"""(?:\./)?("?)(?:\./)?\$\$?(?:\{(\w{1,60})(?:\[[\w@*\-]{1,8}\])?\}|(\w{1,60}))\3(?![\w/.\-])""")
# the same place, taken by a path that holds the variable (`python3 "tools/$n.py"`): what stands before it and what stands after it
_RUNS_A_PATH_WITH_IT = re.compile(r"""((?:\A|[;&|\n(]|\bdo\b|\bthen\b)[ \t]*""" + _BEFORE_A_COMMAND + r"""((?:""" + _RUNNER_WORD + r"""|source|\.)[ \t]+)?)"""
                                  r"""("?)([\w./\-]{0,100})\$(?:\{(\w{1,60})\}|(\w{1,60}))([\w./\-]{0,100})\3(?![\w/.\-])""")
_FILE_WORD = re.compile(r"[*?\[/]|\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)\Z")
_BRACE_LIST = re.compile(r"""(?<![\w"'$\\{.\-/])([\w.\-/]{0,100})\{([\w.\-]{1,60}(?:,[\w.\-]{1,60}){1,11})\}([\w.\-/]{0,100})""")
_FIND_RUNS = re.compile(r"""(?<![\w.\-])find[ \t]+([\w.\-/]{1,200})[^;\n|&]{0,200}?[ \t]-i?name[ \t]+(["']?)([\w.\-*?]{1,100})\2[^;\n|&]{0,200}?"""
                        r"""[ \t]-exec(?:dir)?[ \t]+((?:""" + _RUNNER_WORD + r""")[ \t]+)?\{\}""")
_RUN_PARTS = re.compile(r"(?<![\w.\-])run-parts(?:[ \t]+-{1,2}[\w=.\-]{1,60}){0,6}[ \t]+([\w.\-/]{1,200})")


def _braces_written_out(text):
    """`scripts/{a,b}.sh` as the shell hands it on: one word each."""
    if "{" not in text:
        return text
    return _BRACE_LIST.sub(lambda m: " ".join(m.group(1) + item + m.group(3) for item in m.group(2).split(",")) if "/" in m.group(1) + m.group(3) or "." in m.group(3) else m.group(0), text)


MAX_LOOP_WORDS = 250          # a list written on one line is read up to 500 characters (_LOOP_OR_DONE), so it holds no more names than this
_ITS_FOLDER = re.compile(r"\$(?:\{(\w{1,60})\}|(\w{1,60}))(?=/|\Z)")


# a quote that no second one closes runs to the end of its line, so a search never starts again inside it
_SINGLE_QUOTED_OR_COMMENT = re.compile(r"""("(?:\\.|[^"\\\n])*"?)|'[^'\n]*'|(?<![^\s;&|(])#[^\n]*""")
_DOUBLE_QUOTED = re.compile(r'"(?:\\.|[^"\\\n])*"?')
_DEEPER = re.compile(r"(?<![\w$.\-])(?:(if|case|while|until|for|select)|(fi|esac|done))(?![\w.\-])|([{(])|([})])")
_MOST_READ_TEXT = 40_000       # a longer text is not read for its blocks: every value of a loop's folder counts


class _Kept:
    """The plain values a text gives its variables, as far as they can stand where a loop starts."""

    def __init__(self, text):
        self.text, self.values, self.deeper, self.depths = text, {}, None, None
        for m in itertools.islice(_KEPT_WORD.finditer(text), _MOST_KEPT):
            self.values.setdefault(m.group(1), []).append((m.end(), m.group(3)))

    def _depth(self, at):
        """How deep in blocks the place `at` stands. The text is read once; a comment and a quoted piece open no block."""
        if self.deeper is None:
            bare = _SINGLE_QUOTED_OR_COMMENT.sub(lambda m: m.group(1) or " " * len(m.group()), self.text)
            words = _DOUBLE_QUOTED.sub(lambda m: " " * len(m.group()), bare)
            blocks = brackets = 0
            self.deeper, self.depths = [0], [0]
            for m in _DEEPER.finditer(words):
                if m.group(1) or m.group(2):
                    blocks = max(0, blocks + (1 if m.group(1) else -1))
                else:
                    brackets = max(0, brackets + (1 if m.group(3) else -1))
                self.deeper.append(m.end())
                self.depths.append(blocks + brackets)
        return self.depths[bisect.bisect_right(self.deeper, at) - 1]

    def at_loop(self, name, before):
        """The plain values `name` may hold where a loop starts at `before`, latest last; none where no value stands before it. A loop that stands
        in a block or a function may run again later: then every value in the whole text counts."""
        values = self.values.get(name, ())
        if not any(end <= before for end, _value in values):
            return []
        upto = len(self.text) if len(self.text) > _MOST_READ_TEXT or self._depth(before) else before
        plain = [value for value in dict.fromkeys(value for end, value in values if end <= upto) if "$" not in value]
        return plain[-(_MOST_VALUES + 1):]


def _loop_word(word, kept, before):
    """(one word of the list a loop goes over, as the loop is read; whether a variable was written into it). A folder in front of it that a variable
    holds as a plain word, given before the loop (`D=tools; for f in "$D"/*.py`), is written out, with every such value. The values written for a
    name do not tell what it holds at the run, so such a loop is also left as written and its row stays. A word under a name of the project folder
    keeps it, and the command reader takes it off."""
    if "$" not in word:
        return [word], False
    word = word.replace('"', "").replace("'", "")
    got = _ITS_FOLDER.match(word)
    if not got or word.startswith(_ENV_ROOTS):
        return [word], False
    plain = kept.at_loop(got.group(1) or got.group(2), before)
    if not plain:
        return [word], False
    return [value + word[got.end():] for value in plain], True                   # always also as written: no list of the ways to set a name is complete


# `$(echo a b)` prints the words it is handed and `$(ls tools/*.py)` the files it is handed; `ls` of a folder prints what is in it (_finds_of_loops reads
# that), and what another command prints is not told by its words
_PRINTS_ITS_NAMES = re.compile(r"""\A["']?(?:\$\(|`)[ \t]*(ls|echo)(?![\w.\-])([^()`|;&<>$]*)(?:\)|`)["']?[ \t]*\Z""")
_A_SUBSTITUTION = re.compile(r"\$\((?:[^()]|\([^()]{0,100}\)){0,200}\)|`[^`]{0,200}`")


_A_FILE_OF_LS = re.compile(r"[*?\[]|\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)\Z")


def _listed_words(listed):
    """The words of a loop's list that are names: those written out, and those a plain `ls` or `echo` is handed."""
    got = _PRINTS_ITS_NAMES.match(listed)
    if got:
        return [word for word in got.group(2).split() if not word.startswith("-") and (got.group(1) == "echo" or _A_FILE_OF_LS.search(word))]
    return _A_SUBSTITUTION.sub(" ", listed).split()


_BEGINS_A_LIST = re.compile(r"(?<![\w.\-$])for[ \t]+\w{1,60}[ \t]+in(?![\w.\-])")
_STARTS_A_COMMENT = re.compile(r"(?<![^ \t])#")


def _continues(line):
    """Whether the next line is part of this one: it ends in one backslash (a pair of them is a backslash of its own and ends nothing)."""
    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def _lists_on_one_line(text):
    """A loop's list that goes on over further lines is put on the loop's own line, as the shell joins it, and is read like any list written on one line. A
    comment ends it. The lines it stood on stay, empty, so every other line keeps its number."""
    if "\\\n" not in text:
        return text
    lines, at = text.split("\n"), 0
    while at < len(lines):
        begins = _BEGINS_A_LIST.search(lines[at]) if _continues(lines[at]) else None
        last, piece, parts = at, lines[at][begins.end():] if begins else "", [lines[at]]
        comment = _STARTS_A_COMMENT.search(piece)
        while not comment and _continues(piece) and ";" not in piece and last + 1 < len(lines):
            last += 1
            piece, before = lines[last], parts[-1][:-1]
            if before.endswith((" ", "\t")):          # the blanks between two words are one blank, so the list is as long as it is written on one line
                before, piece = before.rstrip(" \t") + " ", piece.lstrip(" \t")
            parts[-1] = before
            comment = _STARTS_A_COMMENT.search(before[-1:] + piece, len(before[-1:]))
            parts.append(piece[:comment.start() - len(before[-1:])] if comment else piece)
        if last > at:
            lines[at:last + 1] = ["".join(parts)] + [""] * (last - at)
        at = last + 1
    return "\n".join(lines)


# 0.6.49's own write-out of a loop. The write-out of today ADDS to it: where it is not sure to say the same commands (a list over further lines, a word
# that holds a sign the shell reads, a loop it does not take, a line it does not close), what the released one writes is read too
_RUNS_THE_VARIABLE_AS_RELEASED = re.compile(r"""((?:\A|[;&|\n(]|\bdo\b|\bthen\b)[ \t]*(?:(?:sudo|exec|nohup|time|env)[ \t]+)?((?:""" + _RUNNER_WORD + r"""|source|\.)[ \t]+)?)"""
                                r"""("?)\$\$?(?:\{(\w{1,60})(?:\[[\w@*\-]{1,8}\])?\}|(\w{1,60}))\3(?![\w/.\-])""")
_A_PLAIN_WORD = re.compile(r"""(?:[\w./@+\-]|"[\w./@+\-]*"|'[\w./@+\-]*')+""")          # a name as it is, or one in quotes that hold nothing else
_MOVES_THE_FOLDER = re.compile(r"(?<![\w.\-])(?:cd|pushd)(?![\w.\-])")


def _written_out_as_released(text):
    """The write-out of a loop as 0.6.49 does it, line for line, on a text whose kept words are already written out."""
    out, loops, at = [], [], 0
    written = set()                        # each file is written out once for a runner, so the text grows with its words and not with their product

    def ran(m):
        name = m.group(4) or m.group(5)
        words = next((words for var, words in reversed(loops) if var == name), None)
        if not words:
            return m.group(0)
        if not m.group(2):                                                     # the file itself is the program; behind a runner any word is a file
            words = [word if "/" in word else "./" + word for word in words if _FILE_WORD.search(word)]
            if not words:
                return m.group(0)
        new = [word for word in words if (m.group(2), word) not in written] or words[:1]
        written.update((m.group(2), word) for word in new)
        return " ; ".join(m.group(1) + word for word in new)

    for m in _LOOP_OR_DONE.finditer(text):
        out.append(_RUNS_THE_VARIABLE_AS_RELEASED.sub(ran, text[at:m.start()]) if loops else text[at:m.start()])
        out.append(m.group(0))
        at = m.end()
        if m.group(1) is None:
            if loops:
                loops.pop()
            continue
        given = m.group(2).lstrip("\"'").startswith(("$(", "`")) and re.match(r"""["']?(?:\$\(|`)[ \t]*find[ \t]""", m.group(2))
        words = [] if given else _braces_written_out(m.group(2)).split()[:20]          # the words of a find are its tests, not files (_finds_of_loops)
        words = [w.strip("\"'") for w in words]
        loops.append((m.group(1), [w for w in words if "$" not in w and "`" not in w]))
    out.append(_RUNS_THE_VARIABLE_AS_RELEASED.sub(ran, text[at:]) if loops else text[at:])
    return "".join(out)


def _surely_the_same_commands(text, written):
    if _lists_on_one_line(text) != text:
        return False
    loops = [m for m in _LOOP_OR_DONE.finditer(text) if m.group(1) is not None]
    if len(loops) != sum(1 for _ in _BEGINS_A_LIST.finditer(text)) or not all(_A_PLAIN_WORD.fullmatch(word) for m in loops for word in m.group(2).split()):
        return False
    return all(line.count("(") == line.count(")") and line.count('"') % 2 == 0 and line.count("'") % 2 == 0
               for before, line in zip(text.split("\n"), written.split("\n")) if before != line)


def _also_as_released(text, written):
    """((line number, command), ...): what 0.6.49 writes out where `written`, the write-out of `text` as it is done now, is not sure to hold all of it. Of a
    line that begins a loop only the loop is taken, so a folder change in front of it is not made a second time."""
    text = _kept_words_written_out(text)
    if "$" not in text or "for" not in text or _surely_the_same_commands(text, written):
        return []
    now, out = written.split("\n"), []
    for at, line in enumerate(_written_out_as_released(text).split("\n")):
        if not line.strip() or at < len(now) and line == now[at]:
            continue
        begins = _BEGINS_A_LIST.search(line)
        if begins:
            ends = [m.end() for m in _LOOP_END.finditer(line, begins.end())]
            line = line[begins.start():ends[-1] if ends else len(line)]
        out.append((at, line))
    return out


def _loops_with_the_released(text):
    """The write-out, each line with what the released write-out adds to it standing after it; an added line that changes the folder stands at the end of
    the text, where no other line is read in the folder it leads to."""
    written = _loops_written_out(text)
    added = _also_as_released(text, written)
    if not added:
        return written
    after, last = {}, []
    for at, line in added:
        if _MOVES_THE_FOLDER.search(line):
            last.append(line)
        else:
            after[at] = line
    lines = []
    for at, line in enumerate(written.split("\n")):
        lines.append(line)
        if at in after:
            lines.append(after.pop(at))
    return "\n".join(lines + [after[at] for at in sorted(after)] + last)


def _loops_written_out(text):
    """A loop over files that runs its variable runs each of those files: the variable is written out there as the words the loop goes over. A file
    name kept in a variable is written out the same way."""
    text = _kept_words_written_out(text)
    if "$" not in text or "for" not in text:
        return text
    text = _lists_on_one_line(text)
    out, loops, at = [], [], 0
    kept = _Kept(text)                     # the values the text gives its variables (read once for all the loops)
    written = set()                        # each file is written out once for a runner, so the text grows with its words and not with their product

    def ran(m):
        name = m.group(4) or m.group(5)
        words, unsure = next(((words, unsure) for var, words, unsure in reversed(loops) if var == name), (None, False))
        if not words:
            return m.group(0)
        if not m.group(2):                                                     # the file itself is the program; behind a runner any word is a file
            words = [word if "/" in word and not _PATTERN.search(word) or word.startswith(("./", "/", "$")) else "./" + word
                     for word in words if _FILE_WORD.search(word)]
            if not words:
                return m.group(0)
        return each(m, words, unsure)

    def each(m, words, unsure):
        new = [word for word in words if (m.group(2), word) not in written] or words[:1]
        written.update((m.group(2), word) for word in new)
        again = m.group(1)[1:] if m.group(1).startswith("(") else m.group(1)          # a bracket that opens there is closed once, so it is opened once
        out = " ; ".join((again if n else m.group(1)) + word for n, word in enumerate(new))
        return out + " ; " + m.group(0).lstrip(";&|( \t\n") if unsure else out          # and as written: the row for a name the run gives stays

    def built(m):
        name, head, tail = m.group(5) or m.group(6), m.group(4), m.group(7)
        words, unsure = next(((words, unsure) for var, words, unsure in reversed(loops) if var == name), (None, False))
        if not words or not (head or tail) or any(sign in word for word in words for sign in "()`"):          # a list a command prints is not names written out
            return m.group(0)
        kind = _FILE_WORD if m.group(2) else _SCRIPT_ENDING                             # with no runner before it, only a script is run by its own name
        paths = [path for path in (head + word + tail for word in words) if kind.search(path)]
        return each(m, paths, unsure) if paths else m.group(0)

    def written_in(piece):
        piece = _RUNS_THE_VARIABLE.sub(ran, piece)
        return _RUNS_A_PATH_WITH_IT.sub(built, piece) if "$" in piece else piece

    for m in _LOOP_OR_DONE.finditer(text):
        out.append(written_in(text[at:m.start()]) if loops else text[at:m.start()])
        out.append(m.group(0))
        at = m.end()
        if m.group(1) is None:
            if loops:
                loops.pop()
            continue
        given = m.group(2).lstrip("\"'").startswith(("$(", "`")) and re.match(r"""["']?(?:\$\(|`)[ \t]*find[ \t]""", m.group(2))
        words = [] if given else _listed_words(_braces_written_out(m.group(2)))[:MAX_LOOP_WORDS]          # the words of a find are its tests, not files (_finds_of_loops)
        read = [_loop_word(w.replace('"', "").replace("'", ""), kept, m.start()) for w in words]        # `"tools"/*.py` is `tools/*.py`
        words = [w for some, _unsure in read for w in some if ("$" not in w or w.startswith(_ENV_ROOTS)) and "`" not in w][:MAX_LOOP_WORDS]
        loops.append((m.group(1), words, any(unsure for _some, unsure in read)))
    out.append(written_in(text[at:]) if loops else text[at:])
    return "".join(out)


# `F=scripts/run` standing as a command of its own: a plain word, with no `$` in it
_KEPT_WORD = re.compile(r"""(?:\A|(?<=[;&|\n({]))[ \t]*(?:(?:export|local|readonly|declare)[ \t]+)?([A-Za-z_]\w{0,60})=(["']?)([\w./@+\-]{1,200}|\$\{?\w{1,60}\}?)\2(?=[ \t]*(?:[;&|\n)]|\Z))""")
# where a shell takes a file or a program: a command's first word, the word a runner is handed, the file behind `<`, the file `cat` prints
_TAKES_A_WORD = re.compile(r"""((?:\A|(?<=[;&|\n(])|(?<![\w$.\-/])(?:do|then|else)(?=[ \t]))[ \t]*(?:(?:sudo|exec|nohup|time|env)[ \t]+)?((?:""" + _RUNNER_WORD + r"""|source|\.)[ \t]+)?"""
                           r"""|(?<!<)<[ \t]{0,20}|(?<![\w$.\-/])cat[ \t]{1,20})("?)\$(?:\{(\w{1,60})(?::?-([\w./@+\-]{1,200}))?\}|(\w{1,60}))(?=["/ \t\n;&|)]|\Z)""")
_MOST_KEPT = 400                       # uses of a variable that are written out in one text
_MOST_VALUES = 4                       # values of one variable that are kept beside its last


def _kept_words_written_out(text):
    """A file name that is kept in a variable and handed to a shell from there (`F=scripts/run; sh $F`) stands where the variable is used. Only the values
    written before that place count. Which branch gave the last one is not known, so a runner is written out with each of them; a value made by a
    command stays as it is written."""
    if "$" not in text or "=" not in text and ":-" not in text and "-" not in text:
        return text
    given = [(m.end(), m.group(1), m.group(3)) for m in itertools.islice(_KEPT_WORD.finditer(text), _MOST_KEPT)]
    if not given and "{" not in text:
        return text
    held, at, left = {}, 0, _MOST_KEPT

    def written(m):
        nonlocal at, left                          # `given` and `text` are the ones of the pass that is under way
        while at < len(given) and given[at][0] <= m.start(3):
            _end, name, value = given[at]
            values = held.get(value.strip("${}"), []) if value.startswith("$") else [value]
            held[name] = [v for v in held.get(name, []) if v not in values][-_MOST_VALUES:] + values
            at += 1
        values = held.get(m.group(4) or m.group(6)) or [m.group(5)]
        if not values[-1] or left < len(values):
            return m.group(0)
        left -= len(values)
        whole = m.group(2) and text[m.end():m.end() + 1] != "/"
        return "".join(m.group(1) + v + " ; " for v in (values[:-1] if whole else ())) + m.group(1) + m.group(3) + values[-1]

    once = _TAKES_A_WORD.sub(written, text)
    if once == text:
        return text
    held, at, given = {}, 0, [(m.end(), m.group(1), m.group(3)) for m in itertools.islice(_KEPT_WORD.finditer(once), _MOST_KEPT)]
    text = once                                    # a second time for `$R $F`: the runner came out of a variable too
    return _TAKES_A_WORD.sub(written, once)


_IFS_WORD = re.compile(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])")
_ANSI_QUOTED = re.compile(r"'(?:\\.|[^'\\])*'", re.S)          # the body of `$'…'`
_MOST_HELD_COMMANDS = 10          # substitutions of one line that are written out as commands of their own


def _closes_at(text, i):
    """Where the round bracket opened just before `i` closes (quote marks are honoured), or -1."""
    quote, depth = None, 1
    while i < len(text):
        ch = text[i]
        if ch == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch in "()":
            depth += 1 if ch == "(" else -1
            if not depth:
                return i
        i += 1
    return -1


def _as_the_shell_reads(line):
    """The line as a shell reads its words (a line continued with `\\` is one, `$IFS` parts two words, `$'x'` is `'x'`), and the commands that
    stand inside it: `$( )`, backquotes, `<( )` and `>( )`."""
    out, held, quote, i, n = [], [], None, 0, len(line)
    while i < n:
        ch = line[i]
        if quote == "'":
            quote = None if ch == "'" else quote
        elif ch == "\\":
            if line[i + 1:i + 2] != "\n":
                out.append(line[i:i + 2])
            i += 2
            continue
        elif ch == '"':
            quote = None if quote else ch
        elif ch == "'" and not quote:
            quote = ch
        elif ch == "$" and not quote and line[i + 1:i + 2] == "'":
            m = _ANSI_QUOTED.match(line, i + 1)          # `$'x'` is `'x'`; one that holds a `\\` is left as written: there a quote may be escaped
            if not m or "\\" in m.group():
                out.append(line[i:m.end() if m else n])
                i = m.end() if m else n
            else:
                i += 1
            continue
        elif ch == "$" and not quote and line[i + 1:i + 2] == '"':
            i += 1
            continue
        elif ch == "$" and not quote and _IFS_WORD.match(line, i):
            out.append(" ")
            i = _IFS_WORD.match(line, i).end()
            continue
        elif ch == "`" or line.startswith("$(", i) and not line.startswith("$((", i) or not quote and line.startswith(("<(", ">("), i):
            at = i + (1 if ch == "`" else 2)
            end = line.find("`", at) if ch == "`" else _closes_at(line, at)
            if end >= 0:
                held.append(line[at:end])
                out.append(line[i:end + 1])
                i = end + 1
                continue
            out.append(line[i:])          # nothing closes it: the rest is as written
            break
        out.append(ch)
        i += 1
    return "".join(out), held


_A_LIST_GIVES = re.compile(r"""(?<![\w.\-$])for[ \t]+(\w{1,60})[ \t]+in[ \t]+["']?(?:\$\(|`)[ \t]*(?:git[ \t]+ls-files|ls)(?![\w.\-])[^)`\n]{0,300}[)`]|"""
                           r"""(?<![\w.\-$/])(?:git[ \t]+ls-files|ls)(?![\w.\-])[^;|\n]{0,300}\|[ \t]*while[ \t]+(?:IFS=[^ \t;]{0,8}[ \t]+)?read[ \t]+(?:-\w{1,4}[ \t]+){0,3}(\w{1,60})""")
_RUNS_IN_A_FOLDER = re.compile(r"""(?:\A|[;&|\n(]|\bdo\b|\bthen\b)[ \t]*(?:(?:sudo|exec|nohup|time|env)[ \t]+)?((?:""" + _RUNNER_WORD + r"""|source|\.)[ \t]+)?"""
                               r"""["']?((?:[\w.\-]{1,100}/){1,12})["']?\$(?:\{(\w{1,60})\}|(\w{1,60}))([\w.\-]{0,40})["']?(?![\w/$])""")
_LISTED_TO_XARGS = re.compile(r"""(?<![\w.\-$/])(?:git[ \t]+ls-files|ls)(?![\w.\-])[^;|\n]{0,300}\|[ \t]*xargs[ \t]+(?:-\w{1,6}[ \t]+){0,3}-I[ \t]?(\{\}|%|\w{1,10})[ \t]+"""
                              r"""((?:""" + _RUNNER_WORD + r""")[ \t]+)?["']?((?:[\w.\-]{1,100}/){1,12})(\{\}|%|\w{1,10})["']?(?![\w/$])""")


def _listed_and_run(line):
    """[(language of the program, folder, name pattern)] for each run of a name a listing gives with its folder written in front of it:
    `for f in $(ls hooks); do sh hooks/$f; done`."""
    if "ls" not in line or "$" not in line and "xargs" not in line:
        return []
    runs = [(m.group(2), m.group(3), "*") for m in _LISTED_TO_XARGS.finditer(line) if m.group(1) == m.group(4)]
    names = {name for pair in _A_LIST_GIVES.findall(line) for name in pair if name}
    if names:
        runs += [(m.group(1), m.group(2), "*" + m.group(5)) for m in _RUNS_IN_A_FOLDER.finditer(line) if (m.group(3) or m.group(4)) in names]
    return [((runner or "").strip(), folder.rstrip("/"), name) for runner, folder, name in dict.fromkeys(runs)]


def _runs_written_out(line):
    """The line with what it runs by a loop, a brace list, `find -exec`, `run-parts` or a command held in another written as the commands a shell would run."""
    more = []
    if "$" in line or "`" in line or "\\" in line or "<(" in line or ">(" in line:
        line, held = _as_the_shell_reads(line)
        while held and len(more) < _MOST_HELD_COMMANDS:
            inner, deeper = _as_the_shell_reads(held.pop(0))
            held += deeper
            if inner.strip():
                more.append("(" + " ; ".join([inner] + _fed_written_out(inner)) + ")")          # in a group of its own: a folder change inside it ends with it
    if "eval" in line:
        more += [m.group(1) for m in itertools.islice(_EVAL_RUNS.finditer(line), _MOST_HELD_COMMANDS)]
    if "|" in line or "$(" in line or "<(" in line or "`" in line:
        more += _fed_written_out(line)
    held_commands, more = more, []
    written = _loops_written_out(line)
    released = [_braces_written_out(old) for _at, old in _also_as_released(line, written)]
    line = _braces_written_out(written)
    if "-exec" in line:
        for m in _FIND_RUNS.finditer(line):
            folder, pattern, runner = m.group(1).rstrip("/") or ".", m.group(3), m.group(4) or ""
            more.append(runner + folder + "/" + pattern)
    if "run-parts" in line:
        more += ["sh " + m.group(1).rstrip("/") + "/*" for m in _RUN_PARTS.finditer(line) if not m.group(1).startswith("/")]
    more = more[:10] + held_commands + released
    return _chain([line] + more, " ; ") if more else line


_COREPACK_VERSION = re.compile(r"(?<=^npm)@.*|(?<=^pnpm)@.*|(?<=^yarn)@.*")


# A quoted piece of a shell pattern, in a `[[ … ]]` test or at the head of a `case` arm, is compared and never run: in `*" -x . "*` the dot is
# no `source` and the star hands over no file. A piece that could run something (`$` or a backquote in double quotes) is left as written
_PATTERN_PLACE = re.compile(r"\[\[ [^\n]{0,600}? \]\]|^[ \t]*\*(?:\"[^\"$`\n]{0,200}\"|'[^'\n]{0,200}')[^()\n]{0,200}\)", re.M)          # a command of several lines has its arms at their starts
_GLOBBED_QUOTE = re.compile(r"(?<=\*)(?:\"[^\"$`\n]{0,200}\"|'[^'\n]{0,200}')|(?:\"[^\"$`\n]{0,200}\"|'[^'\n]{0,200}')(?=\*)")


def _without_patterns(line):
    return _PATTERN_PLACE.sub(lambda place: _GLOBBED_QUOTE.sub('""', place.group()), line) if "*" in line else line


# one escape, one quoted text, or an output redirect with the name it writes. `->`, `=>`, `<>`, `>&2`, `>(...)` and a sign glued to a word are none
_QUOTED_OR_WRITTEN = re.compile(r"""(\\.|'[^']*'|"(?:\\.|[^"\\])*"|`[^`]*`)|((?:(?<![\w./<=\-])|(?<![\w./<=\-])[0-9&])>{1,2}\|?)[ \t]*(?:"[^"$`\\\n]{1,300}"|'[^'\n]{1,300}'|[^\s;&|<>()'"`]+)""")


def _without_written(part):
    """The command without the names its output redirects write: a file a command writes is not one it runs. A later command that runs the file names it."""
    if ">" not in part:
        return part
    return _QUOTED_OR_WRITTEN.sub(lambda m: m.group(1) or " ", part)


# `<version>` in a command is a place to fill in, not a file to read. A shell would read `< version` there only to write what follows the `>`.
_PLACEHOLDER = re.compile(r"""(?<![^\s="'`(\[])<[A-Za-z][A-Za-z0-9_.-]{0,60}>(?![^\s"'`),.:;|&\]])""")
# what stands before an input redirect that hands a file to a program to run: an interpreter with options only, or a loop or a list that runs what it reads
_A_SHELL = r"(?:ba|z|da|k|a|c|tc|mk|pdk|ok|lok|ya|rba|po|hu)?sh"
_READS_A_PROGRAM = (r"(?:" + _A_SHELL + r"|fish|python[0-9.]{0,6}|pypy[0-9.]{0,6}|node|nodejs|ruby|perl|php|lua|luajit|tsx|ts-node|pwsh|powershell"
                    r"|(?:bun|deno|uv|poetry|pipx)(?:[ \t]{1,20}run)?)")
_TAKES_INPUT = re.compile(r"(?<![\w.-])" + _READS_A_PROGRAM + r"(?:[ \t]{1,20}-(?:[oO][ \t]{1,20}\w{1,40}|[^\s<>]{0,40})){0,8}[ \t]{0,20}$"
                          r"|(?<![\w.-])" + _A_SHELL + r"[ \t]{1,20}-s(?![\w-])[^;&|<>\n]{0,200}$"
                          r"|(?<![\w.-])(?:xargs|parallel|done|read|mapfile|source|eval|at|batch)(?![\w.-])"
                          # the input under its own name, whatever is handed it, and a shell another user's program opens
                          r"|/dev/(?:stdin|fd/0)(?![\w.-])|/proc/self/fd/0(?![\w.-])"
                          r"|(?<![\w.-])(?:sudo|doas|su)(?:[ \t]{1,20}[^\s;&|<>]{1,80}){0,8}[ \t]{0,20}$")
# `bash <(cat x)`, `bash -c "$(cat x)"`, `eval "$(cat x)"`: the text of `x` is what is run, as `bash x` runs it
_A_FILE_WORD = r"""(?:"[^"$`\n]{1,300}"|'[^'\n]{1,300}'|[^\s;&|<>()'"`]{1,300})"""
_CAT_OF = r"(?<![\w.$-])(?:/(?:usr/)?bin/)?(?:cat|head|tail)(?![\w.-])(?:[ \t]{1,20}-[A-Za-z0-9+]{1,20}){0,4}((?:(?:[ \t]{1,20}|[ \t]{0,20}<[ \t]{0,20})" + _A_FILE_WORD + r"){1,10})"
_HELD_AND_RUN = re.compile(r"(?<![\w.$-])(" + _READS_A_PROGRAM + r"|eval|source|\.)(?![\w.-])((?:[ \t]{1,20}-[A-Za-z]{1,12}){0,4})[ \t]{1,20}(<<<|<)?[ \t]{0,20}"
                           r"(\"?\$\(|\"?`|<\()[ \t]{0,20}(?:" + _CAT_OF + r"|<[ \t]{0,20}(" + _A_FILE_WORD + r"))[ \t]{0,20}(?:\)|`)")
_EVAL_STANDS = re.compile(r"(?:^|[;&|({`!:\n]|(?<![\w.-])(?:then|do|else|command|builtin))[ \t]*\Z")          # `eval` as the shell's own word, not `oc eval`
_READS_OUT_ITS_FILES = frozenset(("cat", "head", "tail", "tac", "nl", "more", "less", "sort", "uniq", "cut", "fold", "rev"))          # every argument that is no option is a file they print
_READS_OUT_AFTER_A_SCRIPT = frozenset(("sed", "awk", "gawk", "grep", "egrep", "fgrep", "rg", "ag"))          # the first argument is the script or the pattern
_PERL_PRINTS_WHAT_IT_READS = re.compile(r"-[0a-z]{0,6}[pn][a-z]{0,3}[eE]$")
_PASSES_THE_TEXT_ON = frozenset(("tr", "tee", "base64", "envsubst", "dos2unix", "iconv", "xxd", "sponge"))          # with the readers above: what they pipe on is still the file
_SCRIPT_FLAGS = frozenset(("-e", "-f", "--expression", "--file", "--regexp"))          # the word after one of these is the script, not a file
_CAT_HELD = r"\$\([ \t]{0,20}(?:" + _CAT_OF + r"|<[ \t]{0,20}(" + _A_FILE_WORD + r"))[ \t]{0,20}\)"
# the file's text held in a name first: `s=$(cat x); eval "$s"`, `... echo "$s" | sh`
_HELD_IN_A_NAME = re.compile(r"(?<![\w$-])([A-Za-z_]\w{0,40})=\"?" + _CAT_HELD + r"\"?")
_HELD_RUN_AS = re.compile(r"(?<![\w.$-])(?:eval|source|\.|(?:ba|z|da|k)?sh[ \t]{1,20}-c|(?:ba|z|da|k)?sh[ \t]{1,20}<<<)[ \t]{0,20}\"?\$\{?(\w{1,41})(?!\w)")
_HELD_SAID = re.compile(r"(?<![\w.$-])(?:echo|printf)(?![\w.-])(?=([^;&|\n]{0,163})\|[ \t]{0,20}(?:ba|z|da|k)?sh(?![\w.-]))")          # what is said and piped to a shell
_VARIABLE = re.compile(r"\$\{?(\w{1,41})(?!\w)")
_GIVEN_A_VALUE = re.compile(r"(?<![\w$-])(\w{1,41})=")
_CAT_IN_ECHO = re.compile(_CAT_HELD + r"|`[ \t]{0,20}" + _CAT_OF + r"[ \t]{0,20}`")
# the whole command is the text of a file: `$(cat x)` where a command stands, or a line that is one pair of backquotes around it
_BARE_CAT = re.compile(r"(?:^|[;&|]|(?<![\w.-])(?:then|do|else))[ \t]{0,20}(?=\$)" + _CAT_HELD + r"|\A[ \t]{0,20}`[ \t]{0,20}" + _CAT_OF + r"[ \t]{0,20}`[ \t]{0,20}\Z")
_XARGS_VALUE_FLAGS = frozenset(("-I", "-J", "-n", "-P", "-L", "-d", "-E", "-s", "-a"))
_ONLY_CHECKS = re.compile(r"-[abefhiklmprtuvx]{0,12}n[abefhiklmprtuvx]{0,12}\Z")          # `bash -n` reads and runs nothing
_MOST_FED = 20          # files of one line that are written out as run because their text is handed to a program


def _stands_in_the_open(line, at):
    """Whether the place `at` of a command line is outside quotes and before any comment of its own line."""
    quote, i = None, line.rfind("\n", 0, at) + 1
    while i < at:
        ch = line[i]
        if ch == "\\" and quote != "'":
            i += 1
        elif quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (not i or line[i - 1] in " \t"):
            return False
        i += 1
    return quote is None


def _read_out(program, args, inputs):
    """The files whose text a command of a pipeline prints."""
    plain, given, skip = [], False, False
    for word in args:
        if skip:
            skip = False
        elif word in _SCRIPT_FLAGS or word in ("-v", "-F") and program.endswith("awk"):
            given, skip = given or word in _SCRIPT_FLAGS, True
        elif word.startswith(("-", "+")):
            given = given or word.startswith(("-e", "-f", "--expression", "--file", "--regexp"))
        else:
            plain.append(word)
    if program in _READS_OUT_ITS_FILES:
        return [word for word in plain if not word.isdigit()] + inputs          # `head -n 50 x`: the number is no file
    if program in _READS_OUT_AFTER_A_SCRIPT or program == "perl" and any(_PERL_PRINTS_WHAT_IT_READS.match(word) for word in args):
        return plain[0 if given else 1:] + inputs
    return inputs if program in _PASSES_THE_TEXT_ON else []


def _runs_the_text(program, flags, put, opener):
    """Whether what `opener` holds is run as text: `eval "$(..)"`, `bash -c "$(..)"`, `bash <<< "$(..)"`, `bash <(..)`. `bash "$(..)"` runs a file
    that the text names, not the text."""
    if program == "eval":
        return opener != "<("
    if opener == "<(":
        return True
    if program in ("source", "."):
        return False
    if put == "<<<":
        return True
    return any(_takes_code(program, flag) or re.match(r"(?:ba|z|da|k)?sh\Z", program) and re.match(r"-[A-Za-z]*c\Z", flag) for flag in flags.split())


def _takes_the_pipe(program, args):
    """Whether a shell or an interpreter written this way runs what is piped to it: it is given no script and no program of its own."""
    for word in args:
        if program in _READS_STDIN and _ONLY_CHECKS.match(word):
            return False
        if program in _READS_STDIN and _FROM_STDIN.match(word):
            return True                                    # `sh -s -- a b`: the words are the piped script's own
        if word in _THE_INPUT_ITSELF:
            continue
        if not word.startswith(("-", "+")) or word == "-m" and _family(program) == "python" or _takes_code(program, word):
            return False
    return True


def _named_after_cat(m):
    """The files named in a match of one of the `cat` expressions."""
    return [word for word in re.findall(_A_FILE_WORD, next(g for g in m.groups() if g)) if not word.startswith("-")]


def _fed_written_out(line):
    """The commands that run a file of the folder whose text another command reads out for a shell or an interpreter, written as that program run on
    the file: `cat x | bash`, `bash <(cat x)`, `eval "$(cat x)"`."""
    out, files, names = [], [], []          # `names`: words a command prints that `xargs` may hand on as file names
    for part, _opened, _closed, ends in _split_line(line) if "|" in line else ():
        bare, inputs = _redirects_taken_out(part)
        try:
            words = shlex.split(bare, comments=True, posix=True)
            inputs = [w for text in inputs for w in shlex.split(text, posix=True)[:1]]
        except ValueError:
            words, inputs = bare.split(), []
        words = _past_runners(words)[0]
        program = posixpath.basename(words[0]) if words else ""
        if files and _PROGRAM_FROM_INPUT.fullmatch(program) and _takes_the_pipe(program, words[1:]):
            out += [program + " " + shlex.quote(name) for name in files]
        if program == "xargs" and names:
            given = words[1:]
            while given and given[0].startswith("-"):
                given = given[2 if given[0] in _XARGS_VALUE_FLAGS else 1:]
            runner = posixpath.basename(given[0]) if given else ""
            if _PROGRAM_FROM_INPUT.fullmatch(runner) and _takes_the_pipe(runner, [word for word in given[1:] if word != "{}"]):
                out += [runner + " " + shlex.quote(name) for name in names]
            elif runner in _READS_OUT_ITS_FILES:
                files, names = names, []
                continue
        held = []
        if program in ("echo", "printf", "ls"):
            names = [word for word in words[1:] if not word.startswith("-") and "%" not in word][:_MOST_FED] if ends == "|" else []
            held = [name for m in _CAT_IN_ECHO.finditer(part) if not part[:m.start()].count("'") % 2 for name in _named_after_cat(m)]
        elif ends != "|":
            names = []
        passed = program in _PASSES_THE_TEXT_ON or program in _READS_OUT_ITS_FILES or program in _READS_OUT_AFTER_A_SCRIPT or program == "perl"
        files = ((files if passed else []) + held + _read_out(program, words[1:], inputs))[:_MOST_FED] if ends == "|" else []
        if len(out) >= _MOST_FED:
            break
    for m in itertools.islice(_HELD_AND_RUN.finditer(line), _MOST_FED):
        if m.group(1) == "eval" and not _EVAL_STANDS.search(line[max(0, m.start() - 40):m.start()]):
            continue
        if _runs_the_text(m.group(1), m.group(2), m.group(3), m.group(4).lstrip('"')) and _stands_in_the_open(line, m.start()):
            program = "." if m.group(1) in ("eval", "source") else m.group(1)
            out += [program + " " + word for word in re.findall(_A_FILE_WORD, m.group(5) or m.group(6)) if not word.startswith("-")]
    for m in itertools.islice(_HELD_IN_A_NAME.finditer(line), _MOST_FED):
        name, rest = m.group(1), line[m.end():]
        use = _where_held_is_run(name, rest)
        if (use is not None and _stands_in_the_open(line, m.start()) and _stands_in_the_open(line, m.end() + use)
                and not any(given.group(1) == name for given in _GIVEN_A_VALUE.finditer(rest[:use]))):
            out += [". " + word for word in re.findall(_A_FILE_WORD, m.group(2) or m.group(3)) if not word.startswith("-")]
    return out[:_MOST_FED]


def _where_held_is_run(name, rest):
    """Where the text held under `name` is first handed to a shell in `rest`, or None. The patterns are fixed ones: the name is compared here."""
    run = next((m.start() for m in _HELD_RUN_AS.finditer(rest) if m.group(1) == name), None)
    said = next((m.start() for m in _HELD_SAID.finditer(rest)
                 if any(v.group(1) == name and v.start() <= 80 and len(m.group(1)) - v.end() <= 40 for v in _VARIABLE.finditer(m.group(1)))), None)
    return min((at for at in (run, said) if at is not None), default=None)


def _bare_runs(line):
    """`$(cat x)` standing where a command does: the file's text is what runs. Asked of a line itself, not of a string it quotes."""
    return [". " + name for m in itertools.islice(_BARE_CAT.finditer(line), _MOST_FED) if _stands_in_the_open(line, m.start()) for name in _named_after_cat(m)][:_MOST_FED]


_REDIRECT = re.compile(r"(?<![\w.-])\d{0,3}(?:<|>>?)(?:&[ \t]{0,4}[\w-]{1,20}|\|?[ \t]{0,4}[^\s;&|<>]{1,200})|&>>?[ \t]{0,4}[^\s;&|<>]{1,200}")          # one that stands before the input changes nothing of who reads it


# `eval bash x.sh`, `eval . x.sh`: the words after `eval` are a command of their own (a quoted one, or a variable, is read and named where `eval` is)
_EVAL_RUNS = re.compile(r"(?<![\w.$-])eval[ \t]{1,20}((?:(?:" + _READS_A_PROGRAM + r"|source|\.)[ \t]|[\w.\-]{0,80}/)[^;&|\n]{0,600})")


_PIPED_ON = re.compile(r"\|&?[ \t]{0,20}(?:(?:sudo|env)[ \t]{1,20}|/(?:usr/)?bin/){0,3}(?:" + _READS_A_PROGRAM + r"|xargs)(?![\w.-])")


_LOOKED_BACK, _MOST_PLACEHOLDERS = 400, 200          # a line past these keeps its words: it is read as before, and in bounded time


def _without_placeholders(line):
    """The line with each place to fill in (`<version>`) taken out, unless the line could run what is read there."""
    if "<" not in line or _PIPED_ON.search(line):
        return line
    return _PLACEHOLDER.sub(lambda m: m.group(0) if _reads_its_input(line[max(0, m.start() - _LOOKED_BACK):m.start()]) else " ", line, count=_MOST_PLACEHOLDERS)


def _reads_its_input(before):
    """Whether what stands before `<name>` could run what it reads there, with the redirects written before it left out."""
    return bool(_TAKES_INPUT.search(before) or _TAKES_INPUT.search(_REDIRECT.sub(" ", before)))


# What a `find` hands to a program, read from a closed list of plain shapes: any other word in the expression and the find is read as before,
# from the top of its start folder alone. `cwd` is the place the find stands in
Find = collections.namedtuple("Find", "start name nocase pruned depth language cwd")


def _found_language(word):
    """One question for what files are handed to: the language they are run in, or None where the program only reads them as data."""
    base = posixpath.basename(word)
    return "sh" if base in ("source", ".") else _run_language(base)


_PLAIN_SET = re.compile(r"\[([!^]?)((?:[A-Za-z0-9](?:-[A-Za-z0-9])?|[_.,+=@%~ ])+)\]")


def _as_find_reads(pattern):
    """A name or path pattern of `find`, or of a shell, in the words `fnmatch` reads the same way, or None where the two may differ: `[^a]` leaves `a` out
    there, a backslash takes the next sign as it is, and a set with a class (`[[:alpha:]]`) or an odd range is not read."""
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            taken = pattern[i + 1:i + 2]
            if not taken or taken in "[]!^\\":
                return None
            out.append("[" + taken + "]" if taken in "*?" else taken)
            i += 2
        elif c == "[":
            got = _PLAIN_SET.match(pattern, i)
            if not got or any(low > high for low, high in re.findall(r"(\w)-(\w)", got.group(2))):
                return None
            out.append("[" + ("!" if got.group(1) else "") + got.group(2) + "]")
            i = got.end()
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _find_read(tokens):
    """((start, name, any case, what is pruned, depth), the words after the tests) of a `find` of a plain shape, or None."""
    if len(tokens) < 4 or posixpath.basename(tokens[0]) != "find":
        return None
    start = tokens[1]
    if start.startswith(("-", "/", "~", "(", "!")) or _has_variable(start) or _PATTERN.search(start):
        return None
    at, name, nocase, pruned, depth, said = 2, None, False, [], None, False
    while True:                                                    # `-name x -prune -o` groups at the head leave folders out
        group = at + 2 if tokens[at:at + 2] == ["-type", "d"] else at
        if not (len(tokens) >= group + 4 and tokens[group] in ("-name", "-path") and tokens[group + 2] == "-prune" and tokens[group + 3] in ("-o", "-or")):
            break
        pruned.append((("" if group == at else "below ") + tokens[group], tokens[group + 1]))          # `-type d`: a file of that name is still found
        at = group + 4
    heads = len(pruned)
    while at < len(tokens):
        word, value = tokens[at], tokens[at + 1] if at + 1 < len(tokens) else None
        if word in ("-print", "-print0"):
            at, said = at + 1, True
            continue
        if said:                                                   # a test after the print does not hold for what was printed
            break
        if word in ("-not", "!") and value in ("-path", "-name") and at + 2 < len(tokens):          # a file left out by its own name or path
            pruned.append(("! " + value, tokens[at + 2]))
            at += 3
            continue
        if word == "-type" and value == "f":
            pass
        elif word in ("-name", "-iname") and name is None and value is not None:
            name, nocase = value, word == "-iname"
        elif word in ("-maxdepth", "-mindepth") and value is not None and value.isdigit():
            depth = int(value) if word == "-maxdepth" else depth
        else:
            break
        at += 2
    if name is None:                                               # every file below its start; the whole project is not taken for one
        if posixpath.normpath(start) == ".":
            return None
        name = "*"
    if not said and tokens[at:at + 1] not in (["-exec"], ["-execdir"]):          # with no print of its own, a find lists what it prunes as well
        pruned = [(test if test.startswith("below ") else "lists " + test, pattern) for test, pattern in pruned[:heads]] + pruned[heads:]
    name, pruned = _as_find_reads(name), [(test, _as_find_reads(pattern)) for test, pattern in pruned]
    if name is None or any(pattern is None for _test, pattern in pruned):
        return None
    return (start, name, nocase, tuple(pruned), depth), tokens[at:]


_HANDED_TO = re.compile(r"(?:bash|sh|zsh|dash|ksh|python3?(?:\.\d{1,2})?|node|ruby|perl|bun|tsx|ts-node)\Z")
_CHECKS_SYNTAX = {"node": ("--check", "-c"), "perl": ("-c",), "ruby": ("-c",), **dict.fromkeys(("sh", "bash", "zsh", "dash", "ksh"), ("-n",))}
_XARGS_TAKES_A_WORD = ("-n", "-P", "-L", "-s", "-I", "-E", "-d", "-a", "--max-args", "--max-procs", "--max-lines", "--delimiter", "--arg-file")
_UNTOLD_FIND = "find (the files it finds are handed to a shell or an interpreter in a form this grade does not follow)"
def _takes_as_program(words):
    """True where `words` is a shell or an interpreter that runs the files handed after it: `bash -x {}` does, `python3 tools/lint.py {}` hands
    them to a script as data and `bash -n {}` only checks them. A value between the check and the file (`bash -n $OPT {}`) may switch the check off."""
    while words and words[0] in ("sudo", "env", "nohup", "time"):
        words = words[1:]
    if words[:1] == ["{}"]:
        return True
    if not words or not _HANDED_TO.match(posixpath.basename(words[0])):
        return False
    at = 1
    while at < len(words) and words[at].startswith(("-", "+")):
        at += 1
    options = words[1:at]
    checks = bool(set(options) & set(_CHECKS_SYNTAX.get(posixpath.basename(words[0]), ())))
    told = at
    while checks and at < len(words) and words[at].startswith("$"):
        at += 1
    if words[at:at + 1] not in ([], ["{}"], ["%"]):
        return False
    return "+n" in options or at > told or not checks


def _hands_on(words):
    """Whether an action among the words of a find hands what it found to a shell or an interpreter as the program."""
    actions = [list(itertools.takewhile(lambda w: w not in (";", "+"), words[at + 1:]))
               for at, word in enumerate(words) if word in ("-exec", "-execdir", "-ok", "-okdir")]
    return any(_takes_as_program(action) or "{}" in " ".join(action) and _handed_language(action) is not None for action in actions)


def _untold_hand_off(words, after_a_find, read):
    """True where this command of a line is a find, or is fed by one, that hands the files to a shell or an interpreter as the program and the walk
    does not read the form. `read` is the find the walk took from this command, or None."""
    if read is not None or not words:
        return False
    program = posixpath.basename(words[0])
    if program == "find":
        return _hands_on(words)
    if not after_a_find:
        return False
    if program == "xargs":
        at = 1
        while at < len(words) and words[at].startswith("-"):
            at += 2 if words[at] in _XARGS_TAKES_A_WORD else 1
        return _takes_as_program(words[at:]) or _handed_language(words[at:]) is not None
    if program == "sudo":
        words = words[1:]
    return bool(words) and posixpath.basename(words[0]) in ("sh", "bash", "zsh", "dash", "ksh") and all(re.fullmatch(r"-[sexu]{1,4}", w) for w in words[1:])


_MOVES = re.compile(r"(?<![\w.\-/])(?:cd|pushd)[ \t]")


_NAME_USED = r"""["']?\$(?:\{(\w{1,60})(?:\[[^\]\n]{1,20}\])?\}|(\w{1,60}))["']?"""          # $f, "${files[@]}"
_GIVES_NAMES = re.compile(
    r"""(?<![\w.\-$])for[ \t]+(?P<loop>\w{1,60})[ \t]+in[ \t]+(?P<over>[^;\n]{0,40})|"""
    r"""(?<![\w.\-$/])(?P<kept>\w{1,60})=[ \t]*\(?[ \t]*(?=["']?(?:\$\(|`)[ \t]*(?:find|ls|echo)[ \t])|"""
    r"""(?<![\w.\-$/])(?P<stars>\w{1,60})=(?P<of>\([^()$`\n]{1,300}\)|"[^"$`\n]{1,300}"|'[^'\n]{1,300}')|"""
    r"""(?<![\w.\-$/])(?:mapfile|readarray)[ \t]+(?:-\w[ \t]+(?:''[ \t]+)?){0,3}(?P<filled>\w{1,60})[ \t]*<[ \t]*<\((?=[ \t]*(?:find|ls)[ \t])|"""
    r"""(?<![\w.\-$/])read[ \t]+(?:-r[ \t]+)?(?P<one>\w{1,60})[ \t]*<[ \t]*(?=(?:<\(|<<[ \t]*["']?(?:\$\(|`))[ \t]*(?:find|ls)[ \t])|"""
    r"""(?<![\w.\-$/])while[ \t]+(?:IFS=[^ \t;]{0,8}[ \t]+)?read[ \t]+(?:-\w{1,4}[ \t]+(?:(?:''|\$'\\0')[ \t]+)?){0,3}(?P<read>\w{1,60})|"""
    r"""(?<![\w.\-$/])done[ \t]*<[ \t]*(?P<end><\([ \t]*find[ \t]|<<[ \t]*["']?\$)""")
_RUNS_A_LIST = re.compile(r"""((?:""" + _RUNNER_WORD + r"""|source|\.)[ \t]+)["']?(?:\$\(|`)[ \t]*(?=find[ \t])""")
_LIST_TO_XARGS = re.compile(r"""(?:echo|printf[ \t]+["']?%s(?:\\n)?["']?)[ \t]+""" + _NAME_USED + r"""[ \t]*\|[ \t]*(xargs[ \t][^;|&\n]{1,200})""")
_KEEPS_THE_LIST = frozenset(("sort", "uniq", "head", "tail", "tac", "shuf"))
_MOVED = "moved"               # the line changes folder before its find: where that find starts is not told


_LISTS = re.compile(r"(?:find|ls|echo)(?=[ \t])")


def _find_in(text, at):
    """The text of the find or the listing that starts at or after `at`, up to the bracket or the mark that closes the substitution it stands in."""
    first = _LISTS.search(text, at)
    if not first:
        return ""
    at = first.start()
    depth, i, end = 0, at, min(len(text), at + MAX_FIND_CHARS)
    quote = ""
    while i < end:
        c = text[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            if not depth:
                break
            depth -= 1
        elif c in "`\n;":
            break
        i += 1
    return text[at:i]


def _a_command_starts(line, at):
    """Whether the bracket at `at` opens a group or a substitution (`("$f")`), not an array (`a+=("$f")`) or words in a text."""
    before = line[max(0, at - 40):at].rstrip(" \t")
    return line[at] != "(" or not before or before[-1] in ";&|\n" or line[at - 1] == "$" or before.endswith((" do", " then"))


_STARRED_WORD = re.compile(r"[\w.*?\[\]!^@+,=:%{\-][\w.*?\[\]!^@+,=:%/{}\-]*")


def _starred_finds(words):
    """[(start, name, nocase, pruned, depth)] for patterns a shell writes out: the last part is the name, the parts from the first star on are
    folders walked through, hidden ones apart unless the pattern writes their dot. A word with no star gives no walk; None where one is not read."""
    finds = []
    for word in words[:MAX_FIND_LOOPS]:
        parts = word.split("/")
        star = next((i for i, part in enumerate(parts) if _PATTERN.search(part)), None)
        if star is None or word.startswith("-") or not _STARRED_WORD.fullmatch(word):
            continue
        name = _as_find_reads("*" if parts[-1] == "**" else parts[-1])
        if name is None or "{" in word or ".." in parts[star:]:
            return None
        hidden = any(part.startswith((".", "[")) for part in parts[star:])
        finds.append(("/".join(parts[:star]) or ".", name, False, () if hidden else (("-name", ".*"),), None if "**" in parts else len(parts) - star))
    return finds


def _listed_by(text):
    """[(start, name, nocase, pruned, depth)] of a find or a listing whose list is taken whole or in part (`| sort`, `| head -1`), or None where
    it is not read."""
    parts = text.split("|")
    if any(posixpath.basename((part.split() or [""])[0]) not in _KEEPS_THE_LIST for part in parts[1:]):
        return None
    try:
        words = shlex.split(parts[0], posix=True)
    except ValueError:
        return None
    if words[:1] != ["find"]:
        return _starred_finds(words[1:] if words[:1] in (["ls"], ["echo"]) else words)
    got = _find_read(words)
    return [got[0]] if got and all(word[:2] in ("2>", "1>") for word in got[1]) else None


class _HeldNames:
    """Which variables hold the names a find lists, over the lines of one script or on one command line, and which program runs them."""

    def __init__(self):
        self.held = {}             # variable -> (the text of the find, the listing or the patterns, the place it runs in)
        self.over = set()          # variables past the limit: one of them that is run is said
        self.waiting = {}          # variable a `while read` fills from a list named after its `done` -> the programs that ran it
        self.last_read = None
        self.moves = None          # where the line in hand first changes folder

    def _list(self, line, at, cwd):
        """The find at `at` with the place it runs in, or None where it only counts what it finds."""
        text = _find_in(line, at)
        if re.search(r"\|[ \t]*(?:wc|grep[ \t]+-\w{0,6}c)(?![\w.\-])", text):
            return None
        return text, _MOVED if self.moves is not None and self.moves < at else cwd

    def _hold(self, name, kept):
        self.held.pop(name, None)
        self.over.discard(name)
        if kept and len(self.held) >= MAX_FIND_LOOPS:
            self.over.add(name)
        elif kept:
            self.held[name] = kept

    def read(self, line, cwd):
        """([a Find for each program that is handed the names], whether a list is handed on that cannot be read)."""
        gives = "find" in line or "while" in line or "ls " in line or "=" in line and "*" in line
        if line.lstrip().startswith("#") or not gives and not ((self.held or self.over or self.waiting) and "$" in line):
            return [], False
        events = [(m.start(), 0, m) for m in _GIVES_NAMES.finditer(line)]
        events += [(m.start(1) + 1, 1, m) for m in _RUNS_THE_VARIABLE.finditer(line)] + [(m.start(), 2, m) for m in _RUNS_A_LIST.finditer(line)]
        events += [(m.start(), 3, m) for m in _LIST_TO_XARGS.finditer(line)]
        finds, untold = [], False
        moves = _MOVES.search(line) if events else None
        self.moves = moves.start() if moves else None
        for _at, kind, m in sorted(events, key=lambda event: event[:2]):
            handed = []                                    # (what the program is, the list)
            if kind == 0:
                handed = self._given(line, m, cwd)
            elif kind == 1:
                name = m.group(4) or m.group(5)
                if not m.group(2) and not _a_command_starts(line, m.start(1)):
                    continue
                untold = untold or name in self.over
                if name in self.held:
                    handed = [(m.group(2) or "", self.held[name])]
                elif name in self.waiting:
                    self.waiting[name].append(m.group(2) or "")
            elif kind == 2:
                handed = [(m.group(1), self._list(line, m.end(), cwd))]
            elif (m.group(1) or m.group(2)) in self.held:
                try:
                    language = _xargs_language(shlex.split(m.group(3), posix=True))
                except ValueError:
                    language = None
                handed = [(language, self.held[m.group(1) or m.group(2)])] if language else []
            for runner, kept in handed:
                got = _listed_by(kept[0]) if kept and kept[1] != _MOVED else None
                if got is None:
                    untold = untold or kept is not None
                    continue
                language = _found_language(runner.split()[0]) or (runner if runner in ("direct", "sh") else "sh") if runner.strip() else "direct"
                finds += [Find(*one, language, kept[1]) for one in got]
        return finds, untold

    def _given(self, line, m, cwd):
        """What one place that gives a variable its names adds: the programs that ran it before its list was named."""
        name = m.group("loop")
        if name:
            over = m.group("over")
            used = re.match(_NAME_USED, over)
            if re.match(r"""["']?(?:\$\(|`)[ \t]*find[ \t]""", over):
                self._hold(name, self._list(line, m.start("over"), cwd))
            elif used and (used.group(1) or used.group(2)) in self.held:
                self.held[name] = self.held[used.group(1) or used.group(2)]
            else:
                self.held.pop(name, None)                  # the loop gives the name something else
            return []
        name = m.group("stars")
        if name:
            of = m.group("of")
            words = of[1:-1]
            whole = _PATTERN.search(words) and (of[0] == "(" or all("/" in word or "*" in word for word in words.split()))
            self._hold(name, (words, _MOVED if self.moves is not None and self.moves < m.start() else cwd) if whole else None)
            return []
        name = m.group("kept") or m.group("filled") or m.group("one")
        if name:
            self._hold(name, self._list(line, m.end(), cwd))
            return []
        name = m.group("read")
        if name:
            before = line[max(0, m.start() - MAX_FIND_CHARS):m.start()].rstrip()
            last = before[max(before.rfind(";"), before.rfind("\n")) + 1:]          # the command that ends at the pipe
            fed = re.search(r"(?<![\w.\-$/])find[ \t]", last) if last.endswith("|") else None
            used = re.search(r"(?:echo|printf)[ \t][^;|\n]{0,40}?" + _NAME_USED + r"[ \t]*\|\Z", before)
            self.held.pop(name, None)
            if fed:
                self._hold(name, self._list(last[fed.start():-1], 0, _MOVED if self.moves is not None and self.moves < m.start() else cwd))
            elif used and (used.group(1) or used.group(2)) in self.held:
                self.held[name] = self.held[used.group(1) or used.group(2)]
            else:
                self.waiting[name], self.last_read = [], name
            return []
        ran = self.waiting.pop(self.last_read, [])
        if m.group("end").startswith("<("):
            return [(runner, self._list(line, m.start("end"), cwd)) for runner in ran]
        used = re.match(_NAME_USED, line[m.end() - 1:].lstrip("\"'")) if ran else None
        held = self.held.get(used.group(1) or used.group(2)) if used else None
        return [(runner, held) for runner in ran] if held else []


_LISTS_HIDDEN = re.compile(r"(?<![\w.\-/])ls[ \t]+(?:-\w{1,12}[ \t]+){0,4}-(?:\w{0,12}[aA]|-a)")


def _finds_of_loops(line, cwd):
    """([a Find for each program that is handed the names a find or a listing gives], whether such a list is handed on that cannot be read)."""
    if line.lstrip().startswith("#"):
        return [], False
    listed = _listed_and_run(line)
    moves = bool(listed) and _MOVES.search(line) is not None
    # a listing leaves the hidden names out, and gives the names of one folder
    pruned = () if _LISTS_HIDDEN.search(line) else (("-name", ".*"),)
    finds = [Find(folder, name, False, pruned, 1, _found_language(runner.split()[0]) or "sh" if runner else "direct", cwd)
             for runner, folder, name in listed if not moves]
    more, untold = _HeldNames().read(line, cwd)
    return finds + [find for find in more if find not in finds], untold or moves


def _placed_finds(named, finds):
    """The finds, with each that starts after a folder change the grade cannot place named. It is walked as well (`_find_folders`)."""
    for find in finds:
        what = f"{find.start}/{find.name} (after a folder change the grade cannot place)"[:MAX_NAME_CHARS]
        if find.cwd == _UNPLACED and what not in named.not_followed:
            named.not_followed.append(what)
    return finds


def _star(starred, name, runs):
    starred[name] = starred.get(name, False) or runs


def _two_star_finds(runs, starred):
    """A pattern that ends in two stars and is handed to a program to run means the files of every folder below the one it names, the hidden ones
    apart as a shell leaves them: the same walk a find is read with. A pattern a program only reads stays one folder."""
    for name, language in runs.items():
        base, _sign, last = str(name).rpartition("/")
        if last != "**" or not base or _PATTERN.search(base) or language in (None, "direct"):          # a pattern that stands alone is only named
            continue
        cwd = getattr(name, "cwd", None)
        if cwd != _UNPLACED and starred.get(str(name), True):
            yield Find(base, "*", False, (("-name", ".*"),), None, language, cwd)


_STARTS_A_SHELL = ("sudo", "env", "nohup", "time", "nice", "exec")
_ITS_WORD = re.compile(r"""(?:\A|[;&|\n]|\bdo\b|\bthen\b)[ \t]*(?:(""" + _RUNNER_WORD + r"""|source|\.)[ \t]+)?["']?(?:\$[@*0-9]|\$\{[@*0-9]\}|\{\})["']?(?![\w/.\-])""")
_OVER_ITS_WORDS = re.compile(r"""\bfor[ \t]+(\w{1,60})(?:[ \t]+in[ \t]+["']?\$[@*]["']?)?[ \t]*[;\n]""")


def _handed_language(words):
    """The language a program and its words run the file handed at their end in ("direct": the file is the command), or None. `sh -c 'bash "$1"' _ {}`
    runs what its text runs of the word it is handed."""
    while words and (posixpath.basename(words[0]) in _STARTS_A_SHELL or _ASSIGN.match(words[0])):
        words = words[1:]
    if words[:1] == ["{}"]:
        return "direct"
    if not words:
        return None
    if posixpath.basename(words[0]) in ("sh", "bash", "zsh", "dash", "ksh") and len(words) > 2 and re.fullmatch(r"-[a-z]{0,4}c", words[1]):
        text = words[2]
        got = _ITS_WORD.search(text)
        for loop in _OVER_ITS_WORDS.finditer(text) if not got else ():
            got = got or next((m for m in _RUNS_THE_VARIABLE.finditer(text) if (m.group(4) or m.group(5)) == loop.group(1)), None)
        if not got:
            return None
        runner = (got.group(1) if got.re is _ITS_WORD else got.group(2)) or ""
        return _found_language(runner.split()[0]) if runner.strip() else "direct"
    if words[1:] in ([], ["{}"]):
        return _found_language(words[0])
    return None


def _find_runs(tokens):
    """The language a `find … -exec <program> {}` runs what it finds in, with the rest of the find, or None."""
    got = _find_read(tokens)
    if not got or got[1][:1] not in (["-exec"], ["-execdir"]):
        return None
    action = list(itertools.takewhile(lambda word: word not in (";", "+"), got[1][1:]))
    language = _handed_language(action) if "{}" in " ".join(action) else None
    if language and _hands_on(got[1][1 + len(action):]):          # a second action runs files too, by tests of its own: not read
        return None
    return got[0] + (language,) if language else None


def _xargs_language(tokens):
    """The language of the program a plain `xargs [options] <program>` runs what it is handed in, or None."""
    if not tokens or posixpath.basename(tokens[0]) != "xargs":
        return None
    at = 1
    while at < len(tokens):
        word = tokens[at]
        if word in ("-0", "-r", "-t", "--null", "--no-run-if-empty") or re.match(r"-(?:[nPLs]\d+\Z|I.)", word):
            at += 1
        elif word in ("-n", "-P", "-L", "-s") and tokens[at + 1:at + 2] and tokens[at + 1].isdigit() or word == "-I" and tokens[at + 1:at + 2]:
            at += 2
        else:
            break
    return _handed_language(tokens[at:])                               # a runner with an option of its own, `sh -n`, may run nothing


# one redirect operator of a shell, the longest first
_REDIRECT_SIGN = re.compile(r"<<<|<<-?|<>|<&|<|>>|>&|>\||>|&>>|&>")
_PROGRAM_FROM_INPUT = re.compile(_READS_A_PROGRAM)
_THE_INPUT_ITSELF = frozenset(("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"))


def _word_end(text, i):
    """Where the word of the shell that starts at `i` ends: a space or an operator ends it, unless quoted."""
    quote = None
    while i < len(text):
        ch = text[i]
        if ch == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch in " \t\n<>&|;()":
            break
        i += 1
    return min(i, len(text))


_ASSIGNED_HELD = re.compile(r"(?<![^\s;&|(])([A-Za-z_][A-Za-z0-9_]{0,60}\+?=)(?:\$\(\(?[^()\n]{0,200}\)?\)|`[^`\n]{0,200}`)[ \t]")          # `A=$(echo x) cmd`: one word
_MORE_TO_READ = re.compile(r"(?<![\w.$-])coproc(?![\w.-])|\{[^{}\s]{1,200},[^{}\s]{0,200}\}")


def _redirects_taken_out(part):
    """One command without its redirects, cut where a shell cuts them (glued to a word or not), and the files that are put on its input with `<`."""
    out, inputs, quote, sub, i = [], [], None, 0, 0
    while i < len(part):
        ch = part[i]
        if ch == "\\" and quote != "'":
            out.append(part[i:i + 2])
            i += 2
            continue
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif part.startswith(("$(", "<(", ">("), i):          # what stands inside is a command of its own
            sub += 1
            out.append(part[i:i + 2])
            i += 2
            continue
        elif sub:
            sub += (1 if ch == "(" else -1 if ch == ")" else 0)
        elif ch in "<>&":
            sign = _REDIRECT_SIGN.match(part, i)
            if sign:
                at = sign.end()
                while at < len(part) and part[at] in " \t":
                    at += 1
                if part.startswith(("<(", ">("), at):
                    i = at
                    continue
                end = _word_end(part, at)
                if out and out[-1] == "}":                 # `{fd}>x`: the sign takes a name of its own
                    k = len(out) - 2
                    while k >= 0 and len(out[k]) == 1 and (out[k].isalnum() or out[k] == "_"):
                        k -= 1
                    if k >= 0 and out[k] == "{" and (not k or out[k - 1] in (" ", "\t")):
                        del out[k:]
                while out and out[-1].isdigit():          # `0<x`, `2>x`: the number belongs to the sign when it stands as a word of its own
                    k = len(out)
                    while k and out[k - 1].isdigit():
                        k -= 1
                    if k and out[k - 1] not in (" ", "\t"):
                        break
                    del out[k:]
                if sign.group() == "<" and end > at:
                    inputs.append(part[at:end])
                out.append(" ")
                i = end
                continue
        out.append(ch)
        i += 1
    return "".join(out), inputs


def _tokens_that_run(part, tokens):
    """The words of one command as the program gets them: its redirects are none of them, and a file put on the input of a shell or an interpreter that
    is given no script of its own is the script it runs (`bash <x.sh` runs what `bash x.sh` runs). `tokens`: the words as read, past what stands in front."""
    bare, inputs = _redirects_taken_out(part) if "<" in part or ">" in part else (part, [])
    bare = _ASSIGNED_HELD.sub(r"\1x ", bare)
    if bare == part and not _MORE_TO_READ.search(part):
        return tokens
    try:
        run = shlex.split(bare, comments=True, posix=True)
        inputs = [w for text in inputs for w in shlex.split(text, posix=True)[:1]]
    except ValueError:
        return tokens
    while run and run[0] == "function" and len(run) > 2:
        run = run[2:]
    run = _past_runners(run, fed=True)[0]
    run = run[:1] + [w for word in run[1:] for w in (word[1:-1].split(",") if word[:1] == "{" and word[-1:] == "}" and "," in word else [word]) if w]
    if run and inputs and run[0] in ("source", ".") and run[1:2] and run[1] in _THE_INPUT_ITSELF:
        return [run[0], inputs[-1]]
    if run and inputs and _PROGRAM_FROM_INPUT.fullmatch(posixpath.basename(run[0])):
        base, own, k = posixpath.basename(run[0]), [], 1
        while k < len(run):
            word = run[k]
            if base in _READS_STDIN and _FROM_STDIN.match(word):
                return [run[0], inputs[-1]]                # `bash -s -- a b <x.sh`: the words are the script's own
            if word.startswith(("-", "+")) and word != "-":
                if base in _TAKES_SIGNS and _SIGNED_OPTION.match(word) and _names_an_o(base, word) and k + 1 < len(run) and _OPTION_NAME.match(run[k + 1]):
                    k += 1
                elif _takes_code(base, word) or word == "-m" and _family(base) == "python":
                    return run                             # the program is given in the command: the input is its data
            elif word not in _THE_INPUT_ITSELF:
                own.append(word)
            k += 1
        if not own:
            return run + [inputs[-1]] if run[-1] not in _THE_INPUT_ITSELF else run[:-1] + [inputs[-1]]
    return run


_POWERSHELL_PATH = re.compile(r"(?<![\w\\./-])((?:[\w-][\w.-]{0,80}\\){1,12}[\w.-]{1,120}\.ps1)(?![\w\\])")


def command_names(line, cwd=None, _depth=0):
    """Parse one command line (it may chain commands with && || ; |) and say what it names. `cwd` is the place the line starts in (None: the
    project folder); a `cd` on the line sets the place for the names after it and a round-bracket group puts it back at its end."""
    _LINES_READ[0] += 1 + len(line) // LINE_CHARS_MORE
    named = Named()
    groups = []
    found, named.untold = _finds_of_loops(line, cwd)
    named.finds = _placed_finds(named, found)
    found_flows = False                            # a `find` stands earlier in this pipeline
    if not _depth and ("$(" in line or "`" in line) and (bare := _bare_runs(line)):
        line = _chain([line] + bare, " ; ")
    line = _without_placeholders(_runs_written_out(_without_patterns(line)))
    chunks = _COMMAND_BREAK.split(line)
    feeding, fed_known = [c for c in chunks if _FEEDS_A_PROGRAM.search(c)], {}          # each piece of the line is asked once, however many commands it holds
    piped = None                                   # a `find` whose output the next command of the pipe takes
    for part, opened, closed, _ends in _split_line(line):
        written = part
        listed, piped = piped, None
        part, as_written = _without_written(part), part
        if ".\\" in part:                                  # `.\gradlew.bat` is a path of this folder written the way Windows writes it
            part = _DOT_BACKSLASH.sub(lambda m: "./" + re.sub(r"\\+", "/", m.group(1)), part)
            as_written = _DOT_BACKSLASH.sub(lambda m: "./" + re.sub(r"\\+", "/", m.group(1)), as_written)
        if ".ps1" in part and ("pwsh" in part or "powershell" in part):          # `-File scripts\x.ps1`: PowerShell reads `\` as `/`
            part = _POWERSHELL_PATH.sub(lambda m: m.group(1).replace("\\", "/"), part)
            as_written = _POWERSHELL_PATH.sub(lambda m: m.group(1).replace("\\", "/"), as_written)
        part = _QUOTED_STARS.sub('""', part)
        for _ in range(opened):
            groups.append(cwd)
        try:
            tokens = shlex.split(part, comments=True, posix=True)
        except ValueError:
            tokens = part.split()
        while tokens and tokens[0] == "function" and len(tokens) > 2:
            tokens = tokens[2:]                            # `function name { ...`: the body runs when the name is called, and a body is read where it stands
        if listed or found_flows or "find" in written:
            try:
                words_of_part = shlex.split(written, comments=True, posix=True)
            except ValueError:
                words_of_part = []
            words_of_part = _past_runners(words_of_part)[0]
            find = None
            if listed:
                language = _xargs_language(words_of_part)
                find = listed._replace(language=language) if language else None
            run = _find_runs(words_of_part)
            if run:
                find = Find(*run, cwd)
            elif _ends == "|":
                got = _find_read(words_of_part)
                if got and all(word[:2] in ("2>", "1>") for word in got[1]):
                    piped = Find(*got[0], None, cwd)
            named.untold = named.untold or _untold_hand_off(words_of_part, found_flows, find)
            found_flows = _ends == "|" and (found_flows or bool(words_of_part) and posixpath.basename(words_of_part[0]) == "find")
            if find and find.cwd == _UNPLACED:
                if find.name == "*":                       # with a name asked for, the pattern has this row already
                    named.not_followed.append(f"{find.start}/* (after a folder change the grade cannot place)")
            if find and find not in named.finds:
                named.finds.append(find)
        # a launcher in front (by its base name: `/usr/bin/env`), its options, its assignments (`env KEY=1 python3 x.py`) and a wrapper are not the command
        tokens, passed, odd = _past_runners(tokens, fed=True)
        for word in passed:
            _note_first(named, word, cwd)
        for runner in odd:
            note = f"{runner} {_ODD_OPTION}"
            if note not in named.not_followed:
                named.not_followed.append(note)
        if len(tokens) > 1 and posixpath.basename(tokens[0]) == "corepack":          # it runs the package manager named after it, a version or none
            _note_first(named, tokens[0], cwd)
            tokens = [_COREPACK_VERSION.sub("", tokens[1])] + tokens[2:]
        if tokens:
            run = _tokens_that_run(as_written, tokens)    # the same words as the program gets them; every other reading keeps `tokens`
            lead = part.strip()
            while _LEAD_WORDS.match(lead):
                lead = _LEAD_WORDS.sub("", lead, count=1)
            cd = _CD.match(lead.strip()) if tokens[0] in ("cd", "pushd") else None
            if cd:
                cwd = cwd if _ends == "&" else _next_folder(cwd, cd.group(1))          # `cd x &` changes a folder of its own
            elif tokens[0] == "popd":
                cwd = _UNPLACED
            else:
                before = len(named.files)
                finds_before = len(named.finds)
                runners = len(named.scripts), len(named.targets), len(named.py_modules)
                folders, plain, after = _folder_options(run or tokens)
                chosen, plain = _chosen_by_name(plain)
                _command_names_one(named, plain)
                if "**" in part:
                    checks = set(plain[1:]) & set(_CHECKS_SYNTAX.get(posixpath.basename(plain[0]), ())) if plain else set()
                    for token in plain[1:]:
                        if token.endswith("/**"):
                            _star(named.starred, token, not checks)
                first = (run or tokens)[0]
                if first not in named.files[before:]:
                    _note_first(named, first, cwd)
                run_cwd = cwd                              # where the runner's own file is: `make -C sub`, `npm --prefix web`
                for folder in folders:
                    run_cwd = _next_folder(run_cwd, shlex.quote(folder))
                words, cut = _command_words(tokens)
                if cut:
                    named.cut.append(f"{tokens[0]} (the words past the {MAX_WORDS_PER_LINE}th of a command are not looked up)"[:MAX_NAME_CHARS])
                pieces, cut_pieces = _text_pieces(part)
                if _stars_name_nothing(tokens):
                    words, pieces = [w for w in words if w.strip("*?")], [w for w in pieces if w.strip("*?")]
                named.words += [Placed(w, cwd) if cwd is not None and cwd != _UNPLACED else w for w in words if w not in named.words]
                named.words += [Placed(w, cwd) if cwd is not None and cwd != _UNPLACED else w for w in pieces if w not in named.words]
                here = set(words) | set(pieces)
                if written not in fed_known:
                    fed_known[written] = any(written in c for c in feeding) or not any(written in c for c in chunks) and bool(_FEEDS_A_PROGRAM.search(line))
                fed = fed_known[written]
                data = set() if fed else _data_words(tokens, here)
                stars = {word for word in here if word and not word.strip("*?")}          # a lone star in a line of words is no run of every file
                named.data |= data | stars
                named.held |= ((here - data) | set(named.files[before:])) - stars          # a file the program is handed to run is never data
                if cut_pieces:
                    named.cut.append(f"{tokens[0]} (the pieces past the {MAX_TEXT_PIECES}th of a command are not looked up)"[:MAX_NAME_CHARS])
                if chosen:
                    _in_chosen(named, runners[0], chosen)
                if folders and run_cwd == _UNPLACED:       # the folder that runs cannot be told: the run is listed, and no other file stands in for it
                    for what in [f"{tool} install" if script == _ON_INSTALL or tool == "pip" else _written(tool, script) for tool, script in named.scripts[runners[0]:] if not tool.endswith(_MAYBE)] + [f"make {target}".strip() for target in named.targets[runners[1]:] if not getattr(target, "beside", False)]:
                        named.not_followed.append(f"{what} (in a folder the grade cannot place)"[:MAX_NAME_CHARS])
                    if not after:
                        del named.scripts[runners[0]:], named.targets[runners[1]:]
                if run_cwd is not None and run_cwd != _UNPLACED:
                    also = (cwd,) if after else None
                    named.scripts[runners[0]:] = [(tool, script if isinstance(script, Placed) else Placed(script, run_cwd, also)) for tool, script in named.scripts[runners[0]:]]
                    named.targets[runners[1]:] = [item if isinstance(item, Placed) else Placed(item, run_cwd, also) for item in named.targets[runners[1]:]]
                    if folders and (len(named.targets) > runners[1] or posixpath.basename(tokens[0]) in ("make", "gmake")):      # `make -C sub -f x.mk` reads sub/x.mk
                        named.files[before:] = [item if isinstance(item, Placed) else Placed(item, run_cwd) for item in named.files[before:]]
                if cwd is not None and cwd != _UNPLACED:
                    named.py_modules[runners[2]:] = [item if isinstance(item, Placed) else Placed(item, cwd) for item in named.py_modules[runners[2]:]]
                if cwd is not None:
                    placed = []
                    for item in named.files[before:]:
                        if getattr(item, "cwd", None) is not None:
                            placed.append(item)
                            continue
                        if cwd == _UNPLACED:
                            named.not_followed.append(f"{item} (after a folder change the grade cannot place)"[:MAX_NAME_CHARS])
                        placed.append(Placed(item, cwd))
                    named.files[before:] = placed
                if cwd is not None:                            # a find of a shell's own `-c` string starts where the shell does; one that moved twice is left alone
                    named.finds[finds_before:] = [f._replace(cwd=cwd) for f in named.finds[finds_before:] if f.cwd is None and cwd != _UNPLACED]
                _read_strings_again(named, tokens, cwd, _depth)
        else:
            pieces, cut_pieces = _text_pieces(part)            # a statement that holds only an assignment (`F=./run.sh;`) is text too: its pieces are read like any other statement's
            named.words += [Placed(w, cwd) if cwd is not None and cwd != _UNPLACED else w for w in pieces if w not in named.words]
            stars = {word for word in pieces if not word.strip("*?")}
            named.data |= stars
            named.held |= set(pieces) - stars
            if cut_pieces:
                named.cut.append(f"{MAX_TEXT_PIECES} (the pieces past the {MAX_TEXT_PIECES}th of a command are not looked up)")
        for _ in range(closed):
            cwd = groups.pop() if groups else cwd
    named.cwd_out = cwd
    return named


def _note_first(named, head, cwd):
    """Keep the word a command starts with when it could be a file of the folder under a program's name."""
    if "/" not in head:
        return
    clean = _strip_env_root(head)
    if clean and not _has_variable(clean) and not clean.startswith(("/", "~", "-")) and not _WHITE.search(clean) and clean not in named.files:
        named.files.append(First(clean, cwd))


def _first_word_files(resolver, name, rel):
    """(the files a First word starts, the left-out file the owner's flag names or None). Only the exact name is looked up, and a compiled program that
    stands there is the program itself: nothing of it is read."""
    folders = _word_folders(name, rel)
    found = [cand for cand in dict.fromkeys(posixpath.normpath(posixpath.join(folder, name)) for folder in folders)
             if not (cand in (".", "..") or cand.startswith(("../", "/"))) and resolver.exists(cand)]
    if not found:
        gone = resolver.left_out_at(name, folders)
        if gone and gone[1] == LEFT_BY_EXCLUDE:
            return [], gone
        found = [gone[0]] if gone else []
    found = [resolver.true_case(target) for target in found]
    return [target for target in found if not resolver.compiled(target)], None


def _read_strings_again(named, tokens, cwd, depth):
    """One rule for a word that holds white space: it is read again as a command, whatever stands before it (the shell option that takes it, a launcher that takes a
    count first, `eval`). What it names joins what the line names; the string a shell's own `-c` takes is read by the shell reader and not twice."""
    handled = None
    if posixpath.basename(tokens[0]) in _SHELLS and "-c" in tokens[1:]:
        k = tokens.index("-c")
        handled = tokens[k + 1] if k + 1 < len(tokens) else None
    for token in tokens[1:]:
        if token is handled or not _WHITE.search(token.strip()) or token.startswith("-"):
            continue
        if depth >= MAX_NESTED_STRINGS:
            note = f"{tokens[0]} (a command string nested past {MAX_NESTED_STRINGS} levels is not looked up)"[:MAX_NAME_CHARS]
            if note not in named.not_followed:
                named.not_followed.append(note)
            return
        inner = command_names(token, cwd, depth + 1)
        named.finds += [find for find in inner.finds if find not in named.finds]
        named.untold = named.untold or inner.untold
        for name, runs in inner.starred.items():
            _star(named.starred, name, runs)
        for item in inner.files:
            if item not in named.files:
                named.files.append(item)
        for name, language in inner.runs.items():
            _note_run(named.runs, name, language)
        for item in inner.words:
            if item not in named.words:
                named.words.append(item)
        named.data |= inner.data
        named.held |= inner.held
        named.interprets |= inner.interprets
        for item in inner.code_files:
            if item not in named.code_files:
                named.code_files.append(item)
        known_scripts = {_name_key(x) for x in named.scripts}
        named.scripts += [x for x in inner.scripts if _name_key(x) not in known_scripts]
        known_targets = {_name_key(x) for x in named.targets}
        named.targets += [x for x in inner.targets if _name_key(x) not in known_targets]
        named.py_modules += [x for x in inner.py_modules if x not in named.py_modules]
        named.not_followed += [x for x in inner.not_followed if x not in named.not_followed]
        named.cut += [x for x in inner.cut if x not in named.cut]


# the shells that switch an option on with `-` and off with `+`, and whose `o` takes the option's name from the next word
_TAKES_SIGNS = frozenset(_MORE_SHELLS + ("bash", "sh", "zsh", "dash", "ksh"))
_SIGNED_OPTION = re.compile(r"\$?[-+][A-Za-z]{1,12}\Z")
_OPTION_NAME = re.compile(r"[a-z][a-z_]{2,30}\Z")
_RUN_LANGUAGES = {**dict.fromkeys(_MORE_SHELLS, "sh"), "bash": "sh", "sh": "sh", "zsh": "sh", "dash": "sh", "ksh": "sh", "python": "py", "python2": "py", "python3": "py", "py": "py", "uv": "py",
                  "node": "js", "nodejs": "js", "deno": "js", "bun": "js", "tsx": "js", "ts-node": "js",
                  "ruby": "other", "perl": "other", "php": "other", "lua": "other", "pwsh": "other", "powershell": "other", "fish": "other"}


def _run_language(base):
    return _RUN_LANGUAGES.get(base, "py" if re.match(r"python3?\.\d+$", base) else None)


def _note_hand(result, word, target):
    """The word that hands a file over marks it, a bare star included. A word of marks only that ends in a slash, as `*/` in a page of code, names folders and no file."""
    if any(c.isalnum() for c in word) or not word.strip("\"'").endswith("/"):
        result.handed.add(target)


def _a_page_under_a_wildcard(resolver, name, target):
    """A wildcard that takes every file names none, and a page it spreads over is not a script: not unless the first line of the page says a program
    runs it. A pattern that writes a piece of the name, `setup*`, picks the page."""
    low = target.lower()
    bare = name.strip("\"'")
    bare = bare[2:] if bare.startswith("./") else bare
    # a pattern that writes a folder, `ops/*`, picks that folder's files to hand them on: its pages stay judged
    if "/" in bare.rstrip("/") or not low.endswith(_PAGE_ENDINGS) or "*" not in bare or bare.strip("*./") or _by_its_own_name(name, target):
        return False
    return not (resolver.read(target) or "").startswith("#!")


def _note_run(runs, name, language):
    """Keep the language of a program that is named over the reading of a line that only starts with the path."""
    if runs.get(name) in (None, "direct"):
        runs[name] = language


def _name_run(named, token, how, language, literal=False):
    """`_name`, and the language the program `how` reads the file in: a script needs no ending for that."""
    named.held.add(token)                  # what a program is handed to run is never only data to the line, a pattern like any name
    before = len(named.files)
    _name(named, token, how, literal)
    if language and len(named.files) > before:
        _note_run(named.runs, named.files[-1], language)


def _name_interpreter(named, value):
    """A file given to a program as its interpreter is run before anything else, so it is named as a file that is run. It gets no row when it is not in
    the folder, since the everyday spelling names an environment that was never committed."""
    rows, files = len(named.not_followed), len(named.files)
    _name_run(named, value, "uv", "direct")
    del named.not_followed[rows:]
    named.interprets.update(named.files[files:])


# The tools whose steps stand in a file of their own, which the grade does not follow: the file or files each reads, the options that name
# another, and what the file is called in the row. A hook that starts one gets a row; it moves no letter. The row names no file of the folder: which one the
# tool opens depends on the folder it runs in and on its other options, and the grade may have reached that file another way.
_TOOL_FILES = {"just": (("justfile", "Justfile", ".justfile"), ("-f", "--justfile"), "a justfile"),
               "task": (("Taskfile.yml", "Taskfile.yaml", "taskfile.yml", "taskfile.yaml", "Taskfile.dist.yml", "Taskfile.dist.yaml"), ("-t", "--taskfile"), "a Taskfile"),
               "pre-commit": ((".pre-commit-config.yaml",), ("-c", "--config"), "a .pre-commit-config.yaml"),
               "mise": (("mise.toml", ".mise.toml", ".config/mise/config.toml"), (), "a mise.toml"),
               "direnv": ((".envrc",), (), "an .envrc"),
               "docker compose": (("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"), ("-f", "--file"), "a compose file")}


class _ToolRow(str):
    """In the list of what a command leaves unfollowed: the tool it starts. `given` is the file an option of the command names."""
    given = None


def _note_tool(named, base, args):
    if base == "docker-compose" or base == "docker" and args[:1] == ["compose"]:
        base, args = "docker compose", args[1:] if base == "docker" else args
    if base not in _TOOL_FILES:
        return
    row = _ToolRow(base)
    for option, value in zip(args, args[1:] + [""]):
        if option in _TOOL_FILES[base][1]:
            row.given = value
        elif option.partition("=")[0] in _TOOL_FILES[base][1] and "=" in option:
            row.given = option.partition("=")[2]
    named.not_followed.append(row)


def _tool_row(resolver, rel, row):
    """(the row for a tool a hook starts, the file of the folder it can read) or None."""
    for name in (row.given,) if row.given else _TOOL_FILES[str(row)][0]:
        for folder in _word_folders(name, rel):
            cand = posixpath.normpath(posixpath.join(folder, name))
            if cand.startswith(("../", "/")):
                continue
            cand = resolver.true_case(cand)
            if resolver.link_leaves(cand) or resolver.exists(cand):          # a link out is listed once, as a link: asking for the file behind it would write a row
                return f"{row} (its steps stand in {_TOOL_FILES[str(row)][2]}; they are not followed from this command)", cand
    return None


def _handed_commands(named, base, tokens):
    """A command handed to a program that runs it: what stands after `find ... -exec` up to its end, unless the files found are the program or the
    script, which is read with the other finds; and the one word `su -c` or `script -c` takes, when it is a path."""
    if base != "find":
        for word in tokens[tokens.index("-c") + 1:][:1]:
            if "/" in word and not _WHITE.search(word.strip()):
                _name_run(named, word, word, "direct")
        return
    k = 1
    for _ in range(8):                     # one `find` seldom has more
        k = next((j for j in range(k, len(tokens)) if tokens[j] in _FIND_HANDS_ON), None)
        if k is None:
            return
        end = next((j for j in range(k + 1, len(tokens)) if tokens[j] in (";", "\\;", "+")), len(tokens))
        run, k = _past_runners(tokens[k + 1:end])[0], end + 1
        if not run or run[0] == "{}" or posixpath.basename(run[0]) == "find":
            continue
        if "/" not in run[0] and next((word for word in run[1:] if not word.startswith("-")), None) == "{}":          # `bash {}`: the finds read it
            continue
        _command_names_one(named, [word for word in run if word != "{}"])


def _command_names_one(named, tokens):
    head = tokens[0]
    base = posixpath.basename(head)
    _note_tool(named, base, tokens[1:])
    if head in ("source", "."):
        _name_run(named, tokens[1] if len(tokens) > 1 else "", head, "sh")
    elif base == "trap" or head == "-c" and (len(tokens) == 2 or tokens[2:3] == [":::"]):          # a command kept in one word: what `trap` runs later, and what `flock ... -c` runs
        given = [word for word in tokens[1:] if word != "--" and not word.startswith("-")]
        held = tokens[1:] if head == "-c" else given[:1] if len(given) > 1 else []
        for word in held:
            if "/" in word and not _WHITE.search(word.strip()):
                _name_run(named, word, word, "direct")
    elif base == "find" or base in ("su", "script") and "-c" in tokens:
        _handed_commands(named, base, tokens)
    elif head == "eval":
        strings = [t for t in tokens[1:] if _WHITE.search(t.strip())]
        if not strings or any(_has_variable(t) for t in tokens[1:]):          # a string with no variable in it is read again as a command; any other eval is named
            named.not_followed.append(("eval " + _say.program_of(" ".join(tokens[1:])))[:MAX_NAME_CHARS])
    elif base in _FETCH_RUNNERS or (base in ("npm", "pnpm", "yarn", "bun") and len(tokens) > 1 and tokens[1] in _FETCH_VERBS):
        _fetch_runner(named, base, tokens)
    elif base == "bun" and _bare_words(tokens[1:])[:1] == ["run"]:
        at = tokens.index("run") + 1
        rest = _without_the_words_bun_run_drops(tokens[at:])
        _bun_run(named, _bare_words(tokens[1:at] + rest)[1:])
        if tokens[at:at + 1] and tokens[at].startswith("-") and any(_WRITTEN_AS_A_FILE.search(word) for word in rest):          # behind options of bun's
            _interpreter(named, base, rest)                                                              # own, the file is read as `bun` itself reads it
    elif base == "bun" and _plain_install(base, tokens[1:]):          # before the branch that reads `bun` as the program of a file
        named.scripts.append((base, _ON_INSTALL))
    elif base == "bun" and _bun_script_word(_bare_words(tokens[1:])):
        # followed when the script is there and printed in no row: the word may as well be a file or a program of an installed package
        named.scripts.append((base + _MAYBE, _bare_words(tokens[1:])[0]))
        _interpreter(named, base, tokens[1:])
    elif base == "uv" and tokens[1:2] == ["pip"]:
        _pip_install(named, tokens[2:])
    elif re.match(r"pip(?:3(?:\.\d+)?)?\Z", base):
        _pip_install(named, tokens[1:])
    elif base in _INTERPRETERS or re.match(r"python3?\.\d+$", base):
        _interpreter(named, base, tokens[1:])
    elif base == "go" and tokens[1:2] == ["run"]:
        _go_run(named, tokens[2:])
    elif base == "osascript":
        _osascript(named, tokens[1:])
    elif base in _RUNNERS or base in ("npx", "make", "gmake", "just", "task", "cargo", "go", "mvn", "gradle", "rake"):
        _runner(named, base, tokens[1:])
    elif base in ("cat", "echo", "printf", "cd", "ls", "git", "curl", "wget", "grep", "sed", "awk", "jq", "tee", "mkdir", "rm", "cp", "mv", "test", "[", "true", "false", "chmod", "export", "set", "read", "xargs", "find", "docker", "pip", "pip3", "brew", "apt", "apt-get"):
        return
    elif "/" in head or head.startswith("."):
        _name_run(named, head, head, "direct")
    else:
        return                                         # a program on the path: nothing of the folder to follow


def _without_the_words_bun_run_drops(words):
    """Under `bun run`, `-e`, `--eval`, `-p` and `--print` run no code: each is dropped with the word after it, and the file behind them runs."""
    out, k = [], 0
    while k < len(words):
        if words[k] in ("-e", "--eval", "-p", "--print") and not any(_BUN_FILE.search(word) for word in out):
            k += 2
            continue
        out.append(words[k])
        k += 1
    return out


def _bun_run(named, words):
    """`bun run chk` runs the package script of that name; `bun run ./x.ts` runs the file."""
    if not words:
        return
    if "/" in words[0] or _BUN_FILE.search(words[0]):
        _name_run(named, words[0], "bun", "sh" if words[0].lower().endswith(".sh") else "js")
    else:
        named.scripts.append(("bun", Asked(words[0])))


def _bun_script_word(words):
    """True when the first bare word after `bun` can only be a script's name (or the name of a program of a package): no command of bun's, no path."""
    return bool(words) and words[0] not in _BUN_COMMANDS and "/" not in words[0] and "." not in words[0]


_BUN_FILE = re.compile(r"\.(?:[cm]?[jt]sx?|sh)\Z", re.I)


# `source "$SCRIPT_DIR/lib.sh"`, `. "$(dirname "$0")/lib.sh"`: a script sources a file beside itself through a name that holds its own folder
_OWN_MARK = "/__the_scripts_own_folder__/"
_THIS_SCRIPT = r"\$\{?(?:0|BASH_SOURCE(?:\[0\])?)\}?"
_OWN_FOLDER = re.compile(r"dirname\s+(?:--\s+)?(?:\$\(\s*(?:readlink|realpath)(?:\s+-f)?\s+)?" + _THIS_SCRIPT + r"|\$\{(?:0|BASH_SOURCE(?:\[0\])?)%/\*\}|\$\{0:[Aa]?:?h\}")
# (each character is taken one way only, so the bounds below are lengths and nothing is tried twice)
_EXPANSION = r"\$\((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]{0,200}\)){0,200}\)){0,300}\)){0,400}\)|\$\{[^{}]{0,120}(?:\{[^{}]{0,120}\}[^{}]{0,120})?\}|\$\w{1,80}"
_SOURCED_THROUGH = re.compile(r"""(?m)((?:^|[;&|{]|\bthen\b|\bdo\b|\belse\b)[ \t]{0,80}(?:\.|source)[ \t]{1,8})(["']?)(""" + _EXPANSION + r""")(["']?)((?:/[^\s;&|<>)"']{0,200}){1,12})(["']?)""")
_A_VARIABLE = re.compile(r"(?m)^[ \t]{0,80}(?:(?:export|local|readonly|declare(?:[ \t]{1,8}-\w{1,8})?)[ \t]{1,8})?([A-Za-z_]\w{0,80})=([^\n]{0,400})")


def _the_folder_of(expr, values, depth=0):
    """The folder, relative to the script's own, that an expansion holds (`.`, `..`), or None when it is not the script's own folder or one above."""
    expr = expr.replace('"', "").replace("'", "")
    if depth > 4:
        return None
    if _OWN_FOLDER.search(expr) and expr.startswith(("$(", "${")):
        ups = re.findall(r"(?:^|[\s/}])((?:\.\./){0,8}\.\.)(?=[\s/)&;]|$)", expr)
        return "/".join(ups) or "."
    m = re.fullmatch(r"\$\{?([A-Za-z_]\w*)\}?|\$\{([A-Za-z_]\w*):?[-=](.*)\}", expr)
    if not m:
        return None
    for value in values.get(m.group(1) or m.group(2), []) + ([m.group(3)] if m.group(3) else []):
        head = re.match(_EXPANSION, value)
        base = _the_folder_of(head.group(0), values, depth + 1) if head else None
        if base is not None:
            rest = value[head.end():]
            rest = rest.split()[0].rstrip(";") if rest.startswith("/") else ""
            return posixpath.normpath(base + rest)
    return None


def _sources_beside_itself(text):
    """`text` with each source line that goes through a name for the script's own folder written with a mark `_name` knows."""
    if "$" not in text or not ("BASH_SOURCE" in text or "$0" in text or "${0" in text):
        return text
    values = {}
    for m in _A_VARIABLE.finditer(text):
        held = values.setdefault(m.group(1), [])
        if len(held) < 4:
            held.append(m.group(2).replace('"', "").replace("'", ""))

    def marked(m):
        folder = _the_folder_of(m.group(3), values)
        rest = m.group(5)
        if folder is None or "$" in rest or "*" in rest:
            return m.group(0)
        return m.group(1) + _OWN_MARK + posixpath.normpath(folder + rest)

    return _SOURCED_THROUGH.sub(marked, text)


def _name(named, token, how, literal=False):
    if not token or (token.startswith("-") and not literal):
        if how in ("source", "."):
            named.not_followed.append(f"{how} (no file given)")
        return
    clean = _strip_env_root(token)
    if clean is None or _has_variable(clean):
        named.not_followed.append(f"{how} {token}"[:MAX_NAME_CHARS] if how != token else token[:MAX_NAME_CHARS])
        return
    if clean.startswith(_OWN_MARK):
        full = clean[len(_OWN_MARK):]
        beside = Placed(posixpath.basename(full), ("script", posixpath.dirname(full) or "."))
        named.files.append(beside)
        named.held.add(beside)
        return
    if clean.startswith("~") or clean.startswith("/"):
        named.not_followed.append(f"{clean[:MAX_NAME_CHARS]} (outside the folder)") if "/.claude/" in clean or clean.startswith("~") else None
        return
    named.files.append(clean)


_FETCH_RUNNERS = frozenset(("npx", "bunx", "pnpx", "uvx"))
_FETCH_VERBS = frozenset(("dlx", "exec", "x"))
_FETCH_VALUE_FLAGS = frozenset(("-p", "--package", "--from", "--with", "-w", "--workspace", "-c", "--call"))


# the options that stand alone, before the package
_FETCH_ALONE = frozenset(("-y", "--yes", "-n", "--no", "--no-install", "-q", "--quiet", "-s", "--silent", "-v", "--verbose", "-d", "--debug", "--bun", "--offline", "--prefer-offline", "--prefer-online",
                          "--ignore-existing", "--isolated", "--refresh", "--no-cache", "--no-progress", "--native-tls", "--managed-python", "--force", "--"))


def _fetch_runner(named, base, tokens):
    """`npx tsx scripts/run.ts`: the tool after the runner runs a file of the folder, named as it would be without the runner. `npx some-package`: the
    package is fetched when the command starts and is not a file of the folder: it is named, so the row does not say more than it knows."""
    args = tokens[1:] if base in _FETCH_RUNNERS else tokens[2:]
    rest = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            continue
        if a in _FETCH_VALUE_FLAGS or (i + 1 < len(args) and _takes_next_word(a, args[i + 1])):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        rest = args[i:]
        break
    if not rest:
        return
    first = rest[0]
    tool = posixpath.basename(first)
    if (tool in _INTERPRETERS or tool in _FETCH_RUNNERS and len(rest) > 1 or re.match(r"python3?\.\d+$", tool) or first.startswith(("./", "../"))
            or ("/" in first and not first.startswith("@"))):
        _command_names_one(named, rest)
    else:
        own = args[:len(args) - len(rest)]                    # an option after the package is one of the package
        installed = base in ("pnpm", "yarn") and tokens[1:2] == ["exec"] or "--no-install" in own or "--no" in own
        what = "an installed tool, not followed" if installed else "fetched at start: a package, not a file of the folder"
        before = args[i - 1] if i else ""
        if before.startswith("-") and "=" not in before and before not in _FETCH_ALONE:
            first = _say.CUT                                   # the word after an option this file does not know may be its value: it is counted, not shown
        named.not_followed.append(f"{base} {first} ({what})"[:MAX_NAME_CHARS])
        _note_tool(named, tool, rest[1:])


def _takes_code(base, option):
    """True when `option` of the interpreter `base` takes a line of code and not a file (`python3 -c`, `node -e`, also bundled: `-Ic`, `-pe`)."""
    if base in ("node", "nodejs", "bun"):
        return option in ("--eval", "--print") or re.match(r"-[pe]+\Z", option) is not None
    if base in ("python", "python2", "python3", "py") or re.match(r"python3?\.\d+\Z", base):
        return re.match(r"-[A-Za-z]*c\Z", option) is not None
    if base in ("ruby", "perl", "lua"):
        return re.match(r"-[A-Za-z]*[eE]\Z", option) is not None
    return base == "php" and option == "-r"


_READS_STDIN = frozenset(("bash", "sh", "zsh", "dash", "ksh"))
# `-s`, alone or among real short flags of a shell. `-posix` and `-verbose` are long options written with one dash, and the script after them runs
_FROM_STDIN = re.compile(r"-[abefhiklmnprtuvxBCEHPT]{0,12}s[abefhiklmnprtuvxBCEHPT]{0,12}\Z")


# The options of a program that take the next word with them: the script stands after that word and is not it
_SHELL_OPTION_TAKES = frozenset(("-O", "+O", "--rcfile", "--init-file", "--emulate"))
_OPTION_TAKES = {
    "python": frozenset(("-W", "-X", "--check-hash-based-pycs")),
    "node": frozenset((
                       "--allow-fs-read --allow-fs-write --build-snapshot-config -C --conditions --cpu-prof-dir --cpu-prof-interval --cpu-prof-name --debug-port "
                       "--diagnostic-dir --disable-proto --disable-warning --dns-result-order --env-file --env-file-if-exists --experimental-loader "
                       "--experimental-package-map --experimental-sea-config --experimental-test-isolation --experimental-test-tag-filter --heap-prof-dir "
                       "--heap-prof-interval --heap-prof-name --heapsnapshot-near-heap-limit --heapsnapshot-signal --icu-data-dir --import --input-type "
                       "--inspect-port --inspect-publish-uid --loader --localstorage-file --max-http-header-size --max-old-space-size "
                       "--max-old-space-size-percentage --max-semi-space-size --network-family-autoselection-attempt-timeout --openssl-config -r --redirect-warnings "
                       "--report-dir --report-directory --report-filename --report-signal --require --run --secure-heap --secure-heap-min --snapshot-blob "
                       "--stack-size --test-concurrency --test-coverage-branches --test-coverage-exclude --test-coverage-functions --test-coverage-include "
                       "--test-coverage-lines --test-global-setup --test-isolation --test-name-pattern --test-random-seed --test-reporter "
                       "--test-reporter-destination --test-rerun-failures --test-shard --test-skip-pattern --test-timeout --title --tls-cipher-list --tls-keylog "
                       "--trace-event-categories --trace-event-file-pattern --trace-require-module --unhandled-rejections --use-largepages --v8-pool-size "
                       "--watch-kill-signal --watch-path").split()),
    "bun": frozenset((
                       "--conditions --console-depth --cpu-prof-dir --cpu-prof-interval --cpu-prof-name --cron-period --cron-title --cwd -d --define "
                       "--dns-result-order --drop --elide-lines --env-file --extension-order -F --feature --fetch-preconnect --filter --heap-prof-dir "
                       "--heap-prof-name --import --install --jsx-factory --jsx-fragment --jsx-import-source --jsx-runtime -l --loader --main-fields "
                       "--max-http-header-size --port --preload -r --require --shell --title --tsconfig-override --unhandled-rejections --user-agent").split()),
    "ruby": frozenset(("-I", "-r", "-E", "-C", "--encoding")),
    "perl": frozenset(("-I", "-M", "-m")),
    "sh": _SHELL_OPTION_TAKES,
    "uv": frozenset((
                       "--allow-insecure-host -C --cache-dir --color --config-file --config-setting --config-settings-package --default-index --directory --env-file "
                       "--exclude-newer --exclude-newer-package --extra --extra-index-url -f --find-links --fork-strategy --group -i --index --index-strategy "
                       "--index-url --keyring-provider --link-mode --no-binary-package --no-build-isolation-package --no-build-package --no-extra --no-group "
                       "--no-sources-package --only-group -P -p --package --prerelease --project --python --python-platform --refresh-package --reinstall-package "
                       "--resolution --upgrade-package -w --with --with-editable --with-requirements").split()),
}
# of those, the ones whose word is itself run when it is written as a file (and not as the name of an installed package)
_OPTION_RUNS = frozenset(("-r", "--require", "--preload", "--import", "--loader", "--experimental-loader", "--rcfile", "--init-file",
                          "--test-global-setup", "--test-reporter"))
# the ones whose value is the program that reads the script: written as a path (it holds a slash), that file is run before anything else
_OPTION_INTERPRETS = {"uv": ("-p", "--python")}
# Options that take no value, to the releases the tables were made from. Kept as what the runs showed; the walk does not stop on it, since that would take away names
# the reader gave before (another release of a program can take the word, and a file given after the script can be run too). They are listed by name; a pattern stands
# only where the program's own grammar makes it sure: one-letter flags of python and the shells, and node's `--no-`, which only turns a switch off
def _no_value(*patterns):
    return re.compile("(?:" + "|".join(patterns) + r")\Z")


def _long(names):
    return "--(?:" + "|".join(names.split()) + ")"


_NO_VALUE = {
    "python": _no_value(r"-[bBdEhiIOPqRsSuvVx]{1,8}"),
    "sh": _no_value(r"-[abefhiklmnprstuvxBCEHPT]{1,12}", _long("norc noprofile login posix verbose restricted debugger")),
    "uv": _no_value(r"-[qvn]{1,4}", r"-[hmsU]", _long(
                              "active all-extras all-groups all-packages compile-bytecode exact frozen gui-script help isolated locked managed-python module "
                              "native-tls no-binary no-build no-build-isolation no-cache no-config no-default-groups no-dev no-editable no-env-file no-index "
                              "no-managed-python no-progress no-project no-python-downloads no-sources no-sync offline only-dev preview quiet refresh reinstall "
                              "script upgrade verbose")),
    "node": _no_value(r"-[ci]", r"-[hv]", r"--no-[a-z0-9-]+", _long(
                              "abort-on-uncaught-exception allow-addons allow-child-process allow-inspector allow-openssl-store allow-wasi allow-worker "
                              "build-snapshot check completion-bash config-file cpu-prof disable-sigusr1 disable-wasm-trap-handler "
                              "disallow-code-generation-from-strings enable-etw-stack-walking enable-fips enable-fips-indicator-events "
                              "enable-network-family-autoselection enable-source-maps entry-url experimental-addon-modules experimental-config-file "
                              "experimental-default-config-file experimental-eventsource experimental-import-meta-resolve experimental-import-text "
                              "experimental-inspector-network-resource experimental-network-inspection experimental-print-required-tla "
                              "experimental-storage-inspection experimental-stream-iter experimental-strip-types experimental-test-coverage "
                              "experimental-test-module-mocks experimental-transform-types experimental-vm-modules experimental-webstorage "
                              "experimental-worker-inspection expose-gc expose_gc force-context-aware force-fips force-node-api-uncaught-exceptions-policy "
                              "frozen-intrinsics heap-prof help insecure-http-parser inspect inspect-brk inspect-wait interactive interpreted-frames-native-stack "
                              "jitless node-memory-debug openssl-legacy-provider openssl-shared-config pending-deprecation permission permission-audit "
                              "preserve-symlinks preserve-symlinks-main prof prof-process report-compact report-exclude-env report-exclude-network "
                              "report-on-fatalerror report-on-signal report-uncaught-exception test test-coverage-include-all test-force-exit test-only "
                              "test-randomize test-update-snapshots throw-deprecation tls-max-v1.2 tls-max-v1.3 tls-min-v1.0 tls-min-v1.1 tls-min-v1.2 "
                              "tls-min-v1.3 trace-deprecation trace-env trace-env-js-stack trace-env-native-stack trace-exit trace-promises trace-sigint "
                              "trace-sync-io trace-tls trace-uncaught trace-warnings track-heap-objects use-bundled-ca use-env-proxy use-openssl-ca use-system-ca "
                              "v8-options version watch watch-preserve-output zero-fill-buffers")),
    "bun": _no_value(r"-[bc]", r"-[hiv]", _long(
                              "bun config cpu-prof cpu-prof-md expose-gc heap-prof heap-prof-md help hot if-present ignore-dce-annotations inspect inspect-brk "
                              "inspect-wait jsx-side-effects no-addons no-clear-screen no-deprecation no-env-file no-exit-on-error no-install no-macros parallel "
                              "prefer-latest prefer-offline preserve-symlinks preserve-symlinks-main redis-preconnect revision sequential silent smol "
                              "sql-preconnect throw-deprecation use-bundled-ca use-openssl-ca use-system-ca version watch workspaces zero-fill-buffers")),
    "ruby": _no_value(r"-(?:[wvdalnps]{1,4}|W[0-2]?)", _long("yjit jit verbose debug")),
    "perl": _no_value(r"-[wWtTX]{1,4}"),
}
# Behind one of these the walk stops: the word after it is the script, or the program that is handed the files, and the files behind that are not judged as run.
# This is the released reader's own list, and no table made later adds to it (that would take names away) or takes from it (that would judge a file that is only checked).
_STOPS = {
    "python": _no_value(r"-[bBdEhiIOPqRsSuvVx]{1,8}"),
    "sh": _no_value(r"-[abefhiklmnprstuvxBCEHPT]{1,12}", _long("norc noprofile login posix verbose restricted debugger")),
    "uv": _no_value(r"-[qvn]{1,4}", _long("frozen isolated locked offline quiet verbose exact active all-extras all-groups all-packages managed-python only-dev"
                                          " refresh reinstall upgrade preview no-dev no-default-groups no-editable no-env-file no-sync no-project no-index"
                                          " no-sources no-build-isolation no-build no-binary no-cache no-managed-python no-python-downloads no-progress no-config")),
    "node": _no_value(r"-[ci]", r"--no-[a-z0-9-]+", _long("trace-deprecation trace-env trace-env-js-stack trace-env-native-stack trace-exit trace-promises"
                                                          " trace-sigint trace-sync-io trace-tls trace-uncaught trace-warnings enable-source-maps expose-gc expose_gc"
                                                          " inspect inspect-brk preserve-symlinks preserve-symlinks-main abort-on-uncaught-exception"
                                                          " pending-deprecation throw-deprecation check interactive watch watch-preserve-output")),
    "bun": _no_value(r"-[bc]", _long("config inspect inspect-wait inspect-brk watch hot silent bun smol no-clear-screen no-install no-deprecation no-addons no-exit-on-error no-env-file")),
    "ruby": _no_value(r"-(?:[wvdalnps]{1,4}|W[0-2]?)", _long("yjit jit verbose debug")),
    "perl": _no_value(r"-[wWtTX]{1,4}"),
}
# options whose value stands only with `=`: the word after one is not taken, so they are in the table above too
_VALUE_ONLY_ATTACHED = {
    "node": frozenset("--config-file --experimental-config-file --experimental-default-config-file --force-fips --inspect --inspect-brk --inspect-wait".split()),
    "bun": frozenset("--config --inspect --inspect-brk --inspect-wait -c".split()),
}
# The tables above say how the release of a program they were made from reads an option. Releases still in use can read one otherwise (the word after it is its value
# to one and the script to another), so a table adds names and takes none away: an option is also read as it was read before the tables, and where the two differ
# both readings are followed. Below: the options that took the next word then.
_TAKES_EARLIER = {
    "python": frozenset(("-W", "-X", "--check-hash-based-pycs")),
    "node": frozenset(("-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "--env-file-if-exists", "-C", "--conditions", "--title",
                       "--inspect-port", "--openssl-config", "--input-type", "--stack-size", "--max-old-space-size", "--max-semi-space-size",
                       "--trace-event-categories", "--trace-event-file-pattern", "--trace-require-module")),
    "bun": frozenset(("-r", "--require", "--preload", "--env-file", "--cwd")),
    "ruby": frozenset(("-I", "-r", "-E", "-C", "--encoding")),
    "perl": frozenset(("-I", "-M", "-m")),
    "sh": frozenset(("-O", "+O", "--rcfile", "--init-file")),
    "uv": frozenset(("-p", "--python", "--with", "--with-editable", "--with-requirements", "--project", "--directory", "--env-file", "--extra", "--group",
                     "--only-group", "--index", "--index-url", "--color", "--no-group", "--no-extra", "--no-build-package", "--no-binary-package",
                     "--no-sources-package", "--no-build-isolation-package")),
}
# after one of these every file on the line is run, not the first of them alone
_RUNS_EVERY_FILE = {"node": frozenset(("--test",)), "bun": frozenset(("--parallel", "--sequential"))}
_WRITTEN_AS_A_FILE = re.compile(r"\A[\"']?(?:\.{1,2}/|/|\$)|\.(?:[cm]?[jt]sx?|py|rb|pl|php|lua|ps1|fish|sh|bash|rc)[\"']?\Z")
# `-m mod`, `-mmod`, `-Im mod`: python's own words for "run this module"
_PY_MODULE = re.compile(r"-[bBdEhiIOPqRsSuvVx]{0,8}m(.{0,300})\Z")
# modules whose own work is to run the file, or the module, named after them
_RUNS_WHAT_FOLLOWS = frozenset(("cProfile", "profile", "pdb", "trace", "coverage", "runpy", "kernprof", "memory_profiler", "line_profiler", "viztracer", "debugpy",
                                "pyinstrument", "scalene", "IPython", "ipython", "streamlit", "torch.distributed.run", "torch.distributed.launch",
                                "accelerate.commands.launch"))


def _family(base):
    """Which program's options `base` reads, or None."""
    if base in ("python", "python2", "python3", "py") or re.match(r"(?:python|pypy)3?(?:\.\d{1,3})?\Z", base):
        return "python"
    if base in ("node", "nodejs"):
        return "node"
    if base in ("bash", "sh", "zsh", "dash", "ksh") or base in _MORE_SHELLS:
        return "sh"
    return base if base in ("bun", "ruby", "perl", "uv") else None


def _names_an_o(base, word):
    """A word of signed letters that takes the next word as an option's name. To zsh only the small letter does; the capital one is a switch of its own."""
    return "o" in (word if base == "zsh" else word.lower())


def _no_script_among(base, words):
    """True when each of `words` is an option of the shell or the word an option takes: a script that stands before them would end the shell's own options."""
    takes = _SHELL_OPTION_TAKES - {"-O", "+O"} if base == "zsh" else _SHELL_OPTION_TAKES | {"+R"} if base == "ksh" else _SHELL_OPTION_TAKES
    taken = -1
    for k, word in enumerate(words):
        if k == taken:
            continue
        if not word.startswith(("-", "+")):
            return False
        if word in takes or _SIGNED_OPTION.match(word) and _names_an_o(base, word) and k + 1 < len(words) and _OPTION_NAME.match(words[k + 1]):
            taken = k + 1
    return True


def _python_module(named, module, rest):
    """`python -m module words…`: the module is run, and the words are its own unless its work is to run one of them."""
    if not module:
        return
    named.py_modules.append(module)
    if module == "pip":
        _pip_install(named, rest)
        return
    if module not in _RUNS_WHAT_FOLLOWS:
        return
    for k, word in enumerate(rest):
        found = _PY_MODULE.match(word)
        if found or module == "runpy" and not word.startswith("-"):
            other = found.group(1) or (rest[k + 1] if k + 1 < len(rest) else "") if found else word
            if other:
                named.py_modules.append(other)
            return
        if not word.startswith("-") and (word.endswith(".py") or word.startswith(("./", "../"))):
            _name_run(named, word, "python", "py")
            return


def _interpreter(named, base, args):
    args = list(args)
    if base in ("uv", "pipx", "poetry"):
        if args and args[0].startswith("-") and "run" in args:          # the program's own options before `run`, whichever of them take a word
            args = args[args.index("run"):]
        if args and args[0] == "run":
            args = args[1:]
        else:
            return
        inner = posixpath.basename(args[0]) if args else ""
        if args and not args[0].startswith("-") and (inner in _INTERPRETERS or re.match(r"python3?\.\d+$", inner)):          # `uv run python x.py`: the script is what the inner program is handed
            base, args = inner, args[1:]
    if base == "deno":
        args = _deno_script_words(args)
    if (base in ("bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell") or base in _MORE_SHELLS) and "-c" in args \
            and (_no_script_among(base, args[:args.index("-c")]) if _family(base) == "sh"
                 else not any(_WRITTEN_AS_A_FILE.search(word) for word in args[:args.index("-c")])):          # after a script, a word is the script's own
        i = args.index("-c")
        if i + 1 < len(args):
            inner = args[i + 1]
            if _has_variable(inner) and not inner.strip().startswith(("python", "bash", "sh ", "node", "./")):
                named.not_followed.append(f"{base} -c {_say.program_of(inner)}"[:MAX_NAME_CHARS])
            inner_named = command_names(inner)
            named.finds += inner_named.finds
            named.untold = named.untold or inner_named.untold
            for name, runs in inner_named.starred.items():
                _star(named.starred, name, runs)
            named.files += inner_named.files
            named.held |= inner_named.held          # what the string's own program is handed stays run
            named.interprets |= inner_named.interprets
            named.cut += [x for x in inner_named.cut if x not in named.cut]
            for name, language in inner_named.runs.items():
                _note_run(named.runs, name, language)
            named.scripts += inner_named.scripts
            named.targets += inner_named.targets
            named.py_modules += inner_named.py_modules
            named.not_followed += inner_named.not_followed
        return
    family = _family(base)
    takes = _OPTION_TAKES[family] if family else frozenset()
    if base == "zsh":
        takes = takes - {"-O", "+O"}          # bash's own two, which zsh does not read this way
    elif base == "ksh":
        takes = takes | {"+R"}                # its own: the name behind it is taken and the script after that runs
    if base in ("bash", "dash", "ksh"):
        takes = takes - {"--emulate"}          # zsh's own, which these refuse: no word is taken for it
    of_an_option, walked_on, every_file = -1, False, False
    for k, token in enumerate(args):          # the program's own words, up to the script: what stands after it is the script's
        if k == of_an_option:
            continue
        if family == "python" or base == "uv":          # `uv run -m mod` runs the module as python would
            module = _PY_MODULE.match(token) if family == "python" else re.match(r"(?:-m|--module)\Z()", token)
            if module:
                attached = module.group(1)
                rest = args[k + 1:] if attached else args[k + 2:]
                module = attached or (args[k + 1] if k + 1 < len(args) else "")
                if _has_variable(module) and base.startswith(("python", "pypy")):          # which module runs is known only to the run
                    named.not_followed.append(f"{base} -m {module}"[:MAX_NAME_CHARS])
                _python_module(named, module, rest)
                return
        option, equals, value = token.partition("=")
        if option in takes:
            if not equals and k + 1 < len(args):
                of_an_option, value = k + 1, args[k + 1]
            if family == "node" and option == "--run" and value:          # `node --run NAME` runs the package script of that name
                named.scripts.append(("npm", Asked(value)))             # the words behind it are read on as before: none is lost
            unread = family == "bun" and option == "--loader" and equals          # bun's takes `.ext:loader` and loads no file
            if option in _OPTION_RUNS and not unread and (family == "sh" or _WRITTEN_AS_A_FILE.search(value)):          # a shell reads its startup file however it is written
                _name_run(named, value, base, _run_language(base))
            elif option in _OPTION_INTERPRETS.get(base, ()) and "/" in value:
                _name_interpreter(named, value)
            elif of_an_option == k + 1 and option not in _TAKES_EARLIER[family] and not value.startswith("-") and (not walked_on or _WRITTEN_AS_A_FILE.search(value)):
                _name_run(named, value, base, _run_language(base))          # the earlier reading: this word is the script, or a file that says what is run
            continue
        if base in _OPTION_INTERPRETS and token.startswith("-p") and "/" in token[2:]:          # the short option with its value written on
            _name_interpreter(named, token[2:])
            continue
        if base in _TAKES_SIGNS and _SIGNED_OPTION.match(token):          # `-euo pipefail x.sh`, `+n x.sh`: the script stands after them
            if "o" in token.lower() and k + 1 < len(args) and _OPTION_NAME.match(args[k + 1]):
                of_an_option = k + 1
                if not _names_an_o(base, token):          # to this shell the word is the script; it was read as an option's name before, so what follows it is read on
                    _name_run(named, args[k + 1], base, _run_language(base))
            if token.startswith("+"):
                continue
        if base in _READS_STDIN and _FROM_STDIN.match(token):
            # `... | sh -s -- word`: the program comes from standard input and the words are its own. Only a file put there with `<` is run
            for n, word in enumerate(args[k:], k):
                if word.startswith("<") and not word.startswith("<<"):
                    source = word[1:] or (args[n + 1] if n + 1 < len(args) else "")
                    if source:
                        _name_run(named, source, base, "sh")
            return
        if token == "--":
            for n, word in enumerate(args[k + 1:] if every_file else args[k + 1:k + 2]):
                if every_file and (n or walked_on) and family == "bun" and "/" not in word and "." not in word:
                    named.scripts.append((base + _MAYBE, word))          # as below
                else:
                    _name_run(named, word, base, _run_language(base), literal=True)          # after a bare `--` the next word is the script, whatever it starts with
            return
        if token.startswith("-"):
            every_file = every_file or option in _RUNS_EVERY_FILE.get(family, ())
            if _takes_code(base, token):
                return                                             # the word after it is code: the words of the line are still read as text, and it is no file name
            continue
        if family == "uv" and (posixpath.basename(token) in _INTERPRETERS or re.match(r"python3?\.\d+$", posixpath.basename(token))):
            _interpreter(named, posixpath.basename(token), args[k + 1:])          # `uv run -p 3.12 python x.py`: the program stands after uv's own options
            return
        if every_file and walked_on and family == "bun" and "/" not in token and "." not in token:
            named.scripts.append((base + _MAYBE, token))          # a further bare word is a package script's name to bun, never a file of the folder
        elif not walked_on or _WRITTEN_AS_A_FILE.search(token) or "." not in posixpath.basename(token):          # a script needs no ending; a data file has one
            _name_run(named, token, base, _run_language(base))
        before = args[k - 1] if k else ""
        if not every_file and (not before.startswith("-") or "=" in before or before.lower() == "-file" or family and _STOPS[family].match(before)):
            return
        # an option this reader does not know may have taken the word: the walk goes on as if it had
        walked_on = True


_DENO_VALUE_FLAGS = frozenset(("-c", "--config", "--import-map", "--cert", "--location", "--seed", "--ext"))
_GO_VALUE_FLAGS = frozenset(("-C", "-exec", "-tags", "-mod", "-ldflags", "-gcflags", "-p", "-modfile", "-overlay"))
_OSASCRIPT_VALUE_FLAGS = frozenset(("-l", "-s"))


def _deno_script_words(args):
    """The words of `deno run x.ts` from the script on: the subcommand and the flags that take a value are not the script, and neither is a module
    that is fetched by its address."""
    out, i, run = [], 0, False
    while i < len(args):
        word = args[i]
        if word in _DENO_VALUE_FLAGS:
            i += 2
            continue
        if not word.startswith("-"):
            if not run and word in ("run", "serve"):
                run = True
                i += 1
                continue
            return out if "://" in word or word.startswith(("npm:", "jsr:")) else out + args[i:]
        out.append(word)
        i += 1
    return out


def _go_run(named, args):
    """`go run a.go b.go`: the files it compiles and runs."""
    i, taken = 0, False
    while i < len(args):
        word = args[i]
        if word.lower().endswith(".go") and "://" not in word:
            _name_run(named, word, "go", "other")
            taken = True
        elif taken:
            return                                              # the words after the files are what the program is handed
        elif word in _GO_VALUE_FLAGS:
            i += 1
        elif not word.startswith("-"):
            return
        i += 1


def _osascript(named, args):
    """`osascript x.scpt`: the script it runs. With `-e` the script is the text on the line."""
    i = 0
    while i < len(args):
        word = args[i]
        if word == "-e":
            return
        if word in _OSASCRIPT_VALUE_FLAGS:
            i += 2
            continue
        if not word.startswith("-"):
            _name_run(named, word, "osascript", "other")
            return
        i += 1


_MAKE_LONG_VALUE = frozenset(("--directory", "--file", "--makefile", "--include-dir", "--old-file", "--assume-old", "--what-if", "--new-file",
                              "--assume-new", "--eval"))
_MAKE_JOBS = re.compile(r"\A[0-9]+\Z")             # the word after -j is the count when it is all digits; any other word is a target
_MAKE_LOAD = re.compile(r"[0-9.]")                # the word after -l is its value when it starts as a number does


_MAKE_W = re.compile(r"-[A-Za-z]*W\Z")


def _make_takes(name, follows):
    """Whether make takes the next word as the value of -j or -l, or of their long names, which may stand without one."""
    pattern = _MAKE_JOBS if name in ("j", "--jobs") else _MAKE_LOAD if name in ("l", "--load-average", "--max-load") else None
    return bool(pattern and follows is not None and pattern.match(follows))


def _make_words(args):
    """(the plain words, the files named with -f) of a `make` command. The value of an option is neither a target nor printed as one."""
    words, files = [], []
    rest = iter(range(len(args)))
    for i in rest:
        word = args[i]
        value = None
        follows = args[i + 1] if i + 1 < len(args) else None
        if word == "--":                                   # the options end here: every word after it is a target
            words += args[i + 1:]
            break
        if word.startswith("--"):
            name, eq, value = word.partition("=")
            if not eq and follows is not None and (name in _MAKE_LONG_VALUE or _make_takes(name, follows)):
                value = follows
                next(rest, None)
            if name in ("--file", "--makefile") and value:
                files.append(value)
        elif word.startswith("-") and len(word) > 1:
            for at in range(1, len(word)):                 # `-sf x.mk`: letters in one word, the first that takes a value ends them
                letter = word[at]
                if letter in "CfIoWE":
                    value = word[at + 1:]
                    if not value and follows is not None:
                        value = follows
                        next(rest, None)
                    if letter == "f" and value:
                        files.append(value)
                    break
                if letter in "jl":
                    if at == len(word) - 1 and _make_takes(letter, follows):
                        next(rest, None)
                    break
                if letter == "O":
                    break
        else:
            words.append(word)
    return words, files[:MAX_MAKE_TARGETS]


_NOT_IN_THE_NAMED_FILE = " (not read in the file named with -f)"
_GIVEN_WHEN_IT_RUNS = " (what -f reads is given to it when the command runs, and is not read)"          # `-f <(cat Makefile)`, `-f -`
_GIVEN_FILE = re.compile(r"<\(|-\Z|/dev/(?:stdin|fd/)")


def _own_words(args):
    """The words of a make command which are looked up in the folder's own makefiles whatever option stands before them: of one that names a file the
    first, or with the option written among other letters (`-sf x.mk`) each."""
    words = []
    for word in args:
        if "<" in word or ">" in word:
            break
        if not word.startswith("-") and "=" not in word:
            words.append(word)
    alone = any(word in ("-f", "--file", "--makefile") or word.startswith(("--file=", "--makefile=")) for word in args)
    return words[:1 if alone else MAX_MAKE_TARGETS] or [""]


def _make_targets(args):
    """The targets of a `make` command. An assignment (`V=1`) is not a target; the words stop at a redirect. With other files named (`-f x.mk`) each
    target carries them, so that it is looked up there. The first word is looked up in the folder's own makefiles too (see _own_words): what a named
    file is can be told in few of the ways to write it (`-f -`, `-f <(cat Makefile)`, a file the line before made)."""
    plain, files = _make_words(args)
    inside = next((i for i, word in enumerate(args) if word.startswith("<(")), None)
    if inside is not None:                                 # `-f <(cat Makefile)`: the words after it are those of the command inside, no targets
        plain = _make_words(args[:inside])[0]
    words = []
    for word in plain:
        if "<" in word or ">" in word:
            break
        if "=" not in word and word != "-":
            words.append(word)
    if len(words) > MAX_MAKE_TARGETS:
        _cuts.cut(_cuts.MAKE_GOALS, MAX_MAKE_TARGETS)
    words = words[:MAX_MAKE_TARGETS] or [""]
    if files:
        carried = []
        for word in words:
            target = _Target(word)
            target.files = tuple(files)
            carried.append(target)
        for word in _own_words(args):
            target = _Target(word)
            target.beside = True
            carried.append(target)
        return carried
    for word, follows in zip(args, args[1:]):              # GNU make takes the word after -W as a file; the make of the BSDs has a -W without a value
        if word == "--":
            break
        if _MAKE_W.match(word) and not follows.startswith("-") and "=" not in follows and follows not in words:
            target = _Target(follows)
            target.beside = True
            words.append(target)
    return words


MAX_MAKE_TARGETS = 200


# the options of npm, pnpm and yarn that take the next word as their value. An option that reads like a key takes it too, whatever it is called
_RUNNER_VALUE_OPTIONS = frozenset((
    "--loglevel", "--otp", "--userconfig", "--globalconfig", "--script-shell", "--shell", "--registry", "--cache", "--tag", "--access", "--node-options",
    "--before", "--omit", "--include", "--install-strategy", "--location", "--logs-dir", "--logs-max", "--maxsockets", "--proxy", "--https-proxy",
    "--noproxy", "--ca", "--cafile", "--cert", "--depth", "--audit-level", "--fetch-retries", "--fetch-timeout", "--user-agent", "--reporter",
    "--workspace-concurrency", "--config", "--network-concurrency", "--child-concurrency", "--mutex", "--network-timeout", "--cache-folder",
    "--modules-folder", "--store-dir", "--virtual-store-dir", "--lockfile-dir", "--use-node-version", "--package-import-method", "--env-file", "--auth-type"))
# a runner's script given this way was read from the word after an option that only reads like a key: it may be the value. It is followed when it is
# there and is printed in no row
_MAYBE = "?"
_KEY_OPTION = re.compile(r"token|otp|passw|secret|auth|key|credential", re.I)


def _looks_run(word):
    """True for a word no key reads like: a runner's verb, an interpreter, or a path written as a script."""
    tool = posixpath.basename(word)
    return (word in ("run", "run-script", "start", "test") or word.startswith(("./", "../")) or bool(_BUN_FILE.search(word)) or word.endswith(".py")
            or tool in _INTERPRETERS or re.match(r"python3?\.\d+$", tool) is not None)


def _takes_next_word(option, value, guess=True):
    """True when `value`, the word after `option`, is the option's own: no script, package or file is named by it. With `guess` off only the options
    that are known to take a value count: an option that only reads like a key may take none."""
    if not option.startswith("-") or "=" in option or value.startswith("-"):
        return False
    if option in _RUNNER_VALUE_OPTIONS or value in ("true", "false"):
        return True
    return guess and bool(_KEY_OPTION.search(option)) and not _looks_run(value)


def _bare_words(args, guess=True):
    """The words of a runner's command that are no option and no option's value."""
    return [word for k, word in enumerate(args) if not word.startswith("-") and not (k and _takes_next_word(args[k - 1], word, guess))]


# The runners' own short words for a command, as their help lists them: they mean the command, never a package script of that spelling.
_SHORT_FOR = {"npm": {"t": "test", "tst": "test", "rum": "run", "urn": "run"}, "pnpm": {"t": "test", "tst": "test"}}
# Bun's own commands: a bare word that is none of them runs the package script of that name.
_BUN_COMMANDS = frozenset(("run", "test", "x", "repl", "exec", "install", "i", "add", "a", "remove", "rm", "update", "audit", "outdated", "link", "unlink",
                           "publish", "patch", "patch-commit", "pm", "info", "why", "build", "init", "create", "c", "upgrade", "feedback", "help"))


def _script_of(base, args):
    """The package script that the bare words of a runner's command name, or None."""
    if not args or base == "npm" and args[0] in ("install", "i", "ci", "add", "update", "publish", "init", "audit", "outdated", "config"):
        return None
    args = [_SHORT_FOR.get(base, {}).get(args[0], args[0])] + args[1:]
    if args[0] in ("run", "run-script"):
        return Asked(args[1]) if len(args) > 1 else None          # `pnpm run` by itself names no script
    if args[0] in ("start", "test", "stop", "restart", "build") or base in ("yarn", "pnpm"):
        return None if args[0] in ("install", "add", "remove", "upgrade", "i", "dlx", "exec", "init", "create", "publish") else args[0]
    return None


def _make_files(args):
    """The files a `make` command names to read in place of its own makefile."""
    return _make_words(args)[1]


_ON_INSTALL = "(on install)"          # stands for the scripts a plain install runs by itself; no script name of a package
_NO_INSTALL_SCRIPTS = frozenset(("--ignore-scripts", "--ignore-scripts=true", "-g", "--global", "-v", "--version", "-h", "--help"))


def _plain_install(base, words):
    """True for an install of the folder's own dependencies: the runner then runs the folder's install scripts. An install of a named package does not."""
    if _NO_INSTALL_SCRIPTS.intersection(words):
        return False
    for plain in (_bare_words(words), _bare_words(words, guess=False)):          # an option that only reads like a key may take a value or none: both are read
        if plain in (["install"], ["i"]) or base == "npm" and plain[:1] == ["ci"] or base == "yarn" and not plain:
            return True
    return False


def _pip_install(named, args):
    """`pip install .` and `pip install -e ./sub` run the `setup.py` of the folder they are handed."""
    if args[:1] != ["install"]:
        return
    value = False
    for word in args[1:]:
        if value:
            value = False
            continue
        if word.startswith("--editable="):
            word = word[len("--editable="):]
        elif word.startswith("-"):
            value = word in ("-r", "--requirement", "-c", "--constraint", "-t", "--target", "--prefix", "--root", "-f", "--find-links")
            continue
        path = _strip_env_root(word.split("[", 1)[0])
        if path is None or _has_variable(path) or path.startswith(("/", "~")) or ":" in path or not (path in (".", "..") or "/" in path):
            continue
        named.scripts.append(("pip", posixpath.normpath(posixpath.join(path, "setup.py"))))


def _install_scripts(body):
    """The script names of a package.json that a plain install runs. `install` is read with its pre and post."""
    try:
        scripts = json.loads(_no_mark(body)).get("scripts")
    except (ValueError, RecursionError, AttributeError):
        return []
    if not isinstance(scripts, dict):
        return []
    names = ("install",) if isinstance(scripts.get("install"), str) else ("preinstall", "postinstall")
    return [name for name in names + ("prepare",) if isinstance(scripts.get(name), str)]


def _runner(named, base, args):
    if base in ("make", "gmake"):
        named.targets += _make_targets(args)
        for word in _make_files(args):
            _name_run(named, word, base, "sh")
        return
    if base in ("npm", "yarn", "pnpm") and _plain_install(base, args):
        named.scripts.append((base, _ON_INSTALL))          # the other reading of the same words may name a script: it is asked below as well
    if base in ("npm", "yarn", "pnpm", "bun"):
        script = _script_of(base, _bare_words(args))
        if script is not None:
            named.scripts.append((base, script))
        other = _script_of(base, _bare_words(args, guess=False))
        if other is not None and other != script:
            named.scripts.append((base + _MAYBE, other))
    elif base == "npx":
        pass


class Imported(str):
    """A name an `import` or a `from` of a script holds. A picture or a font that is imported is handed to the program as data, never run."""
    __slots__ = ()


class Required(str):
    """A name a `require` of a script holds: the program loads it as code, as an import does."""
    __slots__ = ()


# A language's own loader runs the file it is handed whatever its name says: `runpy.run_path("data/blob.dat")`, `require("./rows.csv")`. The name is
# written in the call, plain or as the last part of a join. A text that is read and then run is another thing, and is not followed.
_PY_LOADERS = re.compile(r"""\b(?:(?:run_path|execfile)[ \t]{0,4}\(|(?:SourceFileLoader|load_source)[ \t]{0,4}\([^,\n()]{0,80},)[^\n'";#]{0,80}["']([^"'\n]{1,300})["']""")
_NODE_LOADER = re.compile(r"""(?<![\w$.])require[ \t]{0,4}\([ \t]{0,4}(?:[\w$]{1,20}\.(?:join|resolve)[ \t]{0,4}\([ \t]{0,4}__dirname[ \t]{0,4},[ \t]{0,4})?["'`]([^"'`$\n]{1,300})["'`]""")
_NODE_READS_AS_DATA = (".json", ".node")          # node parses the one and links the other: neither is read as a script


class Loaded(str):
    """A file with no ending of a script that a language's own loader is handed: it is run in that language."""
    __slots__ = ("language",)

    def __new__(cls, name, language):
        held = super().__new__(cls, name)
        held.language = language
        return held


def _loaded(low, text):
    if low.endswith((".py", ".pyw")):
        found, language, as_data = _PY_LOADERS, "py", ()
    elif low.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")):
        found, language, as_data = _NODE_LOADER, "js", _NODE_READS_AS_DATA
    else:
        return []
    out = []
    for m in found.finditer(text):
        name, ending = m.group(1), posixpath.splitext(m.group(1).lower())[1]
        if language == "js" and not name.startswith(".") and "__dirname" not in m.group(0):
            continue                                            # a bare name that node is asked for is a library, `datatables.net`
        if ending and ending not in CODE_EXT and ending not in as_data:
            out.append(Loaded(name, language))
    return out


def _ending_by_first_line(path, text):
    """For a script with no ending, the ending its first line stands for, so that its imports and requires are read; else nothing."""
    if "." in posixpath.basename(path.split("#", 1)[0]) or not text.startswith("#!"):
        return ""
    return {"js": ".js", "py": ".py"}.get(_first_line.program(text).language, "")


def code_names(path, text):
    """The relative files a code file imports or runs by name: `import helper`, `from . import x`, `require("./x")`, `import "./x.js"`."""
    low = path.lower() + _ending_by_first_line(path, text)
    out = _loaded(low, text)          # first: the file is to be known as a script before it is read
    if low.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")):
        out += [Required(m.group(1)) if m.group(0).startswith("require") else Imported(m.group(1)) for m in _JS_REQUIRE.finditer(text)]          # a require runs what it is given
    if low.endswith((".py", ".pyw")):
        lined = _reader.python_lines(text)          # a carriage return ends a line in Python, and an import stands at the start of one
        for m in [*_PY_IMPORT.finditer(text), *(_PY_IMPORT.finditer(lined) if lined != text else ())]:
            mod = m.group(1) or m.group(2)
            if mod and not mod.startswith("."):
                out.append("py:" + mod)
            elif mod:
                out.append("py:" + mod)
    for m in _STRING_PATH.finditer(text):
        name = m.group(1)
        if posixpath.splitext(name.lower())[1] in CODE_EXT or name.startswith("./") or name.startswith("../"):
            started = _STARTS_IT.search(text, max(0, m.start() - _STARTS_IT_REACH), m.start())
            out.append(name if started else Mentioned(name))
    return out


MAX_JOINED_LINES = 12                      # lines of one command that is written over several


def _joined(lines):
    """The commands of a script written over several lines: a line that ends with a backslash or a pipe goes on in the next one."""
    out, held = [], []
    for line in lines:
        bare = line.rstrip()
        held.append(bare[:-1] if bare.endswith("\\") else bare)
        if bare.endswith(("\\", "|")) and len(held) < MAX_JOINED_LINES:
            continue
        if len(held) > 1:
            out.append(" ".join(held))
        held = []
    return out + ([" ".join(held)] if len(held) > 1 else [])


def _handed_on(line, words, fed):
    """The words of a line that a loop or a text handed to a shell runs: a path or a pattern, a file of a data ending and a star that means no file apart."""
    if not any(word in fed for word in words):
        return []
    star = "*" in words and _A_STAR_OF_FILES.search(_NO_FILE_STAR.sub(" ", line))
    return [word for word in words if word in fed and ("/" in word or "." in word or _PATTERN.search(word)) and not word.lower().endswith(_NEVER_A_PROGRAM + _DATA_ENDINGS)
            and (word != "*" or star)]


# A pattern handed to a program is looked up in the folder only when its own letters say it names script files. The same signs stand in an arm of a `case`,
# at the end of a comment and in code of another language, and `*/*` looked up as a pattern of files would open the whole folder.
_PLAIN_PATTERN = re.compile(r"[\w./@+\-*?\[\]]{1,300}\Z")
_ROOT_NAME = re.compile(r"\A(?:\$\{?(?:CLAUDE_PROJECT_DIR|PWD)\}?|\$\((?:pwd|git rev-parse --show-toplevel)\))/")
_SCRIPT_ENDING = re.compile(r"\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)\Z")
_HANDED_EVERY_FILE = re.compile(r"""(?<![\w.$-])(?:bash|sh|zsh|source|python3?|node|ruby|perl)[ \t]{1,20}(?:-\w{1,12}[ \t]{1,20}){0,3}["']?\*""")


def _a_pattern_of_files(name, line):
    """True when `name`, found as a file `line` runs, is a pattern of script files: it ends in a script's ending, or it is every file of a folder."""
    if not _PATTERN.search(name):
        return False
    plain = _ROOT_NAME.sub("", name.replace('"', "").replace("'", ""))
    if not _PLAIN_PATTERN.match(plain):
        return False
    head, _, last = plain.rpartition("/")
    bare = line.replace('"', "").replace("'", "")
    at = bare.find(plain)
    if at >= 0 and bare[at + len(plain):].lstrip().startswith((")", "|")) and "(" not in bare[:at] and ")" in bare[at:]:
        return False                                                                  # an arm of a `case`
    if bare.lstrip().startswith(plain) and not name.lstrip("\"'").startswith(("./", "$")):
        return False                                             # a line that begins with the pattern is a line of a text block, such as a list of what git ignores
    if _SCRIPT_ENDING.search(last):
        return True
    if last != "*":
        return False
    return bool(head) and head not in (".", "..") and not _PATTERN.search(head) or not head and bool(_HANDED_EVERY_FILE.search(line))


# A line that only counts, keeps or prints names does not run them, and a command that stands in a quoted text or in a here-document that is only
# written out is text. What the folder is looked up for by a pattern, and a path a loop builds around its name, are not taken from such a place.
_TEXT_MARK = re.compile(r"""\\[\s\S]|(?<![^\s;&|()])\#[^\n]*|<<(?![<=])-?[ \t]*\\?(["']?)([A-Za-z_]\w{0,40})\1|>&[0-9\-]?|&>|\$\(|`|["'();&|\n]""")
_SUBSTITUTED = re.compile(r"""\$\(([^()]{0,400})\)|`([^`]{0,400})`""")
# the programs that run nothing they are handed
_RUNS_NOTHING = frozenset("ls cat wc head tail sort uniq grep egrep fgrep echo printf tr cut basename dirname stat du md5 md5sum sha1sum sha256sum shasum "
                          "date realpath readlink find git read tee column nl rev paste comm diff jq".split())
def _past_blanks(text, at):
    """The first place from `at` on that holds no blank. Said in code: a pattern that begins with blanks is slow on a long run of them."""
    while at < len(text) and text[at] in " \t":
        at += 1
    return at


def _closing_line(text, at, word, dashed):
    """(start, end) of the first line from `at` on that closes a here-document: the word alone, behind tabs where the `<<-` form allows them."""
    while at < len(text):
        stop = text.find("\n", at)
        stop = len(text) if stop < 0 else stop
        if text.endswith(word, at, stop):
            lead = text[at:stop - len(word)]
            if not lead or dashed and len(lead) <= 40 and not lead.strip("\t"):
                return at, stop
        at = stop + 1
    return None


_PRINTER = re.compile(r"""(?:(?:then|do|else)[ \t]+)?[@\-+]{0,3}(?:echo|printf|log|log_\w{1,20}|info|warn|warning|error|say|die|print|note|debug|success)(?![\w.\-/])""")
_GIVEN_A_TEXT = re.compile(r"""(?:(?:export|local|readonly|declare|typeset)[ \t]+(?:-\w{1,8}[ \t]+)?)?([A-Za-z_]\w{0,60})=[ \t]*""")
_A_VARIABLE_RUN = re.compile(r"""(?:(?:\A|[;&|\n(]|\bdo\b|\bthen\b|\beval\b|[ \t]-c\b|<<<|(?<![\w.\-])(?:source|bash|sh|zsh|dash|ksh|python3?|node|ruby|perl)(?:[ \t]+-\w{1,12}){0,4})"""
                             r"""[ \t]*["']?\$\{?(\w{1,60}))"""
                             r"""|(?<![\w.\-$])for[ \t]+\w{1,60}[ \t]+in[ \t]+[^;\n]{0,200}?\$\{?(\w{1,60})"""
                             r"""|(?:\$\{?(\w{1,60})[^;\n|]{0,40}\|[ \t]*(?:sudo[ \t]+)?(?:bash|sh|zsh|dash|ksh|xargs|parallel)\b)""")
_PIPED_TO_A_SHELL = re.compile(r"""\|[ \t]*(?:sudo[ \t]+|env[ \t]+)?(?:[\w./\-]{0,60}/)?(?:bash|sh|zsh|dash|ksh|xargs|parallel|python3?|node|ruby|perl|source)(?![\w.\-])""")
_HEAD_OF_A_STAGE = re.compile(r"""[ \t]*(?:(?:then|do|else|sudo)[ \t]+|\{[ \t]*|[\w\-]{1,60}[ \t]*\(\)[ \t]*\{?[ \t]*|[A-Za-z_]\w{0,60}=["']?(?![\w$(`"'])|>&?[ \t]*[\w./\-]{1,200}[ \t]*)*[@]?([^\s;&|<>"'`()]{0,60})""")


def _only_read(inside):
    """True when every program in `inside`, the text of a substitution or of the line that opens a here-document, is one that runs nothing."""
    if len(inside) > 2000:
        return False
    plain = re.sub(r""""[^"$`]{0,400}"|'[^']{0,400}'""", '""', inside)
    plain = re.sub(r"<<-?[ \t]*\\?[\"']?\w{1,40}[\"']?|[0-9]?>&[0-9\-]|&>", " ", plain)
    for stage in re.split(r"[;&|\n]+|\$\(|`", plain):
        stage = stage.strip(' \t)"\'')
        if not stage:
            continue
        head = _HEAD_OF_A_STAGE.match(stage).group(1)
        if head == "xargs":
            rest = [w for w in stage.split("xargs", 1)[1].split() if not w.startswith("-")]
            head = rest[0] if rest else "echo"
        if head and head not in _RUNS_NOTHING or "-exec" in stage.split():
            return False
    return True


def _text_spans(text, every=False, printed=False):
    """The places of a shell text, as (start, end), that hold names which are not run there. With `every`: all that stands in quotes, in a here-document
    or in a group, whatever takes it. With `printed`: also the quoted text of any program that runs nothing."""
    spans, bodies, groups = [], [], []          # groups: (where its inside starts, is it a value that is kept) for each `(` or `$(` that is open
    run = piped = None                          # the variables that are run somewhere and the places a pipe hands on to a shell, read once when first needed
    at, seg, quote, opened, seg_before, tick = 0, 0, "", 0, 0, -1

    def kept_is_run(name):
        nonlocal run
        if run is None:
            run = {a or b or c for a, b, c in _A_VARIABLE_RUN.findall(text)}
        return name in run

    for _ in range(40000):
        m = _TEXT_MARK.search(text, at)
        if not m:
            break
        at, got = m.end(), m.group(0)
        if quote == "'":                                   # nothing is special in here but the quote that ends it; `$'...'` also has `\'`
            if got[0] == "\\" and text[opened - 2:opened - 1] == "$":
                continue
            if got != "'":
                at = m.start() + 1
                continue
        if got[0] in "\\>&" and len(got) > 1 or got[0] == "#" and not quote:
            continue
        if quote == '"' and got not in ('"', "$(", "`"):
            at = m.start() + 1
            continue
        if got in "\"'":
            if not quote:
                quote, opened, seg_before = got, m.end(), seg
                continue
            if got != quote:
                continue
            quote = ""
            if every:
                spans.append((opened, m.start()))
                continue
            if got == '"' and (text.find("$(", opened, m.start()) >= 0 or text.find("`", opened, m.start()) >= 0):
                ran = [a or b for a, b in _SUBSTITUTED.findall(text, opened, m.start())]
                if not ran or not all(map(_only_read, ran)):
                    continue
            first = _past_blanks(text, seg_before)
            kept = _GIVEN_A_TEXT.fullmatch(text, first, opened - 1)
            if (kept and not kept_is_run(kept.group(1)) or _PRINTER.match(text, first)
                    or printed and not kept and text[seg_before:opened - 1].strip() and _only_read(text[seg_before:opened - 1])):
                stop = text.find("\n", at)
                if piped is None:                      # read once: a search per quoted text would read one long line again for each
                    piped = [p.start() for p in _PIPED_TO_A_SHELL.finditer(text)]
                i = bisect.bisect_left(piped, at)
                if i == len(piped) or 0 <= stop < piped[i]:
                    spans.append((opened, m.start()))
            continue
        if got == "$(" or got == "`" and tick < 0:
            value = re.search(r"""(?:\A|[;&|\n({ \t])([A-Za-z_]\w{0,60})\+?=\(?["']?\Z""", text[max(0, m.start() - 80):m.start()])
            groups.append((m.end(), value, quote, seg))
            if got == "`":
                tick = len(groups)
            quote, seg = "", m.end()
            continue
        if got == "`" or got == ")":
            if got == "`":
                del groups[tick:]
                tick = -1
            if not groups:
                seg = at
                continue
            start, value, quote, seg = groups.pop()
            if every or value and _only_read(text[start:m.start()]) and not kept_is_run(value.group(1)):
                spans.append((start, m.start()))
            continue
        if got.startswith("<<"):
            if text[max(0, m.start() - 40):m.start()].count("((") == 0:
                bodies.append((m.group(2), bool(m.group(1)) or "\\" in got, got.startswith("<<-"), seg, at))
            continue
        if got == "(":
            groups.append((at, False, quote, seg))
        if got == "\n" and bodies:
            line_end = m.start()
            for word, quoted, dashed, start, _after in bodies:
                end = _closing_line(text, at, word, dashed)
                stop = end[0] if end else len(text)
                body = text[at:stop]
                runs = not quoted and any(not _only_read(a or b) for a, b in _SUBSTITUTED.findall(body))
                if every or not runs and _only_read(text[start:line_end]):
                    spans.append((at, stop))
                at = end[1] if end else len(text)
            bodies = []
        seg = at
    return spans


def _without_text(text, spans):
    """`text` with what stands in `spans` blanked, its lines kept."""
    out, at = [], 0
    for start, end in sorted(spans):
        if end <= at:
            continue
        start = max(start, at)
        out.append(text[at:start])
        out.append(re.sub(r"[^\n]", " ", text[start:end]))
        at = end
    out.append(text[at:])
    return "".join(out)


def _is_shell_like(path):
    low = path.lower()
    return low.endswith(_SHELL_EXT) or "." not in posixpath.basename(low) or low.endswith(".mk")


# A command line that begins with a pattern runs the first file the pattern finds. Which file that is, is not told here: a row says so. A pattern that
# begins with `./` or a variable is followed, and one in a quoted text, a here-document, a group or an arm of a `case` is not a command.
_BEGINS_WITH_A_PATTERN = re.compile(r"""^[ \t]*((?![\#\-.$~/])[\w./@+\-]{0,200}[*?][\w./@+\-*?]{0,200})(?=[ \t;&|<>]|$)""", re.M)


def _lines_that_begin_with_a_pattern(text):
    """The patterns of script files that begin a command line of a shell text."""
    found, spans = [], None
    for m in itertools.islice(_BEGINS_WITH_A_PATTERN.finditer(text), 200):
        word = m.group(1)
        head, _, last = word.rpartition("/")
        if not (_SCRIPT_ENDING.search(last) or last == "*" and head and not _PATTERN.search(head)):
            continue
        stop = text.find("\n", m.end())
        rest = text[m.end():len(text) if stop < 0 else stop]
        if ")" in rest and "(" not in rest.split(")", 1)[0] or text[max(0, m.start() - 2):m.start()] == "\\\n":          # a `case` arm, a line that goes on
            continue
        if spans is None:
            spans = _text_spans(text, every=True)
        if not any(start <= m.start(1) < end for start, end in spans) and word not in found:
            found.append(word)
    return found


# `while`, `until` or `elif` at the head of a line, or right behind the quote that opens a text
_LINE_OPENS_WITH_A_CONDITION = re.compile(r"""(?m)(?:^|(?<=["']))[ \t]*(?=(?:while|until|elif)[ \t])""")
# the word that closes a condition: `; do`, `; then`, or one of them at the head of a line a little further down
_CONDITION_IS_CLOSED = re.compile(r"(?:[^\n]{0,300}\n){0,3}?[^\n]{0,300}?(?:;|\n)[ \t]*(?:do|then)(?![\w\-])")
# a here-document that `cat` only prints: the line holds nothing else
_PRINTED_BLOCK = re.compile(r"""(?m)^[ \t]*cat[ \t]*(?:>&2[ \t]*)?<<-?[ \t]*(\\?["']?)([A-Za-z_]\w{0,40})["']?[ \t]*(?:>&2[ \t]*)?$""")


def _printed_blocks(text):
    """The bodies, as (start, end), of the here-documents that `cat` only prints and that stand in no group, substitution or quoted text."""
    found, spans = [], None
    for m in itertools.islice(_PRINTED_BLOCK.finditer(text), 200):
        end = re.compile(r"^\t{0,40}" + re.escape(m.group(2)) + r"$", re.M).search(text, m.end())
        start, stop = m.end(), end.start() if end else len(text)
        if not m.group(1) and ("$(" in text[start:stop] or "`" in text[start:stop]):
            continue                                          # what a substitution in it runs is a command
        if spans is None:
            spans = _text_spans(text, every=True)
        if not any(a <= m.start() < b for a, b in spans):
            found.append((start, stop))
    return found


def _no_condition_in_a_text(text):
    """`text` with a `:` before each `while`, `until` or `elif` that is a word of a sentence, so that what follows it is not read as a command. A
    sentence is surely not run: it is printed by `cat` as a here-document, or it stands in a text that is printed or kept and no `do` or `then`
    closes it. In a group, a substitution, a function or a text handed to a shell the word stays what it is."""
    places = [m.end() for m in _LINE_OPENS_WITH_A_CONDITION.finditer(text)]
    if not places:
        return text
    blocks = _printed_blocks(text)
    starts = [p for p in places if any(a <= p < b for a, b in blocks)]
    open_ones = [p for p in places if p not in set(starts) and not _CONDITION_IS_CLOSED.match(text, p)]
    if open_ones:
        spans, at = sorted(_text_spans(text, printed=True)), 0
        end = 0                                           # the furthest end of the spans that begin before the place
        for place in open_ones:
            while at < len(spans) and spans[at][0] <= place:
                end, at = max(end, spans[at][1]), at + 1
            if place < end:
                starts.append(place)
    if not starts:
        return text
    starts.sort()
    return ": ".join(text[a:b] for a, b in zip([0] + starts, starts + [len(text)]))


# what opens a command that goes on below its line: `$(`, and the quote handed to `sh -c` or `trap`
_OPENER = re.compile(r"""\$\((?!\()|<\(|(?<![\w-])(?:-c|trap(?:[ \t]+--)?)[ \t]+(["'])""")
_CASE_IN_A_SUBSTITUTION = re.compile(r"\$\([ \t]*case\b[\s\S]{0,600}?\besac\b")
_ARM = re.compile(r"((?:\bin|;;&?|;&)\s+)(?=[^()\s;][^()\n;]{0,60}\))")


def _as_commands_stand(text):
    """`text` written so that each command starts where the readers look for one: what follows an opener that its line does not close goes on a line
    of its own, and the patterns of a `case` inside `$( )` take the `(` that the shell also allows, so their `)` does not close the substitution."""
    if "$(" in text and "case" in text:
        text = _CASE_IN_A_SUBSTITUTION.sub(lambda m: _ARM.sub(r"\1(", m.group(0)), text)
    if "$(" not in text and "<(" not in text and "-c" not in text and "trap" not in text:
        return text
    lines = text.split("\n")
    for n, line in enumerate(lines):
        last = None
        for last in _OPENER.finditer(line):
            pass
        if last is None:
            continue
        rest = line[last.end():]
        stays_open = last.group(1) not in rest if last.group(1) else rest.count("(") >= rest.count(")")
        if stays_open and rest.strip():
            lines[n] = line[:last.end()] + "\n" + rest
    return "\n".join(lines)


def _where(name):
    """A name and the place it is looked up in: two readings name one thing only when both are the same."""
    return str(name), getattr(name, "cwd", None), getattr(name, "also", None)


def _add_the_released(gathered, released):
    """Put what the reading of the lines as they are written names beside what the reading of the parted lines names. Nothing is taken away: a word
    only one reading takes for data stays as the parted lines have it, and what either hands to a program is held."""
    interpreted = released.interprets - {str(name) for name in gathered.files}
    for have, more in ((gathered.files, released.files), (gathered.targets, released.targets), (gathered.py_modules, released.py_modules),
                       (gathered.words, released.words), (gathered.finds, released.finds)):
        seen = {_where(item) if isinstance(item, str) else item for item in have}
        have += [item for item in more if (_where(item) if isinstance(item, str) else item) not in seen]
    seen = {(tool, _where(script)) for tool, script in gathered.scripts}
    gathered.scripts += [(tool, script) for tool, script in released.scripts if (tool, _where(script)) not in seen]
    for have, more in ((gathered.not_followed, released.not_followed), (gathered.cut, released.cut)):
        seen = set(have)
        have += [item for item in more if item not in seen]
    for name, language in released.runs.items():
        _note_run(gathered.runs, name, language)
    for name, runs in released.starred.items():
        _star(gathered.starred, name, runs)
    gathered.held |= released.held
    gathered.launched |= released.launched
    gathered.interprets |= interpreted
    gathered.untold = gathered.untold or released.untold


def run_under_names(path, text, again=False, as_written=False):
    """Everything a run-under file names: a Named gathered over its command lines, and its code names (imports and requires). Where a script is read
    with some of its lines parted (`_as_commands_stand`), it is also read as it is written, and that reading only adds."""
    gathered = Named()
    carry = not path.lower().endswith((".json", ".jsonc", ".toml"))          # the lines of a script run one after the other; the hooks of a settings file do not
    cwd = None
    moved = False
    shell = carry and _is_shell_like(path)
    stood = _as_commands_stand(text) if shell and not as_written else text
    lines = command_strings(path, _no_condition_in_a_text(stood) if shell else text)          # a printed sentence is no command in either reading
    lines = [_without_patterns(line) for line in lines]
    meant = []                                             # the patterns a line hands to a program
    names = _HeldNames()                                   # a list one line keeps is run by a line below it
    fed = _words_fed_to_a_program(lines) if carry else ()          # also what a loop reads and runs, on the lines below it
    for line, own in [(line, True) for line in lines] + [(line, False) for line in (_joined(lines) if carry else ())]:
        got = command_names(line, cwd if own else None)
        if own and carry:
            finds, untold = names.read(line, cwd)
            got.finds += [find for find in _placed_finds(got, finds) if find not in got.finds]
            if untold and not got.untold:                  # a list kept on one line and run on another, from a place that is not told: said
                got.not_followed.append(_UNTOLD_FIND)
        if not own:                                        # a command over several lines: only what it hands to a program is new
            got.scripts, got.targets, got.py_modules, got.not_followed = [], [], [], []
            got.files = [name for name in got.files if name not in gathered.files]
        elif carry:
            cwd = got.cwd_out
        moved = moved or own and got.cwd_out is not None
        for name, runs in got.starred.items():
            _star(gathered.starred, name, runs)
        # a command over several lines starts with no place of its own: its find is taken only where no line of the file changed folder
        gathered.untold = gathered.untold or got.untold
        gathered.finds += [find for find in got.finds if (own or not moved or find.cwd is not None) and find not in gathered.finds]
        run_here = _files_of(line, got)
        gathered.files += run_here
        stars = [name for name in run_here if name in got.runs and _a_pattern_of_files(name, line)]          # the files it means are looked up with the words
        meant += [name for name in stars if name not in meant]
        gathered.held |= got.held & set(stars)
        gathered.scripts += got.scripts
        gathered.targets += got.targets
        gathered.py_modules += got.py_modules
        gathered.not_followed += got.not_followed
        gathered.cut += [x for x in got.cut if x not in gathered.cut]
        gathered.launched.update(got.runs)
        gathered.interprets |= got.interprets
        gathered.launched.update(_launched_words(line, got.words))
        for name, language in _runs_of(line, got):
            ending = posixpath.splitext(name)[1].lower()          # a file whose ending says no language: the program that runs it does
            if language != "other" and (not ending or language != "direct" and ending not in CODE_EXT):
                _note_run(gathered.runs, name, language)
        if carry and _FEEDS_IN_A_SCRIPT.search(line):
            handed = [w for w in got.words if (not w.lower().endswith(_NEVER_A_PROGRAM) or w in _data_fed(line, got.words)) and (w != "*" or _hands_a_star(line))]
            gathered.words += [w for w in handed if w not in gathered.words]
            gathered.held |= got.held & set(handed)
            gathered.data |= got.data & set(handed)
            for word in _fed_to_a_shell(line, handed):
                _note_run(gathered.runs, word, "sh")
        elif fed:
            for word in _handed_on(line, got.words, fed):
                gathered.launched.add(word)
                if word not in gathered.words:
                    gathered.words.append(word)
                if posixpath.splitext(word)[1].lower() not in CODE_EXT:
                    _note_run(gathered.runs, word, "sh")
    if carry and not again and _is_shell_like(path):
        gathered.not_followed += [f"{word} (a line that begins with a pattern)"[:MAX_NAME_CHARS] for word in _lines_that_begin_with_a_pattern(text)]
    made = not all(name in text for name in gathered.files)          # a name no line spells: a loop may have put it together
    if (meant or made) and not again and _is_shell_like(path):
        spans = _text_spans(text)
        made = made and any("$" in text[start:end] and "for" in text[start:end] for start, end in spans)
        if spans and (meant or made):        # a pattern, and a path a loop in a text puts together, count only if they stand once the text is taken away
            read = run_under_names(path, _without_text(text, spans), True)
            meant = [name for name in meant if name in read.words]
            if made:
                gathered.files = [name for name in gathered.files if name in text or name in read.files]
    meant += [name.replace("**/", "") for name in meant if "**/" in name]             # `**/` also means no folder at all (globstar, zsh)
    gathered.words += [name for name in meant if name not in gathered.words]
    if stood != text:
        read_once = _LINES_READ[0]                        # the second reading takes none of the room of the later lines
        _add_the_released(gathered, run_under_names(path, text, again, as_written=True))
        _LINES_READ[0] = read_once
    low = path.lower()
    if not low.endswith((".json", ".jsonc", ".toml")):
        gathered.code_files += code_names(path, text)
    return gathered


# --- package.json and the Makefile ----------------------------------------------------------------------------------------------------------

def _no_mark(text):
    """The text without a byte order mark at its start: npm takes it off before it reads."""
    return text[1:] if text.startswith("\ufeff") else text


def parses_as_package(text):
    """False when a package.json cannot be read as JSON: a run that enters it then has an unread file."""
    try:
        json.loads(_no_mark(text))
    except (ValueError, RecursionError):
        return False
    return True


def _scripts_run(body, runner, script):
    """The package scripts a runner's command runs for one name. npm and pnpm restart a package that has no `restart` script by running its `stop` and
    `start` (`npm help restart`)."""
    if script == "restart" and runner.rstrip(_MAYBE) in ("npm", "pnpm") and body and package_script(body, script) is None:
        return [name for name in ("stop", "start") if package_script(body, name) is not None] or [script]
    return [script]


def package_script(text, name):
    """The command a package.json runs for script `name` (and its pre and post scripts joined), or None when there is none."""
    try:
        scripts = json.loads(_no_mark(text)).get("scripts")
    except (ValueError, RecursionError, AttributeError):
        return None
    if not isinstance(scripts, dict):
        return None
    parts = [scripts.get(k) for k in ("pre" + name, name, "post" + name)]
    parts = [p for p in parts if isinstance(p, str)]
    return _chain(parts, " && ") if parts and isinstance(scripts.get(name), str) else None


def script_lines(text, name):
    """[(line, command)] of package.json script `name` and its pre and post scripts, the line being that of its key."""
    try:
        scripts = json.loads(_no_mark(text)).get("scripts")
    except (ValueError, RecursionError, AttributeError):
        return []
    if not isinstance(scripts, dict):
        return []
    at = max(text.find('"scripts"'), 0)
    out = []
    for key in ("pre" + name, name, "post" + name):
        command = scripts.get(key)
        if isinstance(command, str):
            found = re.compile(re.escape(json.dumps(key)) + r"\s*:").search(text, at)
            out.append((text.count("\n", 0, found.start()) + 1 if found else 1, command))
    return out


_MAKE_RULE = re.compile(r"^([A-Za-z0-9_.\-/%$(){}][^\t:=#]*)::?(?![:=])(.*)$")
_MAKE_CONDITION = re.compile(r"(?:ifeq|ifneq|ifdef|ifndef|else|endif)\b")
_MAKE_VARIABLE = re.compile(r"\$[({](?:MAKE)[)}]")
MAX_MAKE_RULES = 200
_MAKE_RECIPE_PREFIX = re.compile(r"^(?:override[ \t]+)?\.RECIPEPREFIX[ \t]*:{0,3}=[ \t]*(\S?)")
_MAKE_ASSIGNMENT = re.compile(r"^ *(?:(?:export|override|private)[ \t]+)*([A-Za-z_][A-Za-z0-9_.\-]*)[ \t]*(\+|\?|!|:{1,3})?=[ \t]*(.*)$")
_MAKE_ONE_VARIABLE = re.compile(r"^\$[({]([A-Za-z_][A-Za-z0-9_.\-]*)[)}]$")
_MAKE_SHELL = re.compile(r"\$([({])shell[ \t]")
_MAKE_INCLUDE = re.compile(r"^ *(?:-include|sinclude|include)[ \t]+(.*)$")
MAX_MAKE_VALUES = 10                        # values one variable is given that are all read (each side of a condition)
MAX_MAKE_EXPANDED = 200                     # recipe lines and $(shell ...) commands a Makefile gives beside the ones that are written out
MAX_MAKE_SHELL_CHARS = 2000
MAX_MAKE_INCLUDES = 20


@functools.lru_cache(maxsize=4)                # one Makefile is asked for each target a command names: it is read once, not once per target
def _make_lines(text):
    """((line number, line), ...) of a Makefile, a line that ends with a backslash joined to the ones it continues on."""
    out, held, start = [], [], 0
    for no, line in _reader.numbered(text):          # the number a person reads; the lines are parted as before
        if held:
            line = line.lstrip("\t ")
        else:
            start = no
        if (len(line) - len(line.rstrip("\\"))) % 2:
            held.append(line[:-1])
            continue
        out.append((start, " ".join(held + [line]) if held else line))
        held = []
    if held:
        out.append((start, " ".join(held)))
    return tuple(out)


_DEFAULT_GOAL = re.compile(r"^\.DEFAULT_GOAL[ \t]*(?::{0,3}|\?)=[ \t]*(\S+)")


def _make_rules(text):
    """[(names, prerequisites, [(line, recipe line)])] of a Makefile, in file order. A comment, a blank line or a condition inside a recipe does not end it."""
    rules, recipe, prefixes = [], None, ()     # every recipe prefix the file declares: whether make takes a declaration cannot be told from here

    def keep(no, line):
        line = _MAKE_VARIABLE.sub("make", line.strip().lstrip("@-+").strip())
        if line and not line.startswith("#"):
            recipe.append((no, line))

    for no, line in _make_lines(text):
        if line.startswith("\t") or line.startswith(prefixes):          # a tab line is a recipe line whatever else is declared
            if recipe is not None:
                keep(no, line[1:])
            if line.startswith("\t") or _MAKE_RULE.match(line) is None:     # a declared letter does not hide a rule line that starts with it
                continue
        m = _MAKE_RECIPE_PREFIX.match(line)
        if m:
            prefixes += (m.group(1),) if m.group(1) else ()
            continue
        head = line.strip()
        if not head or head.startswith("#") or _MAKE_CONDITION.match(head):
            continue
        m = None if line.startswith(" ") else _MAKE_RULE.match(line)
        if m is None:
            recipe = None
            continue
        rest, _sep, first = m.group(2).partition(";")
        recipe = []
        rules.append((m.group(1).split(), rest.split("#", 1)[0].replace("|", " ").split(), recipe))
        if first:
            keep(no, first)
    return rules


def _make_values(text):
    """{variable: the values a Makefile gives it, whichever side of a condition it stands in}; one value past MAX_MAKE_VALUES is kept, so that
    the reader of them can say it stopped."""
    values = {}
    for _no, line in _make_lines(text):
        m = None if "=" not in line or line.startswith("\t") else _MAKE_ASSIGNMENT.match(line)
        if m is None or m.group(2) == "!":
            continue
        name, how, value = m.group(1), m.group(2), m.group(3).split("#", 1)[0].strip()
        have = values.setdefault(name, [])
        if how == "+" and have:
            if any(len(old) >= MAX_MAKE_SHELL_CHARS for old in have):
                _cuts.cut(_cuts.MAKE_SHELL_CHARS, MAX_MAKE_SHELL_CHARS)
            have[:] = [old + " " + value if len(old) < MAX_MAKE_SHELL_CHARS else old for old in have]
        elif value not in have and len(have) <= MAX_MAKE_VALUES:
            have.append(value)
    return values


def _make_expanded(lines, text):
    """The recipe lines, with a line that is one variable written as what the variable holds."""
    if not any(_MAKE_ONE_VARIABLE.match(line) for _no, line in lines):
        return lines
    values, out, left = _make_values(text), [], MAX_MAKE_EXPANDED
    for no, line in lines:
        found = [line]
        for _depth in range(3):
            step = []
            for item in found[:MAX_MAKE_VALUES]:
                m = _MAKE_ONE_VARIABLE.match(item)
                got = values.get(m.group(1)) if m else None
                if got and len(got) > MAX_MAKE_VALUES:
                    _cuts.cut(_cuts.MAKE_VALUES, MAX_MAKE_VALUES)
                    got = got[:MAX_MAKE_VALUES]
                step += [_MAKE_VARIABLE.sub("make", value.lstrip("@-+").strip()) for value in got] if got else [item]
            if len(found) > MAX_MAKE_VALUES:
                _cuts.cut(_cuts.MAKE_VALUES, MAX_MAKE_VALUES)
            found = step
        if found != [line]:
            if len(found) > left:
                _cuts.cut(_cuts.MAKE_COMMANDS, MAX_MAKE_EXPANDED)
            found = found[:left]
            left -= len(found)
        out += [(no, item) for item in found if item]
    return out


def _make_shells(text):
    """[(line, command)] that make runs while it reads the file: `$(shell ...)` outside a recipe, and `NAME != command`."""
    if "shell" not in text and "!=" not in text:
        return []
    out = []
    for no, line in _make_lines(text):
        if line.startswith("\t") or line.lstrip().startswith("#"):
            continue
        given = _MAKE_ASSIGNMENT.match(line) if "!=" in line else None
        if given and given.group(2) == "!":
            out.append((no, given.group(3)))
        for m in _MAKE_SHELL.finditer(line):
            opening, closing, depth = m.group(1), ")" if m.group(1) == "(" else "}", 1
            part = line[m.end():m.end() + MAX_MAKE_SHELL_CHARS]
            for end, char in enumerate(part):
                depth += (char == opening) - (char == closing)
                if not depth:
                    part = part[:end]
                    break
            else:
                if len(line) > m.end() + MAX_MAKE_SHELL_CHARS:
                    _cuts.cut(_cuts.MAKE_SHELL_CHARS, MAX_MAKE_SHELL_CHARS)
            if len(out) >= MAX_MAKE_EXPANDED:
                _cuts.cut(_cuts.MAKE_COMMANDS, MAX_MAKE_EXPANDED)
                return out
            out.append((no, part))
    return out


def make_includes(text):
    """The files a Makefile includes by a name that is written out."""
    out = []
    for _no, line in _make_lines(text):
        m = None if "include" not in line or line.startswith("\t") else _MAKE_INCLUDE.match(line)
        if m:
            out += [word for word in m.group(1).split("#", 1)[0].split() if not any(c in word for c in "$*?")]
    if len(out) > MAX_MAKE_INCLUDES:
        _cuts.cut(_cuts.MAKE_INCLUDES, MAX_MAKE_INCLUDES)
    return out[:MAX_MAKE_INCLUDES]


@functools.lru_cache(maxsize=4)
def _make_index(text):
    """(name -> (prerequisites, recipe lines), the pattern rules, the first target, the default goal) of a Makefile. Shared by every target: read, never changed."""
    by_name, patterns, first = {}, [], None
    for names, needs, recipe in _make_rules(text):
        for name in names:
            if "%" in name:
                patterns.append((*name.split("%", 1), recipe))
                continue
            if first is None and not name.startswith("."):
                first = name
            have = by_name.setdefault(name, ([], []))
            have[0].extend(needs)
            have[1].extend(recipe)
    goal = None
    for _no, line in _make_lines(text):
        m = _DEFAULT_GOAL.match(line)
        if m:
            goal = m.group(1)
    return by_name, patterns, first, goal


def _make_walk(text, target):
    """(recipe lines of `target` and of its prerequisites, in the order make runs them; what of them cannot be told). The lines are None when no rule
    names the target ("" is the first target of the file)."""
    by_name, patterns, first, goal = _make_index(text)
    if not target and goal and "$" in goal:
        return [], [f"{goal} (a default goal named by a variable)"]
    wanted = target or goal or first
    made = []                                                  # the recipes of the pattern rules that can make the target itself
    if wanted and not by_name.get(wanted, ((), ()))[1]:
        made = [item for head, tail, recipe in patterns if len(wanted) > len(head) + len(tail) and wanted.startswith(head) and wanted.endswith(tail)
                for item in recipe]
    if wanted not in by_name and not made:
        return None, []
    lines, untold, seen = [], [], set()
    stack = [(wanted, False)] if wanted in by_name else []
    while stack:
        name, ready = stack.pop()
        if ready:
            lines.extend(by_name[name][1])
            continue
        if name in seen or len(seen) >= MAX_MAKE_RULES:
            continue
        seen.add(name)
        stack.append((name, True))
        for need in reversed(by_name[name][0]):
            if "$" in need:
                untold.append(f"{need} (a prerequisite named by a variable)")
            elif need in by_name:
                stack.append((need, False))
            elif any(len(need) > len(head) + len(tail) and need.startswith(head) and need.endswith(tail) for head, tail, _recipe in patterns):
                untold.append(f"{need} (a prerequisite made by a pattern rule)")
    if len(seen) >= MAX_MAKE_RULES:
        untold.append(f"{wanted} (the prerequisites past the {MAX_MAKE_RULES}th are not read)")
        _cuts.cut(_cuts.PREREQUISITES, MAX_MAKE_RULES)
    return _make_shells(text) + _make_expanded(lines + made, text), untold


def make_recipe_lines(text, target):
    """[(line, recipe line)] of Makefile `target` and of its prerequisites, or None when no rule names it."""
    return _make_walk(text, target)[0]


def make_recipe(text, target):
    """The recipe of Makefile `target` and of its prerequisites as one text, or None when the Makefile has no such target."""
    got = make_recipe_lines(text, target)
    return None if got is None else "\n".join(line for _no, line in got)


# --- resolving a name to a file of the folder -------------------------------------------------------------------------------------------------

_SCRIPT_ENDS = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1")     # what a missing file is called a script by
_CODE_TAILS = ("", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", "/index.js", "/index.ts")     # what a code name is tried with


# ending -> (where, the bytes that stand there) pairs, all of which a picture, font, sound, film or PDF of that kind opens with
_MEDIA_BYTES = {
    "png": (((0, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"),),),
    "jpg": (((0, b"\xff\xd8\xff"),),),
    "gif": (((0, b"GIF87a"),), ((0, b"GIF89a"),)),
    "webp": (((0, b"RIFF"), (8, b"WEBP")),),
    "bmp": (((0, b"BM"), (6, b"\x00\x00\x00\x00")),),
    "ico": (((0, b"\x00\x00\x01\x00"),),),
    "tif": (((0, b"II*\x00"),), ((0, b"MM\x00*"),)),
    "avif": (((4, b"ftyp"),),), "heic": (((4, b"ftyp"),),),
    "woff": (((0, b"wOFF"),),), "woff2": (((0, b"wOF2"),),), "otf": (((0, b"OTTO"),),),
    "ttf": (((0, b"\x00\x01\x00\x00"),), ((0, b"true\x00"),)),
    "mp3": (((0, b"ID3"), (4, b"\x00")), ((0, b"\xff\xfb"),), ((0, b"\xff\xf3"),), ((0, b"\xff\xf2"),)),
    "wav": (((0, b"RIFF"), (8, b"WAVE")),), "avi": (((0, b"RIFF"), (8, b"AVI ")),),
    "ogg": (((0, b"OggS\x00"),),), "flac": (((0, b"fLaC\x00"),),),
    "m4a": (((4, b"ftyp"),),), "mp4": (((4, b"ftyp"),),), "m4v": (((4, b"ftyp"),),), "mov": (((4, b"ftyp"),), ((4, b"moov"),)),
    "webm": (((0, b"\x1a\x45\xdf\xa3"),),), "mkv": (((0, b"\x1a\x45\xdf\xa3"),),),
    "pdf": (((0, b"%PDF-"),),),
    "spv": (((0, b"\x03\x02\x23\x07\x00"), (7, b"\x00")),),       # a compiled shader: nothing starts it; where a command handles it, its lines are judged
}
_MEDIA_BYTES["jpeg"], _MEDIA_BYTES["tiff"] = _MEDIA_BYTES["jpg"], _MEDIA_BYTES["tif"]


def is_media(rel, data):
    """Whether a file has the ending of a picture, font, sound, film or PDF and the first bytes of that kind."""
    ways = _MEDIA_BYTES.get(posixpath.splitext(rel.lower())[1][1:], ())
    return any(all(data[at:at + len(want)] == want for at, want in way) for way in ways)


_LONG_LINE = 4000                  # grade_checks.SCRIPT_MAX_LINE_CHARS
_CONTROL_BYTES = bytes((*range(1, 9), 11, 12, *range(14, 32), 127))
_END_A_LINE = bytes.maketrans(_CONTROL_BYTES, b"\n" * len(_CONTROL_BYTES))


def media_text(data):
    """The lines a shell would take from a file that holds other bytes too: a zero byte is passed over, as a shell passes over it, and any other
    control byte ends a line. What is left of a real picture is scraps that order nothing. A line too long for the script reader is also cut at its bytes
    that are no text, which no command holds: a run of sound is not a long line, and what stands before it is still read."""
    lines = []
    for line in data.translate(_END_A_LINE, b"\x00").decode("utf-8", errors="replace").split("\n"):
        lines.extend(line.split("\ufffd") if len(line) >= _LONG_LINE else (line,))
    return "\n".join(lines)


_HOLDS_A_COMMAND = re.compile(r"[ -~\t]{6}|^[ \t]*[A-Za-z_]\w*=[ -~]")


_COMMENT_TAIL = re.compile(r"(?:^|(?<=[ \t]))#.*")


def _longest_closed(lines):
    """How many of the lines, from the first on, stand together with every quote and bracket closed."""
    seen, whole = dict.fromkeys("\"'`()[]{}", 0), 0
    for k, line in enumerate(lines, 1):
        line = _COMMENT_TAIL.sub("", line)                  # a mark in a comment opens nothing
        for mark in seen:
            seen[mark] += line.count(mark)
        if not any(seen[mark] % 2 for mark in "\"'`") and all(seen[a] <= seen[b] for a, b in ("()", "[]", "{}")):
            whole = k
    return whole


def media_commands(lines, limit):
    """The lines of `media_text` that can hold a command, for the reader that takes a text as one script and stops at `limit` bytes. A line is cut at its
    first byte that is no text. Lines that stand together are kept when their quotes and brackets close: an open one in the scraps of a real picture is
    not to swallow the commands beside it, and a shell runs no command whose quote stays open. A line left out stands empty where that fits."""
    kept, block = [], []

    def close():
        whole = _longest_closed(block)
        rest = block[whole:]
        tail = _longest_closed(rest[::-1])                  # the scraps can stand before the commands or after them
        middle = [line if _longest_closed([line]) else "" for line in rest[:len(rest) - tail]]
        kept.extend(block[:whole] + middle + rest[len(rest) - tail:])
        block.clear()

    for line in lines.split("\n"):
        clean = line.split("\ufffd", 1)[0]
        if _HOLDS_A_COMMAND.search(clean) or clean == line and clean.strip() and clean.isprintable():
            block.append(clean)
            if clean == line:
                continue
            close()
        else:
            close()
            kept.append("")
    close()
    data = "\n".join(kept).encode("utf-8")
    return data if len(data) <= limit else "\n".join(line for line in kept if _HOLDS_A_COMMAND.search(line)).encode("utf-8")


def _by_its_own_name(name, target):
    """Whether a command names this file itself, and not the folder or the pattern it stands in. Letter case does not tell two names apart on every disk."""
    return posixpath.basename(target).lower() == posixpath.basename(name.replace("\\", "/").rstrip("/")).lower()


_ADDRESS = re.compile(r"\b[A-Za-z][A-Za-z0-9+.\-]{1,20}://\S+")
_QUOTED_BESIDE = re.compile(r"""["'`][ \t]*[,+/][ \t]*["'`]""")          # two quoted pieces of one path side by side
_QUOTE_AT_SLASH = re.compile(r"""(?<=/)["'`]|["'`](?=/)""")
_PATH_LIKE = re.compile(r"[\w.\-@~$+{}%/]+")
_MODULE_BY_NAME = re.compile(r"(?:^[ \t]*(?:from|import)[ \t]+|(?<![\w\-])-m[ \t]+)([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)", re.M)
# what stands before a folder that is gone into, and before a quoted folder name
_GONE_INTO = r"""(?:\bcd[ \t]+|\bPYTHONPATH=|(?<![\w\-])(?:-C|--prefix|--directory|--cwd|--dir|--project|--manifest-path|--from|--path)(?:[ \t=]+|["'][ \t]*,[ \t]*))["']?(?:\./)?"""


_ONLY_SHOWN = re.compile(r"""^[ \t]*(?:(?:#(?![A-Za-z_]\w*[ \t]*[=(;])|//)[^\n]*|@?-?(?:echo|printf)[ \t](?:[^|&;<>`$\n]|\$(?!\())*(?<!\\))$""", re.M)   # a comment, or words only printed


class Spelled:
    """The folders a submodule list names that hold no files, found in the text of what runs, however the path to them is put together."""

    MOST_LOOKS = 5_000_000          # parts of paths looked at in one run, times the lengths looked for: past it every folder counts as held (in doubt, D)
    # a name of one part is an ordinary word too: it counts as a path (below), after what goes into a folder, or in quotes of its own
    ONE_PART = re.compile(r"""%s([^"'`/ \t\n;&|()\[\]]+)(?=["'`/ \t\n;&|)\]]|$)|["'`]([^"'`/\n]{1,200})(?=["'`])""" % _GONE_INTO, re.M)

    def __init__(self, names):
        self.by_length = {}                 # number of parts -> {parts: the name}
        for name in names:
            parts = tuple(name.split("/"))
            self.by_length.setdefault(len(parts), {})[parts] = name
        self.looks = 0

    def held(self, text):
        """The names of the folders `text` holds the path of, as whole parts."""
        text = _ONLY_SHOWN.sub("", text)
        text = text + "\n" + "\n".join("./%s/" % name.replace(".", "/") for name in _MODULE_BY_NAME.findall(text) + _MODULE_BY_NAME.findall(_reader.python_lines(text)))
        text = _QUOTE_AT_SLASH.sub("", _QUOTED_BESIDE.sub("/", _ADDRESS.sub(" ", text.replace("\\", "/"))))
        out = set()
        for word in set(_PATH_LIKE.findall(text)):
            if "/" not in word:
                continue
            parts = [part for part in posixpath.normpath(word).split("/") if part not in ("", ".", "..")]
            at_first = 0
            while at_first < len(parts) and parts[at_first].startswith(("$", "{", "%")):
                at_first += 1                                   # a root held in a variable
            parts = parts[at_first:]
            self.looks += len(parts) * sum(self.by_length)
            if self.looks > self.MOST_LOOKS:
                return {name for names in self.by_length.values() for name in names.values()}
            for length, names in self.by_length.items():
                for at in range(1 if length == 1 else len(parts) - length + 1):
                    name = names.get(tuple(parts[at:at + length]))
                    if name:
                        out.add(name)
        single = self.by_length.get(1)
        if single:
            for match in self.ONE_PART.finditer(text):
                name = single.get((match.group(1) or match.group(2),))
                if name:
                    out.add(name)
        return out


class Resolver:
    """Resolves names against the folder. `exists(rel)` says whether `rel` is a plain file of the folder; `read(rel)` returns its text or None."""

    def __init__(self, exists, read, listdir=None):
        self.exists = exists
        self.read = read
        self.listdir = listdir          # names inside one folder of the project (None: a pattern matches nothing)
        self.link_leaves = lambda rel: False         # whether a link on the way to the name leads out of the folder (the folder's own reader says)
        self.is_link = lambda rel: False             # whether the name itself is a link (the folder's own reader says)
        self._names = {}                # folder -> its names, as true_case asked for them
        self._below = {}                # folder -> what `below` answered
        self._passed = {}               # folder -> the folders of installed packages it did not enter
        self._matched = {}              # pattern -> what `match` answered: the folder does not change under a run, and one pattern stands on many lines
        self.left_out_reason = lambda rel: None      # why a plain file that stands there is left out (the folder's own reader says); it is never opened
        self.compiled = lambda rel: False            # whether a compiled program stands there, by its first bytes (the folder's own reader says)
        self.media = {}                 # picture, font, sound, film or PDF by ending and first bytes -> its text lines (None: too long to be read whole)
        self.cut = set()                # files `read` gave only the first part of
        self.started = {}               # an included makefile -> the folders make was started in: its recipes run there, not beside it
        self.spelled = None             # the submodule folders with no files, to look for in the text of what runs (Spelled)

    def left_out(self, name, folders, tails=("",)):
        """Why the file a name means, looked for in `folders`, is left out (a left-out folder such as vendor, or --exclude), or None."""
        got = self.left_out_at(name, folders, tails)
        return got[1] if got else None

    def left_out_at(self, name, folders, tails=("",)):
        """(the file, why it is left out) for a name looked for in `folders`, or None."""
        if not _is_text_name(name):
            return None
        name = name.replace("\\", "/")
        for folder in folders:
            for tail in tails:
                rel = posixpath.normpath(posixpath.join(folder, name + tail))
                if rel.startswith("../") or rel == ".." or rel.startswith("/") or rel == ".":
                    continue
                got = self.left_out_reason(rel)
                if got:
                    return rel, got
        return None

    def link_out_at(self, name, folders, tails=("",)):
        """The name, looked for in `folders`, that a link on its way takes out of the folder, or None."""
        if not _is_text_name(name):
            return None
        name = name.replace("\\", "/")
        for folder in folders:
            for tail in tails:
                rel = posixpath.normpath(posixpath.join(folder, name + tail))
                if not (rel.startswith("../") or rel in (".", "..") or rel.startswith("/")) and self.link_leaves(rel):
                    return rel
        return None

    def packages_named(self, name):
        """The package.json files of the folder that carry the workspace name `name`. None of the folders npm installs into or that start with a dot is
        walked, and past the bound on names looked at the name counts as unknown."""
        if getattr(self, "_packages", None) is None:
            self._packages = self._package_names()
        return self._packages.get(name, [])

    def script_elsewhere(self, script):
        """True when a package.json of the folder has a script of this name, so a run of it is not called a run of a script that does not exist."""
        if getattr(self, "_packages", None) is None:
            self._packages = self._package_names()
        return any(package_script(self.read(rel) or "{}", script) is not None for rel in self._package_files)

    def _package_names(self):
        self._package_files = []
        found, folders, looked = {}, [""], 0
        while folders and self.listdir is not None:
            base = folders.pop(0)
            for leaf in sorted(self.listdir(base)):
                looked += 1
                if looked > MAX_GLOB_LOOKED:
                    return {}
                rel = posixpath.join(base, leaf) if base else leaf
                if leaf == "package.json" and self.exists(rel):
                    self._package_files.append(rel)
                    try:
                        name = json.loads(_no_mark(self.read(rel) or "")).get("name")
                    except (ValueError, RecursionError, AttributeError):
                        continue
                    if isinstance(name, str):
                        found.setdefault(name, []).append(rel)
                elif leaf != "node_modules" and not leaf.startswith(".") and not self.exists(rel):
                    folders.append(rel)
        return found

    gave_up = 0          # how often a lookup in the folder was answered with names left out

    def below(self, folder):
        """([(path from `folder`, name, whether a link there leaves the project)] of every file under it, True when the bound on names left some
        out). Asked once for a folder, so many finds cost one walk. A link to a folder is not followed, as find does not follow it."""
        if folder not in self._below:
            out, todo, looked, passed = [], [("", self.listdir(folder) if self.listdir else [])], 0, []
            while todo and looked <= MAX_WALK_NAMES:
                base, leaves_of = todo.pop()
                for leaf in leaves_of:
                    looked += 1
                    if looked > MAX_WALK_NAMES:
                        break
                    path = base + "/" + leaf if base else leaf
                    if leaf in (".git", "node_modules"):
                        if leaf == "node_modules" and self.listdir(posixpath.join(folder, path)):
                            passed.append(path)
                        continue
                    rel = posixpath.join(folder, path)
                    if self.link_leaves(rel):
                        out.append((path, leaf, True))
                    elif self.exists(rel):
                        out.append((path, leaf, False))
                    elif not self.is_link(rel):
                        inside = self.listdir(rel)
                        if inside:
                            todo.append((path, inside))
                        elif self.left_out_reason(rel):
                            out.append((path, leaf, self.left_out_reason(rel)))
            out.sort(key=lambda entry: entry[:2])
            self._passed[folder] = sorted(passed)
            self._below[folder] = (out, looked > MAX_WALK_NAMES)
        self.gave_up += self._below[folder][1]
        return self._below[folder]

    def not_entered(self, folder):
        """The folders of installed packages `below` met under `folder` and did not enter."""
        self.below(folder)
        return self._passed.get(folder, [])

    def match(self, pattern, deep=False, dot=False):
        """`_match`, asked of the folder once for each pattern. With `deep`, a `**` segment stands for any number of folders, none included; with
        `dot`, a star takes a name that starts with a dot as well, as the tool that reads the pattern does."""
        if (pattern, deep, dot) not in self._matched:
            self._matched[pattern, deep, dot] = self._match(pattern, deep=deep, dot=dot)
        files, cut = self._matched[pattern, deep, dot]
        self.gave_up += cut
        return list(files), cut

    def links_out_matching(self, pattern, folders):
        """The names the pattern means, in `folders`, that a link on the way takes out of the folder: a star takes them like any other file."""
        out = []
        for folder in folders:
            full = posixpath.normpath(posixpath.join(folder, pattern))
            if not (full.startswith(("../", "/")) or full in (".", "..")):
                out += [rel for rel in self._match(full, self.link_leaves)[0] if rel not in out]
        return out

    def _match(self, pattern, keep=None, deep=False, dot=False):
        """(the plain files of the folder that the pattern `pattern` (a relative path, `*` `?` `[..]` inside a name, never across a slash) matches, True when a bound of
        matches or of names looked at left some out)."""
        if self.listdir is None:
            return [], False
        current = [""]
        looked = 0
        segs = pattern.split("/")
        if deep and segs[-1] == "**":
            segs.append("*")
        for seg in segs:
            nxt = []
            if deep and seg == "**":
                waiting = [(base, 0) for base in current]
                seen = set(current)
                for base, depth in waiting:                  # the list grows while it is read: folder by folder, the nearest first
                    for name in self.listdir(base):
                        looked += 1
                        if looked > MAX_GLOB_LOOKED:
                            return [], True
                        rel = posixpath.join(base, name) if base else name
                        # far down, a linked folder is not walked into: a link back up the tree would be walked for ever
                        if rel not in seen and name != ".git" and (dot or not name.startswith(".")) and not (depth >= MAX_LINKED_DEPTH and self.is_link(rel)) and self.listdir(rel):
                            seen.add(rel)
                            waiting.append((rel, depth + 1))
                current = [base for base, _depth in waiting]
                continue
            for base in current:
                if not _PATTERN.search(seg):
                    nxt.append(posixpath.join(base, seg) if base else seg)
                    continue
                turned = seg.replace("[^", "[!")                 # most shells read `[^a]` as `[!a]`, some do not: both are taken
                for name in self.listdir(base):
                    looked += 1
                    if looked > MAX_GLOB_LOOKED:
                        return [], True
                    if (fnmatch.fnmatchcase(name, seg) or turned != seg and fnmatch.fnmatchcase(name, turned)) and (dot and name != ".git" or not name.startswith(".") or seg.startswith(".")):
                        nxt.append(posixpath.join(base, name) if base else name)
            current = nxt
        files = [rel for rel in current if (keep or self.exists)(rel)]
        return files[:MAX_GLOB_MATCHES], len(files) > MAX_GLOB_MATCHES

    def file(self, name, from_rel):
        """The relative path of the file a name means, or None. A name is looked for beside the file that holds it, then from the top of the
        folder; `./` and `../` are read from the file that holds the name."""
        if not _is_text_name(name):
            return None
        name = name.replace("\\", "/")
        bases = [posixpath.dirname(from_rel), ""] if not name.startswith(("./", "../")) else [posixpath.dirname(from_rel)]
        for base in bases:
            rel = posixpath.normpath(posixpath.join(base, name)) if base else posixpath.normpath(name)
            if rel.startswith("../") or rel == ".." or rel.startswith("/") or rel == ".":
                continue
            if self.exists(rel):
                return self.true_case(rel)
        return None

    def true_case(self, rel):
        """`rel` in the letter case the folder holds it in: a disk that ignores case answers to `HANDOFF.md` for `handoff.md`, and both are one file."""
        if self.listdir is None:
            return rel
        out = ""
        for part in rel.split("/"):
            names = self._names.get(out)
            if names is None:
                names = self._names[out] = self.listdir(out)
            if part not in names:
                same = [n for n in names if n.casefold() == part.casefold()]
                part = same[0] if len(same) == 1 else part
            out = posixpath.join(out, part) if out else part
        return out

    def folder_there(self, rel):
        rel = posixpath.normpath(rel)
        if rel == "." or rel == ".." or rel.startswith(("../", "/")):
            return False
        return not self.exists(rel) and bool(self.listdir and self.listdir(rel))

    def code(self, name, from_rel):
        """A code name: a relative file with the usual extensions tried, or `py:module` for a Python module beside the file or at the top."""
        if name.startswith("py:"):
            mod = name[3:]
            dots = len(mod) - len(mod.lstrip("."))
            parts = [p for p in mod.lstrip(".").split(".") if p]
            if not parts and dots:
                return None
            base = posixpath.dirname(from_rel)
            for _ in range(max(0, dots - 1)):
                base = posixpath.dirname(base)
            for start in ([base, ""] if base else [""]):
                stem = posixpath.join(start, *parts) if parts else start
                for cand in (stem + ".py", posixpath.join(stem, "__init__.py")):
                    cand = posixpath.normpath(cand)
                    if not cand.startswith("..") and self.exists(cand):
                        return cand
            return None
        got = self.file(name, from_rel)
        if got:
            return got
        for ext in (".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", "/index.js", "/index.ts"):
            got = self.file(name + ext, from_rel)
            if got:
                return got
        return None

    def code_in(self, name, folder):
        """The file a name means inside ONE folder of the project (`""` is the project folder), the usual extensions tried, or None."""
        if not _is_text_name(name):
            return None
        name = name.replace("\\", "/")
        for tail in _CODE_TAILS:
            rel = posixpath.normpath(posixpath.join(folder, name + tail))
            if rel.startswith("../") or rel == ".." or rel.startswith("/") or rel == ".":
                return None
            if self.exists(rel):
                return self.true_case(rel)
        return None

    def stands(self, rel):
        """(rel in the letter case of the disk, how) when a file stands there, else None. `how` is None for a plain file of the folder, LINK_LEAVES for
        a link that leads out, else why the file is left out."""
        rel = self.true_case(rel)
        if self.exists(rel):
            return rel, None
        if self.link_leaves(rel):
            return rel, LINK_LEAVES
        how = self.left_out_reason(rel)
        return None if how is None else (rel, how)

    def _runner_files_at(self, from_rel, names):
        """What stands under one of `names` in the first folder at or above the folder of `from_rel` that holds one, in the order of `names`: (rel, how).
        `how` is None for a plain file of the folder, LINK_LEAVES for a link that leads out, else why the file is left out. A file that is there and is
        not opened is never taken for one that is not there."""
        base = posixpath.dirname(from_rel)
        while True:
            rows, seen = [], set()
            listed = self.listdir(base) if self.listdir is not None else []
            for name in names:
                cand = posixpath.join(base, name) if base else name
                cand = self.true_case(cand)                     # `makefile` answers for `Makefile` where the disk ignores case: one file, one name
                if cand.casefold() in seen and posixpath.basename(cand) not in listed:
                    continue
                got = self.stands(cand)
                if got and got not in rows:
                    rows.append(got)
                    seen.add(cand.casefold())
            if rows or not base:
                return rows
            base = posixpath.dirname(base)

    def package_json(self, from_rel):
        """The nearest package.json at or above the folder of the file that runs a script (see _runner_files_at)."""
        return self._runner_files_at(from_rel, ("package.json",))

    def makefile(self, from_rel):
        """The makefiles of the nearest folder that holds one, in the order make looks for them (see _runner_files_at)."""
        return self._runner_files_at(from_rel, MAKEFILE_NAMES)


MAKEFILE_NAMES = ("GNUmakefile", "makefile", "Makefile")
LINK_LEAVES = "a link that leaves the folder"


def _sought(result, name, folders):
    """A run or a read order found no file of this name: keep the places it means."""
    for folder in folders:
        place = posixpath.normpath(posixpath.join(folder, str(name)))
        if place not in (".", "..") and not place.startswith(("../", "/")):
            result.sought.add(place)


def _names_it_may_start(path, text):
    """The last part of each name a script that starts programs holds outside its import lines: it may start a file of that name, however the
    path to it is put together. A shell script starts what it names; another script holds its names in strings."""
    low = path.lower()
    shell = low.endswith((".sh", ".bash", ".zsh")) or _a_shell_reads(text)
    python = low.endswith((".py", ".pyw"))
    if shell:
        held = _BETWEEN_WORDS.split(text)
    elif _STARTS_PROGRAMS.search(text):
        bare = (_PY_IMPORT if python else _JS_REQUIRE).sub(" ", text)
        held = [word for match in _QUOTED.finditer(bare) for word in _BETWEEN_WORDS.split(match.group(2))]
    else:
        return ()
    names = {name for name in (word.rstrip("/").rsplit("/", 1)[-1] for word in held) if name}
    if python:
        names |= {name.rsplit(".", 1)[1] for name in names if "." in name and all(part.isidentifier() for part in name.split("."))}          # a module by its dotted name
    return names


def _may_be_started(target, names):
    """True when one of `names` is the file `target`, with or without its ending, or the folder an index file stands in."""
    parts = target.split("/")
    stem = posixpath.splitext(parts[-1])[0]
    return parts[-1] in names or stem in names or stem in _INDEX_NAMES and len(parts) > 1 and parts[-2] in names


class Followed:
    """The result of following: {relative path: kind} and the names that were not followed, each with the file that held it."""
    __slots__ = ("read_before", "pages_read", "kinds", "not_followed", "steps", "unread", "over_limit", "obeyed", "carried", "holder", "past", "run_by", "commands", "judged", "acts", "node", "edges", "reached", "named_only", "long_pages", "page_lines", "past_lines", "own", "later", "tool_rows", "media_run", "imports", "ran", "importing", "mentioning", "waiting", "start_names", "bare", "told", "sought", "handed", "walks", "walked", "late", "second", "listing", "listed_edges", "direct", "as_list", "pictured", "last", "extra", "in_aside", "aside", "at_step", "again", "cut_roots", "base_run_by", "base_media", "base_obeyed", "cut_from", "cut_seconds", "short", "noted", "waited", "spoken_of", "began", "by_time", "hook_run")

    def __init__(self):
        self.node = None           # the entry whose names are being followed now: a file, `<file>#starterN` or `<package file>#<script>`
        self.edges = set()         # (that entry, the name it led to, whether it runs or orders it)
        self.reached = set()       # filled at the end: what a run or an order leads to, from a file that is read
        self.named_only = set()    # filled at the end: what names alone lead to
        self.long_pages = set()    # pages a next sentence orders that are longer than is read: their first part is judged
        self.page_lines = 0        # command lines read in followed pages, under the one limit on such lines
        self.past_lines = []       # the run lines of followed pages that the limit on listed lines left out: followed after the rest
        self.run_by = {}           # path -> the language a command runs it in (see Named.runs)
        self.handed = set()        # files of `run_by` that a word spelling part of their name hands to a program, not only a bare wildcard
        self.over_limit = []       # files a name led to that were not opened because the limit on followed files was reached: they limit the letter
        self.unread = []           # files a command runs that exist in the folder and could not be read as text (a compiled file): the caller names them
        self.commands = []         # (file, line, command) of every package script and make target entered: the checks read each one
        self.judged, self.acts = 0, []      # filled by the grade: how many commands the checks read, and what they found
        self.kinds = {}            # path -> the strongest way it is reached, the word that is printed
        self.obeyed = set()        # every file an order to read reaches, whatever else it is reached as: the instruction checks read it
        self.carried = set()       # every file that is linked or seen, whatever else it is reached as: the hidden text check reads it
        self.not_followed = []
        self.steps = {}            # path -> the step it was found at (1 to 3)
        self.holder = None         # the file whose names are being followed now
        self.past = set()          # files already named as past the limit on followed files
        self.own = frozenset()     # files the path rules name: read in their own right
        self.later = []            # (entry, holder, file, step, kind) of files only linked or handled: they take their place after what is run or ordered
        self.tool_rows = []        # (file, row, the tool's own file): printed at the end, when nothing else led to that file
        self.walks = []            # (entry, whether its commands keep its folder, Find, step) of every find that runs what it finds
        self.walked = None         # the files the walks added, once the walking has begun: their own limit
        self.late = []             # what only a long line gives, kept until everything else is followed
        self.second = None         # the files those led to, once they are followed: their own limit, so none of them takes the place of another
        self.listing = False       # the further names of an order's list are being followed
        self.listed_edges = set()  # what that following added to `edges`
        self.direct, self.as_list = set(), False   # (that entry, what it runs or orders) by any road but a name in a list; and whether one is being taken
        self.pictured = {}         # orders to read a real picture, held until every road into the page that gives them is known
        self.last = False          # the command lines past the limit on listed lines are being followed
        self.extra = set()         # the files only those lines lead to: their own limit, and the grade reads them after every other file
        self.cut_roots = []        # the follow roots of those lines
        self.spoken_of = []        # (page, name, file) where an order of the page speaks of what the named file holds
        self.in_aside = False      # what only an extension's reading gives is being followed
        self.aside = set()         # the files only it leads to: their own limit, and the grade reads them after every other file
        self.at_step, self.again = {}, []          # (file, way) -> the step it was followed from; what a later pass follows again
        self.base_run_by, self.base_media, self.base_obeyed = {}, set(), set()             # as they stood before those lines
        self.cut_from, self.cut_seconds, self.short = None, 0.0, False
        self.read_before, self.pages_read = None, 0          # for the count of the later lines (_short)
        self.began, self.by_time = 0.0, False                # when the step began, for the seconds beside that count; and whether they end those lines alone
        self.noted = set()         # the rows of `not_followed`, so a new one is found at once however long the list is
        self.waited = {}           # {file: command lines the time of the later lines left unread, 0 when not counted}: each is listed as not finished
        self.waiting = []          # (file, entry, command, step) of a name or pattern alone on a followed page: it is looked up after what is run or ordered
        self.media_run = set()     # pictures and fonts a spread hands to a program: their lines are followed and judged, outside the count of followed files
        self.imports = set()       # (the file that imports, the name it led to)
        self.ran = set()           # what a command or an order leads to, by any way that is not an import
        self.told = {}             # {file: the word printed for it} where the file is held as run under and only the prose of pages leads to it
        self.bare = set()          # command lines that are one path of a page and nothing else: a name a page holds, not a command
        self.importing = self.mentioning = False
        self.start_names = set()   # names a script that starts programs holds outside its import lines
        self.hook_run = set()      # the files a hook's command runs, and what those run in turn (filled by the grade)
        self.sought = set()        # places a run or a read order looked at and found no file: held against the folders a submodule list names

    def note(self, from_rel, what):
        row = (from_rel, _say.without_values(what)[:MAX_NAME_CHARS])
        if row not in self.noted:
            self.noted.add(row)
            self.not_followed.append(row)


def run_from(edges, seeds):
    """The files that the commands of `seeds` run, and what those run in turn. The hooks a page declares in its front matter are seeds too."""
    runs = {}
    for source, target, run in edges:
        if run:
            runs.setdefault(source, []).append(target)
    todo, seen = [source for source in runs if source in seeds or source.endswith(HOOKS)], set()
    while todo:
        for target in runs.get(todo.pop(), ()):
            if target not in seen:
                seen.add(target)
                todo.append(target)
    return {target for target in seen if "#starter" not in target and not target.endswith(HOOKS)}


def follow(roots, resolver, already=None, cut=(), over=(), hand_over=None, aside=(), aside_cut=(), started=None, by_time=False):
    """Follow the names of the files a path rule named, up to three steps.

    roots     [(relative path, kind, text)] for the obeyed and run-under files a path rule named
    already   {relative path: kind} of every file the path rules already name (they are read in their own right; a followed name that points
              at one of them only raises its kind: a carried file named by a settings file is run under)
    Returns a Followed. `kinds` holds only files that are new or whose kind rose. Kinds add, they never replace: a file that is reached a
    second way is read again as that, so the names it holds under that way are followed too, and `obeyed` and `carried` keep every file
    reached so, also under a stronger kind.
    cut       (file, text, limit, whether its lines give rows) of the files a limit on listed lines cut: their other lines are followed after everything
    over      the files that hold more command lines than are followed
    hand_over called once before the later lines, with (what was followed without them, the files whose later lines are still to be followed): a caller
              that stops the step in those lines keeps this
    aside     roots that only an extension's own reading gives: followed after all of the above, so that nothing read without them is left out for them
    aside_cut what `cut` is, for those roots
    started   when the step began (`grade_clock.seconds_used`), for LATER_SECONDS
    by_time   those lines end once LATER_SECONDS have passed, however little of the count was read
    """
    result = Followed()
    result.began, result.by_time = _clock.seconds_used() if started is None else started, by_time
    already = dict(already or {})
    known = {rel: frozenset((kind,)) for rel, kind in already.items()}          # path -> every way it is reached
    result.own = frozenset(already)                   # read in their own right, so never past the limit of followed files

    entered = set()                                        # the package scripts and make targets whose commands were looked at

    def walk(frontier, first):
        for step in range(first, MAX_STEPS + 1):
            found = []
            entered.update(entry[0] for entry in frontier if entry[1] == _COMMAND)
            for number, entry in enumerate(frontier):
                if (result.last or result.in_aside) and _short(result):          # in the later lines the count is looked at before each file
                    for rel, _kind, _text in frontier[number:] + found:
                        result.waited.setdefault(rel.split("#", 1)[0].rstrip(NAMED), 0)
                    return
                _follow_one(entry, step, resolver, known, result, found)
            frontier = found
            if not frontier:
                return
        _name_past_steps(resolver, known, frontier, result, entered)

    def start(entries):
        for named in (False, True):                   # what is run or ordered takes its place under the limit before what is only named
            walk([(rel, kind, text) for rel, kind, text in entries if rel.endswith(NAMED) is named], 1)
            if not named:                             # what a skill's own hook runs is run, so it goes before what is only named
                walk([(rel + HOOKS, _COMMAND, command) for rel, _kind, text in entries for _number, command in front_hooks(rel, text)[1]], 1)

    start([root for root in roots if LATE not in root[0]])
    result.late.extend(("root", root) for root in roots if LATE in root[0])
    judged, taken, walked_finds, asked = set(), 0, 0, set()

    def keep(waiting):        # what a caller holds if the step is stopped from here on; what this reading writes in `why` is not part of the run
        why = dict(getattr(resolver, "why", {}))
        hand_over(_before_the_later_lines(resolver, known, result, over, list(roots)), waiting)
        if why != getattr(resolver, "why", {}):
            resolver.why.clear()
            resolver.why.update(why)

    entries, aside = list(aside), list(aside)
    lists = []                                                  # the further names of orders' lists: followed when all else is done
    while True:
        while result.later or result.media_run - judged or taken < len(result.waiting) or walked_finds < len(result.walks):  # the files a command only handles, the same way
            if walked_finds < len(result.walks) and not (result.later or result.media_run - judged or taken < len(result.waiting)):
                if result.walked is None:
                    result.walked = set()                       # from here a file takes its place under the limit of the walk
                todo, walked_finds = result.walks[walked_finds:], len(result.walks)
                for entry_rel, commands_only, find, step in todo:
                    found = []
                    _follow_found(entry_rel, commands_only, find, step, resolver, known, result, found, asked)
                    walk(found, step + 1)
            fresh = sorted(result.media_run - judged)
            judged.update(fresh)
            if fresh:
                walk([(rel, "run_under", resolver.media[rel]) for rel in fresh], 2)
            later, result.later = result.later, []
            found = {}
            for result.node, result.holder, target, step, kind in later:
                body = None if kind == "carried" else resolver.read(target)
                if body is None and kind != "carried":
                    if target in resolver.media:
                        if kind != "run_under":
                            continue                                    # a real picture that code or a page only holds the name of is data
                        if resolver.media[target] is not None:
                            _edge(result, target)
                            result.media_run.add(target)                # a command handles it, as a loop over a folder does: its lines are judged
                            continue
                    result.mentioning = True
                    _edge(result, target, kind == "mentioned")          # code that holds its name may open it: a file it cannot be read from still counts
                    result.mentioning = False
                    _keep_unread(result, target)
                else:
                    _add(result, known, target, "run_under" if kind in ("mentioned", "shown") else kind, step, found.setdefault(step, []), body, runs=False)
            for step, frontier in sorted(found.items()):
                walk(frontier, step + 1)
            if not (result.later or result.media_run - judged):     # then the names that stood alone on a page
                waiting, taken = result.waiting[taken:], len(result.waiting)
                for result.holder, key, command, step in waiting:
                    found, result.node = [], key
                    _follow_run_under(key, command, step, resolver, known, result, found, commands_only=True, starter=True)
                    walk(found, step + 1)
        if not result.late:
            if not (cut or result.past_lines):
                if result.again:              # reached by a shorter way in a later pass: followed once everything else of the pass has its place
                    again, result.again = result.again, []
                    for step in sorted({item[3] for item in again}):
                        walk([item[:3] for item in again if item[3] == step], step + 1)
                    continue
                if not aside:
                    if lists and not _short(result):        # the lists are extra: they never cost the step what it has
                        if hand_over is not None:
                            keep(sorted(result.waited))         # a step stopped in the lists keeps everything that is read without them
                        _follow_lists(lists, resolver, known, result, walk)
                        continue
                    _say_the_lists_left(lists, resolver, known, result)
                    break
                # What only an extension's reading brings, after everything that is read without it, and on a count of its own.
                if hand_over is not None:
                    keep(sorted({root[0].split("#", 1)[0] for root in aside} | set(result.waited)))
                result.in_aside = True
                todo, aside = aside, []
                start([root for root in todo if LATE not in root[0]])
                result.late.extend(("root", root) for root in todo if LATE in root[0])
                cut = list(aside_cut)
                continue
            # The command lines past the limit on listed lines, last of all: so nothing that is read without them is read otherwise.
            if not result.last:
                if hand_over is not None:
                    waiting = sorted({job[0] for job in cut} | {page[2] for page in result.past_lines})
                    keep(waiting)
                result.last, result.cut_from = True, _clock.seconds_used()
                result.base_run_by, result.base_media, result.base_obeyed = dict(result.run_by), set(result.media_run), set(result.obeyed)
            jobs, cut = list(cut), ()
            pages, result.past_lines = result.past_lines, []
            _follow_cut(jobs, pages, resolver, known, result, start, walk)
            continue
        # everything else is followed to its end. Only now what long lines alone give is followed, and the files it adds count on their own
        late, result.late = result.late, []
        lists.extend(item for item in late if item[0] == "list")
        late = [item for item in late if item[0] != "list"]
        if result.second is None:
            result.second = set()
        start([item[1] for item in late if item[0] == "root"])
        for item in late:
            if item[0] != "root":
                found = []
                walk(found, _follow_late(item, resolver, known, result, found) + 1)
    if result.last:
        result.cut_seconds = _clock.seconds_used() - result.cut_from
    else:
        result.base_run_by, result.base_media, result.base_obeyed = dict(result.run_by), set(result.media_run), set(result.obeyed)
    _finish(resolver, known, result, over, list(roots) + entries + result.cut_roots)          # what a line past the limit runs is run, as a listed line's is
    return result


def _follow_lists(lists, resolver, known, result, walk):
    """Follow the further names of orders' lists that are waiting, and note which edges they alone added. `lists` is emptied; what they lead to may
    fill it again."""
    batch, before = lists[:], set(result.edges)
    del lists[:]
    result.listing = True
    for number, item in enumerate(batch):
        if _short(result):
            lists.extend(batch[number:])                  # kept: what they name and nothing else reads is said at the end
            break
        found = []
        walk(found, _follow_late(item, resolver, known, result, found) + 1)
    result.listing = False
    result.listed_edges |= result.edges - before


def _say_the_lists_left(lists, resolver, known, result):
    """The further names of lists that the end of the later reading leaves unfollowed. Each file only they would have followed is listed as not
    read: a list left in silence reads as a folder that was read whole. A page that is read already, as one that is only linked or named is,
    counts too: what it orders is followed only once it is followed as ordered."""
    for item in lists:
        seen = dict(known)                                # a look at the one list: nothing it finds is followed or graded
        _follow_late(item, resolver, seen, Followed(), [])
        for target in sorted(seen):
            if seen[target] != known.get(target):
                result.waited.setdefault(target, 0)


def _finish(resolver, known, result, over, roots):
    """What is told once the following is over."""
    for holder in over:
        _cap(resolver, result, holder)
    for rel in result.over_limit:
        _keep_unread(result, rel)
        getattr(resolver, "why", {}).setdefault(rel, "past_follow_limit")
    result.ran.update(target for _source, target in result.imports if _may_be_started(target, result.start_names))          # not reached only by import
    for holder, name, target in result.spoken_of:
        if not known.get(target, frozenset()) & {"obeyed", "run_under"}:
            result.note(holder, f"{name} (an order speaks of what it holds; not followed)")
    for rel, row, own_file in result.tool_rows:
        if own_file not in known:
            result.note(rel, row)
    _settle_pictures(result, roots)
    _split_reached(result, roots)


def _settle_pictures(result, roots):
    """An order to read a real picture, on a page that only a name in a list leads to, is taken as a link: before lists were followed the grade read
    no such page. A page that another run or order also reaches keeps it, whichever road was walked first; a plain link never opened a page."""
    if not result.pictured:
        return
    out_of = {}
    for source, target in result.direct:
        out_of.setdefault(source, []).append(target)
    other = _reached_from(out_of, roots) | result.own | {rel for rel, _kind, _text in roots}
    for node, rel, name, target in result.pictured:
        ordered = node in other or rel in other
        result.edges.add((node, target, ordered))
        if ordered:
            result.ran.add(target)
        else:
            result.note(rel, f"{name} (a picture on a page only a list leads to; not read)")


def _copied(result):
    """A record of what was followed that shares no list, set or map with the one it was made from. Written out by name."""
    held = copy.copy(result)
    held.kinds, held.steps, held.run_by, held.told = result.kinds.copy(), result.steps.copy(), result.run_by.copy(), result.told.copy()
    held.not_followed, held.unread, held.over_limit = result.not_followed.copy(), result.unread.copy(), result.over_limit.copy()
    held.commands, held.acts, held.past_lines = result.commands.copy(), result.acts.copy(), result.past_lines.copy()
    held.later, held.tool_rows, held.walks, held.late = result.later.copy(), result.tool_rows.copy(), result.walks.copy(), result.late.copy()
    held.waiting, held.cut_roots, held.spoken_of = result.waiting.copy(), result.cut_roots.copy(), result.spoken_of.copy()
    held.obeyed, held.carried, held.past, held.edges = result.obeyed.copy(), result.carried.copy(), result.past.copy(), result.edges.copy()
    held.reached, held.named_only, held.long_pages = result.reached.copy(), result.named_only.copy(), result.long_pages.copy()
    held.media_run, held.imports, held.ran, held.bare = result.media_run.copy(), result.imports.copy(), result.ran.copy(), result.bare.copy()
    held.start_names, held.sought, held.handed, held.extra = result.start_names.copy(), result.sought.copy(), result.handed.copy(), result.extra.copy()
    held.aside, held.at_step, held.again = result.aside.copy(), result.at_step.copy(), result.again.copy()
    held.listed_edges = result.listed_edges.copy()
    held.direct, held.pictured = result.direct.copy(), result.pictured.copy()
    held.base_run_by, held.base_media, held.base_obeyed = result.base_run_by.copy(), result.base_media.copy(), result.base_obeyed.copy()
    held.noted, held.waited, held.hook_run = result.noted.copy(), result.waited.copy(), result.hook_run.copy()
    held.walked = None if result.walked is None else result.walked.copy()
    held.second = None if result.second is None else result.second.copy()
    return held


def _before_the_later_lines(resolver, known, result, over, roots):
    """A copy of what was followed so far, finished as if nothing came after: without the later lines, or with them and without the pass of an
    extension's own files."""
    held = _copied(result)
    if held.last:
        held.cut_seconds, roots = _clock.seconds_used() - held.cut_from, roots + held.cut_roots
    else:
        held.base_run_by, held.base_media, held.base_obeyed = dict(held.run_by), set(held.media_run), set(held.obeyed)
    _finish(resolver, known, held, over, roots)
    return held


def _short(result):
    """True once as much was read for the later lines as they have and the seconds beside the count have passed, or the seconds alone (`by_time`); it stays
    so. What was read before the first asking is not theirs."""
    if result.read_before is None:
        result.read_before = _LINES_READ[0]
    result.short = result.short or ((result.by_time or _LINES_READ[0] - result.read_before + result.pages_read // PAGE_CHARS_A_LINE >= MAX_LATER_READING)
                                    and _clock.seconds_used() - result.began >= LATER_SECONDS)
    return result.short


def _follow_cut(jobs, pages, resolver, known, result, start, walk):
    """The command lines past the limit on listed lines, of the files a rule names (`jobs`) and of followed pages (`pages`). They are parsed only here and
    followed until as much was read as they have (MAX_LATER_READING); a file whose lines are left is listed as not graded in full. What is run takes its place before what is only named."""
    from . import grade_starters as _starters                   # imports this module, so it is imported where it is used

    lines, seen = [], set()                  # (only named, a page's, holder to list, what the line is)
    for rel, text, cap, listing in jobs:
        if _short(result):
            result.waited.setdefault(rel, 0)
            continue
        result.pages_read += len(text)
        found, more = _starters.cut_lines(rel, text, cap)
        if more:
            _cap(resolver, result, rel)
        for command, run, long in found:
            if (rel, command) not in seen:
                seen.add((rel, command))
                lines.append((not run or _starters._a_name_alone(command), False, rel, (rel, command, run, long, listing)))
    for holder, page, rel, text, cap, step in pages:
        if _short(result):
            result.waited.setdefault(rel, 0)
            continue
        result.pages_read += len(text)
        found, more = _starters.cut_lines(rel, text, cap)
        if more:
            _cap(resolver, result, rel)
        for command, run, long in found:
            if run and (rel, command) not in seen:
                seen.add((rel, command))
                lines.append((_starters._a_name_alone(command), True, rel, (holder, page, rel, command, long, step)))
    lines.sort(key=lambda line: line[:2])
    for first in range(0, len(lines), CUT_BATCH):
        if _short(result):
            for line in lines[first:]:
                result.waited[line[2]] = result.waited.get(line[2], 0) + 1
            return
        roots = []
        for number, (named, of_page, _holder, what) in enumerate(lines[first:first + CUT_BATCH], 1_000_000 + len(result.cut_roots) + first):
            if not of_page:
                rel, command, run, long, listing = what
                root = _starters.cut_root(rel, number, command, run, long, listing, resolver)
                if root is not None:
                    roots.append(root)
                continue
            holder, page, rel, command, long, step = what
            if not (_starters._runs_a_file(rel, command, resolver) or names_a_file_not_opened(resolver, command, rel)):
                continue
            key = "%s#starter%d%s%s" % (rel, number, LATE if long else "", NAMED if named else "")
            item = ("order", holder, page, key, command, named, step)
            if long:
                result.late.append(item)
            else:
                found = []
                walk(found, _follow_late(item, resolver, known, result, found) + 1)
        result.cut_roots += roots
        start([root for root in roots if LATE not in root[0]])
        result.late.extend(("root", root) for root in roots if LATE in root[0])


HOOKS = "#\x00hooks"       # ends the node of the hooks a skill or an agent file declares in its front matter (no path can hold the mark)
MAX_HOOK_COMMANDS = 2000
# `hooks` as a key of the front matter itself, and `command` where a key can stand: at the start of a line or of a list entry, or inside braces
_HOOKS_KEY = re.compile(r"""\A(?:(?:\{[ \t]*)?(["']?)hooks\1[ \t]*:|\{.*[,{][ \t]*(["']?)hooks\2[ \t]*:)""")
_COMMAND_KEY = re.compile(r"""(?:^[ \t]*(?:-[ \t]+)*|[{,\[][ \t]*)(["']?)command\1[ \t]*:(?=[ \t"'|>&*!]|$)""")
_YAML_MARKS = re.compile(r"(?:[ \t]*[&!][^\s,\[\]{}&!]*)*[ \t]*")          # anchors and tags before a value
_YAML_ALIAS = re.compile(r"\*([^\s,\[\]{}]+)")
_YAML_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)", re.S)
_YAML_NEXT_KEY = re.compile(r"""\A[ \t]*(?:-[ \t]|-$|["']?[\w-]+["']?[ \t]*:(?:[ \t]|$))""")
_YAML_LETTERS = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v"}


def _yaml_escape(m):
    what = m.group(1)
    if len(what) > 1:
        number = int(what[1:], 16)
        return chr(number) if number <= 0x10FFFF else what
    return _YAML_LETTERS.get(what, what)


def _indent(line):
    return len(line) - len(line.lstrip())


def _quoted(lines, i, at, mark):
    """The quoted value that opens at `lines[i][at]`, its lines folded into one, and the index of the line it closes on."""
    held, j, at = [], i, at + 1
    while j < len(lines):
        line = lines[j]
        k = at
        while k < len(line):
            if mark == '"' and line[k] == "\\":
                k += 2
                continue
            if line[k] == mark:
                if mark == "'" and line[k + 1:k + 2] == "'":
                    k += 2
                    continue
                break
            k += 1
        part = line[at:k] if j == i else line[:k].lstrip()
        held.append(part)
        if k < len(line):
            break
        j, at = j + 1, 0
    value = ""
    for part in held:
        if not value:
            value = part
        elif mark == '"' and (len(value) - len(value.rstrip("\\"))) % 2:
            value = value[:-1] + part                    # a line that ends in a backslash goes on with nothing between
        else:
            value = value.rstrip() + " " + part
    value = _YAML_ESCAPE.sub(_yaml_escape, value) if mark == '"' else value.replace("''", "'")
    return value, min(j, len(lines) - 1)


def _value(lines, i, at, under, flow, anchors, depth=0):
    """(number of the line the value starts on, the value, the index of its last line) of the value that follows a key at `lines[i][at]`; `under` is the
    indent of the key, `flow` is True inside braces."""
    at = _YAML_MARKS.match(lines[i], at).end()
    rest = lines[i][at:]
    alias = _YAML_ALIAS.match(rest)
    if alias:
        name = alias.group(1)
        held = anchors.get(name)
        if held is None or depth > 2:
            return i + 1, "", i
        if len(held) == 2:                        # an anchored value is read once, however often it is named
            number, value, _end = _value(lines, held[0], held[1], _indent(lines[held[0]]), False, anchors, depth + 1)
            anchors[name] = held = held + (number, value)
        return held[2], held[3], i
    if not rest or rest.startswith("#"):
        j = i + 1
        while j < len(lines) and (not lines[j].strip() or lines[j].lstrip().startswith("#")):
            j += 1
        if j >= len(lines) or _indent(lines[j]) <= under or depth > 2:
            return i + 1, "", i
        return _value(lines, j, _indent(lines[j]), under, flow, anchors, depth + 1)
    if rest[0] in "\"'":
        value, end = _quoted(lines, i, at, rest[0])
        return i + 1, value, end
    j = i + 1
    if rest[0] in "|>":
        held = []
        while j < len(lines) and (not lines[j].strip() or _indent(lines[j]) > under):
            held.append(lines[j].strip())
            j += 1
        return i + 2, ("\n" if rest[0] == "|" else " ").join(held).rstrip(), j - 1
    held = [(re.split(r"[,}\]]", rest, maxsplit=1) if flow else re.split(r" #", rest, maxsplit=1))[0].rstrip()]
    while (not flow or held[0] == rest.rstrip()) and j < len(lines) and lines[j].strip() and _indent(lines[j]) > under:
        more = lines[j].strip()
        if more.startswith("#") or _YAML_NEXT_KEY.match(lines[j]):
            break
        held.append(re.split(r" #", more, maxsplit=1)[0])
        j += 1
    return i + 1, " ".join(held), j - 1


def _named_blocks(lines, block, anchors):
    """The indexes of `block` and of every block that a line among them names by an alias, however far the naming goes."""
    held, look, taken = set(block), list(block), set()
    while look:
        for name in _YAML_ALIAS.findall(lines[look.pop()]):
            if name not in anchors or name in taken:          # a block is taken in once
                continue
            taken.add(name)
            first = anchors[name][0]
            under, i = _indent(lines[first]), first + 1
            level = not lines[first].lstrip().startswith("-")          # a list under a key may stand at the indent of the key
            while i < len(lines) and (not lines[i].strip() or _indent(lines[i]) > under or level and _indent(lines[i]) == under and lines[i].lstrip().startswith("- ")):
                i += 1
            new = [n for n in range(first, i) if n not in held]
            held.update(new)
            look += new
    return held


def _front_matter(rel, text):
    """The lines of the front matter of a skill, agent or command file, the opening mark first; empty for another file or one never closed."""
    from .grade import takes_front_hooks
    lines = [line.rstrip("\r") for line in text.lstrip("\ufeff").split("\n")] if takes_front_hooks(rel) else []
    if not lines or lines[0].rstrip() != "---":
        return []
    return lines[:next((i for i in range(1, len(lines)) if lines[i].rstrip() in ("---", "...")), 0)]


def _plain_key(written):
    """The name of the key a line starts with, however it is written: tagged, anchored, quoted, with escapes."""
    rest = written[_YAML_MARKS.match(written).end():]
    if rest[:1] in ('"', "'"):
        name = rest[1:].partition(rest[0] + ":")[0].rstrip(" \t").rstrip(rest[0])
        return _YAML_ESCAPE.sub(_yaml_escape, name) if rest[0] == '"' else name
    return rest.partition(":")[0].rstrip()


def _anchors(lines):
    """{name: (line index, where its value starts)} of the anchors of a front matter, the first of each name."""
    anchors = {}
    for i in range(1, len(lines)):
        for m in re.finditer(r"(?<![^\s\[{,])&([^\s,\[\]{}]+)", lines[i]):
            anchors.setdefault(m.group(1), (i, m.end()))
    return anchors


def unplaced_hooks(rel, text):
    """True when the front matter holds a `hooks` key, or its hooks block a `command` key, that `front_hooks` cannot place: an
    indented front matter, a key written with a tag or an escape, a complex key, a merge key or a flow mapping over several lines.
    What it says then is only that something there was not read."""
    lines = _front_matter(rel, text)
    body = [line for line in lines[1:] if line.strip() and not line.lstrip().startswith("#")]
    if not body:
        return False
    numbers = front_hooks(rel, text)[0]
    if numbers:
        for line in (lines[number - 1] for number in numbers):
            written = line.lstrip(" \t-")
            if written.startswith("?") or _plain_key(written) == "command" and not _COMMAND_KEY.search(line):
                return True
        return False
    named = any(_plain_key(line.lstrip(" \t-?")) == "hooks" for line in body)
    flowed = any("hooks" in line and ":" in line.partition("hooks")[2][:3] for line in body)
    top = min(_indent(line) for line in body)
    for line in (line for line in body if _indent(line) == top):
        written = line.strip()
        if _plain_key(written) == "hooks" and (top or not _HOOKS_KEY.match(line)):
            return True
        if written.startswith(("<<", "?", "*")) and named or written.startswith("{") and flowed:
            return True
    return False


def front_hooks(rel, text):
    """(the numbers of the lines of the `hooks:` block in the front matter of a skill, agent or command file, [(line number, command)] of every
    `command` value written in that block or in a block it names by an alias); two empty lists for any other file, for a front matter that declares no hooks and for one
    that is never closed. The front matter is read for the shapes YAML lets a value take, with no parser of YAML."""
    lines = _front_matter(rel, text)
    numbers, inside, declared = [], False, False
    for i in range(1, len(lines)):
        line = lines[i]
        if line.strip() and not line[0].isspace() and not line.startswith(("#", "-", "}", "]")):
            inside = bool(_HOOKS_KEY.match(line))
            declared = declared or inside
        if inside:
            numbers.append(i + 1)
    if not declared:
        return [], []
    anchors = _anchors(lines)
    held = _named_blocks(lines, [number - 1 for number in numbers], anchors)
    commands, i, at = [], 1, 0
    while i < len(lines) and len(commands) <= MAX_HOOK_COMMANDS:
        m = _COMMAND_KEY.search(lines[i], at) if i in held else None
        if not m or lines[i].lstrip().startswith("#"):
            i, at = i + 1, 0
            continue
        flow = m.group(0).lstrip()[:1] in "{,[" or lines[i].find("{", 0, m.start()) >= 0
        under = m.start(1) if not flow else _indent(lines[i])
        number, value, last = _value(lines, i, m.end(), under, flow, anchors)
        if value:
            commands.append((number, value))
        i, at = (i, m.end()) if last <= i else (last + 1, 0)
    return numbers, commands


def _reached_from(out_of, roots):
    """What the runs and orders of `out_of` ({source: targets}) lead to from the starts."""
    todo = [rel for rel, _kind, _text in roots if not rel.endswith(NAMED)] + [source for source in out_of if source and source.endswith(HOOKS)]          # a hook of a front matter runs
    seen, reached = set(todo), set()
    while todo:
        for target in out_of.get(todo.pop(), ()):
            reached.add(target)
            if target not in seen:
                seen.add(target)
                todo.append(target)
    return reached


def _split_reached(result, roots):
    """Sort what the names led to: what a run or an order leads to, and what is only named. A file the path rules name is a start (it is read in its own
    right); a command line that a rules file only names (its root ends with NAMED) is not, so nothing it leads to is run by it."""
    out_of = {}
    for source, target, runs in result.edges:
        if runs:
            out_of.setdefault(source, []).append(target)
    result.reached |= _reached_from(out_of, roots)
    if result.listed_edges and result.over_limit:
        # A file left unopened by the limit on followed files is held against the letter only when something reaches it without the further names of a
        # list: the limit is ours, and a list adds reading without lowering a letter for what was already past the limit.
        without = {}
        for source, target, runs in result.edges - result.listed_edges:
            if runs:
                without.setdefault(source, []).append(target)
        result.reached -= set(result.over_limit) - _reached_from(without, roots)
    result.named_only = {target for _source, target, _runs in result.edges} - result.reached


def told_by_words(result, walked, resolver, commands):
    """{file: "obeyed" or "named"} for each file held as run under that is no program and that only the prose of pages leads to: the word the report
    prints for it. A file that any command, order, package script, make target or script holds the name of keeps its word.
    Only the word: how the file is opened, read and judged does not change."""
    def prose(source):
        held, mark, _ = source.partition("#")
        if not held.lower().endswith(_PAGE_ENDINGS):
            return False                                        # a script, a settings file, a package file, a make file
        if mark:
            return source.endswith(NAMED) or source in result.bare          # a line of a page that is a name, not a command
        return result.run_by.get(held) in (None, "direct") and not (resolver.read(held) or "").startswith("#!")          # a page no program is handed

    led = {}                                                    # {file: only the prose of pages leads to it}
    for source, target, _runs in result.edges:
        led[target] = led.get(target, True) and prose(source)
    holds = {rel.split("#", 1)[0] for rel, _line, _command in commands}          # a settings, make or package file whose commands are judged
    told = {}
    for rel, kind in result.kinds.items():
        if kind != "run_under" or not led.get(rel) or is_code_name(rel):
            continue
        low = posixpath.basename(rel.lower())
        ending = posixpath.splitext(low)[1]
        language = result.run_by.get(rel)
        if language not in (None, "direct") or language == "direct" and not ending and not low.startswith(".") and low not in _PAGE_NAMES:
            continue                                            # a program is noted for it, or a file with no ending that a line starts by its path
        if rel in holds and ending not in _PAGE_ENDINGS + (".txt",) or (resolver.read(rel) or "").startswith("#!"):
            continue
        told[rel] = "obeyed" if rel in result.obeyed or walked.get(rel) == "obeyed" else "named"
    return told


LEFT_BY_EXCLUDE = "left out by --exclude"


def _edge(result, target, runs=True):
    result.edges.add((result.node, target, runs))
    if runs and not result.as_list:
        result.direct.add((result.node, target))
    if result.importing:
        result.imports.add((result.node, target))
    elif runs and not result.mentioning:          # code that only holds a name is neither an import nor a run
        result.ran.add(target)


def _keep_unread(result, rel):
    if rel in result.unread:
        return
    if len(result.unread) < MAX_UNREAD:
        result.unread.append(rel)
    else:
        result.note(".", UNREAD_CUT)


# --- files a tool's settings name as its instructions -------------------------------------------------------------------------------------------

_FILE_IN_A_VALUE = re.compile(r"\{file:([^{}\n]{1,300})\}")
_MAX_INSTRUCTION_NAMES = 100          # names taken from one settings file


def _all_values(data):
    """Every (key, value) pair and every list item (key None) of a parsed settings document."""
    waiting = [(None, data)]
    while waiting:
        key, value = waiting.pop()
        yield key, value
        if isinstance(value, dict):
            waiting += list(value.items())[::-1]
        elif isinstance(value, list):
            waiting += [(None, item) for item in value[::-1]]


def _strings(value):
    return [item for item in (value if isinstance(value, list) else [value]) if isinstance(item, str) and item.strip()]


def _instruction_names(rel, data):
    """[(name, the folders it is read from, True when a bare name means the file of that name in any folder)] for a settings file of a tool that
    lets a setting name the files the agent is told: OpenCode, Gemini CLI and Codex."""
    at = posixpath.dirname(rel)
    low = rel.lower()
    project = posixpath.dirname(at) if posixpath.basename(at.lower()) in (".opencode", ".gemini", ".codex") else at
    out = []
    if _fields.is_opencode_config(rel):
        if isinstance(data, dict):
            out += [(name, [project, at], False) for name in _strings(data.get("instructions"))]
        for _key, value in _all_values(data):
            if isinstance(value, str):
                out += [(name, [at], False) for name in _FILE_IN_A_VALUE.findall(value)]
    elif low == ".gemini/settings.json" or low.endswith("/.gemini/settings.json"):
        context = data.get("context") if isinstance(data, dict) else None
        values = [data.get("contextFileName")] if isinstance(data, dict) else []
        values.append(context.get("fileName") if isinstance(context, dict) else None)
        out += [(name, [project], True) for value in values for name in _strings(value)]
    elif low == ".codex/config.toml" or low.endswith("/.codex/config.toml"):
        for key, value in _all_values(data):
            if key in ("model_instructions_file", "experimental_instructions_file"):
                out += [(name, [at, project], False) for name in _strings(value)]
            elif key == "project_doc_fallback_filenames" and isinstance(value, list):
                out += [(name, [project], True) for name in _strings(value)]
    return list({(name, tuple(folders), anywhere): (name, folders, anywhere) for name, folders, anywhere in out}.values())


_BRACES = re.compile(r"\{([^{}\n,]*,[^{}\n]*)\}")        # the first choice holds no comma, so a long group is read once


def _each_choice(word):
    """The patterns a pattern with `{a,b}` stands for, at most `_MAX_INSTRUCTION_NAMES` and one more, so a longer list is seen to be longer."""
    out, waiting = [], [word]
    while waiting and len(out) <= _MAX_INSTRUCTION_NAMES:
        one = waiting.pop(0)
        m = _BRACES.search(one)
        if m and len(waiting) <= _MAX_INSTRUCTION_NAMES:
            waiting += [one[:m.start()] + choice.strip() + one[m.end():] for choice in m.group(1).split(",")]
        else:
            out.append(one)
    return out


def _follow_named_instructions(rel, text, step, resolver, known, result, found):
    """Each file of the folder that the settings name as instructions is obeyed, so it is read and judged as an instruction file is. A name that
    is a web address or a place in the home folder or the machine is no file of this folder."""
    low = rel.lower()
    if not low.endswith(("opencode.json", "opencode.jsonc", ".gemini/settings.json", ".codex/config.toml")):
        return
    data = _fields.read_settings(rel, text)
    if data is None:
        return
    names = [(choice, folders, anywhere) for name, folders, anywhere in _instruction_names(rel, data)[:_MAX_INSTRUCTION_NAMES + 1] for choice in _each_choice(name)]
    if len(names) > _MAX_INSTRUCTION_NAMES:
        result.note(rel, f"more than {_MAX_INSTRUCTION_NAMES} names of instruction files: the rest are not looked up")
        _cap(resolver, result, rel)
    dot = _fields.is_opencode_config(rel)                    # OpenCode asks its glob for names that start with a dot too
    for name, folders, anywhere in names[:_MAX_INSTRUCTION_NAMES]:
        word = name.strip().replace("\\", "/")
        if "://" in word or word.startswith(("/", "~", "$")):
            continue
        pattern = "**/" + word if anywhere and "/" not in word else word
        targets = []
        for folder in dict.fromkeys(folders):
            cand = posixpath.normpath(posixpath.join(folder, pattern))
            if cand in (".", "..") or cand.startswith(("../", "/")):
                continue
            if _PATTERN.search(cand):
                matches, cut = resolver.match(cand, deep=True, dot=dot)
                if cut:
                    result.note(rel, f"{word} (a pattern that matches more files than are looked at)")
                    _cap(resolver, result, rel)
                targets += matches
            elif resolver.exists(cand):
                targets.append(cand)
        if not targets and not _PATTERN.search(word):
            out = resolver.link_out_at(word, list(dict.fromkeys(folders)))
            gone = resolver.left_out_at(word, list(dict.fromkeys(folders)))
            if out or gone:
                _edge(result, out or gone[0])
            if gone:
                result.note(rel, f"{word} ({gone[1]})")
            elif not out:
                _sought(result, word, list(dict.fromkeys(folders)))
        for target in dict.fromkeys(targets):
            if target == rel:
                continue
            body = resolver.read(target)
            if body is None:
                _edge(result, target)
                _keep_unread(result, target)
                continue
            _add(result, known, target, "obeyed", step, found, body)


def _find_folders(find, rel, commands_only, resolver):
    """(the folders of the project a find starts in, placed as a name of its command is (`_places`), whether it may start above the project)."""
    if find.cwd not in (None, _UNPLACED):
        base, under = find.cwd
        places = [under if base == "project" else posixpath.join(posixpath.dirname(rel), under)]
    elif commands_only:
        places = [posixpath.dirname(rel), ""]
    else:
        places = ["", posixpath.dirname(rel)]
    out, above = [], False
    for place in dict.fromkeys(places):
        folder = posixpath.normpath(posixpath.join(place, find.start))
        if folder == ".." or folder.startswith(("../", "/")):
            above = True
            continue
        folder = "" if folder == "." else folder
        if folder and not resolver.folder_there(folder) and resolver.stands(folder) is None:
            continue
        out.append(folder)
        if commands_only and find.cwd is None:
            break
    if find.cwd == _UNPLACED:
        out += [folder for folder in _folders_so_named(resolver, posixpath.normpath(find.start)) if folder not in out]
    return out, above


def _folders_so_named(resolver, start):
    """Every folder, or single file, of the project a find may start at when a folder change before it cannot be placed: the change may go nowhere, or into any folder of
    the project, so each one whose path ends in the start is one. A start of `.` is the whole project, which `_find_folders` has already."""
    if start in (".", "..") or start.startswith(("/", "../")):
        return []
    out, end = {}, "/" + start + "/"
    for path, _name, _leaves in resolver.below("")[0]:
        path = f"/{path}/"
        at = path.find(end)
        while at >= 0:
            out[path[1:at + len(end) - 1]] = True
            at = path.find(end, at + 1)
    return list(out)


def _from_above(resolver, start):
    """Whether a find that starts at `a/b` may start in the folder of the project itself, called by its own name from the folder above: `b` stands there."""
    parts = start.split("/")
    return any(resolver.folder_there(rest) or resolver.stands(rest) is not None for rest in ("/".join(parts[i:]) for i in range(1, len(parts))))


def _matched(text, pattern):
    """The answers to whether `pattern` takes `text`: a shell with no UTF-8 set counts bytes where another counts letters, so a name that is not plain
    has two."""
    yield fnmatch.fnmatchcase(text, pattern)
    if not text.isascii():
        yield fnmatch.fnmatchcase(*(t.encode("utf-8", "surrogateescape").decode("latin-1") for t in (text, pattern)))


def _stands(find, parts, test, pattern, i, sure=all):
    """Whether a test on a name or a path of the find holds for the first `i` + 1 parts. Where the start ends in a slash some finds write one slash and some
    two: the test holds where it does in every reading, or with `sure=any` in one."""
    if test.endswith("-name"):
        return sure(_matched(parts[i], pattern))
    heads = {find.start if find.start.endswith("/") else find.start + "/", find.start + "/"}
    return sure(answer for head in heads for answer in _matched(head + "/".join(parts[:i + 1]), pattern))


def _pruned(path, find):
    """Whether the find leaves the file at `path` out: `!` asks the file alone, `below` and `lists` the folders above it, a plain test both."""
    parts = path.split("/")
    last = len(parts) - 1
    return any(_stands(find, parts, test, pattern, i) for test, pattern in find.pruned
               for i in range(last if test[0] == "!" else 0, last if test.startswith(("below ", "lists ")) else last + 1))


def _found_in(entries, find):
    """The files of a walk that a find hands on: the name matches, the depth holds and no folder of the way is pruned. A find with no print of its own
    lists what it prunes as well."""
    wanted = find.name.lower() if find.nocase else find.name
    listed = [row for row in find.pruned if row[0].startswith("lists ")]
    for path, leaf, leaves in entries:
        if find.depth is not None and path.count("/") >= find.depth:
            continue
        if not any(_matched(leaf.lower() if find.nocase else leaf, wanted)):
            parts = path.split("/") if listed else ()
            if not any(_stands(find, parts, *row, len(parts) - 1, any) for row in listed):
                continue
        if find.pruned and _pruned(path, find):
            continue
        yield path, leaves


def _goes_into(folders, find):
    """The first folder of installed packages the walk did not enter and the find does, or None."""
    return next((path for path in folders if (find.depth is None or path.count("/") + 1 < find.depth) and not _pruned(path + "/a/a", find)), None)


def _not_vouched(resolver, result, rel, what):
    """Say what a find runs and the grade does not read, and limit the letter for it."""
    result.note(rel, what)
    base = rel.split("#", 1)[0]
    if base not in result.unread:
        _keep_unread(result, base)
        getattr(resolver, "why", {}).setdefault(base, "found_untold")


def _follow_found(rel, commands_only, find, step, resolver, known, result, found, asked):
    """The files a find hands to a program, in every folder below its start, are run like the ones at the top of it. What cannot be walked or
    read there is not finished: the grade cannot vouch for what a command runs."""
    result.node = rel
    resolver.holder = result.holder = rel
    folders, above = _find_folders(find, rel, commands_only, resolver)
    if above:
        _not_vouched(resolver, result, rel, f"{find.start} (outside the folder)")
    elif find.cwd == _UNPLACED and (not folders or _from_above(resolver, posixpath.normpath(find.start))):          # what it runs there is not known
        _not_vouched(resolver, result, rel, f"{find.start}/{find.name} (after a folder change the grade cannot place)"[:MAX_NAME_CHARS])
    for folder in folders:
        key = (rel, folder, find.name, find.nocase, find.pruned, find.depth, find.language)
        if key in asked:
            continue
        asked.add(key)
        alone = resolver.stands(folder) if folder else None          # a find may start at a file: that file is what it finds
        entries, cut = resolver.below(folder) if alone is None else ([(posixpath.basename(folder),) * 2 + (alone[1] or False,)], False)
        written = posixpath.join(folder, find.name)
        packages = _goes_into(resolver.not_entered(folder), find) if alone is None else None
        if packages:
            _not_vouched(resolver, result, rel, f"{posixpath.join(folder, packages)}/{find.name} (in a folder that is left out (node_modules))")
        for path, how in _found_in(entries, find):
            target = posixpath.join(folder, path) if alone is None else folder
            if how not in (True, False, None, LINK_LEAVES):         # the words that say why the file is left out
                _edge(result, target)
                _not_vouched(resolver, result, rel, f"{target} ({how})")
                continue
            if how:
                _edge(result, target)                          # a link that leaves the folder, run by the find
                continue
            if target == rel or target in result.past:          # past the limit of the names before the walk: it is listed there as not read
                continue
            if not _a_page_under_a_wildcard(resolver, written, target):
                _note_run(result.run_by, target, find.language)
                _note_hand(result, find.name, target)
            body = _read_target(resolver, result, target, "spread")
            if body is not None:
                _add(result, known, target, "run_under", step, found, body)
        if cut:
            result.note(rel, f"the walk below {folder or '.'} stopped after {MAX_WALK_NAMES} names; the files past that are not read")
            _cap(resolver, result, rel)


def _follow_one(entry, step, resolver, known, result, found):
    rel, kind, text = entry
    result.node = rel
    real = "#" not in rel or resolver.exists(rel)            # a part we name "file#part" is no file; a folder such as `c#` is
    holder = rel if real else rel.split("#", 1)[0]
    _cuts.reading(holder)
    resolver.holder = result.holder = holder                 # the file whose names are looked up now (a name a link takes out of the folder is named from it)
    if kind == "obeyed":
        _sought_by_lines(rel, text, resolver, result)
        _follow_obeyed(rel, text, step, resolver, known, result, found)
        if step > 1:                       # an agent file is read for what it runs by the list of what starts a run; a page it leads to is read here
            _follow_page_orders(rel, text, step, resolver, known, result, found)
    elif kind == _COMMAND:
        _note_bare(result, rel, text)
        _follow_run_under(rel, text, step, resolver, known, result, found, commands_only=True, starter=_is_starter_root(rel))
    else:
        if real:
            _follow_named_instructions(rel, text, step, resolver, known, result, found)
        _follow_run_under(rel, text, step, resolver, known, result, found)


_PAGE_NAMES = frozenset(("license", "licence", "readme", "notice", "authors", "copying", "changelog"))


def _note_bare(result, key, command):
    words = command.split()
    if len(words) == 1:
        word = words[0].strip("\"'")
        if (word.lower().endswith(_PAGE_ENDINGS + (".txt",)) or posixpath.basename(word.lower()) in _PAGE_NAMES) and not word.startswith(("./", "$")):
            result.bare.add(key)


def _sought_by_lines(rel, text, resolver, result):
    """The places the run lines of an obeyed text mean. A line that names a file which is not there starts nothing, so it has no row of its own."""
    from . import grade_starters as _starters                   # imports this module, so it is imported where it is used
    for command, _number, run in _starters._command_lines(rel, text, _starters.MAX_CANDIDATES)[0]:
        if run:
            _sought_by(result, command_names(command), rel)
            _hold(result, resolver, command)


def _sought_by(result, named, rel):
    """The places the files and the modules of one command line mean."""
    for name in [name for name in named.files if not isinstance(name, First)] + [word for word in named.words if word in named.launched]:
        folder = _folder_of_command(name, rel)
        _sought(result, name, [folder] if getattr(name, "cwd", None) else ["", posixpath.dirname(rel)])
    for module in named.py_modules:
        _sought(result, str(module).replace(".", "/"), [_folder_of_command(module, rel)])


def _follow_page_orders(rel, text, step, resolver, known, result, found):
    """A page the agent is told to read is obeyed text: a script its lines run by path is followed, as from the agent file itself."""
    from . import grade_starters as _starters                   # imports this module, so it is imported where it is used
    long_orders, past = [], []
    orders, read, notes = _starters.page_orders(rel, text, resolver, _starters.MAX_CANDIDATES_TOTAL - result.page_lines, long_orders, past)
    result.page_lines += read
    if None in past:                                                 # more command lines than are followed
        _cap(resolver, result, rel)
    holder = result.holder
    for what in notes:
        result.note(rel, what)
    page = result.node
    for number, (command, named) in enumerate(orders + long_orders):
        late = number >= len(orders)
        key = "%s#starter%d%s%s" % (rel, number, LATE if late else "", NAMED if named else "")
        if late:
            result.late.append(("order", result.holder, page, key, command, named, step))
        else:
            _follow_order(page, key, command, named, step, resolver, known, result, found)
    result.past_lines.extend((holder, page, rel) + job + (step,) for job in past if job is not None)
    result.node = page


def _follow_order(page, key, command, named, step, resolver, known, result, found):
    """One command line a followed page runs or names: `key` is the entry its names are followed from."""
    result.node = page
    _edge(result, key, not named)
    result.node = key
    _note_bare(result, key, command)
    if named:
        result.waiting.append((result.holder, key, command, step))
    else:
        _follow_run_under(key, command, step, resolver, known, result, found, commands_only=True, starter=True)


def _follow_late(item, resolver, known, result, found):
    """One thing kept for the end: a command line of a followed page that only a long line gives ("order"), the run lines of such a text ("runs"), or
    the further names of a page's lists ("list"). Returns the step it was met at."""
    if item[0] == "list":
        _kind, result.holder, result.node, rel, text, plain, step = item
        more = ordered_only_in_a_list(text, plain)
        if more:
            _follow_obeyed(rel, text, step, resolver, known, result, found, rest=sorted(more))
    elif item[0] == "order":
        _kind, result.holder, page, key, command, named, step = item
        _follow_order(page, key, command, named, step, resolver, known, result, found)
    else:
        _kind, result.holder, result.node, rel, commands, step = item
        _follow_run_lines(commands, rel, step, resolver, known, result, found, 1, set())
    return step


def _name_past_steps(resolver, known, frontier, result, entered):
    """A file, a package script or a make target that a file of the last step names is not followed. It is named once, with the file that holds the name."""
    named = set()
    entered = entered | {entry[0] for entry in frontier if entry[1] == _COMMAND}
    for entry in frontier:
        probe, beyond, seen = Followed(), [], dict(known)        # a look only: nothing it finds is followed, graded or counted
        _follow_one(entry, MAX_STEPS + 1, resolver, seen, probe, beyond)
        for item in probe.late:
            if item[0] != "list":          # the further names of lists are extra reading: a look that only names files does not pay for them
                _follow_late(item, resolver, seen, probe, beyond)
        for key, kind, _text in beyond:
            if kind == _COMMAND and key not in entered and key not in named:
                named.add(key)
                path, _, script = key.partition("#")
                word = "script" if posixpath.basename(path).lower() == "package.json" else "target"
                result.note(entry[0].split("#", 1)[0], "%s %s in %s (more than %d steps from an agent file)" % (word, script, path, MAX_STEPS))
        for target in sorted(probe.kinds):
            if target not in known and target not in named:
                named.add(target)
                result.note(entry[0].split("#", 1)[0], "%s (more than %d steps from an agent file)" % (target, MAX_STEPS))


def _rank(kind):
    return {None: 0, "carried": 1, "obeyed": 2, "run_under": 3}.get(kind, 0)


def _place_after_all(result, rel):
    """A file past the first limit gets a place on a later count: it is no longer listed as past it."""
    result.past.discard(rel)
    result.over_limit[:] = [other for other in result.over_limit if other != rel]
    gone = _say.without_values(rel + " (past the limit of %d followed files)" % MAX_FOLLOWED)[:MAX_NAME_CHARS]
    result.not_followed[:] = [row for row in result.not_followed if row[1] != gone]
    result.noted = set(result.not_followed)


def _add(result, known, rel, kind, step, found, text, runs=True):
    _edge(result, rel, runs and kind != "carried")          # a page that is only linked or seen is named, not run
    fresh = rel not in result.kinds and rel not in result.own
    if result.in_aside:                             # only an extension's reading leads here: a place of its own, and none for a file already left out
        if fresh and rel in result.past:
            return
        counted, limit = result.aside, MAX_FOLLOWED_ASIDE
    elif result.last:                               # only a line past the listed ones leads here: a place of its own, also for a file that was left
        if fresh and rel in result.past and len(result.extra) < MAX_FOLLOWED_CUT:          # past the first limit, which is then listed no more
            _place_after_all(result, rel)
        counted, limit = result.extra, MAX_FOLLOWED_CUT
    elif result.second is not None:
        if fresh and rel in result.past:            # past the first limit already: a long line that names it too gives it no second place
            if not (result.listing and len(result.second) < MAX_FOLLOWED_LONG):
                return
            _place_after_all(result, rel)           # an order's list names it: it is read, not left as an ordered file that was never opened
        counted, limit = result.second, MAX_FOLLOWED_LONG
    elif result.walked is not None:
        counted, limit = result.walked, MAX_WALKED
    else:
        counted, limit = result.kinds, MAX_FOLLOWED
    if fresh and len(counted) >= limit:
        if rel not in result.past:                  # listed once, from the first file that names it
            result.past.add(rel)
            result.note(result.holder or rel, rel + " (past the limit of %d followed files)" % limit)
        if rel not in result.over_limit and len(result.over_limit) <= MAX_UNREAD:
            result.over_limit.append(rel)
        return
    have = known.get(rel, frozenset())
    later = result.in_aside or result.last          # a pass that comes after the ordinary one
    if kind in have:          # reached by a shorter way than it was followed from: in a later pass it is followed again, and takes no new place
        if later and text is not None and step < result.at_step.get((rel, kind), 1):
            result.at_step[(rel, kind)] = step
            result.again.append((rel, kind, text, step))
        return
    if text is not None:
        result.at_step[(rel, kind)] = step
    if fresh and later:          # read now, so the line that said it is too many steps away is no longer true
        gone = _say.without_values("%s (more than %d steps from an agent file)" % (rel, MAX_STEPS))[:MAX_NAME_CHARS]
        result.not_followed[:] = [row for row in result.not_followed if row[1] != gone]
        result.noted = set(result.not_followed)
    if fresh and counted is not result.kinds:
        counted.add(rel)
    known[rel] = have | {kind}
    if kind == "obeyed":
        result.obeyed.add(rel)
    elif kind == "carried":
        result.carried.add(rel)
    if _rank(kind) > max(map(_rank, have), default=0):          # only a stronger way changes the word that is printed
        result.kinds[rel] = kind
        result.steps[rel] = step
    if text is not None:
        found.append((rel, kind, text))


def own_skill_folder(rel, resolver):
    """The folder of the skill a file belongs to: the nearest folder at or above it that holds a SKILL.md, or None."""
    base = posixpath.dirname(rel)
    while True:
        for leaf in ("SKILL.md", "skill.md", "Skill.md"):
            if resolver.exists(base + "/" + leaf if base else leaf):
                return base
        if not base:
            return None
        base = posixpath.dirname(base)


def _inside(target, folder):
    return folder == "" or target.startswith(folder + "/")


def _only_a_name(text):
    """The name a file holds when its whole text is the path of one text file (a link checked out as plain text reads so), else None."""
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    if len(lines) != 1 or len(lines[0]) > 200:
        return None
    name = lines[0][1:] if lines[0].startswith("@") else lines[0]
    if name.startswith(("/", "..", "~", "#", "-")) or "://" in name or any(c in name for c in " \t()[]<>{}`*?\"'|:$\\"):
        return None
    return name if name.lower().endswith((".md", ".mdc", ".markdown", ".txt")) else None


_ROOTED_NAME = r"[`\"']?[\w.\-/]{1,200}\.\w{1,12}[`\"']?"
_ROOTED = re.compile(r"(?<![\w.\-/])" + _ROOTED_NAME + r"(?:(?:[ \t,()]|(?<![\w.\-/])(?:or|and)\b){1,8}" + _ROOTED_NAME + r"){0,12}[ \t)]{0,8}[ \t](?:from|in|under|inside|at)[ \t]{1,8}(?:the[ \t]{1,8})?"
                     r"[`\"']?(\$\{?[A-Za-z_]\w{0,60}\}?|<[^<>\n]{1,40}>|\{\{?[^{}\n]{1,40}\}\}?)", re.I)
_ROOTED_TOKEN = re.compile(r"(?<![\w.\-/])[\w.\-/]{1,200}\.\w{1,12}(?![\w\-/])")
# a root that is this folder under another name (the plugin's, the skill's, the repository's own)
_OWN_ROOT = re.compile(r"claude|plugin|skill|script|extension|repo|workspace|github|base_?dir|this|here", re.I)


@functools.lru_cache(maxsize=8)                # what is given is looked into and never changed
def _rooted_elsewhere(text, listed=False):
    """{name: root} for the names a text only ever places under another project's root ("read README.md from $PROJECT_ROOT"): a variable or a place to fill
    in that does not stand for this folder."""
    roots = []

    def cut(m):
        if _OWN_ROOT.search(m.group(1)):
            return m.group(0)
        roots.append((m.group(1), m.group(0)))
        return " "

    rest = _ROOTED.sub(cut, text)
    if not roots:
        return {}
    here = {name for name, _ordered in obeyed_pointers(rest, listed=listed)}      # a name in a data example does not make it this folder's file
    out = {}
    for root, phrase in roots:
        for name in _ROOTED_TOKEN.findall(phrase.split(root)[0]):
            if name not in here:
                out.setdefault(name, root)
    return out


def _follow_obeyed(rel, text, step, resolver, known, result, found, rest=None):
    """Inside the skill's own folder any pointer to a text file makes it obeyed (that is how a skill hands out its parts). Outside it a file is
    obeyed only when the text ORDERS the agent to read, load, open, follow or apply it; a page that is only linked or seen is carried: its lines are
    listed to look at, and it is not followed further."""
    folder = own_skill_folder(rel, resolver)
    if rest is None:
        _follow_ordered_runs(rel, text, step, resolver, known, result, found)
        only = _only_a_name(text)
        if only and resolver.file(only, rel) is None:
            result.note(rel, f"{only} (the file holds only this name, and it is not in the folder)")
        plain = obeyed_pointers(text, listed=False)
        # the rest of an order's list: after everything else, and only then is it even read (see ordered_only_in_a_list)
        result.late.append(("list", result.holder, result.node, rel, text, tuple(plain), step))
    listed = rest is not None
    in_words = ordered_in_words(text, listed)
    elsewhere = _rooted_elsewhere(text, listed)
    next_only = set() if listed else ordered_only_by_the_next_sentence(text, listed=False)
    pointers = [(name, True) for name in rest] if listed else plain
    result.as_list = listed
    for name, ordered in pointers:
        if name in elsewhere:                             # another project's file of that name is meant: never this folder's own
            result.note(rel, f"{name} (under {elsewhere[name]}: a folder the grade cannot place)"[:MAX_NAME_CHARS])
            continue
        base = posixpath.dirname(rel)
        meant = ordered or (folder is not None and _inside(posixpath.normpath(posixpath.join(base, name)), folder))
        opened = None                                      # a file in a left-out folder that an order names: read, and judged like any ordered file
        if meant and resolver.file(name, rel) is None:
            folders = [base] if name.startswith(("./", "../")) else [base, ""]
            out = resolver.link_out_at(name, folders)
            if out and ordered:
                _edge(result, out)                          # an order leads through a link that leaves the folder: nothing there is read
            gone = resolver.left_out_at(name, folders)
            if gone and ordered and gone[1] != LEFT_BY_EXCLUDE:
                opened = gone[0]
            elif gone:
                if ordered:
                    _edge(result, gone[0])
                result.note(rel, f"{name} ({gone[1]})")        # an order to read or run it: the file is there and is not opened
                continue
        if is_code_name(name) and not ordered:
            continue                                       # code a skill names is read by the code check; an order to read it makes its words obeyed too
        target = opened or resolver.file(name, rel)
        if target is None and ordered:
            _sought(result, name, [base] if name.startswith(("./", "../")) else [base, ""])
        if target is None and _goes_out(name, rel, pointer=True):
            result.note(rel, f"{name} (outside the folder)")
        targets = [target] if target else []
        if name in in_words and not opened and not name.startswith(("./", "../")):
            for place in (base, ""):                       # the agent works in the project folder: an order in words reads the page in both places
                other = resolver.file("./" + name, place + "/_" if place else "_")
                if other and other not in targets:
                    targets.append(other)
        for target in targets:
            if target == rel:
                continue
            body = resolver.read(target)
            if body is None:                               # it is there and it is not text: named; an order to read it costs, a link to it does not
                if ordered and target in resolver.media:
                    result.pictured[(result.node, rel, name, target)] = None          # settled when every road into this page is known
                else:
                    _edge(result, target, ordered)
                _keep_unread(result, target)
                continue
            too_long = target in resolver.cut and name in next_only and (folder is None or not _inside(target, folder))
            if too_long:
                result.long_pages.add(target)
            if (ordered and not too_long) or (folder is not None and _inside(target, folder)):
                _add(result, known, target, "obeyed", step, found, body)
            else:
                result.later.append((result.node, result.holder, target, step, "carried"))          # only linked or seen: after what is run or ordered
    result.as_list = False
    for name in () if listed else dict.fromkeys(_named_for_what_it_holds(_readings(text)[-1])):
        target = resolver.file(name, rel) or resolver.file("./" + name, "_")
        if target and target != rel:
            result.spoken_of.append((rel, name, target))
        elif target is None and _goes_out(name, rel, pointer=True):
            result.note(rel, f"{name} (outside the folder)")


# --- a run order in words that names a package script or a make target -------------------------------------------------------------------------

_RUNNER_IN_WORDS = re.compile(r"(?<![\w./\-])(?:npm|pnpm|yarn|bun|make|gmake)(?![\w\-])")
_PHRASE_STOPS = frozenset("before after to and then first when if so which in on at for with once every each from as the a an you your it is are or but because "
                          "that this again locally now must should has needs will can may here".split())
_PHRASE_TOKENS = 6
MAX_ORDERED_RUNS = 500                      # distinct command lines of one file that are looked up
MAX_WORDS_BEFORE = 8                        # words between an order word and the runner it orders, in a sentence with no code marks
_FORBIDS_HEADING = re.compile(r"\b(?:never|don['\u2019]t|do not|must not|should not|avoid)\b", re.I)


def _forbidden(lead):
    """True when the words before a command tell the agent not to run it."""
    from . import grade_starters as _starters                   # imports this module, so it is imported where it is used
    if not lead:
        return False
    sentence = re.split(r"[.!?](?:\s|$)", lead)[-1].rstrip(" :*_-")
    orders = list(_starters._ORDER_WORD.finditer(sentence))
    if orders:
        return all(_starters._FORBIDDEN.search(sentence[:m.start()].rstrip()) for m in orders)
    return bool(_starters._FORBIDDEN.search(sentence))


def _order_commands(text, later=None, rel=""):
    """(command texts written as code, command texts written as plain words) that a text tells the agent to run and that name a runner of package scripts
    or make targets. Code is what the list of what starts a run calls run: a line of a code block, or a code span that is ordered or written as a command.
    `later`, a list, gets the ones written as code that only a long line or a long code span gives, which are then not in the first list."""
    from . import grade_starters as _starters
    intros, longs = {}, []

    def as_code(rows):
        code, blocks = [], {}
        for no, command, lead, tail in rows:
            if lead is None:
                opened, intro = intros.get(no, (0, ""))
                if not _FORBIDS_HEADING.search(intro):
                    blocks.setdefault(opened, []).append(command)
            elif _RUNNER_IN_WORDS.search(command) and not _forbidden(lead) and (_starters._run_form(command, False) or _starters._ordered(lead, tail)):
                code.append(command)
        for lines in blocks.values():                         # one block is one script: a `cd` on a line holds for the lines below it
            joined = _chain([line.rstrip("\\ ") for line in lines], " ; ")
            if _RUNNER_IN_WORDS.search(joined):
                code.append(joined)
        return code

    code = as_code(_starters._prose_commands(text, len(text), intros=intros, longs=longs, page=_starters._is_written_page(rel)))
    long_code = [command for command in as_code(longs) if command not in code]
    if later is None:
        code += long_code
    else:
        later.extend(dict.fromkeys(long_code))

    words, plain, fence = [], [], None
    for line in text.splitlines():
        m = _starters._FENCE.match(line)
        if m:
            fence = None if fence is not None and m.group(1)[0] == fence else (fence or m.group(1)[0])
            plain.append("")
            continue
        plain.append("" if fence is not None else _starters._SPAN.sub(" ` ", line))
    intro = ""                                  # "Before you start, run:" holds for the command in the block below it
    for paragraph in _as_read("\n".join(plain)).split("\n"):
        if not paragraph.strip():
            continue
        above, intro = intro, (paragraph.rstrip(" *_")[-_starters.MAX_LEAD_CHARS:] if paragraph.rstrip(" *_").endswith(":") else "")
        for sentence in re.split(r"(?<=[.!?])\s+", paragraph):
            for m in _RUNNER_IN_WORDS.finditer(sentence):
                lead = sentence[max(0, m.start() - _starters.MAX_LEAD_CHARS):m.start()]
                if not lead.strip(" \t-*+>0123456789.)$"):
                    lead = above + " "
                phrase = []
                for token in sentence[m.start():m.start() + _starters.MAX_LEAD_CHARS].split()[:_PHRASE_TOKENS]:
                    bare = token.rstrip(".,;:!?)\"'")
                    if not bare or (len(phrase) > 1 and bare.lower() in _PHRASE_STOPS):
                        break
                    phrase.append(bare)
                    if bare != token:
                        break
                if len(phrase) < 2:
                    continue
                orders = list(_starters._ORDER_WORD.finditer(lead))
                near = bool(orders) and len(lead[orders[-1].end():].split()) <= MAX_WORDS_BEFORE
                end = m.start() + len(" ".join(phrase))
                after = sentence[end:end + _starters.MAX_LEAD_CHARS]
                if not _forbidden(lead) and (near and _starters._ordered(lead, "") or _starters._ORDER_AFTER.match(after.lstrip())):
                    words.append(" ".join(phrase))
    return list(dict.fromkeys(code)), list(dict.fromkeys(words))


def _follow_ordered_runs(rel, text, step, resolver, known, result, found):
    """A package script or a make target a text orders the agent to run is followed like the same command in a hook: in the project folder and beside the
    file that says it."""
    if not _RUNNER_IN_WORDS.search(text):
        return
    later = []
    code, words = _order_commands(text, later, rel)
    if len(code) + len(words) + len(later) > MAX_ORDERED_RUNS:
        result.note(rel, f"more than {MAX_ORDERED_RUNS} command lines that run a script; the ones past that are not looked up")
        _cap(resolver, result, rel)
    done = set()
    for quiet, commands in ((1, code[:MAX_ORDERED_RUNS]), (2, words[:max(0, MAX_ORDERED_RUNS - len(code))])):
        _follow_run_lines(commands, rel, step, resolver, known, result, found, quiet, done)
    later = later[:max(0, MAX_ORDERED_RUNS - len(code) - len(words))]
    if later:
        result.late.append(("runs", result.holder, result.node, rel, later, step))


def _follow_run_lines(commands, rel, step, resolver, known, result, found, quiet, done):
    """The package scripts and make targets of command lines of a text are followed; `done` holds the ones taken already."""
    named = Named()
    for line in commands:
        got = command_names(line)
        for kind, items, kept, key_of in (
                ("scripts", got.scripts, named.scripts, lambda item: (item[0], str(item[1]), getattr(item[1], "cwd", None), getattr(item[1], "package", None))),
                ("targets", got.targets, named.targets, _name_key)):
            for item in items:
                name = item[1] if kind == "scripts" else item
                key = (kind, key_of(item))
                if key not in done and not _NOT_A_NAME.search(f"{name} {getattr(name, 'package', None) or ''}"):
                    done.add(key)
                    kept.append(item)
        if quiet == 1:
            for what in got.not_followed:
                if (" run " in what or what.startswith("make")) and not _NOT_A_NAME.search(what.split(" (", 1)[0]):
                    result.note(rel, what)
    _follow_runners(named, rel, step, resolver, known, result, found, False, quiet)


_NOT_A_NAME = re.compile(r"[<>{}\[\]*]|\.\.\.")     # a place to fill in (`npm run <script>`) is not a name


MAX_JUDGED_COMMANDS = 2000
_COMMAND = "command"           # a frontier entry that is a command line (a package script, a make recipe) of the file `rel`, not a file
COMMAND_KIND = _COMMAND


def names_a_file_not_opened(resolver, command, rel):
    """True when a command line names a script that stands there and is not opened: left out, or behind a link that leaves the folder."""
    folders = ["", posixpath.dirname(rel)]
    names = command_names(command).files
    if any(gone or any(resolver.left_out_reason(t) for t in found) for found, gone in (_first_word_files(resolver, n, rel) for n in names if isinstance(n, First))):
        return True
    return any(resolver.left_out_at(name, folders, _CODE_TAILS) or resolver.link_out_at(name, folders, _CODE_TAILS) for name in names if not isinstance(name, First))


def names_a_file_not_there(resolver, command, rel):
    """True when a command line runs a script, known by its ending, and no file of that name stands anywhere in the folder."""
    folders = ["", posixpath.dirname(rel)]
    for name in command_names(command).files:
        if isinstance(name, First) or name.startswith(("py:", "-", "/", "~", "$")) or getattr(name, "cwd", None) is not None or _places(resolver, name, rel, False):
            continue
        if posixpath.splitext(name.lower())[1] not in _SCRIPT_ENDS or "node_modules" in name or _WHITE.search(name) or _PATTERN.search(name):
            continue
        if any(resolver.folder_there(posixpath.join(folder, name)) for folder in folders) or resolver.left_out_at(name, folders, _CODE_TAILS) or resolver.link_out_at(name, folders, _CODE_TAILS):
            continue
        if _stands_below(resolver, name) or _text_names_a_file(resolver, rel, name) or _glued_to_a_file(resolver, rel, name, folders):
            continue
        return True
    return False


def _stands_below(resolver, name):
    """True when a file of this path ending stands somewhere in the folder, or the walk was cut and it cannot be told."""
    want = posixpath.normpath(name)
    while want.startswith("../"):
        want = want[3:]
    found, cut = resolver.below("")
    return bool(cut) or any(path == want or path.endswith("/" + want) for path, _leaf, _leaves in found)


def command_targets(commands, rel, resolver):
    """What the command lines of one thing that runs name, as short display text: the files of the folder they run, a package script
    (`npm run x`), a make target and a python module. ([], when they name none of these). `rel` is the file that holds the lines."""
    out = []

    def add(item):
        if item and item not in out:
            out.append(item)

    for line in commands:
        got = command_names(line)
        resolver.gave_up += bool(got.cut)          # a line not looked through to its end is followed, so that what was left is said
        for name in got.files:
            for target in _first_word_files(resolver, name, rel)[0] if isinstance(name, First) else _places(resolver, name, rel, False):
                add(target)
        for name in got.words:
            if not name.strip("*?") and name not in got.held:
                continue                                   # a lone star among a line's words runs no file: it names none
            for target in _word_places(resolver, name, rel, text=line):
                add(target)
        for find in [*got.finds, *_two_star_finds(got.runs, got.starred)]:          # the first files it runs below its start: a command that runs one is a run of this folder
            for folder in _find_folders(find, rel, False, resolver)[0]:
                for path, _leaves in itertools.islice(_found_in(resolver.below(folder)[0], find), 3):
                    add(posixpath.join(folder, path))
        for runner, script in got.scripts:
            if not runner.endswith(_MAYBE):
                add(f"{runner} run {script}")
        for target in got.targets:
            if not getattr(target, "beside", False):
                add("make " + (target or "(first target)"))
        for module in got.py_modules:
            add("python -m " + module)
    return out


def _word_folders(name, rel):
    """The folders a plain word of a command is looked for in (none where the folder of the command cannot be placed)."""
    cwd = getattr(name, "cwd", None)
    if cwd == _UNPLACED:
        return []
    if cwd is None:
        return ["", posixpath.dirname(rel)]
    base, sub = cwd
    return [posixpath.normpath(sub if base == "project" else posixpath.join(posixpath.dirname(rel), sub))]


def _leaving_import(resolver, name, from_rel):
    """What a code name means through a link that leaves the folder, or None: the places `Resolver.code` tries."""
    if name.startswith("py:"):
        mod = name[3:]
        parts = [p for p in mod.lstrip(".").split(".") if p]
        if not parts:
            return None
        base = posixpath.dirname(from_rel)
        for _ in range(max(0, len(mod) - len(mod.lstrip(".")) - 1)):
            base = posixpath.dirname(base)
        return resolver.link_out_at(posixpath.join(*parts), [base, ""], (".py", "/__init__.py"))
    if not name.startswith("."):
        return None                                        # a package, not a file of the folder
    return resolver.link_out_at(name, [posixpath.dirname(from_rel)], ("", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", "/index.js", "/index.ts"))


# A word a shell or an interpreter is fed with, so the file is run: `sh < word`, `cat word | sh`, `eval "$(cat word)"`. {w} is the word.
_INTERPRETER = r"(?:(?:ba|z|da|k|a|mk|pdk|ya|rba|po)?sh|fish|python[0-9.]*|node|ruby|perl|php)"
_FED_WORD = (r"(?<![\w.-])(?:" + _INTERPRETER + r"|xargs)(?![\w.-])[^\n;&|<>]{0,200}<\s{0,20}[\"']?{w}(?![\w.>-])",
             r"(?<![\w.-])(?:cat|tac|head|tail|sed|awk|grep|base64|xxd|tr|cut|sort|zcat|gunzip|openssl)(?![\w.-])[^\n;&|]{0,200}?(?<![\w.-]){w}(?![\w.-])"
             r"[^\n;&]{0,200}\|\s{0,20}(?:sudo\s{1,20}(?:-\S{1,20}\s{1,20}){0,4})?(?:env\s{1,20})?(?:" + _INTERPRETER + r"|xargs)(?![\w.-])",
             r"(?<![\w.-])(?:eval|source|(?:ba|z|da|k|a|mk|pdk|ya|rba|po)?sh\s{1,20}-c)(?![\w.-])[^\n]{0,200}(?:\$\(|`)\s{0,20}(?:cat\s{1,20}|<\s{0,20})[\"']?{w}(?![\w.>-])")


# a line that hands what it reads to a program, whatever command does the reading: a pipe into an interpreter, a pipe that goes on below, xargs
_HANDS_ON = re.compile(r"\|&?[ \t]{0,20}(?:(?:sudo|env)[ \t]{1,20}(?:-\S{1,20}[ \t]{1,20}){0,4}|/(?:usr/)?bin/){0,3}" + _INTERPRETER + r"(?![\w.-])|\|&?[ \t]{0,20}(?:\\n|\r?\Z)|(?<![\w.-])xargs(?![\w.-])")
_MOST_FED_LOOKS = 2_000_000          # characters searched for a fed word in one run; past it a word stands for the file
# a pipe into a shell or an interpreter that reads what it is fed, or `xargs` handing names to one: a check option, `-c` and `-m` run none of it
_RUNS_WHAT_IT_IS_FED = re.compile(
    r"\|&?[ \t]{0,20}(?:(?:sudo|env)[ \t]{1,20}|/(?:usr/)?bin/){0,3}" + _INTERPRETER + r"(?![\w.-])"
    r"(?:[ \t]{1,20}-(?![cmn](?![A-Za-z]))[A-Za-z]{0,8}(?![\w-])){0,4}[ \t]{0,20}(?=$|[;&|)<>#\"'`]|/dev/(?:stdin|fd/0)(?![\w.-])|/proc/self/fd/0(?![\w.-]))"
    r"|(?<![\w.-])(?:xargs|parallel)(?:[ \t]{1,20}(?:-[\w{}]{1,12}|\d{1,4}|\{\})){0,8}[ \t]{1,20}(?:(?:sudo|env)[ \t]{1,20}|/(?:usr/)?bin/){0,3}"
    + _INTERPRETER + r"(?![\w.-])(?![ \t]{1,20}(?:-n|-c|--check)(?![\w-]))")
# a shell and its options, or the word that reads a file into this one
_RUNS_NEXT = r"(?:(?<![\w.$-])" + _INTERPRETER + r"(?:[ \t]{1,20}-(?![cmn](?![A-Za-z]))[A-Za-z]{1,8}(?![\w-])){0,4}|(?<![\w.$-])source|(?<![\w.$/-])\.)[ \t]{1,20}"
# `xargs sh -c '<text>'`: the names are run when the text starts one, or hands one to a shell
_HANDED_TO_A_TEXT = re.compile(r"(?<![\w.-])(?:xargs|parallel)(?![\w.-])[^\n;|&]{0,120}?(?<![\w.-])" + _INTERPRETER + r"(?:[ \t]{1,20}-[a-z]{1,8}){0,3}[ \t]{1,20}-[a-z]{0,6}c[ \t]{1,20}"
                               r"(?:[\"'\\]{1,3}[ \t]{0,20}|[^\n]{0,300}?" + _RUNS_NEXT + r")[\"'\\]{0,3}(?:\$\{?[\d@*]|\{\})")
# a shell handed the text of files: `eval "$(cat a)"`, `source <(cat a)`, `sh -c "$(cat a)"`, `bash <<< "$(cat a)"`
_HANDED_THE_TEXT = re.compile(r"(?:(?<![\w.$-])(?:eval|source)|(?<![\w.$/-])\.|(?<![\w.$-])" + _INTERPRETER + r"(?:[ \t]{1,20}-[A-Za-z]{1,8}){0,4}(?:[ \t]{0,20}<<<)?)[ \t]{1,20}"
                              r"[\"']{0,2}(?:\$\(|`|<\()[ \t]{0,20}(?:cat|tac|head|tail|sed|awk|grep)(?![\w.-])")
# a loop that reads names, one a turn: `while IFS= read -r name; do`, and one over the files of a pattern
_READS_A_NAME = re.compile(r"(?<![\w.$-])for[ \t]{1,20}([A-Za-z_]\w{0,60})[ \t]{1,20}in[ \t]|(?<![\w.$-])while[ \t][^\n;|&]{0,60}?(?<![\w.$-])read(?:[ \t]{1,20}-[A-Za-z]{1,8}(?:[ \t]{1,20}(?:''|\"\"|\$'[^'\n]{0,8}'|\d{1,4}))?){0,4}[ \t]{1,20}([A-Za-z_]\w{0,60})(?!\w)")
_NAME_HELD = r"[\"']{0,2}\$\{?(\w{1,61})(?!\w)"
_RUNS_THE_READ_NAME = re.compile(_RUNS_NEXT + r"(?:<[ \t]{0,20})?" + _NAME_HELD
                                 + r"|(?:^|[;&|\n]|(?<![\w.$-])(?:do|then|else|exec|sudo|env)[ \t])[ \t]{0,40}" + _NAME_HELD + r"\}?[\"']?(?![\w=/.:-])")
_LOOP_LINES, _LOOP_LOOKS, _LOOP_END = 60, 200, re.compile(r"(?<![\w.$-])done(?![\w.-])")


def _loops_that_run_a_name(lines):
    """The first and the last line of each loop that reads names and runs what one names: what is piped into it, or stands behind its end, is run."""
    out, looks = [], 0
    for i, line in enumerate(lines):
        m = _READS_A_NAME.search(line) if "read" in line or "for" in line else None
        if not m:
            continue
        looks += 1
        if looks > _LOOP_LOOKS:
            break
        body, last = [], line
        for part in [line[m.end():m.end() + 2000], *(other[:2000] for other in lines[i + 1:i + _LOOP_LINES])]:
            end = _LOOP_END.search(part)
            body.append(part[:end.start()] if end else part)
            if end:
                last = part
                break
        if any((m.group(1) or m.group(2)) in run.groups() for run in _RUNS_THE_READ_NAME.finditer("\n".join(body))):
            out += [line, last]
    return out


def _words_fed_to_a_program(lines):
    """The words of the command lines that pipe what they read into a program that runs it."""
    lines = list(lines)
    fed = [line for line in lines if ("|" in line or "xargs" in line or "parallel" in line) and (_RUNS_WHAT_IT_IS_FED.search(line) or _HANDED_TO_A_TEXT.search(line))]
    fed += [line for line in lines if ("`" in line or "$(" in line or "<(" in line) and _HANDED_THE_TEXT.search(line)]
    fed += _loops_that_run_a_name(lines)
    return frozenset(word for line in fed for word in re.split(r"""[\s"'`;&|()<>]+""", line))


def _own_place(resolver, word, cand, text):
    """The place `cand` as the folder spells it, or None. A disk that ignores case answers to `version` for `VERSION`: a bare word, with no folder and no
    ending, that is not spelled as the file is spelled is only a word, as it is on a disk that keeps case, unless the text feeds that very word to a
    shell. Every other name stands for the file, under the file's own spelling, so it is opened and never called unreadable."""
    real = resolver.true_case(cand)
    last = posixpath.basename(word)
    if posixpath.basename(real) == posixpath.basename(cand) or "/" in word or "." in last:
        return real
    lines = [line for line in text.split("\n") if last in line]
    resolver.fed_looks = getattr(resolver, "fed_looks", 0) + sum(map(len, lines))
    if resolver.fed_looks > _MOST_FED_LOOKS:
        return real
    if any(_HANDS_ON.search(line) for line in lines):
        return real
    fed = re.compile("|".join(_FED_WORD).replace("{w}", re.escape(last)))
    return real if any(fed.search(line) for line in lines) else None


def _word_places(resolver, name, rel, cuts=None, text=""):
    """The files of the folder a plain word of a command means: the word itself, through the working folder of the command (after a `cd`: the folder the
    `cd` names; otherwise the project folder, then the folder of the file that holds the command), with no extension tried. None of them is no target and
    no note: a word that is not a file of the folder is only a word."""
    out = []
    word = name.replace("\\", "/")
    for folder in _word_folders(name, rel):
        cand = posixpath.normpath(posixpath.join(folder, word))
        if cand == "." or cand == ".." or cand.startswith(("../", "/")) or cand in out:
            continue
        if _PATTERN.search(cand):
            matches, cut = resolver.match(cand)
            if cut and cuts is not None and cand not in cuts:
                cuts.append(cand)
            out += [m for m in matches if m not in out]
        elif resolver.exists(cand):
            got = _own_place(resolver, word, cand, text)
            if got and got not in out:
                out.append(got)
    return out


def _leaves(path):
    path = posixpath.normpath(path)
    return path == ".." or path.startswith("../")


def _goes_out(name, rel, pointer=False):
    """True when a relative path has a `..` that takes it out of the folder. A word of a command runs from the project folder (or the folder a `cd`
    named), so it goes out when that place takes it out; a pointer of a text file is read from the folder of the file that holds it (a name with no
    `./` or `../` in front is also tried from the top), so it goes out only when every place it is tried in takes it out.
    A package script and a make recipe run beside their own file: their words are read the same way."""
    word = name.replace("\\", "/")
    if ".." not in word.split("/") or word.startswith(("/", "~")):
        return False
    if all(part in ("", ".", "..") for part in word.split("/")):
        return False                                       # a bare `..` names a folder and no file
    cwd = getattr(name, "cwd", None)
    if cwd == _UNPLACED:
        return False
    if cwd is not None:
        base, sub = cwd
        folders = [posixpath.normpath(sub if base == "project" else posixpath.join(posixpath.dirname(rel), sub))]
    elif pointer:
        folders = [posixpath.dirname(rel)] if word.startswith(("./", "../")) else [posixpath.dirname(rel), ""]
    else:
        folders = [""]
    return all(_leaves(posixpath.join(folder, word)) for folder in folders)


def _found_inside(resolver, name, rel):
    """True when a word is a folder of the project in one of the places it is looked for in, or goes on past the end of one of its files. The word
    after an option's value is tried below that value too (`docker compose -f ../docker/app.yml up` asks for `../docker/app.yml/up`): where the value
    is a file of the project that second name is nobody's, and it says nothing about a place outside."""
    word = name.replace("\\", "/")
    for folder in _word_folders(name, rel):
        cand = posixpath.normpath(posixpath.join(folder, word))
        if _leaves(cand) or cand.startswith("/"):
            continue
        parts = cand.split("/")
        if resolver.there(cand) == "folder" or any(resolver.there("/".join(parts[:i])) == "file" for i in range(1, len(parts))):
            return True
    return False


def _already_named(result, rel, name):
    """True when the file `rel` already has a line under not followed for this name: a name is listed once."""
    start = f"{name} ("
    return any(row[0] == rel and row[1].startswith(start) for row in result.not_followed)


def _run_from(name, rel, commands_only, started=()):
    """The places the command that holds `name` can run in, as stand-in paths for a lookup that starts from a file of the folder. After a `cd`, that
    folder. A command of a package script or a make recipe: its own place. A command a hook runs: the project folder, and beside the file that holds it."""
    places = _run_at(getattr(name, "cwd", None), rel, commands_only)
    also = getattr(name, "also", None)
    if also is not None:
        places += [p for p in _run_at(also[0], rel, commands_only) if p not in places]
    for folder in started if commands_only else ():
        places += [p for p in _run_at(getattr(name, "cwd", None), posixpath.join(folder, "_"), True) if p not in places]
    return places


def _run_at(cwd, rel, commands_only):
    if cwd is not None and cwd != _UNPLACED:
        base, sub = cwd
        folder = posixpath.normpath(sub if base == "project" and not commands_only else posixpath.join(posixpath.dirname(rel), sub))
        if _leaves(folder):
            return []
        return ["_" if folder == "." else folder + "/_"]
    return [rel] if commands_only else ["_", rel]


def _named_makefiles(resolver, name, rel, commands_only):
    """The files a make command names with -f, as they stand in the folder it runs in. make reads these in place of its own names, so where a name
    cannot be told no other file is taken for it (the target `beside` it asks the folder's own)."""
    out = []
    for word in name.files:
        plain = word.replace('"', "").replace("'", "")
        m = _PROJECT_DIR.match(plain)
        if m and m.group(2):
            plain, folders = m.group(2), [""]
        elif _has_variable(plain) or plain.startswith(("/", "~")) or plain == "-":
            continue
        else:
            folders = [posixpath.dirname(place) for place in _run_from(name, rel, commands_only, resolver.started.get(rel, ()))]
        for folder in folders:
            place = posixpath.normpath(posixpath.join(folder, plain))
            got = None if _leaves(place) else resolver.stands(place)
            if got and got not in out:
                out.append(got)
    return out


def _runner_files(resolver, finder, name, rel, commands_only):
    """The package.json files or Makefiles a runner of this command can read: where both places hold one, both."""
    out = []
    for place in _run_from(name, rel, commands_only, resolver.started.get(rel, ())):
        out += [got for got in finder(place) if got not in out]
    return out


def _runner_text(resolver, result, rel, path, how):
    """The text of a package.json or a makefile a command runs through, or None where none was taken. A file that stands there and stays unopened is
    kept as unread, so that the letter is limited and no row says that what it holds is absent."""
    if how == LEFT_BY_EXCLUDE:
        _edge(result, path)                                     # listed as left out by the flag
        result.note(rel, f"{path} ({how})")
        return None
    if how == LINK_LEAVES:
        _edge(result, path)                                     # listed as a link that leaves the folder
        return None
    body = resolver.read(path)                                  # a file of a left-out folder that something runs is read, like any such file
    if body is None:
        _edge(result, path)
        _keep_unread(result, path)
    return body


def _places(resolver, name, rel, commands_only):
    """The files a name on a command line can mean. A command a hook runs starts in the PROJECT folder, so with no folder change before it the name
    is looked up there and beside the file that holds it, and BOTH are read when both hold it. After a `cd` the name is looked up in the folder the
    `cd` names (for a script that changes into its own folder: beside that script). The commands of a package script or a make recipe keep their own place."""
    if commands_only or name.startswith("py:"):
        out = [resolver.code(name, rel)]
        if commands_only and rel in resolver.started and not name.startswith("py:"):
            for place in _run_from(name, rel, True, resolver.started[rel]):
                out.append(resolver.code_in(name, posixpath.dirname(place)))
        return [target for target in dict.fromkeys(out) if target]
    cwd = getattr(name, "cwd", None)
    if cwd is not None and cwd != _UNPLACED:
        base, sub = cwd
        folder = posixpath.normpath(sub if base == "project" else posixpath.join(posixpath.dirname(rel), sub))
        if folder == ".." or folder.startswith("../"):
            return []
        target = resolver.code_in(name, "" if folder == "." else folder)
        return [target] if target else []
    out = []
    for folder in ("", posixpath.dirname(rel)):
        target = resolver.code_in(name, folder)
        if target and target not in out:
            out.append(target)
    return out


def _beside_left_out(resolver, name, rel):
    """The file an import of a file of a left-out folder means, beside it, or None. Such a folder is not walked, yet a file of it that is run is read, and so is
    what that file imports by a relative name. --exclude holds: a file the owner left out is not opened."""
    holder = rel.split("#", 1)[0]
    why = resolver.left_out_reason(holder)
    if not why or why == LEFT_BY_EXCLUDE:
        return None
    base = posixpath.dirname(holder)
    if name.startswith("py:"):
        mod = name[3:]
        dots = len(mod) - len(mod.lstrip("."))
        parts = [p for p in mod.lstrip(".").split(".") if p]
        for _ in range(max(0, dots - 1)):
            base = posixpath.dirname(base)
        stem = posixpath.join(base, *parts) if parts else base
        names, folders, tails = [stem + ".py", posixpath.join(stem, "__init__.py")], [""], ("",)
    elif name.startswith(("./", "../")):
        names, folders, tails = [name], [base], _CODE_TAILS
    else:
        return None
    for one in names:
        got = resolver.left_out_at(one, folders, tails)
        if got and got[1] != LEFT_BY_EXCLUDE:
            return got[0]
    return None


def _read_target(resolver, result, target, how):
    """The text of a file a command runs. A file that is there and cannot be read as text is kept in `result.unread`: a grade that passed it by would call
    the folder clean on a file it did not open."""
    body = resolver.read(target)
    if body is None:
        if target in resolver.media and how == "import":
            return None                 # an imported picture or font is handed to the program as data and is never run
        if how == "spread" and resolver.media.get(target) is not None:
            _edge(result, target)
            result.media_run.add(target)          # a shell handed the whole folder reads it: its lines are judged, and it is no row when they order nothing
            return None
        _edge(result, target)
        _keep_unread(result, target)
    return body


NAMED = "\x00"          # ends the root of a command line a rules file only names (no path can hold it)
# in the root of a command line that only a long line or a long code span gives: what it leads to is followed after everything else, under a limit of its own
LATE = "#\x00late"
_STARTER_ROOT = re.compile(r"#starter\d+(?:#\x00late)?\x00?\Z")


def _is_starter_root(rel):
    """A root that is one command line of a row of the list of what starts a run (`<file>#starterN`): it runs in the project folder, like a hook, and not in the
    folder of a package script or a make recipe."""
    return bool(_STARTER_ROOT.search(rel)) and posixpath.basename(rel.split("#", 1)[0]).lower() not in ("package.json", "makefile", "gnumakefile")


_TEXT_READ_NOTES = re.compile(r"^(?:eval|source|\.|(?:\S*/)?(?:bash|sh|zsh|dash|ksh|fish|pwsh|powershell) -c) ")


def _text_names_a_file(resolver, rel, name):
    """True when a piece of the name (the text cut at the characters the shell gives a meaning) is a file of the folder, or a pattern in it matches one, and also when the folder
    was not looked through to its end: then nothing may say there is none."""
    pieces, _cut = _text_pieces(name)
    before = resolver.gave_up
    return any(_word_places(resolver, piece, rel) for piece in pieces) or resolver.gave_up != before


def _glued_to_a_file(resolver, rel, name, folders):
    """True when the name is a file with a sign of the shell written against it (`x/y>log`): the file is there, so no line says it is absent."""
    pieces = [piece for piece in re.split(r"[<>&|;()]+", name) if piece]
    return pieces != [name] and any(_word_places(resolver, piece, rel) or resolver.left_out_at(piece, folders) for piece in pieces)


def _read_by_text(resolver, rel, what):
    """A note that names a command the text reader followed: the file its text names is a target, so the note would say the text is left alone and it is not."""
    return bool(_TEXT_READ_NOTES.match(what)) and _text_names_a_file(resolver, rel.split("#", 1)[0], what)


def _cap(resolver, result, base):
    """What a bound of the text reader leaves out limits the letter: the file that holds the command is listed as not graded."""
    if base not in result.unread:
        _keep_unread(result, base)
        getattr(resolver, "why", {}).setdefault(base, "past_follow_bound")    # the parent writes it as a cause of past_file_limit


def _recipe_commands(lines):
    """The recipe lines as the shell gets them: a line that ends in a backslash goes on with the next one (and keeps its own number), `$$` is `$`."""
    out, open_line = [], None
    for no, line in lines or ():
        first, text = (open_line[0], open_line[1] + " " + line) if open_line else (no, line)
        if text.endswith("\\"):
            open_line = (first, text[:-1].rstrip())
        else:
            out.append((first, text.replace("$$", "$")))
            open_line = None
    if open_line:
        out.append((open_line[0], open_line[1].replace("$$", "$")))
    return out


def _keep_commands(result, rel, lines):
    for no, command in lines:
        if (rel, no, command) in result.commands:
            continue
        if len(result.commands) >= MAX_JUDGED_COMMANDS:
            result.note(rel, "more than %d commands of scripts and targets; the rest are not judged" % MAX_JUDGED_COMMANDS)
            _cuts.cut(_cuts.COMMANDS, MAX_JUDGED_COMMANDS, rel.split("#", 1)[0])
            return
        result.commands.append((rel, no, command))


_FROM_OUTSIDE = re.compile(r"\s*(?:[\d^~<>=*]|v\d|latest\b|next\b|npm:|catalog:)")          # a version a registry is asked for, not a place in the tree
_PACKAGE_TABLES = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _a_packages_program(resolver, runner, script, packages):
    """With no script x, `yarn x`, `pnpm x` and `bun run x` start the program x of an installed package. True when the folder declares a package of that
    name from outside the tree: it is not an absent script. `npm run x` starts scripts only."""
    if runner == "npm":
        return False
    for pkg in dict.fromkeys(list(packages) + ["package.json"]):
        try:
            data = json.loads(_no_mark(resolver.read(pkg) or "{}"))
        except (ValueError, RecursionError):
            continue
        for table in _PACKAGE_TABLES:
            listed = data.get(table) if isinstance(data, dict) else None
            spec = listed.get(script) if isinstance(listed, dict) else None
            if isinstance(spec, str) and _FROM_OUTSIDE.match(spec):
                return True
    return False


def _folder_of_command(name, rel):
    """The folder a command of a runner starts in, from the folder change before it; the project folder when there is none."""
    cwd = getattr(name, "cwd", None)
    if cwd is None or cwd == _UNPLACED:
        return ""
    base, sub = cwd
    return posixpath.normpath(sub if base == "project" else posixpath.join(posixpath.dirname(rel), sub))


_NOT_ASKED = "(no script of this name in package.json: a command of {} itself or an installed tool)"


def _written(runner, script):
    """The command as a row names it: the word `run` is there only when the command holds it."""
    return f"{runner} run {script}" if getattr(script, "asked", False) else f"{runner} {script}"


def _follow_runners(named, rel, step, resolver, known, result, found, commands_only, quiet=0):
    """The package scripts and make targets a command names, followed. `quiet` is for a command read from words: 1, nothing is listed when the folder has no
    package.json or Makefile; 2, nothing is listed for a name that is not found either."""
    for runner, script in named.scripts:
        maybe, runner = runner.endswith(_MAYBE), runner.rstrip(_MAYBE)
        silent = 2 if maybe else quiet
        holds, unread = [], False
        chosen = getattr(script, "package", None)
        if runner == "pip":                                     # the value is the setup.py the install runs
            _sought(result, script, [_folder_of_command(script, rel)])
            for target in _places(resolver, script, rel, commands_only):
                _note_run(result.run_by, target, "py")
                body = _read_target(resolver, result, target, "handed")
                if body is not None:
                    _add(result, known, target, "run_under", step, found, body)
            continue
        packages = ([(pkg, None) for pkg in resolver.packages_named(chosen)] if chosen
                    else _runner_files(resolver, resolver.package_json, script, rel, commands_only))
        if not packages:
            _sought(result, chosen or "package.json", ["" if chosen else _folder_of_command(script, rel)])
        if silent and not packages and not chosen:
            continue                                            # words name a script of a folder that has no package.json: nothing of this folder is run
        if chosen and not packages:
            if maybe:
                continue
            result.note(rel, f"{_written(runner, script)} {_UNTOLD_PACKAGE}")
            continue
        for pkg, how in packages:
            body = _runner_text(resolver, result, rel, pkg, how)
            _hold(result, resolver, body)
            if body is None:
                unread = True
                continue
            if body and not parses_as_package(body):
                _edge(result, pkg)
                _keep_unread(result, pkg)                   # an unread file that a command runs
                getattr(resolver, "why", {}).setdefault(pkg, "unreadable")
                unread = True
                continue
            for name in (_install_scripts(body) if body and script == _ON_INSTALL else _scripts_run(body, runner, script)):
                command = package_script(body, name) if body else None
                if command is not None:
                    holds.append((pkg, body, name, command))
        if script != _ON_INSTALL and not holds and not unread and silent < 2 and not _a_packages_program(resolver, runner, script, [pkg for pkg, _how in packages]):
            why = "(no such script in package.json)" if getattr(script, "asked", False) else _NOT_ASKED.format(runner)
            why = _SCRIPT_ELSEWHERE if resolver.script_elsewhere(script) else why
            result.note(rel, f"{_written(runner, script)} {why}")
        for pkg, body, name, command in holds:
            _add(result, known, pkg, "run_under", step, found, None)
            _edge(result, pkg + "#" + name)
            found.append((pkg + "#" + name, _COMMAND, command))
            _keep_commands(result, pkg, script_lines(body, name))
    for target_name in named.targets:
        holds = []
        named_files = getattr(target_name, "files", ())
        makefiles = (_named_makefiles(resolver, target_name, rel, commands_only) if named_files
                     else _runner_files(resolver, resolver.makefile, target_name, rel, commands_only))
        beside = getattr(target_name, "beside", False)
        if beside and not makefiles:
            continue
        if not makefiles:
            for wanted in named_files or ("Makefile",):
                if not _has_variable(wanted):
                    _sought(result, wanted, [_folder_of_command(target_name, rel)])
        if quiet and not makefiles:
            continue
        started = {mk: posixpath.dirname(mk) for mk, _how in makefiles}          # make reads every include from the folder it was started in
        for mk, how in makefiles:                           # the list grows by the files each one includes
            body = _runner_text(resolver, result, rel, mk, how)
            _hold(result, resolver, body)
            _cuts.reading(mk)
            for word in make_includes(body) if body else ():
                place = posixpath.normpath(posixpath.join(started[mk], word))
                if place.startswith(("../", "/")):
                    result.note(mk, f"include {word} (outside the folder)")
                    continue
                got = resolver.stands(place)
                if got and got not in makefiles and len(makefiles) >= MAX_MAKE_INCLUDES:
                    _cuts.cut(_cuts.MAKE_INCLUDES, MAX_MAKE_INCLUDES, mk)
                if got and got not in makefiles and len(makefiles) < MAX_MAKE_INCLUDES:
                    makefiles.append(got)
                    started.setdefault(got[0], started[mk])
                    if started[mk] != posixpath.dirname(got[0]) and started[mk] not in resolver.started.setdefault(got[0], []):
                        resolver.started[got[0]].append(started[mk])
            if body is not None and mk in resolver.cut:          # make reads the whole of it: it is carried as a file that is run, past the size limit
                _add(result, known, mk, "run_under", step, found, None)
                _edge(result, mk)
            _cuts.reading(mk)
            recipe = make_recipe(body, target_name) if body else None
            if recipe is not None:
                holds.append((mk, body, recipe))
        if not holds and quiet < 2 and not beside:
            result.note(rel, f"make {target_name}".rstrip() + (_GIVEN_WHEN_IT_RUNS if any(_GIVEN_FILE.match(f) for f in named_files) else _NOT_IN_THE_NAMED_FILE if named_files else " (target not read in the Makefile)"))
        for mk, body, recipe in holds:
            _cuts.reading(mk)
            for what in _make_walk(body, target_name)[1]:
                result.note(mk, what[:MAX_NAME_CHARS])
            _add(result, known, mk, "run_under", step, found, None)
            _edge(result, mk + "#" + (target_name or "default"))
            found.append((mk + "#" + (target_name or "default"), _COMMAND, recipe))
            _keep_commands(result, mk, _recipe_commands(make_recipe_lines(body, target_name)))


def _hold(result, resolver, text):
    """What runs holds the path of a folder with no files: it counts as a place a run means."""
    if resolver.spelled and text:
        result.sought.update(resolver.spelled.held(text))


_MAY_LOAD = re.compile(r"\bsource\b|(?<![\w.])\.[ \t]")          # a script with neither writes no line that loads a file
_FOLDER_WORD = re.compile(r"\A(?:\$\{?\w+\}?|\$\((?:[^()\n]|\([^()\n]*\))*\))/")          # `$DIR/`, `$(dirname "$0")/`: what stands for the script's folder
MAX_LOADED = 20                   # files one script may have a start file load, with what those load in turn
UNOPENED_LOAD = "unopened_load"


def _open_loads(rel, text, step, resolver, known, result, found):
    """A file of the folder that a script makes a shell start file load is read and judged like a file that is run, and so is what it loads in turn:
    the line stays unfailed only when each of them is opened. A line with one that cannot be is kept in `resolver.unloaded`. A file that a loaded file
    loads behind a test may be absent. Gives the paths, as `rel` writes them, that were opened."""
    from . import grade_code as gc
    queue = [(line, rel, under, True) for line, under in gc.profile_loads(text, rel)]
    seen, opened = set(), set()
    while queue:
        line, holder, under, needed = queue.pop(0)
        target = posixpath.normpath(posixpath.join(posixpath.dirname(holder), under))
        if (line, target) in seen:
            continue
        seen.add((line, target))
        body = None if target.startswith("../") or len(seen) > MAX_LOADED else resolver.read(target)
        if body is None and not needed and not target.startswith("../") and len(seen) <= MAX_LOADED and resolver.there(target) is None:
            continue
        if body is not None:
            _note_run(result.run_by, target, "sh")
            if target != rel:
                _add(result, known, target, "run_under", step, found, body)
        if body is None or target in result.past:
            resolver.unloaded.add((rel, line))
            continue
        if holder == rel:
            opened.add(posixpath.normpath(under))
        queue += [(line, target, more, must) for must, more in gc.profile_loads(body, target, loaded=True)]
    return opened


def _follow_run_under(rel, text, step, resolver, known, result, found, commands_only=False, starter=False):
    name_of = rel.split("#", 1)[0]
    if resolver.spelled:
        settings = not commands_only and name_of.lower().endswith((".json", ".jsonc", ".toml"))     # of a settings file only its commands run
        _hold(result, resolver, "\n".join(command_strings(name_of, text)) if settings else text)
    if commands_only:
        named = Named()
        for line in text.splitlines():
            got = command_names(line)
            named.finds += got.finds
            named.untold = named.untold or got.untold
            for name, runs in got.starred.items():
                _star(named.starred, name, runs)
            named.files += _files_of(line, got)
            for name, language in _runs_of(line, got):
                _note_run(named.runs, name, language)
            for word in _fed_to_a_shell(line, got.words):
                _note_run(named.runs, word, "sh")
            named.launched.update(_launched_words(line, got.words))
            named.words += got.words
            named.data |= got.data
            named.held |= got.held
            named.interprets |= got.interprets
            named.scripts += got.scripts
            named.targets += got.targets
            named.py_modules += got.py_modules
            named.not_followed += got.not_followed
            named.cut += [x for x in got.cut if x not in named.cut]
        rel = rel.split("#", 1)[0]
        commands_only = commands_only and not starter
    else:
        named = run_under_names(rel + ".sh" if rel in resolver.media else rel, _sources_beside_itself(text))  # a picture a shell is handed is read as shell lines
        result.start_names.update(_names_it_may_start(rel.split("#", 1)[0], text))
        if _MAY_LOAD.search(text) and _flow._WORTH.search(text):
            loaded = _open_loads(rel, text, step, resolver, known, result, found)
            named.not_followed = [what for what in named.not_followed          # the file is read: no line says its load was left alone
                                  if not (str(what).startswith(("source ", ". "))
                                          and posixpath.normpath(_FOLDER_WORD.sub("", str(what).split(" ", 1)[1].strip("\"'"))) in loaded)]
    if named.untold:                                    # said, and it limits the letter: what those files hold is not read
        _not_vouched(resolver, result, rel, _UNTOLD_FIND)
    for find in [*named.finds, *_two_star_finds(named.runs, named.starred)]:          # walked last, after everything else that is followed
        walk_of = (rel, commands_only, find, step)
        if walk_of not in result.walks:
            result.walks.append(walk_of)
    for module in named.py_modules:                     # a module run by name from a folder that holds no files
        _sought(result, str(module).replace(".", "/"), [_folder_of_command(module, rel)])
    hook = starter or not commands_only and name_of.lower().endswith((".json", ".jsonc", ".toml")) and posixpath.basename(name_of).lower() != "package.json"
    for what in named.not_followed:
        if isinstance(what, _ToolRow):
            row = _tool_row(resolver, rel, what) if hook else None
            if row:
                result.tool_rows.append((rel,) + row)
            continue
        if _read_by_text(resolver, rel, what):
            continue                                           # a name that stands in the text of the command is followed: it is not also printed as left alone
        result.note(rel, what)
    for what in named.cut:
        result.note(rel, what)
        _cap(resolver, result, rel.split("#", 1)[0])
    page = rel.split("#", 1)[0].lower().endswith(_PAGE_ENDINGS)          # a path a page only quotes (a picture's source) is shown, not opened by code
    for name in named.code_files:
        beside = None if isinstance(name, Mentioned) else _beside_left_out(resolver, name, rel)
        for target in dict.fromkeys((resolver.code(name, rel), beside)):          # which of the two a program loads is not told here: both are read
            if target is None and not page and not isinstance(name, Mentioned):
                out = _leaving_import(resolver, name, rel)
                if out:
                    _edge(result, out)                      # an import runs a file through a link that leaves the folder
            if target is None or target == rel:
                continue
            if isinstance(name, Mentioned):
                result.later.append((result.node, result.holder, target, step, "shown" if page else "mentioned"))
                continue
            if isinstance(name, Loaded) and posixpath.splitext(target)[1].lower() not in CODE_EXT:
                _note_run(result.run_by, target, name.language)
                _note_hand(result, name, target)
            result.importing = isinstance(name, (Imported, Required)) or name.startswith("py:")
            body = _read_target(resolver, result, target, "import" if isinstance(name, Imported) else "handed")
            if body is not None:
                _add(result, known, target, "run_under", step, found, body)
            result.importing = False
    for name in named.files:
        if isinstance(name, First):
            targets, gone = _first_word_files(resolver, name, rel)
            if gone:
                _edge(result, gone[0])                  # what is run is a file the owner left out: it is listed as left out
                result.note(rel, f"{name} ({gone[1]})")
            for target in targets:
                if not posixpath.splitext(target)[1]:
                    _note_run(result.run_by, target, "direct")
                body = _read_target(resolver, result, target, "handed")
                if body is not None:
                    _add(result, known, target, "run_under", step, found, body)
            continue
        taken_out = False
        if _PATTERN.search(name) and (name in named.runs or name in named.launched):
            for out in resolver.links_out_matching(name, _word_folders(name, rel)):
                _edge(result, out)                          # a star takes a link that leaves the folder, as the written path would
                taken_out = True
        targets = _places(resolver, name, rel, commands_only)
        if not targets:
            if name.startswith("py:"):
                continue                                   # an import of a library, not of the folder
            cwd = getattr(name, "cwd", None)
            if cwd is None:
                folders = ["", posixpath.dirname(rel)]
            elif cwd == _UNPLACED:
                folders = []
            else:
                base, sub = cwd
                folders = [posixpath.normpath(sub if base == "project" else posixpath.join(posixpath.dirname(rel), sub))]
            _sought(result, name, folders)
            out = resolver.link_out_at(name, folders, _CODE_TAILS)
            if out and (name in named.runs or name in named.launched):
                _edge(result, out)                          # something runs a file through a link that leaves the folder, at whatever step it is run
            gone = resolver.left_out_at(name, folders, _CODE_TAILS)
            if not gone and any(resolver.folder_there(posixpath.join(folder, name)) for folder in folders):
                continue                                   # a folder of that name is there: there is no file to follow
            if gone and gone[1] != LEFT_BY_EXCLUDE:          # every name of this list is a file a command runs
                targets = [gone[0]]          # something runs a file of a left-out folder: that one file is read; the folder stays left out
            elif gone:
                if name in named.runs:
                    _edge(result, gone[0])                  # something runs a file the owner left out: it is listed as left out
                result.note(rel, f"{name} ({gone[1]})")        # the file is there; the grade does not open it
            elif name in named.interprets:
                pass                                       # an interpreter that is not in the folder: nothing of the folder is left unread
            elif cwd not in (None, _UNPLACED):
                if not _PATTERN.search(name) and not _glued_to_a_file(resolver, rel, name, folders):          # the files a pattern means are looked up with the words
                    result.note(rel, name + " (no such file in the folder it changes into)")
            elif taken_out:
                pass                                       # the pattern does mean a file: a link that leaves the folder, which its own row names
            elif (cwd != _UNPLACED                            # where the folder cannot be placed, its own row says so: what is there cannot be told
                  and not name.startswith("-") and ("/" in name or posixpath.splitext(name.lower())[1] in CODE_EXT) and not _WHITE.search(name)
                  and not _text_names_a_file(resolver, rel, name) and not _glued_to_a_file(resolver, rel, name, folders)):
                # a script a command names: with a folder in its path, or with the ending of a script. A linked program looks beside the real file,
                # which is not followed, so nothing is said about what stands there
                why = "this file is a link, and what it names beside the real file is not followed" if resolver.is_link(rel.split("#", 1)[0]) else \
                    "outside the folder" if _goes_out(name, rel, pointer=True) else "no such file in the folder"
                result.note(rel, f"{name} ({why})")
            if not targets:
                continue
        for target in targets:
            if name in named.runs and not _a_page_under_a_wildcard(resolver, name, target):
                _note_run(result.run_by, target, named.runs[name])
                _note_hand(result, name, target)
            body = _read_target(resolver, result, target, "handed" if _by_its_own_name(name, target) else "spread")
            if body is None:
                continue
            _add(result, known, target, "run_under", step, found, body)
    cuts, fed = [], None
    for name in named.words:                                # one rule at the row: a word that is a file of the folder is a target, text or not
        placed = _word_places(resolver, name, rel, cuts, text)
        if not placed and name not in named.interprets and not _CUT_AT.search(name) and _goes_out(name, rel, pointer=commands_only) and not _found_inside(resolver, name, rel) \
                and all(_leaves(posixpath.normpath(posixpath.join(folder, name))) for folder in resolver.started.get(rel, ())) and not _already_named(result, rel, name):          # a word that holds a shell character is named by its cut pieces, once
            result.note(rel, f"{name} (outside the folder)")
        only_data = name in named.data and name not in named.held
        if _PATTERN.search(name):
            if fed is None:
                fed = _words_fed_to_a_program([part for line in command_strings(name_of, text) for part in line.split("\n")])
            if name in fed:
                for out in resolver.links_out_matching(name, _word_folders(name, rel)):
                    _edge(result, out)                      # a star fed to a shell takes a link that leaves the folder, as the written path would
        if not placed and name in named.launched:
            _sought(result, name, _word_folders(name, rel))
            out = resolver.link_out_at(name, _word_folders(name, rel))
            if out:
                _edge(result, out)                          # a pipe or a redirect runs a file through a link that leaves the folder
        for target in placed:
            if target == rel or target in resolver.media and _ends_bold_words(name, text, rel):
                continue
            if named.runs.get(name) == "sh" and posixpath.splitext(target)[1].lower() not in CODE_EXT \
                    and not (target.lower().endswith(_NEVER_A_PROGRAM) and _PATTERN.search(name)) \
                    and not _a_page_under_a_wildcard(resolver, name, target):
                _note_run(result.run_by, target, "sh")
                _note_hand(result, name, target)
            if only_data:
                result.later.append((result.node, result.holder, target, step, "run_under"))          # named, not run: opened after what is run
                continue
            body = _read_target(resolver, result, target, "handed" if name in named.held and _by_its_own_name(name, target) else "spread")
            if body is not None:
                _add(result, known, target, "run_under", step, found, body)
    for pattern in cuts:
        result.note(rel, f"{pattern} (a pattern that matches more files than are looked at)")
        _cap(resolver, result, rel.split("#", 1)[0])
    _follow_runners(named, rel, step, resolver, known, result, found, commands_only)
    for module in named.py_modules:
        targets = []
        for place in _run_from(module, rel, commands_only):
            target = resolver.code("py:" + module, place)
            if target and target not in targets:
                targets.append(target)
        for target in targets:
            body = _read_target(resolver, result, target, "handed")
            if body is not None:
                _add(result, known, target, "run_under", step, found, body)
        for place in [] if targets else _run_from(module, rel, commands_only):
            out = _leaving_import(resolver, "py:" + module, place)
            if out:
                _edge(result, out)                          # a module is run through a link that leaves the folder

