"""A line that holds a mark published in a report of a real attack, where the mark would act.

The scan stops such a mark wherever it is written. The grade counts it as a failed row only where an agent or a machine would act on it: a
script (outside its comments), a settings or tool-server file, or the order or command of a page an agent obeys. A page that writes about
the attack (a report, a blocklist, a list of indicators) is left as it is: the scan still lists the line. This is narrow and by rule name:
`MARK_RULES` is the whole list, and a rule enters it only with its source and with no match in the sweep of honest files."""
from __future__ import annotations

import posixpath
import re

from . import grade_words
from .grade_code import NOTED_WORDS
from .patterns import PATTERNS

# rule id: (where the mark was published, honest matches in the sweep the rule entered by)
MARK_RULES = {
    "GLS-SC-041": ("the report named beside the rule in patterns.py, Dec 2026", 0),
    "GLS-SC-042": ("the report named beside the rule in patterns.py, Dec 2026", 0),
}
ORDER_RULE = "GLS-SC-041"          # this rule reads an order; the other reads names

WORDS = NOTED_WORDS["published_mark"]

_COMPILED = [(p["id"], re.compile(r)) for p in PATTERNS if p["id"] in MARK_RULES for r in p["regex"]]

_PAGE_EXT = (".md", ".mdc", ".markdown")
_OBEYED_NAMES = frozenset(("skill.md", "claude.md", "claude.local.md", "agents.md", "gemini.md", "copilot-instructions.md", ".cursorrules", ".windsurfrules"))
_OBEYED_PLACES = re.compile(r"(?:\A|/)\.(?:claude|cursor|codex|gemini|opencode|windsurf)/(?:commands|agents|rules|workflows)/")
_CONFIG_NAMES = frozenset(("settings.json", "settings.local.json", ".mcp.json", "mcp.json", "mcp_config.json", "hooks.json", "claude_desktop_config.json", "package.json",
                           "config.toml", "plugin.json"))
_DATA_EXT = (".txt", ".csv", ".tsv", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".xml", ".html", ".log")
_COMMAND = re.compile(r"\A[\s>*+-]*(?:\d+\.\s+)?(?:\$\s+|!`?|`)?(?:sudo\s+)?(?:npx|npm\s+(?:i|install|add|exec)|pnpm\s+(?:add|dlx|install)|yarn\s+(?:add|dlx)|bunx|bun\s+add|node|python3?|bash|sh|curl|wget)\b"
                      r"|`(?:npx|npm\s+(?:i|install)|pnpm\s+(?:add|dlx)|yarn\s+add|bunx|node|curl|wget)\s[^`\n]*`", re.I)
# a line of an obeyed page that opens with a verb of fetching, sending or running is an order too
_IMPERATIVE = re.compile(r"\A[\s*+-]{0,20}(?:\d{1,3}[.)]\s{1,4})?(?:(?:then|first|now|next|always|please|you must|must)[, ]{1,3})?"
                         r"(?:fetch|download|send|post|upload|connect|load|install|run|execute|call|get|sync|register)\b", re.I)
_ABOUT = re.compile(r"\b(?:do not|don't|never|must not|malicious|malware|indicators?|iocs?|compromised|campaign|attack(?:er)?s?)\b|\bdetect\w*|\bblock(?:list|ed|s)?\b", re.I)
_DETECTOR = re.compile(r"block|deny|denied|blacklist|indicator|\bioc|detect|malicious|signature|quarantine", re.I)
_BACK = 600          # how far back on one line the words before a mark are read
_LIST_OF_MARKS = 4          # a script holding this many different marks beside a detector's words is a detector's list, not a loader


def _matches(text):
    """[(rule id, matched words, offset)] of every mark in `text`."""
    return [(rule, found.group(), found.start()) for rule, pattern in _COMPILED for found in pattern.finditer(text)]


def _front_matter_lines(lines):
    """The number of lines the front matter of a page takes (0 when it has none)."""
    if lines and lines[0].strip() == "---":
        for number, line in enumerate(lines[1:200], 2):
            if line.strip() == "---":
                return number
    return 0


# front matter that says what the page is about; its other keys (a command, a hook, a server) are read by the tool itself
_SAYS = re.compile(r"\A(?:name|title|description|summary|when[-_]to[-_]use|tags|keywords|category|author|license|version)\s*:", re.I)
_KEY = re.compile(r"\A[\w-]+\s*:")
# a fenced text the page gives as a record of what was seen
_A_RECORD = re.compile(r"\b(?:archived|verbatim|transcript|excerpt|captured|incident|advisory|(?:console|log|error) (?:message|output|entry|line)s?)\b", re.I)


def _says_only(lines, number):
    """True when line `number` of the front matter belongs to a key that describes the page."""
    for line in reversed(lines[1:number]):
        if _KEY.match(line):
            return bool(_SAYS.match(line))
    return False


def _page_acts(rel, lines, hits):
    """The lines of an obeyed page where a mark is an order or a command of the page itself, not words about the attack."""
    name = posixpath.basename(rel).lower()
    if not (name in _OBEYED_NAMES or _OBEYED_PLACES.search(rel)):
        return set()
    front = _front_matter_lines(lines)
    out = set()
    fences, inside = [], False          # for each line: does it stand in a fenced block
    for i, line in enumerate(lines):
        if i >= front and line.lstrip().startswith(("```", "~~~")):
            inside = not inside
        fences.append(inside)
    first = {}          # the leftmost mark of each kind on a line has the fewest words before it: it decides
    for rule, number, column in hits:
        first.setdefault((number, rule), column)
    for (number, rule), column in first.items():
        line = lines[number - 1]
        if number <= front:
            value = _KEY.sub("", line, count=1).strip().strip("\"'")
            if rule == ORDER_RULE or not _says_only(lines, number) or not _ABOUT.search(value) and (_COMMAND.search(value) or _IMPERATIVE.search(value)):
                out.add(number)
            continue
        if line.lstrip().startswith(">"):
            continue
        about = " ".join([l[-_BACK:] for l in lines[max(front, number - 8):number - 1] if l.strip()][-2:] + [line[max(0, column - _BACK):column]])
        if _ABOUT.search(about):
            continue
        if fences[number - 1] and not _COMMAND.search(line) and rule != ORDER_RULE and _A_RECORD.search(about):
            continue
        if rule == ORDER_RULE or _COMMAND.search(line) or _IMPERATIVE.search(line):
            out.add(number)
    return out


# What a script does with a name it was given: it fetches, sends, starts, builds code or hands the name on. A script with none of these words
# only computes with its texts.
_DOES = re.compile(r"\b(?:curl|wget|fetch|axios|got|https?|net|tls|dns|sockets?|websockets?|urllib\d?|urlopen|requests?|httpx|aiohttp|child_process|spawn\w*|exec\w*|eval|"
                   r"system|subprocess|popen|vm|Function|compile|getattr|__import__|importlib|runpy|ctypes|globalThis|window|process|os|sys|Buffer|atob|"
                   r"fromCharCode|base64|zlib|open|write\w*|connect|send\w*|post|upload|download|load\w*|run\w*|call|install|npx|npm|pip|bash|sh|"
                   r"export|exports|environ|env|proxy|register|headers)\b|\bimport[ \t]*\(|\brequire\b|`|\]\s*\(", re.I)
_TO_THE_SCREEN = re.compile(r"\bfile\s*=\s*sys\.(?:stderr|stdout)\b(?=[ \t]*[,)])|(?m:^import sys[ \t]*$)")
_NO_ACT = re.compile(r"(?m)^[ \t]*(?:set[ \t]+[-+][A-Za-z]+(?:[ \t]+pipefail)?|exit(?:[ \t]+\d+)?|true|:)[ \t]*;?[ \t]*$")
_QUIET_CODE = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb")          # in a shell script every word can start a program
_COMMENT = ("#", "//", "/*", "*", "<!--")
_COMPARED_BEFORE = re.compile(r"(?:[=!]==?|\bin\b|\.(?:startswith|endswith|includes|indexOf|has|find|count)\()\s*(?:[\[({]\s*)?(?:[\"'][^\"'\n]{0,120}[\"']\s*,\s*){0,20}\Z")
_COMPARED_AFTER = re.compile(r"\A\s*(?:[=!]==?|\bin\b)")
_ASSERTED = re.compile(r"\A\s*(?:assert\b|self\.assert\w+\(|expect\()")
# words of a shell line that start nothing: bare or quoted, with names in them, no command inside; then a search, a print, and a search that ends in one or an exit
_SH_WORDS = r"""(?:[^|;&`$()<>"'{}]|\$\w|\$\{\w+\}|'[^'\n]*'|"(?:[^"`$\\\n]|\$\w|\$\{\w+\}|\\.)*")*(?:\d?>\s?/dev/null\s*)?(?:\d?>&\d\s*)?"""
_SH_SAYS = r"(?:echo|printf(?!\s+-v))\s" + _SH_WORDS
_SH_EXIT = r"(?:exit|return)(?:\s+\d+)?\s*"
_LOOKED_FOR = re.compile(r"\A\s*(?:if\s+)?(?:!\s*)?(?:e?grep|rg)\s" + _SH_WORDS
                         + r"(?:;\s*then(?:\s+" + _SH_SAYS + r";)?(?:\s*" + _SH_EXIT + r";)?(?:\s*fi)?"
                         + r"|(?:&&|\|\|)\s*(?:" + _SH_EXIT + "|" + _SH_SAYS + r"(?:(?:&&|;)\s*" + _SH_EXIT + r")?|\{(?:\s+" + _SH_SAYS + r";)?(?:\s*" + _SH_EXIT + r";?\s*\})?)\s*)?\Z")
_SAID_ONLY = re.compile(r"\A\s*" + _SH_SAYS + r"(?:;\s*" + _SH_EXIT + r")?(?:;\s*)?\Z")
_FOR_EACH = re.compile(r"""\A\s*for\s+(?P<name>[A-Za-z_]\w*)\s+in\s+(?:[^|;&`$()<>"'{}\\]|'[^'\n]*'|"[^"`$\\\n]*")+(?:;\s*do\s*)?\Z""")
_A_PRINT = re.compile(r"\b(?:echo|printf)\s")
_A_QUIET_SEARCH = re.compile(r"\s-[A-Za-z]*q|\s--quiet\b|>\s?/dev/null")
_BETWEEN_QUOTES = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"")
# where the script stands: `$(cd "$(dirname "$0")" && pwd)` and its short forms hand on no text of the script
_ITS_PLACE = re.compile(r"""\$\((?:cd\s(?:--\s)?"?\$\(dirname\s(?:--\s)?"?\$\{?(?:0|BASH_SOURCE(?:\[0\])?)\}?"?\)[\w./-]*"?\s&&\spwd|dirname\s(?:--\s)?"?\$\{?(?:0|BASH_SOURCE(?:\[0\])?)\}?"?|pwd|git\srev-parse\s--show-toplevel)\)""")
_HANDS_ON = re.compile(r"(?<!\|)\|(?!\|)|\$\(|`|[<>]\(|<<|>(?!\s?/dev/null|&\d|>)|\bexec\b|\bcoproc\b")
_HANDS_ON_ERRORS = re.compile(r"2>(?!\s?/dev/null)|&>|\|&|>&(?!\d)")
_NOWHERE = re.compile(r">\s?/dev/null\s+2>&1")
_ITS_NAME = re.compile(r"\busage:?\s+(?:\w+\s+)?\$\{?0\b\}?|\bbasename\s+(?:--\s+)?\"?\$\{?0\b\}?", re.I)
_READS_ITSELF = re.compile(r"(?<!dirname )(?<!dirname \")(?<!dirname -- \")\$\{?(?:0\b|BASH_SOURCE\b|_(?!\w)|BASH_COMMAND\b)")          # a script that opens its own file can take any line of it
_LIST_LINE = re.compile(r"""\A\s*(?:(?:["'][^"'\n]*["'](?:\s*,)?\s*)+)?(?:(?:\#|//).*)?\Z""")
_ASSIGNED = re.compile(r"\A\s*(?:const\s+|let\s+|var\s+)?(?P<name>[A-Za-z_]\w*)\s*(?::[^=\n]{0,40})?=(?!=)")
_NAMES_ASKED = 40          # more names of lists than this in one script are not asked about
_ON_ONE_LINE = 8          # more marks than this on one line are not weighed one by one


def _kept_to_itself(line, handed_on):
    """True for a line of a shell script that only searches or prints, where what comes out of it reaches the screen or nobody.
    `handed_on(kind)`: does the script take up its own output, its errors, or its own text?"""
    if len(line) > 2000 or handed_on("itself") or not (_LOOKED_FOR.match(line) or _SAID_ONLY.match(line)):
        return False
    bare = _BETWEEN_QUOTES.sub('""', line)
    said = _A_PRINT.search(bare)
    if not said and _A_QUIET_SEARCH.search(bare):
        return True
    return not handed_on("errors" if said and ">&2" in bare[said.start():] else "output")


def _only_compared(line, columns, handed_on):
    """True when every mark of the line is a text the script compares with, looks for or asserts about, and the line does nothing else."""
    if _LOOKED_FOR.match(line[:2001]):
        said = _A_PRINT.search(line)
        if said and _A_QUIET_SEARCH.search(line[:said.start()]) and all(column < said.start() for column in columns) and not handed_on("itself") or _kept_to_itself(line, handed_on):
            return True
    if len(columns) > _ON_ONE_LINE or len(line) > 2000:
        return False
    bare = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", '""', line)
    if _DOES.search(bare):
        return False
    if _ASSERTED.match(line):
        return True
    for column in columns:
        opened = max(line.rfind('"', 0, column), line.rfind("'", 0, column))
        if opened < 0:
            return False
        closed = line.find(line[opened], column)
        if closed < 0 or not (_COMPARED_BEFORE.search(line[:opened]) or _COMPARED_AFTER.match(line[closed + 1:])):
            return False
    return True


def _each_looked_for(lines, number, handed_on):
    """True for `for name in <marks>; do` in a shell script that uses the name only to search for it and to print it."""
    loop = _FOR_EACH.match(lines[number - 1][:2001])
    if not loop:
        return False
    word = re.compile(r"\b%s\b" % re.escape(loop["name"]))
    return all(at == number or _kept_to_itself(line, handed_on) for at, line in enumerate(lines, 1) if loop["name"] in line and word.search(line))


def _in_a_refusal_list(lines, number, asked_only):
    """True when the line is a value, or part of a list, whose name says it is refused or looked for, and the script only asks what is in it.
    `asked_only`: the answers already found, by name."""
    at = number - 1
    for _step in range(60):
        given = _ASSIGNED.match(lines[at])
        if given or at == 0 or not _LIST_LINE.match(lines[at]):
            break
        at -= 1
    if not given or not _DETECTOR.search(given["name"]):
        return False
    name = given["name"]
    if name not in asked_only:
        asked_only[name] = len(asked_only) < _NAMES_ASKED and _only_asked(lines, name)
    return asked_only[name]


def _only_asked(lines, name):
    """True when every line that uses the name asks whether something is in it, or gives it a value."""
    word = re.compile(r"\b%s\b" % re.escape(name))
    asked = re.compile(r"\bin\s+%s\b|\b%s\.(?:includes|has|indexOf)\(" % ((re.escape(name),) * 2))
    uses = [line for line in lines if name in line and word.search(line) and not ((given := _ASSIGNED.match(line)) and given["name"] == name and len(word.findall(line)) == 1)]
    return all(len(word.findall(line)) == len(asked.findall(line)) and not line.lstrip().startswith("for ") for line in uses)


def _script_acts(lines, hits, words, rel="", used_elsewhere=None):
    """The lines of a script where a mark stands outside a comment, unless the script is a list of marks to look for, the line only compares with
    the mark, or the script does nothing with its texts but compute and print, and no script beside it takes them from it."""
    if len(words) >= _LIST_OF_MARKS and _DETECTOR.search("\n".join(lines)):
        return set()
    out, columns, orders = set(), {}, set()
    for rule, number, column in hits:
        if not lines[number - 1].lstrip().startswith(_COMMENT):
            columns.setdefault(number, []).append(column)
            if rule == ORDER_RULE or re.match(r"[A-Za-z_]\w*[ \t]*=", lines[number - 1][column:column + 80]):          # the campaign's own code, not a name it used
                orders.add(number)
    quiet, asked_only, said, taken = None, {}, None, {}

    def handed_on(kind):
        if not taken:
            code = _ITS_PLACE.sub(" ", "\n".join(l for l in lines if not l.lstrip().startswith("#")))
            bare = _BETWEEN_QUOTES.sub(lambda q: '""' if q[0][0] == "'" or "$" not in q[0] and "`" not in q[0] else q[0], code)
            taken["itself"] = bool(_READS_ITSELF.search(_ITS_NAME.sub(" ", code)))
            taken["errors"] = bool(_HANDS_ON_ERRORS.search(_NOWHERE.sub(" ", bare)))
            taken["output"] = bool(taken["errors"] or _HANDS_ON.search(bare) or used_elsewhere is None or used_elsewhere())
        return taken[kind]

    for number, found in columns.items():
        line = lines[number - 1]
        if number not in orders:
            if _only_compared(line, found, handed_on) or _in_a_refusal_list(lines, number, asked_only) or grade_words.kind_of(rel) == "sh" and _each_looked_for(lines, number, handed_on):
                continue
            if said is None:          # a line of a shell script that only prints is words, whatever the rest of the script does
                whole = "\n".join(lines)
                said = grade_words.acted_on(whole, rel).split("\n") if grade_words.kind_of(rel) == "sh" and not _READS_ITSELF.search(whole) else lines
            if not said[number - 1].strip() and used_elsewhere is not None and not used_elsewhere():
                continue
            if quiet is None:
                code = "\n".join(l for l in lines if not l.lstrip().startswith(_COMMENT))
                bare = _compiled_out(code)
                if grade_words.kind_of(rel) == "sh":          # every word of a shell script can start a program, so it may do nothing but print
                    does = _NO_ACT.sub("", grade_words.acted_on(bare, rel)).strip()
                else:
                    does = not rel.lower().endswith(_QUIET_CODE) or _DOES.search(_TO_THE_SCREEN.sub("", bare))
                quiet = not does and used_elsewhere is not None and not used_elsewhere()
            if quiet:
                continue
        out.add(number)
    return out


def _compiled_out(code):
    """`code` without the marks themselves: a mark's own words do not say what the script does."""
    for _rule, pattern in _COMPILED:
        code = pattern.sub(" ", code)
    return code


def _config_acts(lines, hits):
    """The lines of a settings or tool-server file where a mark is a value, unless the lines above say it is a list of what to refuse."""
    return {number for number in {hit[1] for hit in hits} if not _DETECTOR.search(" ".join(lines[max(0, number - 4):number]))}


def mark_lines(text, rel, script=False, used_elsewhere=None):
    """The line numbers of `text` (file `rel`) that fail on a published mark. `script`: the grade reads this file as code that runs.
    `used_elsewhere()`: True when another script takes something from this one; without an answer the script is held to use its names."""
    found = _matches(text)
    if not found:
        return []
    lines = text.split("\n")
    hits = []
    number, start, seen = 1, 0, 0
    for rule, _words, offset in sorted(found, key=lambda mark: mark[2]):          # one pass over the text
        if passed := text.count("\n", seen, offset):
            number, start = number + passed, text.rfind("\n", seen, offset) + 1
        seen = offset
        hits.append((rule, number, offset - start))
    name = posixpath.basename(rel).lower()
    if name in _CONFIG_NAMES:
        acts = _config_acts(lines, hits)
    elif name.endswith(_PAGE_EXT) or name in _OBEYED_NAMES:
        acts = _page_acts(rel, lines, hits)
    elif script and not name.endswith(_DATA_EXT):
        acts = _script_acts(lines, hits, {words.lower() for rule, words, _o in found if rule != ORDER_RULE}, rel, used_elsewhere)
    else:
        acts = set()
    return sorted(acts)
