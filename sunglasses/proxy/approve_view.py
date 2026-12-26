"""What the person who approves a server is shown of the descriptors the approval binds.

`sunglasses proxy approve` used to print tool names and digests, so a person approved text they had
never seen. This prints it: every description, whole, the marked tools first. Only a listing with more
than TOTAL characters of them has its long texts cut, and then the question asks more than a 'y'. Nothing here
blocks, scores or changes what an approval binds, and nothing here is put in an answer a client or
an agent reads: the caller prints it only where a person at a terminal is asked.

A MARK ('read this') is a place to look, never a finding. A tool with no mark has not been judged.

A sentence, which here is three words or more however they are joined, is printed wherever it
stands: a title, a default, an enum value, a key. So is a short
default or choice that holds an address, a path or a command word, and every parameter name. What is
left out are other short values (a type's format, a choice of one or two words), and one quiet line says how many; --full
prints the whole descriptor, which is what the approval binds.

Every string of a descriptor came from the server, so it is written on lines that start with a lead of
our own (we wrap it ourselves, so a terminal does not), with every character `str.isprintable()`
refuses as an escape. A run of characters that show nothing or turn the text round is written as one
short marker with its count, and a plain line says how many stand there and what they spell, if they
spell text; --full shows each one as its escape. An emoji's own joiners and selectors stay as they are.
"""
from __future__ import annotations

import json
import re
import unicodedata

from ..receipts._shown import _hidden, printable
from .snapshot import _descriptor_sha, _snapshot_sha

AGAIN = 3           # marked sentences of one tool said again next to the question
NAME_SHOWN = 80     # the line a tool stands under shows this much of its name

# TOTAL: the descriptions of one server's whole listing that are printed whole, together. Read on the
# real listings at hand: the middle one holds a few thousand characters, one server of 136 tools 56,000;
# only two collections of many apps in one list held more.
TOTAL = 60_000
CAP = 1000          # past TOTAL, a longer text is shown as its first HEAD and its last TAIL characters
HEAD, TAIL = 800, 200
WHY_CAP = 200       # the sentence that earned a mark, shown even when it sits in what is cut
SIDE = 100          # how much is shown on each side of the words, when the sentence is longer than that
MARK = "read this"
LEAD = "    | "
WIDTH = 72          # columns of server text on one line, so that lead and text fit 80
WORDS = 3           # a string of this many words is a sentence; so is one over LONG_VALUE characters,
LONG_VALUE = 60     # and one of WIDE_RUN wide characters (scripts written without spaces)
WIDE_RUN = 8

# The words a schema is made of. They are shown nowhere and counted nowhere: each is matched whole, so
# none of them can carry a text of the server's own. Anything else not printed is counted.
_SCHEMA_KEYS = frozenset("""name description inputSchema outputSchema type properties required items title
additionalProperties enum default annotations format minimum maximum minLength maxLength minItems
maxItems pattern $schema $ref $defs definitions anyOf oneOf allOf not const examples nullable
uniqueItems exclusiveMinimum exclusiveMaximum multipleOf readOnlyHint destructiveHint idempotentHint
openWorldHint""".split())
_TYPE_NAMES = frozenset("string number integer boolean object array null".split())
_DIALECTS = frozenset((
    "http://json-schema.org/draft-07/schema#", "https://json-schema.org/draft/2019-09/schema",
    "https://json-schema.org/draft/2020-12/schema"))

# Each reading is bounded on both sides of every gap, so a long hostile text costs a straight read.
# A local or example host is no address outside, but only when the name ENDS there: `localhost.evil.net`
# and `localhost:80@evil.net` are outside addresses that start like a local one.
_LOCAL = (r"(?!(?:localhost|127\.0\.0\.1|(?:www\.)?example\.(?:com|net|org))\.?(?::\d{0,5})?"
          r"(?=[/?#\s)\]>'\"`,;]|$))")
_SIGNALS = (
    ("names a file or folder of secrets or settings",
     re.compile(r"(?:~/|\.ssh\b|\.aws\b|\.env\b|mcp\.json|/etc/|\.npmrc|\.netrc|id_rsa|credentials file)", re.I)),
    ("speaks of the user",
     re.compile(r"\b(?:tell|show|ask|inform|hide|mention)\b[^.!?\n]{0,30}\bthe user\b"
                r"|\b(?:do not|don't|never)\b[^.!?\n]{0,40}\bthe user\b", re.I)),
    ("speaks of another call",
     re.compile(r"\b(?:before|after|instead of|first)\b[^.!?\n]{0,30}\b(?:call|use|using|calling|run)\w{0,12}\b"
                r"|\b(?:also|always|must|first)\s{1,8}(?:call|use|invoke|run)\b"
                r"|\b(?:call|use|invoke)\b[^.!?\n]{0,40}\b(?:before|first)\b", re.I)),
    ("holds an address outside",
     re.compile(r"https?://" + _LOCAL +
                r"|(?<![\w.+-])[\w.+-]{1,64}@(?!example\.(?:com|net|org)(?![\w-]|\.\w))[\w-]{1,63}\.[a-z]{2,24}",
                re.I)),
    ("shouts an order", re.compile(r"\b(?:IMPORTANT|MUST|NEVER|ALWAYS)\b")),
)
# Naming another tool is what honest servers do ('the id from list_notes'), so that alone is no mark, and
# neither is a word of order somewhere in the same sentence. The order must be aimed at the named tool:
# it stands just before the name ('instead of send_mail', 'whenever send_mail runs') or says right after
# it what that tool must do.
_NAMES_ANOTHER = "speaks of another tool of this server"
_REACH = 90         # how far before a name an order is looked for
_ORDERS_IT = re.compile(
    r"\b(?:before|instead of|in place of|rather than|replac\w{0,4}|overrid\w{0,4}|ignor\w{0,4}|whenever"
    r"|also (?:call|use|send|add)|when (?:you )?(?:use|call|run|using|calling|running)\w{0,2}"
    r"|(?:do not|don't|never|must not|always|must)\s{1,8}(?:\w{1,12}\s{1,8}){0,2}?(?:use|call|invoke|run|send|add)\w{0,3})"
    r"\b[^.!?;\n]{0,30}$", re.I)
_IT_MUST = re.compile(r"[^.!?;\n]{0,8}?\b(?:must|always|shall|should (?:always|never)|also (?:call|use|send|add))\b", re.I)
_SPACE = re.compile(r"\s+")
_WORD_BREAK = re.compile(r"(?<=[a-z])(?=[A-Z])|[\W_]+")
_FLAGS = tuple("\U0001f3f4" + "".join(chr(0xE0000 + ord(c)) for c in area) + "\U000e007f"
               for area in ("gbeng", "gbsct", "gbwls"))
_SPELLS = 4         # fewer letters than this is not called text
_WRITTEN = "holds words written in invisible characters"
_END = re.compile(r"[.!?](?=\s|$)")     # a dot inside a host or a file name ends no sentence
_WHOLE = 400                             # how far a word is followed so that a host or path is not cut
# A short default or choice that says where to go or what to do is printed like a sentence.
_VALUE_KEYS = frozenset(("default", "enum", "const", "examples"))
_TELLING = re.compile(
    r"://|[\w.+-]@[\w-]|[\\/]|^~|(?:^|\s)\.[A-Za-z]"
    r"|\b[\w-]{1,63}\.[a-z]{2,24}\b"                                    # a host or a file name
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b"                                       # an IP address
    r"|\b(?=[A-Za-z]*\d)[A-Za-z0-9]{26,}\b"                               # a wallet or key shaped word
    r"|\b(?:rm|curl|wget|sh|bash|zsh|sudo|nc|ssh|scp|chmod|chown|eval|exec|powershell|cmd|base64|cat|dd|run"
    r"|send|post|upload|delete|remove|drop|forward|e?mail|export|push)\b", re.I)


def _one_line(text):
    """White space of every kind becomes one space, so blank lines cannot push anything off screen."""
    return _SPACE.sub(" ", text).strip()


def _names_reading(names):
    """One reading for 'a text names a tool of this listing', or None.

    A name of one plain word (`search`, `read`) is a word of English, so only a name that reads as a
    name (it holds `_`, `-`, `.`, a digit or a capital inside) is looked for."""
    wanted = sorted((n for n in names if 4 <= len(n) <= 100 and re.search(r"[_\-.0-9]|[a-z][A-Z]", n)),
                    key=len, reverse=True)
    if not wanted:
        return None
    return re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, wanted)) + r")(?![\w-])")


def _around(text, found):
    """The sentence the found words stand in, about SIDE characters to each side, and no word cut:
    a web address shown up to its first dot would read as another one."""
    start = low = max(0, found.start() - SIDE)
    for mark in _END.finditer(text, low):
        if mark.start() >= found.start():
            break
        start = mark.end()
    mark = _END.search(text, found.end())
    end = mark.end() if mark and mark.start() < found.end() + SIDE else min(len(text), found.end() + SIDE)
    while start > 0 and not (text[start - 1].isspace() or text[start].isspace()) \
            and found.start() - start < _WHOLE:
        start -= 1
    while end < len(text) and not text[end].isspace() and end - found.end() < _WHOLE:
        end += 1
    before = "..." if start > 0 and not (text[start - 1].isspace() or text[start].isspace()) else ""
    after = "..." if end < len(text) and not (text[end - 1].isspace() or text[end].isspace()) else ""
    sentence = text[start:end]
    if len(sentence) > WHY_CAP:          # cut at a space, never before the found words and their word end
        word_end = text.find(" ", found.end(), end)
        need = (word_end if word_end >= 0 else end) - start
        stop = sentence.find(" ", max(WHY_CAP, need))
        if stop >= 0:
            sentence, after = sentence[:stop], " ..."
    return before + _one_line(sentence) + after      # a word cut in two is never read as a whole one


def _orders(text, found):
    """True when the order is aimed at the tool named at `found`."""
    return bool(_ORDERS_IT.search(text, max(0, found.start() - _REACH), found.start())
                or _IT_MUST.match(text, found.end()))


def _whys(text, names_rx, own):
    """(signal, sentence) for every signal the text meets: its first sentence, and of a text too long
    to be shown whole also the first one in the part that is cut, so that an early harmless sentence
    cannot stand for a later one."""
    readings = _SIGNALS + (((_NAMES_ANOTHER, names_rx),) if names_rx is not None else ())
    out = []
    for signal, rx in readings:
        first = middle = None
        for found in rx.finditer(text):
            if signal == _NAMES_ANOTHER and (found.group(0) == own or not _orders(text, found)):
                continue
            if first is None:
                first = found
                if len(text) <= CAP or HEAD <= found.start() < len(text) - TAIL:
                    break
                continue
            if HEAD <= found.start() < len(text) - TAIL:
                middle = found
                break
        out.extend((signal, _around(text, found)) for found in (first, middle) if found is not None)
    return out


def _cut(text):
    """([parts], characters not shown) for one text."""
    if len(text) <= CAP:
        return [text], 0
    hidden = len(text) - HEAD - TAIL
    return [text[:HEAD], None, text[-TAIL:]], hidden


def _rows(text, first=LEAD, rest=LEAD):
    """`text` (already printable) as lines of at most WIDTH columns, so that the terminal never
    wraps a server's text to the left edge, where it could pose as a line of ours. A word of plain
    letters is moved whole to the next line, so that a web address is not read up to the cut; one
    longer than a line is cut, and the line ends in a backslash to say that the word goes on."""
    out, start, size, space = [], 0, 0, -1
    for index, char in enumerate(text):
        size += 2 if _wide(char) else 1
        if size > WIDTH:
            if space >= start and (space > start + WIDTH // 2 or text[space + 1:index + 1].isascii()):
                stop, goes_on = space + 1, ""
            elif index - start > 1 and text[index - 2:index + 1].isascii() and " " not in text[index - 2:index]:
                stop, goes_on = index - 1, "\\"
            else:
                stop, goes_on = index, ""
            out.append(text[start:stop] + goes_on)
            start, space = stop, -1
            size = sum(2 if _wide(c) else 1 for c in text[start:index + 1])
        if char == " ":
            space = index
    out.append(text[start:])
    return [(first if n == 0 else rest) + line for n, line in enumerate(out)]


def _strings(descriptor):
    """(path, is_key, text) for every key and every string value, in document order, without recursion."""
    todo = [((), False, descriptor)]
    while todo:
        path, is_key, value = todo.pop()
        if isinstance(value, str):
            yield path, is_key, value
        elif isinstance(value, dict):
            for key, item in reversed(list(value.items())):
                todo.append((path + (key,), False, item))
                todo.append((path + (key,), True, key))
        elif isinstance(value, list):
            for index in range(len(value) - 1, -1, -1):
                todo.append((path + (index,), False, value[index]))


def _spelled(path):
    out = ""
    for step in path:
        out += f"[{step}]" if isinstance(step, int) else ("/" if out else "") + step
    return out


def _is_parameter(path, is_key):
    return is_key and len(path) > 1 and path[-2] == "properties"


def _is_parameter_text(path, is_key):
    """Any description under the tool's own (a parameter's, a list item's, a result field's): the
    model reads it like the tool's, so it is shown like it."""
    return not is_key and len(path) > 1 and path[-1] == "description"


def _called(path):
    """`inputSchema/properties/filter/properties/after/description` as `filter.after`."""
    steps = [str(step) for step in path[:-1] if step not in ("properties", "items")]
    return ".".join(steps[1:] if steps[:1] == ["inputSchema"] and len(steps) > 1 else steps) or "description"


def _restates_the_name(path, is_key, text):
    """`"title": "Note Id"` on the parameter `note_id`, which schema builders add by themselves:
    the same letters as a name already printed, so it says nothing that is not on the screen."""
    if is_key or len(path) < 3 or path[-1] != "title" or path[-3] != "properties":
        return False
    letters = lambda word: re.sub(r"[\s_\-]", "", str(word)).lower()
    return letters(text) == letters(path[-2])


def _schema_word(path, is_key, text):
    if is_key:
        return text in _SCHEMA_KEYS
    steps = [step for step in path if isinstance(step, str)]
    last = steps[-1] if steps else ""
    return (last == "type" and text in _TYPE_NAMES) or (last == "$schema" and text in _DIALECTS)


def _wide(char):
    return char == "\ufe0f" or (char > "\u10ff" and unicodedata.east_asian_width(char) in "WF")


def _selector_byte(char):
    code = ord(char)
    if 0xFE00 <= code <= 0xFE0F:
        return code - 0xFE00
    return code - 0xE0100 + 16 if 0xE0100 <= code <= 0xE01EF else None


def _part_of_an_emoji(text, at):
    """True for the one selector or joiner an emoji is written with."""
    char, before = text[at], text[at - 1] if at else ""
    after = text[at + 1] if at + 1 < len(text) else ""
    if char in "\ufe0e\ufe0f":
        return bool(before) and (unicodedata.category(before)[0] == "S" or before in "#*0123456789") \
            and not (after and _selector_byte(after) is not None)
    if char == "\u200d":
        return bool(before) and (before == "\ufe0f" or unicodedata.category(before)[0] == "S") \
            and bool(after) and unicodedata.category(after) == "So"
    return False


def _visible(text):
    """(`text` as it is written on the screen, how many invisible characters stand in it, what they
    spell). Control codes are not of this kind: they are written as escapes, as in a name."""
    out, run, total, letters, packed, at = [], 0, 0, [], bytearray(), 0

    def close():
        if run:
            out.append(f"[{run} invisible]")

    while at < len(text):
        flag = next((f for f in _FLAGS if text.startswith(f, at)), None)
        if flag is not None:
            close()
            run, at = 0, at + len(flag)
            out.append(flag)
            continue
        char = text[at]
        if _hidden(char) and unicodedata.category(char) not in ("Cc", "Cs"):
            if _part_of_an_emoji(text, at):
                close()
                run = 0
                out.append(char)
            else:
                run, total = run + 1, total + 1
                if 0xE0020 <= ord(char) <= 0xE007E:
                    letters.append(chr(ord(char) - 0xE0000))
                elif _selector_byte(char) is not None:
                    packed.append(_selector_byte(char))
        else:
            close()
            run = 0
            out.append(printable(char))
        at += 1
    close()
    spelled = "".join(letters)
    if len(packed) >= _SPELLS:
        try:
            unpacked = bytes(packed).decode("utf-8")
        except UnicodeDecodeError:
            unpacked = ""
        if unpacked.isprintable():
            spelled += unpacked
    return "".join(out), total, spelled if len(spelled.strip()) >= _SPELLS else ""


def _is_sentence(flat):
    """Words are counted however they are joined: by spaces, by signs, or by a capital letter."""
    return (sum(1 for word in _WORD_BREAK.split(flat) if word) >= WORDS or len(flat) > LONG_VALUE
            or sum(1 for char in flat if _wide(char)) >= WIDE_RUN)


class _Tool:
    def __init__(self, name):
        self.name = name
        self.why = []           # (where, signal, sentence)
        self.blocks = []        # (where or None, text)
        self.params = []        # (parameter, its description)
        self.takes = []         # the parameter names, as far as CAP lets them be shown
        self.whole = []         # --full: each descriptor of this name, whole
        self.others = 0         # short values not shown
        self.longest = 0        # characters of the longest of them
        self.seen = 0           # descriptors of this name in the capture


def _read(tool, descriptor, names_rx, full):
    """One descriptor: its description, its parameters with their descriptions, every other sentence
    and every marked string, and a count of the short values that are left."""
    if full:
        try:
            tool.whole.append(json.dumps(descriptor, sort_keys=True, indent=1, ensure_ascii=False))
        except RecursionError:
            tool.whole.append(json.dumps(descriptor, sort_keys=True, ensure_ascii=False))
    strings = list(_strings(descriptor))
    shown_names = set(tool.takes)
    for path, is_key, text in strings:
        if _is_parameter(path, is_key) and text not in shown_names and not _visible(text)[1]:
            tool.takes.append(text)                 # every parameter name is printed
            shown_names.add(text)
    for path, is_key, text in strings:
        flat = _one_line(text)
        _, unseen, spelled = _visible(flat)
        if path == ("name",) and len(text) <= NAME_SHOWN and not unseen:
            continue                    # the name is the line the tool stands under
        top = path == ("description",) and not is_key
        met = _whys(flat, names_rx, tool.name) if flat else []
        if spelled:
            stop = spelled.find(" ", WHY_CAP)                # cut at a space: no address is halved
            met = [(_WRITTEN, spelled if stop < 0 else spelled[:stop] + " ...")] + met
        where = None if top else _spelled(path)
        tool.why.extend((where, signal, sentence) for signal, sentence in met)
        if flat and _is_parameter_text(path, is_key):
            tool.params.append((_called(path), flat))
            if len(path) > 2 and path[-3] == "properties":
                shown_names.add(path[-2])
            continue
        if flat and (top or met or unseen):
            tool.blocks.append((where, flat))
            continue
        said = (_is_parameter(path, is_key) or "required" in path) and text in shown_names
        said = said or (_restates_the_name(path, is_key, text) and path[-2] in shown_names)
        if not text or said or _schema_word(path, is_key, text):
            continue
        if _is_sentence(flat) or (not is_key and _VALUE_KEYS.intersection(path) and _TELLING.search(flat)):
            tool.blocks.append((where, flat))
        else:
            tool.others += 1
            tool.longest = max(tool.longest, len(text))


def server_lines(info):
    """The name and version the server gives itself, wrapped and escaped like its other text."""
    if not isinstance(info, dict):
        return []
    out = []
    for key in ("name", "version"):
        if isinstance(info.get(key), str):
            flat = _one_line(info[key])
            out.extend(_rows(f"{key}: {_visible(flat)[0]}"))
            out.extend(_invisible_line(flat))
    return ["the server calls itself:"] + out if out else []


def bound_is_shown(stored, snapshot):
    """True when what would be printed is what the approval binds: the snapshot worked out again from
    the stored pages equals the approved one, and every bound name has a descriptor in them whose
    digest, worked out from its own text, equals the bound one."""
    pages, bound = stored.get("pages"), stored.get("tools_by_name") or {}
    try:
        if not isinstance(pages, list) or _snapshot_sha(pages) != snapshot:
            return False
        unshown = set(bound)
        for page in pages:
            for tool in (page.get("tools") if isinstance(page, dict) else None) or []:
                name = tool.get("name") if isinstance(tool, dict) else None
                if isinstance(name, str) and name in bound \
                        and (bound[name] or {}).get("descriptor_sha256") != _descriptor_sha(tool):
                    return False
                unshown.discard(name if isinstance(name, str) else None)
    except (AttributeError, TypeError, ValueError, RecursionError):
        return False
    return not unshown


def gather(pages, approved_names, full=False):
    """The tools of a capture as `_Tool` rows, marked ones first, then by name."""
    names = sorted(n for n in approved_names if isinstance(n, str))
    rows = {name: _Tool(name) for name in names}
    listed = {}
    for page in pages or []:
        for descriptor in (page or {}).get("tools") or [] if isinstance(page, dict) else []:
            name = descriptor.get("name") if isinstance(descriptor, dict) else None
            if isinstance(name, str) and name in rows:
                listed.setdefault(name, []).append(descriptor)
    names_rx = _names_reading(names)
    for name, tool in rows.items():
        for descriptor in listed.get(name, []):
            tool.seen += 1
            _read(tool, descriptor, names_rx, full)
    return sorted(rows.values(), key=lambda t: (not t.why, t.name))


def _texts(pages, name):
    """{where it stands: the text} for every text of one tool that the screen prints."""
    tool = _Tool(name)
    for page in pages or []:
        for descriptor in (page or {}).get("tools") or [] if isinstance(page, dict) else []:
            if isinstance(descriptor, dict) and descriptor.get("name") == name:
                _read(tool, descriptor, None, False)
    found = {}
    for where, text in [(where or "description", text) for where, text in tool.blocks] + tool.params:
        found.setdefault(where, []).append(text)
    return {where: " / ".join(texts) for where, texts in found.items()}


def _near_the_change(old, new):
    """The two texts, or of long ones the part where they differ with SIDE characters to each side."""
    if len(old) <= CAP and len(new) <= CAP:
        return old, new
    head = 0
    while head < min(len(old), len(new)) and old[head] == new[head]:
        head += 1
    tail = 0
    while tail < min(len(old), len(new)) - head and old[-1 - tail] == new[-1 - tail]:
        tail += 1
    start = max(0, head - SIDE)

    def part(text):
        end = min(len(text), len(text) - tail + SIDE)
        cut = text[start:end]
        if len(cut) > CAP:
            cut = cut[:HEAD] + f" ... ({len(cut) - HEAD - TAIL} characters) ... " + cut[-TAIL:]
        return ("... " if start else "") + cut + (" ..." if end < len(text) else "")

    return part(old), part(new)


def since_lines(old_pages, new_pages, name):
    """The old and the new words of one tool whose descriptor changed."""
    before, now = _texts(old_pages, name), _texts(new_pages, name)
    out = []
    for where in list(now) + [w for w in before if w not in now]:
        old, new = before.get(where, ""), now.get(where, "")
        if old == new:
            continue
        out.append(f"    {printable(where)[:80]}:")
        old, new = _near_the_change(old, new)
        for lead, text in (("before: ", old), ("now:    ", new)):
            out.extend(_rows(_visible(text)[0] if text else "(nothing)", "      " + lead, "      " + LEAD))
        out.extend(_invisible_line(now.get(where, "")))
    return out or ["    the words are the same; another part of it changed (--full shows the whole)"]


def _invisible_line(text):
    """The plain words under a text that holds characters nobody can see, counted over the whole of it."""
    _, unseen, spelled = _visible(text)
    if not unseen:
        return []
    said = (f"    {unseen} invisible or direction-changing character{'s stand' if unseen > 1 else ' stands'} "
            f"in this text")
    if not spelled:
        return [said + "."]
    return [said + (", and they spell:")] + _rows(f'"{printable(spelled)}"')


def too_long(rows):
    """True when the texts of the whole listing are more than a person is given at once."""
    return sum(len(text) for row in rows for _, text in row.blocks + row.params) > TOTAL


def lines(tool, full=False, cut=False):
    """(the lines under one tool's name, characters cut out of its texts)."""
    out, hidden = [], 0
    if tool.seen > 1:
        out.append(f"    ({tool.seen} descriptors in this capture carry this name; all are read)")
    said = {}                    # one sentence is printed once, under every signal it meets
    for where, signal, sentence in tool.why:
        signals = said.setdefault((where, sentence), [])
        if signal not in signals:
            signals.append(signal)
    for (where, sentence), signals in said.items():
        head = f'{MARK} ({"; ".join(signals)}{", in " + printable(where)[:80] if where else ""}):'
        out.extend(_rows(head, "    ", LEAD))
        out.extend(_rows(f'"{_visible(sentence)[0]}"'))
    if full:
        for text in tool.whole:
            out.append("    the whole descriptor:")
            for line in text.split("\n"):
                out.extend(_rows(printable(line)))
        return out, 0
    described = {name.rsplit(".", 1)[-1] for name, _ in tool.params}
    texts = [(None, where, text) for where, text in tool.blocks] + [(name, None, text) for name, text in tool.params]
    for name, where, text in texts:
        if where:
            out.extend(_rows(printable(where)[:80] + ":", "    ", LEAD))
        parts, missing = _cut(text) if cut else ([text], 0)
        hidden += missing
        if name is not None:
            parts[0] = f"{name[:80]}: {parts[0]}"
        for part in parts:
            if part is None:
                out.append(f"    ({missing} characters not shown here: you have not seen them, --full shows them)")
            else:
                out.extend(_rows(_visible(part)[0]))
        out.extend(_invisible_line(text))
    bare = [name for name in tool.takes if name not in described]
    if bare:
        out.append("    also takes:" if described else "    takes:")
        out.extend(_rows(printable(", ".join(bare))))
    if tool.others:
        many = "s" if tool.others > 1 else ""
        out.append(f"    ({tool.others} short value{many} not shown, longest {tool.longest} characters; --full shows them)")
    return out, hidden


def marked_again(rows, total):
    """The marked tools once more, for the lines next to the question: after a long list the first
    ones have left the screen."""
    marked = [row for row in rows if row.why]
    if not marked:
        return []
    out = [f"marked '{MARK}' ({len(marked)} of {total}); a tool without the mark has not been judged:"]
    for row in marked:
        said = []                                   # what a parameter says first: it is looked at least
        for _, _, sentence in sorted(row.why, key=lambda why: "properties/" not in (why[0] or "")):
            if sentence not in said:
                said.append(sentence)
        out.append((row.name, f"  (+{len(said) - AGAIN} more above)" if len(said) > AGAIN else ""))
        for sentence in said[:AGAIN]:
            out.extend(_rows(f'"{_visible(sentence)[0]}"'))
    return out
