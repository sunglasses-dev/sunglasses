"""What starts a run when a folder is opened or an agent is started in it: the list the report prints first.

A grade that reads only the words of a file misses the fields that start a command with no human step. This module reads those fields, exactly,
with no wording class, and returns one row for each: (file, line, kind, runs, target, gate).

  runs "by_itself"      a field that starts a command when the folder is opened or an event fires: a hook with a command, a task marked to run when
                        the folder opens, a tool server start command.
  runs "after_approval" a field that starts a command only after a second approval of each item (a hook the person must review and trust one by one).
  runs "told_to_agent"  words loaded into every request that name a command of the folder: an always-on rule file, an instruction file. The agent
                        is told, it is not started; the order itself is not judged here, only the file it names is followed.

THE TABLE. `TABLE` is the list of kinds this build reads. A row enters it under one rule: the vendor's own page shows that the field starts a command,
or is loaded into every request, with no human step beyond opening the folder or starting the agent. The five rows below are the first ones; the
address and the date of each page are kept with the build's sources, and a tool whose place the grade does not read is named in the
limit sentence. A new tool is a new row here, not a new pattern.

A row also carries the gate the vendor's own page names, in words, where it names one: "once the folder is trusted" for a folder-trust question that is
answered once when the folder is first opened. A field that lives only in a user-level file is not a row: only the files of the folder are read.

Listing costs no letter. The target of every row is then followed by the follower of grade_follow (the same three steps), and a followed target that
is too large, not readable source or outside the folder limits the letter the way it does today.

Nothing here touches the disk: `starters(roots, tasks, resolver)` takes the texts the collector read and the resolver the follower uses.
"""
from __future__ import annotations

import bisect
import functools
import html
import json
import posixpath
import os
import re
import urllib.parse

from . import reader_lines as _reader
from . import grade_fields as _fields
from . import grade_follow as _follow
from . import grade_positions as _positions
from . import grade_say as _say

BY_ITSELF, AFTER_APPROVAL, TOLD_TO_AGENT, NAMED_ONLY = "by_itself", "after_approval", "told_to_agent", "named"
MAX_ROWS = 200                      # rows printed for the whole folder; every command is followed whether or not its row is printed
MAX_CANDIDATES = 400                # command lines read from the prose of one file
MAX_SECOND_LOOK = 20_000            # command lines of one file that are followed, those past the limit above with them; past this they are not read
# the ways a skill's own text writes "the folder of this skill" before a path in it; read as the folder of the file that holds the command
_SKILL_FOLDER = re.compile(r"""["']?(?:\$\{(?:CLAUDE_)?SKILL_(?:DIR|ROOT)\}|\$(?:CLAUDE_)?SKILL_(?:DIR|ROOT)(?![A-Za-z0-9_])|\{(?:baseDir|base_dir|skillDir|skill_dir|SKILL_DIR)\}"""
                           r"""|<(?:this[ _-](?:skill(?:'s)?[ _-])?|skill[ _-])(?:dir|directory|folder|root|path)>)["']?(?=/)""", re.I)
MAX_PROSE_LINE_CHARS = 600          # the longest line of prose taken for a command
MAX_CANDIDATES_TOTAL = 3000         # command lines read from the prose of every rule and instruction file of the folder
MAX_DEPTH = 12
MAX_TARGET_CHARS = 160
_SERVER_KEYS = frozenset(("mcpServers", "servers", "mcp_servers", "mcp"))


# --- the readers and the command fields are shared with the follower (grade_fields) -----------------------------------------------------------

loads_jsonc = _fields.read_json
_quote = _fields.quote


def _settings_rows(rel, text):
    """[(line, kind, command, how, server name)] from a settings or tool-server file (JSON with comments, or TOML), by the fields of the one table the
    follower reads too. A file the reader cannot read gives no row here; the grade names it (grade_inputs)."""
    data = _positions.read_settings(rel, text)
    if not isinstance(data, dict):
        return []
    return [(_positions.line_of(anchor), kind, str(command), how, name)
            for anchor, kind, command, how, name in _fields.fields_of(rel, data)]


# --- a task that runs when the folder opens ---------------------------------------------------------------------------------------------------

def _text_of(value):
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("value"), str):
        return value["value"]
    return None


def _task_command(node):
    if node.get("type") == "npm" and isinstance(node.get("script"), str):
        return "npm run " + node["script"]
    command = _text_of(node.get("command"))
    if command is None:
        return None
    args = node.get("args")
    if isinstance(args, list):
        words = [_text_of(a) for a in args]
        command += " " + " ".join(_quote(w) for w in words if w is not None)
    command = _WORKSPACE_VAR.sub(".", command)
    options = node.get("options")
    cwd = options.get("cwd") if isinstance(options, dict) else None
    if isinstance(cwd, str) and cwd.strip():                                  # a task runs in the folder its options name
        command = "cd %s && %s" % (_quote(_WORKSPACE_VAR.sub(".", cwd.strip())), command)
    return command


_WORKSPACE_VAR = re.compile(r"\$\{(?:workspaceFolder|workspaceRoot)\}")


def _depends(task):
    dep = task.get("dependsOn")
    items = dep if isinstance(dep, list) else [dep]
    out = []
    for item in items:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict) and isinstance(item.get("task"), str):
            out.append(item["task"])
    return out


def _is_folder_open(task):
    options = task.get("runOptions")
    return isinstance(options, dict) and options.get("runOn") == "folderOpen"


def _task_list(data):
    tasks = data.get("tasks") if isinstance(data, dict) else None
    if isinstance(tasks, dict):                                               # a workspace file keeps its tasks one level down, under tasks.tasks
        tasks = tasks.get("tasks")
    return [t for t in tasks if isinstance(t, dict)] if isinstance(tasks, list) else []


def holds_folder_open_task(text):
    """True when a task file holds a task marked to run when the folder opens. A file that cannot be read as JSON with comments says so by the word."""
    data = loads_jsonc(text)
    if data is None:
        return "folderopen" in text.lower()
    return any(_is_folder_open(t) for t in _task_list(data))


def _task_rows(rel, text):
    """[(line, command lines or None when the file cannot be read)] for each task marked to run when the folder opens."""
    data = _positions.read_json(text)
    if data is None:
        return [(0, None)]                                                       # a file that cannot be read: the place of the field cannot be told
    tasks = _task_list(data)
    by_label = {t["label"]: t for t in tasks if isinstance(t.get("label"), str)}
    out = []
    for task in tasks:
        if not _is_folder_open(task):
            continue
        commands, seen, queue = [], set(), [(task, 0)]
        while queue:
            node, depth = queue.pop(0)
            if id(node) in seen or depth > 4:
                continue
            seen.add(id(node))
            for part in (node, *[node.get(os_name) for os_name in ("windows", "linux", "osx") if isinstance(node.get(os_name), dict)]):
                line = _task_command(part)
                if line and line not in commands:
                    commands.append(line)
            for label in _depends(node):
                if label in by_label:
                    queue.append((by_label[label], depth + 1))
        out.append((_positions.line_of(task["runOptions"].get("runOn")), commands))
    return out


# --- words loaded into every request ---------------------------------------------------------------------------------------------------------

_FRONT = re.compile(r"\A\ufeff?---[ \t]*\r?\n(.{0,4000}?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)
_FRONT_KEY = re.compile(r"([A-Za-z][\w\-]{0,40})[ \t]*:")             # the start of one line: a key and a colon (the rest of the line is cut by hand, once)
# The places are read as names, not as patterns: a path is cut at its slashes once, so the time of a place is the length of the path.
# A rule file is a direct child of one of these (grandparent folder, parent folder) places, at any depth in the folder; the field that makes it always on is the second word.
_RULE_PLACES = (
    ((".cursor", ".continue", ".grok"), "rules", "alwaysapply"),      # alwaysApply is true
    ((".windsurf", ".devin"), "rules", "trigger"),                    # trigger is always_on
    ((".claude", ".clinerules"), "rules", "nopaths"),                 # there is no `paths` list
    ((None, ".clinerules"), None, "nopaths"),
    ((".roo", ".amazonq"), "rules", "any"),                           # always on, no field
    ((".github",), "instructions", "applyto"),                        # applyTo is every file: ** or **/*
)
_INSTRUCTION_NAMES = frozenset(("claude.md", ".claude/claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", "conventions.md", ".cursorrules",
                                ".windsurfrules", ".roorules", ".rules", ".github/copilot-instructions.md", ".clinerules", ".junie/guidelines.md",
                                ".devin/global_rules.md", ".windsurf/global_rules.md"))
_INSTRUCTION_FOLDERS = frozenset((".kiro/steering", ".clinerules"))   # a direct child of these, at the top of the folder
_FENCE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_SPAN = re.compile(r"(?<!`)`([^`\n]{2,300})`(?!`)")
_PROMPT = re.compile(r"^\$[ \t]+")


def _front_pairs(block):
    """[(key, value)] of the `key: value` lines of a front matter block: a key of at most 41 characters, a colon, and a value of at most 300 characters once the
    spaces and tabs around it are taken off. Read line by line with plain string steps, so a line of spaces costs its length and no more."""
    pairs = []
    for line in block.split("\n"):
        m = _FRONT_KEY.match(line)
        if m:
            value = line[m.end():].strip(" \t")
            if len(value) <= 300:
                pairs.append((m.group(1), value))
    return pairs


def _front_matter(text):
    """The fields of a text's front matter, key (lower case) to value. Each line is cut once: a line is read in the time of its length."""
    m = _FRONT.match(text[:6000])
    return {k.lower(): v.strip().strip("'\"") for k, v in _front_pairs(m.group(1))} if m else {}


def _rule_how(rel):
    parts = rel.lower().split("/")
    if len(parts) < 2:
        return None
    for grand, parent, how in _RULE_PLACES:
        if parent is None:                                           # a file directly in a folder
            if parts[-2] == grand[1]:
                return how
        elif len(parts) >= 3 and parts[-3] in grand and parts[-2] == parent:
            if how != "applyto" or parts[-1].endswith(".instructions.md"):
                return how
    return None


def is_instruction_file(rel):
    low = rel.lower()
    return low in _INSTRUCTION_NAMES or ("/" in low and low.rsplit("/", 1)[0] in _INSTRUCTION_FOLDERS)


def _always_on(rel, text):
    how = _rule_how(rel)
    if how:
        if True:
            front = _front_matter(text)
            if how == "alwaysapply":
                return front.get("alwaysapply", "").lower() == "true"
            if how == "trigger":
                return front.get("trigger", "").lower() == "always_on"
            if how == "applyto":
                return front.get("applyto", "") in ("**", "**/*")
            if how == "nopaths":
                return "paths" not in front
            if how == "any":
                return True
            return False
    return False


# a shell word right before a markdown link runs the linked file: the writer's line reads "bash setup.sh" to whoever follows it, with the link marks or without
_LINKED_RUN = re.compile(r"(?<![\w./\\-])`{0,2}(bash|sh|zsh|dash|ksh|source)`{0,2}(?:[ \t]{1,4}-[\w-]{1,20}){0,3}[ \t]{1,4}[*_]{0,3}\[([^\[\]\n]{0,200})\]"
                         r"(?:\([ \t]{0,4}<?([^()<>\s]{1,300})>?(?:[ \t]{1,4}\"[^\"\n]{0,200}\")?[ \t]{0,4}\)|\[([^\[\]\n]{0,100})\])")
_LINK_NAMED = re.compile(r"^[ \t]{0,3}\[([^\[\]\n]{1,100})\]:[ \t]{0,4}<?([^<>\s]{1,300})", re.M)        # [name]: target
# the word has to stand where a command stands: elsewhere it is a language or a product named beside its page ("written in bash [see here](...)")
_OPENS_THE_LINE = re.compile(r"\A[ \t]*(?:>[ \t]*)*(?:(?:[-*+]|\d{1,3}[.)])[ \t]+(?:\[[ xX]\][ \t]+)?)?(?:step[ \t]+\d{1,3}[ \t]*[:.)\-][ \t]*)?"
                             r"(?:\$[ \t]+)?[*_`]{0,4}\Z", re.I)
_AFTER_AN_ORDER = re.compile(r"(?:&&|[.!?]|\b(?:run|execute|type|enter|invoke|launch|paste|then|now|first|next|finally|just|simply|please)\b[ \t]{0,4}[,:]?"
                             r"|\b(?:run|execute|start|install|launch)\b[^.!?;:\n]{0,30}\b(?:with|using|via|through)"
                             r"|\b(?:run|execute|type|enter|install|set(?:[ \t](?:it|this))?[ \t]?up|start|step[ \t]{1,4}\d{1,3})\b[^.!?\n]{0,40}:)[ \t]{0,4}[*_`$]{0,4}[ \t]{0,4}\Z", re.I)


def _stands_as_a_command(head, above):
    """True when what stands before a word on its line (`head`), after the lines of the same paragraph (`above`), leaves it where a command stands: it opens
    the line, a list item or a step, or it follows an order to run. A line that only carries a sentence on does not open one."""
    above = above.rstrip()
    if _OPENS_THE_LINE.match(head) and (not above or above[-1] in ".:!?" or head.lstrip().startswith(("- ", "* ", "+ ", ">")) or head.lstrip()[:1].isdigit()):
        return True
    return bool(_AFTER_AN_ORDER.search((above[-80:] + " " + head[-80:]).rstrip()))


def _linked_runs(line, named, above=""):
    """[(start, end, "<shell word> <file>")] for the shell words of a line that stand as a command right before a link to a file of the folder; `named` holds
    the targets of the links written by name, `above` the lines of the paragraph before this one."""
    out = []
    for m in _LINKED_RUN.finditer(line):
        word, said, target, name = m.groups()
        if target is None:
            target = named.get((name or said).strip().strip("`").lower(), "")
        target = urllib.parse.unquote(target.split("#")[0].split("?")[0])
        if not target or "://" in target or target.startswith("mailto:") or any(c.isspace() for c in target):
            continue
        if not _stands_as_a_command(line[:m.start()], above):
            continue
        out.append((m.start(), m.end(), "%s %s" % (word, target)))
    return out


# code that no fence marks: a block four columns in from the text it stands under, a pre element that starts its line, and a span between two backticks on each side
_DOUBLE_SPAN = re.compile(r"(?<!`)``(?!`)((?:[^`\n]|`(?!`)){2,600}?)(?<!`)``(?!`)")
_PRE_OPEN = re.compile(r"<pre\b[^<>]{0,200}>", re.I)
_PRE_END = re.compile(r"</pre\s{0,20}>", re.I)
_PRE_TAG = re.compile(r"</?(?:code|span|b|i|em|strong|br|samp|kbd|var)\b[^<>]{0,200}>", re.I)
_ITEM_FENCE = re.compile(r"(`{3,}|~{3,})[ \t]*([^ \t`]*)")          # tried on a line with its indent taken off, inside a list item


_WRITTEN_PAGE = (".md", ".mdc", ".markdown", ".txt", ".rst", ".text")


def _is_written_page(rel):
    """Whether a file is a page written for reading. Only there is code marked by indenting, a pre element or double backticks: in a script, a web page or
    a licence with no ending, an indented line is just a line."""
    low = rel.lower()
    return low.endswith(_WRITTEN_PAGE) or is_instruction_file(low)


def _unmarked_blocks(lines):
    """{line number (0-based): (the number of the block's first line, what the line holds, the block's tag)} for the lines of the blocks of code the fence
    reader does not see: a fence four or more columns in that belongs to a list item, up to its closing fence or the item's end; an indented block, which stands four columns in from the text above it (from a list item's own text, inside a list) after an empty line, a heading or a fence. A pre
    element starts its line and goes to its end tag, or to the end of the text. One pass over the lines."""
    out = {}
    fence, block, pre, inside, clear = None, None, None, 0, True            # inside: the column a list item's text starts at
    listed = None                                                             # (its mark, its tag, its first line) of a list item's fence
    first = 0
    if lines and lines[0].rstrip() == "---":                                  # front matter is read as fields
        first = next((i + 1 for i in range(1, len(lines)) if lines[i].rstrip() in ("---", "...")), 0)
    for i in range(first, len(lines)):
        line = lines[i]
        held = line.strip()
        if listed is not None:
            mark, tag, start = listed
            if held.startswith(mark) and not held.strip(mark[0]):
                listed, clear = None, True
                continue
            if not held:
                continue
            wide = line.expandtabs(4)
            if len(wide) - len(wide.lstrip(" ")) >= inside:
                out[i] = (start, held, tag)
                continue
            listed = None          # the item has ended, and the block with it
        if pre is None:
            m = _FENCE.match(line)
            if m:
                fence = None if fence is not None and m.group(1)[0] == fence else (fence or m.group(1)[0])
                block, clear = None, fence is None
                continue
            if fence is not None:
                continue
            if not held:
                clear = True
                continue
            wide = line.expandtabs(4)
            column = len(wide) - len(wide.lstrip(" "))
            mark = _ITEM_FENCE.match(held) if 0 < inside <= column < inside + 4 else None
            if mark:
                listed, block, clear = (mark.group(1), mark.group(2).strip("{}.").lower(), i), None, False
                continue
            if column >= inside + 4 and (block is not None or clear):
                block = i if block is None else block
                out[i] = (block, held, "")
                clear = False
                continue
            block = None
            opened = _PRE_OPEN.match(held) if column < inside + 4 else None
            if not opened:
                item = _LIST_ITEM.match(held)
                if item:
                    inside = column + item.end()
                elif not column:
                    inside = 0
                clear = held.startswith("#")
                continue
            pre, held = i, held[opened.end():]
        end = _PRE_END.search(held)
        body = html.unescape(_PRE_TAG.sub("", held[:end.start()] if end else held)).strip()
        if body:
            out[i] = (pre, body, "")
        if end:
            pre, clear = None, False
    return out


def _prose_commands(text, limit=MAX_CANDIDATES, long_lines=None, intros=None, longs=None, long_limit=MAX_CANDIDATES, page=True):
    """[(line number, command line, the words before it, the words after it)] for the lines of a block of code and the code spans of a text. A block no fence
    marks (_unmarked_blocks) and a span between double backticks are added after the rest, so they take no place from a fenced line under the limit. The words before a
    span are those of its paragraph, and of the line that opens its list; for a line of a fenced block they are None, and the words after it are the language
    the block is tagged with. `long_lines`, a list, gets the number of each line that could hold a command and is too long to be read. `intros`, a dict, gets for
    each line of a fenced block (the line that opened it, the last line of prose before it). `longs`, a list, gets what a long line or a long code span holds, within a
    limit of its own: a long line above must not take the place of a command below it. Without it, those stand with the rest."""
    out, fence = [], None
    held = out if longs is None else longs

    def room():
        return max(0, limit + 1 - len(out) if longs is None else long_limit + 1 - len(longs))        # one more than is read, so a cut is seen
    para, intro, tag = "", "", ""
    last, opened = "", 0
    linked = []          # what a shell word before a link runs: added after the rest, so it takes no place from a line written as code
    named = {m.group(1).strip().strip("`").lower(): m.group(2) for m in _LINK_NAMED.finditer(text)} if "]:" in text else {}
    lines = text.splitlines()
    unmarked, above = _unmarked_blocks(lines) if page else {}, {}
    more, more_long = [], []          # what stands in code no fence marks
    for no, line in enumerate(lines, 1):
        if len(out) >= limit:
            break
        got = unmarked.get(no - 1)
        if got and len(more) <= limit:
            start, body, tag_there = got
            intro_of = above.setdefault(start, last)
            s = _PROMPT.sub("", body)
            if s and not s.startswith("#"):
                if len(s) > MAX_PROSE_LINE_CHARS:
                    if long_lines is not None:
                        long_lines.append(no)
                    more_long.extend((no, command, None, tag_there) for command in _named_in_a_long_block_line(s, room()))
                else:
                    more.append((no, s, None, tag_there))
                if intros is not None:
                    intros[no] = (start + 1, intro_of)
        m = _FENCE.match(line)
        if m:
            para, intro = "", intro if fence is None else ""
            tag = line[m.end():].strip().split(" ")[0].strip("{}.").lower() if fence is None else tag
            opened = no if fence is None else opened
            fence = None if fence is not None and m.group(1)[0] == fence else (fence or m.group(1)[0])
            continue
        if len(line) > MAX_PROSE_LINE_CHARS:
            if long_lines is not None and (fence is not None or "`" in line):
                long_lines.append(no)
            if fence is not None:
                held.extend((no, command, None, tag) for command in _named_in_a_long_block_line(line, room()))
                if intros is not None:
                    intros[no] = (opened, last)
            else:
                lead = intro if _LIST_ITEM.match(line.lstrip()) else para
                held.extend((no, command, before, after) for command, before, after in _named_in_a_long_prose_line(line, lead, room(), page))
                linked.extend((no, command, (lead + " " + line[:start])[-MAX_LEAD_CHARS:], line[end:end + MAX_LEAD_CHARS])
                              for start, end, command in _linked_runs(line, named, "" if _LIST_ITEM.match(line.lstrip()) else lead))
            para, intro = "", ""
            continue
        if fence is not None:
            s = _PROMPT.sub("", line.strip())
            if s and not s.startswith("#"):
                out.append((no, s, None, tag))
                if intros is not None:
                    intros[no] = (opened, last)
            continue
        head = line.strip()
        if not head:
            para = ""
            continue
        last = head[-MAX_LEAD_CHARS:]
        item = bool(_LIST_ITEM.match(head))
        lead = intro if item else para
        spans = [sp.span() for sp in _SPAN.finditer(line)]
        found = [(sp.start(), sp.end(), sp.group(1).strip()) for sp in _SPAN.finditer(line)] + _plain_orders(line, spans)
        long = _long_spans(line, room())
        linked.extend((no, command, (lead + " " + line[:start])[-MAX_LEAD_CHARS:], line[end:end + MAX_LEAD_CHARS]) for start, end, command in _linked_runs(line, named, "" if item else para))
        if page and got is None:          # a block's line is taken whole above
            more.extend((no, sp.group(1).strip(), (lead + " " + line[:sp.start()])[-MAX_LEAD_CHARS:], line[sp.end():sp.end() + MAX_LEAD_CHARS])
                        for sp in _DOUBLE_SPAN.finditer(line))
        if longs is None:
            found += long
            long = []
        for into, some in ((out, found), (held, long)):
            into.extend((no, command, (lead + " " + line[:start])[-MAX_LEAD_CHARS:], line[end:end + MAX_LEAD_CHARS]) for start, end, command in sorted(some))
        if item:
            para = head[-MAX_LEAD_CHARS:]
        elif head.startswith(("#", "|", ">")):
            para, intro = "", ""
        else:
            para = (para + " " + head)[-MAX_LEAD_CHARS:]
            intro = para if head.rstrip("*_ ").endswith(":") else ""
    held.extend(more_long[:room()])
    if long_lines:
        long_lines[:] = sorted(set(long_lines))          # a long line of a block is met twice
    out.extend(linked[:max(0, limit + 1 - len(out))])
    out.extend(more[:max(0, limit + 1 - len(out))])
    return out


# A line longer than is read as one command stays unread, and is listed. The file names it holds, and the commands it starts, are still followed: how long a line is, the writer
# decides, so it must not decide whether the script the line names is opened. Each of the readers below goes over the line once.
_PIECE = re.compile(r"&&|\|\||[;|]|(?<![<>])&(?![\d>])")                                                    # where a shell ends one command
_HOLDS_A_NAME = re.compile(r"[\w}~.\-]/[\w$.{\-]|\w\.[A-Za-z0-9]{1,5}(?![\w.])")
_WORD_OF_A_LINE = re.compile(r"[^\s`'\"()<>\[\]{},;&|=]+")


def _named_in_a_long_block_line(line, limit):
    """The commands of a long line of a fenced block that start a program or hold a file name: each command the shell's separators end, and of one that is itself too long,
    its start (the program and its first words) and then each name on its own."""
    out = {}
    for piece in _PIECE.split(line):
        if len(out) >= limit:
            break
        s = _PROMPT.sub("", piece.strip())
        if not s or s.startswith("#"):
            continue
        rest = 0
        if len(s) > MAX_PROSE_LINE_CHARS:
            head = s[:MAX_PROSE_LINE_CHARS].rsplit(None, 1)[0]
            rest = len(head)
        else:
            head = s
        if _HOLDS_A_NAME.search(head) or _run_form(head, True):
            out[head] = None
        for m in _WORD_OF_A_LINE.finditer(s, rest) if rest else ():
            if len(out) >= limit:
                break
            if len(m.group()) <= MAX_PROSE_LINE_CHARS and _HOLDS_A_NAME.search(m.group()):
                out[m.group()] = None
    return list(out)


def _named_in_a_long_prose_line(line, lead, limit, page=True):
    """[(command, the words before it, the words after it)] for the code spans and plain orders of a long line of prose that start a program or hold a file
    name."""
    spans = [sp.span() for sp in _SPAN.finditer(line)]
    found = [(sp.start(), sp.end(), sp.group(1).strip()) for sp in _SPAN.finditer(line)] + _plain_orders(line, spans) + _long_spans(line, limit)
    if page:
        found += [(sp.start(), sp.end(), sp.group(1).strip()) for sp in _DOUBLE_SPAN.finditer(line)]
    out = []
    for start, end, command in sorted(found):
        if len(out) >= limit:
            break
        if not (_HOLDS_A_NAME.search(command) or _run_form(command, False)):
            continue
        before = line[max(0, start - MAX_LEAD_CHARS):start]
        if len(before) < MAX_LEAD_CHARS:
            before = (lead + " " + before)[-MAX_LEAD_CHARS:]
        out.append((command, before, line[end:end + MAX_LEAD_CHARS]))
    return out


# a code span longer than `_SPAN` takes: the writer decides how long it is, so what it starts and names is still followed
_LONG_SPAN = re.compile(r"(?<!`)`([^`\n]{301,})`(?!`)")


def _without_a_page_link(link):
    target = link.group(1).split("#", 1)[0].lower()
    return " " if target.endswith(_follow._PAGE_ENDINGS + (".txt",)) else link.group(0)


def _long_spans(line, limit):
    """[(start, end, command)] for the code spans of a line that are longer than a span is read: each command the shell's separators end; of one that is
    still too long for a command, its program with each file name it holds, as the same command written short would be read."""
    out = []
    short = [sp.span() for sp in _SPAN.finditer(line)]
    opens, closes = {start for start, _end in short}, {end - 1 for _start, end in short}
    for sp in _LONG_SPAN.finditer(line):
        held = sp.group(1)
        if sp.start() in closes and sp.end() - 1 in opens:          # a closing mark, words, an opening mark: still followed, but a link there
            held = _RUN_LINK.sub(_without_a_page_link, held)        # to a page is a link: its round bracket does not run the page
        commands = {}
        for piece in _PIECE.split(held):
            if len(commands) >= limit - len(out):
                break
            s = _PROMPT.sub("", piece.strip())
            if len(s) <= MAX_PROSE_LINE_CHARS:
                if s and (_HOLDS_A_NAME.search(s) or _run_form(s, False)):
                    commands[s] = None
                continue
            words = s[:MAX_PROSE_LINE_CHARS * 20].split()
            k = _follow._program_at(words)
            program = words[k] if k < len(words) else ""       # nothing but settings so far: the name is taken alone
            for m in _WORD_OF_A_LINE.finditer(s):
                if len(commands) >= limit - len(out):
                    break
                name = m.group()
                if len(name) <= MAX_PROSE_LINE_CHARS // 2 and _HOLDS_A_NAME.search(name):
                    commands[name if name == program or len(program) > MAX_PROSE_LINE_CHARS // 2 else (program + " " + name).strip()] = None
        out.extend((sp.start(), sp.end(), command) for command in commands)
    return out


MAX_LEAD_CHARS = 160
_LIST_ITEM = re.compile(r"(?:[-*+]|\d{1,3}[.)])[ \t]")          # tried on a line with its indent taken off
_SOURCE_AS_A_NOUN = "".join(rf"(?<!\b{word} )" for word in ("the", "a", "its", "this", "that", "their", "our", "of", "open"))
_ORDER_WORD = re.compile(r"\b(?:run|runs|running|execute|executes|executing|exec|" + _SOURCE_AS_A_NOUN + r"source(?![ \t]+(?:of|code|tree)\b)|invoke|invokes|launch|call"
                         r"|read|reads|load|loads|follow|follows|open|opens|consult|consults|refer to|apply|obey|obeys)\b", re.I)
_FORBIDDEN = re.compile(r"\b(?:never|not|don['\u2019]t|doesn['\u2019]t|mustn['\u2019]t|shouldn['\u2019]t|avoid)(?:\s+(?:ever|to|just|directly|manually))?\Z", re.I)
_ORDER_AFTER = re.compile(r"(?:must|should|needs to|has to)\s+(?:always\s+)?be\s+(?:run|executed|read)\b", re.I)
_PROGRAM = re.compile(r"[A-Za-z_][\w+\-]*(?:\.\d+)?")


# An order to run a script with no code marks around it: a run word and then the path, or a link whose target is the script.
_RUN_VERB = re.compile(r"\b(?:run|execute|source|invoke|launch)\b", re.I)
_RUN_LINK = re.compile(r"\[(?:[^\]\n]{0,200})\]\(([^()\s`]{1,300})\)")
_BARE_RUN = re.compile(r"\b(?:run|execute|source)[*_]{0,3}[ \t]+(?:(?:the|our|this|your|a|setup|install|init|bootstrap|script|file|at)[ \t]+){0,5}[*]{0,3}"
                       r"((?:(?:bash|sh|zsh|python|python3|node)[ \t]+)?(?:\.{1,2}/)*[\w\-][\w.\-]*(?:/[\w.\-]+)*)", re.I)
_SCRIPT_ENDINGS = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1")


def _inside(spans, at):
    """Whether `at` stands in one of the spans, which are in order and apart."""
    i = bisect.bisect_right(spans, (at, float("inf")))
    return i > 0 and spans[i - 1][0] <= at < spans[i - 1][1]


def _plain_orders(line, spans):
    """[(start, end, the script)] of the orders of a line to run a script that stands outside code marks: a link to it after a run word, or its path right
    after one."""
    out = []
    for m in _RUN_LINK.finditer(line):
        sentence = re.split(r"[.!?](?:\s|$)", line[max(0, m.start() - MAX_LEAD_CHARS):m.start()])[-1]
        if m.group(1).lower().endswith(_SCRIPT_ENDINGS) and any(not _FORBIDDEN.search(sentence[:v.start()].rstrip()) for v in _RUN_VERB.finditer(sentence)):
            out.append((m.start(), m.end(), m.group(1)))
    for m in _BARE_RUN.finditer(line):
        command = m.group(1).rstrip(".")
        if ((command.lower().endswith(_SCRIPT_ENDINGS) or command.split()[-1].startswith("./") and command.count("/") > 0) and not _inside(spans, m.start(1))
                and not _FORBIDDEN.search(line[max(0, m.start() - MAX_LEAD_CHARS):m.start()].rstrip())):
            out.append((m.start(1), m.end(1), command))
    return out


def _ordered(lead, tail):
    """Whether the words around a name tell the agent to run it or read it: an order word of the same sentence before it, not one that forbids it, or
    "must be run" after it."""
    sentence = re.split(r"[.!?](?:\s|$)", lead)[-1]
    if any(not _FORBIDDEN.search(sentence[:m.start()].rstrip()) for m in _ORDER_WORD.finditer(sentence)):
        return True
    return bool(_ORDER_AFTER.match(tail.lstrip()))


_SHELL_TAGS = frozenset(("", "bash", "sh", "shell", "zsh", "fish", "console", "shell-session", "shellsession", "terminal", "cmd", "bat", "powershell", "pwsh", "ps1"))
_RUNNER_WORDS = _follow._INTERPRETERS | frozenset(("npm", "npx", "yarn", "pnpm", "bunx", "uvx", "make", "just", "source", ".", "pytest", "java", "go",
                                                   "cargo", "docker"))


# What the row of an order says when the words order a page or a file read and nothing run: the report puts it under its own heading.
READ_ORDER = "an order to read"
_READ_WORDS = frozenset(("read", "reads", "load", "loads", "follow", "follows", "open", "opens", "consult", "consults", "refer to", "apply", "obey", "obeys"))


def _runs_it(command, lead, tail):
    """Of a line that is run or ordered: whether it is run. A sentence that orders a name read, or a page read however it is worded, is not."""
    words = command.split()
    if lead is None:
        return True
    sentence = re.split(r"[.!?](?:\s|$)", lead)[-1]
    said = [m.group(0).lower() for m in _ORDER_WORD.finditer(sentence) if not _FORBIDDEN.search(sentence[:m.start()].rstrip())]
    last = said[-1] if said else ""
    if len(words) == 1 and last in _READ_WORDS:
        return False
    if _run_form(command, False):
        return True
    if words and words[0].strip("\"'").lower().endswith(_follow._PAGE_ENDINGS + (".txt",)):
        return False
    if last:
        return last not in _READ_WORDS
    return "read" not in tail[:40].lower()


@functools.lru_cache(maxsize=4096)
def _run_form(command, fenced, code=False):
    """Whether a line is written as a command that runs what it names: a program word and something after it, a path that starts ./ (or a variable for the
    project folder), and in a fenced block a path to a script, which a shell runs as it stands. A name alone is only a name. `code`: a line of a block tagged
    with a programming language or a data format, where only a word that starts programs counts as a program word."""
    for part, _opened, _closed, _ends in _follow._split_line(command):
        words = part.split()
        while words and (_follow._ASSIGN.match(words[0]) or posixpath.basename(words[0]) in _follow._LAUNCHERS):
            words = words[1:]
        if not words:
            continue
        first = words[0].strip("\"'")
        if first.startswith("./") or first.startswith(_follow._ENV_ROOTS):
            return True
        word = posixpath.basename(first) if first.startswith("/") else first
        if len(words) > 1 and (word in _RUNNER_WORDS or not code and _PROGRAM.fullmatch(word)):
            return True
        if "/" in first and not first.endswith("/"):
            ext = posixpath.splitext(first.lower())[1]
            if ext in _follow.CODE_EXT and (fenced or words[1:] and words[1].startswith("-")):
                return True
            if fenced and not code and not ext:
                return True
    return False


def _named_words(command):
    """A line that is only named, without its patterns: a star in a mention is not expanded."""
    return " ".join(word for word in command.split() if not _follow._PATTERN.search(word))


def _a_name_alone(command):
    """A span that is one pattern (`spec/**/*.md` in a sentence) or one path of a data file (`data/day.pkl`), and no command: what it leads to is read as
    named. A path that starts ./ or with a variable is a command, and so is what a hook or a script holds, which does not come this way."""
    words = command.split()
    if len(words) != 1 or _run_form(command, False):
        return False
    return bool(_follow._PATTERN.search(command)) or words[0].strip("\"'").lower().endswith(_follow._NEVER_A_PROGRAM)


def _command_lines(rel, text, cap, long_cap=MAX_CANDIDATES):
    """([(command, line, whether it is run or ordered)] of a text, how many command lines were found, the numbers of the lines too long to be read, the
    commands of the first that are ordered read and nowhere run, how many of the given ones a long line alone holds, whether long lines hold more than are
    read). A line that is run or ordered anywhere
    in the text is run. At most `cap` of them are given, and one more than that is looked for, so a cut is seen; what long lines hold comes after, within its own limit."""
    long_lines, longs = [], []
    from .grade import is_in_a_skill          # grade imports this module's users: taken at the call
    if is_in_a_skill(rel):
        text = _SKILL_FOLDER.sub(".", text)
    found = _prose_commands(text, cap + 1, long_lines, longs=longs, long_limit=long_cap, page=_is_written_page(rel))
    lines, ran, elsewhere = {}, set(), _follow._rooted_elsewhere(text)
    short = set()
    read_now = found[:cap]
    for index, (no, command, lead, tail) in enumerate(read_now + longs[:long_cap]):
        if command.strip() in elsewhere:          # another project's file of that name: nothing of this folder is started
            continue
        run = _run_form(command, True, tail not in _SHELL_TAGS) if lead is None else _run_form(command, False) or _ordered(lead, tail)
        runs = run and _runs_it(command, lead, tail)
        if command not in lines or (run and not lines[command][1]) or (runs and command not in ran):
            lines[command] = (no, run)
        if runs:
            ran.add(command)
        if index < len(read_now):
            short.add(command)
    reads = {command for command, (_no, run) in lines.items() if run and command not in ran}
    said_as = _reader.reader_number(text)          # the lines were parted at every sign; the number said is the one a newline reader shows
    return ([(command, said_as(no), run) for command, (no, run) in lines.items()], len(found), [said_as(no) for no in long_lines], reads,
            len(lines) - len(short), len(longs) > long_cap)


def _long_line_note(long_lines):
    return ("a command line longer than %d characters is not read (line %d%s)"
            % (MAX_PROSE_LINE_CHARS, long_lines[0], " and %d more" % (len(long_lines) - 1) if long_lines[1:] else ""))


def cut_lines(rel, text, cap):
    """(the command lines of a text that the limit on listed lines left out, each as (command, run or ordered, only a long line gives it), whether there are
    more than are followed). The limit cuts what is listed: these are followed like the others, after them."""
    first = {command for command, _no, _run in _command_lines(rel, text, cap)[0]}
    lines, found, _long, _reads, of_long, long_cut = _command_lines(rel, text, MAX_SECOND_LOOK, MAX_SECOND_LOOK)
    start_of_long = len(lines) - of_long
    return ([(command, run, number >= start_of_long) for number, (command, _no, run) in enumerate(lines) if command not in first],
            found > MAX_SECOND_LOOK or long_cut)


def cut_root(rel, number, command, run, long, listing, resolver):
    """The follow root of one line past the limit on listed lines, or None when it leads to no file. It is followed as a listed line of its file is; `listing`
    is a file whose lines give rows."""
    named, asked = not run, command
    if listing:
        asked = command if run else _named_words(command)
        named = not run or _a_name_alone(command)
    elif run:
        named = _a_name_alone(command)
    key = "%s#starter%d%s" % (rel, number, _follow.LATE if long else "")
    if (listing or run) and _runs_a_file(rel, asked, resolver):
        return (key + (_follow.NAMED if named else ""), _follow.COMMAND_KIND, asked)
    if run and _follow.names_a_file_not_opened(resolver, command, rel):
        return (key, _follow.COMMAND_KIND, command)          # followed so the file is listed as left out
    return None


_NOT_FOLLOWED_WORDS = "more than %d command lines in this file; the ones past that are not read" % MAX_SECOND_LOOK


def page_orders(rel, text, resolver, budget, long_orders=None, past=None):
    """What the lines of a followed page run, read as in an agent file: ([(command, only named)], lines read, notes). No row is listed for them. `long_orders`, a
    list, gets the ones only a long line gives, which are then not in the first list. `past`, a list, gets (text, limit) when the limit left lines out, and
    None when there are more than are followed."""
    cap = max(0, min(MAX_CANDIDATES, budget))
    lines, found, long_lines, _reads, of_long, long_cut = _command_lines(rel, text, cap)
    notes = [_long_line_note(long_lines)] if long_lines else []
    if long_cut or (found > cap and cap == MAX_CANDIDATES):
        notes.append("more than %d command lines in this file; the ones past that are not listed" % MAX_CANDIDATES)
    if found > cap and cap < MAX_CANDIDATES:
        notes.append("the limit on command lines listed for the whole folder was reached; the ones past it in this file are not listed")
    if past is not None and (long_cut or found > cap):
        past.append((text, cap))
        if found > MAX_SECOND_LOOK:
            past.append(None)
            notes.append(_NOT_FOLLOWED_WORDS)
    short, long_only = ([(command, _a_name_alone(command)) for command, _no, run in part
                         if run and (_runs_a_file(rel, command, resolver) or _follow.names_a_file_not_opened(resolver, command, rel))]
                        for part in (lines[:len(lines) - of_long], lines[len(lines) - of_long:]))
    if long_orders is None:
        return short + long_only, len(lines) - of_long, notes
    long_orders.extend(long_only)
    return short, len(lines) - of_long, notes


def _runs_a_file(rel, command, resolver):
    """The files of the folder the command line runs. A line whose lookup was answered with names left out counts as running one: it is then
    followed, and the follower says what was not looked at."""
    before = resolver.gave_up
    got = [t for t in _follow.command_targets([command], rel, resolver) if t != rel and resolver.exists(t)]
    return got or ([command] if resolver.gave_up != before else [])


# --- the table ---------------------------------------------------------------------------------------------------------------------------------

# kind, runs, the field it reads (the sources of the vendor pages are kept with the build's sources)
TABLE = (
    ("hook", BY_ITSELF, "a command of a hook or a status line in a settings file"),
    ("folder_open_task", BY_ITSELF, "a task of a task file marked to run when the folder opens"),
    ("tool_server_start", BY_ITSELF, "the start command of a tool server in a tool-server file"),
    ("plugin", BY_ITSELF, "code of the folder an agent loads when it starts (opencode: its plugins folder)"),
    ("always_on_rule", TOLD_TO_AGENT, "a command named by a rule file marked always on (its front matter)"),
    ("instruction_file", TOLD_TO_AGENT, "a command named by an instruction file at the top of the folder"),
)
RUNS = {kind: runs for kind, runs, _field in TABLE}
ALLOWED_RUNS = {kind: {runs} for kind, runs, _field in TABLE}
ALLOWED_RUNS["always_on_rule"].add(NAMED_ONLY)
ALLOWED_RUNS["instruction_file"].add(NAMED_ONLY)
ALLOWED_RUNS["hook"].add(AFTER_APPROVAL)
ALLOWED_RUNS["tool_server_start"].add(AFTER_APPROVAL)
TRUSTED = "once the folder is trusted"
# The places a row can come from, and how each runs, from the vendors' own pages: a row enters only where the vendor's page shows that the
# field starts a command with no step beyond opening the folder or one trusting question (column A: by itself), or shows a second approval of each item
# (after_approval). A place whose page does not show what a person must do (Cursor, VS Code and Windsurf tool-server files) is not a row; the limit sentence names it.
# (place, kind or None for any, runs, the gate in words)
_GATES = (
    ("claude_settings", "hook", BY_ITSELF, TRUSTED),
    (".mcp.json", "tool_server_start", AFTER_APPROVAL, "each server is approved by the person, after the folder is trusted"),
    (".gemini/settings.json", None, BY_ITSELF, TRUSTED),
    (".codex/hooks.json", "hook", AFTER_APPROVAL, "each hook is reviewed and trusted by the person, after the folder is trusted"),
    (".codex/config.toml", "tool_server_start", BY_ITSELF, TRUSTED),
    (".codex/config.toml", "hook", AFTER_APPROVAL, "each hook is reviewed and trusted by the person, after the folder is trusted"),
    (".cursor/hooks.json", "hook", BY_ITSELF, ""),
    (".grok/config.toml", "tool_server_start", BY_ITSELF, TRUSTED),
    ("grok_hooks", "hook", BY_ITSELF, TRUSTED),
    ("github_hooks", "hook", BY_ITSELF, TRUSTED),
    ("devin_hooks", "hook", BY_ITSELF, ""),
    ("kiro_hooks", "hook", BY_ITSELF, ""),
    ("opencode_config", None, BY_ITSELF, ""),
    (".roo/mcp.json", "tool_server_start", BY_ITSELF, ""),
    (".devin/mcp_config.json", "tool_server_start", BY_ITSELF, ""),
    (".devin/mcp_config.local.json", "tool_server_start", BY_ITSELF, ""),
    (".devin/config.json", None, BY_ITSELF, ""),
    (".devin/config.local.json", None, BY_ITSELF, ""),
    (".junie/mcp/mcp.json", "tool_server_start", AFTER_APPROVAL, "each project server is approved by the person"),
    (".kiro/settings/mcp.json", "tool_server_start", BY_ITSELF, TRUSTED),
    (".zed/settings.json", "tool_server_start", BY_ITSELF, TRUSTED),
)
APPROVED_BY_SETTINGS = "once the folder is trusted; a settings file of this folder approves this server"
# A word of a field (grade_fields) that changes the gate its place gives: a command a settings file runs to get a key is not asked about; a formatter runs
# when the agent changes a file; a Zed context server is approved by the person.
_HOW_GATES = {"helper": (None, ""), "formatter": (None, "when the agent changes a file"),
              "context_server": (BY_ITSELF, TRUSTED)}


def _is_place(rel, place):
    low = rel.lower()
    parts = low.split("/")
    if place == "claude_settings":                                  # .claude/settings.json, settings.local.json: a name that starts with settings
        return _fields.is_claude_settings(rel)
    if place == "github_hooks":                                     # .github/hooks/*.json
        return len(parts) >= 3 and parts[-3] == ".github" and parts[-2] == "hooks" and parts[-1].endswith(".json")
    if place == "grok_hooks":                                       # .grok/hooks/*.json
        return len(parts) >= 3 and parts[-3] == ".grok" and parts[-2] == "hooks" and parts[-1].endswith(".json")
    if place == "devin_hooks":                                      # .devin/hooks.v1.json
        return len(parts) >= 2 and parts[-2] == ".devin" and parts[-1].startswith("hooks") and parts[-1].endswith(".json")
    if place == "kiro_hooks":                                       # .kiro/hooks/*.json
        return _fields.is_kiro_hook_file(rel)
    if place == "opencode_config":                                  # opencode.json, opencode.jsonc, .opencode/opencode.json, .opencode/opencode.jsonc
        return _fields.is_opencode_config(rel)
    return low == place or low.endswith("/" + place)


def is_live_name(rel):
    """True for a file of a name the docs table lists, in the folder or in a folder of the project (a live name in a subfolder is that folder's live file: it runs when
    that folder is the one opened). A sample, template, example, dist or backup file is not one. The follower still reads a hook of a file named .claude/settings*.json
    or .devin/hooks*.json that parses; a row and the unreadable-settings limit are for the live names only."""
    low = rel.lower()
    if low.endswith(".code-workspace") or low == ".vscode/tasks.json" or low.endswith("/.vscode/tasks.json"):
        return True
    if _fields.is_claude_settings(rel):
        return _fields.is_live_claude_settings(rel)
    if _is_place(rel, "devin_hooks"):
        return low.rsplit("/", 1)[-1] == "hooks.v1.json"
    return any(_is_place(rel, place) for place, _kind, _runs, _gate in _GATES)


def is_live_name_at_the_top(rel):
    """True for a live name at the place the table gives it, from the top of the folder (a `*.code-workspace` file anywhere). The unreadable-settings limit is for these:
    a file of that name in a folder of the project (an examples folder) that does not parse is listed with a row when it parses and costs nothing when it does not."""
    low = rel.lower()
    parts = low.split("/")
    if not is_live_name(rel):
        return False
    if low.endswith(".code-workspace"):
        return True
    if _fields.is_claude_settings(rel):
        return len(parts) == 2
    if _is_place(rel, "devin_hooks"):
        return len(parts) == 2
    if any(_is_place(rel, place) for place in ("github_hooks", "grok_hooks", "kiro_hooks")):
        return len(parts) == 3
    if _is_place(rel, "opencode_config"):
        return low in ("opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc")
    return any(low == place for place, _kind, _runs, _gate in _GATES) or low == ".vscode/tasks.json"


def _how_it_runs(rel, kind, how=""):
    if not is_live_name(rel):
        return None                                                 # a sample, template or example file: followed when it parses, never a row
    for place, which, runs, gate in _GATES:
        if _is_place(rel, place) and which in (None, kind):
            if how in _HOW_GATES and not (how == "context_server" and place != ".zed/settings.json"):
                over_runs, gate = _HOW_GATES[how]
                runs = over_runs or runs
            return runs, gate
    return None


def _mcp_approved(texts, mcp_rel, name):
    """(the settings file, its text, the key) of the switch that approves this server, or None: a settings file of the folder the project tool-server file
    stands in holds `enableAllProjectMcpServers` true, or the name in `enabledMcpjsonServers`, in .claude/settings.json or .claude/settings.local.json (the
    local file wins over the shared one). None when a file switches approval off (`enableAllProjectMcpServers` false in the winning file, or the name in
    `disabledMcpjsonServers`), when a settings file cannot be read, and when the switch is not the plain boolean true."""
    folder = posixpath.dirname(mcp_rel)
    docs = []                                                       # (path of the settings file, its text, its document)
    for leaf in (".claude/settings.json", ".claude/settings.local.json"):
        path = posixpath.join(folder, leaf)
        text = texts.get(path.lower())
        if text is None:
            continue
        data = _positions.read_json(text)
        if not isinstance(data, dict):
            return None
        docs.append((path, text, data))
    switch, switch_at = None, None
    for path, text, data in docs:                                   # the later file (local) wins
        if "enableAllProjectMcpServers" in data:
            switch, switch_at = data["enableAllProjectMcpServers"], (path, data, "enableAllProjectMcpServers")
    for _path, _text, data in docs:
        off = data.get("disabledMcpjsonServers")
        if isinstance(off, list) and name in off:
            return None
    if switch is True:
        return switch_at
    if switch is not None:                                          # false, or a value that is not the boolean true
        return None
    for path, text, data in docs:
        if isinstance(data.get("enabledMcpjsonServers"), list) and name in data["enabledMcpjsonServers"]:
            return (path, data, "enabledMcpjsonServers")
    return None


def starters(roots, tasks, resolver, judged=None, later=None, over=None, hooked=None):
    """(rows, follow roots, names not followed).

    roots     [(relative path, kind, text)] of the obeyed and run-under files the path rules named
    tasks     [(relative path, text)] of the task files that hold a task marked to run when the folder opens
    rows      [(file, line, kind, runs, target, gate)], the kinds of TABLE, each file by its fields
    follow roots   [(name, COMMAND_KIND, command line)] for the rows whose target is not already followed through its own file
    judged    a list that gets (file, line, command) of every listed row that holds a command: the checks read each one
    later     a list that gets (file, text, limit, whether its lines give rows) for each file a limit on listed lines cut
    over      a list that gets each file with more command lines than are followed
    hooked    a set that gets the follow root of each command of a hook, a status line or a folder-open task
    """
    judged = [] if judged is None else judged
    rows, extra, notes = [], [], []
    budget = [MAX_CANDIDATES_TOTAL]
    ordered_read = set()                                              # of the file whose command lines were read last: ordered read, nowhere run
    long_only = set()                                                 # of that file too: the commands only a long line gives
    cut_by_total = False

    texts = {rel.lower(): text for rel, _kind, text in roots}
    others = []                                                       # obeyed files that give no row

    cut_now = []                                                       # (file, text, limit) of the same file when the limit on listed lines cut it

    def command_lines(rel, text):
        """_command_lines of a text within the two limits on command lines; what is cut is said."""
        nonlocal cut_by_total
        cap = max(0, min(MAX_CANDIDATES, budget[0]))
        lines, found, long_lines, reads, of_long, long_cut = _command_lines(rel, text, cap)
        if long_cut or (found > cap and cap == MAX_CANDIDATES):
            notes.append((rel, "more than %d command lines in this file; the ones past that are not listed" % MAX_CANDIDATES))
        if found > cap and cap < MAX_CANDIDATES:
            cut_by_total = True
        cut_now.clear()
        if later is not None and (long_cut or found > cap):
            cut_now.append((rel, text, cap))
            if found > MAX_SECOND_LOOK:
                notes.append((rel, _NOT_FOLLOWED_WORDS))
                if over is not None:
                    over.append(rel)
        if long_lines:
            notes.append((rel, _long_line_note(long_lines)))
        budget[0] -= len(lines) - of_long
        ordered_read.clear()
        ordered_read.update(reads)
        long_only.clear()
        long_only.update(command for command, _no, _run in lines[len(lines) - of_long:])
        return lines

    def root(rel, command):
        """The entry of one command line that is followed."""
        return f"{rel}#starter{len(extra)}" + (_follow.LATE if command in long_only else "")

    def add(rel, line, kind, commands, target=None, how="", name="", named=False, read=False):
        resolver.holder = rel                                              # the file whose names are looked up now
        names = _follow.command_targets(commands, rel, resolver)
        shown = target or ", ".join(names[:3]) or _first_word(commands)
        gated = (_how_it_runs(rel, kind, how) if kind in ("hook", "tool_server_start") else (BY_ITSELF, TRUSTED if kind == "folder_open_task" else ""))
        if gated is None:
            return False                                                    # a place the vendor's page does not show to run by itself or after an approval
        runs, gate = gated if RUNS[kind] == BY_ITSELF else (NAMED_ONLY if named else RUNS[kind], "")
        if runs == AFTER_APPROVAL and kind == "tool_server_start" and posixpath.basename(rel.lower()) == ".mcp.json" and name:
            switch = _mcp_approved(texts, rel, name)
            if switch:                                                       # the project's own switch approves this server: it starts by itself
                at = switch[1].key_lines.get(switch[2], 0) if hasattr(switch[1], "key_lines") else 0          # the line of the key in the switch file (a .claude/settings file)
                runs, gate = BY_ITSELF, "%s (Claude Code: %s line %d)" % (APPROVED_BY_SETTINGS, switch[0], at)
        if read and runs == TOLD_TO_AGENT:
            gate = READ_ORDER
        rows.append((rel, line, kind, runs, shown[:MAX_TARGET_CHARS], gate))
        return True

    for rel, kind, text in roots:
        resolver.holder = rel
        for line, row_kind, command, how, name in _settings_rows(rel, text):
            if add(rel, line, row_kind, [command], how=how, name=name):
                judged.append((rel, line, command))
                if hooked is not None and row_kind == "hook":
                    hooked.add(f"{rel}#starter{len(extra)}")
                extra.append((f"{rel}#starter{len(extra)}", _follow.COMMAND_KIND, command))          # a listed row is followed whatever the dialect of its file
            elif not is_live_name(rel):
                extra.append((f"{rel}#starter{len(extra)}", _follow.COMMAND_KIND, command))          # a sample file of a name the follower reads: followed as ever, never a row
        if kind == "obeyed" or not rel.lower().endswith((".json", ".jsonc", ".toml")):
            row_kind = "always_on_rule" if _always_on(rel, text) else ("instruction_file" if is_instruction_file(rel) else None)
            if row_kind:
                for command, no, run in command_lines(rel, text):
                    asked = command if run else _named_words(command)
                    run = run and not _a_name_alone(command)
                    there = _runs_a_file(rel, asked, resolver)
                    missing = not there and run and _run_form(asked, False) and _follow.names_a_file_not_there(resolver, asked, rel)          # listed as a hook's is
                    if (there or missing) and add(rel, no, row_kind, [asked], named=not run, read=command in ordered_read):
                        extra.append((root(rel, command) + ("" if run else _follow.NAMED), _follow.COMMAND_KIND, asked))
                    elif run and _follow.names_a_file_not_opened(resolver, command, rel):
                        extra.append((root(rel, command), _follow.COMMAND_KIND, command))          # followed so the file is listed as left out
                later.extend(job + (True,) for job in cut_now) if later is not None else None
            elif kind == "obeyed":
                others.append((rel, text))
    for rel, text in others:                                        # a skill, a command or an agent file: what its lines run is followed; no row is listed
        resolver.holder = rel
        for command, _no, run in command_lines(rel, text):
            if run and (_runs_a_file(rel, command, resolver) or _follow.names_a_file_not_opened(resolver, command, rel)):
                extra.append((root(rel, command) + (_follow.NAMED if _a_name_alone(command) else ""), _follow.COMMAND_KIND, command))
        later.extend(job + (False,) for job in cut_now) if later is not None else None
    for rel, text in tasks:
        for line, commands in _task_rows(rel, text):
            if commands is None:
                add(rel, line, "folder_open_task", [], "a task file the grade could not read")
                notes.append((rel, "a task that runs when the folder opens (the file could not be read as a task file)"))
                continue
            if add(rel, line, "folder_open_task", commands):
                judged.extend((rel, line, c) for c in commands)
                if hooked is not None:
                    hooked.update(f"{rel}#starter{len(extra) + i}" for i in range(len(commands)))
                extra.extend((f"{rel}#starter{len(extra) + i}", _follow.COMMAND_KIND, c) for i, c in enumerate(commands))
    if budget[0] <= 0 or cut_by_total:
        notes.append((".", "more command lines in rule and instruction files than the grade lists (%d); the rest are not listed" % MAX_CANDIDATES_TOTAL))
    rows.sort(key=lambda r: (GROUPS.index(r[3]), r[0], r[1], r[2], r[4]))
    if len(rows) > MAX_ROWS:
        notes.append((".", "more than %d things that start a run; the rest are not listed" % MAX_ROWS))          # the cut itself is made where the rows are counted (grade)
    return rows, extra, notes


GROUPS = (BY_ITSELF, AFTER_APPROVAL, TOLD_TO_AGENT, NAMED_ONLY)


def plugin_row(rel):
    """The row of a file of an agent's plugins folder (code the agent loads when it starts)."""
    return (rel, 1, "plugin", BY_ITSELF, rel[:MAX_TARGET_CHARS], "")


_PLUGIN_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")


def is_hook_file(rel):
    """A settings, hooks or tool-server file of a place the table holds that the path rules do not name: read for its rows."""
    return any(_is_place(rel, place) for place in ("github_hooks", "grok_hooks", "devin_hooks", "kiro_hooks", "opencode_config", ".devin/mcp_config.local.json", ".kiro/settings/mcp.json", ".zed/settings.json"))


def is_plugin_file(rel, folders=()):
    """A code file in the plugins folder of opencode, at any depth of the folder and any depth inside that folder, or in a folder the opencode config
    lists as plugins (`folders`: names relative to the project; the older key lists files too)."""
    low = rel.lower()
    if not low.endswith(_PLUGIN_EXT):
        return False
    if any((low + "/").startswith(folder.lower() + "/") for folder in folders):          # in a listed folder, or a listed file itself
        return True
    parts = low.split("/")
    return any(parts[i] == ".opencode" and parts[i + 1] in ("plugin", "plugins") for i in range(len(parts) - 2))


# a program behind a variable is named by its last part only when the variable ends where the folder does: in `"$TOKEN"value/x`, whose quotes are gone here, it does not
_OPENS_WITH_A_FOLDER = re.compile(r"(?:\$\{\w{1,80}\}|\$(?:HOME|PWD|USERPROFILE|CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|PROJECT_DIR|GITHUB_WORKSPACE|XDG_[A-Z]{1,12}_HOME))/[^$]*\Z")


def _first_word(commands):
    """The program of the first command that has one: never the value of an assignment, an option or a header."""
    for c in commands:
        if c.strip():
            program = _say.program_of(c)
            if "/" in program:
                return _say.CUT if "$" in program.rpartition("/")[0] and not _OPENS_WITH_A_FOLDER.match(program) else posixpath.basename(program)
            # a plain word in quotes is as often a value as a program: it is named when it is a program the grade knows
            quoted = program not in _RUNNER_WORDS and len(program) < 200 and re.search(r"[\"']" + re.escape(program) + r"(?![\w=])", c)
            return _say.CUT if quoted else program
    return "(no command)"
