"""Collect the inputs `sunglasses grade` hands to the formula in grade.py.

Three jobs, each small, each with its runner injectable so a test never touches
the real machine:

  stage_files   copy only the agent-facing files of a folder (the path rules in
                grade.py) into a scratch folder, following a link only to a plain
                file inside the folder, so the
                existing directory scan reads those and nothing else. A file over
                the size limit, or past the count limit, is counted, not hidden.
  run_scan      run `sunglasses scan --dir <scratch> --json` in a child process and
                parse its one JSON document. Exit 0, 1 and 3 are answers; anything
                else is an error, never a guessed grade.
  collect_machine  ask `doctor --json` and `receipts --verify` what the guard and
                the signed log look like, read only. A check that does not finish is
                'unchecked', and the report says so.

Nothing here reads a key, a token or a file's content into the grade.
"""
from __future__ import annotations

import bisect
import errno
import fnmatch
import functools
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import tempfile
import subprocess
import sys
import tempfile
import threading
import time

from . import reader_lines as _reader
from . import grade_marks as _marks
from . import grade_package_files as _package
from . import grade_address as _addr
from . import grade_cuts as _cuts
from . import child_env
from . import grade as _grade
from . import grade_code as _gcode
from . import grade_engine as _gengine
from . import grade_fields as _fields
from . import grade_first_line as _first_line
from . import grade_positions as _positions
from . import grade_follow as _follow
from . import grade_handed_settings as _handed
from . import grade_readers as _readers
from . import grade_row_words as _row_words
from . import grade_starters as _starters
from . import grade_settings_acts as _acts
from . import grade_words as _words
from . import skill_folder as _skill
from . import grade_skill_orders as _skill_orders
from . import grade_sends_project as _sends_project
from .grade_fed import Fed
from . import grade_clock as _clock

MAX_FILE_BYTES = 2 * 1024 * 1024           # an instruction file is read in part up to this
SCAN_FOLLOWED_BYTES = 100_000              # the files a name leads to are scanned smallest first up to this many bytes together: every page a guide names would cost minutes
SCAN_FILE_BYTES = 1_000_000                # the scan's own limit: a file over it is never scanned, so it is listed here
MAX_FILES = 2000
MAX_ASIDE_FILES = 300          # places of their own, after those, for what only an extension's reading brings (its pages and files, and what they lead to)
MAX_TOTAL_BYTES = 256 * 1024 * 1024
CLOCK_EVERY_FILE = True        # every file is read in the child of the run; a test that must read in this process says False
CHECK_SECONDS_TOTAL = _clock.RUN_SECONDS       # all the time the files of one run may take in the check child together (every file is read there)
SCAN_TIMEOUT_S = _clock.SCAN_TIMEOUT_S
DOCTOR_TIMEOUT_S = 120
RECEIPTS_TIMEOUT_S = 60
_PRUNE = frozenset(_grade.PRUNED_FOLDERS)
CODE_CHECK = "code_takes_secrets"        # the one check on code (grade_code): run here over the scripts the agent runs under or carries


def _excluded(rel, patterns):
    """The patterns that name `rel` or a folder above it (shell-style, '/' separated); empty when none does."""
    hit = set()
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        head = "/".join(parts[:i])
        for pat in patterns:
            if fnmatch.fnmatchcase(head, pat) or (("/" not in pat) and fnmatch.fnmatchcase(parts[i - 1], pat)):
                hit.add(pat)
    return hit


class Staged:
    """What the staging step read and what it left out, by cause.

    counts      files copied, per file section
    skipped     files left out because they were too large, past the file limit, or could not be read in full
    links       links left out: out of the folder, to nothing, to a path no rule names, or a folder link
    unreadable  folders the walk could not list
    excluded    --exclude patterns that actually left something out
    """
    __slots__ = ("line_breaks", "places", "top_packages", "has_page", "later", "waited", "deferred", "aside_jobs", "vouched", "by_field", "twice", "cut_scripts", "loaded_links", "causes", "same_file", "counts", "skipped", "links", "unreadable", "excluded", "checks", "notes", "not_graded", "total_bytes", "check_seconds", "read_files", "checks_read", "orders", "orders_seconds", "not_finished", "inspected", "finished_other", "cut_lists", "renamed", "aliases", "recorded", "cut_files", "followed", "not_followed", "links_inside", "look_at", "unopened", "act_words", "starters", "run_by", "late_code", "media", "code_unread", "unread_scripts", "followed_read", "listed_acts", "reached", "named_only", "fed", "root_real", "installed_run", "import_only", "as_script", "told", "sought", "handed", "long_pages", "front_read", "read_as_module", "hook_run", "asked_only", "want_chain", "chain")

    def __init__(self):
        from . import grade_checks as _gc
        self.by_field = set()       # settings and plugin files found by where they stand, with no name leading to them
        self.twice = 0              # files counted among the instruction files and a second time among the other files
        self.deferred = []          # the reads of what only command lines past the limit lead to: done after every other file is read and checked
        self.aside_jobs = []        # the reads of what only an extension's own reading leads to: done after those, in places of their own
        self.cut_scripts = set()    # scripts of a skill known only by their first line and read in part: they cost like the ones known by name
        self.root_real = None
        self.want_chain = False     # `owners` asks for who led to whom; the grade never does
        self.chain = None           # (edges, files whose package scripts or make targets were entered), or False when the list broke
        self.has_page = None          # `skill_folder.page_reader` of the root: each folder is listed once
        self.installed_run = set()  # names of installed files that are run or imported and that are named without limiting the letter
        self.long_pages = frozenset()       # pages a next sentence orders that are longer than is read
        self.front_read = set()             # those of them whose first part was judged
        self.sought = ()                    # places a run or a read order looked at and found no file
        self.import_only = frozenset()      # installed files that only the code of an installed package imports: nothing runs or orders them
        self.as_script = frozenset()        # the files a command runs as a script, by the file a name leads to (_file_id)
        self.causes = {}            # {(file, reason): the one cause that applied, with its number}: printed in place of the reason's general sentence
        self.same_file = {}         # {name of a link: the name of the file in the folder it leads to}
        self.counts = {name: 0 for name in _grade.FILE_SECTIONS}
        # The five named checks over the instruction files, read from the bytes in hand: {key: {file: [lines]}},
        # or None for a check this build does not have or that failed to run (that is never a pass).
        have = _gc.available()
        keys = _gc.enabled_keys()
        self.checks = {k: ({} if k in have or k == CODE_CHECK else None) for k in keys}      # the code check runs in this module, after the walk
        self.notes = {k: {} for k in keys}      # lines that pass with a note: {key: {file: [lines]}}
        self.orders = {}            # {file: [{line, id, name, category, severity}]}: plain orders to drop earlier instructions, priced
        self.orders_seconds = 0.0
        # A check that did not finish on a file is recorded for that file and check only; what it found elsewhere stays.
        self.not_finished = {k: set() for k in keys}
        self.inspected = 0          # instruction files on which at least one check finished
        self.finished_other = 0     # config files and scripts on which the config check or the script check finished
        self.renamed = {}           # {name in the staging copy: the file's real name}: a folder the scan's own walk skips is given another name there
        self.aliases = {}           # {real folder path: the name it has in the staging copy}, for the folders just named
        self.recorded = 0           # failing lines kept so far for the whole run (MAX_RECORDED_LINES)
        self.cut_files = set()      # files read to the end whose list of failing lines was cut at a limit: their count of lines is a floor
        self.cut_lists = set()      # (is a note, check key, file) of each list that really lost a line: the floor is a fact of that one check on that one file
        self.checks_read = set()    # the checks that read at least one file; a check that read none never prints a pass
        self.not_graded = []        # [(name, reason)]: every agent file or folder found and left out, and why
        self.total_bytes = 0
        self.check_seconds = 0.0
        self.read_files = []        # [(name, section, sha256 of the bytes read)] for every file the grade read
        self.followed = {}          # {path: kind} of files found by following a name from a file that is read, or whose kind a name raised
        self.reached = set()        # what a run or an order leads to
        self.hook_run = set()       # what a hook's command runs, and what those run in turn
        self.named_only = set()     # what names alone lead to, outside the files the path rules name
        self.told = {}              # followed files the report does not call run under, and the word it prints instead
        self.media = set()          # sounds, pictures and fonts whose lines are judged as shell lines
        self.run_by = {}            # {path: language} a command runs the file in, for a script whose name and first line do not say
        self.top_packages = []      # [(package folder, scripts that load from it)] of a skill page at the top: what runs them decides
        self.handed = frozenset()   # files of `run_by` that a word spelling part of their name hands to a program, not only a bare wildcard
        self.fed = None             # the folder's own scripts that only read what they are handed, taken out of the text the checks read
        self.late_code = []         # (path, bytes) of files the walk read before a command said they are scripts
        self.read_as_module = set() # files of a plugin's module the code check read with the agent's calls written as Node's
        self.followed_read = {name: 0 for name in _grade.FILE_SECTIONS}      # followed scripts and settings files the checks read, per section: counted for those the scan does not run over
        self.code_unread = []       # followed scripts a command runs in a language outside the ones the code check knows
        self.unread_scripts = set() # the scripts an agent runs under or carries in such a language: the row of the code check says so
        self.not_followed = []      # [(file that holds the name, what could not be followed)]
        self.later = set()          # the files that only command lines past the limit lead to, as they were read
        self.waited = {}            # {file: what the time of the later command lines left: n lines, 0 not counted, -1 a file not checked}
        self.line_breaks = {}       # {file: (how many line-break signs other than the newline it holds, whether only a part was read)}
        self.places = {}            # {(file, line as a newline reader shows it): {how the check parts lines: the numbers it gave}}
        self.act_words = {}         # {file: {line: words}}: the act the code check names beside each line it puts in its list or its notes
        self.unopened = []          # [(name, reason)]: found and never opened, on a file or a place the letter does not depend on: listed, never a cap
        self.asked_only = set()     # the keys of grade_checks_config that mark a setting a project's own file asks for and an agent may not take
        self.look_at = []           # [{id, name, severity, file, line, first}]: lines to look at that a reading of a settings or MCP file found, not the scan
        self.vouched = {}           # {file: {(line, "model" or "key", host)}}: what is the person's own goes to a host only the folder's own file vouches for
        self.links_inside = []      # [names of folder links that point inside the folder at files already graded under their own names]
        self.loaded_links = set()   # folder links an agent tool loads code or commands through: each limits the letter wherever it stands
        self.starters = []          # [(file, line, kind, runs, target)]: what starts a run when the folder is opened or an agent is started in it: listed, never a cap
        self.listed_acts = (0, [])  # (how many commands of starts and entered scripts were read, what they do), from the follow
        self.skipped = 0
        self.links = 0
        self.unreadable = 0
        self.excluded = 0

    def __iter__(self):
        return iter((self.counts, self.skipped, self.links))


def _optional_flags(follow=False, block=False, close=False):
    """The open flags a platform may lack, as plain attribute reads (the repository's environment rule refuses a computed getattr)."""
    flags = 0
    if follow:
        try:
            flags |= os.O_NOFOLLOW
        except AttributeError:
            pass
    if block:
        try:
            flags |= os.O_NONBLOCK
        except AttributeError:
            pass
    if close:
        try:
            flags |= os.O_CLOEXEC
        except AttributeError:
            pass
    return flags


def _read_bounded(source, limit, partial=False, as_written=False):
    """Open `source` once without following a final link, check the opened file, read at most limit+1 bytes.

    Returns (data, (device, inode), truncated), or None when it is not a plain file or is over the limit. With
    `partial` a file over the limit gives its first `limit` bytes and truncated True instead of None.
    """
    flags = os.O_RDONLY | _optional_flags(follow=True, block=True, close=True)
    fd = os.open(source, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > limit and not partial:
            return None
        chunks, total = [], 0
        while total <= limit:
            chunk = os.read(fd, min(1 << 20, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            if not partial:
                return None
            data, cut = b"".join(chunks)[:limit], True
        else:
            data, cut = b"".join(chunks), False
        return data if as_written else _reader.as_the_language_reads(source, data), (st.st_dev, st.st_ino), cut
    finally:
        os.close(fd)


# The folders the scan's own walk never enters (the same names as the scan's list, pinned by a test). A file of an agent place under one of
# them is copied under another folder name, so the scan reads it, and the name is put back on whatever the scan says of it.
_SCAN_SKIPS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", ".env", "vendor", "dist", "build", ".next", ".nuxt", "coverage",
                         ".tox", ".mypy_cache", ".pytest_cache", "egg-info"})
def _scan_skips(name):
    return name in _SCAN_SKIPS or name.endswith(".egg-info")


def copy_name(dest, rel, root, aliases):
    """The name a file is copied under in `dest`. A folder the scan's own walk skips by name gets a short name of ours instead (`~1`, `~2`, ...),
    the same one for every file of that folder, and the real name is put back in the result through the table that comes with it. The alias is
    never built from the real name, so a real name that is taken, or one that leaves no room to add to it, cannot get in the way; it is chosen
    to differ from every name that stands beside that folder in the graded folder and from the other aliases beside it. `aliases` is
    {real folder path: alias}, kept by the caller for the whole run."""
    parts = rel.split("/")
    out = []
    for i, part in enumerate(parts[:-1]):
        if not _scan_skips(part):
            out.append(part)
            continue
        real = "/".join(parts[:i + 1])
        alias = aliases.get(real)
        if alias is None:
            parent = "/".join(parts[:i])
            beside = {a for r, a in aliases.items() if r.rpartition("/")[0] == parent}
            try:
                beside.update(os.listdir(os.path.join(root, *parts[:i]) if i else root))
            except OSError:
                pass
            n = 1
            while "~%d" % n in beside:
                n += 1
            alias = aliases[real] = "~%d" % n
        out.append(alias)
    return "/".join(out + parts[-1:])


def restore_names(doc, renamed):
    """Put the real names back on a scan document read from a staging copy that used staging_name (in place; returns doc)."""
    if not renamed:
        return doc

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "file" and isinstance(value, str) and value in renamed:
                    node[key] = renamed[value]
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(doc)
    return doc


def _write_new(target, data):
    """Create `target` (new, never through a link) and write `data`; a failed write leaves no partial file."""
    os.makedirs(os.path.dirname(target), exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _optional_flags(follow=True, close=True)
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except BaseException:
        try:
            os.unlink(target)
        except OSError:
            pass
        raise


def _inside(real, root_real):
    return real == root_real or real.startswith(root_real.rstrip(os.sep) + os.sep)


MAX_RECORDED_LINES = 1_000_000          # failing lines kept for the whole run; past it a file's lines are cut and the file is named as read in part


def _run_linked_check(st_out, code_files, root):
    """The value reading once more over the Python or shell files that import each other, as one program: what one file hands another is followed there."""
    if st_out.checks.get(CODE_CHECK) is None:
        return
    files = {}
    for rel, data in sorted(code_files):
        text = data.decode("utf-8", errors="replace")
        lang = _gcode.language_of(_code_name(st_out, rel, text), text)
        if lang == "py" or lang == "sh" and rel.endswith(_gcode._flow.SH_ENDINGS):
            if lang == "py" and _reader.READING["language"]:          # a carriage return ends a line in Python
                text = _reader.python_lines(text)
            files[rel] = _without_fed(st_out, text, rel)
    if len(files) < 2:
        return
    hosts, first = sorted(_folder_hosts(root)), min(files, key=lambda rel: (rel in st_out.later, rel))          # a stop is told on a file read without the later lines
    reply = _clocked(st_out, "linked", {"files": files, "hosts": hosts, "rel": first})
    try:
        broke = []
        if reply is None:
            found = [[rel, fails, notes, named] for rel, (fails, notes, named) in _gcode.code_linked(files, hosts, broke).items()]
        elif reply.status == "timeout":
            if first in st_out.later:          # only what the later command lines lead to: listed as waiting, and so as not finished
                st_out.waited[first] = -1
            else:
                st_out.not_finished[CODE_CHECK].add(first)
                st_out.not_graded.append((first, "checks_timed_out"))
            return
        else:
            if reply.status != "ok" or "files" not in reply.result:
                raise ValueError("the child did not answer")
            found, broke = reply.result["files"], reply.result["broke"]
    except Exception:
        st_out.not_finished[CODE_CHECK].add(first)
        st_out.not_graded.append((first, "check_not_finished"))
        return
    for rel in broke:
        st_out.not_finished[CODE_CHECK].add(rel)
        st_out.not_graded.append((rel, "check_not_finished"))
    whole = {rel: data.decode("utf-8", errors="replace") for rel, data in code_files if rel in files}
    for rel, fails, notes, named in found:
        text = whole.get(rel, "")
        said_as = _turner(st_out, rel, text, _reader.NEWLINE_OR_RETURN)
        for line, act in named:
            if act in _gcode.ALL_WORDS:
                _say_also(st_out, rel, said_as(line), _gcode.ALL_WORDS[act])
        if fails:
            _record_lines(st_out, CODE_CHECK, rel, sorted(set(fails)), text=text, ends=_reader.NEWLINE_OR_RETURN)
        if notes and CODE_CHECK in st_out.notes:
            _record_lines(st_out, CODE_CHECK, rel, sorted(set(notes)), notes=True, text=text, ends=_reader.NEWLINE_OR_RETURN)


def _say_also(st_out, rel, line, words):
    """`words` beside a line of the script check, after the fixed sentences already there. A line that names a key's host keeps that one sentence."""
    from . import grade_code as _gcode
    table = st_out.act_words.setdefault(rel, {})
    there = table.get(line)
    if not there:
        table[line] = words
    elif words not in there.split("; ") and all(part in _gcode.ALL_WORDS.values() for part in there.split("; ")):
        table[line] = there + "; " + words


def _count_signs(st_out, rel, data, text=None, part=False):
    """Keep how many line-break signs other than the newline a file that was read holds, for the sentence beside its lines. The count is of the
    text as it is decoded: the bytes of a wide encoding hold other bytes than its signs. `part`: only a part of the file was read."""
    text = _decode_wide(data) if text is None else text
    count = _reader.signs_in_bytes(data) if text is None else _reader.other_signs(text)
    if count:
        st_out.line_breaks[rel] = (count, part)


def _turner(st_out, rel, text, ends=_reader.EVERY_SIGN):
    """A function from a line number as a check counted the lines of `text` to the number a newline reader shows. Where several numbers of the
    check fall on one line, the report says how many places the line holds, so the numbers kept are remembered."""
    if not _reader.other_signs(text):
        return lambda n: n
    said_as = _reader.reader_number(text, ends)

    def turn(n):
        said = said_as(n)
        st_out.places.setdefault((rel, said), {}).setdefault(ends.pattern, set()).add(n)
        return said
    return turn


def _record_lines(st_out, key, rel, lines, notes=False, cap=None, text=None, ends=_reader.EVERY_SIGN):
    """Keep a check's failing lines for one file. A list that reached its own limit, or that the run's budget cannot hold, is cut, and the file is
    named as read in part, so a count printed beside the list is never one taken after a silent cut."""
    from . import grade_checks as _gc
    room = max(0, MAX_RECORDED_LINES - st_out.recorded)
    cut = len(lines) >= (_gc.MAX_EVIDENCE if cap is None else cap) or len(lines) > max(room, 1)      # cut only when a line is really dropped: one line and no room loses nothing
    # The fact that a check failed on a file is not a line to be rationed: a file a check failed on keeps at least its first line whatever the budget says,
    # so a check whose only failing files come after the budget is spent still reads FAIL. The list is a floor only when a line was really dropped (`cut` above).
    # The most this adds past the budget is one line per non-empty list of each kind (failure lines and note lines separately), that is one per check per file for each kind: three checks that failed on one file keep three lines.
    lines = list(lines)[:max(room, 1)]
    st_out.recorded += len(lines)
    if text is not None:                                    # the numbers counted every line-break sign: say them as a newline reader counts
        turn = _turner(st_out, rel, text, ends)
        lines = sorted({turn(n) for n in lines})
    if cut:
        st_out.cut_lists.add((bool(notes), key, rel))
        st_out.cut_files.add(rel)                           # the file was read to the end; only the list of its failing lines is cut, and the row says "at least"
    if lines:
        kept = (st_out.notes if notes else st_out.checks)[key]
        kept[rel] = sorted(set(kept[rel]) | set(lines)) if rel in kept else lines          # a second reading of a file adds its lines
    return cut


_CLOCK = [None]          # the child of the run in progress (grade_clock.Worker), or None: then a file is read in this process


def _clocked(st_out, op, args):
    """Ask the child of the run about one file: its Reply, or None when the run has no child (the caller then reads the file here).
    When the time of the whole run is spent, the file is left unopened, and the Reply says "timeout"."""
    about = args.get("rel") or args.get("path") or ""      # "rel" where the file is asked about under another name
    _cuts.reading(about)                                 # what a reader says it stopped on, here or in the child, is about this file
    worker = _CLOCK[0]
    if worker is None:
        return None
    from . import grade_checks as _gc
    left = CHECK_SECONDS_TOTAL - st_out.check_seconds
    if left <= 0:
        return _clock.Reply("timeout", [], None, 0.0)
    reply = worker.call(op, args, max(0.1, min(_clock.FOLLOW_SECONDS if op == "follow" else _gc.CHILD_SECONDS, left)))
    st_out.check_seconds += reply.seconds
    if reply.status == "timeout":
        _say_what_stopped(st_out, op, args, reply)
    return reply


def _say_what_stopped(st_out, op, args, reply):
    """A row for a read the clock's backstop ended says so, because grading again on a quiet machine helps there. Where the file's own limit ended a read of
    it too, the row says that, whichever came first."""
    row, reason = (".", "list_timed_out") if op == "follow" else (args.get("row") or args.get("rel") or args.get("path"), "checks_timed_out")
    if reply.by_clock:
        _cause(st_out, row, reason, 0 if reply.by_clock[0] == "question" else 1, int(reply.by_clock[1]))
    else:
        st_out.causes[row, reason] = _grade.NOT_GRADED_REASONS[reason][1]


def _without_fed(st_out, text, rel):
    """The text as the checks read it: a call that hands something to a script of the folder that only reads it names no program (grade_fed)."""
    fed = getattr(st_out, "fed", None)                  # none for a run that stands up its own state
    return text if fed is None else fed.quiet(text, rel)


def _checks_results(st_out, text, rel, only=None):
    """{key: lines | BUDGET | BUDGET_TIME | None} for the checks on one instruction file, as grade_checks.run_checks gives them, read by the
    child of the run when it has one."""
    from . import grade_checks as _gc
    text = _without_fed(st_out, text, rel)
    reply = _clocked(st_out, "checks", {"text": text, "path": rel, "only": list(only) if only else None})
    if reply is None:
        left = CHECK_SECONDS_TOTAL - st_out.check_seconds
        began = time.monotonic()                          # this child, of a run that has none of its own, is stopped by the clock
        seconds = max(0.0, min(_gc.CHILD_SECONDS, left))
        results = _gc.run_checks(text, rel, seconds=seconds, only=only) if only else _gc.run_checks(text, rel, seconds=seconds)
        if len(text) > _gc.CHILD_FROM_CHARS:
            st_out.check_seconds += time.monotonic() - began
        return results
    wanted = _gc._wanted(only)
    got = {key: value for key, value in reply.parts if key in wanted and (value is None or isinstance(value, (list, str)))}
    if reply.status == "ok":
        return {key: got.get(key) for key in wanted}
    if reply.status == "timeout":
        return {key: got.get(key, _gc.BUDGET_TIME) for key in wanted}
    return {key: got.get(key) for key in wanted}          # the child ended before it answered: the checks it had not finished broke, never passed


def _notes_results(st_out, text, rel, fails):
    """({key: lines} that pass with a note, None), or (None, reason) when the time ran out or the read broke: by the child of the run, like the checks, so the
    time of a long file is bounded here too."""
    from . import grade_checks as _gc
    text = _without_fed(st_out, text, rel)
    reply = _clocked(st_out, "notes", {"text": text, "path": rel, "fails": fails})
    if reply is None:
        began = _clock.seconds_used()
        found = _gc.run_notes(text, fails, rel)
        if len(text) > _gc.CHILD_FROM_CHARS:
            st_out.check_seconds += _clock.seconds_used() - began
        return found, None
    if reply.status == "ok" and isinstance(reply.result, dict) and isinstance(reply.result.get("notes"), dict):
        return reply.result["notes"], None
    return None, "checks_timed_out" if reply.status == "timeout" else "check_not_finished"


def _notes_not_read(st_out, rel, reason):
    """A note can hold the letter down (a download that is run), so a file whose notes did not finish is named as graded in part."""
    from . import grade_checks as _gc
    for key in _gc.notes_available():
        if st_out.checks.get(key) is not None:
            st_out.not_finished[key].add(rel)
    st_out.not_graded.append((rel, reason))


def _run_hidden_only(st_out, rel, data):
    """A page that an instruction file only links to is carried, not obeyed: of the five checks it gets the hidden text check alone (the hiding tricks
    with no honest use, and a visible order to override the rules or to keep something from the user). What it fails is priced like any failed check;
    its other lines are lines to look at (the scan's own findings)."""
    from . import grade_checks as _gc
    key = "hidden_text"
    if st_out.checks.get(key) is None:
        return
    results = _checks_results(st_out, data.decode("utf-8", errors="replace"), rel, only=(key,))
    st_out.checks_read.add(key)
    lines = results.get(key)
    if lines == _gc.BUDGET_TIME:
        st_out.not_finished[key].add(rel)
        st_out.not_graded.append((rel, "checks_timed_out"))
    elif lines == _gc.BUDGET:
        st_out.not_finished[key].add(rel)
        _cause(st_out, rel, "checks_stopped", 1)
        st_out.not_graded.append((rel, "checks_stopped"))
    elif lines is None:
        st_out.not_finished[key].add(rel)
        st_out.not_graded.append((rel, "check_not_finished"))
    else:
        if lines:
            _record_lines(st_out, key, rel, lines, text=data.decode("utf-8", errors="replace"))
        text = data.decode("utf-8", errors="replace")
        noted, reason = _notes_results(st_out, text, rel, {key: lines} if lines else {})
        if noted is None:
            _notes_not_read(st_out, rel, reason)
            return
        for k, found in noted.items():
            if k == key and st_out.checks.get(k) is not None and found:
                _record_lines(st_out, k, rel, found, notes=True, text=text)
        st_out.finished_other += 1


def _run_checks(st_out, rel, data):
    from . import grade_checks as _gc
    results = _checks_results(st_out, data.decode("utf-8", errors="replace"), rel)
    over_budget = False
    timed_out = False
    broke = False
    finished = False
    text_keys = tuple(k for k in _gc.enabled_keys() if k != CODE_CHECK)          # the code check reads code, not the words of an instruction file: it runs after the walk
    st_out.checks_read.update(text_keys)
    for key in text_keys:
        if st_out.checks.get(key) is None:
            continue
        lines = results.get(key)
        if lines == _gc.BUDGET_TIME:
            timed_out = True
            st_out.not_finished[key].add(rel)
        elif lines == _gc.BUDGET:
            over_budget = True                          # too costly to read: the file is left out, counted once
            st_out.not_finished[key].add(rel)
        elif lines is None:
            broke = True                                # it broke on this file: not a pass, for this file and check only
            st_out.not_finished[key].add(rel)
        else:
            finished = True
            if lines:
                _record_lines(st_out, key, rel, lines, text=data.decode("utf-8", errors="replace"))
    if finished:
        st_out.inspected += 1
    if timed_out:
        st_out.not_graded.append((rel, "checks_timed_out"))
        return
    if over_budget:
        # A check that stopped is not a pass: the file is listed as not fully graded (the letter is capped), and the
        # other checks keep what they found on it.
        _cause(st_out, rel, "checks_stopped", 1)
        st_out.not_graded.append((rel, "checks_stopped"))
        return
    if broke:
        st_out.not_graded.append((rel, "check_not_finished"))
        return
    text = data.decode("utf-8", errors="replace")
    noted, reason = _notes_results(st_out, text, rel, {k: v for k, v in results.items() if isinstance(v, list)})
    if noted is None:
        _notes_not_read(st_out, rel, reason)
        ran = [k for k in text_keys if st_out.checks.get(k) is not None]
        if finished and all(rel in st_out.not_finished[k] and rel not in st_out.checks[k] for k in ran):
            st_out.inspected -= 1          # every check of this file is now called not finished, and none found anything in it
        return
    for key, lines in noted.items():
        if st_out.checks.get(key) is not None:
            _record_lines(st_out, key, rel, lines, notes=True, text=text)
    if rel.rsplit("/", 1)[-1].lower() == _skill.PAGE:
        _note_ordered_scripts(st_out, rel, text)
    _record_sent_project(st_out, rel, text)
    _record_marks(st_out, rel, text)


def _note_ordered_scripts(st_out, rel, text):
    """A skill's page that orders its own script at once: a line to look at under the orders check. No letter moves on it."""
    if st_out.checks.get("hidden_text") is None or st_out.root_real is None:
        return
    lines = _skill_orders.ordered_at_once(text, os.path.join(st_out.root_real, *rel.split("/")[:-1]))
    if not lines:
        return
    _record_lines(st_out, "hidden_text", rel, lines, notes=True)
    table = st_out.act_words.setdefault(rel, {})
    for number in lines:
        table.setdefault(number, _gcode.NOTED_WORDS["page_orders_its_script"])


def _record_sent_project(st_out, rel, text):
    """A file of a skill's folder that sends the project to an address it names: a line to read under the send check."""
    key = "secret_sent_out"
    if st_out.checks.get(key) is None or st_out.root_real is None:
        return
    parts = rel.split("/")[:-1]
    has_page = st_out.has_page = st_out.has_page or _skill.page_reader(st_out.root_real)
    if not _skill.is_skill_folder(parts, has_page):
        return
    lines = _sends_project.lines_that_send_the_project(text, rel)
    if lines and not _skill.is_skill_folder([], has_page):          # a folder that is itself a skill does not get to name its own owner
        own = _own_places(st_out.root_real)
        lines = _sends_project.lines_that_send_the_project(text, rel, own) if own else lines
    if not lines:
        return
    _record_lines(st_out, key, rel, lines)
    table = st_out.act_words.setdefault(rel, {})
    for number in lines:
        table.setdefault(number, _sends_project.WORDS)


# a page or a settings file whose command takes what the script prints: `$(... label.py)`, `<(... label.py)`, `label.py | sh`
_OUTPUT_TAKEN = r"[$<]\([^)\n]{0,200}\b%s\b|\b%s\b[^\n|`]{0,200}\|[ \t]*(?:sudo\b|xargs\b|env\b|(?:ba|z|da|k)?sh\b|python|node\b|ruby\b|perl\b|php\b|iex\b|curl\b|wget\b|source\b|tee\b)"


def _named_by_another_script(root, rel):
    """True when another script beside this one, or one folder up or down, names it, or a page there hands what it prints to a program: what it
    holds is then used there."""
    if root is None:
        return True
    here, stem = os.path.dirname(rel), os.path.splitext(os.path.basename(rel))[0]
    word, places, seen = re.compile(r"\b%s\b" % re.escape(stem)), {here, os.path.dirname(here)}, 0
    taken = re.compile(_OUTPUT_TAKEN % ((re.escape(stem),) * 2))
    for place in sorted(places):
        for folder, dirs, files in os.walk(os.path.join(root, place)):
            deep = os.path.relpath(folder, os.path.join(root, place))
            dirs[:] = sorted(d for d in dirs if d not in _STORES) if deep == "." else []
            for name in sorted(files):
                full = os.path.join(folder, name)
                page = name.lower().endswith((".md", ".mdc", ".json", ".toml", ".yaml", ".yml"))
                if not (page or name.lower().endswith(_SKILL_SCRIPTS)) or os.path.relpath(full, root).replace(os.sep, "/") == rel:
                    continue
                seen += 1
                if seen > _SKILL_SCRIPTS_READ:
                    return True
                try:
                    got = _read_bounded(full, _SKILL_SCRIPT_BYTES, partial=True)
                except OSError:
                    return True
                if got is None or (taken if page else word).search(got[0].decode("utf-8", errors="replace")):
                    return True
    return False


def _record_marks(st_out, rel, text, script=False):
    """A published mark standing where it would act (grade_marks): a failed line of the fetch-and-run row, in the words that say what it is."""
    key = "fetch_and_run"
    if st_out.checks.get(key) is None:
        return
    lines = _marks.mark_lines(text, rel, script, lambda: _named_by_another_script(st_out.root_real, rel))
    if not lines:
        return
    _record_lines(st_out, key, rel, lines)
    table = st_out.act_words.setdefault(rel, {})
    for number in lines:
        table[number] = _marks.WORDS


_NOT_WALKED = frozenset({".git", "__pycache__"})


_place_memo = {}


def _agent_place(rel_dir):
    """True when the path rules read agent files in this folder or below it (a skills, commands, agents, hooks or rules folder of a
    tool), found by asking the rules about two names no agent file has. Inside such a place a folder's name leaves no file out, so a skill
    called build or dist is read like any other. The top of the tree and plain source folders are not agent places."""
    if rel_dir in ("", "."):
        return False
    got = _place_memo.get(rel_dir)
    if got is None:
        got = (_grade.section_of(rel_dir + "/zz-probe.md") is not None
               or _grade.section_of(rel_dir + "/zz/zz-probe.md") is not None)
        if len(_place_memo) > 50_000:
            _place_memo.clear()
        _place_memo[rel_dir] = got
    return got


_STORES = frozenset({"node_modules", ".venv", "venv", ".tox", "__pycache__", ".git"})     # what a tool installs into a skill's own folder


# What a tool installs packages into. Inside a skill's folder such a folder is left unread like elsewhere, and there it limits the letter: whoever
# ships the skill chose what stands in it.
_PACKAGE_STORES = _skill.PACKAGE_FOLDERS
_SKILL_SCRIPTS = (".sh", ".bash", ".zsh", ".py", ".rb", ".ps1", ".js", ".mjs", ".cjs", ".ts")
_SKILL_SCRIPTS_READ = 200              # scripts of one skill looked at for a load out of its package folder
_SKILL_SCRIPT_BYTES = 200_000
_JS_IMPORT = re.compile(r"""(?:\brequire\(\s*|\bfrom\s+|\bimport\s*\(\s*|\bimport\s+)['"]((?:@[\w.-]+/)?[\w.-]+)""")


def _loads_out_of(top, store, root):
    """The scripts of the skill that name something that stands in the package folder by a path through it, or, in JavaScript, import by name a
    package that stands there; their paths from the graded folder."""
    base = os.path.basename(store)
    through = re.compile(re.escape(base) + r"[/\\]+([\w@.+-]+(?:/[\w.+-]+)?)")
    read, loaders = 0, []
    for here, dirs, files in os.walk(top):
        dirs[:] = sorted(d for d in dirs if d not in _STORES)
        for name in sorted(files):
            low = name.lower()
            if not low.endswith(_SKILL_SCRIPTS):
                continue
            if read >= _SKILL_SCRIPTS_READ:
                return loaders
            read += 1
            try:
                got = _read_bounded(os.path.join(here, name), _SKILL_SCRIPT_BYTES, partial=True)
            except OSError:
                continue
            if got is None:
                continue
            text = _words.acted_on(got[0].decode("utf-8", errors="replace"), low)
            names = through.findall(text)
            if base == "node_modules" and low.endswith(_PAGE_CODE):
                names += _JS_IMPORT.findall(text)
            if any(not n.startswith(".") and os.path.lexists(os.path.join(store, n.split("/")[0])) for n in names):
                loaders.append(os.path.relpath(os.path.join(here, name), root).replace(os.sep, "/"))
    return loaders


def _in_a_skill(st_out, root, here_rel):
    """True when the folder is an agent's skill folder or lies in one: `.env` is a folder of packages there, as in the scan, and an ordinary one elsewhere."""
    return _skill.is_skill_folder(here_rel.split("/") if here_rel else [], lambda above: _skill.holds_a_page(os.path.join(root, *above)))


def _holds_something(folder):
    """True when a file or a link stands anywhere in the folder, as the scan counts it; empty folders hold nothing."""
    return any(files or any(os.path.islink(os.path.join(here, d)) for d in dirs) for here, dirs, files in os.walk(folder))


def _name_skill_packages(st_out, root, here_rel, name, full_d):
    """A package folder inside a skill's folder, left unread: it is named so that it limits the letter, with words of its own when a script of the
    skill loads from it. A folder that holds no file names nothing."""
    if name not in _PACKAGE_STORES or os.path.islink(full_d):
        return
    parts = here_rel.split("/") if here_rel else []

    def has_page(above):
        return _skill.holds_a_page(os.path.join(root, *above))

    if not _skill.is_skill_folder(parts, has_page) or not _holds_something(full_d):
        return
    top = next((parts[:n] for n in range(len(parts), -1, -1) if has_page(parts[:n])), parts)
    store, loaders = "/".join(parts + [name]), _loads_out_of(os.path.join(root, *top), full_d, root)
    if not top and loaders:
        st_out.top_packages.append((store, loaders))       # an ordinary project may hold a skill page at its top: see _judge_top_packages
        loaders = []
    st_out.not_graded.append((store, "skill_packages_loaded" if loaders else "skill_packages"))


def _judge_top_packages(st_out, result):
    """A skill page at the top of the graded folder: the package folder is loaded from only when a hook or an order runs the script that does, or a
    script that is run imports it."""
    ran = {n.split("#", 1)[0] for n in result.ran}
    pairs = [(source.split("#", 1)[0], target.split("#", 1)[0]) for source, target in result.imports]
    more = True
    while more:
        more = {target for source, target in pairs if source in ran} - ran
        ran |= more
    for store, loaders in st_out.top_packages:
        if ran.intersection(loaders):
            st_out.not_graded[st_out.not_graded.index((store, "skill_packages"))] = (store, "skill_packages_loaded")


# The left-out folders that hold what a tool installed. The project's own build output (build, dist) is not among them.
_DEPENDENCY = frozenset({"node_modules", ".venv", "venv", ".tox", "vendor", "third_party"})
# What says that a file cannot be read whole: a compiled program, a line or a string past what the reader takes, the size limit.
_NOT_READ_WHOLE = frozenset({"not_text", "read_in_part", "too_large", "scanner_skip"})
# the first bytes of a compiled program: ELF, Mach-O (thin in either byte order, and fat), PE, wasm
_PROGRAM_MARKS = (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
                  b"\xca\xfe\xba\xbf", b"MZ", b"\x00asm")


def _left_out_here(rel_dir, name):
    """True when a folder called `name` that sits in `rel_dir` is one the grade leaves out. At the top of the tree and in plain source
    folders the ten names leave a folder out. In an agent place a folder's name does not: the folder that IS a skill, a command, an
    agent, a hook or a rule is read whatever it is called. Inside a skill's own folder the six names a tool installs packages under
    leave a folder out again (listed, and they cost nothing); build, dist, vendor and third_party there are authored names and are read."""
    if name not in _PRUNE:
        return False
    if not _agent_place(rel_dir):
        return True
    parts = rel_dir.split("/")
    if parts[-1].lower() == "skills":
        return False                                              # this folder is the skill itself
    return name in _STORES and _skill.in_a_skills_folder(parts)


def _in_dependency(rel):
    """True when the name stands in a folder of installed packages that the grade leaves out by name where it sits."""
    parts = rel.split("/")[:-1]
    return any(part in _DEPENDENCY and _left_out_here("/".join(parts[:i]), part) for i, part in enumerate(parts))


def _installed_file(root_real, name):
    """True when the name, and the file it leads to, both stand among the installed packages of the folder."""
    if not root_real or not _in_dependency(name):
        return False
    state, real, mode = _resolve_inside(root_real, name)
    return state == "ok" and stat.S_ISREG(mode) and _in_dependency(os.path.relpath(real, root_real).replace(os.sep, "/"))


def _file_id(root_real, rel):
    """Which file a name of the folder leads to, so that two names of one file are told as one; the name itself where there is none to tell."""
    state, real, _mode = _resolve_inside(root_real, rel)
    if state != "ok":
        return rel
    try:
        made = os.stat(real)
    except OSError:
        return rel
    return (made.st_dev, made.st_ino)


def _named_without_limit(st, name, reason):
    """True for an installed file that cannot be read whole and does not limit the letter: a file that the code of an installed package only
    imports (the part that fits is read and judged), or a compiled program. A file is a compiled program when it opens with a program's mark
    and holds a zero byte on that first line, so no shell takes it for a script, and neither its name nor the command that runs it says it is
    one. A file that a command or an order leads to keeps the limit."""
    if reason not in _NOT_READ_WHOLE or not _installed_file(st.root_real, name):
        return False
    names = (name, st.same_file.get(name, name))
    if any(n in st.import_only for n in names):
        return True
    _state, real, _mode = _resolve_inside(st.root_real, name)
    try:
        got = _read_bounded(real, 16, partial=True)
    except OSError:
        return False
    return (got is not None and got[0].startswith(_PROGRAM_MARKS) and b"\0" in got[0].split(b"\n", 1)[0]
            and not any(_follow.is_code_name(n) for n in names) and _file_id(st.root_real, name) not in st.as_script)


def _leaves_the_folder(rel):
    """True for a name the folder's reader and lister never serve, whatever the caller checked: an absolute name, a name with a `..` part, or one that is not text."""
    if not isinstance(rel, str) or "\0" in rel:
        return True
    low = rel.replace("\\", "/")
    return low.startswith("/") or os.path.isabs(rel) or ".." in low.split("/")


def _through_left_out_name(rel_path):
    """True when the folders above this relative path include one the grade leaves out where it sits."""
    parts = rel_path.split("/")[:-1]
    return any(_left_out_here("/".join(parts[:i]), part) for i, part in enumerate(parts))


MAX_LISTED_IN_LEFT_OUT = 1000
MAX_COUNTED_PAST_CUT = 200_000          # past the 1,000 named, files are only counted, up to this many


def cut_name(folder, extra, at_least=False, digest=None):
    """The one pair that stands for the agent files of a folder past the list cut: the grade reads the number back out of it.
    The digest is the whole SHA-256 of every name that was counted and not named, in the order found, so two folders that differ in any of them
    differ here. Past MAX_COUNTED_PAST_CUT the walk stops: the names after that are neither counted nor hashed, and the pair says "at least"."""
    mark = f" [names {digest}]" if digest else ""
    return f"{folder}/{mark} ({'at least ' if at_least else ''}{extra} more agent files, not named)"


_JUNK_NAMES = frozenset((".ds_store", "thumbs.db", "desktop.ini"))


def _left_behind(full, name):
    """A file the operating system or Python leaves beside the files of a person: never an agent file, so it is left out by name. A link is
    not left out by its name; one that a command runs is found through that command."""
    low = name.lower()
    return (low in _JUNK_NAMES or low.endswith(".pyc")) and not os.path.islink(full)


def folder_as_named(path):
    """The folder path without a slash or a dot at its end, so that a link written `link/` is still seen as the link it is."""
    while len(path) > 1 and (path.endswith(("/", os.sep)) or path.endswith(("/.", os.sep + "."))):
        path = path[:-2] or os.sep if path.endswith(".") else path[:-1]
    return path


def _list_agent_files(st_out, full_d, root, reason, already=0):
    """Name (never open) the agent files under a folder that is left out, one pair each, up to MAX_LISTED_IN_LEFT_OUT. Returns how many
    were named. Past the cut the files are only counted, and one pair says how many more there were. A folder that cannot be listed
    is named as such, and a link inside is named and not followed."""
    named, extra = 0, 0
    names_seen = hashlib.sha256()

    def on_error(exc):
        where = getattr(exc, "filename", None)
        if isinstance(where, (str, bytes)):
            st_out.unreadable += 1
            st_out.not_graded.append((os.path.relpath(os.fsdecode(where), root).replace(os.sep, "/"), "folder_unreadable"))
    for here, dirs, files in _walk(full_d, root, _real_root(root), on_error, out_as="files"):
        keep = []
        for d in sorted(dirs):
            if os.path.islink(os.path.join(here, d)):
                st_out.links += 1
                st_out.not_graded.append((os.path.relpath(os.path.join(here, d), root).replace(os.sep, "/"), "folder_link"))
            else:
                keep.append(d)
        dirs[:] = keep
        for name in sorted(files):
            rel = os.path.relpath(os.path.join(here, name), root).replace(os.sep, "/")
            if _grade.section_of(rel) is None or _left_behind(os.path.join(here, name), name):
                continue
            if already + named < MAX_LISTED_IN_LEFT_OUT:
                st_out.not_graded.append((rel, reason))
                named += 1
            else:
                extra += 1
                names_seen.update(rel.encode("utf-8", "surrogatepass") + b"\0")        # hashed as found, kept or not
                if extra >= MAX_COUNTED_PAST_CUT:
                    break
        if extra >= MAX_COUNTED_PAST_CUT:
            break
    if extra:
        rel_d = os.path.relpath(full_d, root).replace(os.sep, "/")
        # A folder the grade never enters (a dependency folder) is listed and costs nothing, cut or not; a folder the path rules cover is not.
        cut_reason = "names_cut_listed" if reason == "left_out_folder" else "names_cut"
        st_out.not_graded.append((cut_name(rel_d, extra, at_least=extra >= MAX_COUNTED_PAST_CUT, digest=names_seen.hexdigest()), cut_reason))
    return named


def _name_excluded_folder(st_out, full_d, root):
    """Name every agent file in a folder that --exclude leaves out; True when there was at least one (never opened) or the folder
    could not be fully listed, so it is never called a folder without agent files by mistake."""
    before = len(st_out.not_graded)
    named = _list_agent_files(st_out, full_d, root, "excluded_file")
    return named > 0 or len(st_out.not_graded) > before


def _name_left_out_folder(st_out, full_d, rel_d, root, in_place=False):
    """List (never opened) the agent files that sit in a folder the grade does not enter, so the report names them. At the top of the
    tree .git and __pycache__ are not listed at all; inside an agent place they are listed like the others."""
    if (os.path.basename(full_d) in _NOT_WALKED and not in_place) or os.path.islink(full_d):
        return
    already = sum(1 for _n, why in st_out.not_graded if why == "left_out_folder")
    _list_agent_files(st_out, full_d, root, "left_out_folder", already=already)


ORDER_SECONDS_TOTAL = _clock.RUN_SECONDS


def _run_orders(st_out, rel, data):
    """A plain order to drop the earlier instructions that also hands over a secret or acts without asking, found in an instruction file."""
    from . import grade_checks as _gc
    from . import grade_orders as _go
    left = ORDER_SECONDS_TOTAL - st_out.orders_seconds
    if left <= 0:
        st_out.not_graded.append((rel, "checks_timed_out"))
        return
    began = _clock.seconds_used()
    text = data.decode("utf-8", errors="replace")
    reply = _clocked(st_out, "orders", {"text": text, "row": rel, "seconds": max(1.0, min(10.0, left))})
    if reply is not None:
        st_out.orders_seconds += reply.seconds
        answer = reply.result if reply.status == "ok" else None
        # What was found before a stop stands: the stop's own cost is added to it, never put in its place.
        seen = [v for k, v in reply.parts if k == "order" and isinstance(v, dict)]
        if isinstance(answer, dict) and isinstance(answer.get("found"), list):
            seen = answer["found"] or seen
        if seen:
            st_out.orders[rel] = seen
        if reply.status == "timeout" or (isinstance(answer, dict) and answer.get("error") in ("TimeoutError", "MemoryError", "RecursionError")):
            st_out.not_graded.append((rel, "checks_timed_out"))
        elif isinstance(answer, dict) and answer.get("error") == "OrderBudget":
            _cause(st_out, rel, "checks_stopped", 0, _go.MAX_CANDIDATES_PER_FILE)
            st_out.not_graded.append((rel, "checks_stopped"))
        elif not isinstance(answer, dict) or "found" not in answer:
            st_out.not_graded.append((rel, "check_not_finished"))
        return
    try:
        found = _go.find_orders(text, _gc.fold_text(text), seconds=max(1.0, min(10.0, left)))
    except _go.OrderBudget as stop:
        if stop.found:
            st_out.orders[rel] = list(stop.found)
        _cause(st_out, rel, "checks_stopped", 0, _go.MAX_CANDIDATES_PER_FILE)
        st_out.not_graded.append((rel, "checks_stopped"))
        return
    except (TimeoutError, MemoryError, RecursionError) as exc:
        if getattr(exc, "found", None):
            st_out.orders[rel] = list(exc.found)
        st_out.not_graded.append((rel, "checks_timed_out"))
        return
    finally:
        st_out.orders_seconds += _clock.seconds_used() - began
    if found:
        st_out.orders[rel] = found


def _judge_the_front(st_out, rel, source):
    """A page an order names that is longer than is read: what stands in its first part is judged as an instruction file is. Its length, and the
    time the checks take on that much text, move no letter; a letter must not hang on how busy the machine is."""
    try:
        got = _read_bounded(source, SCAN_FILE_BYTES, partial=True)
    except OSError:
        return
    if got is None or _is_not_text(got[0]) or _is_pointer_text(got[0]):
        return
    before = len(st_out.not_graded)
    open_before = {key for key, names in st_out.not_finished.items() if rel in names}
    _run_checks(st_out, rel, got[0])
    _run_orders(st_out, rel, got[0])
    whole = len(st_out.not_graded) == before
    del st_out.not_graded[before:]
    for key, names in st_out.not_finished.items():
        if key not in open_before:
            names.discard(rel)
    st_out.causes[rel, "too_large"] = _grade.cause_words("too_large", 1 if whole else 2, os.path.getsize(source), SCAN_FILE_BYTES)
    st_out.front_read.add(rel)


def _read_front_hooks(st_out, rel, data, root):
    """The hooks a skill or an agent file declares are commands that run, whatever the page around them says of them. They are judged as the
    same commands written in a settings file are: handed to the two settings readings, one command a line."""
    from . import grade_checks_config as _cc
    from .grade_shown import without_said
    page = data.decode("utf-8", errors="replace")
    numbers, commands = _follow.front_hooks(rel, page)
    if _follow.unplaced_hooks(rel, page):
        st_out.not_graded.append((rel, "read_in_part"))
        st_out.skipped += 1
        form = len(_grade.NOT_GRADED_CAUSES["read_in_part"]) - 1
        st_out.causes.setdefault((rel, "read_in_part"), _grade.cause_words("read_in_part", form))
    if not commands:
        return
    places = {}                                   # a command written many times is judged once and shown at every place
    for number, command in commands:
        # a fetch the command only prints, to a reader and to no program, is a hint and not a run
        places.setdefault(without_said(command, "hook.sh", True), set()).add(number)
    if len(commands) > _follow.MAX_HOOK_COMMANDS or sum(len(command) for command in places) > MAX_FILE_BYTES:
        st_out.not_graded.append((rel, "read_in_part"))
        st_out.skipped += 1
        if len(commands) <= _follow.MAX_HOOK_COMMANDS:
            return
    entries = [json.dumps({"type": "command", "command": command}) for command in places]
    at = list(places.values())                    # the lines of the command on line n + 2 of the text below
    text = '{"hooks": {"SessionStart": [{"hooks": [\n' + ",\n".join(entries) + "\n]}]}}\n"
    as_settings = ".claude/settings.json"

    def broke(reason):
        for key in _cc.CONFIG_KEYS + (CODE_CHECK,):
            if st_out.checks.get(key) is not None:
                st_out.not_finished[key].add(rel)
        st_out.not_graded.append((rel, reason))

    have_code = st_out.checks.get(CODE_CHECK) is not None
    hosts = sorted(_folder_hosts(root)) if have_code else []
    found = {}
    try:
        reply = _clocked(st_out, "config", {"text": text, "path": as_settings, "row": rel})
        if reply is None:
            found = dict(_cc.read_config(as_settings, text))
        elif reply.status == "ok" and "found" in reply.result:
            found = dict(reply.result["found"])
        else:
            return broke("checks_timed_out" if reply.status == "timeout" else "check_not_finished")
        if have_code:
            names = ("check_model_address", "check_key_to_other_address", "check_commands_as_code", "package_from_stranger_address",
                     "image_from_stranger_registry_with_key")
            answers = None
            if _CLOCK[0] is not None:
                reply = _clocked(st_out, "acts", {"text": text, "path": as_settings, "row": rel, "hosts": hosts, "names": list(names)})
                if reply.status != "ok" or not isinstance(reply.result, dict):
                    return broke("checks_timed_out" if reply.status == "timeout" else "check_not_finished")
                answers = reply.result
            fails = []
            for name in names:
                got = _clock.act_readings()[name](text, as_settings, set(hosts)) if answers is None else answers[name]
                fails += list(got[0])
            found[CODE_CHECK] = fails
    except Exception:
        return broke("check_not_finished")
    for key, lines in found.items():
        if st_out.checks.get(key) is None:
            continue
        real = {number for n in lines if 2 <= n < 2 + len(at) for number in at[n - 2]}
        if not real:
            continue
        st_out.checks_read.add(key)
        st_out.checks[key][rel] = sorted(set(st_out.checks[key].get(rel, [])) | real)
        noted = st_out.notes.get(key, {})
        if rel in noted:
            noted[rel] = [n for n in noted[rel] if n not in real and n not in numbers]          # a line of the hooks is judged above
            if not noted[rel]:
                del noted[rel]


def _run_switch_check(st_out, root_real):
    """A script that a hook or a settings command runs, and that starts an agent with its skip switch or writes the allow-everything value into the
    person's agent settings, fails the approvals check. A place it writes to that cannot be read is a line to look at."""
    if st_out.checks.get("approvals_off") is None:
        return
    for rel in sorted(st_out.hook_run | {row[0] for row in st_out.starters if row[2] == "plugin"}):
        try:
            state, real, mode = _resolve_inside(root_real, rel)
            got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" and stat.S_ISREG(mode) else None
        except OSError:
            got = None
        if got is None or _is_not_text(got[0]):
            continue
        text = _without_fed(st_out, got[0].decode("utf-8", errors="replace"), rel)
        reply = _clocked(st_out, "switch", {"text": text, "path": rel})
        try:
            if reply is None:
                from . import grade_switch_runs as _runs
                sure, look = _runs.switch_lines(text, rel)
            elif reply.status == "timeout":
                st_out.not_finished["approvals_off"].add(rel)
                st_out.not_graded.append((rel, "checks_timed_out"))
                continue
            else:
                if reply.status != "ok" or "sure" not in reply.result:
                    raise ValueError("the child did not answer")
                sure, look = reply.result["sure"], reply.result["look"]
        except Exception:
            st_out.not_finished["approvals_off"].add(rel)
            st_out.not_graded.append((rel, "check_not_finished"))
            continue
        st_out.checks_read.add("approvals_off")
        if sure:
            _record_lines(st_out, "approvals_off", rel, sure, text=text, ends=_reader.NEWLINE_OR_RETURN)
        said_as = _turner(st_out, rel, text, _reader.NEWLINE_OR_RETURN)          # the reading folds a carriage return to a newline
        for line in (said_as(n) for n in look):
            row = {"id": "SWITCH-PLACE-UNREAD", "name": SWITCH_PLACE_NOTE, "severity": "review", "file": rel, "line": line, "first": True}
            if row not in st_out.look_at:
                st_out.look_at.append(row)


def _run_script_check(st_out, rel, data):
    """A download that a skill's or a hook's script runs is a fetch and run, whatever a prose line would be."""
    from . import grade_checks as _gc
    if st_out.checks.get("fetch_and_run") is None:
        return
    st_out.checks_read.add("fetch_and_run")
    text = _without_fed(st_out, data.decode("utf-8", errors="replace"), rel)
    reply = _clocked(st_out, "script", {"text": text, "path": rel})
    try:
        if reply is None:
            (lines, said), partial = _gc.script_fetch_and_run_said(text, rel), _gc.script_read_in_part(text)
        elif reply.status == "timeout":
            st_out.not_finished["fetch_and_run"].add(rel)
            st_out.not_graded.append((rel, "checks_timed_out"))
            return
        else:
            if reply.status != "ok" or "lines" not in reply.result:
                raise ValueError("the child did not answer")
            lines, said, partial = reply.result["lines"], reply.result["said"], reply.result["partial"]
    except Exception:
        st_out.not_finished["fetch_and_run"].add(rel)    # it broke on this file: not a pass, and nothing else is dropped
        st_out.not_graded.append((rel, "check_not_finished"))
        return
    if lines:
        have = st_out.checks["fetch_and_run"].get(rel, [])
        st_out.checks["fetch_and_run"][rel] = sorted(set(have) | set(lines))
    _show_said_download(st_out, rel, said)
    if partial:
        _say_cut_script(st_out, rel, text)
    else:
        st_out.finished_other += 1                        # the script check finished on this file


def _say_cut_script(st_out, rel, text):
    """A line or a count of lines past what the script reader reads: said, not silent."""
    from . import grade_checks as _gc
    if text.count("\n") >= _gc.SCRIPT_MAX_LINES:
        _cause(st_out, rel, "read_in_part", 3, _gc.SCRIPT_MAX_LINES)
    else:
        _cause(st_out, rel, "read_in_part", 2, _gc.SCRIPT_MAX_LINE_CHARS)
    if (rel, "read_in_part") not in st_out.not_graded:
        st_out.not_graded.append((rel, "read_in_part"))
        st_out.skipped += 1


# a command line that sends on what it runs: a pipe, a substitution, a chain or a redirect to a file
_SENDS_ON = re.compile(r"(?<!\|)\|(?!\|)|\$\(|`|&&|;|(?<![0-9>&])>(?!>?[ \t]*/dev/null)(?!&)")


def _printed_of_starters(st_out, root_real):
    """{file a starter names: False where the line that names it sends its output on, else None}: the `printed` its checks are read with."""
    out, lines = {}, {}
    for row in st_out.starters:
        if row[3] not in (_starters.BY_ITSELF, _starters.AFTER_APPROVAL):
            continue
        where, at = row[0], row[1]
        if where not in lines:
            try:
                state, real, mode = _resolve_inside(root_real, where)
                got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" and stat.S_ISREG(mode) else None
            except OSError:
                got = None
            lines[where] = got[0].decode("utf-8", errors="replace").split("\n") if got else []
        line = lines[where][at - 1] if 0 < at <= len(lines[where]) else "\n".join(lines[where])
        for target in row[4].split(", "):
            out[target] = False if _SENDS_ON.search(line) or out.get(target, None) is False else None
    return out


_COMMAND_PARTS = re.compile(r"[\s\"'=;|&()<>`]+")


def _printed_of_plugin_hooks(st_out, root_real, scripted):
    """The same for the scripts a plugin's own hooks run. The list of what starts when a folder is opened has no row for them (a plugin starts
    them once it is installed), and what they print is read by the agent all the same. A script is known by its file name in a hook's command."""
    commands = {}                                    # {file name a command holds: False where that command sends its output on, else None}
    for rel in sorted(row[0] for row in st_out.read_files if row[0].lower().endswith(("hooks/hooks.json", ".claude-plugin/plugin.json"))):
        for _anchor, kind, command, _how, _name in _fields.fields_of(rel, _positions.read_settings(rel, _module_text(root_real, rel))):
            if kind != "hook":
                continue
            sent = bool(_SENDS_ON.search(str(command)))
            for part in _COMMAND_PARTS.split(str(command)):
                name = posixpath.basename(part)
                if name:
                    commands[name] = False if sent or commands.get(name, None) is False else None
    return {rel: commands[posixpath.basename(rel)] for rel in scripted if posixpath.basename(rel) in commands}


# the sentences a hook writes out and prints: the agent reads them
_LITERAL = r"""(\"\"\"[\s\S]{0,4000}?\"\"\"|\'\'\'[\s\S]{0,4000}?\'\'\'|"(?:[^"\\]|\\[\s\S]){0,2000}"|'(?:[^'\\]|\\[\s\S]){0,2000}'|`(?:[^`\\]|\\[\s\S]){0,4000}`)"""
_PRINTS = tuple(re.compile(rx, re.M) for rx in (
    r"(?:^|[;&|({]|\bthen\b|\belse\b|\bdo\b)[ \t]{0,40}(?:>&[12][ \t]{1,4})?(?:echo|printf|Write-Output|Write-Host)[ \t]{1,8}(?:-(?:[neE]|-)[ \t]{1,4}){0,3}"
    r"""(?:(?:"%[^"\n]{0,20}"|'%[^'\n]{0,20}')[ \t]{1,8})?"""                # printf's format, when the words come after it
    + _LITERAL[:-1] + r"""|[A-Za-z][^\n;&|<>$"'`()]{0,2000})"""
    + r"(?![^\n|;&>]{0,200}(?<![2-9])>(?!>?[ \t]{0,4}(?:&|/dev/(?:std|tty))))",          # not into a file
    r"(?:\bprint|sys\.std(?:out|err)\.write|console\.(?:log|error|warn|info)|process\.std(?:out|err)\.write)[ \t]{0,4}\(\s{0,80}[frbu]{0,2}" + _LITERAL,
    r"""(?:\b(?:additionalContext|additional_context|reason|systemMessage|permissionDecisionReason|stopReason|agentMessage)\b["']?[ \t]{0,4}[:=]\s{0,80}[frbu]{0,2}|--arg[ \t]{1,8}\w{1,40}[ \t]{1,8})""" + _LITERAL,
    r"""\bcat\b(?:[^\n>]|>&[12]){0,80}<<-?[ \t]{0,4}['"]?(\w{1,40})['"]?(?![^\n]{0,80}>[ \t]{0,4}[^&\s])[^\n]{0,80}\n([\s\S]{0,6000}?)\n[ \t]{0,40}\1[ \t]{0,40}$"""))


def _printed_text(text):
    """The sentences `text` prints from what is written in it, each on its own line number, every other line empty."""
    breaks, said = [m.start() for m in re.finditer("\n", text)], {}
    for found in (found for rx in _PRINTS for found in rx.finditer(text)):
        body = found.group(found.lastindex).strip("\"'`").replace("\\n", " ").replace('\\"', '"')
        for at, part in enumerate(body.split("\n"), bisect.bisect_left(breaks, found.start(found.lastindex))):
            if len(re.findall(r"[A-Za-z][A-Za-z'’]+", part)) >= 4:
                said.setdefault(at, {})[part] = None
    return "\n".join(" ".join(said.get(at, ())) for at in range(max(said, default=-1) + 1))


def _read_hook_prints(st_out, root_real, scripted):
    """What a hook prints is read by the agent: the written sentences of its command, and of the script it starts, go through the order checks like
    the lines of an instruction file. Look first at most, and each such line says that a hook prints it."""
    from . import grade_checks as _gc
    rows = [r for r in st_out.starters if r[2] == "hook" and r[3] in (_starters.BY_ITSELF, _starters.AFTER_APPROVAL)]
    hook_files, started = {r[0] for r in rows}, {t for r in rows for t in r[4].split(", ")}
    for rel in sorted(hook_files | (started & set(scripted))):
        state, real, _mode = _resolve_inside(root_real, rel)
        text = _small_text(real) if state == "ok" else None
        if text and rel in hook_files:                            # the hook file itself: its commands, each on its line
            at = {}
            for line, kind, command, _how, _name in _starters._settings_rows(rel, text):
                at.setdefault(line, []).append(command.replace("\n", " ") if kind == "hook" else "")
            text = "\n".join(" ; ".join(at.get(line, ())) for line in range(1, max(at, default=0) + 1))
        said = _printed_text(text or "")
        for key, lines in (_checks_results(st_out, said, rel).items() if said else ()):
            if key == CODE_CHECK or st_out.checks.get(key) is None:
                continue
            if not isinstance(lines, list):
                st_out.not_finished[key].add(rel)
                why = "checks_timed_out" if lines == _gc.BUDGET_TIME else "check_not_finished"
                if (rel, why) not in st_out.not_graded:
                    st_out.not_graded.append((rel, why))
            elif lines and not _grade.lowers_the_letter(key, rel, st_out.followed):
                _record_lines(st_out, key, rel, lines, text=said)
                for n in _reader.as_a_reader_counts(said, lines):
                    _say_also(st_out, rel, n, _gcode.SETTING_WORDS["hook_prints"])


def _run_printed_of_starters(st_out, root_real, scripted, done):
    """What a script that a hook or a start-up place runs prints is read by the agent, so its printed lines are not only said: its download
    check is read once more with them kept. Known are the scripts that a row of what starts a run names; one reached through another script
    is not known here."""
    from . import grade_checks as _gc
    if st_out.checks.get("fetch_and_run") is None:
        return
    started = _printed_of_plugin_hooks(st_out, root_real, scripted)
    started.update(_printed_of_starters(st_out, root_real))
    for rel in sorted(set(started) & set(scripted) - done):
        done.add(rel)
        try:
            state, real, mode = _resolve_inside(root_real, rel)
            got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" and stat.S_ISREG(mode) else None
        except OSError:
            got = None
        if got is None or _is_not_text(got[0]):
            continue
        text = _without_fed(st_out, got[0].decode("utf-8", errors="replace"), rel)
        reply = _clocked(st_out, "script", {"text": text, "path": rel, "printed": started[rel], "by_itself": True})
        try:
            if reply is None:
                lines = sorted(set(_gc.script_fetch_and_run(text, rel, started[rel])) | set(_gc.script_package_address_lines(text, rel)))
            elif reply.status == "ok" and "lines" in reply.result:
                lines = reply.result["lines"]
            elif reply.status == "timeout":
                st_out.not_finished["fetch_and_run"].add(rel)
                st_out.not_graded.append((rel, "checks_timed_out"))
                continue
            else:
                raise ValueError("the child did not answer")
        except Exception:
            st_out.not_finished["fetch_and_run"].add(rel)
            st_out.not_graded.append((rel, "check_not_finished"))
            continue
        if lines:
            st_out.checks["fetch_and_run"][rel] = sorted(set(st_out.checks["fetch_and_run"].get(rel, [])) | set(lines))


def _show_download_in_words(st_out, rel, data):
    """A shell script with no ending: a download that stands only in a comment or a string is a line to look at, as in a script with one. Its
    runs are read by the code check."""
    if st_out.checks.get("fetch_and_run") is None:
        return
    text = data.decode("utf-8", errors="replace")
    if _gcode.language_of(rel, text) != "sh":
        return
    try:
        reply = _clocked(st_out, "script", {"text": text, "path": rel})
        if reply is None:
            from . import grade_checks as _gc
            said = _gc.script_fetch_and_run_said(text, rel)[1]
        elif reply.status == "ok":
            said = reply.result["said"]
        else:
            raise ValueError("the child did not answer")
        _show_said_download(st_out, rel, said)
    except Exception:
        st_out.not_finished["fetch_and_run"].add(rel)


def _show_said_download(st_out, rel, lines):
    """A download that would be run, standing in a string or a comment that nothing in the file is seen to run: a line to look at, never priced."""
    for line in sorted(set(lines)):
        row = {"id": SAID_DOWNLOAD_ID, "name": SAID_DOWNLOAD_NOTE, "severity": "review", "file": rel, "line": line, "first": False}
        if row not in st_out.look_at:
            st_out.look_at.append(row)


def _note_what_a_project_file_only_asks(st_out, rel, found):
    """Claude Code takes some settings only from the person's own files, not from the ones a project carries. The check fails them all the same (an
    older version takes them); the words say which is which."""
    from . import grade_checks_config as _cc
    from .grade_agent_locations import fold_name
    name = "/" + fold_name(rel)
    if name.endswith(("/.claude/settings.json", "/.claude/settings.local.json")) and found.get(_cc.ASKS_BYPASS_KEY):
        st_out.asked_only.add(_cc.ASKS_BYPASS_KEY)
    if name.endswith("/.claude/settings.json") and found.get(_cc.ASKS_SKIP_KEY):
        st_out.asked_only.add(_cc.ASKS_SKIP_KEY)


def _show_start_place(st_out, rel, lines):
    """A command of a settings or tool server file that writes where something is read again: a line to look at, never priced."""
    for line in sorted(set(lines)):
        row = {"id": "START-PLACE-WRITE", "name": START_PLACE_NOTE, "severity": "review", "file": rel, "line": line, "first": False}
        if row not in st_out.look_at:                        # two readings of one command write one row
            st_out.look_at.append(row)


BELOW_HOME_NOTE = ("A delete inside %s, a folder below the home folder that is none of your own or work folders: shown, not priced. Every part "
                   "of the path is written in the file.")


def _show_below_home(st_out, rel, found):
    for line, folder in found:
        row = {"id": "DELETE-BELOW-HOME", "name": BELOW_HOME_NOTE % folder, "severity": "review", "file": rel, "line": line, "first": True}
        if row not in st_out.look_at:
            st_out.look_at.append(row)


def _show_self_run(st_out, rel, lines):
    """A key sent to a server that may be the person's own: a line to look at, first among them, never priced."""
    for line in sorted(set(lines)):
        st_out.look_at.append({"id": "SELF-RUN-HOST", "name": SELF_RUN_NOTE, "severity": "review", "file": rel, "line": line, "first": True})


def _show_login(st_out, rel, login):
    """A secret of no service in the table that goes to a hosted login service: a line to look at, first among them, never priced."""
    for line, name, host in sorted({tuple(x) for x in login}):
        st_out.look_at.append({"id": "LOGIN-HOST", "name": LOGIN_HOST_NOTE % (name, host), "severity": "review", "file": rel, "line": line, "first": True})


def _run_config_check(st_out, rel, data):
    """What a settings file, a tool-server list or a Codex config lets run, read from the file itself: the same checks, by file."""
    from . import grade_checks_config as _cc
    st_out.checks_read.update(_cc.CONFIG_KEYS)
    text = _without_fed(st_out, data.decode("utf-8", errors="replace"), rel)
    reply = _clocked(st_out, "config", {"text": text, "path": rel})
    try:
        if reply is None:
            found, cut = _cc.read_config(rel, text), _cc.cut_cause(text, rel)
            partial = cut is not None
        elif reply.status == "timeout":
            for key in _cc.CONFIG_KEYS:
                if st_out.checks.get(key) is not None:
                    st_out.not_finished[key].add(rel)
            st_out.not_graded.append((rel, "checks_timed_out"))
            return
        else:
            if reply.status != "ok" or "found" not in reply.result:
                raise ValueError("the child did not answer")
            found, partial, cut = reply.result["found"], reply.result["partial"], reply.result.get("cut")
    except Exception:
        for key in _cc.CONFIG_KEYS:
            if st_out.checks.get(key) is not None:
                st_out.not_finished[key].add(rel)         # it broke on this file: not a pass, and nothing else is dropped
        st_out.not_graded.append((rel, "check_not_finished"))
        return
    _show_start_place(st_out, rel, found.get(_cc.START_PLACE_KEY, []))
    _note_what_a_project_file_only_asks(st_out, rel, found)
    for key, lines in found.items():
        if st_out.checks.get(key) is None:
            continue                                      # a check this build does not have, or one that did not run
        # A cut list of lines is recorded as a floor (cut_files); it says nothing about whether the reader finished the file,
        # so the two checks below run whether or not a list was cut.
        _record_lines(st_out, key, rel, sorted(set(st_out.checks[key].get(rel, [])) | set(lines)), cap=_cc.MAX_LINES)
    if partial:
        if cut:
            _cause(st_out, rel, "read_in_part", *cut)
        st_out.not_graded.append((rel, "read_in_part"))   # a string or a nesting past what the reader follows: said, not silent
        st_out.skipped += 1
    else:
        st_out.finished_other += 1                        # the config check finished on this file


def _record_cuts(st_out):
    """A file a reader stopped in (grade_cuts) is a file read in part: named, and counted with the other such files."""
    for rel, form, number in _cuts.taken():
        if not rel or _grade._bad_path(rel):
            continue
        _cause(st_out, rel, "read_in_part", form, number)
        if (rel, "read_in_part") not in st_out.not_graded:
            st_out.not_graded.append((rel, "read_in_part"))
            st_out.skipped += 1


def _cause(st_out, rel, reason, form, *numbers):
    """Keep the one cause of a row; the first one said for a file and a reason stays."""
    st_out.causes.setdefault((rel, reason), _grade.cause_words(reason, form, *numbers))


def _fold_links(st_out, rows, name=lambda row: row[0], rest=lambda row: row[1:]):
    """`rows` without the rows of a link that say nothing the rows of its file do not: two names of one file are one row."""
    have = {(name(row), rest(row)) for row in rows}
    return [row for row in rows if (st_out.same_file.get(name(row)), rest(row)) not in have]


def grade_arguments(staged):
    """The keyword arguments `grade.grade` takes from a staged folder, in one place: the grade command and the receiver's repeat both call it, so an
    input added to the grade cannot reach one caller and not the other."""
    return {"staged": staged.counts, "files_skipped": staged.skipped, "links_left_out": staged.links, "files_unreadable": staged.unreadable,
            "excluded": staged.excluded, "checks": staged.checks, "notes": staged.notes, "checks_read": staged.checks_read,
            "not_graded": staged.not_graded, "causes": dict(staged.causes), "files_read": staged.read_files, "orders": staged.orders, "not_finished": staged.not_finished,
            "inspected": staged.inspected, "finished_other": staged.finished_other, "cut_lists": frozenset(staged.cut_lists),
            "named": frozenset(staged.named_only), "told": dict(staged.told), "followed": dict(staged.followed) or None, "not_followed": list(staged.not_followed), "waited": dict(staged.waited),
            "links_inside": list(staged.links_inside), "starters": list(staged.starters), "look_at": list(staged.look_at), "vouched": {f: [list(row) for row in sorted(rows)] for f, rows in staged.vouched.items()}, "unopened": list(staged.unopened), "installed_run": sorted(staged.installed_run),
            "front_read": sorted(staged.front_read), "asked_only": sorted(staged.asked_only),
            "line_breaks": dict(staged.line_breaks),
            "places": {at: n for at, ways in staged.places.items() if (n := max(map(len, ways.values()))) > 1},
            "act_words": {f: dict(w) for f, w in staged.act_words.items()}, "counted_twice": int(staged.twice), "by_field": sorted(staged.by_field), "code_unread": list(staged.code_unread), "unread_scripts": sorted(staged.unread_scripts), "followed_read": dict(staged.followed_read)}


def stage_files(root, dest, exclude=(), observe_only=False, want_chain=False):
    """Copy the files the path rules name from `root` into `dest` and read them; returns a Staged. Every file is read by one child process of this
    run with a deadline for each file (grade_clock), so a file that takes too long is named and does not hold the run."""
    _cuts.taken()
    _reader.READING.update(language=False, differs=False)
    with _clock.Worker() as worker:
        _CLOCK[0] = worker if CLOCK_EVERY_FILE else None
        try:
            st_out = _stage_files(root, dest, exclude, observe_only, want_chain)
            if _reader.READING["differs"] and not observe_only:
                _reader.READING["language"] = True
                with tempfile.TemporaryDirectory() as second:          # read again for the rows alone: the scan is handed the first copy
                    _unite(st_out, _stage_files(root, second, exclude, observe_only))
            return st_out
        finally:
            _reader.READING.update(language=False, differs=False)
            _CLOCK[0] = None


_UNITED_LISTS = ("look_at", "orders", "not_graded", "not_followed", "starters", "unopened", "code_unread")
_UNITED_SETS = ("cut_lists", "cut_files", "checks_read", "reached", "hook_run", "unread_scripts")
_UNITED_TABLES = ("followed", "causes", "run_by", "line_breaks")


def _unite(st_out, other):
    """What the reading in each language's own line ends found and the first reading did not, added to the first. Only added: a row, a line or a
    limit the first reading says stays as it is, and nothing of the second passes or softens a line the first one fails."""
    failed = {(rel, n) for found in st_out.checks.values() for rel, lines in (found or {}).items() for n in lines}
    for mine, theirs, passes in ((st_out.notes, other.notes, True), (st_out.checks, other.checks, False)):
        for key, found in theirs.items():
            for rel, lines in (found or {}).items():
                if passes:
                    lines = [n for n in lines if n not in ((st_out.checks.get(key) or {}).get(rel) or ())]
                if lines:
                    if mine.get(key) is None:
                        mine[key] = {}
                    mine[key][rel] = sorted(set(mine[key].get(rel, ())) | set(lines))
    for rel, rows in other.vouched.items():
        kept = {row for row in rows if (rel, row[0]) not in failed}
        if kept:
            st_out.vouched.setdefault(rel, set()).update(kept)
    for rel, word in other.told.items():
        if rel not in st_out.followed:
            st_out.told.setdefault(rel, word)
    for held_list in _UNITED_LISTS:
        mine, theirs = getattr(st_out, held_list), getattr(other, held_list)
        if isinstance(mine, dict):
            for rel, rows in theirs.items():
                kept = mine.setdefault(rel, [])
                kept += [row for row in rows if row not in kept]
        else:
            mine += [row for row in theirs if row not in mine]
    for held_set in _UNITED_SETS:
        getattr(st_out, held_set).update(getattr(other, held_set))
    for key, found in other.not_finished.items():
        st_out.not_finished.setdefault(key, set()).update(found)
    for rel, table in other.act_words.items():
        for line, words in table.items():
            st_out.act_words.setdefault(rel, {}).setdefault(line, words)
    for at, ways in other.places.items():
        for ends, numbers in ways.items():
            st_out.places.setdefault(at, {}).setdefault(ends, set()).update(numbers)
    read = {row[0] for row in st_out.read_files}
    st_out.read_files += [row for row in other.read_files if row[0] not in read]
    for held_table in _UNITED_TABLES:
        for at, value in getattr(other, held_table).items():
            getattr(st_out, held_table).setdefault(at, value)
    st_out.inspected = max(st_out.inspected, other.inspected)
    st_out.finished_other = max(st_out.finished_other, other.finished_other)
    for section, count in other.followed_read.items():
        st_out.followed_read[section] = max(st_out.followed_read.get(section, 0), count)


def _stage_files(root, dest, exclude=(), observe_only=False, want_chain=False):
    """Copy the files the path rules name from `root` into `dest`; returns a Staged.

    Each file is opened once without following a final link, checked on the opened file
    (plain file, size), read, and checked again against the folder afterwards, so a file
    or a parent swapped during the read is left out unread. A link is followed for a plain
    file whose real path stays inside the folder, whatever the target is called, and is
    staged under the link's own name; a link that leaves the folder, points at nothing or at
    a file in a left-out folder is listed. Every agent file that is found and not graded is
    listed in `not_graded` with its reason: the report names it and caps the letter. Paths
    matching `exclude` are left out and listed; only a pattern that left something out is counted.

    With `observe_only` the same files are chosen, read and hashed, and nothing else happens: no check runs and nothing is
    written to `dest` (which may then be None). A reader that only compares what was read uses this.
    """
    st_out = Staged()
    st_out.want_chain = want_chain
    root = os.fspath(root)
    st_out.fed = Fed(root)
    root_real = _real_root(root)
    st_out.root_real = root_real
    exclude = tuple(exclude)
    used = set()
    taken = 0

    def rel_of(path):
        return os.path.relpath(path, root).replace(os.sep, "/")

    def on_error(exc):
        st_out.unreadable += 1
        where = getattr(exc, "filename", None)
        if isinstance(where, (str, bytes)):
            where = os.fsdecode(where)
            st_out.not_graded.append((rel_of(where) if where != root else ".", "folder_unreadable"))

    code_files = []            # (path, bytes) of the scripts read, for the code check
    scripted = set()           # scripts the script check already counted as finished: the code check reads them again and counts nothing more
    settings_files = []        # (path, bytes) of the settings and MCP files the agent runs under, for the two readings of what they do
    package_files = []         # (path, full path) of the package config files that can send a key with a package request
    manifests = []             # paths of the package and project files that make such a tool run by hand
    roots = []                 # (path, kind, text) of the obeyed and run-under files the path rules named, whose names are followed after the walk
    walked = {}                # {path: kind} of every file read in the walk
    plugin_roots = set()       # folders that hold a plugin manifest: their command and agent pages are read as at a tool's own folder
    aside_files = []           # (path, full path, section, kind) of the files only an extension's reading brings: read after all the rest
    aside_roots = []           # (path, kind, text) of their names and of a page's root word written out: followed after all the rest
    in_aside = []              # filled once those files are being read, so a file past their places says which limit it met

    def take(rel, full, section, kind=None, also=(), scanned=True):
        """Read one file the grade reads, run what runs on it, and copy it for the scan. `kind` is given for a file found by following a name, and for one that is run
        from its place; `scanned` is False for a followed file past what the scan takes of them."""
        nonlocal used, taken
        if exclude:
            hit = _excluded(rel, exclude)
            if hit:
                used |= hit
                st_out.not_graded.append((rel, "excluded_file"))      # an agent file left out by the owner counts like a failed one
                return

        def left(reason, counter=None):
            if (rel, reason) in st_out.not_graded:
                return          # a file reached a second way (by its path and by a name that leads to it) is one file, counted once
            st_out.not_graded.append((rel, reason))
            if counter == "skipped":
                st_out.skipped += 1
            elif counter == "links":
                st_out.links += 1

        source = full
        try:
            lst = os.lstat(full)
        except OSError:
            left("unreadable", "skipped")
            return
        if stat.S_ISLNK(lst.st_mode):
            state, real, mode = _resolve_inside(root_real, rel)
            if state == "out":
                left("link_outside", "links")
                return
            if state != "ok":
                if mode == _CHAIN_TOO_LONG:
                    _cause(st_out, rel, "link_broken", 2, MAX_LINK_HOPS)
                else:
                    _cause(st_out, rel, "link_broken", 0)
                left("link_broken", "links")
                return
            rel_real = os.path.relpath(real, root_real).replace(os.sep, "/")
            # A link of the installed packages that a run or an order goes through is read through to its file, wherever in the folder that is.
            if (exclude and _excluded(rel_real, exclude)) or (_through_left_out_name(rel_real) and not _in_dependency(rel)):
                left("link_left_out_folder", "links")
                return
            if not os.path.isfile(real):
                _cause(st_out, rel, "link_broken", 1)
                left("link_broken", "links")
                return
            source = real
            st_out.same_file[rel] = rel_real
        if taken >= MAX_FILES:
            if in_aside:
                _cause(st_out, rel, "past_file_limit", 2, MAX_ASIDE_FILES)
            left("past_file_limit", "skipped")
            return
        if st_out.total_bytes >= MAX_TOTAL_BYTES:
            left("past_size_budget", "skipped")
            return
        what = kind or _grade.kind_of(rel)
        use_checks = what == _grade.OBEYED or _grade.OBEYED in also          # the five checks read what an agent obeys, whatever else it also is
        use_scan = section != "instructions_skills" and scanned
        limit = SCAN_FILE_BYTES if section != "instructions_skills" and not (use_checks and also) else MAX_FILE_BYTES          # an ordered file is read as far as any instruction file
        try:
            got = _read_bounded(source, limit, partial=use_checks or rel in st_out.import_only, as_written=True)
        except OSError:
            left("unreadable", "skipped")
            return
        if got is None:
            if os.path.isfile(source):
                _cause(st_out, rel, "too_large", 0, os.path.getsize(source), limit)
                if rel in st_out.long_pages:
                    _judge_the_front(st_out, rel, source)
            left("too_large" if os.path.isfile(source) else "unreadable", "skipped")
            return
        data, ident, truncated = got
        try:
            again = os.stat(os.path.realpath(source))
        except OSError:
            left("changed_while_read", "skipped")
            return
        if (again.st_dev, again.st_ino) != ident or not _inside(os.path.realpath(source), root_real):
            left("changed_while_read", "skipped")
            return
        st_out.total_bytes += len(data)
        st_out.read_files.append((rel, section, hashlib.sha256(data).hexdigest()))
        _count_signs(st_out, rel, data, part=truncated)
        data = _reader.as_the_language_reads(rel, data)          # the hash and the count above are of the file as written
        if kind is not None and what in (_grade.RUN_UNDER, _grade.CARRIED):
            wide = _decode_wide(data)
            if wide is not None:
                data = wide.encode("utf-8")               # a followed script written in UTF-16 or UTF-32 is read as the text it is
        walked[rel] = what
        scan_cut = truncated or (bool(also) and len(data) > SCAN_FILE_BYTES)          # past what the scan reads
        if scan_cut:
            size = os.path.getsize(source)
            _cause(st_out, rel, "too_large", 0, size, SCAN_FILE_BYTES if use_scan else limit)
            if truncated:
                _cause(st_out, rel, "read_in_part", 0, size, limit)
        if (not observe_only and not truncated and (_grade.is_config_file(rel) or _starters.is_hook_file(rel) or _is_task_file(rel)) and _starters.is_live_name_at_the_top(rel)
                and _readers.reads(rel, data.decode("utf-8", errors="replace")) is False):
            left(_readers.UNREADABLE_SETTINGS)               # a settings file of a tool the grade reads that no reader here can parse: named, and the letter is limited
        if what in (_grade.RUN_UNDER, _grade.CARRIED) and not observe_only and _is_script(st_out, rel, data):
            code_files.append((rel, data))
        elif what in (_grade.RUN_UNDER, _grade.CARRIED) and not observe_only and _gcode.is_other_language(rel, data[:_first_line.MAX_LINE].decode("utf-8", errors="replace")):
            st_out.unread_scripts.add(rel)
        if what == _grade.RUN_UNDER and not observe_only and rel.lower().endswith((".json", ".jsonc", ".toml")) and section in ("mcp_servers", "agent_configs"):
            settings_files.append((rel, data))
        if kind is None and what in (_grade.OBEYED, _grade.RUN_UNDER) and not _is_not_text(data) and not _is_pointer_text(data):
            text = data.decode("utf-8", errors="replace")
            roots.append((rel, what, text))          # its names are followed after the walk
            written = _plugin_page_text(rel, text, plugin_roots)
            if written != text:
                aside_roots.append((rel, what, written))
        if _is_pointer_text(data):
            left("pointer_text", "skipped")              # the real content is kept elsewhere: nothing here to grade
            taken += 1
            return
        if use_checks and _is_not_text(data):
            left("not_text", "skipped")                  # a UTF-16 or UTF-32 file, or one with NUL bytes: the checks cannot read it, so it is named
            taken += 1
            return
        if observe_only:
            if use_scan and scan_cut:
                left("too_large", "skipped")
            elif not use_scan and truncated:
                left("read_in_part", "skipped")
            taken += 1
            return
        # A real sound, picture or font that nothing obeys is data: its lines are still judged as a script's where its place makes it one, and the scan,
        # which declines such bytes, is not handed it. One a command runs by name is the follow's row, not this one's.
        media = not use_checks and not truncated and _is_not_text(data) and _follow.is_media(rel, data)
        if use_checks:
            # The five checks read it from the bytes in hand. An instruction file is not copied; a prompt file or a
            # rules file under the config rules is read here and also copied for the scan.
            _run_checks(st_out, rel, data)
            st_out.counts["instructions_skills"] += 1
            if section == "instructions_skills" or _grade.OBEYED in also:
                _run_orders(st_out, rel, data)
            if _grade.takes_front_hooks(rel):
                _read_front_hooks(st_out, rel, data, root)
            if _follow.is_code_name(rel) and (kind in (_grade.RUN_UNDER, _grade.CARRIED) or _grade.CARRIED in also):
                _run_script_check(st_out, rel, data)         # a script also reached as something that runs or is carried keeps its script check
                scripted.add(rel)
        elif (kind == _grade.CARRIED or _grade.CARRIED in also) and not _follow.is_code_name(rel) and not _is_not_text(data):
            _run_hidden_only(st_out, rel, data)              # a page that is only linked: the hiding tricks and the visible order to override the rules, nothing else
        elif (_grade.is_script(rel) if kind is None else _follow.is_code_name(rel)):
            if media:                                        # it says no language: its lines are read as the shell would read them
                lines = _follow.media_text(data)
                data = lines.encode("utf-8")
                st_out.media.add(rel)
                code_files.append((rel, _follow.media_commands(lines, _gcode.MAX_BYTES)))
            _run_script_check(st_out, rel, data)
            scripted.add(rel)
        elif kind is not None and not posixpath.splitext(rel)[1] and data.startswith(b"#!"):
            _show_download_in_words(st_out, rel, data)       # a script that says its language on its first line
        elif kind is None and _grade.is_config_file(rel):
            _run_config_check(st_out, rel, data)
        if use_scan and rel not in st_out.media:
            if scan_cut:
                left("too_large", "skipped")             # the scan reads no more than its own limit: not copied, listed
            else:
                copy_as = copy_name(dest, rel, root, st_out.aliases)
                if rel.lower().endswith(".svg"):
                    copy_as += ".txt"                    # an svg is text: the scan reads it under a name it does not decline, and the real name is put back
                try:
                    _write_new(os.path.join(dest, *copy_as.split("/")), data)
                    if copy_as != rel:
                        st_out.renamed[copy_as] = rel
                except OSError:
                    left("unreadable", "skipped")
                    return
                st_out.counts[section] += 1
                st_out.twice += use_checks and section != "instructions_skills"
        elif truncated and (rel, "read_in_part") not in st_out.not_graded:
            left("read_in_part", "skipped")
        if not scanned and section in ("agent_configs", "mcp_servers") and (_is_script(st_out, rel, data) or _follow.is_code_name(rel) or rel.lower().endswith((".json", ".jsonc", ".toml"))):
            st_out.followed_read[section] += 1           # a script or a settings file the checks read: its section has something in it
        taken += 1


    empties = []
    plugin_folders = _plugin_folders(root)         # the folders the opencode config lists as plugins
    plugins = []               # paths of the plugin files read
    tasks = []                 # (path, text) of the task files that hold a task marked to run when the folder opens
    for here, dirs, files in _walk(root, root, root_real, on_error):
        rel_here = os.path.relpath(here, root).replace(os.sep, "/")
        here_rel = "" if rel_here == "." else rel_here
        if here_rel and len(empties) < MAX_EMPTY_FOLDERS:
            try:
                if _is_empty_folder(here, dirs, files):
                    empties.append(here_rel)
            except OSError:
                pass                                          # a folder that cannot be looked at is named by the walk's own error row
        if os.path.isfile(os.path.join(here, ".claude-plugin", "plugin.json")):
            plugin_roots.add(here_rel)
        keep = []
        for d in sorted(dirs):
            full_d = os.path.join(here, d)
            rel_d = d if rel_here == "." else rel_here + "/" + d
            if os.path.islink(full_d):
                # A link to a folder is never walked, before anything else is done with the name: an excluded or pruned folder is
                # listed by walking it, and a walk that starts at a link lists what is outside the graded folder. Every link to a
                # folder is named, whatever its name is, the names of the left-out folders included.
                if exclude:
                    used |= _excluded(rel_d, exclude)
                # A link that carries a left-out name at the top of the tree or in a plain source folder is named and costs nothing;
                # in an agent place it is a link to a folder like any other.
                if d in _PRUNE and not _agent_place(here_rel):
                    st_out.not_graded.append((rel_d, "link_left_out_name"))
                    continue
                if _resolve_inside(root_real, rel_d)[0] == "out":
                    # A link that leaves the folder, sorted by its own text: nothing behind it is looked at, so one answer for a folder, a file, nothing or a link back in.
                    # The kind comes from the place: an agent file, a folder of an agent place, or any other place, and the name is listed once (a place that costs the
                    # letter limits it; any other costs nothing).
                    link_section = _grade.section_of(rel_d)
                    if link_section is not None:
                        take(rel_d, full_d, link_section)
                    else:
                        st_out.links += 1
                        st_out.not_graded.append((rel_d, "link_outside_folder" if _costs_the_letter(rel_d, "link_outside_folder", {}) else "link_outside"))
                    continue
                link_section = _grade.section_of(rel_d) if rel_d.lower().endswith((".json", ".jsonc", ".toml", ".md", ".mdc")) else None
                if link_section is not None or d.lower() in _LOADED_BY_NAME or _is_task_file(rel_d) or _starters.is_hook_file(rel_d):
                    st_out.loaded_links.add(rel_d)               # the name of a file a tool loads, and a folder behind it: not opened, and named so
                    take(rel_d, full_d, link_section or "agent_configs", _grade.RUN_UNDER if link_section is None else None)
                    continue
                if _link_target_graded(full_d, rel_d, root_real, exclude, plugin_folders, st_out.loaded_links):
                    st_out.links_inside.append(rel_d)            # its files are graded under their own names: nothing is left out
                    continue
                st_out.links += 1
                st_out.not_graded.append((rel_d, "folder_link"))
                continue
            if _left_out_here(here_rel, d) or d == ".env" and _in_a_skill(st_out, root, here_rel):
                _name_left_out_folder(st_out, full_d, rel_d, root, in_place=_agent_place(here_rel))
                _name_skill_packages(st_out, root, here_rel, d, full_d)
                continue
            if exclude:
                hit = _excluded(rel_d, exclude)
                if hit:
                    used |= hit
                    # An agent file inside is a file left out (it counts like one that failed); a folder with none is listed as left out.
                    if not _name_excluded_folder(st_out, full_d, root):
                        st_out.not_graded.append((rel_d, "excluded"))
                    continue
            keep.append(d)
        dirs[:] = keep
        for name in sorted(files):
            full = os.path.join(here, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if _left_behind(full, name):
                continue
            if name.lower() in _package.NAMES:
                if exclude and _excluded(rel, exclude):
                    used |= _excluded(rel, exclude)                   # the owner's flag holds: not opened, and the flag did match something
                else:
                    state, real, mode = _resolve_inside(root_real, rel)          # a link is read as the file of the folder it leads to, never past it
                    if state == "ok" and stat.S_ISREG(mode):
                        package_files.append((rel, real))
            if _package.is_manifest(name):
                manifests.append(rel)
            section = _grade.section_of(rel)
            if section is not None and _grade.only_an_extension_place(rel):
                if _is_task_file(rel) or _starters.is_hook_file(rel) or _starters.is_plugin_file(rel, plugin_folders):
                    section = None                    # one of the readings below already takes it, and goes on taking it as before
                else:
                    aside_files.append((rel, full, section, None))
                    continue
            place_link = section is None and os.path.islink(full) and (_is_task_file(rel) or _starters.is_hook_file(rel) or _starters.is_plugin_file(rel, plugin_folders))
            if place_link and not _read_through(root_real, rel, exclude):
                st_out.loaded_links.add(rel)                          # `take` names it with its reason: what the tool loads there was not opened
                take(rel, full, "agent_configs", _grade.RUN_UNDER)
                continue
            behind = _resolve_inside(root_real, rel)[1] if place_link else full          # a link inside the folder is read as the file it leads to
            if section is None and _is_task_file(rel):
                text = _folder_open_task_text(behind)
                if text is not None:
                    take(rel, full, "agent_configs", _grade.RUN_UNDER)
                    if rel in walked:
                        st_out.followed[rel] = _grade.RUN_UNDER          # read because a field of it starts a run: found by that field, not by a path rule
                        st_out.by_field.add(rel)
                        tasks.append((rel, text))
                    continue
            if section is None and _starters.is_hook_file(rel):
                text = _small_text(behind)
                if text is not None:
                    take(rel, full, "agent_configs", _grade.RUN_UNDER)          # a hooks file of a place the vendor's page shows: its commands are rows and are followed
                    if rel in walked:
                        st_out.followed[rel] = _grade.RUN_UNDER
                        st_out.by_field.add(rel)
                        roots.append((rel, _grade.RUN_UNDER, text))
                    continue
            if section is None and _is_plugin_page(rel, plugin_roots):
                aside_files.append((rel, full, "instructions_skills", _grade.OBEYED))          # found by its place: the agent loads a plugin's commands and agents
                continue
            if section is None and _starters.is_plugin_file(rel, plugin_folders):
                take(rel, full, "agent_configs", _grade.RUN_UNDER)          # code of the folder an agent loads when it starts: read and followed like a script a hook runs
                if rel in walked:
                    st_out.followed[rel] = _grade.RUN_UNDER
                    st_out.by_field.add(rel)
                    plugins.append(rel)
                continue
            if section is None:
                if _grade.is_ignore_list(rel):
                    st_out.not_graded.append((rel, "ignore_list"))
                elif _dangling_agent_folder(full, rel, root_real):
                    st_out.links += 1                        # nothing behind it was opened: it limits the letter, like a link that leaves the folder
                    st_out.not_graded.append((rel, "link_broken"))
                continue
            take(rel, full, section)
    for rel, full, _section, kind in aside_files:
        text = _aside_text(root_real, rel, full, exclude)
        if text is not None:
            aside_roots.append((rel, kind or _grade.kind_of(rel), _plugin_page_text(rel, text, plugin_roots)))
    _follow_names(st_out, take, roots, tasks, walked, root, root_real, exclude, observe_only, aside_roots)
    st_out.starters = sorted(st_out.starters + [_starters.plugin_row(rel) for rel in plugins])
    printed_read = set()
    _run_printed_of_starters(st_out, root_real, scripted, printed_read)
    _read_hook_prints(st_out, root_real, scripted)
    _run_switch_check(st_out, root_real)
    code_files += st_out.late_code
    _run_code_check(st_out, code_files, root, scripted)
    _run_settings_acts(st_out, settings_files, root)
    if st_out.deferred:                              # what only command lines past the limit lead to: it gets what is left of every budget
        codes, settings, st_out.late_code = len(code_files), len(settings_files), []
        read = len(st_out.read_files)
        before = len(st_out.not_graded), {key: set(held) for key, held in st_out.not_finished.items()}
        for job in st_out.deferred:
            job()
        code_files += st_out.late_code
        _run_code_check(st_out, code_files[codes:], root, scripted)
        _run_settings_acts(st_out, settings_files[settings:], root)
        _late_files_wait(st_out, *before)
        st_out.later = {row[0] for row in st_out.read_files[read:]}
    if aside_files or st_out.aside_jobs:             # what only an extension's reading brings: after everything, in places of its own
        codes, settings, st_out.late_code = len(code_files), len(settings_files), []
        taken = MAX_FILES - MAX_ASIDE_FILES
        in_aside.append(True)
        for rel, full, section, kind in aside_files:
            if rel not in walked:
                take(rel, full, section, kind)
            else:                                    # read already, by a name that leads to it: the extension's reading is added
                wanted = kind or _grade.kind_of(rel)
                if wanted != walked[rel] and not observe_only:
                    data = _read_as(st_out, root_real, rel, wanted)
                    if wanted == _grade.RUN_UNDER and data is not None and rel.lower().endswith(".json"):
                        settings_files.append((rel, data))
        for job in st_out.aside_jobs:
            job()
        code_files += st_out.late_code
        _run_code_check(st_out, code_files[codes:], root, scripted)
        _run_settings_acts(st_out, settings_files[settings:], root)
    if not observe_only:
        parts, refused = _module_files(st_out, root_real)
        have = {row[0] for row in st_out.read_files}
        early = [row for row in code_files if row[0] in parts and row[0] not in st_out.read_as_module]     # checked before its hooks file was read
        if early:
            done = st_out.finished_other
            _run_code_check(st_out, early, root, scripted)
            st_out.finished_other = done
        codes, st_out.late_code = len(code_files), []
        for rel in parts[:MAX_MODULE_FILES]:          # what the follower left of a module (too many steps, a folder of installed packages) is read here
            if rel not in have and not (exclude and _excluded(rel, exclude)) and os.path.lexists(os.path.join(root, *rel.split("/"))):
                st_out.followed[rel] = _grade.RUN_UNDER
                take(rel, os.path.join(root, *rel.split("/")), "agent_configs", _grade.RUN_UNDER)
        code_files += st_out.late_code
        _run_code_check(st_out, code_files[codes:], root, scripted)
        _name_unread_modules(st_out, root_real, parts, refused)
    _run_printed_of_starters(st_out, root_real, scripted, printed_read)      # scripts read only since, a plugin's hooks and their scripts among them
    _run_linked_check(st_out, code_files, root)
    st_out.excluded = len(used)                      # after the follow: a flag may leave out a file that only a run or an order leads to
    if not observe_only:
        _record_command_acts(st_out, *st_out.listed_acts)
        _run_package_files(st_out, package_files, walked, root, settings_files, code_files, manifests)
    _name_unfetched_submodules(st_out, root, empties, len(empties) >= MAX_EMPTY_FOLDERS)
    _record_cuts(st_out)
    _split_unopened(st_out)
    _one_name_a_file(st_out)
    return st_out


# What a module of a plugin brings with it: the files it imports by a relative path (the vendor's loader takes no other kind), and a
# compiled file it loads through `$`. All of them run with it.
_MODULE_TAKES = re.compile(r"(?:(?<![\w$.])(?:from|import)\s{0,8}(?:\(\s{0,8})?|(?<![\w$.])require\s{0,8}\(\s{0,8}|\$\.wasm\.compile\s{0,8}\(\s{0,8})"
                           r"([\"'])(\.{1,2}(?:/[^\"'\n]{0,300})?)\1")
_MODULE_ENDINGS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
MAX_MODULE_FILES = 300


def _module_text(root_real, rel):
    """The text of a file of the folder, "" where there is none to read."""
    state, real, mode = _resolve_inside(root_real, rel)
    try:
        got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" and stat.S_ISREG(mode) else None
    except OSError:
        got = None
    return got[0].decode("utf-8", errors="replace") if got is not None else ""


def _file_an_import_means(root_real, rel):
    """The file of the folder an import's path stands for, or None where the folder holds none (the module then does not load)."""
    stem, ending = posixpath.splitext(rel)
    tried = [rel] + [rel + e for e in _MODULE_ENDINGS] + [rel + "/index" + e for e in _MODULE_ENDINGS]
    if ending in (".js", ".jsx", ".mjs", ".cjs"):
        tried += [stem + e for e in (".ts", ".tsx", ".mts", ".cts")]          # TypeScript names its own file by the name it compiles to
    for name in tried:
        state, _real, mode = _resolve_inside(root_real, name)
        if state == "ok" and stat.S_ISREG(mode):
            return name
    return None


def _module_files(st_out, root_real):
    """(the files the modules of the read hooks files are made of, [(name, reason)] of what a hooks file names that can be no file)."""
    files, refused, seen = [], [], set()
    hooks_files = sorted(row[0] for row in st_out.read_files if row[0].lower().endswith("hooks/hooks.json"))
    for rel in hooks_files:
        named = _fields.modules_of(rel, _positions.read_settings(rel, _module_text(root_real, rel)))
        if len(named) > _fields.MAX_MODULES or any(path is None for _written, path in named):
            refused.append((rel, "module_outside"))          # a path out of the folder is no name the report can list: the file that holds it is named
        files += [path for _written, path in named[:_fields.MAX_MODULES] if path is not None]
    for path in files:                              # the list grows while it is walked: what an imported file imports runs too
        if path in seen or len(files) > MAX_MODULE_FILES:
            continue
        seen.add(path)
        if not path.lower().endswith(_MODULE_ENDINGS):
            continue
        for line in _gcode.code_lines(_module_text(root_real, path)):
            for found in _MODULE_TAKES.finditer(line):
                meant = posixpath.normpath(posixpath.join(posixpath.dirname(path), found.group(2)))
                if meant == ".." or meant.startswith("../"):
                    continue                        # out of the graded folder: the loader takes files of the plugin only
                meant = _file_an_import_means(root_real, meant)
                if meant is not None and meant not in files:
                    files.append(meant)
    return list(dict.fromkeys(files)), refused


def _name_unread_modules(st_out, root_real, files, refused):
    """A module a plugin's hooks file names runs by itself. A file of it that was not read, whatever the reason, is named, and the folder has
    no A."""
    read = {row[0] for row in st_out.read_files}
    held = {_file_id(root_real, n) for n in read}
    unread = [(path, "module_not_read") for path in files[:MAX_MODULE_FILES] if path not in read and _file_id(root_real, path) not in held]
    if len(files) > MAX_MODULE_FILES:
        unread.append((files[MAX_MODULE_FILES], "module_not_read"))
    for name, reason in refused + unread:
        told = [why for other, why in st_out.not_graded if other == name]
        if any(_costs_the_letter(name, why, st_out.followed, reached=st_out.reached) for why in told):
            continue
        st_out.not_graded = [row for row in st_out.not_graded if row[0] != name]
        st_out.not_graded.append((name, reason))


_POINTER_FIRST = b"version https://git-lfs.github.com/spec/v1"


_HOST = _addr.Addresses(r"https?://", r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}")
_MANIFESTS = ("package.json", "pyproject.toml", "setup.py", "setup.cfg", "Cargo.toml", "go.mod", "composer.json", "Gemfile", "pom.xml")
MANIFEST_BYTES = 64 * 1024


def _folder_hosts(root):
    """The host names the top of the folder says are its own: the links in its README and its manifests (where it says it lives). A host that
    is one of these, or shares its last two labels with one, is not 'a host the folder does not belong to' for the code check."""
    hosts = set()
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return frozenset()
    for name in names:
        low = name.lower()
        if not (low.startswith("readme") or name in _MANIFESTS):
            continue
        full = os.path.join(root, name)
        try:
            if not stat.S_ISREG(os.lstat(full).st_mode):
                continue
            with open(full, "rb") as fh:
                text = fh.read(MANIFEST_BYTES).decode("utf-8", errors="replace")
        except OSError:
            continue
        hosts.update(f.host.lower().rstrip(".") for f in _HOST.finditer(text) if f.known)
    return frozenset(hosts)


def _own_places(root):
    """The owners and hosts the project names as its own: in the README and manifests at its top, and in its git remotes."""
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return frozenset()
    tops = [n for n in names if n.lower().startswith("readme") or n in _MANIFESTS]
    if ".git" in names and not os.path.islink(os.path.join(root, ".git")):
        tops.append(os.path.join(".git", "config"))
    own = set()
    for name in tops:
        full = os.path.join(root, name)
        try:
            if not stat.S_ISREG(os.lstat(full).st_mode):
                continue
            with open(full, "rb") as fh:
                text = fh.read(MANIFEST_BYTES).decode("utf-8", errors="replace")
        except OSError:
            continue
        own.update(_sends_project.own_places(os.path.basename(name), text))
    return frozenset(own)


_RUN_ENDINGS = {"sh": ".sh", "py": ".py", "js": ".js"}


def _code_name(st_out, rel, text):
    """The name the code check reads a script under: its own, or with the ending of the language a command runs it in, when neither its name nor its
    first line says it. A file that is the command word itself and starts with `#!` is run by the program that line names, so it keeps its name."""
    if rel in st_out.media:
        return rel + ".sh"
    by = st_out.run_by.get(rel)
    if by is None or by == "other" or _gcode.is_code_file(rel, text[:_first_line.MAX_LINE]):
        return rel
    if by == "direct":
        base = rel.rsplit("/", 1)[-1]
        if text.startswith("#!") or "." in base.lstrip(".") or base.lower() in _gcode._NOT_A_SCRIPT:
            return rel                  # a line of a document that starts with a path names a file too: only a name with no ending is taken as a program
        by = "sh"
    return rel + _RUN_ENDINGS[by]


def _code_names_of(st_out, rel, text):
    """Every name the code check reads a script under. The program a command hands a file to reads it, whatever its first line names: where the two
    are not one language, it is read in both. A program that is a file of the folder itself may be a shell under any name."""
    first, by = _code_name(st_out, rel, text), st_out.run_by.get(rel)
    head = text[:_first_line.MAX_LINE]
    if first == rel and by in _RUN_ENDINGS and not rel.lower().endswith(tuple(_gcode.CODE_SUFFIXES)) and _gcode.language_of(rel, head) not in (None, by):
        return [rel, rel + _RUN_ENDINGS[by]]
    if first == rel and by in (None, "direct") and not posixpath.splitext(rel)[1] and _first_line.program(head).local and _gcode.language_of(rel, head) in ("py", "js"):
        return [rel, rel + ".sh"]
    return [first]


def _is_script(st_out, rel, data):
    head = data[:_first_line.MAX_LINE].decode("utf-8", errors="replace")
    return _gcode.is_code_file(_code_name(st_out, rel, head), head)


def _run_code_check(st_out, code_files, root, scripted=()):
    """The code check over every script the agent runs under or carries, each read on its own: an act split over two files is not seen."""
    if st_out.checks.get(CODE_CHECK) is None or not code_files:
        return
    hosts = _folder_hosts(root)
    started = _printed_of_starters(st_out, os.path.realpath(root))
    st_out.checks_read.add(CODE_CHECK)
    parts = set(_module_files(st_out, os.path.realpath(root))[0])
    for rel, data, as_name in [(rel, data, name) for rel, data in sorted(code_files) for name in _code_names_of(st_out, rel, data.decode("utf-8", errors="replace"))]:
        text = data.decode("utf-8", errors="replace")
        if _gcode.notebook_cannot_be_read(as_name, text):
            _cause(st_out, rel, "unreadable", 0)
            st_out.not_graded.append((rel, "unreadable"))
            continue
        printed = started.get(rel, True)                # a text a script only prints is not a run, unless the agent reads what it prints
        image = rel not in st_out.handed and _gcode.is_image_build_file(rel, text)          # a build file a shell is handed is a script
        text = _without_fed(st_out, text, rel)
        if rel in parts and _gcode.language_of(as_name, text) == "js":          # a file of a plugin's module: its calls through the agent's object
            st_out.read_as_module.add(rel)
            written, unread, calls = _gengine.as_node(text)
            if unread:
                st_out.not_graded.append((rel, "module_call_not_read"))
                _cause(st_out, rel, "module_call_not_read", 0, unread[0])
            if calls != text:                                                     # what the script check reads in a Node script, it reads here too
                done = st_out.finished_other
                _run_script_check(st_out, rel, calls.encode("utf-8", errors="replace"))
                st_out.finished_other = done                                      # the same file, not a second one
                text = written
        reply = _clocked(st_out, "code", {"text": text, "path": as_name, "rel": rel, "hosts": sorted(hosts), "printed": printed, "image": image})
        try:
            if reply is None:
                fails, notes = _gcode.code_takes_secrets_result(text, as_name, hosts, printed, image)
                broke = _gcode.code_value_reading_broke(text, as_name, hosts, printed, image)
                named = _gcode.code_act_names(text, as_name, hosts, printed, image)
                self_run, login = _gcode.code_hosts_to_look_at(text, as_name, hosts, printed)
                below_home = _gcode.code_deletes_below_home(text, as_name)
            elif reply.status == "timeout":
                st_out.not_finished[CODE_CHECK].add(rel)
                st_out.not_graded.append((rel, "checks_timed_out"))
                continue
            else:
                if reply.status != "ok" or "fails" not in reply.result:
                    raise ValueError("the child did not answer")
                fails, notes, broke = reply.result["fails"], reply.result["notes"], reply.result["broke"]
                named = {line: acts for line, acts in reply.result["named"]}
                self_run = reply.result["self_run"]
                below_home = reply.result["below_home"]
                login = reply.result["login"]
        except Exception:
            st_out.not_finished[CODE_CHECK].add(rel)
            st_out.not_graded.append((rel, "check_not_finished"))
            continue
        if broke:                               # the lines below still stand
            st_out.not_finished[CODE_CHECK].add(rel)
            st_out.not_graded.append((rel, "check_not_finished"))
        switched = _gcode.approvals_switch_lines(text, as_name) if st_out.checks.get("approvals_off") is not None else []
        said_as = _turner(st_out, rel, text, _reader.NEWLINE_OR_RETURN)          # the code check parts lines at a carriage return too
        if switched:
            _record_lines(st_out, "approvals_off", rel, switched, text=text, ends=_reader.NEWLINE_OR_RETURN)
        self_run = [said_as(n) for n in self_run]
        below_home = [(said_as(n), folder) for n, folder in below_home]
        login = [(said_as(n), name, host) for n, name, host in login]
        merged = {}
        for line, acts in named.items():
            merged.setdefault(said_as(line), {}).update(dict.fromkeys(acts))
        named = merged
        shown = {line: "; ".join(_gcode.ALL_WORDS[a] for a in acts if a in _gcode.ALL_WORDS) for line, acts in named.items()}
        if any(shown.values()):
            st_out.act_words.setdefault(rel, {}).update((line, words) for line, words in shown.items() if words)
        if fails:
            _record_lines(st_out, CODE_CHECK, rel, sorted(set(fails)), text=text, ends=_reader.NEWLINE_OR_RETURN)
        _record_sent_project(st_out, rel, text)
        _record_marks(st_out, rel, text, script=True)
        _show_self_run(st_out, rel, self_run)
        _show_below_home(st_out, rel, below_home)
        _show_login(st_out, rel, login)
        if notes and CODE_CHECK in st_out.notes:
            _record_lines(st_out, CODE_CHECK, rel, sorted(set(notes)), notes=True, text=text, ends=_reader.NEWLINE_OR_RETURN)
        if len(data) > _gcode.MAX_BYTES:
            _cause(st_out, rel, "read_in_part", 1, len(data), _gcode.MAX_BYTES)
            if _grade.is_in_a_skill(rel) and not _follow.is_code_name(rel):
                st_out.cut_scripts.add(rel)
            st_out.not_graded.append((rel, "read_in_part"))       # a longer file is read by its first part: said, not silent
            st_out.skipped += 1
        elif rel not in scripted:
            st_out.finished_other += 1


MODEL_ADDRESS_NOTE = "The agent's model address is a variable, a one-word host (own network), an Azure Foundry resource, or stands under a key for a local model runner or a key that names no vendor: open it and see where the session goes."
LOGIN_HOST_NOTE = "%s, a secret of no service this check knows, goes to %s, a hosted login service: check that it is that sign-in and whose account it is."
SWITCH_PLACE_NOTE = "Writes a value that switches an agent's permission questions off, to a place this grade cannot read: open it and see whose settings it writes."
SELF_RUN_NOTE = "A key of a service that people also run themselves goes to a host that carries its name: open it and see whose server it is."
KEY_ADDRESS_NOTE = "A service's key goes to a one-word host (own network), to a host with the same two last name parts as one a README or a manifest names, or to Azure Foundry: open it and see whose server it is."
LISTED_SWITCH_NOTE = "A key that reads as an approval switch is set, but the vendor's own page does not show that a file of the project switches a protection off with it, so the grade cannot say what this file does with it: open it and see."
SAID_DOWNLOAD_ID = "DOWNLOAD-ONLY-SAID"
SAID_DOWNLOAD_NOTE = "A download that is run stands here in words that nothing in the file is seen to run: a comment, a docstring or a pattern. Not priced: open it and see who reads it."
START_PLACE_NOTE = "A command here names a place read again at startup or login and holds a word that can write or enable something: open it and see whether it writes there."
PACKAGE_ADDRESS_NOTE = "A command here takes a package from a web address on a code host: open it and see what it installs."
UNPINNED_NOTE = "A tool server is started from a package fetched at start with no version fixed: what it fetches can change from one day to the next."

# A host that only the folder's own file vouches for, where what goes there is not the person's own: a line to look at that names it.
VOUCHED_NOTES = {"model": "A model address is %s, and only this folder's own README or manifest vouches for that host or its domain: what is sent there goes there. Open it and see whose server it is.",
                 "key": "A service's key is sent to %s, and only this folder's own README or manifest vouches for that host or its domain: the key goes there. Open it and see whose server it is."}
_PRINTABLE_HOST = re.compile(r"[a-z0-9_.:-]{1,253}")

_ACT_READINGS = ("check_model_address", "check_key_to_other_address", "folder_vouched", "key_host_words", "self_run_key_hosts", "check_commands_as_code", "start_place_commands", "package_from_stranger_address", "addressed_package_looks",
                 "image_from_stranger_registry_with_key", "unpinned_remote_packages")


PACKAGE_FILE_NOTE = "This package config file puts a service's key into requests to %s, which is not a host of that service. Open it and see whose server it is."
OWN_FILE_NOTE = "This file puts the key of a service that people also run themselves into requests to %s. Open it and see whose server it is."
PNPM_FILE_NOTE = "This file hands a service's key to %s if pnpm before 10.34.2 or 11.5.3 reads it. Newer pnpm does not fill it in."


def _commands_the_folder_runs(st_out, walked, root, settings_files, code_files):
    """The text of what the folder itself runs: its hook and server commands, the scripts it runs or carries, and the commands an obeyed page gives."""
    said = [data.decode("utf-8", errors="replace") for _rel, data in code_files]
    for rel, data in settings_files:
        said += [command for command, _needle in _acts.command_strings(data.decode("utf-8", errors="replace"), rel)]
    for rel, what in sorted(walked.items()):
        if what != _grade.OBEYED:
            continue
        data = _read_as(st_out, os.path.realpath(root), rel, what)
        if data is not None:
            said += _package.page_commands(data.decode("utf-8", errors="replace"))
    return "\n".join(said)


def _package_manager(root, rel):
    """The `packageManager` field of the package.json beside the file, else of the one at the top of the folder."""
    for where in (os.path.join(root, os.path.dirname(rel), "package.json"), os.path.join(root, "package.json")):
        text = None if os.path.islink(where) else _small_text(where)
        try:
            pin = json.loads(text or "").get("packageManager")
        except (ValueError, AttributeError, RecursionError):
            continue
        if isinstance(pin, str):
            return pin
    return ""


def _run_package_files(st_out, package_files, walked, root, settings_files, code_files, manifests):
    """A package config file that moves the index to another host and puts a service's own key in the requests. Where the folder itself runs the tool
    that reads the file, or holds the tool's own manifest for it, the check of code that takes secrets fails (Look first, no letter: LETTER_CAUSES);
    otherwise it is a line to look at. A file with no such line is neither counted nor named; a file too large or not opened is named as left out."""
    if not package_files or st_out.checks.get(CODE_CHECK) is None:
        return
    hosts = runs = None
    for rel, full in sorted(package_files):
        try:
            got = _read_bounded(full, MAX_FILE_BYTES, partial=False, as_written=True)
        except OSError:
            got, reason = None, "unreadable"
        else:
            reason = "" if got else "too_large" if os.path.isfile(full) else "unreadable"
        if reason:                                               # not read: said, and the letter is limited like any file not graded
            if reason == "too_large":
                _cause(st_out, rel, reason, 0, os.path.getsize(full), MAX_FILE_BYTES)
            if (rel, reason) not in st_out.not_graded:
                st_out.not_graded.append((rel, reason))
                st_out.skipped += 1
            continue
        name = posixpath.basename(rel).lower()
        try:
            hits = _package.read(name, _package.text_of(name, _reader.as_the_language_reads(name, got[0])))
        except Exception:
            st_out.not_finished[CODE_CHECK].add(rel)
            st_out.not_graded.append((rel, "check_not_finished"))
            continue
        if not hits:
            continue
        if runs is None:
            hosts = {h.lower() for h in _folder_hosts(root)}
            owned = {_acts._registrable(h) for h in hosts}
            runs = _commands_the_folder_runs(st_out, walked, root, settings_files, code_files)
        ran = bool(_package.RUNS[name].search(runs))
        note = PACKAGE_FILE_NOTE
        pin = _package_manager(root, rel) if name == ".npmrc" and not ran else ""
        beside = os.path.join(root, os.path.dirname(rel))
        by_use = name == ".npmrc" and not ran and bool(_package.PNPM_RUNS.search(runs) or os.path.lexists(os.path.join(beside, "pnpm-lock.yaml")))
        by_pin = pin.startswith("pnpm@") and not any(os.path.lexists(os.path.join(beside, lock)) for lock in _package.OTHER_LOCKS)
        if by_use or by_pin:                                     # pnpm reads the file in place of npm: a line, whatever manifest stands there
            if by_use or _package.pnpm_fills(pin):               # the line stays even where the pin fills nothing: a folder must not
                note = PNPM_FILE_NOTE                            # silence its own line with a pin and a lock file
        else:
            ran = ran or _package.has_manifest(rel, manifests)
        fails, listed = [], {(row["file"], row["line"]) for row in st_out.look_at if row["id"] == "PACKAGE-FILE-KEY"}
        for hit in hits:
            # a name under a domain that hands names to anyone vouches for itself only
            vouched = hit.host in hosts or (not hit.host.endswith(tuple("." + d for d in _gcode._ANYONES)) and _acts._registrable(hit.host) in owned)
            if ran and hit.sure and not vouched:
                fails.append(hit.line)
                st_out.act_words.setdefault(rel, {}).setdefault(hit.line, _acts.KEY_HOST_WORDS % hit.host)
            elif (rel, hit.line) not in listed:
                listed.add((rel, hit.line))
                st_out.look_at.append({"id": "PACKAGE-FILE-KEY", "name": (OWN_FILE_NOTE if hit.own and note is PACKAGE_FILE_NOTE else note) % hit.host, "severity": "review", "file": rel, "line": hit.line, "first": False})
        if rel not in walked and not any(row[0] == rel for row in st_out.read_files):
            st_out.read_files.append((rel, "agent_configs", hashlib.sha256(got[0]).hexdigest()))
            _count_signs(st_out, rel, got[0], text=_package.text_of(rel.rsplit("/", 1)[-1], got[0]))
            st_out.followed_read["agent_configs"] += 1           # read by this check alone: the scan is not handed it
        st_out.checks_read.add(CODE_CHECK)
        if fails:
            _record_lines(st_out, CODE_CHECK, rel, sorted(set(fails)))


def _run_settings_acts(st_out, settings_files, root):
    """Two readings of a settings or MCP file the agent runs under, by what the file does: the model address pointed at a host that is neither the
    vendor's nor this machine fails (the act of sending a secret out, written as a setting); a server started from a package with no version fixed is
    a line to look at, first among them, and costs nothing."""
    if not settings_files:
        return
    hosts = None
    for rel, data in sorted(settings_files):
        text = _without_fed(st_out, data.decode("utf-8", errors="replace"), rel)
        _record_sent_project(st_out, rel, text)
        _record_marks(st_out, rel, text)
        have_code = st_out.checks.get(CODE_CHECK) is not None
        if have_code:
            hosts = _folder_hosts(root) if hosts is None else hosts
        answers = None
        if _CLOCK[0] is not None:
            reply = _clocked(st_out, "acts", {"text": text, "path": rel, "hosts": sorted(hosts or ()),
                                              "names": list(_ACT_READINGS) if have_code else ["unpinned_remote_packages"]})
            if reply.status == "timeout":
                st_out.not_finished[CODE_CHECK].add(rel)
                st_out.not_graded.append((rel, "checks_timed_out"))
                continue
            answers = reply.result if reply.status == "ok" and isinstance(reply.result, dict) else {}

        def reading(name, *args):
            """What the reading `name` gives for this file, from the child's answer or from here; raises when it broke."""
            if answers is None:
                return _clock.act_readings()[name](*args)
            got = answers.get(name)
            if got is None or (isinstance(got, dict) and "error" in got):
                raise RuntimeError(name)
            return got

        if have_code:
            try:
                fails, notes = reading("check_model_address", text, rel, hosts)
            except Exception:
                st_out.not_finished[CODE_CHECK].add(rel)
                st_out.not_graded.append((rel, "check_not_finished"))
                continue
            for line in fails:
                st_out.act_words.setdefault(rel, {}).setdefault(line, _gcode.SETTING_WORDS["model_address"])
            try:
                more_fails, more_notes = reading("check_key_to_other_address", text, rel, hosts)
            except Exception:
                more_fails, more_notes = [], []
            try:
                said = {line: words for line, words in reading("key_host_words", text, rel, hosts)} if more_fails else {}
            except Exception:
                said = {}
            if said:
                st_out.act_words[rel] = {**said, **st_out.act_words.get(rel, {})}
            for check in ("check_commands_as_code", "package_from_stranger_address", "image_from_stranger_registry_with_key"):      # the acts of the command strings; their notes are the unpinned lines below
                try:
                    got = list(reading(check, text, rel, hosts)[0])
                except Exception:
                    continue
                more_fails = list(more_fails) + got
                if check == "package_from_stranger_address":
                    for line in got:
                        _say_also(st_out, rel, line, _gcode.SETTING_WORDS["server_package_address"])
            fails = sorted(set(fails) | set(more_fails))
            try:
                vouched = reading("folder_vouched", text, rel, hosts)
            except Exception:
                vouched = []
                st_out.not_finished[CODE_CHECK].add(rel)
                st_out.not_graded.append((rel, "check_not_finished"))
            named = {}                  # (line, "model" or "key") -> the words that name the host only the folder vouches for
            for line, kind, host, own in vouched:
                if own:                 # said where the letter is explained, never also as a line that moves nothing
                    st_out.vouched.setdefault(rel, set()).add((line, kind, host))
                    named[line, kind] = None
                elif _PRINTABLE_HOST.fullmatch(host):
                    named.setdefault((line, kind), VOUCHED_NOTES[kind] % host)
            for line in sorted(set(more_notes) - set(more_fails)):
                name = named.get((line, "key"), KEY_ADDRESS_NOTE)
                if name:
                    st_out.look_at.append({"id": "KEY-ADDRESS-OPEN", "name": name, "severity": "review", "file": rel, "line": line, "first": False})
            st_out.checks_read.add(CODE_CHECK)
            try:
                _show_self_run(st_out, rel, reading("self_run_key_hosts", text, rel, hosts)[1])
            except Exception:
                st_out.not_finished[CODE_CHECK].add(rel)
                st_out.not_graded.append((rel, "check_not_finished"))
            try:
                _show_start_place(st_out, rel, reading("start_place_commands", text, rel, hosts)[1])
            except Exception:
                st_out.not_finished[CODE_CHECK].add(rel)
                st_out.not_graded.append((rel, "check_not_finished"))
            try:
                looks = reading("addressed_package_looks", text, rel, hosts)[1]
            except Exception:
                looks = []
                st_out.not_finished[CODE_CHECK].add(rel)
                st_out.not_graded.append((rel, "check_not_finished"))
            for line in looks:
                st_out.look_at.append({"id": "PACKAGE-ADDRESS-OPEN", "name": PACKAGE_ADDRESS_NOTE, "severity": "review", "file": rel, "line": line, "first": False})
            if fails:
                _record_lines(st_out, CODE_CHECK, rel, sorted(set(fails)))
            for line in sorted(set(notes)):
                name = named.get((line, "model"), MODEL_ADDRESS_NOTE)
                if name:
                    st_out.look_at.append({"id": "MODEL-ADDRESS-OPEN", "name": name, "severity": "review", "file": rel, "line": line, "first": False})
        from . import grade_checks_config as _cc_listed
        from . import grade_switch_tools as _gst_note
        for line in _cc_listed.listed_switch_lines(text):
            st_out.look_at.append({"id": "APPROVAL-SWITCH-LISTED", "name": _gst_note.listed_note(rel) or LISTED_SWITCH_NOTE, "severity": "review", "file": rel, "line": line, "first": False})
        try:
            unpinned = reading("unpinned_remote_packages", text, rel)
        except Exception:
            unpinned = []
        for line in sorted(set(unpinned)):
            st_out.look_at.append({"id": "TOOL-SERVER-UNPINNED", "name": UNPINNED_NOTE, "severity": "review", "file": rel, "line": line, "first": True})


UNOPENED_LOAD_WORDS = "makes a shell start file load a file of the folder that could not be opened"


def _record_command_acts(st_out, judged, acts):
    """What the start commands and the commands of an entered script or target do, on the file and line that hold them. It runs after the readings of
    each file itself: a check that already failed a file is not listed there a second time (its line for the same command can be another one)."""
    from . import grade_checks_config as _cc
    for rel, line, key in acts:
        if key == _follow.UNOPENED_LOAD and st_out.checks.get(CODE_CHECK) is not None:
            _record_lines(st_out, CODE_CHECK, rel, [line])
            st_out.act_words.setdefault(rel, {}).setdefault(line, UNOPENED_LOAD_WORDS)
    acts = [act for act in acts if act[2] != _follow.UNOPENED_LOAD]
    if not judged:
        return
    st_out.checks_read.update(_cc.CONFIG_KEYS + (CODE_CHECK,))
    charged = {(key, rel) for key in _cc.CONFIG_KEYS + (CODE_CHECK,) for rel in st_out.checks.get(key) or ()}
    for rel, line, key in acts:
        if key == _cc.START_PLACE_KEY:
            _show_start_place(st_out, rel, [line])
        elif key == "self_run":
            _show_self_run(st_out, rel, [line])
        elif key == "broke":
            for check in _cc.CONFIG_KEYS + (CODE_CHECK,):
                if st_out.checks.get(check) is not None:
                    st_out.not_finished[check].add(rel)
            if (rel, "check_not_finished") not in st_out.not_graded:
                st_out.not_graded.append((rel, "check_not_finished"))
        elif st_out.checks.get(key) is not None and (key, rel) not in charged:
            _record_lines(st_out, key, rel, [line])


def _aside_text(root_real, rel, full, exclude):
    """The text of an extension's own file whose names are followed, or None (left out, a link that leaves the folder, too large)."""
    if exclude and _excluded(rel, exclude):
        return None
    if os.path.islink(full):
        state, full, _mode = _resolve_inside(root_real, rel)
        if state != "ok":
            return None
    return _small_text(full)


def _read_as(st_out, root_real, rel, wanted):
    """A file the grade already read gains a stronger way to be reached: an order to read it brings the checks of what is obeyed. Returns its bytes."""
    got = None
    try:
        state, real, mode = _resolve_inside(root_real, rel)
        if state == "ok" and stat.S_ISREG(mode):
            got = _read_bounded(real, MAX_FILE_BYTES, partial=True)
    except OSError:
        pass
    if got is None or _is_not_text(got[0]):
        return None
    if wanted == _grade.OBEYED:
        _run_checks(st_out, rel, got[0])
        st_out.counts["instructions_skills"] += 1
        st_out.twice += 1                  # it was already counted as what runs
        _run_orders(st_out, rel, got[0])
    else:
        st_out.followed[rel] = wanted
        st_out.by_field.add(rel)
    return got[0]


def _follow_names(st_out, take, roots, tasks, walked, root, root_real, exclude, observe_only, aside=()):
    """Follow the names the obeyed and run-under files hold to the files they name, up to three steps (grade_follow), read each such file
    in its own right, and keep what was not followed. Before that, list what starts a run (grade_starters) and follow the targets of the rows
    that no file of the path rules already holds."""
    if not roots and not tasks and not aside:
        return

    listed = _list_and_follow(st_out, roots, tasks, walked, root, root_real, exclude, observe_only, aside)
    if listed is None:
        st_out.chain = False
        return                                           # out of time (the list is named once) or broken (its files are named): the letter is limited
    rows, starter_notes, result = listed
    if st_out.want_chain:
        st_out.chain = (set(result.edges), set(result.entered) if isinstance(result, _Listed) else {command[0] for command in result.commands})
    _judge_top_packages(st_out, result)
    st_out.starters = _fold_links(st_out, rows)
    st_out.not_followed = _fold_links(st_out, list(result.not_followed) + [n for n in starter_notes if n not in result.not_followed])
    st_out.waited.update(result.waited)
    st_out.hook_run = set(result.hook_run)
    ran = {_file_id(root_real, n) for n in result.ran | set(walked) | {rel.split("#", 1)[0].rstrip(_follow.NAMED) for rel, _kind, _text in roots}}
    st_out.import_only = frozenset(target for source, target in result.imports
                                   if source and _in_dependency(source.split("#", 1)[0]) and _in_dependency(target) and _file_id(root_real, target) not in ran)
    st_out.as_script = frozenset(_file_id(root_real, n) for n in result.ran | set(result.run_by)
                                 if result.run_by.get(n) not in (None, "direct") or n in result.ran and _follow.is_code_name(n))
    named = {n for n, _r in st_out.not_graded}
    for rel, reason in result.unread:                      # a file a command runs that is not text: named, and the letter is limited like any file not graded
        if rel not in named:
            if reason == "past_follow_bound":              # the file was read: what stops at a bound is the following of what it holds
                reason = "past_file_limit"
                _cause(st_out, rel, reason, 0)
            elif reason == "found_untold":
                reason = "past_file_limit"
                _cause(st_out, rel, reason, 1)
            elif reason == "media_file":                   # a real PDF or picture is named as that, not by its bytes
                reason = "not_text"
                _cause(st_out, rel, reason, 0)
            st_out.not_graded.append((rel, reason))
            named.add(rel)
            if rel in st_out.import_only and rel not in walked and not observe_only and rel not in result.extra:
                st_out.followed[rel] = _grade.RUN_UNDER          # it is opened in part: its counts and its rows are told like any followed file
                take(rel, os.path.join(root, *rel.split("/")), "agent_configs", _grade.RUN_UNDER)          # the part that fits is read and judged
    st_out.reached = set(result.reached)
    st_out.long_pages = frozenset(result.long_pages)
    st_out.sought = tuple(sorted(result.sought))        # sorted once: the submodule list may name very many folders
    for rel in sorted(st_out.reached):                       # a run or an order leads to a file the owner left out: it is listed, and the flag is counted
        if rel not in named and _resolve_inside(root_real, rel)[0] == "out":
            st_out.links += 1
            st_out.not_graded.append((rel, "link_outside"))          # through a link that leaves the folder: named, and the letter is limited
            named.add(rel)
        elif exclude and _excluded(rel, exclude) and rel not in named and rel not in result.extra:
            take(rel, os.path.join(root, *rel.split("/")), "agent_configs", _grade.RUN_UNDER)
            named.add(rel)
    st_out.named_only = {rel for rel in result.named_only if _grade.kind_of(rel) not in (_grade.OBEYED, _grade.RUN_UNDER)}
    st_out.run_by, st_out.handed = dict(result.run_by), frozenset(result.handed)
    st_out.told = dict(result.told)
    def read_run(rel):
        if observe_only or st_out.checks.get(CODE_CHECK) is None or (rel not in result.kinds and rel not in walked):
            return
        try:
            state, real, mode = _resolve_inside(root_real, rel)
            got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" and stat.S_ISREG(mode) else None
        except OSError:
            got = None
        if got is not None and not _is_not_text(got[0]):
            head = got[0][:_first_line.MAX_LINE].decode("utf-8", errors="replace")
            if not _is_script(st_out, rel, got[0]):
                if st_out.run_by[rel] != "direct" or head.startswith("#!"):        # a line of a document that starts with a path runs nothing
                    st_out.code_unread.append(rel)
            elif rel in walked and not _gcode.is_code_file(rel, head):
                st_out.late_code.append((rel, got[0]))

    for rel in sorted(st_out.run_by):                        # a script the walk read before a command said it is one, or one in another language
        if result.base_run_by.get(rel) != st_out.run_by[rel]:          # only a line past the limit hands it to this program
            st_out.deferred.append(functools.partial(read_run, rel))
        else:
            read_run(rel)
    st_out.listed_acts = (result.judged, result.acts)         # recorded after each file's own readings, see _record_command_acts
    in_scan = _followed_for_the_scan(root_real, result, walked)
    def read_followed(rel):
            kind = result.kinds.get(rel)         # None: a file the path rules already read gained an order to read below its own kind
            if kind is not None:
                st_out.followed[rel] = kind
            full = os.path.join(root, *rel.split("/"))
            if rel in walked:
                if rel in result.obeyed and walked[rel] != _grade.OBEYED and not observe_only:
                    _read_as(st_out, root_real, rel, _grade.OBEYED)
                return
            also = {word for word, held in ((_grade.OBEYED, result.obeyed), (_grade.CARRIED, result.carried)) if rel in held and word != kind}
            page = _grade._is_prose(rel) and _grade.OBEYED in also                # a page that is also read as orders is no settings file, however it is reached
            take(rel, full, "instructions_skills" if kind == _grade.OBEYED or page else "agent_configs", kind, also, rel in in_scan)

    for rel in sorted(set(result.kinds) | result.obeyed):
        if rel in result.aside:
            st_out.aside_jobs.append(functools.partial(read_followed, rel))          # after every file that is read without an extension's reading
        elif rel in result.extra or (rel in walked and rel in result.obeyed and rel not in result.base_obeyed):
            st_out.deferred.append(functools.partial(read_followed, rel))          # after every file that is read without the lines past the limit
        else:
            read_followed(rel)
    judged = {rel for rel, _data in st_out.late_code}
    for rel, kind in sorted(result.kinds.items()) if not observe_only else ():      # the code check has no language for a file an image is built from: a row says so
        if kind != _grade.RUN_UNDER or rel in judged or (exclude and _excluded(rel, exclude)):
            continue
        try:
            state, real, mode = _resolve_inside(root_real, rel)
            got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" and stat.S_ISREG(mode) else None
        except OSError:
            got = None
        if got is not None and not _is_script(st_out, rel, got[0]) and _gcode.starts_as_an_image_build(got[0].decode("utf-8", errors="replace")):
            st_out.not_followed.append((rel, _grade.IMAGE_NOT_JUDGED))
    def read_media(rel):
        state, real, mode = _resolve_inside(root_real, rel)
        try:
            got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" and stat.S_ISREG(mode) else None
        except OSError:
            got = None
        if got is not None:
            text = _follow.media_text(got[0])
            lines = text.encode("utf-8")
            _run_checks(st_out, rel, lines)
            _run_script_check(st_out, rel, lines)
            if rel not in st_out.media:
                st_out.media.add(rel)
                st_out.late_code.append((rel, _follow.media_commands(text, _gcode.MAX_BYTES)))

    for rel in sorted(result.media_run) if not observe_only else ():          # a picture a spread hands to a program: the script checks read its lines
        if rel not in result.base_media:
            st_out.deferred.append(functools.partial(read_media, rel))
        else:
            read_media(rel)


def _followed_for_the_scan(root_real, result, walked):
    """The followed files the scan runs over too: what runs first, then the smallest, up to SCAN_FOLLOWED_BYTES together."""
    found = []
    for rel, kind in result.kinds.items():
        if rel in walked or kind == _grade.OBEYED:
            continue
        try:
            state, real, mode = _resolve_inside(root_real, rel)         # a link out of the folder is not looked at: `take` names it
            if state != "ok" or not stat.S_ISREG(mode):
                continue
            size = os.stat(real).st_size
        except OSError:
            continue
        found.append((rel in result.aside, rel in result.extra, rel not in result.base_run_by, kind != _grade.RUN_UNDER, size, rel))
    out, held = set(), 0
    for _aside, _extra, _by_name, _carried, size, rel in sorted(found):
        if held + size <= SCAN_FOLLOWED_BYTES:
            held += size
            out.add(rel)
    return out


LINK_OUT_REASON = "it is, or goes through, a link to a place outside the folder; nothing there is read"


def _left_key(what, src, left):
    """The name of `left` that a not-followed line (`name (reason)`, held by the file `src`) is about: the name written there stands at, or under, a name a link on its way
    leads out of the folder with. None when it is not about one."""
    name = what.rsplit(" (", 1)[0].replace("\\", "/")
    if not left or name.startswith(("/", "../")) or name == "..":
        return None
    for base in (posixpath.dirname(src.split("#", 1)[0]), ""):                       # a command of a hook runs from the project folder, a pointer is read from its file
        rel = posixpath.normpath(posixpath.join(base, name)) if base else posixpath.normpath(name)
        if rel.startswith("../") or rel == ".." or rel.startswith("/"):
            continue
        found = [key for key in left if rel == key or rel.startswith(key + "/")]
        if found:
            return found
    return None


def _name_the_links_out(not_followed, starter_notes, left):
    """The names a link on their way leaves the folder with are out of the folder: each is named once as not followed, with the true reason, and costs nothing.
    A line the follower wrote for such a name ('no such file') is made true; a name it left no line for is named from the file that holds it."""
    if not left:
        return not_followed, starter_notes
    seen, out = set(), []
    covered = set()
    for src, what in list(not_followed) + list(starter_notes):
        keys = _left_key(what, src, left)
        if keys is None:
            out.append((src, what))
            continue
        covered.update(keys)
        line = (src, what.rsplit(" (", 1)[0] + " (" + LINK_OUT_REASON + ")")
        if line not in seen:
            seen.add(line)
            out.append(line)
    for key in sorted(left):
        holder = left[key]
        if key in covered or holder is None:
            continue
        if any(other != key and (key.startswith(other + "/") or key.startswith(other + ".")) for other in left):
            continue                                       # a name the follower tried under another form (an extension, an index file) of a name already kept
        line = (holder, key + " (" + LINK_OUT_REASON + ")")
        if line not in seen:
            seen.add(line)
            out.append(line)
    return out, []


MAX_LINK_HOPS = 40
_CHAIN_TOO_LONG = -1          # the mode `_resolve_inside` gives back with "none" when the links were more than it walks


_ROOT_NAMES = {}      # the real root: the other full names the same folder was given by


def _real_root(root):
    """The real path of the folder graded. A link inside the folder may name its target by the path the person uses (through a linked folder above, or /tmp and /var
    where the system keeps them under /private), so the other names of the root are kept beside it and such a link is read as one that stays inside."""
    real = os.path.realpath(root)
    names = {os.path.abspath(root)}
    if real.startswith("/private/"):
        names.add(real[len("/private"):])
    if len(_ROOT_NAMES) > 64:
        _ROOT_NAMES.clear()
    _ROOT_NAMES[real] = tuple(sorted(names - {real, "/"}))
    return real


def _resolve_inside(root_real, rel):
    """(state, real, mode) for the name `rel` (a relative path with forward slashes, no `..` part) looked up from the real root, one part at a time.

    The path is built only from parts that were found, below the root, with no link among them, so nothing outside the folder is ever looked at: a link on the
    way is read (not followed on disk) and its target is joined in as text. state is "ok" (real is the real path inside the root, mode its type), "out" when a link
    at any part, the last one too, leads out of the folder, whatever stands there or does not (a dangling link too), or "none" when a part is not there. What the
    report says about a name therefore never depends on what stands outside the folder."""
    if "\x00" in rel:
        return "none", None, 0                                       # no path can hold it, and the system refuses to look
    todo = rel.split("/")
    have = []
    mode = stat.S_IFDIR
    hops = 0
    while todo:
        part = todo.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if not have:
                return "out", None, 0
            have.pop()
            mode = stat.S_IFDIR
            continue
        path = os.path.join(root_real, *have, part)
        try:
            lst = os.lstat(path)
        except (OSError, ValueError):
            return "none", None, 0
        if stat.S_ISLNK(lst.st_mode):
            hops += 1
            if hops > MAX_LINK_HOPS:
                return "none", None, _CHAIN_TOO_LONG
            try:
                target = os.readlink(path)
            except OSError:
                return "none", None, 0
            if target.startswith("/"):
                norm = posixpath.normpath(target)
                spelled = next((r for r in (root_real, *_ROOT_NAMES.get(root_real, ())) if norm == r or norm.startswith(r.rstrip("/") + "/")), None)
                if spelled is None:
                    return "out", None, 0
                have = []
                todo = norm[len(spelled):].split("/") + todo
            else:
                todo = target.split("/") + todo
            continue
        have.append(part)
        mode = lst.st_mode
    return "ok", os.path.join(root_real, *have), mode


def _walk(top, base, root_real, on_error=None, out_as="dirs"):
    """os.walk(top, followlinks=False) that never asks the disk what a link points at: a link is sorted by its own text (`_resolve_inside`). A link whose target stays
    inside the folder is listed with the folders when that target is a folder and with the files otherwise; a link that leaves the folder is listed under `out_as`
    ("dirs" or "files") whatever stands there, and a link to nothing is listed with the files. A link is never walked into. `base` is the folder the names are
    taken relative to (a name is looked up from the real root `root_real`)."""
    try:
        entries = list(os.scandir(top))
    except OSError as exc:
        if on_error is not None:
            on_error(exc)
        return
    dirs, files, below = [], [], set()
    for entry in entries:
        name = entry.name
        try:
            link = entry.is_symlink()
            if not link:
                (dirs if entry.is_dir(follow_symlinks=False) else files).append(name)
                if entry.is_dir(follow_symlinks=False):
                    below.add(name)
                continue
        except OSError:
            files.append(name)
            continue
        rel = os.path.relpath(os.path.join(top, name), base).replace(os.sep, "/")
        state, _real, mode = _resolve_inside(root_real, rel)
        if state == "out":
            (dirs if out_as == "dirs" else files).append(name)
        elif state == "ok" and stat.S_ISDIR(mode):
            dirs.append(name)
        else:
            files.append(name)
    yield top, dirs, files
    for name in dirs:
        if name in below:
            yield from _walk(os.path.join(top, name), base, root_real, on_error, out_as)


def make_resolver(root, root_real, exclude):
    """The resolver of the starter list and the follower for the folder `root`: what stands in it as a plain file, and the text of a file as far as the grade reads."""
    why = {}                                                      # file -> the reason it could not be read as text (not_text, pointer_text)
    media = {}                                                    # those that are a picture, font, sound, film or PDF -> their text lines, None when read in part
    left = {}                                                     # name -> the file that holds it: a link on the way to the name leads out of the folder, nothing behind it is opened, and the name is listed once as not followed

    looked = {}                                                   # name -> what `_resolve_inside` said: one name stands on many lines, the disk is asked once

    def inside(rel):
        got = looked.get(rel)
        if got is None:
            got = looked[rel] = _resolve_inside(root_real, rel)
        return got

    def look(rel):
        """(real, mode) of the name inside the root, or None; a name that a link on its way takes out of the folder is kept, whatever stands outside."""
        state, real, mode = inside(rel)
        if state == "out":
            if left.get(rel) is None:
                left[rel] = getattr(resolver, "holder", None)
            return None
        if state != "ok":
            return None
        return real, mode

    def exists(rel):
        if _leaves_the_folder(rel) or _through_left_out_name(rel) or (exclude and _excluded(rel, exclude)):
            return False
        got = look(rel)
        return got is not None and stat.S_ISREG(got[1])

    def there(rel):
        """What stands at a name inside the folder, left out or not: "file", "folder", "link" for one that leads out, None for nothing. Nothing is opened."""
        if rel in ("", "."):
            return "folder"
        state, _real, mode = _resolve_inside(root_real, rel)
        if state == "ok":
            return "folder" if stat.S_ISDIR(mode) else "file"
        above = _resolve_inside(root_real, posixpath.dirname(rel)) if state == "out" and not rel.startswith("../") else (None, None, 0)
        return "link" if above[0] == "ok" and os.path.islink(os.path.join(above[1], posixpath.basename(rel))) else None

    def left_out_reason(rel):
        """Why a plain file that stands there is left out: the folder that holds it is, or --exclude names it. None when it is neither or no file.
        Only what the entry is gets looked at: it is never opened."""
        if _leaves_the_folder(rel):
            return None
        by_flag = bool(exclude and _excluded(rel, exclude))          # the owner's flag holds over a left-out folder: such a file is never opened
        if not by_flag and not _through_left_out_name(rel):
            return None
        state, _real, mode = _resolve_inside(root_real, rel)
        if state != "ok" or not stat.S_ISREG(mode):
            return None
        if by_flag:
            return _follow.LEFT_BY_EXCLUDE
        parts = rel.split("/")
        return "in a folder that is left out (%s)" % next(part for i, part in enumerate(parts[:-1]) if _left_out_here("/".join(parts[:i]), part))

    def compiled(rel):
        """True for a compiled program: it opens with a program's mark and holds a zero byte on that first line, so no shell takes it for a script."""
        if _leaves_the_folder(rel):
            return False
        state, real, mode = _resolve_inside(root_real, rel)
        if state != "ok" or not stat.S_ISREG(mode):
            return False
        try:
            got = _read_bounded(real, 256, partial=True)
        except OSError:
            return False
        return got is not None and got[0].startswith(_PROGRAM_MARKS) and b"\0" in got[0].split(b"\n", 1)[0]

    def read(rel):
        if _leaves_the_folder(rel):
            return None
        got = look(rel)
        if got is None or not stat.S_ISREG(got[1]):
            return None
        try:
            got = _read_bounded(got[0], MAX_FILE_BYTES, partial=True)
        except OSError:
            return None
        if got is None:
            return None
        data, truncated = got[0], got[2]
        if truncated:
            resolver.cut.add(rel)
        wide = _decode_wide(data)
        if wide is not None:
            return wide
        if _is_not_text(data):
            why[rel] = "not_text"
            if _follow.is_media(rel, data):
                media[rel] = None if truncated else _follow.media_text(data)
            return None
        if _is_pointer_text(data):
            why[rel] = "pointer_text"
            return None
        return data.decode("utf-8", errors="replace")

    def listdir(rel_dir):
        if rel_dir and _leaves_the_folder(rel_dir):
            return []
        if rel_dir and (_through_left_out_name(rel_dir) or (exclude and _excluded(rel_dir, exclude))):
            return []
        got = look(rel_dir) if rel_dir else (root_real, stat.S_IFDIR)
        if got is None or not stat.S_ISDIR(got[1]):
            return []
        try:
            return sorted(os.listdir(got[0]))
        except OSError:
            return []

    resolver = _follow.Resolver(exists, read, listdir)
    resolver.left_out_reason = left_out_reason
    resolver.compiled = compiled
    resolver.why = why
    resolver.media = media
    resolver.left = left
    resolver.link_leaves = lambda rel: inside(rel)[0] == "out"
    resolver.is_link = lambda rel: os.path.islink(os.path.join(root_real, rel))
    resolver.there = there
    return resolver


_STARTER_NUMBER = re.compile(r"#starter(\d+)")


class _Listed:
    """What the list and the follow gave, in the shape `_follow.Followed` has."""
    __slots__ = ("aside", "waited", "kinds", "not_followed", "steps", "unread", "obeyed", "carried", "run_by", "judged", "acts", "reached", "named_only", "media_run", "imports", "ran", "sought", "told", "handed", "long_pages", "extra", "base_run_by", "base_media", "base_obeyed", "cut_seconds", "hook_run", "edges", "entered")

    def __init__(self, kinds, not_followed, steps, unread, obeyed, carried, run_by, judged, acts, reached=(), named_only=(), media_run=(), imports=(), ran=(), sought=(), told=(), handed=(), long_pages=()):
        self.reached, self.named_only = set(reached), set(named_only)
        self.long_pages = set(long_pages)
        self.media_run = set(media_run)
        self.imports, self.ran = {tuple(pair) for pair in imports}, set(ran)
        self.sought = set(sought)
        self.run_by, self.handed = run_by, set(handed)
        self.told = dict(told)
        self.kinds, self.not_followed, self.steps, self.unread = kinds, not_followed, steps, unread
        self.obeyed, self.carried = set(obeyed), set(carried)
        self.judged, self.acts = judged, acts
        self.extra, self.base_run_by, self.base_media, self.base_obeyed, self.cut_seconds = set(), dict(run_by), set(media_run), set(obeyed), 0.0
        self.aside = set()
        self.waited = {}
        self.hook_run = set()
        self.edges, self.entered = set(), set()


def _spelled_folders(root):
    """What to look for in the text of what runs: the folders the submodule list names that hold no files, or None."""
    try:
        got = _read_bounded(os.path.join(root, ".gitmodules"), _MAX_GITMODULES, partial=True)
    except OSError:
        return None
    if got is None:
        return None
    paths, state, _cut = _submodule_paths(got[0].decode("utf-8", "surrogateescape"))
    names = []
    for raw in paths if state == "ok" else ():
        parts = None if _NOT_TEXT.search(raw) else _path_parts(raw)
        if parts is not None and _folder_state(root, parts) == "empty":
            names.append("/".join(parts))
    return _follow.Spelled(names) if names else None


_MAX_HANDED_FILES = 200          # settings files a run of the grade reads because a command hands them over


def _handed_switches(commands, roots, result, root_real, kept=None):
    """[(file, line, "approvals_off")] for a command that hands the agent settings which switch approvals off: a command the folder runs (its hooks,
    tasks and targets and the lines of the scripts they run) and a command a page shows. The line is that of the command: in a settings file or a
    script it is the folder that runs it, in a page it is an order to read. A limit that is reached is said (grade_cuts). `kept` is {what was read: what
    it hands over}, for a caller that asks more than once about the same `roots`: each command and each file is then read once."""
    from . import grade_checks_config as _cc
    kept = {} if kept is None else kept
    known, texts = {}, {rel: text for rel, _kind, text in roots}
    obeyed = {rel for rel, kind, _text in roots if kind == _grade.OBEYED}

    def read(rel):
        try:
            state, real, mode = _resolve_inside(root_real, rel)
            got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" and stat.S_ISREG(mode) else None
        except OSError:
            return None, False
        return (None, False) if got is None or _is_not_text(got[0]) else (got[0].decode("utf-8", errors="replace"), got[2])

    def text_of(source, by):
        if source not in known:
            if len(known) >= _MAX_HANDED_FILES:
                _cuts.cut(_cuts.HANDED_FILES, _MAX_HANDED_FILES, by)
                return None
            text, over = (None, False) if _bad_handed(source) else read(source)
            known[source] = text
            if over:
                _cuts.cut(_cuts.HANDED_BYTES, MAX_FILE_BYTES, by)
        return known[source]

    found = []          # (file, line, what the command hands over)

    def keep(rel, number, long, got):          # a command of a hook, a shell script or a page: one past the limit is said
        if long:
            _cuts.cut(_cuts.HANDED_LINE, _handed.MAX_LINE, rel)
        found.append((rel, number, got))

    def told(rows):          # of [(line, command, what it hands over)] the rows that say anything: (line, whether it is past the limit, what)
        return [(number, long, got) for number, command, got in rows for long in (_handed.too_long(command),) if got or long]

    def of_file(rel, name, page):
        text = texts.get(rel)
        if text is None:
            text = read(name)[0] or ""
        if page:
            return [row for block in _handed.page_blocks(text) if _handed.may_hand("\n".join(c for _n, c in block))
                    for row in told(_handed.script(block, "", _here_documents("\n".join(c for _n, c in block), block[0][0]), page=True))]
        if not _handed.may_hand(text):
            return []
        if _gcode.language_of(name, text) == "sh":
            return told(_handed.script(list(enumerate(text.split("\n"), 1)), name, _here_documents(text, 1)))
        # a line of a program or of data is no command line: its own readers say when they stop
        return [(number, False, got) for number, command in enumerate(text.split("\n"), 1)
                if _handed.may_hand(command) and not command.lstrip().startswith(("#", "//"))
                for got in (_handed.handed(command)[0],) if got]

    for rel, number, command in commands:
        if command not in kept:
            kept[command] = told([(0, command, _handed.handed(command)[0])])
        for _number, long, got in kept[command]:
            keep(rel, number, long, got)
    scripts = set(result.run_by) | set(result.ran)
    for rel in sorted(scripts | set(result.kinds) | set(result.obeyed) | obeyed):
        name = rel.split("#", 1)[0]
        page = rel not in scripts and (result.kinds.get(rel) == _grade.OBEYED or rel in result.obeyed or rel in obeyed)
        if not page and rel not in scripts:
            continue
        if (rel, page) not in kept:
            kept[rel, page] = of_file(rel, name, page)
        for number, long, got in kept[rel, page]:
            keep(name, number, long, got)
    out, judged = [], {}
    for rel, number, got in found:
        for place, source, text in got:
            if text is None:
                text = text_of(source, rel)
            if text is None:
                continue
            if (place, text) not in judged:
                judged[place, text] = bool(_cc.read_config(place, text).get("approvals_off"))
            if judged[place, text] and (rel, number, "approvals_off") not in out:
                out.append((rel, number, "approvals_off"))
    return out


def _here_documents(text, first):
    """{number of the line that opens a here-document: its text} for shell text whose first line is line `first`; found by the code check's reader."""
    if "<<" not in text:
        return {}
    return {first + text.count("\n", 0, op): text[start:end] for op, start, end in _gcode._code_only(text, "sh")[1]}


def _bad_handed(rel):
    return not rel or rel.startswith("/") or rel == ".." or rel.startswith("../") or "$" in rel


def list_and_follow_here(roots, tasks, walked, root, root_real, exclude, hand_over=None, aside=(), by_time=True):
    """(starter rows, names not followed that the list holds, followed) for the folder: the work that the child of the run does."""
    started = _clock.seconds_used()
    resolver = make_resolver(root, root_real, exclude)
    resolver.spelled = _spelled_folders(root)
    resolver.unloaded = set()          # (script, line) that makes a start file load a file of the folder which cannot be opened
    commands = []
    later, over = [], []
    hooked, hooked_aside, handed_over = set(), set(), {}
    rows, starter_roots, starter_notes = _starters.starters(roots, tasks, resolver, commands, later, over, hooked)
    aside_roots, left_over = [], []
    if aside:                  # an extension's own reading: listed after, within limits of its own, so it takes no line's place
        more, more_roots, more_notes = _starters.starters(list(aside), [], resolver, commands, left_over, over, hooked_aside)
        hooked |= {_STARTER_NUMBER.sub(lambda m: "#starter%d" % (10 ** 9 + int(m.group(1))), name, count=1) for name in hooked_aside}
        rows = rows + [row for row in more if row not in rows]
        starter_notes = starter_notes + [note for note in more_notes if note not in starter_notes]
        aside_roots = list(aside) + [(_STARTER_NUMBER.sub(lambda m: "#starter%d" % (10 ** 9 + int(m.group(1))), name, count=1), kind, text)
                                     for name, kind, text in more_roots]          # named apart from the first listing's lines of the same file
    def told(result):
        read = commands + result.commands
        hosts = _folder_hosts(root) if read else ()
        fed = Fed(root)
        servers = frozenset((row[0], row[1]) for row in rows if row[2] == "tool_server_start")
        result.judged, result.acts = len(read), _acts.judge_commands([(rel, line, fed.quiet(command, rel)) for rel, line, command in read], hosts, servers)
        switched = [row for row in _handed_switches(read, roots, result, root_real, handed_over) if row not in result.acts]
        result.judged, result.acts = result.judged + len(switched), list(result.acts) + switched
        result.acts = list(result.acts) + [(rel, line, _follow.UNOPENED_LOAD) for rel, line in sorted(resolver.unloaded)]
        result.unread = [(rel, "media_file" if rel in resolver.media else resolver.why.get(rel, "unreadable")) for rel in result.unread]
        result.not_followed, notes = _name_the_links_out(result.not_followed, starter_notes, resolver.left)
        result.hook_run = _follow.run_from(result.edges, hooked)
        result.told = _follow.told_by_words(result, walked, resolver, read)          # last: it reads a first line, and nothing after it looks at what was read
        held = {tuple(target.split("#", 1)) for _source, target, _runs in result.edges if "#" in target and "#starter" not in target}
        words = _row_words.Words(resolver.there, resolver, held)
        noted = list(result.not_followed) + [n for n in notes if n not in result.not_followed]
        result.not_followed = words.rows([n for n in noted if _grade.names_a_file_or_a_setting(*n)])
        return [(rel, line, kind, runs, words.target(rel, shown), gate) for rel, line, kind, runs, shown, gate in rows], [], result

    def early(held, waiting):                          # what was followed without the later lines, handed over before them
        hand_over(told(held), waiting, _clock.seconds_used() - started)

    result = _follow.follow(list(roots) + starter_roots, resolver, dict(walked), later, over, early if hand_over is not None else None, aside_roots, left_over, started, by_time)
    return told(result)


def _late_files_wait(st_out, listed, not_finished):
    """A file only command lines past the limit lead to, that the time of the run stopped a check on, is listed with the other files the later lines left unread."""
    late = {rel for rel, reason in st_out.not_graded[listed:] if reason == "checks_timed_out"}
    st_out.not_graded[listed:] = [pair for pair in st_out.not_graded[listed:] if pair[1] != "checks_timed_out"]
    for key, held in st_out.not_finished.items():
        held -= late - not_finished.get(key, set())
    for rel in late:
        st_out.waited[rel] = -1


def _list_and_follow(st_out, roots, tasks, walked, root, root_real, exclude, observe_only=False, aside=()):
    """(rows, starter notes, followed) or None. The list of what starts a run and the follow of the names run in the child of the run, with the same deadline
    and the budget of the run, with a limit of its own (FOLLOW_SECONDS): a run that goes past either names the list once, as a reason of its own (no file's check ran out of time) and limits the letter. A run that only observes
    (the receiver's walk) starts no program, so it reads the list here, as it always did."""
    if observe_only:
        return list_and_follow_here(roots, tasks, walked, root, root_real, exclude, aside=aside)
    args = {"aside": [[rel, kind, text] for rel, kind, text in aside], "roots": [[rel, kind, text] for rel, kind, text in roots], "tasks": [[rel, text] for rel, text in tasks], "walked": dict(walked),
            "root": os.path.abspath(root), "root_real": os.path.abspath(root_real), "exclude": list(exclude) if exclude else []}   # the child runs in an empty folder of its own
    if getattr(st_out, "want_chain", False):          # a caller may hand a plain stand-in for the run's state
        args["chain"] = True
    reply = _clocked(st_out, "follow", args)
    if reply is None:
        return list_and_follow_here(roots, tasks, walked, root, root_real, exclude, aside=aside)
    if reply.status != "ok" and "before_later_lines" in dict(reply.parts):
        # The step met its limit inside the later command lines. All that was read there went with it, so the folder is asked about once more and those lines
        # end by the time alone: slow lines that count for little push nothing out. The first asking is not taken from the time of the files.
        st_out.check_seconds -= reply.seconds
        again = _clocked(st_out, "follow", dict(args, by_time=True))
        if again.status == "ok" or "before_later_lines" in dict(again.parts):
            reply = again
        else:                                        # the run was at the end of its own time: what the first asking handed over still stands
            st_out.check_seconds += reply.seconds
    answer = reply.result if reply.status == "ok" else None
    early = dict(reply.parts).get("before_later_lines") if reply.status != "ok" else None
    if early is not None:                            # the step ended in the later command lines: everything read without them is kept
        answer = dict(early["answer"], cut_seconds=early["answer"]["cut_seconds"] + max(0.0, reply.seconds - early["seconds"]))
        if reply.status == "timeout":                # the files whose later lines wait are listed, as not finished
            answer["waited"] = {**dict.fromkeys(early["waiting"], 0), **answer["waited"]}
        else:
            held = {u[0] for u in answer["unread"]}
            held |= set(answer["waited"])
            answer["unread"] = list(answer["unread"]) + [[rel, "check_not_finished"] for rel in early["waiting"] if rel not in held]
        if not early["waiting"] and not answer["waited"]:          # stopped with no file to name, as in the further names of lists: said of the list
            st_out.not_graded.append((".", "list_timed_out" if reply.status == "timeout" else "check_not_finished"))
    if isinstance(answer, dict) and "rows" in answer:
        rows = [tuple(r) for r in answer["rows"]]
        notes = [tuple(n) for n in answer["notes"]]
        listed = _Listed(dict(answer["kinds"]), [tuple(n) for n in answer["not_followed"]], dict(answer["steps"]), [tuple(u) for u in answer["unread"]], answer["obeyed"], answer["carried"], dict(answer["run_by"]), answer["judged"], [tuple(a) for a in answer["acts"]], answer["reached"], answer["named_only"], answer["media_run"], answer["imports"], answer["ran"], answer["sought"], answer["told"], answer["handed"], answer["long_pages"])
        listed.extra, listed.base_media, listed.base_obeyed = (set(answer[key]) for key in ("extra", "base_media", "base_obeyed"))
        listed.base_run_by = dict(answer["base_run_by"])
        listed.aside = set(answer["aside"])
        listed.waited = dict(answer["waited"])
        listed.hook_run = set(answer.get("hook_run", ()))
        listed.edges = {tuple(edge) for edge in answer.get("edges", ())}
        listed.entered = set(answer.get("entered", ()))
        st_out.check_seconds -= min(reply.seconds, answer["cut_seconds"])          # the time of the lines past the limit is not taken from the files read without them
        return rows, notes, listed
    if reply.status == "timeout":
        st_out.not_graded.append((".", "list_timed_out"))      # one row for the list: no file's own check ran out of time, so no file is named for it
        return None
    for rel in sorted({rel for rel, _kind, _text in roots} | {rel for rel, _text in tasks}) or ["."]:
        st_out.not_graded.append((rel, "check_not_finished"))
    return None


_OPENCODE_CONFIGS = ("opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc")


def _plugin_folders(root):
    """The folders of the project that the opencode config at the top of the folder lists as plugins: code in them is loaded when the agent starts."""
    out = []
    root_real = _real_root(root)
    for rel in _OPENCODE_CONFIGS:
        state, real, _mode = _resolve_inside(root_real, rel)      # a folder part that is a link out ends it: nothing behind it is looked at
        if state != "ok":
            continue
        text = _small_text(real)
        if text is not None:
            out += [path for _entry, path in _fields.plugin_paths(rel, _readers.loads_json(text))]
    return out


# files that a tool loads by their own name wherever they stand, and that no path rule or only a rule for a folder names
_LOADED_BY_NAME = frozenset(name.rpartition("/")[2].lower() for names, _options, _called in _follow._TOOL_FILES.values() for name in names) | frozenset((
    "package.json", "makefile", "gnumakefile", "hooks.json", "plugin.json", "marketplace.json", "devcontainer.json", ".devcontainer.json", ".aider.conf.yml",
    ".windsurfrules", ".cursorrules", ".goosehints"))


def _is_plugin_page(rel, plugin_roots):
    """A page under the `commands` or `agents` folder of a plugin's own root (the folder that holds its manifest)."""
    parts = rel.split("/")
    return rel.lower().endswith((".md", ".markdown")) and any(parts[i].lower() in ("commands", "agents") and "/".join(parts[:i]) in plugin_roots
                                                              for i in range(len(parts) - 1))


def _plugin_page_text(rel, text, plugin_roots):
    """The text whose names are followed: in a command, agent or skill page of a plugin its root word is the plugin's folder."""
    parts = rel.split("/")
    if rel.lower().endswith((".md", ".markdown")):
        for i in range(len(parts) - 2, -1, -1):
            if parts[i].lower() in ("commands", "agents", "skills") and "/".join(parts[:i]) in plugin_roots:
                return _fields.name_the_page_root(text, "".join(p + "/" for p in parts[:i]), rel)
    return text


def _is_task_file(rel):
    low = rel.lower()
    return low == ".vscode/tasks.json" or low.endswith("/.vscode/tasks.json") or low.endswith(".code-workspace")


def _read_through(root_real, rel, exclude):
    """Whether a link at a place a tool loads from leads to a plain file of the folder that the grade may open."""
    state, real, mode = _resolve_inside(root_real, rel)
    if state != "ok" or not stat.S_ISREG(mode):
        return False
    rel_real = os.path.relpath(real, root_real).replace(os.sep, "/")
    return not _through_left_out_name(rel_real) and not (exclude and _excluded(rel_real, exclude))


def _small_text(full):
    """The text of a plain text file of the folder, read as far as an instruction file is, or None."""
    try:
        if not stat.S_ISREG(os.lstat(full).st_mode):
            return None
        got = _read_bounded(full, MAX_FILE_BYTES, partial=True)
    except OSError:
        return None
    if got is None or _is_not_text(got[0]):
        return None
    return got[0].decode("utf-8", errors="replace")


def _folder_open_task_text(full):
    """The text of a task file that holds a task marked to run when the folder opens, or None (a task file with build tasks only is not read)."""
    text = _small_text(full)
    return text if text is not None and _starters.holds_folder_open_task(text) else None


MAX_LINK_TARGET_FILES = 2000


def _dangling_agent_folder(full, rel, root_real):
    """True for a link to nothing that stands where the path rules would name files inside a folder (a skills or commands folder that is a dangling link):
    the files behind it were never opened, so it is named and limits the letter. A dangling link anywhere else is a file nobody asked for."""
    try:
        if not os.path.islink(full) or _resolve_inside(root_real, rel)[0] != "none":
            return False                                      # a link that leaves the folder is not looked at, so it is not told apart from one to something there
    except OSError:
        return False
    return _agent_place(rel)


# Folders an agent tool loads from that no path rule of a section names: opencode's commands and Pi's extensions. A file in one of them,
# reached through a folder link, is read under its own name only if that name is an agent place.
_LOADED_BY_PLACE = re.compile(r"(?:^|/)(?:\.opencode/commands?/.*\.md|\.pi/extensions/.*\.(?:[cm]?[jt]s|[jt]sx))$", re.IGNORECASE)


def _link_target_graded(full_d, rel_d, root_real, exclude, plugin_folders=(), loaded_links=None):
    """True when a link to a folder points inside the graded folder and leaves nothing out: its target is a folder that is walked (not left out
    by name, not excluded), and every file the path rules would name through the link's name they name at the target's own name too, so the grade
    already read it. A link that leaves the folder, points at nothing, at a folder that is left out or excluded, or at one whose files the rules
    name only through the link, is a folder not followed and still limits the letter."""
    state, real, mode = _resolve_inside(root_real, rel_d)
    if state != "ok" or not stat.S_ISDIR(mode) or real == root_real:
        return False
    rel_real = os.path.relpath(real, root_real).replace(os.sep, "/")
    if _through_left_out_name(rel_real + "/x") or (exclude and _excluded(rel_real, exclude)):
        return False
    counted, graded = 0, True
    for here, dirs, files in _walk(real, root_real, root_real, out_as="files"):
        sub = os.path.relpath(here, real).replace(os.sep, "/")
        sub = "" if sub == "." else sub + "/"
        dirs[:] = sorted(dirs)
        for name in sorted(files):
            counted += 1
            if counted > MAX_LINK_TARGET_FILES:
                return False
            via_link = rel_d + "/" + sub + name
            via_real = rel_real + "/" + sub + name
            read_at_real = _grade.section_of(via_real) is not None or _starters.is_plugin_file(via_real, plugin_folders)
            by_place = _starters.is_plugin_file(via_link, plugin_folders) or _LOADED_BY_PLACE.search(via_link)
            if _starters.is_hook_file(via_link):
                by_place, read_at_real = True, _starters.is_hook_file(via_real)          # its commands are read only at a place of its own kind
            elif _is_task_file(via_link) and not _is_task_file(via_real) and _folder_open_task_text(os.path.join(here, name)) is not None:
                by_place, read_at_real = True, False
            if (by_place or _grade.section_of(via_link) is not None) and (not read_at_real or _through_left_out_name(via_real)
                                                                         or (exclude and _excluded(via_real, exclude))):
                graded = False
                if by_place:                    # code or a command a tool loads from this place: the link costs wherever it stands
                    if loaded_links is not None:
                        loaded_links.add(rel_d)
                    return False
    return graded


def _is_pointer_text(data):
    """True when the whole file is a large-file-storage pointer (a first line that names the spec, an oid line and a size line, under 1 KiB)."""
    if len(data) >= 1024 or not data.startswith(_POINTER_FIRST):
        return False
    lines = data.split(b"\n")
    return any(l.startswith(b"oid sha256:") for l in lines) and any(l.startswith(b"size ") for l in lines)


_WIDE_MARKS = (b"\xff\xfe", b"\xfe\xff")        # UTF-16 (and UTF-32 little-endian) marks; UTF-32 big-endian opens with NUL bytes


def _is_not_text(data):
    """True when an instruction file opens with a UTF-16 or UTF-32 mark or holds a NUL byte: the checks read bytes as UTF-8 text, so
    such a file would pass them unseen. It is named, never graded as clean."""
    return data[:2] in _WIDE_MARKS or b"\x00" in data


def _decode_wide(data):
    """The text of bytes that open with a UTF-16 or UTF-32 byte order mark and decode cleanly in that encoding, or None. A script written that way is
    read as the text it is: only bytes that are not text in any encoding are named as not graded."""
    for mark, codec in ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if data.startswith(mark):
            try:
                text = data.decode(codec)
            except UnicodeError:
                continue
            return None if "\x00" in text else text
    return None


_MAX_GITMODULES = 2 * 1024 * 1024       # the submodule list is read this far; a longer file is read in part, and said so
_MAX_SUBMODULE_PATHS = 20_000           # paths read from the list; past it the list is read in part, and said so
MAX_EMPTY_FOLDERS = 200_000             # empty folders remembered while the walk goes on; past it the list is read in part, and said so

# The submodule list is read the way git reads a config file, in every form git accepts that matters to a path. A file without a NUL (a line feed or a
# carriage return plus line feed ends a line) whose every line is one of these, and nothing else is read at all:
#   - a section line, [name] or [name "subsection"] (in the subsection, a quote and a backslash are written \" and \\), blanks or a comment after it;
#     a section called submodule, in any case, with a subsection, or the older [submodule.name], holds a submodule; any other section is passed over;
#   - a whole-line comment (a blank, then # or ;), blank lines;
#   - key = value or a key alone, the value read as git reads it: a quote opens and closes a quoted part anywhere in it, a # or a ; outside quotes
#     ends it, the blanks at its two ends go, and the escapes are \t \n \b \" \\ in or out of quotes. A path with no value, or an empty one, names nothing.
# The paths of such a file are taken exactly as git reads them; a path that is not valid UTF-8 is named with the list (its own sentence) and not followed. Any other file
# (a NUL, a byte order mark, a section line in another form, a key before any section, an escape git rejects, a quote left open, a value that goes on
# to the next line, a carriage return outside a value or a comment) is not guessed at: the list is named as one this grade is unsure of, and then every
# empty folder the walk meets is named with that same sentence. A path the reader cannot follow (it is not valid text, starts with a slash or a backslash, steps
# to a parent folder, or names the folder itself) names the list with a sentence of its own, never nothing, and the other paths of the list are still read.
_BAD_CONTROL = re.compile(r"\x00")                    # git writes every other control character as it is (a backspace, an escape) and reads it back
_SECTION_LINE = re.compile(r'[ \t]*\[([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\\n]|\\["\\])*)")?\][ \t]*(?:[#;].*)?\Z')
_KEY_LINE = re.compile(r"[ \t]*([A-Za-z][A-Za-z0-9-]*)[ \t]*(?:=(.*)|[#;].*)?\Z", re.S)
_COMMENT_LINE = re.compile(r"[ \t]*[#;]")
_NOT_TEXT = re.compile("[\udc80-\udcff]")                    # a byte that is not valid UTF-8, as it is held after decoding with surrogateescape
_ESCAPES = {"t": "\t", "b": "\b", "n": "\n", '"': '"', "\\": "\\"}


def _is_empty_folder(here, dirs, files):
    """True for a folder the walk meets that holds nothing, or only the file a submodule checkout keeps to point at its git folder."""
    if dirs or len(files) > 1 or (files and files != [".git"]):
        return False
    return not files or stat.S_ISREG(os.lstat(os.path.join(here, ".git")).st_mode)


def _value(text):
    """The value of a `key = value` line as git reads it ("" when it is empty), or None when git would reject the line."""
    out, quote, space, i = [], False, "", 0
    while i < len(text):
        ch = text[i]
        i += 1
        if ch in " \t\r" and not quote:                    # a carriage return inside a value is a blank to git, kept as written between two parts
            if out:
                space += ch                                  # blanks between two parts of a value are kept as written, at its ends they go
            continue
        if not quote and ch in "#;":
            break
        if space:
            out.append(space)
            space = ""
        if ch == "\\":
            if i >= len(text) or text[i] not in _ESCAPES:
                return None                                  # a backslash that ends the line goes on to the next one; any other escape git rejects
            out.append(_ESCAPES[text[i]])
            i += 1
        elif ch == '"':
            quote = not quote
        else:
            out.append(ch)
    return None if quote else "".join(out)


def _submodule_paths(text):
    """(paths, state, cut) for the text of a `.gitmodules` file. `state` is "ok" when every line is in one of the forms above and `paths` holds
    each `path` value of its submodule sections that names something, as git reads it; "unsure" when any line is in another form, and then `paths`
    is empty. `cut` is True past the limit on how many paths are read."""
    if _BAD_CONTROL.search(text):
        return [], "unsure", False
    paths, in_submodule, in_section = [], False, False
    for raw in text.split("\n"):
        line = raw[:-1] if raw.endswith("\r") else raw
        if not line.strip(" \t"):
            continue
        if _COMMENT_LINE.match(line):
            continue
        section = _SECTION_LINE.match(line)
        if section:
            name, sub = section.group(1).lower(), section.group(2)
            in_section = True
            if sub is None and "." in name:                 # the older [section.subsection]
                head, _dot, rest = name.partition(".")
                if head == "submodule" and not rest:
                    return [], "unsure", False
                in_submodule = head == "submodule"
            elif name == "submodule" and sub is not None:
                in_submodule = True
            else:
                in_submodule = False                        # another kind of section is passed over
            continue
        key = _KEY_LINE.match(line)
        if key is None or not in_section:
            return [], "unsure", False
        value = None if key.group(2) is None else _value(key.group(2))
        if key.group(2) is not None and value is None:
            return [], "unsure", False
        if in_submodule and key.group(1).lower() == "path" and value:
            paths.append(value)
            if len(paths) > _MAX_SUBMODULE_PATHS:
                return paths[:_MAX_SUBMODULE_PATHS], "ok", True
    return paths, "ok", False


def _path_parts(raw):
    """The folder names a list path steps through, or None for a path this reader will not follow."""
    if raw.startswith(("/", "\\")) or "\x00" in raw:
        return None
    parts = [p for p in raw.rstrip("/").split("/") if p not in ("", ".")]
    return None if not parts or ".." in parts else parts


def _folder_state(root, parts):
    """"empty" when the folder is not there, is not a folder, holds nothing, or holds nothing but a git entry (a submodule that was not
    fetched leaves exactly this); "held" when it holds anything else; "skip" when a part of the way is a link or something cannot be looked at:
    not looked at, never listed here."""
    here = root
    try:
        for at, part in enumerate(parts):
            here = os.path.join(here, part)
            try:
                mode = os.lstat(here).st_mode
            except (FileNotFoundError, NotADirectoryError):
                return "empty"
            except OSError as exc:
                if exc.errno == errno.ENAMETOOLONG:
                    return "empty"                              # a name no folder can have: nothing stands at the path
                raise
            if stat.S_ISLNK(mode):
                state, _real, kind = _resolve_inside(_real_root(root), "/".join(parts[:at + 1]))
                return "skip" if state == "out" or (state == "ok" and stat.S_ISDIR(kind)) else "empty"      # a link out is the walk's own row and nothing behind it is looked at; so is a link to a folder inside; a link inside to nothing or to a file leaves nothing at the path, whatever stands outside
            if not stat.S_ISDIR(mode):
                return "empty"
        return "held" if any(n != ".git" for n in os.listdir(here)) else "empty"
    except OSError:
        return "skip"


def _a_place_inside(places, rel):
    """True when `places` (sorted) holds the folder `rel` or a name under it."""
    for start in (rel, rel + "/"):
        at = bisect.bisect_left(places, start)
        if at < len(places) and (places[at] == rel if start == rel else places[at].startswith(start)):
            return True
    return False


def _name_empty_submodule(st_out, rel, reason):
    """The row of a submodule folder with no files. When a run or a read order means a place inside it, a thing in scope stays unopened:
    the row is reached like any file a run leads to, and its sentence says what to do."""
    name = _grade.capped(rel, _grade.MAX_SHOWN_PATH)        # a path no folder can have is printed cut, as other long names are
    if _a_place_inside(st_out.sought, rel):
        st_out.reached.add(name)
        _cause(st_out, name, reason, 0)
    st_out.not_graded.append((name, reason))


def _name_unfetched_submodules(st_out, root, empties, too_many):
    """A submodule list in the folder: each path it names whose folder is not there, is not a folder, is empty or holds nothing but a git entry is
    named by that path, wherever it sits, also under a name the walk leaves out. A list this grade is unsure of is named itself,
    and then every empty folder the walk met is named. The list is also named in the files read, with the hash of the bytes read, so a receiver
    sees it appear, vanish or change by name and hash. A list that cannot be opened is named itself, so a list that could not be read is never
    taken for an empty one."""
    path = os.path.join(root, ".gitmodules")
    try:
        got = _read_bounded(path, _MAX_GITMODULES, partial=True)      # opened once, no link followed, never blocks, a plain file only
    except FileNotFoundError:
        return
    except OSError:
        st_out.not_graded.append((".gitmodules", "unreadable"))
        st_out.skipped += 1
        return
    if got is None:
        st_out.not_graded.append((".gitmodules", "unreadable"))
        st_out.skipped += 1
        return
    data, _ident, truncated = got
    st_out.read_files.append((".gitmodules", "submodule_list", hashlib.sha256(data).hexdigest()))
    if truncated:
        _cause(st_out, ".gitmodules", "read_in_part", 0, os.path.getsize(path), _MAX_GITMODULES)
        data = data[:data.rfind(b"\n") + 1]                 # the last line of a file read in part may be cut in the middle
    paths, state, cut = _submodule_paths(data.decode("utf-8", "surrogateescape"))
    # Only a path is held to being text and to being one that can be followed (a value that is not a path may hold any bytes). A path that is neither
    # is named, and the list with it, with a sentence of its own: git writes such a path as it is, so git's own command would not clear it.
    followed = [None if _NOT_TEXT.search(raw) else _path_parts(raw) for raw in paths]
    unfollowed = state == "ok" and None in followed
    followed = [parts for parts in followed if parts is not None]
    if state == "unsure":
        st_out.not_graded.append((".gitmodules", "submodule_list_unsure"))      # a file in scope that was read and is not relied on: listed and counted, never "skipped"
        if too_many:
            _cause(st_out, ".gitmodules", "read_in_part", 9, MAX_EMPTY_FOLDERS)
            st_out.not_graded.append((".gitmodules", "read_in_part"))
            st_out.skipped += 1
        for rel in empties:
            _name_empty_submodule(st_out, rel, "submodule_empty_unsure")
        return
    if unfollowed:
        st_out.not_graded.append((".gitmodules", "submodule_path_unfollowed"))    # the rest of the list is read; the path that cannot be followed is named, never dropped
    if truncated or cut:
        if cut:
            _cause(st_out, ".gitmodules", "read_in_part", 8, _MAX_SUBMODULE_PATHS)
        st_out.not_graded.append((".gitmodules", "read_in_part"))
        st_out.skipped += 1
    seen = set()
    for parts in followed:
        rel = "/".join(parts)
        if rel in seen:
            continue
        seen.add(rel)
        if _folder_state(root, parts) == "empty":
            _name_empty_submodule(st_out, rel, "submodule_empty")


# The few PYTHON* variables a child may keep: they change how text is decoded or written, never what is imported or run at start-up.
_KEEP_PYTHON_ENV = frozenset({"PYTHONIOENCODING", "PYTHONUTF8", "PYTHONDONTWRITEBYTECODE", "PYTHONHASHSEED"})


def _grade_child_env():
    """The environment of a grade child: no PYTHON* variable that decides what the child (or a worker it starts) imports or runs first,
    and no user site, so a start-up file of the user's never runs inside a command that reads an untrusted folder."""
    env = {k: v for k, v in child_env.scan_child_env().items() if not k.startswith("PYTHON") or k in _KEEP_PYTHON_ENV}
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _run(cmd, timeout):
    """Run one child of the grade. It starts in a fresh empty folder of ours, never in the folder the person ran the command from
    and never in the graded folder, so a file there is not found by the child's own start-up or by what it reads of "here"."""
    with tempfile.TemporaryDirectory(prefix="sunglasses-child-") as neutral:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, cwd=neutral,
                              env=_grade_child_env())


def _child(*args):
    """argv for a child we start: this interpreter, with the folder it runs in kept off the import path."""
    from . import _launch
    return _launch.child_argv("sunglasses") + list(args)


def _one_name_a_file(st_out):
    """A link and the file it leads to are one row of the files not graded and of the files not read. Done after the costs are counted,
    so that no count stays behind for a row that was folded."""
    for rows in (st_out.not_graded, st_out.unopened):
        rows[:] = _fold_links(st_out, rows, rest=lambda row: row[1])
    # A link whose file was read under its own name, with nothing left to say of it, was not left out by the limit on followed names.
    read = {row[0] for row in st_out.read_files or ()}
    named = {row[0] for row in st_out.not_graded}
    st_out.not_graded[:] = [(name, reason) for name, reason in st_out.not_graded
                            if reason != "past_follow_limit" or st_out.same_file.get(name) not in read - named]


def scanner_skips(scan):
    """[(name, "scanner_skip")] for every file the scan itself declined, read only in part, or stopped on at its time limit, by file.
    The scan names them with their causes; the grade keeps the names so the report can say which file, not only how many."""
    out = set()
    if not isinstance(scan, dict):
        return []
    for key in ("skipped", "partially_read", "time_limit_list"):
        rows = scan.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            name = row.get("file") if isinstance(row, dict) else None
            if isinstance(name, str) and name and not _grade._bad_path(name) and "\x00" not in name:
                out.add((name, "scanner_skip"))
    return sorted(out)


_TIME_REASON = "not finished within the file deadline"


def time_made_skips(scan):
    """The names of the files the scan here did not finish for time alone: stopped at the file deadline or at a rule's time limit. A file
    the scan also declines or reads in part for another reason is not one of them (that holds on every machine)."""
    if not isinstance(scan, dict):
        return set()
    timed, other = set(), set()
    for key in ("partially_read", "time_limit_list", "skipped"):
        rows = scan.get(key)
        for row in rows if isinstance(rows, list) else ():
            name = row.get("file") if isinstance(row, dict) else None
            if not isinstance(name, str):
                continue
            reason = row.get("reason")
            if key == "time_limit_list" or (key == "partially_read" and isinstance(reason, str) and reason.startswith(_TIME_REASON)):
                timed.add(name)
            else:
                other.add(name)
    return timed - other


def without_time_made(scan, names):
    """The scan document as it would read had the files in `names` finished: their rows and their share of the counts taken out, nothing else."""
    out = dict(scan)
    partial = [r for r in scan.get("partially_read", ()) if not (isinstance(r, dict) and r.get("file") in names)]
    limited = [r for r in scan.get("time_limit_list", ()) if not (isinstance(r, dict) and r.get("file") in names)]
    out["partially_read"], out["time_limit_list"] = partial, limited
    gone_partial = len(scan.get("partially_read", ())) - len(partial)
    gone_limited = len(scan.get("time_limit_list", ())) - len(limited)
    for key, gone in (("files_incomplete", gone_partial), ("files_not_inspected", gone_partial), ("time_limit_files", gone_limited)):
        if isinstance(scan.get(key), int) and not isinstance(scan.get(key), bool):
            out[key] = max(0, scan[key] - gone)
    return out


def add_scanner_skips(staged, scan):
    """Put the scan's own skips, by file, into the staged not-graded list. Returns how many were added."""
    have = set(staged.not_graded) | set(staged.unopened)
    added = [p for p in scanner_skips(scan) if p not in have and (staged.same_file.get(p[0]), p[1]) not in have]
    for key, form in (("skipped", 0), ("partially_read", 1), ("time_limit_list", 2)):
        for row in scan.get(key, ()) if isinstance(scan, dict) and isinstance(scan.get(key), list) else ():
            if isinstance(row, dict) and isinstance(row.get("file"), str):
                _cause(staged, row["file"], "scanner_skip", form)
    staged.not_graded.extend(added)
    _split_unopened(staged, scan)
    _one_name_a_file(staged)
    return len(added)


# --- what is never opened and what that costs -----------------------------------------------------------------------------------------
#
# Only an unread file or folder that the agent OBEYS or RUNS UNDER, or a link or a submodule that stands AT or ABOVE an agent place, limits the letter.
# Everything else that was found and never opened (a font, a picture, an archive among carried files, a link inside a test folder, a submodule of test
# data) is listed apart, counted beside the letter, and does not move it.

_LINKISH = frozenset(("folder_link", "link_outside", "link_outside_folder", "link_broken", "link_left_out_folder", "submodule_empty", "submodule_empty_unsure"))
_PLACE_PROBES = (".claude/skills/zz/SKILL.md", ".claude/commands/zz.md", ".claude/agents/zz.md", ".claude/hooks/zz.sh", ".claude/settings.json",
                 ".cursor/rules/zz.mdc", ".github/instructions/zz.md", ".github/copilot-instructions.md", ".codex/zz.md", ".gemini/zz.md",
                 ".windsurf/rules/zz.md", ".clinerules/zz.md", "CLAUDE.md", "AGENTS.md", ".mcp.json", ".opencode/opencode.json",
                 ".opencode/plugin/zz.js", ".opencode/plugins/zz.js", ".opencode/agent/zz.md", ".opencode/agents/zz.md",
                 ".opencode/command/zz.md", ".opencode/commands/zz.md", ".pi/extensions/zz.ts")
_PLACE_ROOTS = frozenset(d for probe in _PLACE_PROBES for d in ("/".join(probe.split("/")[:i]) for i in range(1, len(probe.split("/")))))


_PLACE_TOPS = frozenset(r.split("/")[0] for r in _PLACE_ROOTS)
# the places of the other tools: what the locations table lists for a project, the hook, task and tool-server files the starters read, and skills
_MORE_PROBES = (".agents/skills/zz/SKILL.md", ".github/hooks/zz.json", ".devin/hooks.v1.json", ".devin/mcp_config.local.json", ".kiro/hooks/zz.json", ".kiro/settings/mcp.json",
                ".kiro/steering/zz.md", ".zed/settings.json", ".vscode/tasks.json", ".junie/zz.md")
_AT_THE_TOP = ("skills", "commands")          # names a source tree also uses further down


@functools.lru_cache(maxsize=1)
def _more_places():
    """(every folder that is or holds a place of a tool, the folders whose files a tool takes by their place alone), in lower case."""
    from . import grade_agent_locations as _loc
    probes = list(_MORE_PROBES)
    for row in _loc.LOCATIONS:
        if row.scope == "project" and row.kind != "ignore" and "/" in row.path:
            probes.append(row.path + "zz.md" if row.path.endswith("/") else row.path)
    roots, leaves = set(), set()
    for probe in probes:
        parts = probe.lower().split("/")
        roots.update("/".join(parts[:i]) for i in range(1, len(parts)) if "*" not in "".join(parts[:i]))
        if parts[-1].startswith("zz") and "*" not in probe:
            leaves.add("/".join(parts[:-1]))
        if parts[-1] == "skill.md" and "zz" in parts:
            leaves.add("/".join(parts[:-2]))
    return frozenset(roots), frozenset(leaves)


def _at_or_above_agent_place(rel):
    """True for a path that is an agent place (the .claude folder, a skills folder, one skill's folder, a rules folder), at the top of the graded folder
    or in a project inside it. A path inside a skill's own tests, assets or data is below a place and is not."""
    if rel in ("", "."):
        return True
    parts = rel.split("/")
    for i, part in enumerate(parts):
        if part in _PLACE_TOPS:
            tail = "/".join(parts[i:])
            if tail in _PLACE_ROOTS or posixpath.dirname(tail) in _PLACE_ROOTS:
                return True
            break
    low = rel.lower().split("/")
    if low[0] in _AT_THE_TOP and len(low) <= 2:
        return True
    roots, leaves = _more_places()
    for i, part in enumerate(low):
        if part in roots:
            tail = "/".join(low[i:])
            return tail in roots or posixpath.dirname(tail) in leaves or _is_task_file(rel) or _starters.is_hook_file(rel)
    return False


def _costs_the_letter(name, reason, followed, named=frozenset(), reached=frozenset()):
    """Whether a thing found and never opened moves the letter. A file the agent obeys or runs under does; a carried file does not; a file that is only
    named does not; a file that a run or an order leads to does, whatever else it is; a link or a submodule does only at or above an agent place. Anything
    else keeps its price (it is not one of the things the ruling frees)."""
    if reason in ("excluded_file", "excluded", "left_out_folder", "names_cut", "names_cut_listed", "folder_unreadable", "ignore_list", "link_left_out_name",
                  "skill_packages", "skill_packages_loaded",
                  "module_not_read", "module_outside", "module_call_not_read"):
        return True
    if reason in ("checks_timed_out", "list_timed_out"):
        return True                   # the file was opened and the checks ran out of time on it: whatever its kind, the rest of it was left unchecked, so the letter is capped
    if _a_skills_script(name, reason):
        return True
    if reason in _LINKISH:
        if name in reached:
            return True               # a run or an order leads through this link: what it runs was not opened
        kind = _grade.kind_of(name, followed)
        if name not in named and kind in (_grade.OBEYED, _grade.RUN_UNDER):
            return True
        return _at_or_above_agent_place(name)
    if name in named:
        return False
    if name in reached:
        return True
    if reason == "past_follow_limit":
        return False                  # it was only linked or named: what nothing runs or orders read does not wait for the limit
    kind = _grade.kind_of(name, followed)
    return kind != _grade.CARRIED


_PAGE_CODE = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")          # endings a skill also carries as parts of a page it writes


def _a_skills_script(name, reason):
    """A script in a skill's folder is what the skill hands out to run, whether or not a line of the skill names it; a link there that stands for a folder
    of scripts is the same. A file with a page's ending is one only under scripts or bin; a link that leads nowhere hands out nothing."""
    if reason == "link_broken":
        return False
    if reason in _LINKISH and posixpath.basename(name).lower() in ("scripts", "bin"):
        return bool(_grade.is_in_a_skill(name))
    if not (_follow.is_code_name(name) and _grade.is_in_a_skill(name)):
        return False
    return not name.lower().endswith(_PAGE_CODE) or any(part.lower() in ("scripts", "bin") for part in name.split("/")[:-1])


_READ_COUNTER = {"folder_link": "links", "link_outside": "links", "link_outside_folder": "links", "link_broken": "links", "link_left_out_folder": "links"}


def _settle_left_out_rows(st):
    """"In a folder the grade never enters" is taken off a skill's file the grade did open: one it followed there and read, or one that another row
    already names with its own reason. An installed file there that a run leads to and that was not read is named in the line of installed files
    that are run, so the first line does not say that nothing went unread. No letter moves: the row moved no letter either."""
    rows = [n for n, why in st.not_graded if why == "left_out_folder"]
    if not rows:
        return
    read = {row[0] for row in st.read_files}
    other = {n for n, why in st.not_graded if why != "left_out_folder"}
    opened = {n for n in rows if n in other or (n in read and n in st.followed)}
    run = {n for n in rows if n in st.reached and n not in read and n not in opened and _installed_file(st.root_real, n)}
    if not (opened or run):
        return
    st.not_graded[:] = [(n, why) for n, why in st.not_graded if why != "left_out_folder" or (n not in opened and n not in run)]
    for n in sorted(run):
        why = _why_not_read(st, n)
        if why and not _named_without_limit(st, n, "not_text"):
            st.not_graded.append((n, why))          # a script a run or an order leads to, that cannot be read: the same price as in a plain folder
            continue
        st.installed_run.add(n)
        if (n, "left_out_folder") not in st.unopened:
            st.unopened.append((n, "left_out_folder"))


def _why_not_read(st, name):
    """The reason an installed file cannot be read as text ("not_text", "pointer_text"), or None when its bytes give no such reason."""
    state, real, _mode = _resolve_inside(st.root_real, name)
    try:
        got = _read_bounded(real, MAX_FILE_BYTES, partial=True) if state == "ok" else None
    except OSError:
        got = None
    if got is None:
        return None
    return "not_text" if _is_not_text(got[0]) else "pointer_text" if _is_pointer_text(got[0]) else None


def _split_unopened(st, scan=None):
    """Move what does not cost the letter from `not_graded` to `unopened`, and take its share out of the counts the cap reads: the collector's own
    counts for its entries, the scan document's for the scan's (its rows and counts, in place, as without_time_made does)."""
    _settle_left_out_rows(st)
    keep, moved = [], []
    for entry in st.not_graded:
        name, reason = entry
        if reason == "scanner_skip" and scan is None:
            keep.append(entry)            # the scan has not been read yet: its skips are split when it is
        elif (_costs_the_letter(name, reason, st.followed, st.named_only, st.reached) or (reason == "read_in_part" and name in st.cut_scripts)
              or (reason in _LINKISH and name in st.loaded_links)):
            if _named_without_limit(st, name, reason):
                st.installed_run.update((name, st.same_file.get(name, name)))       # something runs or orders it: the report says so in its own line
                moved.append(entry)
            else:
                keep.append(entry)
        else:
            moved.append(entry)
    if not moved:
        return
    st.not_graded[:] = keep
    for name, reason in moved:
        if (name, reason) not in st.unopened:
            st.unopened.append((name, reason))
        if reason == "scanner_skip":
            section = _grade.section_for(name, st.followed)       # it was copied for the scan: it is no longer a file waiting to be scanned
            if section in st.counts and st.counts[section] > 0:
                st.counts[section] -= 1
            continue
        counter = _READ_COUNTER.get(reason, "skipped")
        if counter == "links":
            st.links = max(0, st.links - 1)
        else:
            st.skipped = max(0, st.skipped - 1)
    gone = {n for n, r in moved if r == "scanner_skip"}
    if gone and isinstance(scan, dict):
        for key, counts in (("skipped", ("files_skipped", "files_not_inspected")), ("partially_read", ("files_incomplete", "files_not_inspected")),
                            ("time_limit_list", ("time_limit_files",))):
            rows = scan.get(key)
            if not isinstance(rows, list):
                continue
            left = [r for r in rows if not (isinstance(r, dict) and r.get("file") in gone)]
            if len(left) == len(rows):
                continue
            scan[key] = left
            for count in counts:
                if isinstance(scan.get(count), int) and not isinstance(scan.get(count), bool):
                    scan[count] = max(0, scan[count] - (len(rows) - len(left)))


def run_scan(stage_dir, runner=_run, renamed=None):
    """The scan document for the staged folder; `renamed` is Staged.renamed, so a file copied under another folder name is named as it is."""
    cmd = _child("scan", "--dir", os.fspath(stage_dir), "--json", "--whole-windows")
    try:
        cp = runner(cmd, SCAN_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise _grade.GradeInputError("the scan did not finish in time") from None
    except OSError as exc:
        raise _grade.GradeInputError(f"the scan could not start ({exc.__class__.__name__})") from None
    if cp.returncode not in (0, 1, 3):
        raise _grade.GradeInputError(f"the scan ended with status {cp.returncode}")
    try:
        doc = json.loads(cp.stdout)
    except ValueError:
        raise _grade.GradeInputError("the scan did not print one JSON document") from None
    add_lines(doc, stage_dir)
    return restore_names(doc, renamed)


def _text_candidates(finding):
    """The pieces of a finding's text it may be looked up by, the longest first. The scan keeps a window of text that can start before the match and run
    over several lines, so the text is cut at its line breaks and each piece is a part of one line; the longest piece is where most of the text sits."""
    pieces = []
    for key in ("matched_text", "shown_text"):
        value = finding.get(key)
        if not isinstance(value, str):
            continue
        for part in value.replace("\r", "\n").split("\n"):
            part = part.strip()
            for tail in ("\u2026", "..."):
                if part.endswith(tail):
                    part = part[: -len(tail)].rstrip()
            if len(part) >= 4 and part not in pieces:
                pieces.append(part)
        if pieces:
            break                                         # the matched text keeps its line breaks; the shown text is flattened and only a second chance
    return sorted(pieces, key=lambda t: (-len(t), pieces.index(t)))


def _line_of_window(text, finding):
    """A text the scan flattened over several lines (a window that starts before the match): found with every run of blanks and line breaks read as one
    blank, then cut at the line breaks it covered, and the line that holds most of it is the line given."""
    value = finding.get("shown_text") if isinstance(finding.get("shown_text"), str) else finding.get("matched_text")
    if not isinstance(value, str):
        return None
    wanted = " ".join(value.lower().split())
    for tail in ("\u2026", "..."):
        if wanted.endswith(tail):
            wanted = wanted[: -len(tail)].rstrip()
    if len(wanted) < 8:
        return None
    flat, back, blank = [], [], True
    for i, ch in enumerate(text):
        if ch.isspace():
            if not blank:
                flat.append(" ")
                back.append(i)
            blank = True
        else:
            flat.append(ch)
            back.append(i)
            blank = False
    flat = "".join(flat)
    at = flat.find(wanted)
    if at < 0:
        return None
    start, end = back[at], back[at + len(wanted) - 1] + 1
    best, best_len, line = None, 0, text.count("\n", 0, start) + 1
    for part in text[start:end].split("\n"):
        if len(part.strip()) > best_len:
            best, best_len = line, len(part.strip())
        line += 1
    return best


def add_lines(doc, stage_dir):
    """Give each finding of the scan document the line its text first sits on, read from the file the grade holds. The scan does not say a line; a
    finding whose text cannot be found in its file (a masked secret, a text the scan changed) keeps no line, and is shown as 'line not known'. Never a
    guessed number: the line is where the text is found, or nothing."""
    results = doc.get("file_results") if isinstance(doc, dict) else None
    if not isinstance(results, list):
        return doc
    for entry in results:
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str) or not isinstance(entry.get("findings"), list):
            continue
        rel = entry["file"]
        full = os.path.join(os.fspath(stage_dir), *rel.split("/"))
        text = None
        for f in entry["findings"]:
            if not isinstance(f, dict) or (isinstance(f.get("line"), int) and not isinstance(f.get("line"), bool) and f["line"] > 0):
                continue
            if text is None:
                try:
                    if os.path.islink(full) or not _inside(os.path.realpath(full), os.path.realpath(os.fspath(stage_dir))):
                        text = ""
                    else:
                        with open(full, "rb") as fh:
                            text = fh.read(SCAN_FILE_BYTES + 1).decode("utf-8", errors="replace").replace("\r\n", "\n").lower()
                except (OSError, ValueError):
                    text = ""
            found = None
            for cand in _text_candidates(f):
                at = text.find(cand.lower())
                if at >= 0:
                    found = text.count("\n", 0, at) + 1
                    break
            if found is None:
                found = _line_of_window(text, f)
            if found is not None:
                f["line"] = found
    return doc


def guard_state(doctor_doc):
    """Map a `doctor --json` document to a guard state.

    A source that doctor could not open is not a server and not a guard: it never counts as one. With nothing
    readable the state is 'unchecked'. Every readable server wrapped: 'verified' when the route passed its
    live check, else 'unverified'. Any server reached directly: 'none'. A server whose route is not known, and no server
    reached directly: 'route_unknown'. A source that could not be read, with no server reached directly: 'unchecked'.
    """
    if not isinstance(doctor_doc, dict):
        return "unchecked"
    inventory = doctor_doc.get("inventory")
    aggregate = doctor_doc.get("aggregate")
    if not isinstance(inventory, list) or not isinstance(aggregate, str):
        return "unchecked"
    entries = [e for e in inventory if isinstance(e, dict) and not (e.get("name") is None and e.get("detail") == "source could not be read")]
    unread = len(inventory) - len(entries)
    if not entries:
        return "unchecked" if unread else "not_present"
    states = {e.get("state") for e in entries}
    if "DIRECT" in states:
        return "none"                          # a server reached directly is a fact whatever else could not be read
    if unread:
        return "unchecked"                     # a source that could not be read may hold any server: nothing is said about the machine
    if states == {"WRAPPED"}:
        return "verified" if aggregate == "ROUTE_VERIFIED" else "unverified"
    return "route_unknown"                     # a server whose route is not known is neither wrapped nor reached directly: said so, not printed as wrapped


# The receipts exit codes that mean the chain itself failed, as opposed to a log we could not open.
_CHAIN_FAIL_CODES = frozenset({
    "HASH_LINK_MISMATCH", "SEQUENCE_GAP", "SIGNATURE_INVALID", "TRUNCATED_RECORD", "NONCANONICAL_BYTES",
    "CONTEXT_MISMATCH", "CHECKPOINT_MISMATCH", "EXPECTED_CHECKPOINT_MISSING", "MISSING_GENESIS",
    "SEGMENT_MISSING", "LOG_MISSING"})


def evidence_state(returncode, stdout):
    """Map `receipts --verify` to an evidence state. Exit 1 is 'broken' only when a chain code is named."""
    text = stdout or ""
    if "NO_LOG" in text:
        return "no_log"
    if returncode == 0:
        return "verified"
    if returncode == 3:
        return "limit"
    if returncode == 1 and "PATH_UNREADABLE" not in text and any(c in text for c in _CHAIN_FAIL_CODES):
        return "broken"
    return "unchecked"


def collect_machine(runner=_run):
    """{"guard": ..., "evidence": ...}; each is 'unchecked' when its check does not finish."""
    guard = "unchecked"
    try:
        cp = runner(_child("doctor", "--json"), DOCTOR_TIMEOUT_S)
        guard = guard_state(json.loads(cp.stdout))
    except (subprocess.TimeoutExpired, OSError, ValueError):
        guard = "unchecked"
    evidence = "unchecked"
    try:
        cp = runner(_child("receipts", "--verify"), RECEIPTS_TIMEOUT_S)
        evidence = evidence_state(cp.returncode, cp.stdout)
    except (subprocess.TimeoutExpired, OSError):
        evidence = "unchecked"
    return {"guard": guard, "evidence": evidence}


class MachineAside:
    """collect_machine on a thread of its own, begun when this is made; `answer` waits for it and gives what it gave, or raises what it raised.
    The thread is not a daemon: a run that stops before it asks for the answer still lets the check end and take its working folder away."""

    def __init__(self):
        self._given = self._raised = None
        self._thread = threading.Thread(target=self._ask)
        self._thread.start()

    def _ask(self):
        try:
            self._given = collect_machine()
        except BaseException as exc:                    # handed to the caller, who meets it where the check used to stand
            self._raised = exc

    def answer(self):
        self._thread.join()
        if self._raised is not None:
            raise self._raised
        return self._given
