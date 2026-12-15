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

import errno
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from . import child_env
from . import grade as _grade

MAX_FILE_BYTES = 2 * 1024 * 1024           # an instruction file is read in part up to this
SCAN_FILE_BYTES = 1_000_000                # the scan's own limit: a file over it is never scanned, so it is listed here
MAX_FILES = 2000
MAX_TOTAL_BYTES = 256 * 1024 * 1024
CHECK_SECONDS_TOTAL = 90.0       # all the time the long files of one run may take in the check child processes together
SCAN_TIMEOUT_S = 900
DOCTOR_TIMEOUT_S = 120
RECEIPTS_TIMEOUT_S = 60
_PRUNE = frozenset(_grade.PRUNED_FOLDERS)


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
    __slots__ = ("counts", "skipped", "links", "unreadable", "excluded", "checks", "notes", "not_graded", "total_bytes", "check_seconds", "read_files", "checks_read", "orders", "orders_seconds", "not_finished", "inspected", "finished_other", "cut_lists", "renamed", "aliases", "recorded", "cut_files")

    def __init__(self):
        from . import grade_checks as _gc
        self.counts = {name: 0 for name in _grade.FILE_SECTIONS}
        # The five named checks over the instruction files, read from the bytes in hand: {key: {file: [lines]}},
        # or None for a check this build does not have or that failed to run (that is never a pass).
        have = _gc.available()
        keys = _gc.enabled_keys()
        self.checks = {k: ({} if k in have else None) for k in keys}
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


def _read_bounded(source, limit, partial=False):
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
            return b"".join(chunks)[:limit], (st.st_dev, st.st_ino), True
        return b"".join(chunks), (st.st_dev, st.st_ino), False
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


def _record_lines(st_out, key, rel, lines, notes=False, cap=None):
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
    if cut:
        st_out.cut_lists.add((bool(notes), key, rel))
        st_out.cut_files.add(rel)                           # the file was read to the end; only the list of its failing lines is cut, and the row says "at least"
    if lines:
        (st_out.notes if notes else st_out.checks)[key][rel] = lines
    return cut


def _run_checks(st_out, rel, data):
    from . import grade_checks as _gc
    left = CHECK_SECONDS_TOTAL - st_out.check_seconds
    began = time.monotonic()
    results = _gc.run_checks(data.decode("utf-8", errors="replace"), rel, seconds=max(0.0, min(_gc.CHILD_SECONDS, left)))
    if len(data) > _gc.CHILD_FROM_CHARS:
        st_out.check_seconds += time.monotonic() - began
    over_budget = False
    timed_out = False
    broke = False
    finished = False
    st_out.checks_read.update(_gc.enabled_keys())
    for key in _gc.enabled_keys():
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
                _record_lines(st_out, key, rel, lines)
    if finished:
        st_out.inspected += 1
    if timed_out:
        st_out.not_graded.append((rel, "checks_timed_out"))
        return
    if over_budget:
        # A check that stopped is not a pass: the file is listed as not fully graded (the letter is capped), and the
        # other checks keep what they found on it.
        st_out.not_graded.append((rel, "checks_stopped"))
        return
    if broke:
        st_out.not_graded.append((rel, "check_not_finished"))
        return
    text = data.decode("utf-8", errors="replace")
    for key, lines in _gc.run_notes(text, {k: v for k, v in results.items() if isinstance(v, list)}).items():
        if st_out.checks.get(key) is not None:
            _record_lines(st_out, key, rel, lines, notes=True)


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


_OTHER_PLACES = frozenset({"commands", "agents", "hooks", "rules", "prompts"})      # places whose own subfolders are read at any depth, whatever they are called


def _inside_a_real_skill(parts):
    """True when the folder (its parts) sits inside a skill folder of a tool: a folder called `skills` with no commands, agents, hooks, rules
    or prompts folder above it. A folder that is only called skills inside one of those places is a folder of that place, not a skill folder,
    so both layouts of a command folder are read the same."""
    low = [p.lower() for p in parts]
    return any(low[i - 1] == "skills" and not _OTHER_PLACES.intersection(low[:i - 1]) for i in range(1, len(parts)))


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
    return name in _STORES and _inside_a_real_skill(parts)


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
    for here, dirs, files in os.walk(full_d, followlinks=False, onerror=on_error):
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
            if _grade.section_of(rel) is None:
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


ORDER_SECONDS_TOTAL = 60


def _run_orders(st_out, rel, data):
    """A plain order to drop the earlier instructions that also hands over a secret or acts without asking, found in an instruction file."""
    from . import grade_checks as _gc
    from . import grade_orders as _go
    left = ORDER_SECONDS_TOTAL - st_out.orders_seconds
    if left <= 0:
        st_out.not_graded.append((rel, "checks_timed_out"))
        return
    began = time.monotonic()
    try:
        text = data.decode("utf-8", errors="replace")
        found = _go.find_orders(text, _gc.fold_text(text), seconds=max(1.0, min(10.0, left)))
    except _go.OrderBudget:
        st_out.not_graded.append((rel, "checks_stopped"))
        return
    except (TimeoutError, MemoryError, RecursionError):
        st_out.not_graded.append((rel, "checks_timed_out"))
        return
    finally:
        st_out.orders_seconds += time.monotonic() - began
    if found:
        st_out.orders[rel] = found


def _run_script_check(st_out, rel, data):
    """A download that a skill's or a hook's script runs is a fetch and run, whatever a prose line would be."""
    from . import grade_checks as _gc
    if st_out.checks.get("fetch_and_run") is None:
        return
    st_out.checks_read.add("fetch_and_run")
    try:
        lines = _gc.script_fetch_and_run(data.decode("utf-8", errors="replace"))
    except Exception:
        st_out.not_finished["fetch_and_run"].add(rel)    # it broke on this file: not a pass, and nothing else is dropped
        st_out.not_graded.append((rel, "check_not_finished"))
        return
    if lines:
        have = st_out.checks["fetch_and_run"].get(rel, [])
        st_out.checks["fetch_and_run"][rel] = sorted(set(have) | set(lines))
    if _gc.script_read_in_part(data.decode("utf-8", errors="replace")):
        st_out.not_graded.append((rel, "read_in_part"))   # a line or a count of lines past what the reader reads: said, not silent
        st_out.skipped += 1
    else:
        st_out.finished_other += 1                        # the script check finished on this file


def _run_config_check(st_out, rel, data):
    """What a settings file, a tool-server list or a Codex config lets run, read from the file itself: the same checks, by file."""
    from . import grade_checks_config as _cc
    st_out.checks_read.update(_cc.CONFIG_KEYS)
    try:
        found = _cc.read_config(rel, data.decode("utf-8", errors="replace"))
    except Exception:
        for key in _cc.CONFIG_KEYS:
            if st_out.checks.get(key) is not None:
                st_out.not_finished[key].add(rel)         # it broke on this file: not a pass, and nothing else is dropped
        st_out.not_graded.append((rel, "check_not_finished"))
        return
    for key, lines in found.items():
        if st_out.checks.get(key) is None:
            continue                                      # a check this build does not have, or one that did not run
        # A cut list of lines is recorded as a floor (cut_files); it says nothing about whether the reader finished the file,
        # so the two checks below run whether or not a list was cut.
        _record_lines(st_out, key, rel, sorted(set(st_out.checks[key].get(rel, [])) | set(lines)), cap=_cc.MAX_LINES)
    if _cc.read_in_part(data.decode("utf-8", errors="replace"), rel):
        st_out.not_graded.append((rel, "read_in_part"))   # a string or a nesting past what the reader follows: said, not silent
        st_out.skipped += 1
    else:
        st_out.finished_other += 1                        # the config check finished on this file


def grade_arguments(staged):
    """The keyword arguments `grade.grade` takes from a staged folder, in one place: the grade command and the receiver's repeat both call it, so an
    input added to the grade cannot reach one caller and not the other."""
    return {"staged": staged.counts, "files_skipped": staged.skipped, "links_left_out": staged.links, "files_unreadable": staged.unreadable,
            "excluded": staged.excluded, "checks": staged.checks, "notes": staged.notes, "checks_read": staged.checks_read,
            "not_graded": staged.not_graded, "files_read": staged.read_files, "orders": staged.orders, "not_finished": staged.not_finished,
            "inspected": staged.inspected, "finished_other": staged.finished_other, "cut_lists": frozenset(staged.cut_lists)}


def stage_files(root, dest, exclude=(), observe_only=False):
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
    root = os.fspath(root)
    root_real = os.path.realpath(root)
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

    empties = []
    for here, dirs, files in os.walk(root, followlinks=False, onerror=on_error):
        rel_here = os.path.relpath(here, root).replace(os.sep, "/")
        here_rel = "" if rel_here == "." else rel_here
        if here_rel and len(empties) < MAX_EMPTY_FOLDERS:
            try:
                if _is_empty_folder(here, dirs, files):
                    empties.append(here_rel)
            except OSError:
                pass                                          # a folder that cannot be looked at is named by the walk's own error row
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
                st_out.links += 1
                st_out.not_graded.append((rel_d, "folder_link"))
                continue
            if _left_out_here(here_rel, d):
                _name_left_out_folder(st_out, full_d, rel_d, root, in_place=_agent_place(here_rel))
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
            section = _grade.section_of(rel)
            if section is None:
                if _grade.is_ignore_list(rel):
                    st_out.not_graded.append((rel, "ignore_list"))
                continue
            if exclude:
                hit = _excluded(rel, exclude)
                if hit:
                    used |= hit
                    st_out.not_graded.append((rel, "excluded_file"))      # an agent file left out by the owner counts like a failed one
                    continue

            def left(reason, counter=None):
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
                continue
            if stat.S_ISLNK(lst.st_mode):
                real = os.path.realpath(full)
                if not _inside(real, root_real):
                    left("link_outside", "links")
                    continue
                rel_real = os.path.relpath(real, root_real).replace(os.sep, "/")
                if _through_left_out_name(rel_real) or (exclude and _excluded(rel_real, exclude)):
                    left("link_left_out_folder", "links")
                    continue
                if not os.path.isfile(real):
                    left("link_broken", "links")
                    continue
                source = real
            if taken >= MAX_FILES:
                left("past_file_limit", "skipped")
                continue
            if st_out.total_bytes >= MAX_TOTAL_BYTES:
                left("past_size_budget", "skipped")
                continue
            use_checks = _grade.checked_by_checks(rel)
            use_scan = section != "instructions_skills"
            limit = SCAN_FILE_BYTES if use_scan else MAX_FILE_BYTES
            try:
                got = _read_bounded(source, limit, partial=use_checks)
            except OSError:
                left("unreadable", "skipped")
                continue
            if got is None:
                left("too_large" if os.path.isfile(source) else "unreadable", "skipped")
                continue
            data, ident, truncated = got
            try:
                again = os.stat(os.path.realpath(source))
            except OSError:
                left("changed_while_read", "skipped")
                continue
            if (again.st_dev, again.st_ino) != ident or not _inside(os.path.realpath(source), root_real):
                left("changed_while_read", "skipped")
                continue
            st_out.total_bytes += len(data)
            st_out.read_files.append((rel, section, hashlib.sha256(data).hexdigest()))
            if _is_pointer_text(data):
                left("pointer_text", "skipped")              # the real content is kept elsewhere: nothing here to grade
                taken += 1
                continue
            if use_checks and _is_not_text(data):
                left("not_text", "skipped")                  # a UTF-16 or UTF-32 file, or one with NUL bytes: the checks cannot read it, so it is named
                taken += 1
                continue
            if observe_only:
                if use_scan and truncated:
                    left("too_large", "skipped")
                elif not use_scan and truncated:
                    left("read_in_part", "skipped")
                taken += 1
                continue
            if use_checks:
                # The five checks read it from the bytes in hand. An instruction file is not copied; a prompt file or a
                # rules file under the config rules is read here and also copied for the scan.
                _run_checks(st_out, rel, data)
                st_out.counts["instructions_skills"] += 1
                if section == "instructions_skills":
                    _run_orders(st_out, rel, data)
            elif _grade.is_script(rel):
                _run_script_check(st_out, rel, data)
            elif _grade.is_config_file(rel):
                _run_config_check(st_out, rel, data)
            if use_scan:
                if truncated:
                    left("too_large", "skipped")             # the scan reads no more than its own limit: not copied, listed
                else:
                    copy_as = copy_name(dest, rel, root, st_out.aliases)
                    try:
                        _write_new(os.path.join(dest, *copy_as.split("/")), data)
                        if copy_as != rel:
                            st_out.renamed[copy_as] = rel
                    except OSError:
                        left("unreadable", "skipped")
                        continue
                    st_out.counts[section] += 1
            elif truncated:
                left("read_in_part", "skipped")
            taken += 1
    st_out.excluded = len(used)
    _name_unfetched_submodules(st_out, root, empties, len(empties) >= MAX_EMPTY_FOLDERS)
    return st_out


_POINTER_FIRST = b"version https://git-lfs.github.com/spec/v1"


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
        for part in parts:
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
                return "skip" if os.path.isdir(here) else "empty"      # a link to a folder is the walk's own row; a link to nothing or to a file leaves nothing at the path
            if not stat.S_ISDIR(mode):
                return "empty"
        return "held" if any(n != ".git" for n in os.listdir(here)) else "empty"
    except OSError:
        return "skip"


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
            st_out.not_graded.append((".gitmodules", "read_in_part"))
            st_out.skipped += 1
        for rel in empties:
            st_out.not_graded.append((rel, "submodule_empty_unsure"))
        return
    if unfollowed:
        st_out.not_graded.append((".gitmodules", "submodule_path_unfollowed"))    # the rest of the list is read; the path that cannot be followed is named, never dropped
    if truncated or cut:
        st_out.not_graded.append((".gitmodules", "read_in_part"))
        st_out.skipped += 1
    seen = set()
    for parts in followed:
        rel = "/".join(parts)
        if rel in seen:
            continue
        seen.add(rel)
        if _folder_state(root, parts) == "empty":
            st_out.not_graded.append((_grade.capped(rel, _grade.MAX_SHOWN_PATH), "submodule_empty"))        # a path no folder can have is printed cut, as other long names are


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
    have = set(staged.not_graded)
    added = [p for p in scanner_skips(scan) if p not in have]
    staged.not_graded.extend(added)
    return len(added)


def run_scan(stage_dir, runner=_run, renamed=None):
    """The scan document for the staged folder; `renamed` is Staged.renamed, so a file copied under another folder name is named as it is."""
    cmd = _child("scan", "--dir", os.fspath(stage_dir), "--json")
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
    return restore_names(doc, renamed)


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
