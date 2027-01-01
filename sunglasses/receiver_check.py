"""The receiver's check: is the folder in front of me the one the signed report was made from?

`sunglasses verify REPORT --folder DIR` first checks the report's signature, as it always does. When that holds it calls
`compare` here. The report carries the list of every file the grade read (name, section, sha256 of the bytes it read), one
digest over all of them, the list of agent files it did not grade, one digest over that list, and the flags the run was made
with. This reads the folder with the grade's own selection and hashing, and says which files changed, are gone, are no longer
graded, or are new agent files the report does not list.

It is a compare and not a new grade: no scan, no check, no letter, no licence and no key, and nothing is written. The grade's
file selection and hashing are shared; its content checks are not run.

Three rules the file follows.
  1. The folder is walked by the grade's own rules, never by the report: no path is opened because a report names it.
  2. Every member of the report is someone else's text, signature or not. A list the grade could not have written (a name
     twice, a list out of order, a count or a digest that does not agree with the list beside it, a reason the grade does not
     know) is refused; it is never repaired.
  3. "The same" is said only about what was compared. What could not be compared is a limit with its own row, never a quiet pass.

Only names and fixed words are printed, never a line of a file. A name from the report or from the folder is written through the
grade's display-safe form and cut to one terminal line for the screen; the full name is what is compared.

Exit codes of the command stay those of `verify`: a difference is 1, a folder or report that cannot be compared is 2, and a match
keeps the code the signature check gave. A match with a limit is 3 (1 with --strict).
"""
from __future__ import annotations

import itertools
import hashlib
import itertools
import json
import os
import re
import stat
import tempfile
import unicodedata

from . import grade as _grade
from . import grade_inputs as _inputs
from . import grade_provenance as _gp
from . import attest as _attest

MATCH, DIFFER, CANNOT, LIMIT = 0, 1, 2, 3
MAX_NAMES_SHOWN = 50
MAX_NAME_COLUMNS = 48
MAX_NAME_CHARS = 4096
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_UNESCAPE = re.compile(r"\\(?:(\\)|(n)|(r)|(t)|x([0-9a-f]{2})|u([0-9a-f]{4})|U([0-9a-f]{8}))")
_PROVENANCE = ("graded_folder", "rule_set_digest", "rule_set_flags", "date_given_by_hand")


class Result:
    __slots__ = ("code", "lines")

    def __init__(self, code, lines):
        self.code, self.lines = code, tuple(lines)


class _Refuse(Exception):
    """The report (or the folder) cannot be compared; the text says why in fixed words."""


def _cannot(why):
    return Result(CANNOT, ["The folder was not compared: " + why])


# ------------------------------------------------------------------------------------------------------ names on screen

_BLANKS = frozenset((0x00AD, 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180E, 0x2800, 0x3164, 0xFFA0))
_TURNS = frozenset(("R", "AL", "AN", "RLE", "RLO", "RLI", "LRE", "LRO", "LRI", "FSI", "PDF", "PDI"))


def _escape(ch):
    code = ord(ch)
    return "\\u%04x" % code if code <= 0xFFFF else "\\U%08x" % code


def _columns(text):
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def _plain_to_see(text):
    """Every blank that is not one plain space between two visible characters, every character with no shape of its own and
    every letter that makes a terminal change direction is written as an escape, so a name cannot pad or draw a row."""
    out = []
    for i, ch in enumerate(text):
        if ch == " ":
            alone = 0 < i < len(text) - 1 and text[i - 1] != " " and text[i + 1] != " "
            out.append(ch if alone else _escape(ch))
        elif (unicodedata.category(ch) in ("Zs", "Zl", "Zp", "Cf", "Cc", "Co", "Cn", "Cs") or ord(ch) in _BLANKS
              or unicodedata.bidirectional(ch) in _TURNS):
            out.append(_escape(ch))
        else:
            out.append(ch)
    return "".join(out)


def shown(name):
    """A name for the terminal, from the display-safe form the report and the grade use. Cut in the middle, with a short hash
    of the whole name, so a line stays on one terminal line; the full name is what is compared, never this."""
    if not isinstance(name, str):
        return "(not a name)"
    safe = _plain_to_see(name)
    if _columns(safe) <= MAX_NAME_COLUMNS:
        return safe
    head, tail, used = [], [], 0
    for ch in safe:
        if used + _columns(ch) > 20:
            break
        head.append(ch)
        used += _columns(ch)
    used = 0
    for ch in reversed(safe):
        if used + _columns(ch) > 12:
            break
        tail.append(ch)
        used += _columns(ch)
    mark = hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()[:8]
    return "%s...%s [%s]" % ("".join(head), "".join(reversed(tail)), mark)


def _from_display(text):
    """The name behind a display-safe form, or None when the text is not a whole display-safe form."""
    out, at = [], 0
    for m in _UNESCAPE.finditer(text):
        if "\\" in text[at:m.start()]:
            return None
        out.append(text[at:m.start()])
        if m.group(1):
            out.append("\\")
        elif m.group(2):
            out.append("\n")
        elif m.group(3):
            out.append("\r")
        elif m.group(4):
            out.append("\t")
        else:
            try:
                out.append(chr(int(m.group(5) or m.group(6) or m.group(7), 16)))
            except (ValueError, OverflowError):
                return None
        at = m.end()
    if "\\" in text[at:]:
        return None
    out.append(text[at:])
    back = "".join(out)
    return back if _grade.display_name(back) == text else None


def _name_lines(kind, names, extra=None, limit=MAX_NAMES_SHOWN):
    out = []
    for name in names[:limit]:
        out.append("  %-20s %s" % (kind, shown(name)))
        if extra and name in extra:
            out.append("    " + extra[name])
    if len(names) > limit:
        out.append("  %-20s and %d more" % (kind, len(names) - limit))
    return out


def _pair_lines(kind, pairs, limit=MAX_NAMES_SHOWN):
    out = []
    for name, reason in pairs[:limit]:
        out.append("  %-20s %s" % (kind, shown(name)))
        out.append("    " + _grade.NOT_GRADED_REASONS[reason][1])
    if len(pairs) > limit:
        out.append("  %-20s and %d more" % (kind, len(pairs) - limit))
    return out


def _fold(name):
    return unicodedata.normalize("NFKC", name).casefold()


def _fold_map(names):
    out = {}
    for name in names:
        out.setdefault(_fold(name), []).append(name)
    return out


def _twin_note(name, fold_map):
    for other in fold_map.get(_fold(name), ()):
        if other != name:
            return "twin by case or form: " + shown(other)
    return None


# ------------------------------------------------------------------------------------------------------- the report

def _is_count(value):
    return type(value) is int and value >= 0


def _plain_name(name):
    """A name as the grade writes it: a whole display-safe form of a relative path."""
    if not isinstance(name, str) or not name or len(name) > MAX_NAME_CHARS:
        return False
    real = _from_display(name)
    return real is not None and real != "" and not _grade._bad_path(real)


def files_digest(entries):
    return hashlib.sha256(_grade._canonical([[e["file"], e["section"], e["sha256"]] for e in entries]).encode("utf-8")).hexdigest()


def _ng_total(pairs):
    """The count the grade writes for a not-graded list: its distinct names, plus the files a cut list stands for."""
    return len({n for n, _r in pairs}) + _grade._names_not_listed(pairs)


def pairs_digest(pairs):
    return hashlib.sha256(_grade._canonical([[n, r] for n, r in pairs]).encode("utf-8")).hexdigest()


class _Lists:
    __slots__ = ("files", "count", "unshown", "digest", "ng", "ng_count", "ng_unshown", "ng_digest")


def read_lists(doc):
    """The report's two lists, checked to the shape the grade writes. Raises _Refuse with fixed words."""
    files = doc.get("files_read")
    if files is None:
        raise _Refuse("the report lists no files (it was made from a saved scan, or by a version that listed none)")
    shape = _Refuse("the report's file list is not one this tool's grade writes")
    if not isinstance(files, dict) or set(files) != {"count", "files", "files_not_shown", "digest"}:
        raise shape
    out = _Lists()
    out.count, out.unshown, out.digest = files["count"], files["files_not_shown"], files["digest"]
    shown_files = files["files"]
    if not (_is_count(out.count) and _is_count(out.unshown) and isinstance(shown_files, list)
            and isinstance(out.digest, str) and _SHA256.match(out.digest)) or len(shown_files) > _grade.MAX_FILES_READ_SHOWN:
        raise shape
    entries, seen = [], set()
    for item in shown_files:
        if (not isinstance(item, dict) or set(item) != {"file", "section", "sha256"} or not _plain_name(item["file"])
                or item["section"] not in _grade.FILE_READ_SECTIONS or not (isinstance(item["sha256"], str) and _SHA256.match(item["sha256"]))
                or item["file"] in seen):
            raise shape
        seen.add(item["file"])
        entries.append({"file": item["file"], "section": item["section"], "sha256": item["sha256"]})
    if [(e["file"], e["sha256"], e["section"]) for e in entries] != sorted((e["file"], e["sha256"], e["section"]) for e in entries):
        raise shape
    if out.count != len(entries) + out.unshown:
        raise _Refuse("the report's file list does not agree with the count written beside it")
    if not out.unshown and files_digest(entries) != out.digest:
        raise _Refuse("the report's file list does not agree with the digest written beside it")
    out.files = entries

    ng = doc.get("not_graded")
    ng_shape = _Refuse("the report's not-graded list is not one this tool's grade writes")
    if not isinstance(ng, dict) or set(ng) - {"count_at_least"} != {"count", "files", "files_not_shown", "digest", "folders"}:
        raise ng_shape
    if "count_at_least" in ng and ng["count_at_least"] is not True:          # written only when the count is a lower bound, and then it is true
        raise ng_shape
    out.ng_count, out.ng_unshown, out.ng_digest = ng["count"], ng["files_not_shown"], ng["digest"]
    folders = ng["folders"]
    items = ng["files"]
    if not (_is_count(out.ng_count) and _is_count(out.ng_unshown) and _is_count(folders) and isinstance(items, list) and len(items) <= _grade.MAX_NOT_GRADED_SHOWN
            and isinstance(out.ng_digest, str) and _SHA256.match(out.ng_digest)):
        raise ng_shape
    pairs = []
    for item in items:
        if (not isinstance(item, dict) or set(item) != {"file", "reason", "why"} or not _plain_name(item["file"])
                or not isinstance(item["reason"], str) or item["reason"] not in _grade.NOT_GRADED_REASONS
                or not _grade.why_is_written(item["reason"], item["why"])):
            raise ng_shape
        pairs.append((item["file"], item["reason"]))
    if pairs != _grade.not_graded_order(pairs):                         # the grade's own order: cut summaries first, then the rest sorted
        raise ng_shape
    shown_folders = len({n for n, r in pairs if r in _grade._FOLDER_REASONS})
    if out.ng_unshown == 0:
        agree = out.ng_count == _ng_total(pairs) and folders == shown_folders
    else:                          # only part of the list is shown: the digest over all of it is what is compared; the count can only be bounded
        shown = len({n for n, _r in pairs})
        agree = (shown <= out.ng_count <= _ng_total(pairs) + out.ng_unshown * (1 + _inputs.MAX_COUNTED_PAST_CUT)
                 and shown_folders <= folders <= out.ng_count)
    if not agree:
        raise _Refuse("the report's not-graded list does not agree with the count written beside it")
    if not out.ng_unshown and pairs_digest(sorted(pairs)) != out.ng_digest:
        raise _Refuse("the report's not-graded list does not agree with the digest written beside it")
    out.ng = pairs
    return out


def read_patterns(doc):
    """The left-out patterns of the run that made the report, exactly. Raises _Refuse when the report does not hold them all
    or what it holds contradicts itself."""
    if any(key not in doc for key in _PROVENANCE):
        raise _Refuse("the report does not carry the members that say how it was made")
    try:
        _grade._clean_provenance({key: doc[key] for key in _PROVENANCE})
    except _grade.GradeInputError:
        raise _Refuse("a member of the report that says how it was made is not one this tool's grade writes")
    flags = doc["rule_set_flags"]
    if flags["from_scan"]:
        raise _Refuse("the report was made from a saved scan, not from a folder")
    count, shown_patterns = flags["exclude_count"], flags["exclude"]
    if count > _gp.MAX_EXCLUDE:
        raise _Refuse("the report was made with more left-out patterns than it holds, so the walk here cannot leave out the same paths")
    if count != len(shown_patterns):
        raise _Refuse("the report's left-out patterns do not agree with their count")
    real = []
    for text in shown_patterns:
        if len(text) > _gp.MAX_EXCLUDE_CHARS:
            raise _Refuse("a left-out pattern in the report is not written the way the grade writes one")
        back = _from_display(text)
        if back is None:
            if len(text) == _gp.MAX_EXCLUDE_CHARS:          # the grade cut a long pattern here, perhaps inside an escape: said in the true words
                raise _Refuse("a left-out pattern in the report is longer than the report writes whole, so it cannot be repeated exactly")
            raise _Refuse("a left-out pattern in the report is not written the way the grade writes one")
        real.append(back)
    real = sorted(set(real))
    digest = hashlib.sha256(json.dumps(real, ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest()
    if digest != flags["exclude_digest"] or len(real) != count:
        # A pattern written at the full length may have been cut when it was written; the digest is what says it was not.
        if any(len(text) == _gp.MAX_EXCLUDE_CHARS for text in shown_patterns):
            raise _Refuse("a left-out pattern in the report is longer than the report writes whole, so it cannot be repeated exactly")
        raise _Refuse("the report's left-out patterns do not agree with the digest written beside them")
    return tuple(real)


# ------------------------------------------------------------------------------------------------------- the folder

def walk(root, exclude=()):
    """(read entries, not-graded pairs, staged) as the grade's own selection and hashing see `root`. Nothing is checked or written."""
    staged = _inputs.stage_files(root, None, exclude=exclude, observe_only=True)
    entries = _grade._clean_files_read(staged.read_files)
    pairs = _grade._clean_not_graded(staged.not_graded)
    return entries, pairs, staged


# Reasons only a run can make: the checks (or the scan) ran on the file and stopped, ran out of time, broke, or cut a line. The receiver's
# walk runs none of them, so it never writes these; they are compared only when the grade is repeated (--regrade).
_RUN_MADE = frozenset(("scanner_skip", "checks_stopped", "checks_timed_out", "check_not_finished", "list_timed_out", "later_lines_unread"))
NOT_COMPARED = "not compared without --regrade"
AT_LEAST = re.compile(r"\(at least [0-9]+ more agent files, not named\)")      # the grade writes this into a name whose count stopped at its ceiling


def _run_made(pair, walk_pairs):
    """True for a not-graded entry of the report that only a run of the checks or the scan can make. A script or configuration file read
    only in part is one when the receiver's own walk does not cut it too (the walk cuts a file only by size)."""
    name, reason = pair
    if reason in _RUN_MADE:
        return True
    return reason == "read_in_part" and pair not in walk_pairs and (_grade.is_script(name) or _grade.is_config_file(name))


def _order_key(pair):
    """Where a pair stands in the grade's one order (`not_graded_order`): the cut summaries first, then the rest, each sorted."""
    return (0 if pair[1] in _grade._CUT_REASONS else 1, pair)


def _differs_in_the_shown_part(report_ng, here_set, run_made, pairs, lists):
    """True when what the folder holds disagrees with the names a partly shown list does show: a shown entry the walk would write is not
    here, an entry here sorts inside the shown part and is not in it, or here holds more names than the whole list counts."""
    walk_shown = report_ng - set(run_made)
    if walk_shown - here_set or _ng_total(pairs) > lists.ng_count:
        return True
    last_shown = max(map(_order_key, report_ng), default=None)
    return last_shown is not None and any(_order_key(p) < last_shown for p in here_set - report_ng)


def _row(status, name, text, details=()):
    head = {"ok": "ok     ", "fail": "FAIL   ", "limit": "limit  "}[status]
    return status, [f"{head}{name}: {text}", *details]


def _bytes_now(root, name, section):
    """The digests a file of the folder would be recorded with if it were read now, by the two sizes the grade reads to; none when there is no
    plain file of that name inside the folder."""
    try:
        state, real, mode = _inputs._resolve_inside(os.path.realpath(root), name)
        if state != "ok" or not stat.S_ISREG(mode):
            return set()
        limits = (_inputs.MAX_FILE_BYTES,) if section == "instructions_skills" else (_inputs.SCAN_FILE_BYTES, _inputs.MAX_FILE_BYTES)
        got = [_inputs._read_bounded(real, limit, partial=True) for limit in limits]
    except (OSError, ValueError):
        return set()
    return {hashlib.sha256(g[0]).hexdigest() for g in got if g is not None}


def compare_lists(lists, entries, pairs, new_late=frozenset(), unreached=None, short=False):
    """Rows for files, new files, the digest over all of them and the not-graded list. Pure.

    A clock can leave one side without the files that only later command lines lead to. `new_late` are those files of this run when the report
    says its own run was out of time. `short` is True when this run was out of time; `unreached` then gives, for a name the report has and this
    run did not reach, the digests the file in the folder would be recorded with. What is excused this way is a limit, never a match of that
    file, and a changed content is a difference as always."""
    rows = []
    whole = lists.unshown == 0
    unreached = unreached or {}
    named = set(lists.ng)
    pairs = [p for p in pairs if p[0] not in new_late or p in named]
    far = [p for p in named - set(pairs) if p[0] in unreached]          # left out with a reason by a run that reached it
    if far:
        pairs = sorted(pairs + far, key=_order_key)
    listed = {e["file"]: (e["section"], e["sha256"]) for e in lists.files}
    here = {e["file"]: (e["section"], e["sha256"]) for e in entries}
    here_ng = {}
    for name, reason in pairs:
        here_ng.setdefault(name, []).append(reason)

    differs, missing, not_read, other_section, notes, waiting = [], [], [], [], {}, []
    here_folded = _fold_map(here)
    for name in sorted(listed):
        if name in here:
            if here[name][1] != listed[name][1]:
                differs.append(name)
            elif here[name][0] != listed[name][0]:
                other_section.append(name)
        elif name in here_ng:
            not_read.append(name)
            notes[name] = _grade.NOT_GRADED_REASONS[here_ng[name][0]][1]
        elif name in unreached:
            (waiting if listed[name][1] in unreached[name] else differs).append(name)
        else:
            missing.append(name)
            if len(missing) <= MAX_NAMES_SHOWN:
                twin = _twin_note(name, here_folded)
                if twin:
                    notes[name] = twin
    bad = len(differs) + len(missing) + len(not_read) + len(other_section)
    if bad:
        details = (_name_lines("differs", differs) + _name_lines("missing", missing, notes)
                   + _name_lines("cannot be read here", not_read, notes) + _name_lines("under another section", other_section))
        rows.append(_row("fail", "files", f"{bad} of {len(listed)} listed file(s) differ, are gone, or cannot be read here", details))
    else:
        rows.append(_row("ok", "files", f"all {len(listed) - len(waiting)} listed file(s){' that were reached' if waiting else ''} are here with the same content"))

    late_new = [name for name in sorted(here) if name not in listed and name in new_late]
    extra = [name for name in sorted(here) if name not in listed and name not in new_late]
    held = set(waiting)
    entries = sorted([e for e in entries if e["file"] not in late_new] + [e for e in lists.files if e["file"] in held],
                     key=lambda e: (e["file"], e["sha256"], e["section"]))
    digest_same = files_digest(entries) == lists.digest
    if late_new or waiting or far:
        rows.append(_row("limit", "time", "the time for command lines past the listed ones ran out in one of the two readings: these files were reached in the other one only",
                         _name_lines("reached in one only", sorted(set(waiting + late_new + [name for name, _r in far])))))
    if whole:
        if extra:
            listed_folded = _fold_map(listed)
            new_notes = {n: t for n in extra[:MAX_NAMES_SHOWN] for t in [_twin_note(n, listed_folded)] if t}
            rows.append(_row("fail", "new", f"{len(extra)} agent file(s) here are not in the report", _name_lines("new", extra, new_notes)))
        else:
            rows.append(_row("ok", "new", "no agent file here is missing from the report"))
        rows.append(_row("ok", "all files", "the digest over every file read here is the report's") if digest_same
                    else _row("limit", "all files", "the digest over all files could not be compared: this run did not reach every one") if short and not differs
                    else _row("fail", "all files", "the digest over every file read here is not the report's"))
    else:
        head = f"the report names {len(listed)} of its {lists.count} files"
        if digest_same and len(entries) == lists.count:
            rows.append(_row("ok", "all files", "the digest over all of them is the same here, so the unnamed ones are the same too", (f"  {head}",)))
        elif short and not differs:
            rows.append(_row("limit", "all files", "the digest over all files could not be compared: this run did not reach every one", (f"  {head}",)))
        else:
            rows.append(_row("fail", "all files", "the digest over all of them differs here; a file the report does not name is new, gone or changed",
                             (f"  {head}", f"  {len(entries)} file(s) read here")))

    # The not-graded list: the digest covers all of it, so a cut list is still compared whole.
    report_ng = set(lists.ng)
    here_set = set(pairs)
    ng_same = pairs_digest(pairs) == lists.ng_digest and _ng_total(pairs) == lists.ng_count
    run_made = sorted(p for p in report_ng if _run_made(p, here_set))
    # The walk's own entries and the run-made ones the report names, together, are the report's whole list: the digest and the count
    # say so. A list partly shown whose hidden part holds more run-made entries cannot be told from a changed folder, and is not passed.
    together = sorted(here_set | set(run_made))
    walk_same = pairs_digest(together) == lists.ng_digest and _ng_total(together) == lists.ng_count
    if ng_same:
        rows.append(_row("ok", "not graded", f"the {lists.ng_count} agent file(s) or folder(s) left out are the same here, for the same reasons"))
    elif walk_same and run_made:
        # What a run of the checks or the scan wrote is known only to a run: this comparison starts none.
        rows.append(_row("ok", "not graded", "the agent files left out by the folder walk are the same here, for the same reasons"))
        rows.append(_row("limit", "not graded", f"{len(run_made)} file(s) the report lists as not graded because of what a check or the scan "
                         f"did were {NOT_COMPARED}; --regrade repeats it",
                         _pair_lines("made by a run", run_made, limit=10)))
    elif lists.ng_unshown and not _differs_in_the_shown_part(report_ng, here_set, run_made, pairs, lists):
        # The digest differs and the report names only the start of its list. What the folder holds agrees with every name the report
        # shows, so the difference is in the part that is not shown: a file gone or new there, or an entry a check or the scan made.
        # Which of those it is cannot be told without repeating the grade, so it is not called a match and not called a difference.
        rows.append(_row("ok", "not graded", "the agent files left out that the report names are the same here, for the same reasons"))
        rows.append(_row("limit", "not graded", f"the report names {len(report_ng)} of its {lists.ng_count} not-graded entries; "
                         f"the rest differs from what is here, or was made by a check or the scan: {NOT_COMPARED}; --regrade repeats it"))
    else:
        details = []
        if not lists.ng_unshown:
            details += _pair_lines("only here", sorted(here_set - report_ng)) + _pair_lines("only in the report", sorted(report_ng - here_set))
        else:
            details += [f"  the report names {len(report_ng)} of its {lists.ng_count}; {len(pairs)} here"]
            details += _pair_lines("here, not in the named", sorted(here_set - report_ng)[:10], limit=10)
        rows.append(_row("fail", "not graded", "the agent files left out here are not the ones the report names", details))
    stopped = sorted(p for p in (report_ng | here_set) if p[1] in _grade._CUT_REASONS and AT_LEAST.search(p[0]))
    if stopped and not any(status == "fail" for status, _l in rows):
        # The count of the names past the list cut stops at a ceiling, and a name after the stop is neither counted nor hashed: the digest
        # agreeing here says nothing about it, so the folder is not said to match whole, with or without --regrade (the grade counts the same way).
        rows.append(_row("limit", "not graded", "the count stopped here: a file past the stop in a folder named below is neither counted nor compared",
                         _pair_lines("count stopped", stopped, limit=10)))
    unread = sorted(p for p in pairs if _grade.NOT_GRADED_REASONS[p[1]][0] != "excluded")
    if unread:
        details = [f"  {len(unread)} agent file(s) or folder(s) here"] + _pair_lines("not read", unread, limit=10)
        rows.append(_row("limit", "not read", "agent files here are named and were not read; their content is in no report and was not compared", details))
    return rows


def _coverage(entries):
    """One limit line per kind of file that was compared, said from the grade's own constants."""
    kinds = {e["section"] for e in entries}
    lines = []
    if "instructions_skills" in kinds:
        lines.append(f"an instruction file is compared by its first {_inputs.MAX_FILE_BYTES // (1024 * 1024)} MiB; a change after that is not seen")
    if kinds - {"instructions_skills"}:
        lines.append(f"a configuration or script file is compared by the part the grade read, at most {_inputs.SCAN_FILE_BYTES:,} bytes; "
                     "a file past that was left out and is named as not read")
    return lines


_PAID_MEMBERS = frozenset(("paid_format", "pack", "check_fixes", "note_fixes", "findings_all", "findings_not_shown", "guidance"))


def _same_json(a, b):
    """Equal as JSON text: `true` where the grade writes 1 is not equal."""
    try:
        return (json.dumps(a, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
                == json.dumps(b, sort_keys=True, ensure_ascii=True, separators=(",", ":")))
    except (TypeError, ValueError, RecursionError):
        return False


def _machine_input(doc):
    """The two states the grade takes from the maker's machine, accepted only as the grade writes them."""
    machine = doc.get("machine")
    if machine is None:
        return None
    try:
        guard, evidence = machine["runtime_guard"]["state"], machine["evidence"]["state"]
    except (TypeError, KeyError, IndexError):
        raise _Refuse("the machine member of the report is not one this tool's grade writes")
    if not (isinstance(guard, str) and isinstance(evidence, str) and guard in _grade.GUARD_STATES and evidence in _grade.EVIDENCE_STATES):
        raise _Refuse("the machine member of the report is not one this tool's grade writes")
    return {"guard": guard, "evidence": evidence}


def _same_rules(doc):
    from . import __version__
    prov_flags = doc["rule_set_flags"]
    return (doc.get("tool_version") == __version__ and doc["rule_set_digest"] == _gp.rule_set_digest()
            and prov_flags["formula_version"] == _grade.FORMULA_VERSION and doc.get("formula_version") == _grade.FORMULA_VERSION)


# The most distinct reasons one name can carry in the not-graded list, read from where the collector writes them. A file the walk leaves
# out for one reason is written once and goes no further. A file that is read can then carry: the three that say a check did not finish
# (stopped, timed out, broke: each by another check), read in part, too large for the scan, unreadable (the copy for the scan), and the scan's
# own skip. That is seven. A submodule list carries at most two (unsure or an unfollowed path, with read in part). A cut that falls inside one
# name's rows can only happen where that name's rows reach the cut, so the straddle case needs no more padding than this.
_MOST_REASONS_ONE_NAME = 7


def repeated_and_failed(rows, do_regrade):
    """True when the difference was found by the repeated grade (the walk alone found none)."""
    return bool(do_regrade and rows and rows[-1][0] == "fail" and not any(st == "fail" for st, _l in rows[:-1]))


def _cut_list_the_grade_writes(listed):
    """True when the report's not-graded list is a cut list the grade could have written: the shown rows are the first rows of a list the grade
    cuts (its own `_shown_not_graded` is called on the shown rows plus names that sort after them, not copied), and at least one name is left out.
    A report that says its list is cut with fewer rows than the grade shows before it cuts, or rows in another order, is not one."""
    try:
        shown = [(i["file"], i["reason"]) for i in listed["files"]]
        if not shown or not _is_count(listed["files_not_shown"]) or listed["files_not_shown"] < 1:
            return False
        if any(not isinstance(n, str) or r not in _grade.NOT_GRADED_REASONS for n, r in shown):
            return False
        last = "\U0010ffff"
        variants = [[(last, "unreadable")]]
        if len(shown) < _grade.MAX_NOT_GRADED_SHOWN:                 # a name whose rows straddle the cut stays together below it
            pad = _grade.MAX_NOT_GRADED_SHOWN + 1 - len(shown)
            reasons = [r for r in sorted(_grade.NOT_GRADED_REASONS) if r not in _grade._CUT_REASONS]
            if pad <= min(len(reasons), _MOST_REASONS_ONE_NAME):
                variants.append([(last, r) for r in reasons[:pad]])
        return any(list(_grade._shown_not_graded(shown + extra)[0]) == shown for extra in variants)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def _grade_here(doc, root, patterns):
    """This tool's own grade of `root`, made from the report's date, machine states and provenance (the grade is a pure function of them)."""
    from . import __version__
    machine = _machine_input(doc)
    date = doc.get("date")
    if not isinstance(date, str) or not _grade.valid_date(date):
        raise _Refuse("the date of the report is not one this tool's grade writes")
    prov = {key: doc[key] for key in _PROVENANCE}
    flags = prov["rule_set_flags"] if isinstance(prov["rule_set_flags"], dict) else {}
    floor = flags.get("fail_below") if flags.get("fail_below") in _grade.LETTER_ORDER else None
    with tempfile.TemporaryDirectory(prefix="sunglasses-verify-") as stage:
        staged = _inputs.stage_files(root, stage, exclude=patterns)
        scan = _inputs.run_scan(stage, renamed=staged.renamed) if sum(staged.counts.values()) else {"files_scanned": 0, "file_results": []}
        walked = list(staged.not_graded)

        def made(scan_doc):
            # The same steps, in the same order, as the grade command takes; the exit is added the way the command adds it.
            staged.not_graded = list(walked)
            _inputs.add_scanner_skips(staged, scan_doc)
            doc_here = _grade.grade(scan_doc, machine, date=date, tool_version=__version__, **_inputs.grade_arguments(staged), provenance=prov)
            doc_here["exit"] = _grade.exit_facts(doc_here, _grade.with_unread_later(staged.not_graded, staged.waited), floor)
            return doc_here
        mine = made(scan)
        # A file the report itself lists as one the scan did not finish is not taken out: it stays as the report has it.
        listed = doc.get("not_graded")
        listed = {i.get("file") for i in listed.get("files", ()) if isinstance(i, dict) and i.get("reason") == "scanner_skip"} \
            if isinstance(listed, dict) and isinstance(listed.get("files"), list) else set()
        timed = _inputs.time_made_skips(scan) - listed
        # The report names only the first rows of a cut list. A file stopped here that is not among them may be one the report lists past the cut,
        # so it is not taken as finished on the strength of the shown rows: every file stopped here is taken out for the second grade, and the
        # compare asks whether the report is either of the two or holds together between them.
        cut_list = isinstance(doc.get("not_graded"), dict) and _cut_list_the_grade_writes(doc["not_graded"])
        if cut_list:
            timed = _inputs.time_made_skips(scan)
        # What this tool's own unfinished scan put into the grade (a file stopped at a time limit here) is a fact about this run, not about the
        # folder: the same grade with those files taken as finished is kept beside it, so the compare can tell the two apart.
        mine.finished_here = made(_inputs.without_time_made(scan, timed)) if timed else None
        mine.listing_unknown = bool(cut_list and timed)
        return mine


# What an unfinished scan here can explain. A scan that stopped early can only have found LESS than the whole folder holds, so a
# report that says the same or more than this repeat found may be right about the rest of the folder; a report that gives a better value (a better letter,
# a higher score, fewer findings) is already a difference. Every other member is made from the folder alone and is compared as it stands.
_SCAN_FOUND = ("files_with_findings", "findings_total")


def _letter_no_better(theirs, mine):
    return theirs in _grade.LETTER_ORDER and mine in _grade.LETTER_ORDER and _grade.LETTER_ORDER.index(theirs) >= _grade.LETTER_ORDER.index(mine)


_TOP_FINDINGS = 3                     # the grade lists this many findings, the most severe first


def _finding_key(finding):
    return (_grade.SEVERITY_RANK.get(finding.get("severity"), 99), str(finding.get("file")), str(finding.get("id"))) if isinstance(finding, dict) else None


def _listed_or_below_the_cut(finding, listed):
    """A finding of this repeat is in the report's list, or the report's list is full and the finding ranks after its last entry (the report
    names only the top few, so a finding this repeat found that ranks lower is one the report left out, not one it does not have)."""
    if any(_same_json(finding, other) for other in listed):
        return True
    mine, last = _finding_key(finding), _finding_key(listed[-1]) if listed else None
    return len(listed) >= _TOP_FINDINGS and mine is not None and last is not None and mine > last


def _only_the_scan_could_say(key, theirs, mine):
    """True when the report's value for `key` differs from this repeat's only in the direction a scan that stopped early could explain."""
    if key in ("letter", "banded_letter"):
        return _letter_no_better(theirs, mine)
    if key == "score":
        return _is_count(theirs) and _is_count(mine) and theirs <= mine
    if key == "top_findings":
        return isinstance(theirs, list) and isinstance(mine, list) and all(_listed_or_below_the_cut(m, theirs) for m in mine)
    if key == "unpriced":
        if not (isinstance(theirs, dict) and isinstance(mine, dict) and set(theirs) == set(mine)):
            return False
        if not all(_is_count(theirs[k]) and _is_count(mine[k]) and theirs[k] >= mine[k] for k in ("count", "critical")):
            return False                # a repeat that stopped can only have found fewer lines to look at, never more
        listed = theirs.get("lines") if isinstance(theirs.get("lines"), list) else []
        cut = _is_count(theirs.get("lines_not_shown")) and theirs["lines_not_shown"] > 0
        return all(cut or any(_same_json(line, other) for other in listed) for line in (mine.get("lines") or []))
    if key == "sections":
        if not (isinstance(theirs, list) and isinstance(mine, list) and len(theirs) == len(mine)):
            return False
        for t, m in zip(theirs, mine):
            if not (isinstance(t, dict) and isinstance(m, dict) and set(t) == set(m)):
                return False
            for k in t:
                if k == "score" and _is_count(t[k]) and _is_count(m[k]):
                    if t[k] > m[k]:
                        return False
                elif k == "findings" and _is_count(t[k]) and _is_count(m[k]):
                    if t[k] < m[k]:
                        return False
                elif not _same_json(t[k], m[k]):
                    return False
        return True
    if key == "scanned":
        if not (isinstance(theirs, dict) and isinstance(mine, dict) and set(theirs) == set(mine)):
            return False
        for k in theirs:
            if k in _SCAN_FOUND:                                    # the report found the same or more
                if not (_is_count(theirs[k]) and _is_count(mine[k]) and theirs[k] >= mine[k]):
                    return False
            elif k == "files_incomplete":                           # the report names the same or more files not finished
                if not (_is_count(theirs[k]) and _is_count(mine[k]) and theirs[k] >= mine[k]):
                    return False
            elif k == "files_finished":                             # and so the same or fewer finished, never more than were scanned
                if not (_is_count(theirs[k]) and _is_count(mine[k]) and 0 <= theirs[k] <= mine[k]):
                    return False
            elif not _same_json(theirs[k], mine[k]):                # every other count is made from the folder alone
                return False
        return True
    if key == "orders":
        if not (isinstance(theirs, dict) and isinstance(mine, dict) and set(theirs) == set(mine)):
            return False
        for k in theirs:
            if k == "count":
                if not (_is_count(theirs[k]) and _is_count(mine[k]) and theirs[k] >= mine[k]):
                    return False
            elif k == "files":
                if not (isinstance(theirs[k], list) and isinstance(mine[k], list)
                        and (len(theirs[k]) >= _grade.MAX_FILES_SHOWN or all(any(_same_json(m, t) for t in theirs[k]) for m in mine[k]))):
                    return False                                # a list cut at the grade's own limit names only the first files
            elif k == "files_not_shown":
                # the grade lists the first files only, and the number not listed follows from the count it writes beside them
                if not (_is_count(theirs[k]) and _is_count(mine[k]) and _is_count(theirs.get("count"))
                        and mine[k] <= theirs[k] <= max(0, theirs["count"] - _grade.MAX_FILES_SHOWN)
                        and theirs[k] == max(0, theirs["count"] - _grade.MAX_FILES_SHOWN)):
                    return False
            elif not _same_json(theirs[k], mine[k]):
                return False
        return True
    return False


# The input digest follows the findings and the scan counts, so it differs whenever one of them does; it is no explanation of its own.
_FOLLOWS_THE_SCAN = "input_digest"
# The members a file stopped here changes by being listed or not listed as not graded: the list, the counts, the limits sentence, the exit and
# the digest. The letter and the cap follow from the report's own facts (`_formula_holds`).
_THE_LISTING_CHANGES = frozenset({"not_graded", "scanned", "read_counts", "known_limits", "exit", "input_digest", "capped_by", "cap_sentence"})
CUT_NOTE = ("  the report's list of files not graded is cut, so its list and what follows from the list (counts, cap, cap sentence, "
            "limits sentence, exit member) were not compared one by one")
_PLAIN_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}(?:(?:a|b|rc)[0-9]{1,6})?(?:\.post[0-9]{1,6})?(?:\.dev[0-9]{1,6})?")
THIRD_POSSIBILITY = ("Or the report's own scan stopped on a file that the scan here finished: ask the signer to make the report again on a machine "
                     "that finishes it.")


def _scan_stopped_on_a_file_says(doc):
    """True when the report itself says its own scan did not finish a file (a count above zero of unfinished files, or a file named for it)."""
    try:
        if _is_count(doc["scanned"].get("files_incomplete")) and doc["scanned"]["files_incomplete"] > 0:
            return True
        return any(isinstance(i, dict) and i.get("reason") == "scanner_skip" for i in doc["not_graded"]["files"])
    except (KeyError, TypeError, AttributeError):
        return False
# What a finding moves: the letter and the score, the sections, the findings listed and counted. The cap, the exit, the limits sentence
# and the banded letter follow from them, and are said only beside one of these (the limits sentences do not follow a finding).
_FINDINGS_MEMBERS = ("letter", "state", "lines_to_read", "score", "sections", "top_findings", "orders", "unpriced")
_FOLLOWS_THE_FINDINGS = frozenset({"banded_letter", "capped_by", "cap_sentence", "exit"})
UNFINISHED = "cannot repeat: the scan here did not finish every file"


# What a cut list can hide. The report carries the first rows of its not-graded list only; the rest are names of some of these kinds, and the
# report does not say which. Each of these stands for a kind of reason (it costs the letter or not, is left by a flag or not, is unread or not).
_HIDDEN_KINDS = ("scanner_skip", "excluded_file", "excluded", "folder_link", "left_out_folder", "names_cut")


def _hidden_sets():
    """Every combination of the kinds above that a cut list could be holding past its shown rows (the effects of reasons add up, so these
    cover every list)."""
    sets = [()]
    for kind in _HIDDEN_KINDS:
        sets += [s + (kind,) for s in sets]
    return sets


def _formula_holds(doc):
    """True when the members that follow from the findings are the ones this tool's own grade gives from the report's OWN other facts: the
    score from its sections, the banded letter from the score, the letter and the cap from its checks, findings and counts (the grade's own
    `letter_and_cap` is called, not copied), the cap sentence from the cap, the exit member from the grade's own `exit_facts`. Where the report
    does not carry a fact the grade used (the reasons of the names past a cut list) every possibility is allowed and the report holds if any
    one of them gives what it says. A report that says one point less and writes another cap, another banded letter or another exit beside it does
    not hold, and is a difference whatever the scan here left unfinished."""
    try:
        sections, checks, scanned, ng = doc["sections"], doc["checks"], doc["scanned"], doc["not_graded"]
        scored = [x["score"] for x in sections if _is_count(x.get("score"))]
        total, with_findings, top = scanned["findings_total"], scanned["files_with_findings"], doc["top_findings"]
        look = doc["state"] == _grade.LOOK_FIRST
        held = sum(x.get("state") == "scored" and not _is_count(x.get("score")) for x in sections)
        no_number = doc["letter"] is not None and doc["score"] is None          # a run cut short: no score, no section's, no band
        if held and not doc["lines_to_read"] and not no_number:
            return False                  # only a line to read, or a run cut short, leaves a scored section without its score
        if not (scored or held) or not all(_is_count(x) for x in (total, with_findings)) or len(top) != min(_TOP_FINDINGS, total) \
                or (total == 0) != (with_findings == 0) or with_findings > total:
            return False                  # the counts say more findings than the report lists, or a count with no file behind it
        shown = [(i["file"], i["reason"]) for i in ng["files"]]
        if any(r not in _grade.NOT_GRADED_REASONS for _n, r in shown):
            return False
        cut = ng["files_not_shown"] > 0
        if cut and not _cut_list_the_grade_writes(ng):
            return False                  # a list the grade could not have written
        if not cut and len(set(n for n, _r in shown)) != ng["count"] and not ng.get("count_at_least"):
            return False
        flags = doc["rule_set_flags"] if isinstance(doc.get("rule_set_flags"), dict) else {}
        floor = flags.get("fail_below") if flags.get("fail_below") in _grade.LETTER_ORDER else None
        theirs = doc["exit"]
        if not isinstance(theirs, dict) or set(theirs) != {"code", "floor", "below_floor", "incomplete", "left_out_by_flag"}:
            return False
        ordered = bool(doc["orders"]["files"])      # an order to drop earlier instructions is a line to read, whatever its severity; a scan line is not
        bad = [r for r in checks if r.get("state") == "fail"]
        if any(not isinstance(r.get("moves_letter"), bool) or r["moves_letter"] and r.get("key") not in _grade.CHECKS_THAT_LOWER for r in bad):
            return False                  # a check outside the table that lowers a letter is not a report the grade writes
        failed = any(r["moves_letter"] for r in bad) or ordered and _grade.LETTER_CAUSES[("order to drop earlier instructions", "anywhere")] == "D"
        downloads, to_read = _grade.b_causes(checks)
        unproven = ordered or to_read or any(not r["moves_letter"] for r in bad) or bool(_grade.rows_not_read_in_time(doc))
        check_open = any(r.get("state") == "not_finished" for r in checks)
        counted = sum(scanned[k] for k in ("files_incomplete", "files_skipped", "links_left_out", "files_unreadable", "folders_not_entered"))
        # A section held for a line to read took no points for it: its score is full, or one failed check that does lower the letter less.
        could = (100, 100 - _grade.CHECK_PENALTY) if failed else (100,)
        packages = any(r == _grade.SKILL_PACKAGES for _n, r in shown)
        # A run cut short whose cut reason is past the shown rows: one of the hidden names holds it.
        unshown_cut = ("later_lines_unread",) if cut and no_number and not _grade.cut_short(r for _n, r in shown) else ()
        for hidden, fill, extra in ((h, f, x) for h in (_hidden_sets() if cut else [()]) for f in itertools.product(could, repeat=held)
                                    for x in ((False, True) if cut else (False,))):        # a cut list can hide the one row of a package folder
            rows = shown + [(f"\0hidden{n}", kind) for n, kind in enumerate(hidden + unshown_cut)]
            files, left = _grade.not_graded_by_kind(rows)
            want_total, banded, letter, capped_by = _grade.letter_and_cap(scored + list(fill), False, failed, bool(files or left), counted + len(left), check_open, downloads, unproven or packages or extra)
            if _grade.cut_short(kind for _n, kind in rows):
                # A run cut short shows no number, so the band and a low section cannot be worked out again: the letter is D or F, and the
                # cap sentence and the exit are held as for any report.
                if (not no_number or scored or doc["banded_letter"] is not None or doc["letter"] not in ("D", "F") or doc["state"] != "letter"
                        or doc["cap_sentence"] != _grade.CAP_SENTENCES.get(doc["capped_by"])):
                    continue
                letter = doc["letter"]
            elif doc["score"] != want_total or (doc["banded_letter"], doc["letter"], doc["capped_by"], doc["cap_sentence"]) != (
                    banded, letter, capped_by, _grade.CAP_SENTENCES.get(capped_by)):
                continue
            if doc["state"] != (_grade.LOOK_FIRST if letter is None else "letter"):
                continue
            if theirs == _grade.exit_facts({"scanned": scanned, "checks": checks, "letter": letter, "lines_to_read": doc.get("lines_to_read")}, rows, floor):
                return True
        return False
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def _counts_between(theirs, kept, taken_out):
    """The counts of a report whose cut list hides which of the files stopped here it lists. `kept` is the grade with every one of those files
    left in the list, `taken_out` the grade with every one of them taken out: the report's counts of unfinished and not-graded files lie between
    them, its count of finished files too, and what the scan found is at least what the repeat found; every other count is the same."""
    if not isinstance(theirs, dict) or set(theirs) != set(kept):
        return False
    for key, value in theirs.items():
        if not _is_count(value):
            return False
        low, high = sorted((kept[key], taken_out[key]))
        if key in ("files_incomplete", "not_graded", "files_finished"):
            if not low <= value <= high:
                return False
        elif key in _SCAN_FOUND:
            if value < taken_out[key]:
                return False
        elif value != taken_out[key]:
            return False
    return True


def regrade(doc, root, patterns, grader=_grade_here):
    """This tool's own grade of the folder, compared with the report: the letter, the score and every member the free grade writes
    (the input digest among them; the lists only a licence adds are not compared). A report made by another version or rule set cannot be repeated, and is said so, never matched."""
    try:
        if not _same_rules(doc):
            return _row("limit", "re-grade", "cannot repeat: the report names another version, rule set or formula than this tool's, "
                        "so the grade here could give another letter; nothing was compared")
        mine = grader(doc, root, patterns)
    except _Refuse as why:
        return _row("limit", "re-grade", "cannot repeat: " + str(why))
    except (OSError, _grade.GradeInputError):
        return _row("limit", "re-grade", "cannot repeat: the grade could not be made here from this folder")
    said = f"report: {doc.get('letter') if doc.get('letter') in _grade.LETTER_ORDER else 'no letter' if doc.get('state') == _grade.LOOK_FIRST else '?'}; here: {mine['letter'] or 'no letter'}"
    unknown = sorted(k for k in doc if k not in mine and k not in _PAID_MEMBERS and k != _attest.MEMBER)
    if not unknown and not [k for k in mine if k not in doc or not _same_json(doc[k], mine[k])]:
        return _row("ok", "re-grade", "this tool's own grade of this folder gives the same letter, score and every member the free grade writes; "
                    "the paid lists were not compared", (f"  {said}",))
    if _grade.rows_not_read_in_time(mine):                 # the clock here, the one excuse as for a file stopped for time: nothing is confirmed
        return _row("limit", "re-grade", "cannot repeat exactly: the time for command lines past the listed ones ran out in this run, so the two grades need not "
                    "read the same lines; nothing was confirmed", (f"  {said}",))
    # What this tool's own scan left unfinished for time alone is a fact about this run. The grade with those files taken as finished is the
    # one the report is compared with. The only excuse there is: a file stopped for time HERE that the report says it finished. A file both
    # sides list as unfinished, or one the scan declines on every machine, excuses nothing.
    finished_here = getattr(mine, "finished_here", None)
    base = mine if finished_here is None else finished_here
    differing = sorted(k for k in base if k not in doc or not _same_json(doc[k], base[k]))
    cut_note = (CUT_NOTE,) if getattr(mine, "listing_unknown", False) else ()
    if not differing and not unknown:
        return _row("limit", "re-grade", UNFINISHED, (f"  {said}", *cut_note))
    if finished_here is not None and not unknown and differing:
        # A member is a limit only when it is one the unfinished part of the scan could change, and only in the direction it could change it;
        # every other member, and a report that says better than this repeat already found, is a difference. When the report found more than
        # this repeat, what follows from the findings is held to this tool's own formula over the report's own facts, never skipped.
        # With a cut list the report does not say which of the files stopped here it lists past the cut: the members that listing changes are
        # not judged by direction then (the report must hold together, below), and the counts are judged as before.
        cut = getattr(mine, "listing_unknown", False)
        listing = _THE_LISTING_CHANGES if cut else frozenset()
        scan_says = [k for k in differing if k != _FOLLOWS_THE_SCAN and k not in _FOLLOWS_THE_FINDINGS and k not in listing]
        follows = [k for k in differing if (k in _FOLLOWS_THE_FINDINGS or k == _FOLLOWS_THE_SCAN) and k not in listing]
        found_more = any(k in _FINDINGS_MEMBERS and k in doc and _only_the_scan_could_say(k, doc[k], base[k]) for k in differing) \
            or (isinstance(doc.get("scanned"), dict) and any(
                _is_count(doc["scanned"].get(k)) and _is_count(base["scanned"].get(k)) and doc["scanned"][k] > base["scanned"][k] for k in _SCAN_FOUND))
        # Every excuse needs a report that holds together by this tool's own formula: one that says worse than here may not do it in a way the
        # grade could not have written. A digest that differs only follows the rest.
        if (scan_says or any(k in listing for k in differing)) and all(k in doc and _only_the_scan_could_say(k, doc[k], base[k]) for k in scan_says) \
                and (not cut or "scanned" not in differing or _counts_between(doc.get("scanned"), mine["scanned"], base["scanned"])) \
                and (not [k for k in follows if k != _FOLLOWS_THE_SCAN] or found_more) and _formula_holds(doc):
            return _row("limit", "re-grade", UNFINISHED, (f"  {said}", *cut_note))
    details = [f"  {said}"] + [f"  member differs: {k}" for k in differing[:40]] + [f"  member this tool does not write: {len(unknown)}" for _ in unknown[:1]]
    return _row("fail", "re-grade", "this tool's own grade of this folder does not give what the report says", details)


def compare(doc, root, walker=walk, do_regrade=False, grader=_grade_here):
    """Compare a verified report document with a folder. Returns a Result."""
    if not isinstance(doc, dict):
        return _cannot("the report is not in the shape this tool's grade writes")
    from .grade_inputs import folder_as_named
    root = folder_as_named(os.fspath(root))
    if os.path.islink(root) or not os.path.isdir(root):
        return _cannot("the path is not a plain folder")
    from . import __version__
    made_by = doc.get("tool_version")
    if made_by != __version__:
        # A version reads and records files in its own way, so a report of another version is not compared with a folder: an honest folder could
        # be called a difference. The report's own words about it stay; this is a limit, never a match and never a difference.
        plain = isinstance(made_by, str) and _PLAIN_VERSION.fullmatch(made_by)
        if not plain:
            return Result(LIMIT, ["Nothing was compared: the report names no version of this tool that this tool reads, and a version reads and records files in its own way.",
                                  f"  report: names no version; here: {__version__}",
                                  "Ask the signer for a report made by this version, or check it with the version that made it."])
        return Result(LIMIT, ["Nothing was compared: the report was made by another version of this tool, and a version reads and records files in its own way.",
                              f"  report: {made_by}; here: {__version__}",
                              "Ask the signer for a report made by this version, or check it with the version that made it."])
    try:
        lists = read_lists(doc)
        patterns = read_patterns(doc)
    except _Refuse as why:
        return _cannot(str(why))
    try:
        entries, pairs, staged = walker(root, patterns)
    except (OSError, _grade.GradeInputError):
        return _cannot("the folder could not be read the way the grade reads it")
    if staged.unreadable or any(r == "folder_unreadable" for _n, r in pairs):
        return _cannot("a folder inside could not be listed, so the folders cannot be compared completely")
    later = set()
    if _grade.rows_not_read_in_time(doc):         # the report's own run was out of time: what only later command lines lead to may be more here
        later = {e["file"] for e in _grade._clean_files_read([row for row in staged.read_files if row[0] in staged.later])}
    unreached = {}
    if staged.waited:                             # this run was out of time: what it did not reach is looked at in the folder, file by file
        read = {e["file"] for e in entries}
        sections = {e["file"]: e["section"] for e in lists.files}
        for name in sorted(set(sections) | {name for name, _r in lists.ng}):
            if name not in read:
                found = _bytes_now(root, name, sections.get(name))
                if found:
                    unreached[name] = found
    rows = compare_lists(lists, entries, pairs, later, unreached, bool(staged.waited))
    lines = []
    for _status, row_lines in rows:
        lines.extend(row_lines)
    repeated = False
    if do_regrade and not any(status == "fail" for status, _l in rows):
        rows.append(regrade(doc, root, patterns, grader=grader))
        repeated = rows[-1][0] == "ok"
        if repeated:
            # The grade was repeated whole, the not-graded list among its members: what the walk alone could not compare is compared now.
            rows = [(st, ls) for st, ls in rows if not (st == "limit" and ls and NOT_COMPARED in ls[0])]
        lines = [line for _status, row_lines in rows for line in row_lines]
    statuses = {s for s, _l in rows}
    if "fail" in statuses:
        third = [THIRD_POSSIBILITY] if repeated_and_failed(rows, do_regrade) and _scan_stopped_on_a_file_says(doc) else []
        return Result(DIFFER, ["The folder does not match the report.", *lines,
                               "This is not the folder the report describes, or it has changed since the report was made.", *third])
    cover = _coverage(entries)
    code = LIMIT if "limit" in statuses else MATCH
    head = "The folder matches the report." if code == MATCH else "Nothing that was compared differs; what could not be compared is named below."
    if repeated:
        tail = ["The letter was repeated here by this tool from this folder. What the report says about the maker's machine, commit, "
                "flags and date is the signer's word and was not repeated.", *cover]
    elif any(status == "limit" and ls and ls[0].endswith(UNFINISHED) for status, ls in rows):
        tail = ["A grade was run here and its scan did not finish every file, so the letter was not repeated: this does not show that the letter is right, "
                "only that what was compared is the same.", *cover]
    else:
        tail = ["This check graded nothing: it does not show that the letter is right, only which files the report is about.", *cover]
    return Result(code, [head, *lines, *tail])
