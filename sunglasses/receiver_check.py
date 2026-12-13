"""The receiver's check: does the folder in front of me hold the files the signed report says were graded?

`sunglasses verify REPORT --folder DIR` first checks the report's signature, as it always does. When that holds it calls
`compare` here: the report carries the list of every file the grade read (name, section, sha256 of the bytes it read) and one
digest over all of them. This reads the folder the same way the grade reads one (the grade's own path rules and the grade's own
hash), and says which files changed, are gone, are no longer graded, or are new agent files the report does not list.

It is a compare and not a new grade: no scan, no letter, no licence and no key. A file that is not an agent file by the grade's
path rules is never looked at and never named. Only file names and fixed words are printed, never a line of a file. A name the
report or the folder holds with a character that hides or reorders text is printed in the grade's display-safe form.

The report lists at most MAX_FILES_READ_SHOWN files; its digest covers all of them. For a longer list the digest still says whether the
folder matches; the files named are the ones among the listed, and the answer says so.

Left-out patterns: a report made with `--exclude` carries the patterns in its flags. They are used here as written; a report whose
patterns cannot be repeated exactly (cut short, more than are shown, or holding a backslash) is not compared, and the answer says why.
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile

from . import grade as _grade
from . import grade_inputs as _inputs

MATCH, DIFFER, CANNOT = 0, 1, 2
MAX_NAMES_SHOWN = 50
MAX_NAME_CHARS = 200
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class Result:
    __slots__ = ("code", "lines")

    def __init__(self, code, lines):
        self.code, self.lines = code, tuple(lines)


def _cannot(why):
    return Result(CANNOT, ["The folder was not compared: " + why])


def _shown(name):
    """A name from the report for the terminal: left as it is when it is already in the display-safe form, else hidden."""
    if not isinstance(name, str) or not name:
        return "(a name this check cannot show)"
    if _grade.display_name(name) != name.replace("\\", "\\\\"):
        return "(a name with hidden characters)"
    return name if len(name) <= MAX_NAME_CHARS else name[:MAX_NAME_CHARS] + "..."


def _folder_name(name):
    out = _grade.display_name(name)
    return out if len(out) <= MAX_NAME_CHARS else out[:MAX_NAME_CHARS] + "..."


def _report_list(doc):
    """(entries {name: (section, sha)}, count, not_shown, digest, not_graded {name: reason}) from a signed report, or an error text."""
    files = doc.get("files_read")
    if files is None:
        return "the report lists no files (it was made from a saved scan)"
    if not isinstance(files, dict) or set(files) != {"count", "files", "files_not_shown", "digest"}:
        return "the report's file list is not in the shape this check reads"
    count, shown, more, digest = files["count"], files["files"], files["files_not_shown"], files["digest"]
    ints = all(type(n) is int and n >= 0 for n in (count, more))
    if not ints or not isinstance(shown, list) or not (isinstance(digest, str) and _SHA256.match(digest)) \
            or len(shown) > _grade.MAX_FILES_READ_SHOWN or count != len(shown) + more:
        return "the report's file list is not in the shape this check reads"
    entries = {}
    for item in shown:
        if not isinstance(item, dict) or set(item) != {"file", "section", "sha256"} or not isinstance(item["file"], str) \
                or item["section"] not in _grade.FILE_SECTIONS or not (isinstance(item["sha256"], str) and _SHA256.match(item["sha256"])) \
                or item["file"] in entries:
            return "the report's file list is not in the shape this check reads"
        entries[item["file"]] = (item["section"], item["sha256"])
    skipped = {}
    ng = doc.get("not_graded")
    if isinstance(ng, dict) and isinstance(ng.get("files"), list):
        for item in ng["files"]:
            if isinstance(item, dict) and isinstance(item.get("file"), str) and item.get("reason") in _grade.NOT_GRADED_REASONS:
                skipped[item["file"]] = item["reason"]
    return entries, count, more, digest, skipped


def _patterns(doc):
    """The left-out patterns of the run, or an error text."""
    flags = doc.get("rule_set_flags")
    if flags is None:
        return ()
    if not isinstance(flags, dict):
        return "the report's flags are not in the shape this check reads"
    if flags.get("from_scan") is True:
        return "the report was made from a saved scan, not from a folder"
    shown, count = flags.get("exclude"), flags.get("exclude_count")
    if not isinstance(shown, list) or type(count) is not int:
        return "the report's flags are not in the shape this check reads"
    if count != len(shown) or any(not isinstance(p, str) or "\\" in p or len(p) >= MAX_NAME_CHARS for p in shown):
        return "the report was made with left-out patterns that this check cannot repeat exactly"
    return tuple(shown)


def read_folder(root, exclude=()):
    """([(name, section, sha256)], [(name, reason)]) read from `root` the way the grade reads a folder."""
    with tempfile.TemporaryDirectory(prefix="sunglasses-verify-") as stage:
        staged = _inputs.stage_files(root, stage, exclude=exclude)
    return list(staged.read_files), list(staged.not_graded)


def _digest(read_files):
    full = _grade._clean_files_read(read_files)
    return full, hashlib.sha256(_grade._canonical([[e["file"], e["section"], e["sha256"]] for e in full]).encode("utf-8")).hexdigest()


def compare(doc, root, reader=read_folder):
    """Compare a verified report document with a folder. Returns a Result: code 0 matches, 1 differs, 2 not compared."""
    if not isinstance(doc, dict):
        return _cannot("the report is not in the shape this check reads")
    if os.path.islink(root) or not os.path.isdir(root):
        return _cannot("the path is not a plain folder")
    listed = _report_list(doc)
    if isinstance(listed, str):
        return _cannot(listed)
    entries, count, more, digest, rep_skipped = listed
    patterns = _patterns(doc)
    if isinstance(patterns, str):
        return _cannot(patterns)
    try:
        read_files, not_graded = reader(root, patterns)
        full, folder_digest = _digest(read_files)
    except (OSError, _grade.GradeInputError):
        return _cannot("the folder could not be read the way the grade reads it")
    here = {e["file"]: (e["section"], e["sha256"]) for e in full}
    here_skipped = {_folder_name(n): r for n, r in not_graded}

    if folder_digest == digest and len(full) == count:
        return Result(MATCH, [f"The folder matches the report: {count} file(s), the same names and the same content.",
                              f"A file over {_inputs.MAX_FILE_BYTES // (1024 * 1024)} MiB is compared by the part the grade read, "
                              f"its first {_inputs.MAX_FILE_BYTES // (1024 * 1024)} MiB; a change after that part is not seen."])

    changed = sorted(n for n in entries if n in here and here[n] != entries[n])
    gone = sorted(n for n in entries if n not in here)
    new = sorted(n for n in here if n not in entries) if not more else []
    rows = []
    for n in changed:
        rows.append("  changed   " + _shown(n))
    for n in gone:
        if n in here_skipped:
            rows.append(f"  not graded now   {_shown(n)}  ({_grade.NOT_GRADED_REASONS[here_skipped[n]][1]})")
        else:
            rows.append("  missing   " + _shown(n) + "  (the report lists it; the folder has no such file)")
    for n in new:
        if n in rep_skipped:
            rows.append(f"  graded now   {_shown(n)}  (the report left it out: {_grade.NOT_GRADED_REASONS[rep_skipped[n]][1]})")
        else:
            rows.append("  new       " + _shown(n) + "  (an agent file the report does not list)")
    lines = ["The folder does not match the report:"]
    lines.extend(rows[:MAX_NAMES_SHOWN])
    if len(rows) > MAX_NAMES_SHOWN:
        lines.append(f"  and {len(rows) - MAX_NAMES_SHOWN} more")
    if more:
        lines.append(f"  The report lists {len(entries)} of its {count} files, so only those are named; "
                     "the folder differs in the files it does not list too, or the new files cannot be told apart.")
    elif not rows:
        lines.append("  The files differ in a way the list does not show (the number of files or the sections they sit in).")
    lines.append(f"{len(rows)} file(s) named." if not more else f"{len(rows)} file(s) named among the listed.")
    return Result(DIFFER, lines)
