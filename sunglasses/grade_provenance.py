"""What a grade says about how it was made: the folder's commit, the rules it was graded with, the flags, and the date.

`sunglasses grade` is a pure function of its inputs (see grade.py). These are inputs of a different kind: they do not change a
letter, they say which letter this is for. The signed paid report carries them so a reader can see which commit the folder's
HEAD file names, which rule set and which flags produced it, and whether the date was typed by hand.

  graded_folder      {"state", "commit", "commit_dirty", "words"}
                       state "git": the folder is inside a git folder and its HEAD file names a commit; commit is the 40 hex
                       (None when HEAD names a branch that has no commit yet). The files were not compared with that
                       commit, so commit_dirty is always None and the words say so.
                       state "not_a_git_folder": there is no git folder around it (said so, nothing is guessed)
                       state "unavailable": there is one and it was not looked up; the words say which reason
                       state "no_folder": the grade was made from a saved scan document, no folder was read
  rule_set_digest    sha256 of every rule the scan ships, taken in order, and of the names of the checks that are on
  rule_set_flags     {"formula_version", "exclude", "exclude_count", "exclude_digest", "fail_below", "no_machine", "from_scan"}
  date_given_by_hand true when --date was used

No git program is started here, ever. The commit is found by this module's own code from plain files of a real `.git` folder:
its HEAD file, then the loose ref file or the packed list. Every file is opened the way the walk opens a graded file (no link
followed, no waiting, a plain file or nothing, a size limit). What is not a real `.git` folder is not looked up and says why:
a `.git` that is a file (a worktree or a submodule checkout does not name its commit in this version) or a link, a git folder
that points at shared settings elsewhere, a folder that holds the parts of a git folder itself, an odd or oversize file.
Comparing the files with the commit is not done here. Nothing here opens a network connection or writes a file.
"""
from __future__ import annotations

import dataclasses
import errno
import hashlib
import json
import os
import re
import stat
import sys

FOLDER_STATES = ("git", "not_a_git_folder", "unavailable", "no_folder")
MAX_EXCLUDE = 20
MAX_EXCLUDE_CHARS = 200
MAX_HEAD_BYTES = 4096
MAX_REF_BYTES = 4096
MAX_PACKED_BYTES = 16 * 1024 * 1024
MAX_WALK_UP = 64
_HEX40 = re.compile(r"[0-9a-f]{40}")
_REF_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+@=,-]*")

WORDS = {
    "git": "The folder's HEAD file names this commit; the files were not compared with it.",
    "git_no_commit": "The folder's HEAD file names a branch that has no commit yet; the files were not compared with anything.",
    "not_a_git_folder": "Not a git folder: no commit is named.",
    "no_folder": "Graded from a saved scan document: no folder was read, so no commit is named.",
    "git_file": "Not looked up: .git here is a file or a link, not a folder (a worktree or a submodule checkout does not name its commit in this version).",
    "git_pointer": "Not looked up: the git folder points at shared settings in another folder.",
    "git_parts": "Not looked up: a folder here holds files laid out like the inside of a git folder.",
    "unreadable": "Not looked up: the git folder could not be opened as plain files.",
}

_POSIX = sys.platform != "win32"
_NOFOLLOW = os.O_NOFOLLOW if _POSIX else 0
_NONBLOCK = os.O_NONBLOCK if _POSIX else 0
_CLOEXEC = os.O_CLOEXEC if _POSIX else 0
_O_DIRECTORY = os.O_DIRECTORY if _POSIX else 0
_FD_SAFE = _POSIX and os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd


class _NotLooked(Exception):
    """The git folder is not a plain one we can read; `key` is the WORDS entry that says why."""

    def __init__(self, key):
        super().__init__(key)
        self.key = key


def _child(parent, name, flags):
    """A descriptor for `name` inside the held folder `parent`, no link followed, no waiting."""
    if _FD_SAFE:
        return os.open(name, flags | _NOFOLLOW | _CLOEXEC, dir_fd=parent)
    path = os.path.join(parent, name)
    if os.path.islink(path):
        raise OSError(errno.ELOOP, "link", path)
    return os.open(path, flags | _CLOEXEC)


def _lstat_in(parent, name):
    if _FD_SAFE:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    return os.lstat(os.path.join(parent, name))


def _open_folder(parent, name):
    fd = _child(parent, name, os.O_RDONLY | _O_DIRECTORY | _NONBLOCK)
    if not _FD_SAFE:
        return os.path.join(parent, name)
    return fd


def _close(handle):
    if isinstance(handle, int):
        os.close(handle)


def _read_plain(parent, name, limit):
    """The bytes of a plain file `name` inside `parent` (at most `limit`), None when it is not there.

    A link, a pipe, a device or anything that is not a plain file raises _NotLooked; so does a file over the limit."""
    try:
        fd = _child(parent, name, os.O_RDONLY | _NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ENOTDIR,):
            return None
        raise _NotLooked("unreadable")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _NotLooked("unreadable")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError:
        raise _NotLooked("unreadable")
    finally:
        os.close(fd)
    if len(data) > limit:
        raise _NotLooked("unreadable")
    return data


def _present(parent, name):
    """True when `name` exists in the held folder as anything at all (a link counts), False when it does not."""
    try:
        _lstat_in(parent, name)
    except FileNotFoundError:
        return False
    except NotADirectoryError:
        return False
    except OSError:
        raise _NotLooked("unreadable")
    return True


def _holds_git_parts(folder_path):
    """True when this folder itself holds HEAD together with objects or refs: the inside of a git folder laid out as files."""
    try:
        names = set(os.listdir(folder_path))
    except OSError:
        return False
    return "HEAD" in names and ("objects" in names or "refs" in names)


def _ref_name(text):
    """The checked name of a branch ref, or None. Names that git itself would refuse, or that are not plain, give None."""
    if not text.startswith("refs/") or len(text) > 200 or "//" in text or text.endswith("/") or ".." in text:
        return None
    parts = text.split("/")
    for part in parts:
        if not _REF_PART.fullmatch(part) or part.endswith(".lock") or part.endswith("."):
            return None
    return text


def _loose_ref(git_fd, name):
    """The bytes of the loose ref file for `name`, None when there is none. Every folder on the way is opened without a link."""
    parts = name.split("/")
    held = []
    try:
        cur = git_fd
        for part in parts[:-1]:
            try:
                nxt = _open_folder(cur, part)
            except FileNotFoundError:
                return None
            except OSError:
                raise _NotLooked("unreadable")
            held.append(nxt)
            cur = nxt
        return _read_plain(cur, parts[-1], MAX_REF_BYTES)
    finally:
        for h in reversed(held):
            _close(h)


def _packed_ref(git_fd, name):
    raw = _read_plain(git_fd, "packed-refs", MAX_PACKED_BYTES)
    if raw is None:
        return None
    wanted = name.encode("ascii")
    for line in raw.split(b"\n"):
        if line[:1] in (b"#", b"^") or len(line) < 42 or line[40:41] != b" ":
            continue
        if line[41:] == wanted:
            sha = line[:40].decode("ascii", "replace")
            return sha if _HEX40.fullmatch(sha) else None
    return None


def _commit_of(git_fd):
    """(commit or None, has_commit) from the HEAD file of the held git folder. Raises _NotLooked."""
    if _present(git_fd, "commondir"):
        raise _NotLooked("git_pointer")
    raw = _read_plain(git_fd, "HEAD", MAX_HEAD_BYTES)
    if raw is None:
        raise _NotLooked("unreadable")
    text = raw.decode("utf-8", "replace").strip("\n")
    if _HEX40.fullmatch(text):
        return text
    if not text.startswith("ref: "):
        raise _NotLooked("unreadable")
    name = _ref_name(text[len("ref: "):])
    if name is None:
        raise _NotLooked("unreadable")
    loose = _loose_ref(git_fd, name)
    if loose is not None:
        sha = loose.decode("utf-8", "replace").strip("\n")
        if not _HEX40.fullmatch(sha):
            raise _NotLooked("unreadable")
        return sha
    packed = _packed_ref(git_fd, name)
    if packed is not None:
        return packed
    return None


def _find_dot_git(root):
    """Walk up from the graded folder. Returns the folder that holds `.git`, or None when no folder up to the top does.

    Every folder on the way (the graded folder included) that itself holds the parts of a git folder ends the look-up."""
    here = os.path.realpath(root)
    for _ in range(MAX_WALK_UP):
        if _holds_git_parts(here):
            raise _NotLooked("git_parts")
        dot = os.path.join(here, ".git")
        try:
            os.lstat(dot)
            return here
        except FileNotFoundError:
            pass
        except NotADirectoryError:
            pass
        except OSError:
            raise _NotLooked("unreadable")
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent
    raise _NotLooked("unreadable")


def folder_state(root):
    """The `graded_folder` member for a folder. Never raises; starts no program of any kind."""
    def out(state, words_key, commit=None):
        return {"state": state, "commit": commit, "commit_dirty": None, "words": WORDS[words_key]}

    try:
        holder = _find_dot_git(root)
        if holder is None:
            return out("not_a_git_folder", "not_a_git_folder")
        dot = os.path.join(holder, ".git")
        if not stat.S_ISDIR(os.lstat(dot).st_mode):
            raise _NotLooked("git_file")
        try:
            top = os.open(holder, os.O_RDONLY | _O_DIRECTORY | _NOFOLLOW | _CLOEXEC) if _FD_SAFE else holder
        except OSError:
            raise _NotLooked("unreadable")
        try:
            try:
                git = _open_folder(top, ".git")
            except OSError:
                raise _NotLooked("unreadable")
            try:
                commit = _commit_of(git)
            finally:
                _close(git)
        finally:
            _close(top)
    except _NotLooked as why:
        return out("unavailable", why.key)
    except (OSError, ValueError, UnicodeError):
        return out("unavailable", "unreadable")
    return out("git", "git" if commit else "git_no_commit", commit=commit)


def no_folder():
    return {"state": "no_folder", "commit": None, "commit_dirty": None, "words": WORDS["no_folder"]}


def rule_set_digest():
    """sha256 over every shipped rule (sorted by id, keys sorted), the path rules and the table of places agent files are looked for,
    and the names of the checks that are switched on."""
    from . import grade, grade_agent_locations, grade_checks
    from .mechanisms import MECHANISM_PATTERNS
    from .patterns import PATTERNS
    h = hashlib.sha256()
    for rule in sorted([*PATTERNS, *MECHANISM_PATTERNS], key=lambda r: str(r.get("id"))):
        h.update(json.dumps(rule, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii"))
        h.update(b"\n")
    # which files are read at all: the path rules and the table of places each tool looks, so two builds that read different
    # files do not print one digest
    paths = [[name, [[p.pattern, p.flags] for p in patterns]] for name, patterns in grade._COMPILED_RULES]
    places = [dataclasses.astuple(row) for row in grade_agent_locations.LOCATIONS]
    h.update(b"paths:" + json.dumps(paths, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
    h.update(b"places:" + json.dumps(places, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
    h.update(("checks:" + ",".join(grade_checks.enabled_keys())).encode("ascii"))
    return h.hexdigest()


def flags(*, formula_version, exclude=(), fail_below=None, no_machine=False, from_scan=False):
    """The `rule_set_flags` member: the settings of this run that change what was read or how it was judged.

    The left-out patterns are what the user typed, so they are shown in the display-safe form, each cut at MAX_EXCLUDE_CHARS,
    at most MAX_EXCLUDE of them, with the full count beside."""
    from .grade import display_name
    patterns = sorted({str(p) for p in (exclude or ())})
    shown = [display_name(p)[:MAX_EXCLUDE_CHARS] for p in patterns[:MAX_EXCLUDE]]
    return {"formula_version": formula_version, "exclude": shown, "exclude_count": len(patterns),
            "exclude_digest": hashlib.sha256(json.dumps(patterns, ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest(),
            "fail_below": fail_below,
            "no_machine": bool(no_machine), "from_scan": bool(from_scan)}


def collect(root, *, formula_version, exclude=(), fail_below=None, no_machine=False, from_scan=False, date_by_hand=False):
    """Everything the grade carries about how it was made, from the command's own arguments."""
    return {
        "graded_folder": no_folder() if from_scan else folder_state(root),
        "rule_set_digest": rule_set_digest(),
        "rule_set_flags": flags(formula_version=formula_version, exclude=exclude, fail_below=fail_below, no_machine=no_machine,
                                from_scan=from_scan),
        "date_given_by_hand": bool(date_by_hand),
    }
