"""What a grade says about how it was made: the folder's commit, the rules it was graded with, the flags, and the date.

`sunglasses grade` is a pure function of its inputs (see grade.py). These are inputs of a different kind: they do not change a
letter, they say which letter this is for. The signed paid report carries them so a reader can see whether the report is
about a commit, whether that folder had changes that were not in it, which rule set and which flags produced it, and whether
the date was typed by hand.

  graded_folder      {"state", "commit", "commit_dirty", "words"}
                       state "git": the folder is inside a git folder; commit is the 40 hex of HEAD (None before the first
                       commit) and commit_dirty is true when something under the graded folder is changed or new
                       state "not_a_git_folder": there is no git folder around it (said so, nothing is guessed)
                       state "unavailable": there is one and it was not looked up (git is not installed, the git settings could run a
                       program, or git did not answer); the words say which
                       state "no_folder": the grade was made from a saved scan document, no folder was read
  rule_set_digest    sha256 of every rule the scan ships, taken in order, and of the names of the checks that are on
  rule_set_flags     {"formula_version", "exclude", "exclude_count", "exclude_digest", "fail_below", "no_machine", "from_scan"}
  date_given_by_hand true when --date was used

Reading the git state never runs a program a folder names. The folder is untrusted: a git settings file can name a program for
`status` to run (a filter, a file-system monitor, an external diff). The settings file is read first, as text, and git runs
only when every setting in it is on a short list of plain ones, with the system and user settings switched off; otherwise the
state is "unavailable" and says why. Nothing here opens a network connection or writes a file.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess

from . import child_env

FOLDER_STATES = ("git", "not_a_git_folder", "unavailable", "no_folder")
GIT_SECONDS = 15
MAX_EXCLUDE = 20
MAX_EXCLUDE_CHARS = 200
_HEX40 = re.compile(r"[0-9a-f]{40}")

WORDS = {
    "git": "A git folder.",
    "git_no_commit": "A git folder with no commit yet.",
    "not_a_git_folder": "Not a git folder: no commit is named.",
    "no_folder": "Graded from a saved scan document: no folder was read, so no commit is named.",
    "no_git": "Not looked up: git is not installed on this machine.",
    "unsafe_config": "Not looked up: the git settings in this folder name a program, and a folder's own programs are never run.",
    "git_failed": "Not looked up: git did not answer.",
    "unreadable": "Not looked up: the git folder could not be opened.",
}

# Settings a git settings file may hold when `git status` is run over it: none of them names a program. Anything else (a filter,
# a file-system monitor, an external diff, an include, a hook path, a helper) keeps git from being run.
_PLAIN_SECTIONS = {
    "core": {"repositoryformatversion", "filemode", "bare", "logallrefupdates", "ignorecase", "precomposeunicode", "symlinks",
             "autocrlf", "safecrlf", "eol", "quotepath", "longpaths", "sparsecheckout", "untrackedcache", "trustctime",
             "checkstat", "protectntfs", "protecthfs"},
    "remote": {"url", "fetch", "pushurl", "push", "tagopt", "prune", "mirror"},
    "branch": None,                    # every setting of a branch is a name or a flag
    "user": {"name", "email", "signingkey", "useconfigonly"},
    "extensions": {"worktreeconfig", "objectformat", "preciousobjects"},
    "fetch": {"prune", "recursesubmodules", "parallel"}, "pull": {"rebase", "ff"},
    "push": {"default", "followtags"}, "init": {"defaultbranch"}, "submodule": {"url", "active", "branch", "update"},
}
_SECTION = re.compile(r'\A\s*\[\s*([A-Za-z0-9.-]+)(?:\s+"(?:[^"\\]|\\.)*")?\s*\]\s*(?:[#;].*)?\Z')
_PAIR = re.compile(r"\A\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:=.*)?\Z")


def _config_is_plain(text):
    """True when every setting in this git settings text is one that names no program."""
    section = None
    for raw in text.split("\n"):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = _SECTION.match(raw)
        if m:
            section = m.group(1).lower()
            if "." in section:
                return False                               # the old `[section.sub]` spelling: refused
            if section not in _PLAIN_SECTIONS:
                return False
            continue
        if line.endswith("\\"):
            return False                                   # a continued line: refused
        pair = _PAIR.match(line)
        if pair is None or section is None:
            return False
        allowed = _PLAIN_SECTIONS[section]
        if allowed is not None and pair.group(1).lower() not in {k.lower() for k in allowed}:
            return False
    return True


def _find_git_dir(root):
    """(git directory, common directory) found by walking up from `root`, else None. Reads names only."""
    here = os.path.realpath(root)
    while True:
        dot = os.path.join(here, ".git")
        if os.path.lexists(dot):
            return dot
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent


def _resolve_git_dir(dot):
    """The git directory behind a `.git` entry and the directory holding the shared settings. A `.git` file points at one."""
    if os.path.islink(dot):
        return None
    if os.path.isdir(dot):
        return dot, dot
    try:
        with open(dot, "rb") as fh:
            raw = fh.read(4096).decode("utf-8", "replace").strip()
    except OSError:
        return None
    if not raw.startswith("gitdir:"):
        return None
    target = raw[len("gitdir:"):].strip()
    git_dir = os.path.normpath(os.path.join(os.path.dirname(dot), target))
    if not os.path.isdir(git_dir):
        return None
    common = git_dir
    try:
        with open(os.path.join(git_dir, "commondir"), "rb") as fh:
            rel = fh.read(1024).decode("utf-8", "replace").strip()
        common = os.path.normpath(os.path.join(git_dir, rel))
    except OSError:
        pass
    return git_dir, common


def _git_env():
    env = {k: v for k, v in child_env.scan_child_env().items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0",
               LC_ALL="C", GIT_PAGER="cat", GIT_EXTERNAL_DIFF="", GIT_ASKPASS="")
    return env


def _run(cmd, cwd, timeout):
    return subprocess.run(cmd, cwd=cwd, env=_git_env(), capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)


def folder_state(root, runner=_run):
    """The `graded_folder` member for a folder. Never raises; never runs a program the folder names.

    The commit is the one HEAD names and the dirty flag covers the graded folder and what is under it, new files included."""
    def out(state, words_key, commit=None, dirty=None):
        return {"state": state, "commit": commit, "commit_dirty": dirty, "words": WORDS[words_key]}

    dot = _find_git_dir(root)
    if dot is None:
        return out("not_a_git_folder", "not_a_git_folder")
    dirs = _resolve_git_dir(dot)
    if dirs is None:
        return out("unavailable", "unreadable")
    git_dir, common = dirs
    for name, base in (("config", common), ("config.worktree", git_dir)):
        path = os.path.join(base, name)
        if os.path.islink(path):
            return out("unavailable", "unsafe_config")
        try:
            with open(path, "rb") as fh:
                text = fh.read(256 * 1024 + 1)
        except FileNotFoundError:
            continue
        except OSError:
            return out("unavailable", "unreadable")
        if len(text) > 256 * 1024 or not _config_is_plain(text.decode("utf-8", "replace")):
            return out("unavailable", "unsafe_config")
    if shutil.which("git") is None:
        return out("unavailable", "no_git")
    flags = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, "-c", "core.untrackedCache=false",
             "-c", "core.pager=cat", "-c", "diff.external="]
    try:
        head = runner(["git", *flags, "rev-parse", "--verify", "-q", "HEAD"], os.fspath(root), GIT_SECONDS)
        commit = None
        if head.returncode == 0:
            text = head.stdout.decode("ascii", "replace").strip()
            if not _HEX40.fullmatch(text):
                return out("unavailable", "git_failed")
            commit = text
        elif head.returncode != 1:
            return out("unavailable", "git_failed")                 # 1 is "no such commit yet"; anything else is an error
        status = runner(["git", *flags, "status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=all", "--", "."],
                        os.fspath(root), GIT_SECONDS)
        if status.returncode != 0:
            return out("unavailable", "git_failed")
    except (OSError, subprocess.SubprocessError, ValueError):
        return out("unavailable", "git_failed")
    dirty = bool(status.stdout.strip())
    return out("git", "git" if commit else "git_no_commit", commit=commit, dirty=dirty)


def no_folder():
    return {"state": "no_folder", "commit": None, "commit_dirty": None, "words": WORDS["no_folder"]}


def rule_set_digest():
    """sha256 over every shipped rule (sorted by id, keys sorted) and the names of the checks that are switched on."""
    from . import grade_checks
    from .mechanisms import MECHANISM_PATTERNS
    from .patterns import PATTERNS
    h = hashlib.sha256()
    for rule in sorted([*PATTERNS, *MECHANISM_PATTERNS], key=lambda r: str(r.get("id"))):
        h.update(json.dumps(rule, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii"))
        h.update(b"\n")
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


def collect(root, *, formula_version, exclude=(), fail_below=None, no_machine=False, from_scan=False, date_by_hand=False, runner=_run):
    """Everything the grade carries about how it was made, from the command's own arguments."""
    return {
        "graded_folder": no_folder() if from_scan else folder_state(root, runner=runner),
        "rule_set_digest": rule_set_digest(),
        "rule_set_flags": flags(formula_version=formula_version, exclude=exclude, fail_below=fail_below, no_machine=no_machine,
                                from_scan=from_scan),
        "date_given_by_hand": bool(date_by_hand),
    }
