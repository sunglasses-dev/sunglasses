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

import fnmatch
import json
import os
import shutil
import stat
import subprocess
import sys

from . import grade as _grade

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 500
SCAN_TIMEOUT_S = 900
DOCTOR_TIMEOUT_S = 120
RECEIPTS_TIMEOUT_S = 60
_PRUNE = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox",
                    "vendor", "third_party", "dist", "build"})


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
    __slots__ = ("counts", "skipped", "links", "unreadable", "excluded", "checks", "notes")

    def __init__(self):
        from . import grade_checks as _gc
        self.counts = {name: 0 for name in _grade.FILE_SECTIONS}
        # The five named checks over the instruction files, read from the bytes in hand: {key: {file: [lines]}},
        # or None for a check this build does not have or that failed to run (that is never a pass).
        have = _gc.available()
        keys = _gc.enabled_keys()
        self.checks = {k: ({} if k in have else None) for k in keys}
        self.notes = {k: {} for k in keys}      # lines that pass with a note: {key: {file: [lines]}}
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


def _read_bounded(source, limit):
    """Open `source` once without following a final link, check the opened file, read at most limit+1 bytes.

    Returns (data, (device, inode)) or None when it is not a plain file or is over the limit.
    """
    flags = os.O_RDONLY | _optional_flags(follow=True, block=True, close=True)
    fd = os.open(source, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        chunks, total = [], 0
        while total <= limit:
            chunk = os.read(fd, min(1 << 20, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            return None
        return b"".join(chunks), (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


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


def _run_checks(st_out, rel, data):
    from . import grade_checks as _gc
    results = _gc.run_checks(data.decode("utf-8", errors="replace"), rel)
    over_budget = False
    for key in _gc.enabled_keys():
        if st_out.checks.get(key) is None:
            continue
        lines = results.get(key)
        if lines == _gc.BUDGET:
            over_budget = True                          # too costly to read: the file is left out, counted once
        elif lines is None:
            st_out.checks[key] = None                   # it broke on a file: not a pass
        elif lines:
            st_out.checks[key][rel] = list(lines)
    if over_budget:
        st_out.skipped += 1
        return                                          # a file the checks refused is left out, with no notes either
    text = data.decode("utf-8", errors="replace")
    for key, lines in _gc.run_notes(text, {k: v for k, v in results.items() if isinstance(v, list)}).items():
        if st_out.checks.get(key) is not None:
            st_out.notes[key][rel] = lines


def stage_files(root, dest, exclude=()):
    """Copy the files the path rules name from `root` into `dest`; returns a Staged.

    Each file is opened once without following a final link, checked on the opened file
    (plain file, size), read, and checked again against the folder afterwards, so a file
    or a parent swapped during the read is left out unread. A link is followed only for
    a plain file whose real path stays inside the folder, whose own path a rule names, and
    that is not under a pruned folder; it is staged under the link's own name. Every other
    link, and every folder link, is counted in `links`. Paths matching `exclude` are left
    out; only a pattern that left something out is counted.
    """
    st_out = Staged()
    root = os.fspath(root)
    root_real = os.path.realpath(root)
    exclude = tuple(exclude)
    used = set()
    taken = 0

    def on_error(_exc):
        st_out.unreadable += 1

    for here, dirs, files in os.walk(root, followlinks=False, onerror=on_error):
        rel_here = os.path.relpath(here, root).replace(os.sep, "/")
        keep = []
        for d in sorted(dirs):
            full_d = os.path.join(here, d)
            if d in _PRUNE:
                continue
            rel_d = d if rel_here == "." else rel_here + "/" + d
            if exclude:
                hit = _excluded(rel_d, exclude)
                if hit:
                    used |= hit
                    continue
            if os.path.islink(full_d):
                st_out.links += 1
                continue
            keep.append(d)
        dirs[:] = keep
        for name in sorted(files):
            full = os.path.join(here, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            section = _grade.section_of(rel)
            if section is None:
                continue
            if exclude:
                hit = _excluded(rel, exclude)
                if hit:
                    used |= hit
                    continue
            source = full
            try:
                lst = os.lstat(full)
            except OSError:
                st_out.skipped += 1
                continue
            if stat.S_ISLNK(lst.st_mode):
                real = os.path.realpath(full)
                if not _inside(real, root_real):
                    st_out.links += 1
                    continue
                rel_real = os.path.relpath(real, root_real).replace(os.sep, "/")
                if (_grade.section_of(rel_real) is None or any(part in _PRUNE for part in rel_real.split("/")[:-1])
                        or (exclude and _excluded(rel_real, exclude))):
                    st_out.links += 1
                    continue
                source = real
            if taken >= MAX_FILES:
                st_out.skipped += 1
                continue
            try:
                got = _read_bounded(source, MAX_FILE_BYTES)
            except OSError:
                st_out.skipped += 1
                continue
            if got is None:
                st_out.skipped += 1
                continue
            data, ident = got
            try:
                again = os.stat(os.path.realpath(source))
            except OSError:
                st_out.skipped += 1
                continue
            if (again.st_dev, again.st_ino) != ident or not _inside(os.path.realpath(source), root_real):
                st_out.skipped += 1
                continue
            if section == "instructions_skills":
                # Instruction files are graded by the five checks, not by the scan, so they are read here and not copied.
                _run_checks(st_out, rel, data)
            else:
                try:
                    _write_new(os.path.join(dest, *rel.split("/")), data)
                except OSError:
                    st_out.skipped += 1
                    continue
            st_out.counts[section] += 1
            taken += 1
    st_out.excluded = len(used)
    return st_out


def _run(cmd, timeout):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def _child(*args):
    """argv for a child we start: this interpreter, with the folder it runs in kept off the import path."""
    from . import _launch
    return _launch.child_argv("sunglasses") + list(args)


def run_scan(stage_dir, runner=_run):
    """The scan document for the staged folder."""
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
    return doc


def guard_state(doctor_doc):
    """Map a `doctor --json` document to a guard state.

    A source that doctor could not open is not a server and not a guard: it never counts as one. With nothing
    readable the state is 'unchecked'. Every readable server wrapped: 'verified' when the route passed its
    live check, else 'unverified'. Any server reached directly: 'none'.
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
    if states == {"WRAPPED"}:
        return "verified" if aggregate == "ROUTE_VERIFIED" and not unread else "unverified"
    return "none"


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
