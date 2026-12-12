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
    """True when `rel` or any folder above it matches one --exclude pattern (shell-style, '/' separated)."""
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        head = "/".join(parts[:i])
        if any(fnmatch.fnmatchcase(head, pat) or (("/" not in pat) and fnmatch.fnmatchcase(parts[i - 1], pat))
               for pat in patterns):
            return True
    return False


def stage_files(root, dest, exclude=()):
    """Copy the files the path rules name from `root` into `dest`.

    Returns (counts per file section, files_skipped, links_left_out).
    A link is followed only for a plain file whose real path stays inside the
    folder; it is staged under the link's own name. A link that leaves the folder,
    or points at nothing, is counted in links_left_out, not in files_skipped, so
    the report can say which of the two happened. Paths matching `exclude` are
    left out and are not counted: the caller said so.
    """
    counts = {name: 0 for name in _grade.FILE_SECTIONS}
    skipped = 0
    links = 0
    taken = 0
    root = os.fspath(root)
    root_real = os.path.realpath(root)
    exclude = tuple(exclude)
    for here, dirs, files in os.walk(root, followlinks=False):
        rel_here = os.path.relpath(here, root).replace(os.sep, "/")
        keep = []
        for d in sorted(dirs):
            if d in _PRUNE or os.path.islink(os.path.join(here, d)):
                continue
            rel_d = d if rel_here == "." else rel_here + "/" + d
            if exclude and _excluded(rel_d, exclude):
                continue
            keep.append(d)
        dirs[:] = keep
        for name in sorted(files):
            full = os.path.join(here, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            section = _grade.section_of(rel)
            if section is None or (exclude and _excluded(rel, exclude)):
                continue
            try:
                st = os.lstat(full)
            except OSError:
                skipped += 1
                continue
            source = full
            if stat.S_ISLNK(st.st_mode):
                real = os.path.realpath(full)
                if not (real == root_real or real.startswith(root_real + os.sep)):
                    links += 1
                    continue
                try:
                    st = os.stat(real)
                except OSError:
                    links += 1
                    continue
                source = real
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES or taken >= MAX_FILES:
                skipped += 1
                continue
            target = os.path.join(dest, *rel.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            try:
                shutil.copyfile(source, target)
            except OSError:
                skipped += 1
                continue
            counts[section] += 1
            taken += 1
    return counts, skipped, links


def _run(cmd, timeout):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def run_scan(stage_dir, runner=_run):
    """The scan document for the staged folder."""
    cmd = [sys.executable, "-m", "sunglasses", "scan", "--dir", os.fspath(stage_dir), "--json"]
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
    """Map a `doctor --json` document to a guard state."""
    if not isinstance(doctor_doc, dict):
        return "unchecked"
    inventory = doctor_doc.get("inventory")
    aggregate = doctor_doc.get("aggregate")
    if not isinstance(inventory, list) or not isinstance(aggregate, str):
        return "unchecked"
    if not inventory:
        return "not_present"
    if aggregate == "ROUTE_VERIFIED":
        return "verified"
    states = {e.get("state") for e in inventory if isinstance(e, dict)}
    if "WRAPPED" in states:
        return "unverified"
    return "none"


def evidence_state(returncode, stdout):
    """Map `receipts --verify` to an evidence state."""
    if "NO_LOG" in (stdout or ""):
        return "no_log"
    if returncode == 0:
        return "verified"
    if returncode == 3:
        return "limit"
    if returncode == 1:
        return "broken"
    return "unchecked"


def collect_machine(runner=_run):
    """{"guard": ..., "evidence": ...}; each is 'unchecked' when its check does not finish."""
    guard = "unchecked"
    try:
        cp = runner([sys.executable, "-m", "sunglasses", "doctor", "--json"], DOCTOR_TIMEOUT_S)
        guard = guard_state(json.loads(cp.stdout))
    except (subprocess.TimeoutExpired, OSError, ValueError):
        guard = "unchecked"
    evidence = "unchecked"
    try:
        cp = runner([sys.executable, "-m", "sunglasses", "receipts", "--verify"], RECEIPTS_TIMEOUT_S)
        evidence = evidence_state(cp.returncode, cp.stdout)
    except (subprocess.TimeoutExpired, OSError):
        evidence = "unchecked"
    return {"guard": guard, "evidence": evidence}
