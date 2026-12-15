"""What a signed report says was graded, as three plain lines for `sunglasses verify`.

Called only after every check held. It reads bounded fields and nothing else: a 40-character hex commit, a
64-character hex digest, a folder state from a fixed list, yes/no flags and whole numbers. It never reads or prints a file name, a rule name,
a finding or any other text from the report, so nothing a scanned file said can reach the terminal this way.
A member that is absent or not of the expected shape is left out of the lines; it is never an error.
"""
import re

_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_BOUND = 10 ** 9
# One fixed line per folder state that names no commit; the state is matched, never printed.
_STATE_LINES = {
    "no_folder": "made from a saved scan document: no folder was read",
    "not_a_git_folder": "not a git folder: no commit is named",
    "unavailable": "the commit was not looked up",
}


def _count(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _BOUND:
        return None
    return value


def _unfinished_on_a_file(row):
    undone = row.get("not_finished")
    return isinstance(undone, dict) and (_count(undone.get("count")) or 0) > 0


def _member(doc, name):
    value = doc.get(name)
    return value if isinstance(value, dict) else {}


def lines(doc) -> tuple:
    """Up to three lines: what the folder state says, the counts, the rule set. Empty when the report carries none of them."""
    if not isinstance(doc, dict):
        return ()
    out = []
    folder = _member(doc, "graded_folder")
    commit, state = folder.get("commit"), folder.get("state")
    if state == "git" and isinstance(commit, str) and _HEX40.match(commit):
        # What was checked is the folder's HEAD file; the files were not compared with that commit, whatever
        # a changed-files flag in the report says, so this line never says nothing changed.
        out.append("graded     the folder's HEAD file names commit %s; the files were not compared with it" % commit[:12])
    elif isinstance(state, str) and state in _STATE_LINES:
        out.append("graded     " + _STATE_LINES[state])
    parts = []
    read_counts = _member(doc, "read_counts")
    done = [_count(read_counts.get(k)) for k in ("instruction_files_read", "config_files_read")]
    listed = _count(_member(doc, "files_read").get("count"))
    if all(n is not None for n in done):
        parts.append("%d file(s) read" % sum(done))              # the files the checks and the scan took, not every file named with a hash
    elif listed is not None:
        parts.append("%d file(s) read" % listed)                  # a report with no read counts: the list is all there is
    left = _count(_member(doc, "not_graded").get("count"))
    if left is not None:
        parts.append("%s%d agent file(s) not graded" % ("at least " if _member(doc, "not_graded").get("count_at_least") is True else "", left))
    listed = doc.get("findings_all")
    unlisted = _count(doc.get("findings_not_shown"))
    if isinstance(listed, list) and unlisted is not None and len(listed) <= _BOUND:
        parts.append("%d finding(s)" % (len(listed) + unlisted))
    rows = doc.get("checks")
    if isinstance(rows, list) and len(rows) <= 100 and all(isinstance(r, dict) for r in rows):
        parts.append("%d check(s) failed" % sum(1 for r in rows if r.get("state") == "fail"))
        unfinished = sum(1 for r in rows if r.get("state") == "not_finished" or _unfinished_on_a_file(r))
        if unfinished:
            parts.append("%d check(s) did not finish" % unfinished)
        not_run = sum(1 for r in rows if r.get("state") == "not_run")
        if not_run:
            parts.append("%d check(s) did not run" % not_run)
    if parts:
        out.append("counts     " + "; ".join(parts))
    digest = doc.get("rule_set_digest")
    rules = []
    if isinstance(digest, str) and _HEX64.match(digest):
        rules.append("rule data set %s" % digest[:12])
    if doc.get("date_given_by_hand") is True:
        rules.append("date given by hand")
    if rules:
        out.append("rules      " + "; ".join(rules))
    return tuple(out)
