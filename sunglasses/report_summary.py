"""What a signed report says was graded, as three plain lines for `sunglasses verify`.

Called only after every check held. It reads bounded fields and nothing else: a 40-character hex commit, a
64-character hex digest, yes/no flags and whole numbers. It never reads or prints a file name, a rule name,
a finding or any other text from the report, so nothing a scanned file said can reach the terminal this way.
A member that is absent or not of the expected shape is left out of the lines; it is never an error.
"""
import re

_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_BOUND = 10 ** 9


def _count(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _BOUND:
        return None
    return value


def _member(doc, name):
    value = doc.get(name)
    return value if isinstance(value, dict) else {}


def lines(doc) -> tuple:
    """Up to three lines: the folder's commit, the counts, the rule set. Empty when the report carries none of them."""
    if not isinstance(doc, dict):
        return ()
    out = []
    folder = _member(doc, "graded_folder")
    commit, dirty = folder.get("commit"), folder.get("commit_dirty")
    if isinstance(commit, str) and _HEX40.match(commit) and isinstance(dirty, bool):
        out.append("graded     commit %s; %s" % (commit[:12], "changes outside it" if dirty else "no changes outside it"))
    parts = []
    read = _count(_member(doc, "files_read").get("count"))
    if read is not None:
        parts.append("%d file(s) read" % read)
    left = _count(_member(doc, "not_graded").get("count"))
    if left is not None:
        parts.append("%d agent file(s) not graded" % left)
    listed = doc.get("findings_all")
    unlisted = _count(doc.get("findings_not_shown"))
    if isinstance(listed, list) and unlisted is not None and len(listed) <= _BOUND:
        parts.append("%d finding(s)" % (len(listed) + unlisted))
    rows = doc.get("checks")
    if isinstance(rows, list) and len(rows) <= 100 and all(isinstance(r, dict) for r in rows):
        parts.append("%d check(s) failed" % sum(1 for r in rows if r.get("state") == "fail"))
    if parts:
        out.append("counts     " + "; ".join(parts))
    digest = doc.get("rule_set_digest")
    rules = []
    if isinstance(digest, str) and _HEX64.match(digest):
        rules.append("set %s" % digest[:12])
    if doc.get("date_given_by_hand") is True:
        rules.append("date given by hand")
    if rules:
        out.append("rules      " + "; ".join(rules))
    return tuple(out)
