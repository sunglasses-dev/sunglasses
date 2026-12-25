"""A row prints only what grade_row_words knows: a reason the follower writes and that file does not list turns a true row into "14 names not
shown". This reads every reason text grade_follow can write and asks the list about each, so a new one fails here the day it is written."""
import ast
import re
from pathlib import Path

from sunglasses import grade_follow, grade_row_words

SOURCE = (Path(__file__).resolve().parents[1] / "sunglasses" / "grade_follow.py").read_text(encoding="utf-8")
# the names a row's reason is held in, where the row is built as f"{thing} ({name})"
HELD_IN = frozenset(("why", "what", "how", "gone"))
# the constants that are handed on as a reason (LINK_LEAVES is not one: a link that leads out is listed as a link, with no row of words)
CONSTANTS = ("LEFT_BY_EXCLUDE", "_SCRIPT_ELSEWHERE", "_NOT_ASKED")
# hidden on purpose: none. A reason that must not print goes here with its why
NOT_PRINTED = frozenset()


def _text(node):
    """The words of a string node, {} for each thing put into it; None for any other node."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(_text(v) if isinstance(v, ast.Constant) else "{}" for v in node.values)
    return None


def _reasons(source):
    """[reason] for every one `source` can end a row with: written in brackets at the end of a string, put into one of HELD_IN, or named above."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        text = _text(node)
        if text is not None:
            got = re.search(r" \(([a-z{-](?:[^()]|\([^()]*\))*)\)\Z", text)
            if got and not got.group(1).startswith(("?", "{}")):
                found.add(got.group(1))
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in HELD_IN - {"gone"} for t in node.targets):
            for part in ast.walk(node.value):
                text = _text(part)
                if text and re.match(r"\(?[a-z]+ [a-z]", text):
                    found.add(text.strip("()"))
    return sorted(found)


def _known(reason):
    """Whether the printer keeps `reason` at the end of a row. What is put into a reason is a number, or the name of a program."""
    for put in ("7", "npm"):
        row = "a row (" + reason.replace("%d", put).replace("%s", put).replace("{}", put) + ")"
        if any(p.search(row) for p in (grade_row_words._REASON, grade_row_words._LEFT_OUT, grade_row_words._UNDER)):
            return True
    return bool(grade_row_words._SENTENCES.match(row))


def test_the_printer_knows_every_reason_the_follower_writes():
    written = set(_reasons(SOURCE))
    for name in CONSTANTS:
        written.add(getattr(grade_follow, name).strip().strip("()"))
    tool_rows = {reason for reason in written if reason.startswith("its steps stand in")}          # asked by tool, below
    assert [reason for reason in sorted(written - tool_rows - NOT_PRINTED) if not _known(reason)] == []


def test_the_printer_knows_the_row_of_every_tool():
    for tool, (_names, _options, called) in grade_follow._TOOL_FILES.items():
        row = "%s (its steps stand in %s; they are not followed from this command)" % (tool, called)
        assert grade_row_words._SENTENCES.match(row), row


def test_a_reason_is_put_in_from_a_name_this_file_reads():
    """f"{row} ({new_name})" would carry reasons the test above never sees: add the name to HELD_IN and teach _reasons where its words come from."""
    names = set()
    for node in ast.walk(ast.parse(SOURCE)):
        if isinstance(node, ast.JoinedStr) and len(node.values) > 2 and isinstance(node.values[-1], ast.Constant) and node.values[-1].value == ")":
            before, put = node.values[-3], node.values[-2]
            if isinstance(before, ast.Constant) and before.value.endswith(" (") and isinstance(put, ast.FormattedValue):
                names |= {n.id for n in ast.walk(put.value) if isinstance(n, ast.Name)}
    assert names and names <= HELD_IN, names - HELD_IN


def test_the_check_sees_a_reason_the_printer_does_not_know():
    source = 'def f(row):\n    why = "a reason nobody listed"\n    return f"{row} ({why})", f"{row} (another one nobody listed)", row + " (no file given)"\n'
    unknown = [reason for reason in _reasons(source) if not _known(reason)]
    assert unknown == ["a reason nobody listed", "another one nobody listed"]
