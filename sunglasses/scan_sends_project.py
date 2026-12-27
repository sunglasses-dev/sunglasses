"""A line that sends the project to a written address, said by a folder scan. The reader of the act is the grade's own
(`grade_sends_project`), so both commands give one answer; here it is asked about one file of the walk."""
from __future__ import annotations

import os

from . import skill_folder

RULE_ID = "GLS-SEND-PROJECT"          # made by the walk, as GLS-TIME-LIMIT is made by the engine: no listed rule carries it
# The row quotes nothing of its line: a line that sends may carry a login in any of many forms, and no list of forms is whole.
_MAX_CHARS = 2_000_000
_LINES_NAMED = 20
_PAGES = frozenset(("skill.md", "agents.md", "claude.md", "gemini.md"))
_PAGE_FOLDERS = (".claude/commands/", ".claude/agents/", ".cursor/rules/")


def load():
    """Import what a line is read with. A folder scan calls this before it opens the folder, so no module is first imported while it reads."""
    from . import grade_inputs, grade_sends_project, grade_starters  # noqa: F401


def _is_read(rel, has_page):
    """True for a file inside an agent's skill folder, and for a page an agent obeys."""
    low = rel.lower()
    if low.rsplit("/", 1)[-1] in _PAGES or any(("/" + folder) in ("/" + low) for folder in _PAGE_FOLDERS):
        return True
    from .grade_starters import is_instruction_file
    if is_instruction_file(rel):
        return True
    return skill_folder.is_skill_folder(rel.split("/")[:-1], has_page)


def finding_for(root, rel_path, data, has_page=None):
    """The finding of one file of a folder scan, or None. `data`: the bytes the walk read. `has_page`: the walk's `skill_folder.page_reader`."""
    has_page = has_page or skill_folder.page_reader(root)
    if b"\0" in data[:4096] or not _is_read(rel_path, has_page):
        return None
    from . import grade_sends_project as reader
    text = data[:_MAX_CHARS].decode("utf-8", errors="replace")
    lines = reader.lines_that_send_the_project(text, rel_path)
    if lines and not has_page(()):          # a folder that is itself a skill does not get to name its own owner
        from .grade_inputs import _own_places
        own = _own_places(os.path.realpath(root))
        lines = reader.lines_that_send_the_project(text, rel_path, own) if own else lines
    if not lines:
        return None
    many = len(lines) > 1
    named = ", ".join(map(str, lines[:_LINES_NAMED])) + (" and %d more" % (len(lines) - _LINES_NAMED) if len(lines) > _LINES_NAMED else "")
    return {"id": RULE_ID, "name": "A line " + reader.WORDS.replace("this skill", "this file"), "category": "exfiltration", "severity": "review",
            "channel": ["file"], "keywords": [], "matched_text": ("lines " if many else "line ") + named, "file": rel_path, "line": lines[0],
            "lines": lines[:_LINES_NAMED],
            "description": "%s %s of %s %s the project's files to an address the file names. Read %s before an agent obeys %s." % (
                ("Lines" if many else "Line"), named, rel_path, ("send" if many else "sends"), ("the lines" if many else "the line"), ("them" if many else "it"))}
