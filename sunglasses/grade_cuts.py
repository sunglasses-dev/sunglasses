"""One rule for a reader that stops: a reader that stops at a count or a length, inside something that is run or ordered, says so here when what
lies past the stop is something it looks for. The file is then read only in part: it is named, the first line says it and the letter is limited as
not finished. The numbers themselves are the readers' own."""

# the index of each form of the reason "read_in_part" (grade.NOT_GRADED)
FUNCTIONS = 10
FUNCTION_LINES = 11
WORDS = 12
LIST_CHARS = 13
STATEMENT = 14
MAKE_VALUES = 15
MAKE_COMMANDS = 16
MAKE_SHELL_CHARS = 17
MAKE_INCLUDES = 18
PREREQUISITES = 19
COMMAND_LINE = 20
WRAPPED_COMMAND = 21
RUN_LINES = 22
MAKE_GOALS = 23
COMMANDS = 24
ROOT_WORDS = 25
HANDED_LINE = 26
HANDED_FILES = 27
HANDED_BYTES = 28
RUN_OTHERS = 29

_HELD = set()             # (file or "", form, number)
_READING = [""]


def reading(rel):
    """The file the readers that follow are asked about."""
    _READING[0] = rel or ""


def cut(form, number, rel=None):
    _HELD.add((rel or _READING[0], form, number))


def taken():
    """What was said since the last asking, and nothing held after it."""
    out = sorted(_HELD)
    _HELD.clear()
    return out


def hold(rows, asked=None):
    """Keep what the child of the run said. A row about no file, or about the name it was `asked` under, is about the file being read."""
    _HELD.update((_READING[0] if name in ("", asked) else name, form, number) for name, form, number in rows)
