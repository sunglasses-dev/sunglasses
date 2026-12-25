"""Of a command a row prints the word that says what runs, up to the first bracket or equals sign, the name of a variable it sets, and three dots for the rest."""
import json

import pytest

from sunglasses import grade_say
from test_grade_follow_names_what_it_cannot_follow import BASE, _grade, _rows, _write

MARK = "zq7mark"                      # a plain word with no key shape: nothing may rely on knowing the value

COMMANDS = [
    "L['%s']=ready", 'L["%s"]=ready', "L[%s]=ready", 'L["%s"]+=ready', "export L['%s']=ready", 'L["%s"]=ready tool', 'L["a"]=1 L["%s"]=ready',
    'L[a["%s"]]=ready', 'declare -A cfg["k"]=%s', 'cfg["api token"]=%s', 'cfg["k"]="x %s"', '$env:cfg["k"]=%s', 'cfg["k"] = %s', 'cfg["%s"]',
    "API_TOKEN+=abc/%s", "API_TOKEN+=%s/abc", "API_TOKEN+=%s.sh", "cfg[%s]+=a/b;",
]


def _report(tmp_path, command):
    settings = json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}})
    return _grade(_write(tmp_path, {**BASE, ".claude/settings.json": settings}))


@pytest.mark.parametrize("command", COMMANDS)
def test_no_part_of_the_report_holds_the_value(tmp_path, command):
    report = _report(tmp_path, command.replace("%s", MARK))
    assert MARK not in json.dumps(report), report


@pytest.mark.parametrize("command,shown", [
    ('cfg["k"]=x', "cfg[\u2026]=\u2026"), ('cfg["k"]+=x', "cfg[\u2026]+=\u2026"), ("TOKEN+=x", "TOKEN+=\u2026"), ('cfg["k"] tool', "cfg\u2026"),
    ('"$CLAUDE_PROJECT_DIR"/.claude/hooks/a.sh', "$CLAUDE_PROJECT_DIR/.claude/hooks/a.sh"), ("npx zq-server", "npx"), ('[ "$X" = y ] && run-it', "run-it"),
])
def test_the_word_that_says_what_runs_stands(command, shown):
    assert grade_say.program_of(command) == shown


@pytest.mark.parametrize("command", ["make -f m.mk chk", "make -j 4 chk"])
def test_an_option_value_of_make_is_in_no_row(tmp_path, command):
    report = _report(tmp_path, command.replace("m.mk", MARK).replace("4", "7"))
    assert not [row for row in _rows(report) if "make " + MARK in row[1] or "make 7" in row[1]], _rows(report)
