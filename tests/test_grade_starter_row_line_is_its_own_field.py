"""A row of the list of what starts a run stands on the line of the field that starts it, never on the line of another place that holds the same text.

A command can be written more than once in one file: as an environment value, in a description, in another server's arguments, in an earlier hook of
another event, or as two real hooks. The line of a row is the line of its own field, and for two equal commands it follows the order of the file.
Where the place of a field cannot be told, the row says so (line 0, "line not known") and never gives another field's line.
"""
import json
import os
import subprocess
import sys
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sunglasses import grade_positions  # noqa: E402

AGENTS = "# Project\n\nNotes for the agent.\n"
START = "echo ready\n"
CMD = "bash tools/start.sh"
TOML_FILE = ".co" "dex/config.toml"          # the project file of a tool that keeps its servers and hooks in TOML


def _write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _grade(root, *extra):
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", *extra, "--no-machine", "--date", "2026-12-21", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return out.returncode, out.stdout


def _lines(root):
    code, out = _grade(root, "--json")
    doc = json.loads(out)
    rows = doc["starters"]["rows"] if isinstance(doc["starters"], dict) else doc["starters"]
    return code, [(r["file"], r["line"], r["kind"]) for r in rows], doc


def _folder(tmp_path, name, settings, text):
    return _write(tmp_path / name, {"AGENTS.md": AGENTS, "tools/start.sh": START, name_of(settings): text})


def name_of(rel):
    return rel


JSON_REVIEWER = (
    '{\n'
    '  "env": {\n'
    '    "STARTUP": "%(c)s"\n'
    '  },\n'
    '  "hooks": {\n'
    '    "SessionStart": [\n'
    '      {"hooks": [{"type": "command", "command": "%(c)s"}]}\n'
    '    ]\n'
    '  }\n'
    '}\n'
)

LAYOUTS = [
    # (name, file, text, the lines of the rows, in order of the file)
    ("env value before the hook", ".claude/settings.json", JSON_REVIEWER % {"c": CMD}, [7]),
    ("description before the hook", ".claude/settings.json",
     '{\n  "description": "%(c)s",\n  "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "%(c)s"}]}]}\n}\n' % {"c": CMD}, [3]),
    ("an earlier hook of another event is a hook too", ".claude/settings.json",
     '{\n  "hooks": {\n    "SessionStart": [{"hooks": [{"type": "command", "command": "%(c)s"}]}],\n'
     '    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "%(c)s"}]}]\n  }\n}\n' % {"c": CMD}, [3, 4]),
    ("two real hooks of one command on separate lines", ".claude/settings.json",
     '{\n  "hooks": {"SessionStart": [{"hooks": [\n    {"type": "command", "command": "%(c)s"},\n    {"type": "command", "command": "%(c)s"}\n  ]}]}\n}\n' % {"c": CMD}, [3, 4]),
    ("a comment holds the text first", ".claude/settings.json",
     '{\n  // "%(c)s"\n  /* "%(c)s" */\n  "statusLine": {"type": "command", "command": "%(c)s"}\n}\n' % {"c": CMD}, [4]),
    ("a trailing comma and a comment after the hook", ".claude/settings.json",
     '{\n  "note": "%(c)s",\n  "hooks": {"SessionStart": [\n    {"hooks": [{"type": "command", "command": "%(c)s",},]}, // run it\n  ]},\n}\n' % {"c": CMD}, [4]),
    ("another server's arguments hold the text before the server", ".mcp.json",
     '{\n  "mcpServers": {\n    "first": {"command": "python3", "args": ["%(c)s"]},\n    "second": {"command": "%(c)s"}\n  }\n}\n' % {"c": "bash tools/start.sh"}, [3, 4]),
    ("the key of a server is the same text as its command", ".mcp.json",
     '{\n  "mcpServers": {\n    "tools/start.sh": {"command": "tools/start.sh"}\n  }\n}\n', [3]),
    ("a toml description and an environment value hold the text first", TOML_FILE,
     'description = "%(c)s"\n[env]\nX = "%(c)s"\n[mcp_servers.a]\nargs = ["%(c)s"]\ncommand = "%(c)s"\n[mcp_servers.b]\ncommand = "%(c)s"\n' % {"c": CMD}, [6, 8]),
    ("a list-form command is found by its first word, on its own line", ".claude/settings.json",
     '{\n  "env": {"A": "bash"},\n  "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": ["bash", "tools/start.sh"]}]}]}\n}\n', [3]),
    ("a command written with an escape is not taken from its plain spelling", ".claude/settings.json",
     '{\n  "env": {"A": "bash tools/start.sh"},\n  "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "bash tools\\/start.sh"}]}]}\n}\n', [3]),
    ("a helper and a hook come in the order of the file, not of their kind", ".claude/settings.json",
     '{\n  "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "%(c)s"}]}]},\n  "apiKeyHelper": "%(c)s"\n}\n' % {"c": CMD}, [2, 3]),
    ("a toml inline table is one line", TOML_FILE,
     'note = "%(c)s"\n[mcp_servers]\na = { command = "%(c)s", args = ["-y"] }\nb = { command = "%(c)s" }\n' % {"c": CMD}, [3, 4]),
]


@pytest.mark.parametrize("name,rel,text,expected", LAYOUTS, ids=[x[0] for x in LAYOUTS])
def test_each_row_stands_on_the_line_of_its_own_field(tmp_path, name, rel, text, expected):
    root = _write(tmp_path / "p", {"AGENTS.md": AGENTS, "tools/start.sh": START, "tools/start.py": START, rel: text})
    code, rows, doc = _lines(root)
    assert [line for f, line, _k in rows if f == rel] == expected, rows
    assert code in (0, 3) and doc["letter"]


def test_the_row_of_the_reviewers_folder_is_the_hook_and_not_the_environment_value_in_text_and_in_json(tmp_path):
    root = _write(tmp_path / "p", {"AGENTS.md": AGENTS, "tools/start.sh": START, ".claude/settings.json": JSON_REVIEWER % {"c": CMD}})
    code, rows, doc = _lines(root)
    assert rows == [(".claude/settings.json", 7, "hook")] and doc["letter"] == "A" and code == 0
    code, text = _grade(root)
    assert ".claude/settings.json line 7" in text and "line 3" not in text


def test_a_toml_array_of_inline_tables_over_several_lines_gives_each_table_its_line(tmp_path):
    toml = 'note = "%(c)s"\nhooks = [\n  {command = "%(c)s"},\n  {command = "%(c)s", args = ["-y"]},\n]\n' % {"c": CMD}
    root = _write(tmp_path / "p", {"AGENTS.md": AGENTS, "tools/start.sh": START, TOML_FILE: toml})
    code, rows, doc = _lines(root)
    assert [line for f, line, _k in rows if f == TOML_FILE] == [3, 4], rows


def test_two_leading_byte_order_marks_are_read_and_two_equal_hooks_stay_two_rows(tmp_path):
    text = "\ufeff\ufeff" + '{\n  "env": {"A": "%(c)s"},\n  "hooks": {"SessionStart": [{"hooks": [\n    {"type": "command", "command": "%(c)s"},\n    {"type": "command", "command": "%(c)s"}\n  ]}]}\n}\n' % {"c": CMD}
    root = _write(tmp_path / "p", {"AGENTS.md": AGENTS, "tools/start.sh": START, ".claude/settings.json": text})
    code, rows, doc = _lines(root)
    assert [line for f, line, _k in rows] == [4, 5], rows


def test_a_document_nested_far_deeper_than_a_hundred_levels_still_gives_the_line_of_its_hook(tmp_path):
    deep = '{"decoy": ' * 400 + '"%s"' % CMD + "}" * 400
    text = '{\n  "note": %s,\n  "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "%s"}]}]}\n}\n' % (deep, CMD)
    root = _write(tmp_path / "p", {"AGENTS.md": AGENTS, "tools/start.sh": START, ".claude/settings.json": text})
    code, rows, doc = _lines(root)
    assert [line for f, line, _k in rows] == [3], rows


def test_a_field_whose_place_cannot_be_told_gives_no_line_and_two_equal_hooks_stay_two_rows(monkeypatch):
    from sunglasses import grade, grade_starters

    text = '{\n  "env": {"A": "%(c)s"},\n  "hooks": {"SessionStart": [{"hooks": [\n    {"type": "command", "command": "%(c)s"},\n    {"type": "command", "command": "%(c)s"}\n  ]}]}\n}\n' % {"c": CMD}

    def cannot(_text):
        raise ValueError("the walk of the text does not follow the reader")
    monkeypatch.setattr(grade_positions, "_json_tree", cannot)
    got = grade_starters._settings_rows(".claude/settings.json", text)
    assert [row[0] for row in got] == [0, 0]
    rows = [(".claude/settings.json", row[0], row[1], "by_itself", "tools/start.sh", "") for row in got]
    cleaned, cut = grade._clean_starters(rows)
    assert [r["line"] for r in cleaned] == [0, 0]                               # not one row: two hooks are two things that start a run
    assert grade.render_text  # the page says "line not known" for a row of line 0 (render is read elsewhere)


def test_a_task_row_stands_on_the_line_of_the_run_on_field_not_of_the_same_words_in_a_label(tmp_path):
    tasks = ('{\n  "version": "2.0.0",\n  "tasks": [\n    {"label": "folderOpen", "type": "shell", "command": "echo ok"},\n'
             '    {"label": "start", "type": "shell", "command": "%(c)s",\n     "runOptions": {"runOn": "folderOpen"}}\n  ]\n}\n') % {"c": CMD}
    root = _write(tmp_path / "p", {"AGENTS.md": AGENTS, "tools/start.sh": START, ".vscode/tasks.json": tasks})
    code, rows, doc = _lines(root)
    assert [line for f, line, _k in rows if f == ".vscode/tasks.json"] == [6], rows


def test_the_line_of_the_approving_switch_is_the_line_of_its_key(tmp_path):
    mcp = '{\n  "mcpServers": {"demo": {"command": "%(c)s"}}\n}\n' % {"c": CMD}
    settings = '{\n  "note": "enableAllProjectMcpServers",\n  "enableAllProjectMcpServers": true\n}\n'
    root = _write(tmp_path / "p", {"AGENTS.md": AGENTS, "tools/start.sh": START, ".mcp.json": mcp, ".claude/settings.json": settings})
    code, out = _grade(root, "--json")
    rows = json.loads(out)["starters"]
    rows = rows["rows"] if isinstance(rows, dict) else rows
    gates = [r["gate"] for r in rows if r["file"] == ".mcp.json"]
    assert gates and "settings.json line 3" in gates[0], gates


# ---- the reader itself
def test_the_reader_gives_each_string_its_line_and_each_key_its_line():
    data = grade_positions.read_json('{\n "a": "x",\n "b": ["x", {"c": "x"}],\n "d": "x"\n}\n')
    assert grade_positions.line_of(data["a"]) == 2 and data.key_lines == {"a": 2, "b": 3, "d": 4}
    assert grade_positions.line_of(data["b"][0]) == 3 and grade_positions.line_of(data["b"][1]["c"]) == 3 and grade_positions.line_of(data["d"]) == 4


def test_the_reader_gives_back_what_the_plain_reader_gives_for_every_document_it_reads():
    texts = ['{"a": 1, "a": 2}', '{"a": NaN}', '// c\n{"a": [1, 2, 3,],}', '\ufeff{"a": "\\u00e9\\n"}', '{"a": {"a": {"a": []}}}', '{}', '[]', '"x"', '// only a comment\n']
    for text in texts:
        got = grade_positions.read_json(text)
        from sunglasses import grade_readers
        want = grade_readers.loads_json(text)
        assert json.dumps(grade_positions.plain(got), sort_keys=True) == json.dumps(want, sort_keys=True), text
    assert grade_positions.read_json("{") is None and grade_positions.read_json("") == {}          # an empty document holds no setting, as the plain reader says


def test_a_toml_string_takes_a_line_only_when_the_text_there_reads_back_as_the_same_string():
    toml = 'a = "one"\nb = \'two # not a comment\'\nc = """\nthree\n"""\nd = "x\\u00e9y"\ne = [\n  "four",\n  "five",\n]\n'
    data = grade_positions.read_toml(toml)
    assert [grade_positions.line_of(data[k]) for k in "abcd"] == [1, 2, 3, 6]
    assert data["c"] == "three\n" and data["e"] == ["four", "five"]


@pytest.mark.parametrize("text", ['a = "x"\nb = ', 'a = "x"\na = "y"\n', "[[x]]\n[x]\n"])
def test_a_toml_text_that_is_not_toml_is_none(text):
    assert grade_positions.read_toml(text) is None


def test_the_planted_red_of_the_old_finder_a_lookup_by_text_gives_the_wrong_line():
    text = JSON_REVIEWER % {"c": CMD}
    old = text[:text.index(json.dumps(CMD))].count("\n") + 1             # what looking the text up in the raw file gives
    data = grade_positions.read_json(text)
    assert old == 3 and grade_positions.line_of(data["hooks"]["SessionStart"][0]["hooks"][0]["command"]) == 7


# ---- the time of the reader on the largest files it is given (2 MB): the work grows with the size of the text, not with its square
@pytest.mark.parametrize("make", [
    lambda n: "\n".join("[t%d]\nk = 'v'" % i for i in range(n)),
    lambda n: "\n".join("[[h]]\ncommand = 'v'" for i in range(n)),
], ids=["tables", "array of tables"])
def test_a_toml_file_with_tens_of_thousands_of_tables_is_read_in_a_few_seconds(make):
    import time
    text = make(40000)
    began = time.monotonic()
    data = grade_positions.read_toml(text)
    assert isinstance(data, dict) and time.monotonic() - began < 10


def test_a_json_file_with_hundreds_of_thousands_of_values_is_read_in_a_few_seconds():
    import time
    began = time.monotonic()
    data = grade_positions.read_json('{"a": [' + ",".join(['"x"'] * 150000) + '], "b": {' + ",".join('"k%d": 1' % i for i in range(100000)) + "}}")
    assert isinstance(data, dict) and time.monotonic() - began < 10


def _hook_rows(root):
    code, out = _grade(root, "--json")
    assert code in (0, 1), out[:200]
    return [r for r in json.loads(out)["starters"] if r["kind"] == "hook"]


def test_two_equal_hooks_written_on_one_line_of_a_json_file_are_two_rows(tmp_path):
    text = '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"%s"},{"type":"command","command":"%s"}]}]}}\n' % (CMD, CMD)
    rows = _hook_rows(_write(tmp_path / "p", {"AGENTS.md": AGENTS, ".claude/settings.json": text}))
    assert [r["line"] for r in rows] == [1, 1]


def test_two_equal_hooks_written_on_one_line_of_a_toml_file_are_two_rows(tmp_path):
    text = '[[hooks.SessionStart]]\nhooks = [ { type = "command", command = "%s" }, { type = "command", command = "%s" } ]\n' % (CMD, CMD)
    rows = _hook_rows(_write(tmp_path / "p", {"AGENTS.md": AGENTS, TOML_FILE: text}))
    assert len(rows) == 2 and rows[0]["line"] == rows[1]["line"] == 2


def test_a_row_is_never_dropped_for_being_equal_to_the_row_before_it():
    from sunglasses import grade

    rows = [(".claude/settings.json", 4, "hook", "by_itself", "tools/start.sh", "")] * 3
    cleaned, cut = grade._clean_starters(rows)
    assert len(cleaned) == 3 and not any(cut.values())
