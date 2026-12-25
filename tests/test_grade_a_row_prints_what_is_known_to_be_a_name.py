"""A report is shared, and a command can hold a password in any of its words. A row prints what is known to be a name and counts the rest: no word of a
command is shown because it looks harmless, and a value in small letters is hidden as one that looks like a key."""
import ast
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sunglasses import grade_row_words

REPO = Path(__file__).resolve().parents[1]
VALUES = ("Ab7123qXy", "correcthorse", "correct/horse", "hunter-two", "fake-Zx81")


def commands(v):
    """Every place of a command where a value was once printed."""
    return ["make --api-token %s serve" % v, "make serve PASSWORD %s" % v, "make %s" % v, "npm --token %s run serve" % v, "npm run %s" % v, "yarn --token %s start" % v,
            "pnpm --token %s start" % v, "npx -y -t %s my-server" % v, "npx -y --credential %s my-server" % v, "npx TOKEN=%s pkg" % v, "uvx --with-key %s pkg" % v,
            "bunx --password %s pkg" % v, "uvx --index-url https://u:%s@h.invalid/s pkg" % v, "bash ~/%s" % v, "bash ~/x/TOKEN+=%s" % v, "~/bin/run --token %s" % v,
            "node --token %s $X" % v, "python3 --key %s $X" % v, "uv run --env-file $X %s" % v, "deno run --token %s $X" % v, "sh -c 'TOKEN= %s $X'" % v,
            "sh -c '\"$TOKEN\"%s'" % v, "eval \"$T\"%s" % v, "eval $X \"%s\"" % v, "eval \"$(echo %s)\"" % v, "cd $X && TOKEN+=%s/part.sh ./run.sh" % v, "TOKEN = %s" % v,
            "set TOKEN %s" % v, "--password %s" % v, "bash \"$(echo %s | base64 -d)\"" % v, "bash /opt/%s/run" % v, "source $X/%s" % v, "just --set token %s serve" % v,
            "curl -H 'X-Key: %s' https://h.invalid/x -o $X && bash $X" % v]


def grade(root, *args):
    done = subprocess.run([sys.executable, "-B", "-m", "sunglasses.cli", "grade", str(root), "--no-machine", "--date", "2026-12-23", *args],
                          capture_output=True, text=True, cwd=REPO)
    assert done.stdout, done.stderr[-2000:]
    return done.stdout


def rows_of(doc):
    return [item["what"] for item in (doc.get("not_followed") or {}).get("items", [])]


@pytest.mark.parametrize("value", VALUES)
@pytest.mark.parametrize("place", ["hook", "server", "script"])
def test_no_word_of_a_command_is_printed(tmp_path, value, place):
    lines = commands(value)
    (tmp_path / "AGENTS.md").write_text("Run the tests before a commit.\n")
    if place == "hook":
        (tmp_path / ".claude").mkdir()
        (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": c} for c in lines]}]}}))
    elif place == "server":
        (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"s%d" % i: {"command": c.split()[0], "args": c.split()[1:]} for i, c in enumerate(lines)}}))
    else:
        (tmp_path / "boot.sh").write_text("\n".join(lines) + "\n")
        (tmp_path / "package.json").write_text('{"scripts": {"postinstall": "bash boot.sh"}}')
    doc = json.loads(grade(tmp_path, "--json"))
    printed = json.dumps([doc.get("not_followed"), doc.get("starters")])
    page = grade(tmp_path)
    for part in value.split("/"):
        assert part not in printed, [r for r in rows_of(doc) if part in r]
        assert part not in page, [x for x in page.splitlines() if part in x]
    assert ("not shown" in printed) == (place != "script")          # what a script leaves unfollowed makes no row


class Reader:
    def __init__(self, files):
        self.files = files

    def read(self, rel):
        return self.files.get(rel)


def words(files=(), held=()):
    files = dict(files) if isinstance(files, dict) else {f: "" for f in files}
    folders = {"/".join(f.split("/")[:i]) for f in files for i in range(1, f.count("/") + 1)}
    return grade_row_words.Words(lambda rel: "file" if rel in files else "folder" if rel in folders else None, Reader(files), held)


@pytest.mark.parametrize("what, shown", [
    ("scripts/gone.sh (no such file in the folder)", "scripts/gone.sh (no such file in the folder)"),          # the folder is there, the ending is on the list
    ("other/gone.sh (no such file in the folder)", "\u2026/gone.sh (no such file in the folder)"),              # a folder that is not here is no name
    ("scripts/gone (no such file in the folder)", "1 name not shown (no such file in the folder)"),
    ("gone.key (no such file in the folder)", "1 name not shown (no such file in the folder)"),
    ("go:ne.sh (no such file in the folder)", "1 name not shown (no such file in the folder)"),
    ("%s.sh (no such file in the folder)" % ("a" * 70), "1 name not shown (no such file in the folder)"),
    ("scripts/here (more than 6 steps from an agent file)", "scripts/here (more than 6 steps from an agent file)"),
    ("make build (target not read in the Makefile)", "make build (target not read in the Makefile)"),
    ("make secretword (target not read in the Makefile)", "make, 1 name not shown (target not read in the Makefile)"),
    ("npx eslint (fetched at start: a package, not a file of the folder)", "npx eslint (fetched at start: a package, not a file of the folder)"),
    ("npx AbCdEfGh1234 (fetched at start: a package, not a file of the folder)", "npx, 1 name not shown (fetched at start: a package, not a file of the folder)"),
    ("just (reads justfile, which the grade does not follow)", "just (reads justfile, which the grade does not follow)"),
    ("just (reads secretword, which the grade does not follow)", "2 names not shown"),
    ("a new row nobody told this file about", None)])
def test_what_a_row_shows(what, shown):
    got = words({"scripts/here": "", "Makefile": "build: x\n\ttrue\n", "justfile": ""}).row(".claude/settings.json", what)
    if shown is None:
        assert re.fullmatch(r"\d+ names not shown", got)
    elif "secretword" in what:
        assert "secretword" not in got and "not shown" in got
    else:
        assert got == shown


def test_two_names_that_are_not_shown_are_two_rows():
    rows = [("a.json", "make one (target not read in the Makefile)"), ("a.json", "make two (target not read in the Makefile)"), ("a.json", "make two (target not read in the Makefile)")]
    alike = ("a.json", "make, 1 name not shown (target not read in the Makefile)")
    assert words().rows(rows) == [alike, alike]


def test_the_report_counts_both_and_prints_the_row_once(tmp_path):
    root = tmp_path / "p"
    (root / ".claude").mkdir(parents=True)
    (root / "AGENTS.md").write_text("Use tabs.\n")
    hooks = [{"type": "command", "command": "make one"}, {"type": "command", "command": "make two"}, {"type": "command", "command": "PowerShell -NoProfile -Command Get-Date"}]
    (root / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": hooks}]}}))
    text = grade(root)
    doc = json.loads(grade(root, "--json"))
    assert doc["not_followed"]["count"] == len(doc["not_followed"]["items"]) == 2
    assert "PowerShell" in " ".join(row["target"] for row in doc["starters"])
    assert "Not followed: 2 " in text and text.count("  not followed: make, 1 name not shown") == 1 and ", 2 times" in text


def test_a_makefile_is_read_once_however_many_rows_ask():
    asked = []

    class Reader:
        def read(self, rel):
            asked.append(rel)
            return "".join("u%d v%d: x\n\ttrue\n" % (i, i) for i in range(3000)) + "A := 1\n"
    got = grade_row_words.Words(lambda rel: "file" if rel == "Makefile" else None, Reader())
    rows = got.rows([("a.json", "make %s (target not read in the Makefile)" % name) for name in ["u7", "v2999", "A", "zz"] + ["t%d" % i for i in range(3000)]])
    assert asked == ["Makefile"]
    assert [what.split(" (")[0] for _rel, what in rows[:4]] == ["make u7", "make v2999", "make, 1 name not shown", "make, 1 name not shown"]


def test_a_script_name_is_shown_only_when_a_package_file_holds_it():
    rows = "npm run %s (no such script in package.json)"
    held = words({"package.json": "{}"}, [("package.json", "build")])
    assert held.row("package.json", rows % "build") == rows % "build"
    assert "deploy" not in held.row("package.json", rows % "deploy")


def test_every_reason_a_row_is_written_with_is_on_the_list():
    """A row with a reason this file does not know shows a count only: a new reason has to be put on the list."""
    missing = []
    for name in ("grade_follow", "grade_starters", "grade_inputs"):
        for node in ast.walk(ast.parse((REPO / "sunglasses" / (name + ".py")).read_text())):
            if not (isinstance(node, ast.Call) and (getattr(node.func, "attr", "") == "note" or getattr(node.func, "attr", "") == "append"
                    and getattr(getattr(node.func, "value", None), "attr", getattr(getattr(node.func, "value", None), "id", "")) in ("not_followed", "notes"))):
                continue
            for part in ast.walk(node):
                if isinstance(part, ast.JoinedStr):
                    text = "".join(str(v.value) if isinstance(v, ast.Constant) else "7" for v in part.values)
                    if re.search(r" \([a-z][^()]{5,}\)\Z", text) and "(under 7:" not in text and not grade_row_words._REASON.search(text) and not grade_row_words._LEFT_OUT.search(text):
                        missing.append("%s:%d %s" % (name, node.lineno, text))
    assert missing == []


def test_the_time_grows_with_the_row():
    took = []
    for size in (2000, 8000):
        many = words({"Makefile": "a:\n" * size})
        start = time.perf_counter()
        for text in ("x " * size, "x/" * size, "(" * size, "make " + "a " * size, "." * size, " in " * size):
            many.row("a.json", text + " (no such file in the folder)")
        took.append(time.perf_counter() - start)
    assert took[1] < 1.5 + 12 * took[0]
