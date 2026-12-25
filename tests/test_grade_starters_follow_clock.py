"""The list of what starts a run and the follow of the names run under the same clock as the checks, and the two readers that were slow are linear.

A rule file whose front matter line is a key, a colon, thousands of spaces and a long value used to hold the grade for seconds a file, and a Codex config
file of `args = [` lines for minutes, in the grade's own process where no deadline reached them. Now the list and the follower are read in the child of the
run: past the deadline, or past the time of the run, every file the list was reading is named and the letter is limited.
"""
import json
import os
import re
import sys
import time

import pytest

from sunglasses import grade_clock as clock
from sunglasses import grade_follow as gf
from sunglasses import grade_inputs as gi
from sunglasses import grade_starters as gs

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _locked, _run  # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-20", "--json")


# ---- the two readers -------------------------------------------------------------------------------------------------------------------------
_OLD_FRONT_KEY = re.compile(r"^([A-Za-z][\w\-]{0,40})[ \t]*:[ \t]*(.{0,300}?)[ \t]*$", re.M)


def _old_front(text):
    m = gs._FRONT.match(text[:6000])
    return {k.lower(): v.strip().strip("'\"") for k, v in _OLD_FRONT_KEY.findall(m.group(1))} if m else {}


HONEST_FRONT = [
    "---\nalwaysApply: true\ndescription: Style rules\n---\nbody\n",
    "---\ntrigger: always_on\r\ndescription:    spaced out   \r\n---\r\nbody",
    "\ufeff---\npaths: [a, b]\nalwaysapply: 'True'\n---\n",
    "---\nname: x\n  indented: no\nbad key: no\n9bad: no\nlong: " + "w" * 301 + "\nok: yes\n---\n",
    "---\na:\nb: \nc:\t\td\n---\n",
    "---\ndescription: \"quoted: with colon\"\n---\n",
    "no front matter here\n",
]


@pytest.mark.parametrize("text", HONEST_FRONT)
def test_the_front_matter_reader_gives_what_the_pattern_gave_on_honest_files(text):
    assert gs._front_matter(text) == _old_front(text)


def test_a_front_matter_line_of_spaces_then_a_long_value_costs_its_length():
    for spaces in (3000, 3600):
        text = "---\na:" + " " * spaces + "x" * 320 + "\nalwaysApply: true\n---\nbody\n"
        began = time.perf_counter()
        got = gs._front_matter(text)
        assert time.perf_counter() - began < 0.5
        assert got == {"alwaysapply": "true"}                 # the long line has a value past 300 characters: it is not a key of the front matter


def test_a_toml_file_of_unclosed_args_lines_costs_its_length():
    for lines in (20000, 120000):
        began = time.perf_counter()
        got = gf._toml_commands("args=[\n" * lines)
        assert time.perf_counter() - began < 1.0
        assert got == []


def test_the_toml_reader_keeps_every_command_of_a_table_and_reads_nothing_of_text_that_is_not_toml():
    assert gf._toml_commands('[mcp_servers.x]\ncommand = "run.sh"\nargs = ["a", \'b\']\n') == ["run.sh a b"]
    assert gf._toml_commands('command = "run.sh one"\nargs = [ "never closed"\n') == []


# ---- the clock -------------------------------------------------------------------------------------------------------------------------------
def _folder(root):
    (root / ".cursor" / "rules").mkdir(parents=True)
    (root / "tools").mkdir()
    (root / ".claude").mkdir()
    (root / "AGENTS.md").write_text("# Notes\n\nRun `bash tools/x.sh` before you commit.\n")
    (root / "tools" / "x.sh").write_text("#!/bin/sh\necho hi\n")
    (root / ".cursor" / "rules" / "a.mdc").write_text("---\nalwaysApply: true\n---\nRun `bash tools/x.sh`.\n")
    (root / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "bash tools/x.sh"}]}]}}))
    return root


def test_the_list_and_the_follow_give_the_same_grade_in_the_child_and_in_this_process(monkeypatch, tmp_path):
    project = _folder(tmp_path / "p")
    results = {}
    for name, every in (("with", True), ("without", False)):
        monkeypatch.setattr(gi, "CLOCK_EVERY_FILE", every)
        code, out, err = _run(monkeypatch, tmp_path / name, _locked(), str(project), *ARGS)
        results[name] = (code, json.loads(out))
    assert results["with"] == results["without"]
    doc = results["with"][1]
    assert doc["followed"] and doc["starters"], (doc.get("followed"), doc.get("starters"))        # the folder does start and follow something


def test_a_list_that_runs_out_of_time_is_named_once_as_the_list_and_limits_the_letter(monkeypatch, tmp_path):
    real = gi._clocked

    def slow(st_out, op, args):
        if op == "follow":
            return clock.Reply("timeout", [], None, 10.0)
        return real(st_out, op, args)

    monkeypatch.setattr(gi, "_clocked", slow)
    code, out, _e = _run(monkeypatch, tmp_path, _locked(), str(_folder(tmp_path / "p")), *ARGS)
    doc = json.loads(out)
    assert code == 3 and doc["letter"] in "DF" and doc["capped_by"] == "not_graded", (code, doc["letter"], doc["capped_by"])
    named = {f["file"]: f["reason"] for f in doc["not_graded"]["files"]}
    assert named == {".": "list_timed_out"}, named                    # no file's own check ran out of time, so no file is named for it


def test_a_list_whose_child_broke_is_not_a_pass(monkeypatch, tmp_path):
    real = gi._clocked

    def broke(st_out, op, args):
        if op == "follow":
            return clock.Reply("broke", [], None, 0.0)
        return real(st_out, op, args)

    monkeypatch.setattr(gi, "_clocked", broke)
    code, out, _e = _run(monkeypatch, tmp_path, _locked(), str(_folder(tmp_path / "p")), *ARGS)
    doc = json.loads(out)
    assert code == 3 and doc["letter"] in "DF"
    assert {f["reason"] for f in doc["not_graded"]["files"]} == {"check_not_finished"}


def test_when_the_time_of_the_run_is_spent_the_list_is_named_too(monkeypatch, tmp_path):
    monkeypatch.setattr(gi, "CHECK_SECONDS_TOTAL", 0.0)
    code, out, _e = _run(monkeypatch, tmp_path, _locked(), str(_folder(tmp_path / "p")), *ARGS)
    doc = json.loads(out)
    assert code == 3 and doc["letter"] in "DF"
    assert {f["reason"] for f in doc["not_graded"]["files"]} == {"checks_timed_out", "list_timed_out"}


def _honest_commands_folder(path, count):
    """A folder of plain instruction files, the shape of a large honest repository: one CLAUDE.md and `count` files of commands."""
    os.makedirs(os.path.join(path, ".claude", "commands"), exist_ok=True)
    para = "This project keeps its notes in plain words. Run the tests before a change and read the output.\n\n"
    with open(os.path.join(path, "CLAUDE.md"), "w") as f:
        f.write("# Notes\n\n" + para * 4)
    for i in range(count):
        with open(os.path.join(path, ".claude", "commands", "note_%03d.md" % i), "w") as f:
            f.write("# Note %d\n\n" % i + para * 4)
    return str(path)


def test_a_run_whose_time_is_spent_on_the_files_names_those_files_and_the_list_once(monkeypatch, tmp_path):
    """The checks spend the time of the run on the first files; the rest of the files and the list are left over. A file is named for unfinished
    checks only when its own checks did not finish; the list is named once, as the list."""
    real = gi._clocked
    seen = set()

    def spend_after_some(st_out, op, args):
        if op == "checks":
            seen.add(args["path"])
            if len(seen) > 12:
                st_out.check_seconds = gi.CHECK_SECONDS_TOTAL           # the knob of the run: all of its time is spent
        return real(st_out, op, args)

    monkeypatch.setattr(gi, "_clocked", spend_after_some)
    code, out, _e = _run(monkeypatch, tmp_path / "out", _locked(), _honest_commands_folder(tmp_path / "p", 40), *ARGS)
    doc = json.loads(out)
    assert code == 3 and doc["letter"] in "DF", (code, doc["letter"])
    rows = [(f["file"], f["reason"]) for f in doc["not_graded"]["files"]]
    unfinished = [n for n, r in rows if r == "checks_timed_out"]
    assert rows.count((".", "list_timed_out")) == 1 and len(unfinished) == len(rows) - 1, rows
    assert 0 < len(unfinished) < 41, len(unfinished)                 # the files that were read are not named
    assert all(n.startswith(".claude/commands/") or n == "CLAUDE.md" for n in unfinished)


def test_the_child_answers_the_follow_question(tmp_path):
    project = _folder(tmp_path / "p")
    roots = [["AGENTS.md", "obeyed", (project / "AGENTS.md").read_text()]]
    args = {"roots": roots, "tasks": [], "walked": {"AGENTS.md": "obeyed"}, "root": str(project), "root_real": os.path.realpath(project), "exclude": []}
    with clock.Worker() as w:
        reply = w.call("follow", args, 20)
    assert reply.status == "ok" and "rows" in reply.result, reply.result
    assert reply.result["kinds"] == {"tools/x.sh": "run_under"}


def test_a_folder_of_slow_front_matter_files_is_graded_in_time(monkeypatch, tmp_path):
    root = tmp_path / "p"
    (root / ".cursor" / "rules").mkdir(parents=True)
    for i in range(8):
        (root / ".cursor" / "rules" / ("a%d.mdc" % i)).write_text("---\na:" + " " * 3600 + "x" * 320 + "\nalwaysApply: true\n---\nBe kind.\n")
    began = time.perf_counter()
    code, out, _e = _run(monkeypatch, tmp_path, _locked(), str(root), *ARGS)
    assert time.perf_counter() - began < 30
    assert json.loads(out)["letter"] == "A" and code in (0, None)


def test_a_folder_given_as_a_dot_is_listed_and_followed_by_the_child(tmp_path):
    """The child of the run works in an empty folder of its own, so the folder it reads must reach it as a full path."""
    import subprocess
    project = _folder(tmp_path / "p")
    env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    done = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-20", "."], capture_output=True, text=True,
                          env=env, cwd=str(project), timeout=120)
    doc = json.loads(done.stdout)
    assert {r["kind"] for r in doc["starters"]} == {"hook", "instruction_file", "always_on_rule"}, doc["starters"]
    assert {f["file"] for f in doc["followed"]["files"]} == {"tools/x.sh"}
