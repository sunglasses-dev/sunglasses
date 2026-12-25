"""The words of the followed list are true: a page that only the text of other pages leads to is not printed as a file the agent runs under. It is
obeyed where the words say to read it and named where they do not. A file that any command, order, make file, package file or script holds the name of
keeps the words."""
import json
import os
import subprocess
import sys

import pytest

from sunglasses import grade

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _report(root, files):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


def _kinds(report):
    return {entry["file"]: entry["kind"] for entry in report["followed"]["files"]}


def _hook(command):
    return json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}})


GUIDE = "# Guide\n\n- `docs/other.md` holds the design.\n- Licensed under 'LICENSE'.\n"
PAGES = {"docs/guide.md": GUIDE, "docs/other.md": "# Other\n\nSmall changes.\n", "LICENSE": "MIT\n"}

# each folder reaches a page a different way, and only the text of a page leads to it
NOTHING_RUNS = {
    "a page read as a script": {"AGENTS.md": "# Agents\n\nRead `pkg/AGENTS.md` first. Line endings come from `.gitattributes`.\n",
                                "pkg/AGENTS.md": "# Pkg\n\nThe rules of `../AGENTS.md` hold.\n", ".gitattributes": "* text=auto\n"},
    "a page another page mentions": {"AGENTS.md": "# Agents\n\nRead `pkg/AGENTS.md` first.\n", "pkg/AGENTS.md": "# Pkg\n\nThe rules of `../AGENTS.md` hold; see `docs/guide.md`.\n"},
    "a file with no ending that a page says to read": {"AGENTS.md": "# Agents\n\nRead `pkg/AGENTS.md` first.\n", "pkg/AGENTS.md": "# Pkg\n\nRead `LICENSE` before a release.\n"},
}


@pytest.mark.parametrize("name", sorted(NOTHING_RUNS))
def test_a_page_nothing_runs_is_never_printed_run_under(tmp_path, name):
    report = _report(tmp_path, {**PAGES, **NOTHING_RUNS[name]})
    pages = {file: kind for file, kind in _kinds(report).items() if file.endswith(".md") or file in ("LICENSE", ".gitattributes")}
    assert pages, "the folder follows no page, so it tests nothing"
    assert report["not_graded"]["count"] == 0, report["not_graded"]
    assert "run_under" not in pages.values(), pages
    for file in pages:
        assert "%s (run under)" % file not in grade.render_text(report)


def test_a_page_the_words_say_to_read_is_obeyed(tmp_path):
    report = _report(tmp_path, {**PAGES, "AGENTS.md": "# Agents\n\nBefore any change read `docs/other.md`.\n", "CLAUDE.md": "# C\n\nSee `docs/other.md`.\n"})
    assert _kinds(report)["docs/other.md"] == "obeyed"


def test_the_sentence_says_what_the_second_kind_is(tmp_path):
    report = _report(tmp_path, {**PAGES, **NOTHING_RUNS["a page another page mentions"],
                                ".claude/settings.json": _hook("bash go.sh"), "go.sh": "echo ready\n"})
    line = next(line for line in grade.render_text(report).splitlines() if line.startswith("Followed: "))
    assert "a file of the second kind is run, or named or matched by a command or a script" in line


HANDED = {
    "a shell by name": "sh tools/{}", "its own path": "./tools/{}", "a pipe": "cat tools/{} | sh", "its input": "bash < tools/{}", "source": ". tools/{}",
    "a continued line": "sh \\\n  tools/{}", "exec": "exec tools/{}",
}
IN_A_HOOK = {"a variable": "F=tools/{}; sh $F", "a substitution": "x=$(tools/{})", "evaluated text": 'eval "$(cat tools/{})"'}


@pytest.mark.parametrize("name", ["notes.txt", "README.md", "data.json"])
@pytest.mark.parametrize("how", sorted(IN_A_HOOK))
def test_a_file_a_hook_runs_by_a_longer_way_keeps_the_words(tmp_path, how, name):
    report = _report(tmp_path, {".claude/settings.json": _hook(IN_A_HOOK[how].format(name)), "tools/" + name: "echo ready\n"})
    assert _kinds(report)["tools/" + name] == "run_under"


@pytest.mark.parametrize("name", ["notes.txt", "README.md"])
@pytest.mark.parametrize("how", sorted(HANDED))
def test_a_page_a_line_hands_to_a_shell_keeps_the_words(tmp_path, how, name):
    report = _report(tmp_path, {".claude/settings.json": _hook("bash go.sh"), "go.sh": HANDED[how].format(name) + "\n", "tools/" + name: "echo ready\n"})
    assert _kinds(report)["tools/" + name] == "run_under"


@pytest.mark.parametrize("name", ["notes.txt", "data.json"])
@pytest.mark.parametrize("where", ["hook", "npm", "make", "order"])
def test_a_file_any_command_holds_the_name_of_keeps_the_words(tmp_path, where, name):
    command = "cat tools/%s | sh" % name
    files = {
        "hook": {".claude/settings.json": _hook(command)},
        "npm": {".claude/settings.json": _hook("npm run go"), "package.json": json.dumps({"scripts": {"go": command}})},
        "make": {".claude/settings.json": _hook("make go"), "Makefile": "go:\n\t%s\n" % command},
        "order": {"CLAUDE.md": "# P\n\nRun `%s` before every task.\n" % command},
    }[where]
    report = _report(tmp_path, {**files, "tools/" + name: "echo ready\n"})
    assert _kinds(report)["tools/" + name] == "run_under"


def test_a_page_a_script_only_lists_keeps_the_words(tmp_path):
    report = _report(tmp_path, {**PAGES, ".claude/settings.json": _hook("bash go.sh"),
                                "go.sh": 'FILES=(\n  "docs/guide.md"\n  "LICENSE"\n)\nfor f in "${FILES[@]}"; do sed -i.bak s/a/b/ "$f"; done\n'})
    assert _kinds(report)["docs/guide.md"] == "run_under"


def test_a_make_file_and_a_package_file_a_command_starts_keep_the_words(tmp_path):
    report = _report(tmp_path, {".claude/settings.json": _hook("make build && npm run lint"), "Makefile": "build:\n\techo ready\n",
                                "package.json": json.dumps({"scripts": {"lint": "echo ready"}})})
    assert _kinds(report) == {"Makefile": "run_under", "package.json": "run_under"}


STARTED = {
    "a first line that names its shell, reached by an import": {".claude/settings.json": _hook("node go.mjs"), "go.mjs": 'import p from "./tools/start";\n',
                                                               "tools/start": "#!/bin/sh\necho ready\n"},
    "a file with no ending started by its path": {".claude/settings.json": _hook("bash go.sh"), "go.sh": "tools/start --now\n", "tools/start": "echo ready\n"},
}


@pytest.mark.parametrize("name", sorted(STARTED))
def test_a_program_with_no_ending_keeps_the_words(tmp_path, name):
    assert _kinds(_report(tmp_path, STARTED[name]))["tools/start"] == "run_under"
