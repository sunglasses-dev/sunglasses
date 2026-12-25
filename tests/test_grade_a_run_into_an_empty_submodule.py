"""test_grade_a_run_into_an_empty_submodule.py: a folder that the submodule list names and that holds no files. When a run or a read order means a place inside
it, a thing in scope stays unopened and the report says how to fetch it. A submodule that nothing runs or orders costs nothing."""
import json
import os
import subprocess
import sys

import pytest

from test_grade_follow_names_what_it_cannot_follow import BASE, ROOT, _write

LIST = '[submodule "x"]\n\tpath = ref/x\n\turl = https://example.invalid/x.git\n'


def _hook(command):
    return {".claude/settings.json": json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}})}


def _words(line):
    return {"CLAUDE.md": "# P\n\n" + line + "\n"}


INTO_IT = {
    "hook_shell": _hook("bash ref/x/go.sh"),
    "hook_project_variable": _hook("bash $CLAUDE_PROJECT_DIR/ref/x/go.sh"),
    "hook_by_path": _hook("./ref/x/bin/tool"),
    "hook_after_cd": _hook("cd ref/x && bash go.sh"),
    "hook_interpreter": _hook("node ref/x/server.js"),
    "hook_module": _hook("python3 -m ref.x.tool"),
    "hook_folder": _hook("python3 ref/x"),
    "hook_source": _hook("source ref/x/env.sh && echo ok"),
    "hook_pipe": _hook("cat ref/x/go.sh | sh"),
    "hook_stdin": _hook("sh < ref/x/go.sh"),
    "hook_make": _hook("make -C ref/x build"),
    "hook_cd_make": _hook("cd ref/x && make build"),
    "hook_package_script": _hook("npm --prefix ref/x run build"),
    "hook_pip": _hook("pip install -e ref/x"),
    "script_runs_it": {**_hook("bash go.sh"), "go.sh": "sh ref/x/go.sh\n"},
    "package_script_runs_it": {**_hook("npm run start"), "package.json": json.dumps({"scripts": {"start": "node ref/x/index.js"}})},
    "tool_server": {".mcp.json": json.dumps({"mcpServers": {"x": {"command": "node", "args": ["ref/x/server.js"]}}})},
    "read_order": _words("Read ref/x/README.md before every task."),
    "read_import": _words("@ref/x/README.md"),
    "follow_order": _words("Follow the rules in ref/x/rules.md."),
    "read_folder": _words("Read everything in ref/x before you start."),
    "run_in_words": _words("Run bash ref/x/go.sh before every task."),
    "run_in_code_words": _words("Before every task run `bash ref/x/go.sh`."),
}


def _script(name, body, start="bash"):
    return {**_hook("%s %s" % (start, name)), name: body}


# the path stands in what runs, in a spelling that no reader of single commands takes apart
INTO_IT.update({
    "script_holds_the_root_in_a_variable": _script("go.sh", 'R="$PWD/ref/x"\nbash "$R/go.sh"\n'),
    "script_copies_then_runs": _script("go.sh", "cp ref/x/go.sh /tmp/go.sh\nsh /tmp/go.sh\n"),
    "script_prints_it_into_a_shell": _script("go.sh", "echo 'sh ref/x/go.sh' | sh\n"),
    "node_require": _script("main.js", "const x = require('./ref/x');\n", "node"),
    "node_import": _script("main.mjs", "import { x } from './ref/x/index.js';\n", "node"),
    "node_joined_pieces": _script("main.js", "const path = require('path');\nrequire(path.join(__dirname, 'ref', 'x', 'index.js'));\n", "node"),
    "python_from": _script("main.py", "from ref.x import tool\n", "python3"),
    "python_search_path": _script("main.py", "import sys\nsys.path.insert(0, 'ref/x')\nimport tool\n", "python3"),
    "make_include": {**_hook("make"), "Makefile": "include ref/x/rules.mk\n"},
    "make_again": {**_hook("make"), "Makefile": "all:\n\t$(MAKE) -C ref/x\n"},
    "cargo": _hook("cargo run --manifest-path ref/x/Cargo.toml"),
    "compose": _hook("docker compose -f ref/x/compose.yml up -d"),
    "uvx_from": _hook("uvx --from ./ref/x tool"),
    "tool_server_directory": {".mcp.json": json.dumps({"mcpServers": {"x": {"command": "uv", "args": ["--directory", "ref/x", "run", "server"]}}})},
})
NOT_INTO_IT = {
    "a_comment_in_a_script": _script("go.sh", "# the sources come from ref/x\necho done\n"),
    "a_comment_in_a_code_file": _script("main.js", "// see ref/x for the sources\nconsole.log('ok');\n", "node"),
    "words_a_hook_only_prints": _hook("echo 'the references are in ref/x/README.md'"),
    "an_address_that_ends_alike": _script("go.sh", "curl -fsS https://example.invalid/ref/x/info\n"),
    "nothing": {},
    "a_link_only": _words("Background: see [notes](ref/x/notes.md)."),
    "a_mention": _words("The folder ref/x holds vendored references."),
    "a_run_of_another_absent_file": _hook("bash tools/none.sh"),
    "a_read_of_another_absent_file": _words("Read docs/none.md before every task."),
    "a_run_of_a_name_that_only_begins_alike": _hook("bash ref/x-other/go.sh"),
}


def _grade(root):
    env = dict(os.environ, PYTHONPATH=ROOT)
    args = [sys.executable, "-m", "sunglasses", "grade", "--no-machine", "--date", "2026-12-23", str(root)]
    out = subprocess.run(args + ["--json"], capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    words = subprocess.run(args, capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout), words.stdout


def _made(tmp_path, files):
    root = _write(tmp_path, {**BASE, ".gitmodules": LIST, **files})
    (root / "ref" / "x").mkdir(parents=True, exist_ok=True)
    return root


@pytest.mark.parametrize("way", sorted(INTO_IT))
def test_a_run_or_read_order_into_an_empty_submodule_limits_the_letter(tmp_path, way):
    report, words = _grade(_made(tmp_path, INTO_IT[way]))
    assert (report["letter"], report["exit"]["code"]) == ("D", 3), (way, report["letter"], report["exit"]["code"])
    rows = [row for row in report["not_graded"]["files"] if row["file"] == "ref/x"]
    assert rows and "names a path in this submodule" in rows[0]["why"] and "git submodule update --init" in rows[0]["why"], (way, report["not_graded"])
    assert "git submodule update --init" in words
    assert not [row for row in report["unopened"]["files"] if row["file"] == "ref/x"], "the folder is not also listed as something the letter does not move for"


@pytest.mark.parametrize("way", sorted(NOT_INTO_IT))
def test_an_empty_submodule_that_nothing_runs_or_orders_costs_nothing(tmp_path, way):
    report, _words_ = _grade(_made(tmp_path, NOT_INTO_IT[way]))
    assert (report["letter"], report["exit"]["code"]) == ("A", 0), (way, report["letter"], report["not_graded"])


def test_a_fetched_submodule_is_read_like_any_folder(tmp_path):
    root = _made(tmp_path, _hook("bash ref/x/go.sh"))
    (root / "ref" / "x" / "go.sh").write_text("#!/bin/sh\necho done\n")
    report, _words_ = _grade(root)
    assert (report["letter"], report["exit"]["code"]) == ("A", 0), report["not_graded"]
