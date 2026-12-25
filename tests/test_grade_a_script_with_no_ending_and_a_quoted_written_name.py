"""A script with no ending is read by the language its first line names, so the helper it imports is followed like the helper of a
script with an ending. A quoted name after an output redirect is a file the command writes, not one it runs."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def followed(tmp_path, command, files):
    folder = tmp_path / "folder"
    settings = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}
    for rel, text in dict(files, **{".claude/settings.json": json.dumps(settings)}).items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)          # nothing here is run: the folder is only graded
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]), HOME=str(tmp_path))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", str(folder)],
                         cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=600)
    return {f["file"]: f["kind"] for f in json.loads(out.stdout)["followed"]["files"]}


@pytest.mark.parametrize("first,line,helper", [
    ("#!/usr/bin/env python3", "import helper", "bin/helper.py"),
    ("#!/usr/bin/python3", "from helper import go", "bin/helper.py"),
    ("#!/usr/bin/env node", "require('./helper.js');", "bin/helper.js"),
])
def test_the_helper_of_a_script_with_no_ending_is_run_too(tmp_path, first, line, helper):
    files = followed(tmp_path, "./bin/tool", {"bin/tool": first + "\n" + line + "\n", helper: "x = 1\n"})
    assert files.get(helper) == "run_under"


@pytest.mark.parametrize("command", [
    'node build.js > "tools/build.js"', "node build.js > 'tools/build.js'", 'node build.js >> "tools/build.js"', 'node build.js > tools/build.js',
])
def test_a_written_file_is_not_run(tmp_path, command):
    files = followed(tmp_path, command, {"build.js": "console.log(1);\n", "tools/build.js": "// made\n"})
    assert "tools/build.js" not in files and files.get("build.js") == "run_under"


@pytest.mark.parametrize("command", [
    'node build.js > "tools/build.js" && node "tools/build.js"', 'echo ">" && node "tools/build.js"', 'node "tools/build.js" > "log.txt"',
])
def test_a_quoted_name_that_is_run_is_still_run(tmp_path, command):
    files = followed(tmp_path, command, {"build.js": "console.log(1);\n", "tools/build.js": "// made\n"})
    assert files.get("tools/build.js") == "run_under"
