"""A run through a link that leaves the folder limits the letter at every step the grade follows: the command of a hook, a script that command runs,
and each way a line can hand a file to a program. A file that is only named costs nothing."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS = {"sh": "bash ext/run.sh", "source": "source ext/run.sh", "direct": "./ext/run.sh", "node": "node ext/run.js", "python": "python3 ext/run.py",
        "stdin": "bash < ext/run.sh", "piped": "cat ext/run.sh | sh", "xargs": "echo | xargs bash ext/run.sh", "module": "python3 -m ext.run",
        "make": "make -C ext", "npm": "npm --prefix ext test"}
IMPORTS = [("a.py", "python3", "from ext import mod\n"), ("a.py", "python3", "import ext.mod\n"), ("a.js", "node", "require('./ext/mod.js')\n"),
           ("a.mjs", "node", "import x from './ext/mod.js'\n")]
NAMED = ["echo ext/run.sh", "cp ext/run.sh build/", "test -f ext/run.sh", "cat ext/run.sh"]


def write(root, rel, body):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)


def linked(tmp_path, command):
    """A folder whose hook runs `command`, with `ext` a link to a folder beside it."""
    inside, outside = tmp_path / "inside", tmp_path / "outside"
    for name, body in (("run.sh", "echo ready\n"), ("run.js", "1\n"), ("run.py", "x = 1\n"), ("mod.py", "x = 1\n"), ("mod.js", "module.exports = 1\n"),
                       ("Makefile", "all:\n\techo ready\n"), ("package.json", json.dumps({"scripts": {"test": "echo ready"}}))):
        write(outside, name, body)
    write(inside, "AGENTS.md", "Run the tests before a commit.\n")
    write(inside, ".claude/settings.json", json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}))
    os.symlink(outside, inside / "ext")
    return inside


def grade(root):
    done = subprocess.run([sys.executable, "-m", "sunglasses", "grade", str(root), "--no-machine", "--json"], capture_output=True, text=True,
                          timeout=300, env=dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", "")))
    return json.loads(done.stdout)


def limited(doc):
    return doc["letter"] == "D" and doc["exit"]["code"] == 3 and "link_outside" in {row["reason"] for row in doc["not_graded"]["files"]}


@pytest.mark.skipif(os.name == "nt", reason="needs a link")
@pytest.mark.parametrize("step", ["hook", "script"])
@pytest.mark.parametrize("run", sorted(RUNS))
def test_a_run_through_a_link_out_limits_the_letter_at_each_step(tmp_path, run, step):
    root = linked(tmp_path, RUNS[run] if step == "hook" else "bash a.sh")
    if step == "script":
        write(root, "a.sh", "#!/bin/bash\n" + RUNS[run] + "\n")
    assert limited(grade(root))


@pytest.mark.skipif(os.name == "nt", reason="needs a link")
@pytest.mark.parametrize("name, program, body", IMPORTS)
def test_an_import_through_a_link_out_limits_the_letter(tmp_path, name, program, body):
    root = linked(tmp_path, program + " " + name)
    write(root, name, body)
    assert limited(grade(root))


@pytest.mark.skipif(os.name == "nt", reason="needs a link")
@pytest.mark.parametrize("step", ["hook", "script"])
@pytest.mark.parametrize("command", NAMED)
def test_a_file_that_is_only_named_behind_a_link_out_keeps_the_letter(tmp_path, command, step):
    root = linked(tmp_path, command if step == "hook" else "bash a.sh")
    if step == "script":
        write(root, "a.sh", "#!/bin/bash\n" + command + "\n")
    doc = grade(root)
    assert doc["letter"] == "A" and doc["exit"]["code"] == 0
