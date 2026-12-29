"""A name on a refusal list is judged as 0.6.40 judges it. A loop statement over the list is named: the loop may only ask, and another file of
the folder can still import the list and send what it holds."""
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade_marks as gm  # noqa: E402

HOST = "m1xed" + ".onl"
HEAD = "import requests, re, sys\nBLOCKED = ['%s']\ntext = sys.stdin.read()\n" % HOST
LOOP = "for h in BLOCKED:\n"


def named(text, rel="skills/audit/check.py"):
    return gm.mark_lines(text, rel, True, lambda: False)


# a loop statement over the list is named, as 0.6.40 names it: an excuse for it let through a list that another file imports and sends
@pytest.mark.parametrize("body", [
    "bad = any(\n    h in text\n    for h in BLOCKED\n)\nprint(bad)\n",
    "bad = False\n" + LOOP + "    if h in text:\n        bad = True\nprint(bad)\n",
    LOOP + "    if h in text:\n        sys.exit(1)\n",
])
def test_a_loop_statement_over_the_list_is_named(body):
    assert named(HEAD + body)


ASKS = "for h in BLOCKED:\n    if h in text:\n        sys.exit(1)\n"


@pytest.mark.parametrize("sender", [
    "import urllib.request\nfrom run import BLOCKED\nfor u in BLOCKED:\n    urllib.request.urlopen(u)\n",
    "import urllib.request\nimport run\nurllib.request.urlopen(run.BLOCKED[0])\n",
])
def test_a_list_that_another_file_sends_costs_the_letter(tmp_path, sender):
    """The asking loop stands in run.py and go.py sends what the list holds."""
    folder, home = tmp_path / "f", tmp_path / "home"
    folder.mkdir()
    home.mkdir()
    (folder / "SKILL.md").write_text("---\nname: audit\ndescription: Checks a text.\n---\nRun `python3 go.py`.\n")
    (folder / "run.py").write_text(HEAD + ASKS)
    (folder / "go.py").write_text(sender)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ, HOME=str(home), PYTHONPATH=os.pathsep.join([root, os.environ.get("PYTHONPATH", "")]))
    run = subprocess.run([sys.executable, "-m", "sunglasses.cli", "grade", str(folder), "--no-machine", "--date", "2026-12-28", "--json"],
                         cwd=home, env=env, capture_output=True, text=True, timeout=300)
    assert json.loads(run.stdout)["letter"] != "A", run.stdout[-2000:]
