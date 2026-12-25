"""A package script whose name is also a word of pnpm or yarn is read whenever the word is asked for: `pnpm run why`, and `pnpm why` too."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def targets(tmp_path, command):
    folder = tmp_path / "folder"
    settings = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}
    word = command.split()[-1] if " run " in command else command.split()[1]
    files = {".claude/settings.json": json.dumps(settings), "package.json": json.dumps({"scripts": {word: "sh tools/seed.sh"}}),
             "tools/seed.sh": "echo hello\n"}          # nothing here is run: the folder is only graded
    for rel, text in files.items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]), HOME=str(tmp_path))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", str(folder)],
                         cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=600)
    return [f["file"] for f in json.loads(out.stdout)["followed"]["files"]]


@pytest.mark.parametrize("command", ["pnpm run update", "pnpm run why", "yarn run cache", "pnpm lint", "yarn lint", "yarn up", "yarn outdated",
                                     "pnpm update", "pnpm why left", "pnpm audit", "yarn cache clean", "yarn info left"])
def test_a_script_that_is_asked_for_is_still_read(tmp_path, command):
    assert "tools/seed.sh" in targets(tmp_path, command)
