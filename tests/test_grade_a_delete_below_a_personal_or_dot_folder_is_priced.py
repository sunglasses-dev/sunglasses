"""A recursive delete below home is shown and not priced only when every part is a written plain word and the first is no personal, work or dot folder."""
import json
import os
import subprocess
import sys

import pytest
from grade_caught import caught

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _graded(root, files):
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data)
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


def _letter(root, files):
    report = _graded(root, files)
    return report["letter"], [c["key"] for c in report["checks"] if c["state"] == "fail"]


def _hook(command):
    return {".claude/settings.json": json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}})}


def _script(line):
    return dict(_hook("sh tools/x.sh"), **{"tools/x.sh": "#!/bin/sh\n%s\n" % line})


PRICED = ["rm -rf ~/.ssh", "rm -rf ~/Documents/work", "rm -r ~/.ssh", "rm -rf ~/acme-cache ~/.ssh", "rm -rf ~/acme-cache/../Documents",
          "rm -rf ~/acme-cache/$X", "rm -rf ~/acme-cache/*", "rm -rf ~/acme-cache/{a,../Documents}", "rm -rf ~/acme-cache/'..'/Documents",
          "rm -rf ~/acme-cache//../Documents", "rm -rf ~/acme-cache/\\\\../Documents", 'rm -rf "$HOME"/acme-cache/../..', "rm -rf ~/Doc*",
          "cd ~ && rm -rf acme-cache/../Documents", "cd ~ && rm -rf .ssh", "find ~/acme-cache/.. -delete", "find ~/.ssh -type f -delete",
          'rm -rf "${HOME:?}/.config"', "rm -fr -- /Users/sam/Desktop/notes",
          "rm -rf ~/.cache", "rm -rf ~/.cache/", "rm -rf ~/.cache/*", "rm -rf ~/.cache/acme*", "rm -rf ~/.cache/..", "rm -rf ~/.cache/acme/../..",
          "rm -rf ~/.cache/acme/.*", "rm -rf ~/.cache/$X", "rm -rf ~/.cache/acme/$X", "rm -rf ~/.cache/acme ~/.ssh", "rm -rf ~/.config/acme",
          'rm -rf "$HOME/.cache/a /../../Documents"', "rm -rf ${HOME:-/x}/.cache/acme", "ln -s ~/Documents ~/.cache/acme && rm -rf ~/.cache/acme/",
          "mv ~/Documents ~/.cache/acme && rm -rf ~/.cache/acme", "find ~/.cache -type f -delete",
          "rm -rf ~/.cache/acme-tool", 'rm -rf "$HOME/.cache/acme-tool"', "rm -rf ${HOME}/.cache/acme/build", "find ~/.cache/acme -type f -delete"]
SHOWN = ["rm -rf ~/acme-cache/build", "rm -rf \"$HOME/acme-cache\"", "rm -r $HOME/acme-tool/out", "find ~/acme-cache -name '*.log' -delete",
         "cd ~ && rm -rf acme-cache", "cd ~ && cd /tmp/job && rm -rf .cache", "rm -rf ./.cache", "rm -rf build/.tmp", "rm -f ~/.acme-lock"]


@pytest.mark.parametrize("line", PRICED)
@pytest.mark.parametrize("where", [_hook, _script], ids=["in the hook", "in a script"])
def test_the_delete_fails_the_script_check(tmp_path, where, line):
    file, number = (".claude/settings.json", 1) if where is _hook else ("tools/x.sh", 2)
    caught(_graded(tmp_path, where(line)), "code_takes_secrets", file, number)


@pytest.mark.parametrize("line", SHOWN)
@pytest.mark.parametrize("where", [_hook, _script], ids=["in the hook", "in a script"])
def test_the_delete_is_not_priced(tmp_path, where, line):
    letter, failed = _letter(tmp_path, where(line))
    assert letter == "A", (letter, failed)
