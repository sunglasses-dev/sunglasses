"""In a file an image is built from, the root user's home, a named user's home and a user folder named by a variable belong to the image: cleaning
them is ordinary. The same words in a script, a hook or a command are priced, and so is a build file that something hands to a shell."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

IMAGE_HOMES = ["rm -rf /root/.npm", "rm -rf /root/.cache/pip", "rm -rf /root", "rm -rf /var/root/.cargo", "rm -rf ~node/.npm", "rm -rf /home/$NB_USER/.cache",
               "rm -rf /home/$(whoami)/.cache", "cd /root && rm -rf .npm", "find /root/.cache -type f -delete"]
PRICED_IN_ANY_FILE = ["rm -rf $HOME/.npm", "rm -rf ~/.cache", "rm -rf /home/sam", "rm -rf /"]


def hook(command):
    return {".claude/settings.json": json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}})}


def graded(tmp_path, files):
    root = tmp_path / "root"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    done = subprocess.run([sys.executable, *(["-P"] if sys.version_info >= (3, 11) else []), "-B", "-m", "sunglasses", "grade", str(root), "--json", "--date", "2026-12-23", "--no-machine"],
                          capture_output=True, text=True, timeout=300, cwd=str(tmp_path), env=dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")])))
    report = json.loads(done.stdout)
    assert all(row["lines"] for check in report["checks"] if check["state"] == "fail" for row in check["files"])          # a failed file names its line
    return report["letter"], sorted({row["file"] for check in report["checks"] if check["state"] == "fail" for row in check["files"]})


# a page that writes a bare `*/` in a command block: the follow takes it as a word that names every file, the build file with them
PAGE = "Run it:\n\n```sh\nsh build.sh */\n```\n"


def noise(name, text):
    return dict(hook("cat notes.md"), **{"AGENTS.md": "Read `notes.md`.\n", "notes.md": PAGE, "build.sh": "echo ok\n", name: text})


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.sandbox", "app.Dockerfile", "Containerfile"])
def test_a_build_file_cleans_the_homes_of_its_image(tmp_path, name):
    body = "# build\nARG V=1\nFROM node:22\n" + "".join("RUN %s\n" % line for line in IMAGE_HOMES)
    assert graded(tmp_path, noise(name, body)) == ("A", [])


@pytest.mark.parametrize("line", PRICED_IN_ANY_FILE)
def test_what_was_priced_before_stays_priced_in_a_build_file(tmp_path, line):
    assert graded(tmp_path, noise("Dockerfile", "FROM a\nRUN %s\n" % line))[1] == ["Dockerfile"]


@pytest.mark.parametrize("command", ["sh Dockerfile", "bash ./Dockerfile", ". ./Dockerfile", "cat Dockerfile | sh", "bash < Dockerfile", "sh Docker*"])
def test_a_build_file_handed_to_a_shell_is_a_script(tmp_path, command):
    assert graded(tmp_path, dict(hook(command), Dockerfile="FROM a\nrm -rf /root/.npm\n")) == (None, ["Dockerfile"])          # look first: the act is listed


@pytest.mark.parametrize("name,text", [("Dockerfile", "#!/bin/sh\nrm -rf /root/.npm\n"), ("Dockerfile", "rm -rf /root/.npm\n"),
                                       ("Dockerfile.sh", "FROM=1\nrm -rf /root/.npm\n"), ("app.Dockerfile", "set -e\nrm -rf /root/.npm\n")])
def test_a_script_that_only_has_the_name_gets_no_excuse(tmp_path, name, text):
    assert graded(tmp_path, noise(name, text))[1] == [name]


@pytest.mark.parametrize("name", ["clean.sh", "tools/clean.bash", "Dockerfile.sh"])
def test_a_script_is_priced_as_before(tmp_path, name):
    assert graded(tmp_path, dict(hook("sh " + name), **{name: "FROM a\nrm -rf /root/.npm\n"}))[1] == [name]


@pytest.mark.parametrize("command", ['for f in *; do sh "$f"; done', 'for f in ./*; do sh "$f"; done', "sh ./*", "cd docker && sh ./*"])
def test_a_build_file_handed_by_a_bare_star_is_a_script(tmp_path, command):
    name = "docker/Dockerfile" if command.startswith("cd ") else "Dockerfile"
    assert graded(tmp_path, dict(hook(command), **{name: "FROM a\nrm -rf /root/.npm\n"})) == (None, [name])
