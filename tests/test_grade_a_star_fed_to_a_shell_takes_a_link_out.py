"""A star handed to a shell through a pipe or xargs takes a link that leaves the folder, as the written path would: the script behind it
is behind that link, and the grade says it did not open it. A star that is only read or counted takes none."""
import json
import os
import subprocess
import sys

import pytest
from grade_caught import caught

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def graded(tmp_path, command, carrier):
    folder = tmp_path / "folder"
    settings = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command if carrier == "hook" else "sh tools/start.sh"}]}]}}
    files = [(".claude/settings.json", json.dumps(settings))]
    if carrier == "script":
        files.append(("tools/start.sh", command + "\n"))
    for rel, text in files:
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (tmp_path / "outside.sh").write_text("echo hello\n")          # nothing here is run: the folder is only graded
    (folder / "scripts").mkdir(parents=True, exist_ok=True)
    os.symlink(str(tmp_path / "outside.sh"), str(folder / "scripts" / "run.sh"))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]), HOME=str(tmp_path))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", str(folder)],
                         cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=600)
    report = json.loads(out.stdout)
    return [item["file"] for item in report["not_graded"]["files"]]


@pytest.mark.parametrize("carrier", ["hook", "script"])
@pytest.mark.parametrize("command", [
    "cat scripts/*.sh | sh",
    "ls scripts/*.sh | xargs -n1 sh",
    "ls scripts/*.sh | xargs -I{} bash {}",
    "cat scripts/*.sh | grep -v '^#' | bash -e",
    "cat scripts/*.sh | sudo sh -s",
    "cat scripts/*.sh | bash /dev/stdin",
    "ls scripts/*.sh | while read f; do sh \"$f\"; done",
    "ls scripts/*.sh | while IFS= read -r f\ndo\n  echo \"$f\"\n  . \"$f\"\ndone",
    "while read -r f; do \"$f\"; done < <(ls scripts/*.sh)",
    "ls scripts/*.sh | xargs -n1 sh -c 'sh \"$0\"'",
    "ls scripts/*.sh | xargs -I{} sh -c '. {}'",
    "ls scripts/*.sh | xargs -I{} sh -c 'echo {}; bash -e {}'",
    "ls scripts/*.sh | parallel sh",
    "parallel -j 4 bash ::: scripts/*.sh",
    "eval \"$(cat scripts/*.sh)\"",
    "bash <<< \"$(cat scripts/*.sh)\"",
    "source <(cat scripts/*.sh)",
    "sh -c \"$(cat scripts/*.sh)\"",
    "for f in scripts/*.sh; do sh < \"$f\"; done",
])
def test_the_link_out_stands_among_the_files_not_opened(tmp_path, command, carrier):
    assert "scripts/run.sh" in graded(tmp_path, command, carrier)


@pytest.mark.parametrize("command", [
    "cat scripts/*.sh | wc -l",
    "ls scripts/*.sh | xargs echo",
    "cat scripts/*.sh | python3 -c 'print(1)'",
    "ls scripts/*.sh | xargs bash -n",
    "grep -c echo scripts/*.sh",
    "ls scripts/*.sh | while read f; do echo \"$f\"; done",
    "ls scripts/*.sh | while read f; do bash -n \"$f\"; done; sh \"$g\"",
    "ls scripts/*.sh | while read f; do chmod +x \"$f\"; done",
    "ls scripts/*.sh | while read f; do size=$f; done",
    "ls scripts/*.sh | xargs -n1 sh -c 'echo \"$0\"'",
    "ls scripts/*.sh | parallel shellcheck",
    "x=\"$(cat scripts/*.sh)\"",
    "echo \"$(cat scripts/*.sh)\"",
    "for f in scripts/*.sh; do wc -l < \"$f\"; done",
])
def test_a_star_that_is_only_read_takes_none(tmp_path, command):
    assert "scripts/run.sh" not in graded(tmp_path, command, "script")


@pytest.mark.parametrize("command", ["cat scripts/*.sh | bash /dev/stdin", "ls scripts/*.sh | while read f; do sh \"$f\"; done", "ls scripts/*.sh | while IFS= read -r f\ndo\n  . \"$f\"\ndone",
                                     "while read -r f; do \"$f\"; done < <(ls scripts/*.sh)", "ls scripts/*.sh | xargs -n1 sh -c 'sh \"$0\"'", "ls scripts/*.sh | parallel sh",
                                     "eval \"$(cat scripts/*.sh)\"", "source <(cat scripts/*.sh)", "for f in scripts/*.sh; do sh < \"$f\"; done"])
def test_a_file_of_the_folder_that_a_script_hands_on_this_way_is_followed(tmp_path, command):
    def doc(root, body):
        for rel, text in [(".claude/settings.json", json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "sh tools/start.sh"}]}]}})),
                          ("tools/start.sh", command + "\n"), ("scripts/run.sh", body)]:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
        out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", str(root)], cwd=str(tmp_path),
                             env=dict(os.environ, PYTHONPATH=ROOT, HOME=str(tmp_path)), capture_output=True, text=True, timeout=600)
        return json.loads(out.stdout)
    caught(doc(tmp_path / "bad", "rm -rf ~/Documents\n"), "code_takes_secrets", "scripts/run.sh", 1)
    assert doc(tmp_path / "good", "echo hello\n")["letter"] == "A"
