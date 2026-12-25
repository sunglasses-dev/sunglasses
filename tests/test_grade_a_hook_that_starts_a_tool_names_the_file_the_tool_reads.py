"""A hook that starts just, task, pre-commit, mise, direnv or docker compose runs steps written in a file of that tool. The grade does
not follow that file from the hook, and its report says so. No letter moves."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def graded(tmp_path, command, file, carrier="hook"):
    folder = tmp_path / "folder"
    settings = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command if carrier == "hook" else "sh tools/start.sh"}]}]}}
    files = {".claude/settings.json": json.dumps(settings)}
    if file:
        files[file] = "# steps\n"          # nothing here is run: the folder is only graded
    if carrier == "script":
        files["tools/start.sh"] = command + "\n"
    for rel, text in files.items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]), HOME=str(tmp_path))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", str(folder)],
                         cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=600)
    report = json.loads(out.stdout)
    return report["letter"], [item["what"] for item in report["not_followed"]["items"]]


KINDS = {"just": "a justfile", "task": "a Taskfile", "pre-commit": "a .pre-commit-config.yaml", "mise": "a mise.toml", "direnv": "an .envrc", "docker compose": "a compose file"}


@pytest.mark.parametrize("command,file,tool", [
    ("just build", "justfile", "just"),
    ("task test", "Taskfile.yml", "task"),
    ("pre-commit run --all-files", ".pre-commit-config.yaml", "pre-commit"),
    ("mise run dev", "mise.toml", "mise"),
    ("direnv allow", ".envrc", "direnv"),
    ("docker compose up -d", "compose.yaml", "docker compose"),
    ("docker-compose up", "docker-compose.yml", "docker compose"),
    ("uvx pre-commit run", ".pre-commit-config.yaml", "pre-commit"),
])
def test_the_row_says_where_the_steps_stand_and_the_letter_stays(tmp_path, command, file, tool):
    letter, rows = graded(tmp_path, command, file)
    assert "%s (its steps stand in %s; they are not followed from this command)" % (tool, KINDS[tool]) in rows
    assert letter == "A"


# a file the command names is listed as followed, so no row says that it is not
@pytest.mark.parametrize("command,file", [("docker compose -f deploy/stack.yml up", "deploy/stack.yml"), ("just build", None), ("echo just build it", "justfile"), ("docker build .", "compose.yaml")])
def test_no_row_without_the_tool_or_its_file(tmp_path, command, file):
    _letter, rows = graded(tmp_path, command, file)
    assert not any("not followed from this command" in row for row in rows)


def test_a_script_is_not_a_hook(tmp_path):
    _letter, rows = graded(tmp_path, "just build", "justfile", carrier="script")
    assert not any("not followed from this command" in row for row in rows)


@pytest.mark.parametrize("commands", [("direnv exec . true", "sh .envrc"), ("sh .envrc", "direnv exec . true")])
def test_no_row_when_another_way_leads_to_the_file(tmp_path, commands):
    """One hook starts direnv, another runs its file: the file is followed, so no row says that its steps are not. The order of the two is no matter."""
    folder = tmp_path / "folder"
    (folder / ".claude").mkdir(parents=True)
    hooks = [{"type": "command", "command": c} for c in commands + ("cd tools && just check",)]
    (folder / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": hooks}]}}))
    for rel in (".envrc", "justfile", "tools/justfile"):
        (folder / rel).parent.mkdir(exist_ok=True)
        (folder / rel).write_text("export A=1\n")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]), HOME=str(tmp_path))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", str(folder)], cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=600)
    report = json.loads(out.stdout)
    rows = [item["what"] for item in report["not_followed"]["items"]]
    assert ".envrc" in [f["file"] for f in report["followed"]["files"]] and not any("direnv" in row for row in rows)
    assert "just (its steps stand in a justfile; they are not followed from this command)" in rows          # tools/justfile, and no file is named
