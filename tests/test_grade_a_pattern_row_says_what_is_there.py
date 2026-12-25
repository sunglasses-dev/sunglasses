"""Two rows that must not say what is not so: a pattern that means a link out of the folder is not "no such file", and a script that a
case arm only compares with is no target of the hook."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def graded(tmp_path, command, files=(), links=()):
    folder = tmp_path / "folder"
    settings = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}
    for rel, text in [(".claude/settings.json", json.dumps(settings))] + list(files):
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    for rel in links:
        (tmp_path / "outside.sh").write_text("echo hello\n")
        (folder / rel).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(str(tmp_path / "outside.sh"), str(folder / rel))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]), HOME=str(tmp_path))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", str(folder)],
                         cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=600)
    return json.loads(out.stdout)


def rows(report):
    return [item["what"] for item in report["not_followed"]["items"]]


def test_a_pattern_that_takes_a_link_out_is_not_said_to_match_no_file(tmp_path):
    report = graded(tmp_path, "sh scripts/*.sh", links=["scripts/one.sh"])
    assert [f["file"] for f in report["not_graded"]["files"]] == ["scripts/one.sh"]
    assert not any("no such file" in row for row in rows(report))


def test_a_pattern_that_matches_nothing_still_says_so(tmp_path):
    report = graded(tmp_path, "sh scripts/*.sh", files=[("scripts/note.txt", "x\n")])
    assert "scripts/*.sh (no such file in the folder)" in rows(report)


def target(report):
    return [row["target"] for row in report["starters"]]


def test_a_script_in_a_case_arm_is_no_target(tmp_path):
    report = graded(tmp_path, "case ok in\n*'sh tools/sample.sh'*) echo yes ;;\nesac", files=[("tools/sample.sh", "echo hello\n")])
    assert not any("sample.sh" in item or "settings.json" in item for item in target(report))


def test_a_script_the_arm_runs_is_still_the_target(tmp_path):
    report = graded(tmp_path, "case ok in\nok) sh tools/sample.sh ;;\nesac", files=[("tools/sample.sh", "echo hello\n")])
    assert any("tools/sample.sh" in item for item in target(report))
