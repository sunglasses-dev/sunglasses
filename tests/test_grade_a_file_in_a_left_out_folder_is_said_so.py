"""A folder the grade leaves out (vendor, dist, build, node_modules) stays left out. A file of it that a hook, a tool or an order runs or orders read is
read, that one file. A name there that the owner hides with --exclude is listed with that reason, and a name that stands nowhere keeps its own."""
import json
import os
import subprocess
import sys

import pytest

from test_grade_follow_names_what_it_cannot_follow import BASE, ROOT, SETTINGS, _followed, _grade, _rows, _write

FOLDERS = ("vendor", "dist", "build", "node_modules")


def _reason(folder):
    return " (in a folder that is left out (%s))" % folder


@pytest.mark.parametrize("folder", FOLDERS)
def test_a_hook_that_runs_a_file_in_a_left_out_folder_reads_that_file(tmp_path, folder):
    report = _grade(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % ("bash %s/x.sh" % folder), folder + "/x.sh": "echo hello\n"}))
    assert folder + "/x.sh" in _followed(report), report["followed"]
    assert not [r for r in _rows(report) if "left out" in r[1] or "no such file" in r[1]], _rows(report)
    assert report["letter"] == "A" and report["exit"]["code"] == 0


def test_the_same_after_a_folder_change_and_in_a_tool_entry(tmp_path):
    moved = _grade(_write(tmp_path / "a", {**BASE, ".claude/settings.json": SETTINGS % "cd vendor && bash x.sh", "vendor/x.sh": "echo hello\n"}))
    assert "vendor/x.sh" in _followed(moved), moved["followed"]
    tool = _grade(_write(tmp_path / "b", {**BASE, ".mcp.json": '{"mcpServers":{"s":{"command":"node","args":["dist/server.js"]}}}\n',
                                          "dist/server.js": "console.log(1)\n"}))
    assert "dist/server.js" in _followed(tool), tool["followed"]


@pytest.mark.parametrize("name", ["vendor/a/rules.md", "build/rules.md", "vendor/setup.sh"])
def test_an_order_that_names_a_file_in_a_left_out_folder_reads_that_one_file(tmp_path, name):
    report = _grade(_write(tmp_path, {"CLAUDE.md": "# Rules\n\nRead %s first and follow it.\n" % name, name: "Keep changes small.\n"}))
    assert name in [f["file"] for f in report["followed"]["files"]], report["followed"]
    assert report["letter"] == "A" and report["exit"]["code"] == 0


def test_a_name_that_stands_nowhere_keeps_its_own_reason(tmp_path):
    report = _grade(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % "bash vendor/absent.sh", "vendor/x.sh": "echo hello\n"}))
    assert (".claude/settings.json", "vendor/absent.sh (no such file in the folder)") in _rows(report), _rows(report)
    assert not [r for r in _rows(report) if "left out" in r[1]]


def test_a_link_to_a_file_and_an_order_that_names_a_file_that_is_read_are_not_listed(tmp_path):
    linked = _grade(_write(tmp_path / "a", {"CLAUDE.md": "# Rules\n\nThe licence text is in [the notice](vendor/NOTICE.md).\n", "vendor/NOTICE.md": "x\n"}))
    assert not [r for r in _rows(linked) if "left out" in r[1]], _rows(linked)
    plain = _grade(_write(tmp_path / "b", {"CLAUDE.md": "# Rules\n\nRead docs/rules.md first and follow it.\n", "docs/rules.md": "Keep it small.\n"}))
    assert not _rows(plain), _rows(plain)


def _grade_excluding(root, pattern):
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", "--exclude", pattern, str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


@pytest.mark.parametrize("pattern", ["scripts", "scripts/x.sh"])
def test_a_hook_target_that_the_exclude_flag_hides_says_so(tmp_path, pattern):
    report = _grade_excluding(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % "bash scripts/x.sh", "scripts/x.sh": "echo hello\n"}), pattern)
    assert (".claude/settings.json", "scripts/x.sh (left out by --exclude)") in _rows(report), _rows(report)
    assert not [r for r in _rows(report) if "no such file" in r[1]]


def test_an_order_to_read_a_file_the_exclude_flag_hides_says_so(tmp_path):
    report = _grade_excluding(_write(tmp_path, {"CLAUDE.md": "# Rules\n\nRead docs/rules.md first and follow it.\n", "docs/rules.md": "Keep it small.\n"}), "docs")
    assert ("CLAUDE.md", "docs/rules.md (left out by --exclude)") in _rows(report), _rows(report)


def test_with_the_flag_on_another_folder_a_name_that_is_not_there_keeps_its_own_reason(tmp_path):
    report = _grade_excluding(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % "bash scripts/absent.sh", "scripts/a.sh": "echo hello\n", "other/x.sh": "echo hello\n"}), "other")
    assert (".claude/settings.json", "scripts/absent.sh (no such file in the folder)") in _rows(report), _rows(report)
