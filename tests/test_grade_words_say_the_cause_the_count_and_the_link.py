"""The words of a report say why a row failed, what was counted and where the badge stands."""
import json
import os
import subprocess
import sys
from pathlib import Path

from sunglasses import grade, grade_follow

REPO = Path(__file__).resolve().parents[1]
MODEL = "points the model address at a host that is neither the vendor's nor this machine"


def folder(tmp_path, files):
    root = tmp_path / "f"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def run(root, *args, cwd=None):
    done = subprocess.run([sys.executable, "-B", "-m", "sunglasses.cli", "grade", str(root), "--no-machine", "--date", "2026-12-23", *args],
                          capture_output=True, text=True, cwd=cwd or REPO, env={"PYTHONPATH": str(REPO), "PATH": "/usr/bin:/bin"})
    return done.stdout


def test_a_row_that_fails_for_a_model_address_says_so(tmp_path):
    root = folder(tmp_path, {".claude/settings.json": json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://gateway.corp.example.net"}}), "CLAUDE.md": "Use tabs.\n"})
    assert MODEL in run(root)


def test_an_installed_tool_is_not_called_fetched(tmp_path):
    root = folder(tmp_path, {".claude/settings.json": json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "sh s.sh"}]}]}}),
                             "s.sh": "npx --no-install prettier .\npnpm exec prisma generate\nnpx netlify deploy\n", "CLAUDE.md": "Use tabs.\n"})
    out = run(root)
    assert "prettier (an installed tool" in out and "prisma (an installed tool" in out
    assert "netlify (fetched at start" in out


def test_a_folder_left_out_is_not_said_to_hold_no_agent_files(tmp_path):
    root = folder(tmp_path, {"CLAUDE.md": "Use tabs.\n", "hooks/a.sh": "echo a\n"})
    out = run(root, "--exclude", "hooks")
    assert "with no file in it that the path rules name" in out and "without agent files" not in out


def test_the_badge_line_keeps_the_folder_of_an_absolute_path(tmp_path):
    root = folder(tmp_path, {"CLAUDE.md": "Use tabs.\n", "docs/.keep": ""})
    out = run(root, "--badge", str(root / "docs" / "b.svg"))
    assert "](docs/b.svg)" in out and str(tmp_path) not in out.split("](docs/b.svg)")[0].splitlines()[-1]


def test_the_list_of_what_starts_a_run_is_not_counted_as_a_file():
    ng = {"count": 8, "folders": 0, "files": [{"file": ".", "reason": "list_timed_out"}]}
    assert grade._unread_cause({"capped_by": "not_graded", "not_graded": ng}).startswith("7 files were")
    ng = {"count": 1, "folders": 0, "files": [{"file": ".", "reason": "list_timed_out"}]}
    assert grade._unread_cause({"capped_by": "not_graded", "not_graded": ng}) == "the list of what starts a run was not finished"


def test_a_link_listed_as_not_read_is_counted_in_words():
    rows = [{"reason": "link_outside"}, {"reason": "not_text"}]
    assert grade._free_links({"unopened": {"files": rows}}) == " (1 more under Not read, which moves nothing)"
    assert grade._free_links({"unopened": {"files": rows * 2, "files_not_shown": 3}}) == " (at least 2 more under Not read, which move nothing)"
    assert grade._free_links({"unopened": {"files": []}}) == ""


def test_the_last_line_of_a_graded_folder_counts_the_links_listed_under_not_read(tmp_path):
    root = folder(tmp_path, {"CLAUDE.md": "Use tabs.\n", "data/a.txt": "a\n"})
    for name in ("one", "two"):
        os.symlink(str(tmp_path), os.path.join(str(root), "data", name))
    out = run(root)
    assert "0 link(s) left out (2 more under Not read, which move nothing);" in out and "data/one" in out


def test_an_option_of_the_package_does_not_make_it_an_installed_tool(tmp_path):
    root = folder(tmp_path, {".claude/settings.json": json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "sh s.sh"}]}]}}),
                             "s.sh": "npx -y create-expo-app app --no-install\nyarn exec npx -y cowsay hi\n", "CLAUDE.md": "Use tabs.\n"})
    out = run(root)
    assert "create-expo-app (fetched at start" in out and "cowsay (fetched at start" in out and "an installed tool" not in out
