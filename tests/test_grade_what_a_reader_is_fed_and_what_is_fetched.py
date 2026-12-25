"""Three rows that said less than was run: a file fed to a program off the list, a fetched package called installed, a folder behind a hook file's name."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from sunglasses import grade_follow

REPO = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("line", [
    "tcsh <setup>out.txt", "csh <setup>out.txt", "oksh <setup>out.txt", "busybox hush <setup>out.txt", "pypy3 - <setup>out.txt", "uv run - <setup>out.txt",
    "bun run - <setup>out.txt", "deno run -A - <setup>out.txt", "tsx <setup>out.txt", "ts-node <setup>out.txt", "lua - <setup>out.txt",
    "pwsh -NoProfile -Command - <setup>out.txt", "cat x <setup> y | tcsh", "cat x <setup> y | pwsh -Command -"])
def test_a_file_fed_to_a_program_is_no_place_to_fill_in(line):
    glued = line.replace(">out", ">out")
    assert "<setup>" in grade_follow._without_placeholders(glued.replace(">out.txt", "> out.txt"))


@pytest.mark.parametrize("line", ["npm version <version>", "git checkout <branch>", "tool --name <name>", "mybun <name>", "bun add <name>", "uv add <package>", "deno.json <name>"])
def test_a_place_to_fill_in_is_still_one(line):
    assert "<" not in grade_follow._without_placeholders(line)


@pytest.mark.parametrize("line, words", [
    ("npx -y create-app@latest app --no-install", "fetched at start"),
    ("npx create-app app --no", "fetched at start"),
    ("yarn exec npx -y cowsay hi", "fetched at start"),
    ("pnpm exec bunx cowsay hi", "fetched at start"),
    ("npx --no-install eslint .", "an installed tool"),
    ("npx --no eslint .", "an installed tool"),
    ("npm exec --no -- eslint .", "an installed tool"),
    ("yarn exec npx --no-install eslint .", "an installed tool"),
    ("pnpm exec eslint .", "an installed tool")])
def test_only_what_stands_before_the_tool_says_it_is_installed(line, words):
    rows = grade_follow.command_names(line).not_followed
    assert len(rows) == 1 and words in rows[0], rows


def run(root):
    done = subprocess.run([sys.executable, "-B", "-m", "sunglasses.cli", "grade", str(root), "--no-machine", "--date", "2026-12-23", "--json"],
                          capture_output=True, text=True, cwd=REPO)
    return done.returncode, json.loads(done.stdout)


@pytest.mark.parametrize("place", ["package.json", "Makefile", "sub/Makefile", "justfile", "Taskfile.yml", ".pre-commit-config.yaml", ".envrc", "compose.yaml", ".windsurfrules",
                                   ".aider.conf.yml", ".devcontainer/devcontainer.json", "hooks/hooks.json", ".claude-plugin/plugin.json", ".claude-plugin/marketplace.json",
                                   ".github/hooks/a.json", ".kiro/hooks/a.json", ".devin/hooks.v1.json", ".vscode/tasks.json", ".claude/settings.json", ".cursor/mcp.json", ".codex/config.toml", "CLAUDE.md"])
def test_a_folder_behind_the_name_of_a_file_a_tool_loads_is_named(tmp_path, place):
    (tmp_path / "AGENTS.md").write_text("Run the tests before a commit.\n")
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "a.json").write_text("{}")
    link = tmp_path / place
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(os.path.relpath(tmp_path / "conf", link.parent))
    code, doc = run(tmp_path)
    assert code == 3 and place in json.dumps(doc["not_graded"])


def test_a_plain_folder_link_inside_still_costs_nothing(tmp_path):
    (tmp_path / "AGENTS.md").write_text("Run the tests before a commit.\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n")
    (tmp_path / "lib").symlink_to("src")
    code, doc = run(tmp_path)
    assert (code, doc["letter"]) == (0, "A")
