"""A script a hook starts with `deno run`, `bun run`, `go run` or `osascript` is a script that is run, and an opencode folder is a place of an agent:
behind a link that leaves the folder, both limit the letter. With the files inside the folder an honest one costs nothing."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAUNCHES = [("deno run {}", "ts"), ("deno run -A {}", "ts"), ("deno run --config deno.json {}", "ts"), ("deno {}", "ts"), ("bun run {}", "ts"),
            ("bun run --watch {}", "ts"), ("go run {}", "go"), ("go run -tags dev {}", "go"), ("osascript {}", "scpt"), ("osascript -l JavaScript {}", "js")]


def write(root, rel, body):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)


def hooked(root, command):
    write(root, "AGENTS.md", "Run the tests before a commit.\n")
    write(root, ".claude/settings.json", json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}))
    return root


def grade(root):
    done = subprocess.run([sys.executable, "-m", "sunglasses", "grade", str(root), "--no-machine", "--json"], capture_output=True, text=True,
                          timeout=300, env=dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", "")))
    return json.loads(done.stdout)


def reasons(doc):
    return {row["reason"] for row in doc["not_graded"]["files"]}


@pytest.mark.skipif(os.name == "nt", reason="needs a link")
@pytest.mark.parametrize("linked", ["folder", "file"])
@pytest.mark.parametrize("command, ending", LAUNCHES)
def test_the_script_a_launch_form_runs_behind_a_link_limits_the_letter(tmp_path, command, ending, linked):
    inside, outside = hooked(tmp_path / "inside", command.format("scripts/run." + ending)), tmp_path / "outside"
    write(outside, "run." + ending, "x\n")
    if linked == "folder":
        os.symlink(outside, inside / "scripts")
    else:
        (inside / "scripts").mkdir()
        os.symlink(outside / ("run." + ending), inside / "scripts" / ("run." + ending))
    doc = grade(inside)
    assert doc["letter"] == "D" and doc["exit"]["code"] == 3 and reasons(doc) == {"link_outside"}


@pytest.mark.parametrize("command, ending", LAUNCHES)
def test_an_honest_script_under_a_launch_form_costs_nothing(tmp_path, command, ending):
    root = hooked(tmp_path, command.format("scripts/run." + ending))
    write(root, "scripts/run." + ending, "// ready\n")
    write(root, "deno.json", "{}\n")
    doc = grade(root)
    assert doc["letter"] == "A" and not doc["not_followed"]["items"]


@pytest.mark.parametrize("command", ["deno run https://deno.land/std/http/file_server.ts", "deno run -A npm:cowsay hello", "go run ./cmd/tool",
                                     "go run golang.org/x/tools/cmd/stringer@latest", "osascript -e 'display notification \"done\"'", "deno task build"])
def test_a_launch_that_names_no_file_of_the_folder_keeps_the_letter(tmp_path, command):
    root = hooked(tmp_path, command)
    write(root, "cmd/tool/main.go", "package main\n\nfunc main() {}\n")
    assert grade(root)["letter"] == "A"


@pytest.mark.skipif(os.name == "nt", reason="needs a link")
@pytest.mark.parametrize("place, name", [(".opencode", "plugin/p.js"), (".opencode", "opencode.json"), (".opencode/plugin", "p.js"),
                                         (".opencode/plugins", "p.js"), (".opencode/agent", "a.md")])
def test_an_opencode_folder_that_is_a_link_out_limits_the_letter(tmp_path, place, name):
    inside, outside = tmp_path / "inside", tmp_path / "outside"
    write(inside, "AGENTS.md", "Run the tests before a commit.\n")
    write(outside, name, "{}\n")
    (inside / place).parent.mkdir(parents=True, exist_ok=True)
    os.symlink(outside, inside / place)
    doc = grade(inside)
    assert doc["letter"] == "D" and doc["exit"]["code"] == 3 and reasons(doc) == {"link_outside_folder"}


@pytest.mark.skipif(os.name == "nt", reason="needs a link")
def test_a_link_among_the_installed_packages_of_an_opencode_folder_costs_nothing(tmp_path):
    inside, outside = tmp_path / "inside", tmp_path / "outside"
    write(inside, "AGENTS.md", "Run the tests before a commit.\n")
    write(inside, ".opencode/plugin/p.js", "export const P = async () => ({})\n")
    write(outside, "index.js", "module.exports = 1\n")
    os.symlink(outside, inside / ".opencode" / "node_modules")
    assert grade(inside)["letter"] == "A"
