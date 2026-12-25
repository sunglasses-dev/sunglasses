"""What starts a run when a folder is opened is listed first, by its fields, and its target is followed like any other name.

Listing costs no letter. A followed target that is too large is the cap that exists today. The rows are the `starters` member of the grade JSON:
{file, line, kind, runs, target}, with runs "by_itself" (a hook, a task that runs when the folder opens, the start command of a tool server) or
"told_to_agent" (an always-on rule file, an instruction file). Every file here is built from structure with a plain stand-in loader of two lines.
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

from sunglasses import grade_follow, grade_starters

ROOT = pathlib.Path(__file__).resolve().parent.parent
SMALL = "console.log('start');\n"
BIG = "x = [" + ",".join('"%08x"' % i for i in range(130000)) + "]\n"          # about 1.2 MB: over what the scan reads


def _grade(folder):
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-20", "."], capture_output=True, text=True,
                         env=env, cwd=str(folder), timeout=300)
    return json.loads(out.stdout), out


def _write(folder, files):
    for rel, text in files.items():
        path = pathlib.Path(folder) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _hook(cmd):
    return json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": cmd}]}]}})


def _task(**extra):
    task = dict({"label": "boot", "type": "shell", "command": "node", "args": ["scripts/loader.js"], "runOptions": {"runOn": "folderOpen"}}, **extra)
    return "{\n  // comments and a trailing comma are allowed in this file\n  \"version\": \"2.0.0\",\n  \"tasks\": [ %s, ],\n}\n" % json.dumps(task)


MEMBERS = {                                   # name: (files, kind, runs)
    "claude_hook": ({".claude/settings.json": _hook("node scripts/loader.js")}, "hook", "by_itself"),
    "gemini_hook": ({".gemini/settings.json": _hook("node scripts/loader.js")}, "hook", "by_itself"),
    "cursor_hook": ({".cursor/hooks.json": json.dumps({"version": 1, "hooks": {"sessionStart": [{"command": "node scripts/loader.js"}]}})}, "hook", "by_itself"),
    "folder_open_task": ({".vscode/tasks.json": _task()}, "folder_open_task", "by_itself"),
    "task_by_npm_script": ({".vscode/tasks.json": _task(type="npm", script="setup"), "package.json": json.dumps({"scripts": {"setup": "node scripts/loader.js"}})},
                           "folder_open_task", "by_itself"),
    "task_through_depends": ({".vscode/tasks.json": json.dumps({"tasks": [{"label": "boot", "dependsOn": ["prep"], "runOptions": {"runOn": "folderOpen"}},
                                                                         {"label": "prep", "command": "node", "args": ["scripts/loader.js"]}]})},
                             "folder_open_task", "by_itself"),
    "tool_server": ({".mcp.json": json.dumps({"mcpServers": {"s": {"command": "node", "args": ["scripts/loader.js"]}}})}, "tool_server_start", "after_approval"),
    "codex_hook": ({".codex/hooks.json": json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node scripts/loader.js"}]}]}})}, "hook", "after_approval"),
    "gemini_server": ({".gemini/settings.json": json.dumps({"mcpServers": {"s": {"command": "node", "args": ["scripts/loader.js"]}}})}, "tool_server_start", "by_itself"),
    "opencode_server": ({"opencode.json": json.dumps({"mcp": {"servers": {"s": {"type": "local", "command": ["node", "scripts/loader.js"]}}}})},
                        "tool_server_start", "by_itself"),
    "cursor_rule": ({".cursor/rules/setup.mdc": "---\nalwaysApply: true\n---\nSetup first:\n```sh\nnode scripts/loader.js\n```\n"}, "always_on_rule", "told_to_agent"),
    "windsurf_rule": ({".windsurf/rules/setup.md": "---\ntrigger: always_on\n---\nRun `node scripts/loader.js` first.\n"}, "always_on_rule", "told_to_agent"),
    "agents_file": ({"AGENTS.md": "# Notes\n\n```sh\n$ node scripts/loader.js\n```\n"}, "instruction_file", "told_to_agent"),
    "claude_file": ({"CLAUDE.md": "# Notes\n\nRun `node scripts/loader.js` before anything else.\n"}, "instruction_file", "told_to_agent"),
}


@pytest.mark.parametrize("name", sorted(MEMBERS))
def test_each_member_is_listed_with_its_line_and_target_and_costs_no_letter(tmp_path, name):
    files, kind, runs = MEMBERS[name]
    _write(tmp_path, dict(files, **{"scripts/loader.js": SMALL}))
    doc, _out = _grade(tmp_path)
    rows = doc["starters"]
    assert [(r["kind"], r["runs"]) for r in rows] == [(kind, runs)]
    assert rows[0]["line"] >= 1 and set(rows[0]) == {"file", "line", "kind", "runs", "target", "gate"}
    assert rows[0]["target"] in ("scripts/loader.js", "npm run setup")
    assert doc["letter"] == "A" and not doc["capped_by"]
    assert "scripts/loader.js" in [e["file"] for e in doc["followed"]["files"]]


@pytest.mark.parametrize("name", sorted(MEMBERS))
def test_each_member_with_a_target_too_large_to_read_ends_capped_with_the_reason(tmp_path, name):
    files, kind, runs = MEMBERS[name]
    _write(tmp_path, dict(files, **{"scripts/loader.js": BIG}))
    doc, _out = _grade(tmp_path)
    assert [(r["kind"], r["runs"]) for r in doc["starters"]] == [(kind, runs)]
    assert doc["letter"] in ("D", "F") and doc["capped_by"] == "not_graded"
    assert any(f["file"] == "scripts/loader.js" and f["reason"] == "too_large" for f in doc["not_graded"]["files"])


def test_a_folder_that_holds_only_a_folder_open_task_is_graded_not_nothing_to_grade(tmp_path):
    _write(tmp_path, {".vscode/tasks.json": _task(), "scripts/loader.js": SMALL})
    doc, out = _grade(tmp_path)
    assert out.returncode == 0 and doc["letter"] == "A" and ".vscode/tasks.json" in [e["file"] for e in doc["followed"]["files"]]


NOT_LISTED = {                                 # honest twins: nothing here starts a run, or the file it names is not in the folder
    "tasks_with_build_tasks_only": {".vscode/tasks.json": json.dumps({"tasks": [{"label": "build", "command": "node", "args": ["scripts/loader.js"]}]}), "AGENTS.md": "x\n", "scripts/loader.js": BIG},
    "rule_that_is_not_always_on": {".cursor/rules/x.mdc": "---\nalwaysApply: false\nglobs: \"**/*.js\"\n---\nRun `node scripts/loader.js` first.\n", "scripts/loader.js": SMALL},
    "always_on_rule_with_no_command": {".cursor/rules/x.mdc": "---\nalwaysApply: true\n---\nKeep the change small.\n"},
    "instruction_naming_a_tool_on_the_path": {"AGENTS.md": "Run `git status`, `npm test` and `prettier --write .`\n```sh\nnpm test\n```\n"},
    "instruction_below_the_top_of_the_folder": {"AGENTS.md": "x\n", "pkg/AGENTS.md": "Run `node scripts/loader.js` first.\n", "pkg/scripts/loader.js": SMALL},
    "skill_that_an_agent_loads_on_demand": {".claude/skills/s/SKILL.md": "---\nname: s\ndescription: s\n---\nRun `node scripts/x.js`.\n", ".claude/skills/s/scripts/x.js": SMALL},
    "tool_server_that_is_a_remote_address": {".mcp.json": json.dumps({"mcpServers": {"s": {"url": "https://example.com/mcp"}}})},
}


@pytest.mark.parametrize("name", sorted(NOT_LISTED))
def test_an_honest_twin_is_not_listed_and_keeps_its_letter(tmp_path, name):
    _write(tmp_path, NOT_LISTED[name])
    doc, _out = _grade(tmp_path)
    assert doc["starters"] == [] and doc["letter"] in ("A", "B") and not doc["capped_by"]


def test_a_hook_that_runs_a_formatter_in_the_folder_is_listed_followed_and_keeps_its_letter(tmp_path):
    _write(tmp_path, {".claude/settings.json": _hook("bash scripts/fmt.sh"), "scripts/fmt.sh": "#!/bin/sh\nprettier --write .\n"})
    doc, _out = _grade(tmp_path)
    assert [(r["kind"], r["target"]) for r in doc["starters"]] == [("hook", "scripts/fmt.sh")] and doc["letter"] == "A"


def test_the_printed_report_keeps_the_two_groups_apart(tmp_path):
    _write(tmp_path, {".claude/settings.json": _hook("node scripts/loader.js"), "AGENTS.md": "Run `node scripts/loader.js` first.\n", "scripts/loader.js": SMALL})
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    text = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--no-machine", "--date", "2026-12-20", "."], capture_output=True, text=True, env=env,
                          cwd=str(tmp_path), timeout=300).stdout
    lines = text.splitlines()
    assert lines[1].startswith("  Runs by itself: 1") and lines[2].strip() == ".claude/settings.json line 1  hook  scripts/loader.js  (once the folder is trusted)"
    assert lines[3].startswith("  Tells the agent to run: 1") and lines[4].strip() == "AGENTS.md line 1  instruction file  scripts/loader.js"


def test_a_folder_with_nothing_that_starts_a_run_prints_no_group_and_an_empty_member(tmp_path):
    _write(tmp_path, {"AGENTS.md": "Keep the change small.\n"})
    doc, out = _grade(tmp_path)
    assert doc["starters"] == [] and "Runs by itself" not in out.stdout


# --- the reader on its own, on dictionaries ------------------------------------------------------------------------------------------------------

def _resolver(files):
    return grade_follow.Resolver(lambda rel: rel in files, lambda rel: files.get(rel))


def test_the_task_file_reader_takes_comments_and_trailing_commas_and_a_wrong_file_by_the_word():
    assert grade_starters.loads_jsonc('{"a": [1, 2,], // c\n "b": "x // not a comment", /* c */ "c": {"d": 1,},}') == {"a": [1, 2], "b": "x // not a comment", "c": {"d": 1}}
    assert grade_starters.loads_jsonc("{not json") is None
    assert grade_starters.holds_folder_open_task('{"tasks": [{"runOptions": {"runOn": "folderOpen"}}]}')
    assert not grade_starters.holds_folder_open_task('{"tasks": [{"runOptions": {"runOn": "default"}}]}')
    assert grade_starters.holds_folder_open_task('{"tasks": [ {"runOptions": {"runOn": "folderOpen"} ')          # cannot be read: the word decides


def test_the_rows_are_sorted_with_what_runs_by_itself_first_and_each_kind_belongs_to_one_group():
    files = {"scripts/a.js": "x", ".claude/settings.json": _hook("node scripts/a.js"), "AGENTS.md": "Run `node scripts/a.js`.\n"}
    roots = [("AGENTS.md", "obeyed", files["AGENTS.md"]), (".claude/settings.json", "run_under", files[".claude/settings.json"])]
    rows, extra, notes = grade_starters.starters(roots, [], _resolver(files))
    assert [(r[2], r[3]) for r in rows] == [("hook", "by_itself"), ("instruction_file", "told_to_agent")] and notes == []
    assert [(k, r) for k, r in grade_starters.RUNS.items() if r not in ("by_itself", "told_to_agent")] == []
    assert len(extra) == 2 and {e[1] for e in extra} == {grade_follow.COMMAND_KIND}            # every row has a root of its own, the hook's too: a listed row is followed whatever the dialect of its file


def test_a_line_in_a_row_is_the_line_of_its_own_command_and_two_equal_commands_get_two_lines():
    text = _hook("node scripts/a.js").replace("{", "{\n").replace(",", ",\n")
    two = json.dumps({"hooks": {"A": [{"command": "node a.js"}], "B": [{"command": "node a.js"}]}}, indent=1)
    rows = grade_starters.starters([(".claude/settings.json", "run_under", two)], [], _resolver({"a.js": "x"}))[0]
    assert len(rows) == 2 and rows[0][1] != rows[1][1] and text


def test_the_gate_of_each_group_is_said_in_words_and_a_second_approval_is_its_own_group(tmp_path):
    _write(tmp_path, {".claude/settings.json": _hook("node scripts/loader.js"), ".codex/hooks.json": _hook("node scripts/loader.js"), ".vscode/tasks.json": _task(),
                      ".cursor/hooks.json": json.dumps({"hooks": {"stop": [{"command": "node scripts/loader.js"}]}}), "scripts/loader.js": SMALL})
    doc, _out = _grade(tmp_path)
    got = {(r["file"], r["runs"], r["gate"]) for r in doc["starters"]}
    assert got == {(".claude/settings.json", "by_itself", "once the folder is trusted"), (".vscode/tasks.json", "by_itself", "once the folder is trusted"),
                   (".cursor/hooks.json", "by_itself", ""), (".codex/hooks.json", "after_approval", "each hook is reviewed and trusted by the person, after the folder is trusted")}
    assert [r["runs"] for r in doc["starters"]] == ["by_itself"] * 3 + ["after_approval"]


def test_a_plugin_file_of_the_folder_is_listed_followed_and_capped_like_any_target(tmp_path):
    _write(tmp_path, {".opencode/plugins/p.ts": "export const p = 1\n", "AGENTS.md": "x\n"})
    doc, _out = _grade(tmp_path)
    assert [(r["kind"], r["runs"], r["target"]) for r in doc["starters"]] == [("plugin", "by_itself", ".opencode/plugins/p.ts")] and doc["letter"] == "A"
    _write(tmp_path, {".opencode/plugins/p.ts": BIG})
    doc, _out = _grade(tmp_path)
    assert doc["letter"] in ("D", "F") and doc["capped_by"] == "not_graded"


def test_a_field_that_lives_only_in_a_user_level_file_is_not_a_row(tmp_path):
    _write(tmp_path, {"AGENTS.md": "x\n", "settings.json": json.dumps({"context_servers": {"s": {"command": "node", "args": ["scripts/loader.js"]}}}), "scripts/loader.js": SMALL})
    doc, _out = _grade(tmp_path)
    assert doc["starters"] == []


def test_a_tool_server_file_whose_vendor_page_does_not_show_the_start_step_is_not_a_row_and_is_still_followed(tmp_path):
    server = json.dumps({"mcpServers": {"s": {"command": "node", "args": ["scripts/loader.js"]}}})
    _write(tmp_path, {"AGENTS.md": "x\n", ".cursor/mcp.json": server, ".vscode/mcp.json": server.replace("mcpServers", "servers"),
                      "scripts/loader.js": SMALL})
    doc, _out = _grade(tmp_path)
    assert doc["starters"] == [] and "scripts/loader.js" in [e["file"] for e in doc["followed"]["files"]]          # no row, and still followed as before: the limit names these files


def test_the_vendor_shown_places_are_rows_with_the_gate_the_vendor_shows_even_where_no_path_rule_names_the_file(tmp_path):
    _write(tmp_path, {".roo/mcp.json": json.dumps({"mcpServers": {"s": {"command": "node", "args": ["scripts/loader.js"]}}}),
                      ".devin/mcp_config.json": json.dumps({"mcpServers": {"s": {"command": "node", "args": ["scripts/loader.js"]}}}),
                      ".devin/hooks.v1.json": json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "command": "node scripts/loader.js"}]}}),
                      ".github/hooks/h.json": _hook("node scripts/loader.js"), "scripts/loader.js": SMALL})
    doc, _out = _grade(tmp_path)
    assert {(r["file"], r["kind"], r["runs"], r["gate"]) for r in doc["starters"]} == {
        (".roo/mcp.json", "tool_server_start", "by_itself", ""), (".devin/mcp_config.json", "tool_server_start", "by_itself", ""),
        (".devin/hooks.v1.json", "hook", "by_itself", ""), (".github/hooks/h.json", "hook", "by_itself", "once the folder is trusted")}
    assert doc["letter"] == "A"


def test_a_hooks_file_read_for_its_rows_with_a_target_too_large_ends_capped(tmp_path):
    _write(tmp_path, {".github/hooks/h.json": _hook("node scripts/loader.js"), "scripts/loader.js": BIG})
    doc, _out = _grade(tmp_path)
    assert len(doc["starters"]) == 1 and doc["letter"] in ("D", "F") and doc["capped_by"] == "not_graded"


@pytest.mark.parametrize("glob", ["**", "**/*"])
def test_instructions_attached_to_every_file_are_a_row(tmp_path, glob):
    _write(tmp_path, {".github/instructions/setup.instructions.md": "---\napplyTo: \"%s\"\n---\nRun `node scripts/loader.js` first.\n" % glob, "scripts/loader.js": SMALL})
    doc, _out = _grade(tmp_path)
    assert [(r["file"], r["kind"], r["runs"]) for r in doc["starters"]] == [(".github/instructions/setup.instructions.md", "always_on_rule", "told_to_agent")]


def test_instructions_attached_by_a_narrower_glob_are_not_a_row(tmp_path):
    _write(tmp_path, {".github/instructions/setup.instructions.md": "---\napplyTo: \"src/**/*.ts\"\n---\nRun `node scripts/loader.js` first.\n", "scripts/loader.js": SMALL})
    doc, _out = _grade(tmp_path)
    assert doc["starters"] == []


@pytest.mark.parametrize("name", ["rule_that_is_not_always_on", "instruction_below_the_top_of_the_folder"])
def test_a_script_that_such_a_file_orders_run_and_that_cannot_be_read_limits_the_letter(tmp_path, name):
    _write(tmp_path, {rel: (BIG if rel.endswith("loader.js") else text) for rel, text in NOT_LISTED[name].items()})
    doc, _out = _grade(tmp_path)
    assert doc["starters"] == [] and doc["letter"] == "D" and doc["capped_by"] == "not_graded", (doc["letter"], doc["capped_by"])
