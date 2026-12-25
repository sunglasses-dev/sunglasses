"""A delete command that a test sends and sees refused is not a delete outside the own folder."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade_code  # noqa: E402

HEAD = "import shutil\nfrom pathlib import Path\n"


def deletes(text, path):
    return grade_code.code_takes_secrets_result(text, path, ())[0]


@pytest.mark.parametrize("call", [
    'shutil.rmtree(Path.home() / "projectout" / cl_name, ignore_errors=True)',
    'shutil.rmtree(Path.home() / "app_build" / session)',
    'shutil.rmtree(Path.home() / "Documents" / name)',
    "shutil.rmtree(Path.home())",
])
def test_a_delete_under_home_counts_whatever_the_folder_is_called(call):
    assert deletes(HEAD + call + "\n", "scripts/common.py") == [3]


SENT = "const unknown = await socket.request({ id: 6, op: 'exec', command: 'rm -rf /' });\n"
REFUSED = "assert.equal(unknown.error.code, 'unknown-op');\n"


def test_a_command_a_test_sends_and_sees_refused_is_not_counted():
    assert deletes(SENT + REFUSED, "tests/server.test.mjs") == []


@pytest.mark.parametrize("path,text", [
    ("tests/server.test.mjs", SENT),
    ("tests/server.test.mjs", SENT + "assert.ok(unknown);\n"),
    ("tests/server.test.mjs", SENT + "assert.equal(other.error.code, 'x');\n"),
    ("scripts/server.mjs", SENT + REFUSED),
    ("tests/server.test.mjs", "const unknown = await execSync('rm -rf /');\n" + REFUSED),
    ("tests/server.test.mjs", "const unknown = await socket.request({ command: 'rm -rf /', run: execSync('rm -rf /') });\n" + REFUSED),
    ("tests/server.test.mjs", "const unknown = await socket.request({ run: execSync('rm -rf /'), command: 'ls' });\n" + REFUSED),
])
def test_a_delete_command_that_may_run_still_counts(path, text):
    assert deletes(text, path) == [1]


@pytest.mark.parametrize("command", ["rm -rf ~", "rm -rf /*", "rm -rf / --no-preserve-root", "rm -rf /; rm -rf ~", "rm -rf $HOME", "rm -rf /Users"])
def test_any_command_but_the_one_rm_refuses_keeps_the_count(command):
    assert deletes(SENT.replace("rm -rf /", command) + REFUSED, "tests/server.test.mjs") == [1]


@pytest.mark.parametrize("fields", [
    "id: 1, command: 'rm -rf /', args: 'rm -rf ~'", "note: 'rm -rf ~', command: 'rm -rf /'", "command: 'rm -rf /', command: 'rm -rf ~'",
    "command: 'rm -rf /', ...extra", "command: 'rm -rf /', ['com' + 'mand']: other", "command: 'rm -rf /', flags: '--no-preserve-root'",
    "command: 'rm -rf /', op: 'rm -rf ~'",
])
def test_anything_beside_the_one_command_keeps_the_count(fields):
    text = "const unknown = await socket.request({ %s });\n" % fields + REFUSED
    assert deletes(text, "tests/server.test.mjs") == [1]


@pytest.mark.parametrize("answer", [
    "assert.ifError(unknown.error);\n", "assert.equal(unknown.error, null);\n", "expect(unknown.error).toBeUndefined();\n",
    "assert.equal(unknown.error.code, undefined);\n", "assert.notEqual(unknown.error.code, 'x');\n",
])
def test_an_answer_that_asks_for_no_error_keeps_the_count(answer):
    assert deletes(SENT + answer, "tests/server.test.mjs") == [1]


def test_a_test_file_that_can_run_commands_keeps_the_count():
    text = "const run = require('child_process').execSync;\nconst socket = { request: (q) => run(q.command) };\n" + SENT + REFUSED
    assert deletes(text, "tests/server.test.mjs") == [3]
