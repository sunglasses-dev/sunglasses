"""docs/grade-in-ci.md shows commands and the first line each one prints. Every one is run here, as written, in a new
empty folder, so the page cannot go on saying what the command no longer says."""
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PAGE = (ROOT / "docs" / "grade-in-ci.md").read_text(encoding="utf-8")
EXAMPLES = re.findall(r"^### (\d)[^\n]*\n(?:\n|[^#`\n][^\n]*\n)*```sh\n(.*?)```\n```text\n([^\n]*)\n```", PAGE, re.M | re.S)

pytestmark = pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="the page's commands are shell commands")


def _run(script, folder):
    """The commands as written, with `sunglasses` meaning this checkout's."""
    home = folder.parent / "home"
    home.mkdir(exist_ok=True)
    env = dict(os.environ, PYTHONPATH=str(ROOT), HOME=str(home), PYTHON_UNDER_TEST=sys.executable)
    shim = 'set -e\nsunglasses() { "$PYTHON_UNDER_TEST" -m sunglasses.cli "$@"; }\n'
    return subprocess.run(["bash", "-c", shim + script], cwd=folder, env=env, capture_output=True, text=True, timeout=300)


def test_every_command_block_on_the_page_is_an_example_that_is_run():
    assert len(EXAMPLES) == PAGE.count("```sh\n") == PAGE.count("```text\n")
    assert {code for code, _, _ in EXAMPLES} == {"0", "1", "2", "3"}


@pytest.mark.parametrize("code,script,line", EXAMPLES, ids=[f"{n}-exit-{e[0]}" for n, e in enumerate(EXAMPLES)])
def test_the_example_ends_and_opens_as_the_page_says(tmp_path, code, script, line):
    folder = tmp_path / "repo"
    folder.mkdir()
    done = _run(script, folder)
    first = (done.stdout or done.stderr).split("\n", 1)[0]
    assert done.returncode == int(code), (first, done.stderr)
    assert re.fullmatch(".*?".join(map(re.escape, line.split("..."))), first), first


def test_the_command_in_the_job_passes_a_folder_with_a_clean_agent_file(tmp_path):
    job = PAGE.split("```yaml\n", 1)[1].split("```", 1)[0]
    command = next(l.split("run: ", 1)[1] for l in job.splitlines() if "run: sunglasses " in l)
    folder = tmp_path / "repo"
    folder.mkdir()
    (folder / "CLAUDE.md").write_text("Run the tests before you commit.\n", encoding="utf-8")
    done = _run(command, folder)
    assert done.returncode == 0, (done.stdout[:300], done.stderr[:300])
