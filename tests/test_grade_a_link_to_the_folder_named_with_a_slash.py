"""A folder path that is a link is refused however it is written: a slash or a dot at the end does not get it graded."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENDINGS = ["", "/", "//", "/.", "/./"]


def _grade(path, where):
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", path],
                         capture_output=True, text=True, env=env, cwd=str(where), timeout=300)
    return json.loads(out.stdout)


@pytest.fixture
def made(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "AGENTS.md").write_text("# Agents\n\nKeep changes small.\n")
    os.symlink(str(real), str(tmp_path / "link"))
    return tmp_path


@pytest.mark.parametrize("ending", ENDINGS)
def test_a_link_is_refused(made, ending):
    assert _grade(str(made / "link") + ending, made) == {"error": "the path is not a plain folder", "graded": False}


@pytest.mark.parametrize("ending", ENDINGS)
def test_a_plain_folder_is_graded(made, ending):
    assert _grade(str(made / "real") + ending, made)["letter"] == "A"


@pytest.mark.parametrize("ending", ENDINGS)
def test_verify_refuses_the_link_too(made, ending):
    from sunglasses import receiver_check
    result = receiver_check.compare({}, str(made / "link") + ending)
    assert any("not a plain folder" in line for line in result.lines)
