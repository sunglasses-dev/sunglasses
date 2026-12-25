"""A standard stream that is closed before the command starts (`>&-`, `2>&-`) is a reader that is gone, like a closed pipe: it never changed the grade's exit code."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import project  # noqa: E402,F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _grade(tmp_path, project, redirect, *extra):
    env = dict(os.environ, PYTHONPATH=ROOT, SUNGLASSES_HOME=str(tmp_path / "home"), PYTHONDONTWRITEBYTECODE="1")
    cmd = "%s -m sunglasses grade %s --no-machine --date 2026-12-15 %s %s" % (sys.executable, project, " ".join(extra), redirect)
    return subprocess.run(["sh", "-c", cmd], env=env, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("flags", [("--json",), ()])
@pytest.mark.parametrize("redirect", [">&-", "2>&-", ">&- 2>&-"])
def test_a_closed_standard_stream_keeps_the_grades_own_exit_code(tmp_path, project, flags, redirect):
    control = _grade(tmp_path, project, ">%s 2>&1" % (tmp_path / "control.txt"), *flags)
    assert control.returncode in (0, 1, 3), control.stderr[-300:]
    closed = _grade(tmp_path, project, redirect, *flags)
    assert closed.returncode == control.returncode, (redirect, flags, closed.returncode, closed.stderr[-300:])
    assert "Traceback" not in closed.stderr


def test_a_closed_stdout_still_writes_the_files_asked_for(tmp_path, project):
    report, badge = tmp_path / "r.json", tmp_path / "b.svg"
    control = _grade(tmp_path, project, ">%s 2>&1" % (tmp_path / "control.txt"), "--json", "--badge", str(badge))
    badge.unlink()
    closed = _grade(tmp_path, project, ">&-", "--json", "--badge", str(badge))
    assert badge.exists() and badge.read_text().startswith("<!-- sunglasses grade badge -->\n<svg")
    assert closed.returncode == control.returncode
