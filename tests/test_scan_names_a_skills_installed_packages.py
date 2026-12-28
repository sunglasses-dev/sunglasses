"""A skill folder that ships installed packages holding files: `scan --dir` names the folder, says what to do and ends not finished (exit 3).
A project's own installed packages outside a skill folder stay left out as before.
"""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGES = ["node_modules", ".venv", "venv", ".env", ".tox"]


def _scan(root):
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "scan", "--dir", str(root), "--json"], capture_output=True, text=True,
                         env=env, cwd=str(root), timeout=300)
    return out.returncode, json.loads(out.stdout)


def _write(root, rel, data=b"A plain note about the tool.\n"):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


@pytest.mark.parametrize("name", PACKAGES)
@pytest.mark.parametrize("skill", [".claude/skills/notes", "tools/notes", ""])
def test_a_skill_s_installed_packages_leave_the_scan_not_finished(tmp_path, name, skill):
    at = skill + "/" if skill else ""
    _write(tmp_path, at + "SKILL.md")
    _write(tmp_path, at + name + "/pkg/notes.md")
    code, report = _scan(tmp_path)
    folder = os.path.join(*(skill.split("/") if skill else []), name)
    assert code == 3 and report["is_clean"] is False and report["files_scanned"] == 1
    assert report["excluded_folders"] == [folder]
    assert any(w.startswith(folder + ":") and "scan a copy without this folder" in w for w in report["warnings"])


def test_a_folder_under_skills_counts_without_its_own_page(tmp_path):
    _write(tmp_path, "skills/notes/run.md")
    _write(tmp_path, "skills/notes/node_modules/pkg/notes.md")
    assert _scan(tmp_path)[0] == 3


def test_an_empty_packages_folder_in_a_skill_changes_nothing(tmp_path):
    _write(tmp_path, "skills/notes/SKILL.md")
    (tmp_path / "skills/notes/node_modules/pkg").mkdir(parents=True)
    code, report = _scan(tmp_path)
    assert code == 0 and report["folders_excluded_with_files"] == 0


@pytest.mark.parametrize("name", PACKAGES)
def test_a_project_s_own_installed_packages_stay_left_out(tmp_path, name):
    _write(tmp_path, "README.md")
    _write(tmp_path, ".claude/skills/notes/SKILL.md")
    _write(tmp_path, name + "/pkg/notes.md")
    code, report = _scan(tmp_path)
    assert code == 0 and report["excluded_folders"] == [name]


def test_the_third_party_folder_inside_a_skill_is_named_as_before(tmp_path):
    _write(tmp_path, "skills/notes/SKILL.md")
    _write(tmp_path, "skills/notes/vendor/lib/notes.md")
    code, report = _scan(tmp_path)
    assert code == 0 and report["excluded_folders"] == [os.path.join("skills", "notes", "vendor")]
