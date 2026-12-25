"""A link inside the folder that names its target by the path the person uses (a linked folder above it) stays inside the folder; a link to another folder does not."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _grade(root):
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, timeout=300)
    return json.loads(out.stdout)


def _folder(tmp_path):
    real = tmp_path / "disk" / "project"
    real.mkdir(parents=True)
    (real / "CLAUDE.md").write_text("# Agents\n\nKeep changes small.\n")
    os.symlink(tmp_path / "disk", tmp_path / "home")
    return real, tmp_path / "home" / "project"


def test_a_link_by_the_name_the_person_uses_is_inside(tmp_path):
    real, used = _folder(tmp_path)
    os.symlink(used / "CLAUDE.md", real / "AGENTS.md")
    report = _grade(used)
    assert report["letter"] == "A" and report["not_graded"]["files"] == []


def test_a_link_by_the_real_name_is_inside_too(tmp_path):
    real, used = _folder(tmp_path)
    os.symlink(real / "CLAUDE.md", real / "AGENTS.md")
    assert _grade(used)["letter"] == "A"


def test_a_link_to_a_folder_beside_it_stays_outside(tmp_path):
    real, used = _folder(tmp_path)
    (tmp_path / "disk" / "project-two").mkdir()
    (tmp_path / "disk" / "project-two" / "CLAUDE.md").write_text("# Other\n")
    os.symlink(tmp_path / "home" / "project-two" / "CLAUDE.md", real / "AGENTS.md")
    report = _grade(used)
    assert [f["file"] for f in report["not_graded"]["files"]] == ["AGENTS.md"] and report["letter"] == "D"


def test_a_link_that_climbs_out_through_the_used_name_stays_outside(tmp_path):
    real, used = _folder(tmp_path)
    (tmp_path / "outside.md").write_text("# Other\n")
    os.symlink(str(used) + "/../../outside.md", real / "AGENTS.md")
    assert [f["file"] for f in _grade(used)["not_graded"]["files"]] == ["AGENTS.md"]
