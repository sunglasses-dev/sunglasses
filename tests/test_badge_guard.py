"""test_badge_guard.py: the badge is written by the same guard as the report: never through a link that sits in the graded folder.

The graded folder is untrusted input. A link inside it that leads to a folder outside must not let `--badge` replace a file that belongs to
someone else; the command ends with exit 4, says why in one plain sentence, and writes nothing.
"""
import os
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_grade_report import _run, _locked                                       # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")
OLD = "<!-- sunglasses grade badge -->\nan earlier badge of ours\n"      # a file that exists and is ours: the link is what stops the write


@pytest.fixture
def world(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text("Keep answers short.\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "badge.svg").write_text(OLD)
    return project, outside


def _badge(monkeypatch, tmp_path, project, target, *extra):
    return _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS, "--badge", str(target), *extra)


def test_a_badge_through_a_link_in_the_graded_folder_is_not_written_and_exits_four(monkeypatch, tmp_path, world):
    project, outside = world
    os.symlink(outside, project / "out")
    code, out, err = _badge(monkeypatch, tmp_path, project, project / "out" / "badge.svg")
    assert code == 4
    assert (outside / "badge.svg").read_text() == OLD
    assert sorted(p.name for p in outside.iterdir()) == ["badge.svg"]                   # no temporary file left over
    assert "a badge is not written through it" in err and "link inside the folder that was graded" in err
    assert "Badge written" not in out and "README line" not in out


def test_the_link_can_be_deeper_and_spelled_with_dots(monkeypatch, tmp_path, world):
    project, outside = world
    (project / "a" / "b").mkdir(parents=True)
    os.symlink(outside, project / "a" / "b" / "out")
    for spelled in (project / "a" / "b" / "out" / "badge.svg", project / "a" / ".." / "a" / "b" / "out" / "badge.svg"):
        code, out, err = _badge(monkeypatch, tmp_path, project, spelled)
        assert code == 4 and (outside / "badge.svg").read_text() == OLD, spelled


def test_the_report_is_refused_through_the_same_link_for_the_same_reason(monkeypatch, tmp_path, world):
    project, outside = world
    os.symlink(outside, project / "out")
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS, "--report", str(project / "out" / "r.json"))
    assert code == 4 and not (outside / "r.json").exists()


def test_a_plain_folder_inside_the_graded_folder_takes_the_badge(monkeypatch, tmp_path, world):
    project, outside = world
    (project / "docs").mkdir()
    code, out, err = _badge(monkeypatch, tmp_path, project, project / "docs" / "badge.svg")
    assert code in (0, 3, None) and (project / "docs" / "badge.svg").read_text().startswith("<!-- sunglasses grade badge -->\n<svg")
    assert sorted(p.name for p in (project / "docs").iterdir()) == ["badge.svg"]


def test_a_link_outside_the_graded_folder_is_followed_the_way_the_system_follows_its_own_temporary_folder(monkeypatch, tmp_path, world):
    project, outside = world
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(outside, elsewhere / "link")                                         # the link sits outside the graded folder
    code, out, err = _badge(monkeypatch, tmp_path, project, elsewhere / "link" / "badge.svg")
    assert code in (0, 3, None) and (outside / "badge.svg").read_text().startswith("<!-- sunglasses grade badge -->\n<svg")


def test_a_badge_replaces_an_earlier_badge_of_the_same_name_and_never_a_link_or_a_folder(monkeypatch, tmp_path, world):
    project, outside = world
    target = tmp_path / "mine" / "badge.svg"
    target.parent.mkdir()
    target.write_text(OLD)
    code, out, err = _badge(monkeypatch, tmp_path, project, target)
    assert code in (0, 3, None) and target.read_text().startswith("<!-- sunglasses grade badge -->\n<svg")
    folder_name = tmp_path / "mine" / "asfolder"
    folder_name.mkdir()
    code, out, err = _badge(monkeypatch, tmp_path, project, folder_name)
    assert code == 2                                                                # refused before grading, as before


def test_the_writer_itself_refuses_a_final_name_that_is_a_link_or_a_folder_and_leaves_no_temporary_file(tmp_path):
    from sunglasses import cli
    folder = tmp_path / "mine"
    folder.mkdir()
    (folder / "asfolder").mkdir()
    other = tmp_path / "other.svg"
    other.write_text(OLD)
    os.symlink(other, folder / "aslink.svg")                                       # the name became a link after the command's own look at it
    for name in ("asfolder", "aslink.svg"):
        with pytest.raises(OSError):
            cli._write_badge(str(folder / name), "<svg/>")
    assert other.read_text() == OLD
    assert sorted(p.name for p in folder.iterdir()) == ["asfolder", "aslink.svg"]    # no temporary file left behind
