"""--badge replaces a file that exists only when that file is a badge this command wrote (its first line is the mark every badge carries).

Any other file that exists (an image of another maker, a text file, an empty file, a link, a folder, a file whose mark sits on a later line)
is refused before any grading, exit 2, and is byte equal after. A badge refreshed in CI by the same command is replaced.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _locked, _run  # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")
MARK = "<!-- sunglasses grade badge -->"


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "proj"
    folder.mkdir()
    (folder / "CLAUDE.md").write_text("Keep answers short.\n")
    return folder


def _badge(monkeypatch, tmp_path, project, target):
    return _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS, "--badge", str(target))


def test_a_badge_this_command_wrote_is_replaced_by_the_next_run(monkeypatch, tmp_path, project):
    target = tmp_path / "badge.svg"
    code, out, err = _badge(monkeypatch, tmp_path, project, target)
    assert code in (0, 3, None) and target.read_text().startswith(MARK + "\n<svg")
    first = target.read_bytes()
    (project / "CLAUDE.md").write_text("Keep answers short.\nAsk before you delete.\n")
    code, out, err = _badge(monkeypatch, tmp_path, project, target)
    assert code in (0, 3, None) and target.read_bytes().startswith((MARK + "\n<svg").encode()) and first.startswith((MARK + "\n").encode())


@pytest.mark.parametrize("name,content", (
    ("other_maker.svg", b'<svg xmlns="http://www.w3.org/2000/svg" width="90" height="20"><title>another badge</title></svg>\n'),
    ("notes.txt", b"my notes, not a picture\n"),
    ("empty.svg", b""),
    ("mark_on_line_two.svg", (b"<svg/>\n" + MARK.encode() + b"\n")),
    ("mark_without_end_of_line.svg", MARK.encode()),
    ("mark_with_a_prefix.svg", b" " + MARK.encode() + b"\n<svg/>\n"),
    ("binary.png", b"\x89PNG\r\n\x1a\n" + bytes(range(256))),
))
def test_any_other_file_that_exists_is_refused_before_grading_and_left_as_it_was(monkeypatch, tmp_path, project, name, content):
    target = tmp_path / name
    target.write_bytes(content)
    code, out, err = _badge(monkeypatch, tmp_path, project, target)
    assert code == 2
    assert target.read_bytes() == content
    assert not any(p.name.startswith(".grade-badge-") for p in tmp_path.iterdir())


def test_a_link_to_a_badge_of_ours_is_refused_and_not_followed(monkeypatch, tmp_path, project):
    real = tmp_path / "real.svg"
    real.write_text(MARK + "\n<svg/>\n")
    link = tmp_path / "link.svg"
    os.symlink(real, link)
    code, out, err = _badge(monkeypatch, tmp_path, project, link)
    assert code == 2 and real.read_text() == MARK + "\n<svg/>\n" and os.path.islink(link)


def test_a_named_pipe_is_refused_without_waiting_on_it(monkeypatch, tmp_path, project):
    pipe = tmp_path / "pipe.svg"
    os.mkfifo(pipe)
    code, out, err = _badge(monkeypatch, tmp_path, project, pipe)
    assert code == 2


def test_the_writer_refuses_a_file_that_is_not_ours_even_when_it_appeared_after_the_first_look(tmp_path):
    from sunglasses import cli
    target = tmp_path / "badge.svg"
    target.write_text("someone's file\n")
    with pytest.raises(OSError):
        cli._write_badge(str(target), MARK + "\n<svg/>\n")
    assert target.read_text() == "someone's file\n"
    assert [p.name for p in tmp_path.iterdir()] == ["badge.svg"]            # no temporary file left behind
    target.write_text(MARK + "\nold\n")
    cli._write_badge(str(target), MARK + "\n<svg/>\n")
    assert target.read_text() == MARK + "\n<svg/>\n"


def test_the_help_and_the_docs_say_what_the_command_does_with_a_file_that_exists():
    from pathlib import Path
    from sunglasses import cli
    parser_help = " ".join(cli._grade_help().split())
    assert "With --badge, 2 means the same for a file that exists and does not begin with the badge's own first line" in parser_help
    assert "a file that begins with that line is replaced" in parser_help
    docs = (Path(__file__).resolve().parents[1] / "docs" / "report-card.md").read_text(encoding="utf-8")
    assert "only one that begins with the badge's own first line" in docs
    assert "A badge file that already exists is replaced." not in docs
