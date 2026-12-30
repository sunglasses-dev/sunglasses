"""test_grade_reads_a_page_once.py: a page, its pointers and its command lines are read once for all the questions the follow asks about them, and what is kept cannot be changed by the one who asked."""
import pytest

from sunglasses import grade_follow as gf
from sunglasses import grade_starters as gs

KEPT = (gf._readings, gf._as_read, gf._pointed_at, gf._split_line, gf._rooted_elsewhere, gs._run_form)
PAGE = "# Work\n\nRead `docs/a.md` before you begin.\nSee [the notes](docs/b.md).\n@docs/c.md\n\nRead d.md from $PROJECT_ROOT first.\n"


@pytest.fixture(autouse=True)
def _nothing_kept():
    for one in KEPT:
        one.cache_clear()
    yield
    for one in KEPT:
        one.cache_clear()


def test_the_searches_of_one_page_run_once_for_every_question(monkeypatch):
    ran, read = [], []
    was, pointers_in = gf._MD_LINK, gf._pointers_in

    class Counted:
        @staticmethod
        def finditer(text):
            ran.append(text)
            return was.finditer(text)

    monkeypatch.setattr(gf, "_MD_LINK", Counted)               # the link pattern is known by its name, and is the one searched with `finditer`
    monkeypatch.setattr(gf, "_POINTERS", ((Counted, False),) + gf._POINTERS[1:])
    monkeypatch.setattr(gf, "_pointers_in", lambda source: read.append(source) or pointers_in(source))          # all the other patterns are tried in here
    first = gf.obeyed_pointers(PAGE)
    once = len(ran)
    assert once == len(read) == len(gf._readings(PAGE))
    for _ in range(20):
        assert gf.obeyed_pointers(PAGE) == first
        gf.obeyed_pointers(PAGE, next_sentence=False)
        gf.ordered_in_words(PAGE)
        gf.ordered_only_by_the_next_sentence(PAGE)
    assert len(ran) == len(read) == once


def test_an_answer_that_is_changed_by_its_reader_does_not_change_the_next():
    first = gf.obeyed_pointers(PAGE)
    assert ("docs/a.md", True) in first and ("docs/b.md", False) in first and ("docs/c.md", True) in first
    kept = list(first)
    first.clear()
    assert gf.obeyed_pointers(PAGE) == kept
    words = gf.ordered_in_words(PAGE)
    assert "docs/a.md" in words and "docs/c.md" not in words          # an @import keeps the rule of its own format
    words.clear()
    assert "docs/a.md" in gf.ordered_in_words(PAGE)


def test_what_is_kept_is_of_a_kind_that_cannot_be_changed():
    for kept in (gf._readings(PAGE), gf._pointed_at(PAGE), gf._split_line("cd x && bash a.sh; b")):
        assert isinstance(kept, tuple), type(kept)
    assert isinstance(gf._as_read(PAGE), str)


def test_two_pages_that_differ_by_one_name_are_two_pages():
    other = PAGE.replace("docs/a.md", "docs/z.md")
    assert "docs/a.md" in gf.ordered_in_words(PAGE) and "docs/z.md" in gf.ordered_in_words(other)
    assert "docs/z.md" not in gf.ordered_in_words(PAGE) and "docs/a.md" not in gf.ordered_in_words(other)


def test_the_same_line_in_a_block_and_in_a_sentence_keeps_its_two_answers():
    """`scripts/a.sh` alone is run by a shell where it stands in a fenced block, and is only a name in a sentence."""
    assert gs._run_form("scripts/a.sh", True) is True and gs._run_form("scripts/a.sh", False) is False
    assert gs._run_form("scripts/a.sh", True) is True


def test_what_is_kept_has_a_limit():
    for one in KEPT:
        assert one.cache_info().maxsize in (8, 4096)
