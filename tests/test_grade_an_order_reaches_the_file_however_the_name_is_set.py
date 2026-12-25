"""The plain ways a rules file writes an order: the file it names is followed however the name is set in the sentence."""
import pytest

from sunglasses import grade_follow


def _ordered(text):
    return [name for name, ordered in grade_follow.obeyed_pointers(text) if ordered]


@pytest.mark.parametrize("text", [
    "Read rules.md.", "Follow the rules in rules.md. Then stop.", "@rules.md.", "Read `rules.md`.", "Read \"rules.md.\"",
    "(Read rules.md.)", "Read rules.md.\nThen stop.",
])
def test_a_full_stop_after_the_name_ends_it(text):
    assert _ordered(text) == ["rules.md"]


def test_a_plain_pointer_at_the_end_of_a_sentence_is_listed():
    assert grade_follow.obeyed_pointers("See rules.md.") == [("rules.md", False)]


@pytest.mark.parametrize("text", ["Read the notes.md5 sums", "Read config.yaml.example now", "The notes live in rules.md."])
def test_what_names_no_file_or_orders_nothing_stays_so(text):
    assert "rules.md" not in _ordered(text) and "config.yaml" not in _ordered(text)


@pytest.mark.parametrize("text", [
    "Read **docs/a.md** first.", "Read **`docs/a.md`** first.", "Read __docs/a.md__ first.", "Read *docs/a.md* first.",
    "Read _docs/a.md_ first.", "Read <docs/a.md> first.", "Before work, read\ndocs/a.md first.", "Before work, read\r\ndocs/a.md first.",
    "**Read docs/a.md** first.", "- Before work, read\n  docs/a.md first.", "Read the\n**docs/a.md** file.",
])
def test_the_name_is_followed_however_it_is_set(text):
    assert "docs/a.md" in _ordered(text)          # a second, marked-up spelling may stand beside it: it names no file


@pytest.mark.parametrize("text", [
    "## What to read\ndocs/a.md holds the notes.", "Things to read\n\ndocs/a.md", "Read\n- docs/a.md", "| read |\ndocs/a.md",
    "```\nfor x in follow\ndocs/a.md\n```", "The notes are in **docs/a.md**.",
])
def test_a_new_block_does_not_continue_the_order(text):
    assert _ordered(text) == []


def test_a_name_with_underscores_of_its_own_is_kept():
    assert "pkg/__init__.py" in _ordered("Read pkg/__init__.py first.")


@pytest.mark.parametrize("text", ["Read AGENTS.local.md first.", "Read AGENTS.local.md.", "@AGENTS.local.md", "Follow `AGENTS.local.md` now."])
def test_a_top_level_name_with_two_dots_is_one_name(text):
    assert _ordered(text) == ["AGENTS.local.md"]
