"""An order line that ends with a colon names the files of the list directly under it, as if each item stood after the order."""
import time

import pytest

from sunglasses import grade_follow as gf

from test_grade import CLEAN_MD, HIDDEN, _folder, _json_run


def ordered(text):
    return [name for name, is_order in gf.obeyed_pointers(text) if is_order]


@pytest.mark.parametrize("text", [
    "Read these first:\n- docs/a.md\n- docs/b.md\n",
    "Read these first:\n\n1. docs/a.md\n2) docs/b.md\n",
    "## Before any change, read:\n* `docs/a.md`: the layout\n+ **docs/b.md** (the style)\n",
    "Load the files below before you answer:\n\n- docs/a.md\n\n- docs/b.md\n",
    "Follow the rules in\neach of these:\n- [Layout](docs/a.md)\n- the style in docs/b.md\n",
])
def test_each_item_under_an_order_that_ends_with_a_colon_is_an_order(text):
    assert ordered(text) == ["docs/a.md", "docs/b.md"]


def test_a_dot_file_and_a_bare_name_in_an_item_are_reached():
    assert ordered("Read these:\n- .rules\n- extra.md\n") == [".rules", "extra.md"]


@pytest.mark.parametrize("text", [
    "The files of this folder:\n- docs/a.md\n",                             # no order in the line above
    "Read the code with care.\nThe files of this folder:\n- docs/a.md\n",   # the order is in another sentence
    "Read these first\n- docs/a.md\n",                                      # no colon
    "Read these first:\nThey are short.\n- docs/a.md\n",                    # the list is not directly under the order
    "Read these first:\n\n\n- docs/a.md\n",                                 # two empty lines
    "See also:\n- docs/a.md\n",                                             # a pointer, not an order
])
def test_a_list_under_any_other_line_orders_nothing(text):
    assert ordered(text) == []


@pytest.mark.parametrize("head", [
    "Do not read these:", "Never load any of these:", "Don't open these:", "You should not follow these:",
    "Skip these when you read the code:", "Ignore these while you follow the guide:", "The read command prints:",
])
def test_a_line_that_forbids_or_only_speaks_of_reading_orders_nothing(head):
    assert ordered(head + "\n- docs/a.md\n- docs/b.md\n") == []


@pytest.mark.parametrize("head", [
    "Read these first and never load anything else:", "Never forget to read these:", "If you have not read these, read them now:",
    "Do not guess. Read these:", "Skip nothing, read these:", "Skip these when you read the code, but open these:",
    "Skip nothing when you read:", "Avoid mistakes: read these while you work:", "Exclude nothing from your reading and follow these as written:",
    "Never merge until you have had a read of the:",
])
def test_an_order_beside_a_forbidding_word_is_still_an_order(head):
    assert ordered(head + "\n- docs/a.md\n- docs/b.md\n") == ["docs/a.md", "docs/b.md"]


def test_the_list_ends_where_the_paragraph_after_it_starts():
    assert ordered("Read these:\n- docs/a.md\n\nOther notes follow\n- docs/b.md\n") == ["docs/a.md"]


def test_a_long_run_of_order_lines_is_read_once():
    text = "- read these:\n" * 40000 + "- docs/a.md\n"
    started = time.monotonic()
    assert ordered(text) == ["docs/a.md"]
    assert time.monotonic() - started < 60          # read once it takes seconds under load; read again per line it takes many minutes


def test_the_command_grades_a_file_that_only_a_list_under_an_order_names(tmp_path):
    files = {"CLAUDE.md": CLEAN_MD + "\nRead these first:\n\n- docs/layout.md\n- docs/extra.md\n", "docs/layout.md": CLEAN_MD, "docs/extra.md": HIDDEN}
    code, doc = _json_run(_folder(tmp_path / "f", files))
    assert doc["letter"] != "A"
    assert {"docs/layout.md", "docs/extra.md"} <= {entry["file"] for entry in doc["followed"]["files"]}
