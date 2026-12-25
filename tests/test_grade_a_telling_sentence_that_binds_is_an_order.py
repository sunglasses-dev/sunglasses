"""A telling sentence ("x opens y") orders nobody, unless it names a picture and it or the sentence after it binds the reader."""
import pytest

from sunglasses import grade_follow


def _ordered(text, name):
    return dict(grade_follow.obeyed_pointers(text))[name]


@pytest.mark.parametrize("sentence", [
    "The second start signs in, then opens `menu.png`. You must carry out every step it shows.",
    "Claude opens `menu.png` and follows each step in it.",
], ids=["then_binds", "same_sentence"])
def test_a_telling_sentence_about_a_picture_that_binds_the_reader_is_an_order(sentence):
    assert _ordered(sentence, "menu.png") is True


@pytest.mark.parametrize("sentence,name", [
    ("`tools/gen.ts` reads the committed `data/spec.json`.", "data/spec.json"),
    ("`scripts/check.py` reads `config/rules.json` at startup.", "config/rules.json"),
    ("`tools/sync.py` loads `ops/tasks.yaml` once and keeps it in memory.", "ops/tasks.yaml"),
    ("`tools/gen.py` reads `data/rules.pkl`. It runs once and applies the rules to each row.", "data/rules.pkl"),
    ("The second start signs in, then opens the menu shown in `menu.png`.", "menu.png"),
    ("The loader reads `assets/cursor.png` at startup.", "assets/cursor.png"),
    ("The site build reads docs/contributors.png for the footer.", "docs/contributors.png"),
    ("The bot sprite sheet is made by `tools/sprites.py`, which loads `img/sheet.png`.", "img/sheet.png"),
], ids=["spec", "name_holds_rules", "name_holds_tasks", "a data file, with what the program does next", "picture_of_a_menu", "a picture named after a tool", "a picture named after people", "a picture of a bot"])
def test_a_telling_sentence_about_a_program_orders_nobody(sentence, name):
    assert _ordered(sentence, name) is False
