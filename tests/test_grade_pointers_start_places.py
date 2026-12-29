"""A pointer of an order ("read docs/x.md", "@docs/x.md") is looked for only at the places where one can begin. It finds what a search of the whole text
finds."""
import random

import pytest

from sunglasses import grade_follow

BITS = ["read ", "Reads", "READ", "load", "follow ", "open", "consult ", "refer to ", "refer\n to", "apply", "obey ", "see ", "use ", "use", "a.md", "docs/a.md", "./x/y.sh",
        ".rules", "`", "'", '"', "@", "@a/b.md", "@.x", "\n", " ", ".", ",", ")", "(", "[", "](", "]: ", "[a](b.md)", "\u00e9", "\u0130", "\u017f", "\u212a", "read \u0130",
        "\u017fee a.md", "u\u017fe a.md", "\r\n", "\t", "<", "#", "reread a.md", "read/a.md", "x@a/b.md", "@@a/b.md", "  ", "see use a.md", "_read a.md", "1read a.md"]


def searched(text):
    return [(pattern, ordered, m.group(1), m.end()) for pattern, ordered in grade_follow._POINTERS for m in pattern.finditer(text)]


def looked_up(text):
    return [(pattern, ordered, m.group(1), m.end()) for pattern, ordered, m in grade_follow._pointers_in(text)]


@pytest.mark.parametrize("text", ["Read docs/a.md first.", "See @docs/a.md and use b.md", "\u017fee a.md", "\u0130 read a.md", "[x](a.md) then follow `c.sh`"])
def test_the_places_give_what_the_whole_search_gives(text):
    assert searched(text) and looked_up(text) == searched(text)


def test_the_places_give_what_the_whole_search_gives_on_any_mix():
    mix = random.Random(5015)
    texts = ["".join(mix.choice(BITS) for _ in range(mix.randint(2, 14))) for _ in range(6000)]
    assert [t for t in texts if looked_up(t) != searched(t)] == [] and sum(bool(searched(t)) for t in texts) > 1000
