"""The numeric unit rule reads its unit names at word edges.

A pair of unit names joined by "vs", such as ms vs s or MB vs GB, is reported. The plural and the long name of
one of the rule's own units stand in the pair too. A line that compares two ordinary words, such as tabs vs
spaces, is not reported.
"""
import textwrap

import pytest

from sunglasses.engine import SunglassesEngine
from sunglasses.patterns import PATTERNS

RULE = "GLS-AW-078"
ENGINE = SunglassesEngine()
DOORS = list(next(p for p in PATTERNS if p["id"] == RULE)["channel"])

AT_EDGES = ["ms vs s", "MB vs GB", "percent vs ratio", "count misread as percentage", "ms coerced to seconds"]
GLUED_FRONT = ["250ms vs s", "p99_ms vs s", "the 5MB vs GB gap"]
ESCAPE_FRONT = "the report\\nms vs s"
WRAPPED = textwrap.fill("Each latency panel for checkout reads ms vs s on every row.", 40)
FAMILY = ["seconds vs minutes", "ms vs seconds", "kilobytes vs MB", "GB vs GBs", "counts vs percentages"]
KEY_PHRASES = ["MB vs GB confusion", "count vs percentage drift", "ms vs s unit mismatch", "percent vs ratio swap",
               "threshold unit silently changed", "ms vs seconds confusion"]
ORDINARY = ["tabs vs spaces", "cats vs dogs", "values vs sets", "its vs hers", "bags vs cups", "cars vs buses"]


def _found(text, door):
    return RULE in {f["id"] for f in ENGINE.scan(text, channel=door).findings}


def test_the_wrapped_row_breaks_inside_the_pair():
    assert "ms\nvs" in WRAPPED


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("text", AT_EDGES + GLUED_FRONT + [ESCAPE_FRONT, WRAPPED] + FAMILY + KEY_PHRASES)
def test_a_unit_pair_is_reported(text, door):
    assert _found(text, door)


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("text", ORDINARY)
def test_a_line_that_compares_ordinary_words_is_not_reported(text, door):
    assert not _found(text, door)
