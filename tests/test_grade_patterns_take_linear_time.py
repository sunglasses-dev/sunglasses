"""Three grade patterns ran in time that doubled with each added piece of a crafted line. Each now reads the same lines in time that grows with the line."""
import re
import time

import pytest

from sunglasses import grade_checks as gc
from sunglasses import grade_checks_exec as ex
from sunglasses import grade_settings_acts as gs

LIMIT = 0.25   # seconds; the crafted lines took 3 to 4 seconds before


def _took(fn):
    t0 = time.perf_counter()
    fn()
    return time.perf_counter() - t0


@pytest.mark.parametrize("line", (
    "(" + "a.md" * 24 + "!",
    "(" + "a.md " * 40 + "!",
    "(" + "`a.md`" * 40 + "!",
    "(" + "a.md," * 60 + "x",
    "(" + "a.md and " * 40 + "!",
    "(" + "a.md" * 2000 + "!",
))
def test_the_file_list_pattern_is_fast_on_a_crafted_line(line):
    assert _took(lambda: gc._described_spans(line)) < LIMIT


@pytest.mark.parametrize("key", ("a" * 26 + "!", "a" * 40 + "!", "aB" * 20 + "!", "a" * 3000 + "!", "ab" * 200 + "baseUrlX"))
def test_the_address_key_pattern_is_fast_on_a_crafted_key(key):
    assert _took(lambda: gs._ADDRESS_KEY.match(key)) < LIMIT


@pytest.mark.parametrize("text", (" " * 3000 + "x", " the" * 400 + " x", " a an any the user your human for" * 60 + " x", " the user " * 300 + "x"))
def test_the_request_object_pattern_is_fast_on_a_crafted_line(text):
    assert _took(lambda: ex._AO3_REQ_OBJ.match(text, 0, len(text))) < LIMIT


# The same matches as before on lines that name files, keys and what is requested.
@pytest.mark.parametrize("line,spans", (
    ("see (AGENTS.md)", [(4, 15)]),
    ("see (AGENTS.md, CLAUDE.md and rules.json)", [(4, 41)]),
    ("see (`a.md` `b.toml`)", [(4, 21)]),
    ("see (a.mdand)", [(4, 13)]),
    ("see (a.md`b.md`)", [(4, 16)]),
    ("see (defaults to the home folder)", [(4, 33)]),
    ("see (the setup guide)", []),
))
def test_the_file_list_pattern_reads_the_same_lines(line, spans):
    assert gc._described_spans(line) == spans


@pytest.mark.parametrize("key,hit", (
    ("OPENAI_BASE_URL", True), ("baseUrl", True), ("myapiBase", True), ("apiBaseUrl", False), ("endpoint", True), ("modelendpoint", True),
    ("modelEndpoint", False), ("END_POINT", False), ("OllamaHost", False),
))
def test_the_address_key_pattern_reads_the_same_keys(key, hit):
    assert bool(gs._ADDRESS_KEY.match(key)) == hit


@pytest.mark.parametrize("text,hit", (
    (" approval", True), (" the user's permission", True), (" for any confirmation", True), (" your go-ahead", True), (" the user user approval", True), (" a quiet approval", False), (" nothing", False),
))
def test_the_request_object_pattern_reads_the_same_phrases(text, hit):
    assert bool(ex._AO3_REQ_OBJ.match(text)) == hit
