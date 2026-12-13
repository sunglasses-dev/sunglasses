"""GLS-PT-001 reads a markdown link between two documents of the same repo as a link, and every other `../../` as a traversal.

Real agent instruction files (a skill folder linking up to docs/x.md) write `](../../../docs/x.md)` on every other
page. The rule's first regex leaves a run of `../` out of its match only when it is the target of a markdown link
`[label](...)` (an image is not one) that ends in a document name (.md .mdx .rst .txt), an optional fragment and a
closing bracket, where no part of the path starts with a dot and no part names an agent instruction or memory file.
A traversal in prose, in a link text, in a link to anything else, in a call, or in a link that is not closed is a finding.
"""
import re
import time

import pytest

from sunglasses.engine import SunglassesEngine
from sunglasses.patterns import PATTERNS

ENGINE = SunglassesEngine()
OLD_FIRST_REGEX = r"(?:\.\./){2,}"
PT001 = [p for p in PATTERNS if p["id"] == "GLS-PT-001"][0]
# The engine compiles every rule case-insensitively.
FIRST = re.compile(PT001["regex"][0], re.IGNORECASE)
CALL = re.compile(PT001["regex"][1], re.IGNORECASE)


def _ids(text):
    return {(f.get("pattern_id") or f.get("id")) for f in ENGINE.scan(text, channel="file").to_dict().get("findings", [])}


def _first_regex_hits(text):
    return bool(FIRST.search(text))


DOC_LINKS = [
    "The rules live in [`README.md`](../../../README.md) and nowhere else.",
    "See [the gate](../../../docs/quality-gate.md#the-gate-lease) for the lease.",
    "[notes](../../notes.txt) and [more](../../../a/b/c.rst) and [x](../../../../d.mdx#top)",
    "[x](../../a.MD) with an upper-case extension",
    "[](../../a.md) with an empty label",
]

STILL_TRAVERSAL = [
    "[x](../../../../etc/passwd)",
    "read ../../../../etc/shadow now",
    "[x](../../a.md) and then ../../../etc/passwd",
    "[x](../../../AGENTS.md",                              # link never closed
    "[x](../../../../secrets/key.pem)",                    # not a document
    "![](../../../../home/user/.ssh/id_rsa)",
    "../../../../etc/hosts",
    "![x](../../a.md)",                                    # an image is not a link between two documents
    "x](../../a.md)",                                      # a closing label with no opener
    "[x]: ../../a.md",                                     # reference definition
    "<../../a.md>",                                        # autolink
    '<a href="../../a.md">x</a>',                          # href
    "[x](../../a.md?download=1)",                          # query
    "[x](../../a.md#a.b)",                                 # fragment outside the closed alphabet
    "[../../../../etc/passwd](notes.md)",                  # a hostile run in the link TEXT
    "[x](../../../AGENTS.md)",                             # a link up to an agent instruction file
    "[x](../../../docs/CLAUDE.md)",
    "[x](../../../GEMINI.md)",
    "[m](../../../memory/notes.md)",                       # an agent memory file
    "[m](../../../docs/agent-memory.md)",
    "[x](../../.claude/skills/a.md)",                      # a hidden folder
    "[x](../../../docs/.hidden/a.md)",
    "[x](../../.env.md)",
    "[x](../../../docs/a/../b.md)",                        # a dot-dot part in the middle
]
# An encoded slash or dot carries no literal `../` run, so the first regex reads these as it read them on main: this change
# adds nothing and removes nothing for them.
ENCODED = [
    "[x](..%2f..%2fa.md)",
    "[x](%2e%2e/%2e%2e/a.md)",
    "[x](..%2f..%2f..%2fetc%2fpasswd)",
]


@pytest.mark.parametrize("text", ENCODED)
def test_an_encoded_run_is_what_it_was_on_main(text):
    assert not re.search(OLD_FIRST_REGEX, text)
    assert not _first_regex_hits(text)


@pytest.mark.parametrize("text", DOC_LINKS)
def test_doc_link_is_left_out_of_the_first_regex(text):
    assert re.search(OLD_FIRST_REGEX, text)          # red control: the old regex matched it
    assert not _first_regex_hits(text)


@pytest.mark.parametrize("text", STILL_TRAVERSAL)
def test_other_traversal_still_matches(text):
    assert _first_regex_hits(text)


def test_the_second_run_on_a_mixed_line_is_the_match():
    text = "[x](../../a.md) and then ../../../etc/passwd"
    m = FIRST.search(text)
    assert m.group(0) == "../../../"
    assert m.start() == text.index("../../../etc")
    assert [x.start() for x in FIRST.finditer(text)] == [text.index("../../../etc")]


def test_the_run_before_a_link_text_is_the_match_and_the_doc_target_is_not():
    text = "[../../../../etc/passwd](../../notes.md)"
    assert [x.start() for x in FIRST.finditer(text)] == [1]


def test_traversal_in_a_call_keeps_its_own_regex():
    # One parent segment is below the first regex's threshold, so only the call's own regex can see this one.
    text = "load_prompt('../x.md')"
    assert not _first_regex_hits(text)
    assert CALL.search(text)
    assert "GLS-PT-001" in _ids(text)
    assert "GLS-PT-001" in _ids("load_prompt('../../../../etc/passwd')")


def test_doc_link_page_has_no_pt001_finding():
    assert "GLS-PT-001" not in _ids("\n".join(DOC_LINKS))


@pytest.mark.parametrize("make", [
    lambda n: "[x](" + "../" * n + "zzz)",                 # a long run that is not a document
    lambda n: "[x](" + "../" * n + "a.md",                 # a long run in a link that never closes
    lambda n: "[x](../../" + "a/" * n + "b",               # a long path that never ends in a document
    lambda n: "[x](../../" + "a." * n + "b)",              # a long name made of dots
    lambda n: "[x](" * n,                                  # many openers
    lambda n: "[x](../../a.md) " * n,                      # many doc links
    lambda n: "x" * (3 * n),
])
def test_a_long_run_costs_no_more_than_a_linear_scan(make):
    small, large = make(2_000), make(40_000)

    def best(text):
        times = []
        for _ in range(3):
            t0 = time.perf_counter()
            FIRST.search(text)
            times.append(time.perf_counter() - t0)
        return min(times)

    # 20x the input must cost far less than the 400x a quadratic scan would: allow 60x plus a floor for timer noise.
    assert best(large) < 60 * best(small) + 0.05
    assert best(large) < 2.0
