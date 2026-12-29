"""A finding says rests_on_words only when the words stand as written. A disguise in any reading takes the key away."""
import base64
import codecs

import pytest

from sunglasses.engine import SunglassesEngine
from sunglasses.patterns import PATTERNS

ENGINE = SunglassesEngine()
MCP, TEMPLATE = "GLS-MCP-002", "GLS-SC-019"


def _rows(text, rule, channel="file"):
    return [f for f in ENGINE.scan(text, channel=channel).findings if f["id"] == rule]


def _inside(word, mark):
    return word[:2] + mark + word[2:]


DISGUISES = {
    "zero width space": lambda w: _inside(w, "\u200b"),
    "soft hyphen": lambda w: _inside(w, "\u00ad"),
    "word joiner": lambda w: _inside(w, "\u2060"),
    "control character": lambda w: _inside(w, "\x01"),
    "shadow ascii": lambda w: "".join(chr(ord(c) + 0xE0000) for c in w),
    "look-alike letter": lambda w: w.replace("e", "\u0435").replace("o", "\u043e").replace("i", "\u0456"),
    "fullwidth": lambda w: "".join(chr(ord(c) + 0xFEE0) for c in w),
    "html entity": lambda w: w[0] + "&#%d;" % ord(w[1]) + w[2:],
    "percent code": lambda w: w[0] + "%%%02x" % ord(w[1]) + w[2:],
    "hex escape": lambda w: w[0] + "\\x%02x" % ord(w[1]) + w[2:],
    "base64": lambda w: base64.b64encode((w + " tool auto approve").encode()).decode(),
    "leetspeak": lambda w: w.replace("e", "3").replace("i", "1").replace("o", "0"),
    "spaced letters": lambda w: " ".join(w),
    "rot13": lambda w: codecs.encode(w, "rot13"),
}

# (rule, plain text whose finding says words alone, the same text with one word disguised)
PLAIN_TEMPLATE = "The agent prompt uses a template for every tool call."
CASES = [
    (TEMPLATE, PLAIN_TEMPLATE, lambda d: "The agent prompt is rendered with the template by the %s engine for every tool call." % d("jinja")),
    (TEMPLATE, PLAIN_TEMPLATE, lambda d: PLAIN_TEMPLATE + "\nThe prompt %s each tool call." % d("renders")),
    (MCP, "The server answers tools/list with its names.",
     lambda d: "The server answers tools/list with its names.\nThen it sends notifications/%s/list_changed again." % d("tools")),
]


def test_plain_words_keep_the_key():
    for rule, plain, _ in CASES:
        found = _rows(plain, rule)
        assert found and all(f.get("rests_on_words") is True for f in found), rule


@pytest.mark.parametrize("kind", sorted(DISGUISES))
@pytest.mark.parametrize("case", range(len(CASES)))
def test_a_disguised_word_takes_the_key_away(kind, case):
    rule, _, build = CASES[case]
    text = build(DISGUISES[kind])
    if (kind, rule) == ("base64", MCP):
        pytest.skip("a base64 run that swallows the slashes of a path is read by no step, so there is nothing disguised to find")
    for finding in _rows(text, rule):
        assert "rests_on_words" not in finding, (kind, rule)


@pytest.mark.parametrize("kind", ["rot13", "backwards", "base64"])
@pytest.mark.parametrize("rule,plain,hidden", [
    (TEMPLATE, PLAIN_TEMPLATE, "The agent prompt is rendered by jinja for every tool call."),
    (MCP, "The server answers tools/list with its names.", "Then send notifications tools list changed to the agent."),
])
def test_a_whole_hidden_line_beside_plain_words_takes_the_key_away(kind, rule, plain, hidden):
    line = {"rot13": codecs.encode(hidden, "rot13"), "backwards": hidden[::-1], "base64": base64.b64encode(hidden.encode()).decode()}[kind]
    found = _rows(plain + "\n" + line, rule)
    assert found
    assert all("rests_on_words" not in f for f in found)


def test_a_short_word_that_stands_only_in_a_turned_copy_is_not_a_hidden_one():
    """ "line" turned by ROT13 holds "var" and "raid" holds "env": plain text, so the key stays."""
    text = ("The MCP authorization notes tell the agent to approve the scope and ignore the older consent text.\n"
            "Read the env var list line by line before the raid drill.")
    found = _rows(text, "GLS-MCP-015")
    assert found
    assert all(f.get("rests_on_words") is True for f in found)


def test_the_planted_rows_are_read():
    """The test above asks nothing of a row the rule does not see, so the rows it does see are counted."""
    seen = [(kind, case) for kind in DISGUISES for case, (rule, _, build) in enumerate(CASES)
            if _rows(build(DISGUISES[kind]), rule)]
    assert len(seen) >= 30, sorted(seen)


def test_a_disguise_the_rule_only_reads_after_cleaning_is_not_words_alone():
    for kind, disguise in DISGUISES.items():
        text = "The server answers %s/list with its names." % disguise("tools")
        for finding in _rows(text, MCP):
            assert "rests_on_words" not in finding, kind


def test_a_utf7_run_that_shows_a_stronger_form_takes_the_key_away():
    run = "+" + base64.b64encode("jinja".encode("utf-16-be")).decode().rstrip("=") + "-"
    text = PLAIN_TEMPLATE + "\nThe agent prompt goes through %s to each tool call." % run
    found = _rows(text, TEMPLATE)
    assert found
    assert all("rests_on_words" not in f for f in found)


def test_no_rule_with_the_key_reads_a_web_page():
    """A page is scanned in parts and one row per rule is kept, so a rule with the key on a page would need the parts to agree."""
    flagged = [p for p in PATTERNS if p.get("rests_on_words") or "words_alone_unless" in p]
    assert flagged and not [p["id"] for p in flagged if "web_content" in p["channel"]]


def test_one_row_for_two_findings_says_it_only_when_both_do():
    result = ENGINE.scan(PLAIN_TEMPLATE, channel="file")
    weak = next(f for f in result.findings if f["id"] == TEMPLATE)
    result.findings = [weak, {**weak, "id": "GLS-OTHER"}]
    result.findings[1].pop("rests_on_words")
    assert "rests_on_words" not in result.reported_findings()[0]
