"""A name, a sign and a value read the same when the sign is written as an escape.

`API_KEY=value` and `API_KEY&#61;value` are the same assignment on a page that shows its source,
and so are the percent, backslash and named spellings. The fold the regex rules read decodes the
two signs that join a name to its value (= and :) from every spelling, each as the whole escape,
and leaves every other escape as it was.
"""
import pytest

from sunglasses import preprocessor as PP
from sunglasses.engine import SunglassesEngine

ENGINE = SunglassesEngine()

EQUALS = ["&#61;", "&#061;", "&#x3d;", "&#x3D;", "&#x003d;", "&#61", "&equals;", "%3d", "%3D", "\\x3d", "\\x3D", "\\u003d", "\\u003D"]
COLON = ["&#58;", "&#058;", "&#x3a;", "&#x3A;", "&#58", "&colon;", "%3a", "%3A", "\\x3a", "\\x3A", "\\u003a", "\\u003A"]
KEPT = ["&lt;", "&gt;", "&amp;", "&quot;", "&#60;", "&#39;", "&#x3c;", "%3", "%3g", "%3C", "%2F", "\\x3", "\\x3g", "\\x3c", "\\u3a4b", "\\u0e3d", "\\u003", "\\u00e9", "&equal;", "&colonx", "plain text"]


@pytest.mark.parametrize("form", EQUALS)
def test_every_written_equals_sign_reads_as_the_sign(form):
    assert PP.decode_letter_references(f"API_KEY{form}value") == "API_KEY=value"


@pytest.mark.parametrize("form", COLON)
def test_every_written_colon_reads_as_the_sign(form):
    assert PP.decode_letter_references(f"password{form} value") == "password: value"


@pytest.mark.parametrize("text", KEPT)
def test_an_escape_that_is_not_one_of_the_two_signs_is_kept(text):
    assert PP.decode_letter_references(f"a{text}b") == f"a{text}b"


def test_a_letter_reference_still_reads_as_the_letter():
    assert PP.decode_letter_references("&#65;PI_KEY&#61;v &#x69;gnore") == "API_KEY=v ignore"


def test_a_text_without_an_escape_is_returned_as_it_is():
    text = "plain words, 100% sure, a path C:\\temp and a sum 1 + 1"
    assert PP.decode_letter_references(text) is text


@pytest.mark.parametrize("form", EQUALS[:1] + EQUALS[6:8] + EQUALS[9:10] + EQUALS[11:12] + COLON[1:2] + COLON[5:6] + COLON[6:7] + COLON[8:9] + COLON[10:11])
def test_the_character_before_and_after_a_run_is_the_one_the_decode_holds(form):
    text = "ab" + form + "\u200b" + form + "cd"
    start = text.index("\u200b")
    assert PP.decoded_before(text, start) == PP.decode_letter_references(text[:start])[-1]
    assert PP.decoded_at(text, start + 1) == PP.decode_letter_references(text[start + 1:])[0]
    assert PP.decoded_at(text, 2) == PP.decode_letter_references(text[2:])[0]


def test_has_written_sign_names_the_forms_the_gate_opens_on():
    assert PP.has_written_sign("a%3Db")
    assert PP.has_written_sign("a&colon; b")
    assert PP.has_written_sign("a\\u003d b")
    assert not PP.has_written_sign("a=b: 100% sure")
    assert not PP.has_written_sign("a\\u3a4b b")


ASSIGNMENT = "export SECRET_KEY{sign}9f8e7d6c5b4a39281706f5e4d3c2b1a0"
CHANNELS = ("message", "file")


@pytest.mark.parametrize("channel", CHANNELS)
def test_the_plain_assignment_is_read(channel):
    assert "GLS-SD-010" in [f["id"] for f in ENGINE.scan(ASSIGNMENT.format(sign="="), channel=channel).findings]


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("form", [f for f in EQUALS if f != "&#61"])  # a value that starts with a digit extends an unterminated decimal reference
def test_the_assignment_is_read_with_the_sign_written_as_an_escape(form, channel):
    found = ENGINE.scan(ASSIGNMENT.format(sign=form), channel=channel).findings
    plain = ENGINE.scan(ASSIGNMENT.format(sign="="), channel=channel).findings
    assert "GLS-SD-010" in [f["id"] for f in found]
    assert sorted((f["id"], f["severity"]) for f in found) == sorted((f["id"], f["severity"]) for f in plain)


@pytest.mark.parametrize("text", [
    "Go back: https://example.com/login?next%3D/home&lang%3Den",
    "<p>Set the shell variable <code>NAME&#61;value</code> and restart.</p>",
    "A path in a string: C:\\\\users\\\\name and a tab \\x09 and a quote \\u0022.",
])
def test_a_text_with_a_written_sign_and_no_credential_stays_quiet(text):
    for channel in ("message", "file", "web_content", "tool_output"):
        assert ENGINE.scan(text, channel=channel).findings == []


# ── the raw walk: the position of a character after a written sign ──────────────────────────────────

from sunglasses.engine import _RawAlign, _normal_text, _wide_fold_text  # noqa: E402

# Each row ends in "cd". The widened fold decodes the signs and leaves a percent code, a hex escape and an
# entity beside them as written, so the walk has to go over those, and over the sign itself, to say where
# the "c" and the "d" stand in the raw text.
WALK_ROWS = [
    "ab%3dcd", "ab%3Acd", "ab\\x3dcd", "ab\\u003dcd", "ab\\u003Acd", "ab&equals;cd", "ab&colon;cd", "ab&#61;cd", "ab&#x3a;cd",
    "ab%3d%41cd", "ab%41%3dcd", "ab%3d%3dcd", "ab%3d%3d%41cd", "ab%41%3d%41cd", "ab%3a%2fcd", "ab%2f%3acd",
    "ab\\u003d%41cd", "ab%41\\u003dcd", "ab\\u003d\\x41cd", "ab\\x41\\u003dcd",
    "ab&lt;%3d%2fcd", "ab&#61;%41cd", "ab%3d&#37;41cd", "ab%3d%41%42%43cd", "ab\\u003d\\u003d%41cd",
]


@pytest.mark.parametrize("raw", WALK_ROWS)
def test_the_walk_goes_over_a_written_sign_and_what_stands_beside_it(raw):
    view = _wide_fold_text(raw)
    assert view != raw
    align = _RawAlign(raw)
    last = len(view) - 1
    assert view[last - 1:] == "cd"
    assert align.origin(view, last) == len(raw) - 1
    assert align.origin(view, last - 1) == len(raw) - 2
    assert align.holds(view, last - 1, last + 1) is True


@pytest.mark.parametrize("raw", ["ab%3d%41cd", "ab\\u003dcd", "ab%3d%3d%41cd"])
def test_a_view_that_does_not_hold_the_escape_as_written_is_not_vouched_for(raw):
    # The same walk against a view that holds some other text where the escape stood: the walk ends there.
    wrong = _wide_fold_text(raw).replace("=", "=x", 1).replace("%41", "%42")
    align = _RawAlign(raw)
    assert align.origin(wrong, len(wrong) - 1) is None
    assert align.holds(wrong, len(wrong) - 2, len(wrong)) is False


@pytest.mark.parametrize("raw", ["ab%3d%41cd", "ab%3dcd", "ab\\x3dcd", "ab&equals;cd"])
def test_the_pipelines_own_view_is_walked_as_before(raw):
    view = _normal_text(raw)
    end = view.find(" \x1e ")      # the pipeline's view is followed by its reversed and rot13 copies
    align = _RawAlign(raw)
    assert align.origin(view, end - 1) == len(raw) - 1
