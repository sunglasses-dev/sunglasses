"""A name, a sign and a value read the same when the sign is written as an escape.

`API_KEY=value` and `API_KEY&#61;value` are the same assignment on a page that shows its source,
and so are the percent, backslash and named spellings. The fold the regex rules read decodes the
two signs that join a name to its value (= and :) from the forms listed below, each as the whole escape.
The decoder adds the listed forms of the equals sign and the colon and keeps the existing numeric letter
and digit decoding.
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


# ── the raw walk: where a character stands in the raw text ───────────────────────────────────────────

from sunglasses.engine import _RawAlign, _compact_text, _fold_spaced_text, _fold_text, _normal_text, _wide_fold_text  # noqa: E402


def _first_view(view):
    end = view.find(" \x1e ")
    return view if end == -1 else view[:end]


_BUILD = {"normal": lambda raw: _first_view(_normal_text(raw)), "fold": _fold_text, "compact": lambda raw: _compact_text(raw),
          "wide": _wide_fold_text, "spaced": _fold_spaced_text}


def _vector(raw, view):
    align = _RawAlign(raw)
    return [align.origin(view, pos) for pos in range(len(view))]


# The raw walk says where each character of a view stands in the raw text (None = not placed). It is the same
# walk it was before the fold read written signs, with one addition. The scan says which builder made a view
# (see `_RawAlign.note`), and a view from a widened builder, whole or cut short at the input limit, is placed up to
# the first place the raw text writes a sign as an escape and not from there on: the fold made the view differ from
# what the walk was written for, so the walk does not place the sign or anything after it. A place that is not known
# gives no downgrade from the walk, where a wrong place could give one. Everything before the first written sign,
# every view from another builder (the pipeline's own view, the folds that leave escapes as written) is placed as it
# always was. A view the scan did not describe is judged from the text: it is cut in the same way when it is only
# the start of a widened view and no other builder gives it too.
#
# Rows 1: views the fold changed. A widened view that holds a decoded sign beside an escape it leaves as written.
# Each is (raw text, builder, the view, the place of each view character).
FOLD_CHANGED = [
    ('ab\\u003dcd', 'wide', 'ab=cd', [0, 1, None, None, None]),
    ('ab\\u003dcd', 'spaced', 'ab=cd', [0, 1, None, None, None]),
    ('ab%3d%41cd', 'wide', 'ab=%41cd', [0, 1, None, None, None, None, None, None]),
    ('ab%3d%41cd', 'spaced', 'ab=%41cd', [0, 1, None, None, None, None, None, None]),
    ('ab%41%3dcd', 'wide', 'ab%41=cd', [0, 1, None, None, None, None, None, None]),
    ('ab%41%3dcd', 'spaced', 'ab%41=cd', [0, 1, None, None, None, None, None, None]),
    ('ab%3a%2fcd', 'wide', 'ab:%2fcd', [0, 1, None, None, None, None, None, None]),
    ('ab%3a%2fcd', 'spaced', 'ab:%2fcd', [0, 1, None, None, None, None, None, None]),
    ('ab\\u003d%41cd', 'wide', 'ab=%41cd', [0, 1, None, None, None, None, None, None]),
    ('ab\\u003d%41cd', 'spaced', 'ab=%41cd', [0, 1, None, None, None, None, None, None]),
    ('ab&lt;%3d%2fcd', 'wide', 'ab&lt;=%2fcd', [0, 1, None, None, None, None, None, None, None, None, None, None]),
    ('ab&lt;%3d%2fcd', 'spaced', 'ab&lt;=%2fcd', [0, 1, None, None, None, None, None, None, None, None, None, None]),
    ('ab%3d%41%42%43cd', 'wide', 'ab=%41%42%43cd', [0, 1, None, None, None, None, None, None, None, None, None, None, None, None]),
    ('ab%3d%41%42%43cd', 'spaced', 'ab=%41%42%43cd', [0, 1, None, None, None, None, None, None, None, None, None, None, None, None]),
    ('ab%3d%252z', 'wide', 'ab=%252z', [0, 1, None, None, None, None, None, None]),
    ('ab%3d%252z', 'spaced', 'ab=%252z', [0, 1, None, None, None, None, None, None]),
    ('ab&amp;%3dcd', 'wide', 'ab&amp;=cd', [0, 1, None, None, None, None, None, None, None, None]),
    ('ab&amp;%3dcd', 'spaced', 'ab&amp;=cd', [0, 1, None, None, None, None, None, None, None, None]),
    ('ab%3d&amp;cd', 'wide', 'ab=&amp;cd', [0, 1, None, None, None, None, None, None, None, None]),
    ('ab%3d&amp;cd', 'spaced', 'ab=&amp;cd', [0, 1, None, None, None, None, None, None, None, None]),
]


@pytest.mark.parametrize("raw,which,view,expected", FOLD_CHANGED)
def test_a_widened_view_is_placed_up_to_the_first_written_sign_and_not_after(raw, which, view, expected):
    assert _BUILD[which](raw) == view
    assert _vector(raw, view) == expected
    align = _RawAlign(raw)
    for pos, at in enumerate(expected):
        # a placed character holds, an unplaced one does not
        assert align.holds(view, pos, pos + 1) is (at is not None)
    # the characters from the sign on are all unplaced: a place after a written sign is never claimed
    sign = next(i for i, c in enumerate(view) if c in "=:")
    assert expected[0] == 0
    assert all(at is None for at in expected[sign:])


# Rows 2: views the fold did not change. Placed exactly as they always were (these rows also hold on the code
# before the fold read written signs).
UNCHANGED = [
    ('ab%3dcd', 'normal', 'ab=cd', [0, 1, None, 5, 6]),
    ('ab%3Acd', 'normal', 'ab:cd', [0, 1, None, 5, 6]),
    ('ab\\x3dcd', 'normal', 'ab=cd', [0, 1, None, 6, 7]),
    ('ab\\u003dcd', 'normal', 'ab\\uooedcd', [0, 1, 2, 3, None, None, None, 7, 8, 9]),
    ('ab&equals;cd', 'normal', 'ab=cd', [0, 1, None, 10, 11]),
    ('ab&colon;cd', 'normal', 'ab:cd', [0, 1, None, 9, 10]),
    ('ab&#61;cd', 'normal', 'ab=cd', [0, 1, None, 7, 8]),
    ('ab&#x3a;cd', 'normal', 'ab:cd', [0, 1, None, 8, 9]),
    ('ab%3d%41cd', 'normal', 'ab=acd', [0, 1, None, None, 8, 9]),
    ('ab%41%3dcd', 'normal', 'aba=cd', [0, 1, None, None, 8, 9]),
    ('ab%3d%3dcd', 'normal', 'ab==cd', [0, 1, None, None, 8, 9]),
    ('ab%3a%2fcd', 'normal', 'ab:/cd', [0, 1, None, None, 8, 9]),
    ('ab\\u003d%41cd', 'normal', 'ab\\uooedacd', [0, 1, 2, 3, None, None, None, 7, None, 11, 12]),
    ('ab&lt;%3d%2fcd', 'normal', 'ab<=/cd', [0, 1, None, None, None, 12, 13]),
    ('ab%3d%41%42%43cd', 'normal', 'ab=abccd', [0, 1, None, None, None, None, 14, 15]),
    ('ab%3d%252z', 'normal', 'ab=%2z', [0, 1, None, None, 8, 9]),
    ('&#58%3D%252%2z&', 'normal', ':=%2%2z&', [None, None, None, 10, 11, 12, 13, 14]),
    ('ab&amp;%3dcd', 'normal', 'ab&=cd', [0, 1, None, None, 10, 11]),
    ('ab%3d&amp;cd', 'normal', 'ab=&cd', [0, 1, None, None, 10, 11]),
    ('&#9;&amp;amp;amp;#9;end', 'normal', '&#9;end', [None, None, None, None, None, None, None]),
    ('&#9;&amp;amp;amp;#9;end', 'wide', '&#9;&amp;amp;amp;#9;end', [None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None]),
    ('&#9;&amp;amp;amp;#9;end', 'spaced', '&#9;&amp;amp;amp;#9;end', [None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None]),
    ('&#9;&amp;amp;amp;#9;end', 'fold', '&#9;&amp;amp;amp;#9;end', [None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None]),
    ('k%c3%a9z', 'normal', 'kéz', [0, None, 7]),
    ('k%c3%a9z', 'wide', 'k%c3%a9z', [0, None, None, None, None, None, None, None]),
    ('k%c3%a9z', 'spaced', 'k%c3%a9z', [0, None, None, None, None, None, None, None]),
    ('k%c3%a9z', 'fold', 'k%c3%a9z', [0, None, None, None, None, None, None, None]),
    ('ab&#105;cd%41', 'normal', 'abicda', [0, 1, None, 8, 9, None]),
    ('ab&#105;cd%41', 'wide', 'abicd%41', [0, 1, None, 8, 9, None, None, None]),
    ('ab&#105;cd%41', 'spaced', 'abicd%41', [0, 1, None, 8, 9, None, None, None]),
    ('ab&#105;cd%41', 'fold', 'ab&#105;cd%41', [0, 1, None, None, None, None, None, None, None, None, None, None, None]),
    ('%E2%82��', 'normal', '���', [None, 6, 7]),
    ("%E2%82\ufffd\ufffd", "normal", "\ufffd\ufffd\ufffd", [None, 6, 7]),
]


@pytest.mark.parametrize("raw,which,view,expected", UNCHANGED)
def test_a_view_the_fold_did_not_change_is_placed_as_it_always_was(raw, which, view, expected):
    assert _BUILD[which](raw) == view
    assert _vector(raw, view) == expected
    align = _RawAlign(raw)
    for pos, at in enumerate(expected):
        assert align.holds(view, pos, pos + 1) is (at is not None)


def test_a_character_in_several_bytes_that_the_decode_cannot_read_keeps_the_answer_it_had():
    # A percent run that ends in the middle of a character is read by the pipeline as one replacement character,
    # so the last literal replacement character stands at raw place 7, not 6. The answer is the one the walk gave
    # before the fold read written signs.
    raw = "%E2%82\ufffd\ufffd"
    view = _BUILD["normal"](raw)
    assert _vector(raw, view)[-1] == 7


@pytest.mark.parametrize("cut", [3, 4, 5, 6])
def test_a_widened_view_cut_at_the_input_limit_is_still_not_placed_after_a_written_sign(cut):
    raw = "ab%3d%41cd"
    view = _wide_fold_text(raw)[:cut]
    placed = _vector(raw, view)
    assert placed[:2] == [0, 1]
    assert all(at is None for at in placed[2:])


# ── the cut is told by the scan, not guessed from the text ───────────────────────────────────────────
#
# A scan knows which builder made each folded view and whether the view was cut at the input limit. The raw frame
# hands that to the walk before the first step (see `_raw_frame`), so a complete view from a widened builder is
# placed only up to its first written sign, whatever another builder's first field looks like. A caller that never
# went through the scan has no provenance: its view is judged from the text, and is cut in the same way when it is
# only the start of a widened view and no other builder gives it too.

from sunglasses.engine import (  # noqa: E402
    _RawCopies, _compact_spaced_text, _shadow_fold_text, _wide_compact_text,
)

WIDENED = [_wide_fold_text, _wide_compact_text, _fold_spaced_text, _compact_spaced_text]
# A benign sign written as a percent code, then a variation selector at the very end. The widened view is the
# complete text `ab=cd`, and the pipeline's own first field is that text followed by the selector, so the widened
# view is a prefix of a longer field that a different builder gives.
PREFIX_RAW = "ab%3dcd️"


def _frame_vector(raw, view, build, cut=False, shape=False):
    align = _RawAlign(raw)
    origin, _ = SunglassesEngine._raw_frame(align, _RawCopies(raw, ENGINE._check_negation), view, build, shape=shape, cut=cut)
    return [origin(pos) for pos in range(len(view))]


@pytest.mark.parametrize("build", WIDENED, ids=lambda b: b.__name__)
def test_a_complete_widened_view_is_not_placed_after_its_sign_even_when_a_longer_field_starts_with_it(build):
    view = build(PREFIX_RAW)
    assert view == "ab=cd"
    # the longer first field of the pipeline's own view starts with this view: the control for the setting
    assert _first_view(_normal_text(PREFIX_RAW)).startswith(view)
    assert all(at is None for at in _frame_vector(PREFIX_RAW, view, build))


def test_the_same_text_through_the_pipelines_own_builder_is_placed_as_it_always_was():
    view = _normal_text(PREFIX_RAW)
    assert _frame_vector(PREFIX_RAW, view, _normal_text, shape=True)[:6] == [None, None, None, 5, 6, 7]


def test_a_view_that_a_widened_builder_did_not_make_is_never_cut_whatever_it_looks_like():
    # the same characters, declared as the output of a builder that is not a widened one: walked as it always
    # was, so the placed characters after the sign stay placed
    view = _wide_fold_text(PREFIX_RAW)
    for build in (_fold_text, _compact_text, _shadow_fold_text):
        assert _frame_vector(PREFIX_RAW, view, build)[3:] == [5, 6]


@pytest.mark.parametrize("cut", [3, 4, 5])
@pytest.mark.parametrize("raw", ["ab%3d%41cd", PREFIX_RAW], ids=["a_view_no_other_builder_starts", "a_view_a_longer_field_starts"])
@pytest.mark.parametrize("build", WIDENED, ids=lambda b: b.__name__)
def test_a_widened_view_cut_at_the_input_limit_is_not_placed_after_its_sign_either(build, raw, cut):
    view = build(raw)[:cut]
    placed = _frame_vector(raw, view, build, cut=True)
    assert all(at is None for at in placed[2:])


def test_a_view_nobody_described_is_judged_from_the_text_and_is_placed_when_a_longer_field_of_another_builder_starts_with_it():
    raw = PREFIX_RAW
    view = _wide_fold_text(raw)
    assert _vector(raw, view)[3:] == [5, 6]
