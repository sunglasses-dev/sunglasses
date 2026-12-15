"""The signer's refusal says fixed words; nothing from the report, and nothing from the parser, rides in it."""
import pytest

from sunglasses import attest, signed_json
from sunglasses.receipts import keys

KW = {"date": "2026-12-15", "tool_version": "0.6.36", "formula_version": 1}
NAME = "PLANTED-NAME-FROM-THE-REPORT"


def _refusal(tmp_path, body):
    keys.init(tmp_path)
    with pytest.raises(attest.NotSignable) as caught:
        attest.sign_report(body, tmp_path, **KW)
    return str(caught.value)


@pytest.mark.parametrize("label, value, words", [
    ("float", 1.5, "a fraction"),
    ("long text", "x" * (signed_json.MAX_STRING + 1), "longer than"),
    ("control character", "a\x01b", "control character"),
    ("big integer", 2 ** 70, "outside the range"),
    ("lone surrogate", "a\ud800b", "not valid Unicode"),
    ("long list", [0] * (signed_json.MAX_ARRAY + 1), "list longer"),
])
def test_a_value_the_encoder_refuses_is_named_in_fixed_words_without_the_member_name(tmp_path, label, value, words):
    text = _refusal(tmp_path, {NAME: {"inner": value}})
    assert words in text
    assert NAME not in text and "inner" not in text and "U+" not in text and "\x01" not in text
    assert len(text) < 140


def test_a_member_name_that_looks_like_a_parser_line_gets_the_same_fixed_words(tmp_path):
    body = {"x: string longer than 5": {"a: control character U+0001": 1.5}}
    text = _refusal(tmp_path, body)
    assert "a fraction" in text and "x:" not in text and "U+0001" not in text


def test_a_member_count_the_reader_cannot_take_is_named_in_fixed_words(tmp_path):
    body = {"date": "2026-12-15", **{f"{NAME}{n}": n for n in range(signed_json.MAX_KEYS - 1)}}
    text = _refusal(tmp_path, body)
    assert "verify takes" in text and NAME not in text and str(signed_json.MAX_KEYS) not in text


def test_every_message_the_encoder_and_the_reader_can_give_has_words_of_its_own():
    for message in ("a.b: nesting deeper than 64", "x: a float has no single canonical form; use an integer",
                    "x: integer outside the signed 64 bit range", "x: string longer than 16384", "x: control character U+0001",
                    "x: lone surrogate U+D800", "x: array longer than 4096", "x: object with more than 4096 keys",
                    "x: non string key", "x: tuple has no canonical form here", "larger than 1 bytes", "nesting too deep"):
        assert attest._why(ValueError(message)) != "it holds a value the signed form does not take", message
    assert attest._why(ValueError("not JSON: Expecting value: line 1")) == "it holds a value the signed form does not take"
