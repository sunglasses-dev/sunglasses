"""test_signed_json.py: the canonical form behind every signed document.

One row per refusal, each on a document that is otherwise complete and valid,
so the row fails only when that one guard goes.
"""
import json

import pytest

from sunglasses import signed_json

LIMIT = 1 << 20


def _refused(raw):
    with pytest.raises(signed_json.NotCanonical):
        signed_json.parse(raw, max_bytes=LIMIT)


def test_a_plain_document_parses_and_round_trips():
    doc = signed_json.parse(b'{"b": [1, 2, {"c": null}], "a": "x"}', max_bytes=LIMIT)
    assert signed_json.encode(doc) == b'{"a":"x","b":[1,2,{"c":null}]}\n'


@pytest.mark.parametrize("tail", [b"x", b"{}", b"1", b",", b"\x00", b" // note", b"\n]"])
def test_anything_after_the_document_but_whitespace_is_refused(tail):
    good = b'{"a":1}'
    signed_json.parse(good + b" \n\t\r ", max_bytes=LIMIT)     # whitespace after is fine
    _refused(good + tail)


@pytest.mark.parametrize("raw", [
    b'{"a":1,"\\u0061":2}',              # the second name is an escape for the first
    b'{"\\u00e9":1,"\xc3\xa9":2}',      # an escaped and a literal e-acute
    b'{"x":{"a":1,"\\u0061":2}}',         # the same, one level down
    b'{"a":1,"a":1}',                      # the same value twice is still a repeat
])
def test_names_that_are_equal_once_unescaped_are_refused(raw):
    _refused(raw)


@pytest.mark.parametrize("raw", [
    b'{"a":"\\ud800"}', b'{"a":"\\udfff"}', b'{"a":"x\\ud83dy"}',
    b'{"\\ud800":1}',                      # in a name too
    b'{"a":"\\ud83d"}',                    # a high half with nothing after it
])
def test_a_lone_surrogate_is_refused_in_values_and_names(raw):
    _refused(raw)


def test_a_surrogate_pair_written_as_escapes_is_one_real_character():
    doc = signed_json.parse(b'{"a":"\\ud83d\\ude00"}', max_bytes=LIMIT)
    assert doc == {"a": "\U0001F600"}
    assert signed_json.encode(doc) == '{"a":"\U0001F600"}\n'.encode("utf-8")


@pytest.mark.parametrize("number,fits", [
    ("9223372036854775807", True), ("-9223372036854775808", True), ("0", True),
    ("9223372036854775808", False), ("-9223372036854775809", False),
    ("18446744073709551616", False), ("-0", True),
])
def test_integers_stay_in_the_signed_64_bit_range(number, fits):
    raw = ('{"n":' + number + '}').encode()
    if fits:
        assert signed_json.parse(raw, max_bytes=LIMIT)["n"] == int(number)
    else:
        _refused(raw)
    # the same bound holds on the signing side
    if not fits:
        with pytest.raises(signed_json.NotEncodable):
            signed_json.encode({"n": int(number)})


def test_the_size_limit_alone_refuses_a_valid_document():
    raw = json.dumps({"pad": ["a" * 1000] * 20}).encode()
    signed_json.parse(raw, max_bytes=len(raw))
    with pytest.raises(signed_json.NotCanonical):
        signed_json.parse(raw, max_bytes=len(raw) - 1)


def test_the_depth_limit_alone_refuses_a_valid_document():
    def nest(levels):
        doc = {}
        for _ in range(levels):
            doc = {"a": doc}
        return json.dumps(doc)
    deep_ok = nest(signed_json.MAX_DEPTH - 1).encode()
    signed_json.parse(deep_ok, max_bytes=LIMIT)
    _refused(nest(signed_json.MAX_DEPTH + 2).encode())
