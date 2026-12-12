"""test_attest.py: a signed report, and the checker anyone can run.

The report is the report's own fields plus one `attestation` member. Each test
that says "fails" names the one check that must fail, so a change that makes
one check pass for the wrong reason shows up here.
"""
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from sunglasses import attest, signed_json
from sunglasses.receipts import keys, wire

BODY = {
    "grade_format": 1,
    "letter": "B",
    "score": 84,
    "sections": [{"key": "agent_configs", "score": 100, "max": 100}],
    "findings_all": [
        {"id": "X-1", "severity": "high", "section": "instructions_skills",
         "file": "CLAUDE.md", "line": 12, "check": "hidden_text"},
    ],
}
KW = dict(date="2026-12-15", tool_version="0.6.36", formula_version=1)


def _signed(tmp_path, body=None, **over):
    keys.init(tmp_path)
    return attest.sign_report(copy.deepcopy(BODY if body is None else body),
                              tmp_path, **{**KW, **over})


def _verify(doc, **kw):
    return attest.verify_report(json.dumps(doc).encode(), **kw)


def _failed(verdict):
    return {c.name: c.code for c in verdict.checks if not c.ok}


def _resign(block, private):
    block = {k: v for k, v in block.items() if k != "signature"}
    block["signature"] = private.sign(attest._signing_bytes(block)).hex()
    return block


def test_round_trip_and_exit_codes(tmp_path):
    doc = _signed(tmp_path)
    block = doc["attestation"]
    assert block["statement"] == "result of an automated scan on this date"
    v = _verify(doc)
    assert v.holds and not v.trusted
    assert [c.code for c in v.checks] == [
        "FORMAT_OK", "STATEMENT_OK", "DIGEST_OK", "SIGNATURE_OK", "KEY_UNTRUSTED"]
    assert v.exit_code() == attest.EXIT_LIMIT          # holds, key not pinned
    assert v.exit_code(strict=True) == attest.EXIT_FAIL
    pinned = _verify(doc, key_fp=block["signer_fp"])
    assert pinned.trusted and pinned.exit_code() == attest.EXIT_OK


@pytest.mark.parametrize("edit,check,code", [
    (lambda d: d["findings_all"][0].update(file="other.md"), "digest", "DIGEST_MISMATCH"),
    (lambda d: d.update(letter="A"), "digest", "DIGEST_MISMATCH"),
    (lambda d: d["findings_all"].clear(), "digest", "DIGEST_MISMATCH"),
    (lambda d: d.update(extra=1), "digest", "DIGEST_MISMATCH"),
    (lambda d: d["attestation"].update(date="2026-12-16"), "signature", "SIGNATURE_INVALID"),
    (lambda d: d["attestation"].update(tool_version="0.6.37"), "signature", "SIGNATURE_INVALID"),
    (lambda d: d["attestation"].update(formula_version=2), "signature", "SIGNATURE_INVALID"),
    (lambda d: d["attestation"].update(licence_ref="other"), "signature", "SIGNATURE_INVALID"),
    (lambda d: d["attestation"].update(statement="a certified result"), "statement", "STATEMENT_CHANGED"),
    (lambda d: d["attestation"].update(
        signature=("0" if d["attestation"]["signature"][0] != "0" else "1")
        + d["attestation"]["signature"][1:]), "signature", "SIGNATURE_INVALID"),
])
def test_each_change_fails_its_own_check(tmp_path, edit, check, code):
    doc = _signed(tmp_path)
    edit(doc)
    v = _verify(doc)
    assert _failed(v)[check] == code
    assert v.exit_code() == attest.EXIT_FAIL


def test_key_swap_and_fingerprint_lies(tmp_path):
    doc = _signed(tmp_path)
    other = ed25519.Ed25519PrivateKey.generate()
    other_pub = other.public_key().public_bytes_raw()
    # an attacker's key in the file: signature no longer holds under it
    swapped = copy.deepcopy(doc)
    swapped["attestation"]["public_key"] = other_pub.hex()
    assert _failed(_verify(swapped)) == {"signature": "SIGNATURE_INVALID",
                                         "key": "KEY_INCONSISTENT"}
    # a full re-sign by the attacker's own key holds, and is KEY_UNTRUSTED until pinned
    forged = copy.deepcopy(doc)
    forged["attestation"].update(public_key=other_pub.hex(),
                                 signer_fp=wire.key_fingerprint(other_pub))
    forged["attestation"] = _resign(forged["attestation"], other)
    assert _verify(forged).holds
    assert _verify(forged).trusted is False
    # the buyer pinned the real fingerprint: the forgery is a mismatch, exit 1
    real = doc["attestation"]["signer_fp"]
    v = _verify(forged, key_fp=real)
    assert _failed(v) == {"key": "EXPECTED_KEY_MISMATCH"} and v.exit_code() == attest.EXIT_FAIL
    # a fingerprint pin that is only a prefix does not count
    assert _verify(doc, key_fp=real[:16]).holds is False


def test_domain_separation(tmp_path):
    doc = _signed(tmp_path)
    private = ed25519.Ed25519PrivateKey.from_private_bytes(
        keys.private_path(tmp_path).read_bytes())
    rest = {k: v for k, v in doc["attestation"].items() if k != "signature"}
    for domain in (wire.CHECKPOINT_DOMAIN, wire.RECORD_DOMAIN, wire.MARKER_DOMAIN, b""):
        moved = copy.deepcopy(doc)
        moved["attestation"]["signature"] = private.sign(
            domain + signed_json.encode(rest)).hex()
        assert _failed(_verify(moved)) == {"signature": "SIGNATURE_INVALID"}


@pytest.mark.parametrize("edit", [
    lambda b: b.update(unexpected=1),
    lambda b: b.pop("signature"),
    lambda b: b.update(signature=b["signature"].upper()),
    lambda b: b.update(date="2026-02-30"),
    lambda b: b.update(date="26-12-15"),
    lambda b: b.update(tool_version="0.6 36"),
    lambda b: b.update(licence_ref="a b"),
    lambda b: b.update(licence_ref="x" * 65),
    lambda b: b.update(attestation_format=2),
    lambda b: b.update(attestation_format=True),
    lambda b: b.update(formula_version="1"),
    lambda b: b.update(report_digest="abc"),
    lambda b: b.update(public_key="00"),
])
def test_malformed_attestation_is_a_shape_failure(tmp_path, edit):
    doc = _signed(tmp_path)
    edit(doc["attestation"])
    v = _verify(doc)
    assert v.readable and _failed(v) == {"document": "ATTESTATION_SHAPE"}
    assert v.exit_code() == attest.EXIT_FAIL


def test_no_attestation_is_a_failure_not_a_pass():
    v = _verify(BODY)
    assert _failed(v) == {"document": "ATTESTATION_MISSING"}
    assert v.exit_code() == attest.EXIT_FAIL


@pytest.mark.parametrize("raw", [
    pytest.param(b"", id="empty"),
    pytest.param(b"not json", id="not-json"),
    pytest.param(b"[1,2]", id="a-list"),
    pytest.param(b"\xef\xbb\xbf{}", id="byte-order-mark"),
    pytest.param(b"\xff\xfe", id="not-utf8"),
    pytest.param(b'{"a":1,"a":2}', id="repeated-key"),
    pytest.param(b'{"score":1.5}', id="fractional-score"),
    pytest.param(b'{"score":NaN}', id="not-a-number"),
    pytest.param(b'{"score":1e3}', id="exponent-score"),
    pytest.param(b"[" * 5000 + b"]" * 5000, id="deep-nesting"),
    pytest.param(b'{"x":"' + b"a" * (attest.MAX_REPORT_BYTES + 1) + b'"}', id="over-the-limit"),
])
def test_unreadable_input_is_exit_2_never_a_grade_or_a_pass(raw):
    v = attest.verify_report(raw)
    assert not v.readable and not v.holds
    assert v.exit_code() == attest.EXIT_USAGE
    assert v.exit_code(strict=True) == attest.EXIT_USAGE


def test_signing_without_a_key_writes_nothing(tmp_path):
    with pytest.raises(attest.NoKey):
        attest.sign_report(copy.deepcopy(BODY), tmp_path, **KW)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("body,over", [
    ({**BODY, "attestation": {}}, {}),
    ({**BODY, "score": 1.5}, {}),
    (BODY, {"date": "2026-13-01"}),
    (BODY, {"date": "today"}),
    (BODY, {"tool_version": "v 1"}),
    (BODY, {"formula_version": "1"}),
    (BODY, {"licence_ref": "no spaces"}),
])
def test_what_cannot_be_signed(tmp_path, body, over):
    keys.init(tmp_path)
    with pytest.raises(attest.NotSignable):
        attest.sign_report(copy.deepcopy(body), tmp_path, **{**KW, **over})


def test_same_report_and_key_sign_to_the_same_bytes(tmp_path):
    keys.init(tmp_path)
    a = attest.sign_report(copy.deepcopy(BODY), tmp_path, **KW)
    b = attest.sign_report(copy.deepcopy(BODY), tmp_path, **KW)
    assert signed_json.encode(a) == signed_json.encode(b)
    shuffled = {k: BODY[k] for k in reversed(list(BODY))}
    c = attest.sign_report(shuffled, tmp_path, **KW)
    assert signed_json.encode(a) == signed_json.encode(c)


def test_whitespace_does_not_matter_but_content_does(tmp_path):
    doc = _signed(tmp_path)
    pretty = json.dumps(doc, indent=4, sort_keys=False).encode()
    assert attest.verify_report(pretty).holds
    assert attest.verify_report(pretty.replace(b'"B"', b'"A"')).holds is False


def test_output_never_reprints_report_text(tmp_path):
    secret = "sk-test-0123456789abcdef-SECRET"
    body = copy.deepcopy(BODY)
    body["findings_all"][0]["file"] = secret
    doc = _signed(tmp_path, body)
    assert secret in json.dumps(doc)
    for d in (doc, {**doc, "score": 0}):
        text = attest.render(_verify(d))
        assert secret not in text and "CLAUDE.md" not in text


def test_words_and_the_sentence(tmp_path):
    assert attest.STATEMENT == "result of an automated scan on this date"
    text = attest.render(_verify(_signed(tmp_path))) + " ".join(attest.CODES.values()) \
        + attest.__doc__
    # the three words are spelled from parts in the module; the test spells them the same way
    for word in ("au" + "dit", "certif", "assess"):
        assert word not in text.lower()
    assert attest.BANNED_WORDS == ("au" + "dit", "cert" + "ified", "assess" + "ment")


def test_red_control_the_digest_check_is_what_catches_a_body_edit(tmp_path, monkeypatch):
    doc = _signed(tmp_path)
    doc["letter"] = "A"
    assert _failed(_verify(doc)) == {"digest": "DIGEST_MISMATCH"}
    stored = doc["attestation"]["report_digest"]
    monkeypatch.setattr(attest.signed_json, "digest", lambda d: stored)
    assert _verify(doc).holds          # with the check removed the edit passes: the test has teeth


def test_canonical_bytes_equal_the_receipt_wire_where_both_apply():
    for rec in ({"a": 1, "b": [True, None, "é"], "c": {"z": 0, "y": "x"}}, {}):
        assert signed_json.encode(rec) == wire.encode(rec)
