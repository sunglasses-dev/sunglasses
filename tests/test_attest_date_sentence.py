"""The signed statement is the one sentence for the report's own date case, and `verify` accepts that sentence only."""
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from sunglasses import attest, report_date
from sunglasses.receipts import keys

KW = dict(date="2026-12-15", tool_version="0.6.36", formula_version=1)
CASES = [
    (False, False, "Result of an automated scan on 2026-12-15 UTC."),
    (True, False, "Graded on 2026-12-15 (date entered by hand)."),
    (False, True, "Graded on 2026-12-15 from a saved scan; when the scan ran is not known."),
    (True, True, "Graded on 2026-12-15 (date entered by hand), from a saved scan; when the scan ran is not known."),
]


def _body(by_hand, saved):
    return {"grade_format": 1, "letter": "B", "date": "2026-12-15", "date_given_by_hand": by_hand,
            "rule_set_flags": {"from_scan": saved}}


def _sign(tmp_path, body):
    keys.init(tmp_path)
    return attest.sign_report(copy.deepcopy(body), tmp_path, **KW)


def _verify(doc, **kw):
    return attest.verify_report(json.dumps(doc).encode(), **kw)


def _resigned(tmp_path, doc, statement=None, date=None):
    private = ed25519.Ed25519PrivateKey.from_private_bytes(keys.private_path(tmp_path).read_bytes())
    block = {k: v for k, v in doc["attestation"].items() if k != "signature"}
    if statement is not None:
        block["statement"] = statement
    if date is not None:
        block["date"] = date
    block["signature"] = private.sign(attest._signing_bytes(block)).hex()
    return {**{k: v for k, v in doc.items() if k != "attestation"}, "attestation": block}


@pytest.mark.parametrize("by_hand,saved,sentence", CASES)
def test_each_case_is_signed_with_its_own_sentence_and_verifies(tmp_path, by_hand, saved, sentence):
    doc = _sign(tmp_path, _body(by_hand, saved))
    assert doc["attestation"]["statement"] == sentence
    verdict = _verify(doc)
    assert verdict.holds and [c.code for c in verdict.checks][:2] == ["FORMAT_OK", "STATEMENT_OK"]


@pytest.mark.parametrize("by_hand,saved,sentence", CASES)
def test_the_sentence_of_another_case_with_a_good_signature_is_refused(tmp_path, by_hand, saved, sentence):
    doc = _sign(tmp_path, _body(by_hand, saved))
    for other_hand, other_saved, other in CASES:
        if other == sentence:
            continue
        lied = _resigned(tmp_path, doc, statement=other)
        verdict = _verify(lied)
        assert not verdict.holds and {c.name: c.code for c in verdict.checks if not c.ok} == {"statement": "STATEMENT_CHANGED"}


@pytest.mark.parametrize("by_hand,saved,sentence", CASES)
def test_the_old_fixed_sentence_is_refused_in_every_case(tmp_path, by_hand, saved, sentence):
    doc = _sign(tmp_path, _body(by_hand, saved))
    old = _resigned(tmp_path, doc, statement="result of an automated scan on this date")
    assert {c.name: c.code for c in _verify(old).checks if not c.ok} == {"statement": "STATEMENT_CHANGED"}


def test_a_sentence_that_names_another_date_than_the_attested_one_is_refused(tmp_path):
    doc = _sign(tmp_path, _body(False, False))
    lied = _resigned(tmp_path, doc, statement=report_date.statement("2026-12-14", False, False))
    assert {c.name: c.code for c in _verify(lied).checks if not c.ok} == {"statement": "STATEMENT_CHANGED"}


@pytest.mark.parametrize("flags", [None, {}, {"from_scan": "yes"}, {"from_scan": 1}, "x"])
def test_a_saved_scan_flag_that_is_not_exactly_true_is_not_a_saved_scan(tmp_path, flags):
    body = {"grade_format": 1, "date": "2026-12-15", "date_given_by_hand": False, "rule_set_flags": flags}
    doc = _sign(tmp_path, body)
    assert doc["attestation"]["statement"] == CASES[0][2] and _verify(doc).holds


@pytest.mark.parametrize("value", [None, 0, 1, "true", "yes"])
def test_a_typed_date_flag_that_is_not_exactly_true_is_not_a_typed_date(tmp_path, value):
    body = {"grade_format": 1, "date": "2026-12-15", "date_given_by_hand": value, "rule_set_flags": {"from_scan": False}}
    doc = _sign(tmp_path, body)
    assert doc["attestation"]["statement"] == CASES[0][2] and _verify(doc).holds


def test_a_body_with_neither_member_is_the_clock_case(tmp_path):
    doc = _sign(tmp_path, {"grade_format": 1, "letter": "B", "date": "2026-12-15"})
    assert doc["attestation"]["statement"] == CASES[0][2] and _verify(doc).holds


def test_the_attested_date_must_be_the_date_the_report_itself_carries(tmp_path):
    doc = _sign(tmp_path, _body(False, False))
    moved = _resigned(tmp_path, doc, date="2026-12-14")            # the attested date moves; the sentence keeps the old one
    assert {c.name: c.code for c in _verify(moved).checks if not c.ok} == {"statement": "STATEMENT_DATE"}
    sentence = attest.statement_for_report("2026-12-14", _body(False, False))
    both = _resigned(tmp_path, doc, statement=sentence, date="2026-12-14")      # the sentence follows the moved date: still another day than the grade's
    assert {c.name: c.code for c in _verify(both).checks if not c.ok} == {"statement": "STATEMENT_DATE"}
    assert not _verify(both).holds


def test_the_signer_refuses_a_date_that_is_not_the_one_in_the_report(tmp_path):
    keys.init(tmp_path)
    with pytest.raises(attest.NotSignable):
        attest.sign_report(_body(False, False), tmp_path, **{**KW, "date": "2026-12-14"})
    assert attest.sign_report(_body(False, False), tmp_path, **KW)["attestation"]["date"] == "2026-12-15"


def test_a_report_whose_body_has_no_date_is_not_signed_and_one_signed_without_it_does_not_verify(tmp_path):
    doc = _sign(tmp_path, _body(False, False))
    with pytest.raises(attest.NotSignable):
        attest.sign_report({"grade_format": 1, "letter": "B"}, tmp_path, **KW)                 # the signer refuses a body with no date
    body = {k: v for k, v in doc.items() if k not in ("attestation", "date")}                 # the same report with its date taken out, re-signed by hand
    private = ed25519.Ed25519PrivateKey.from_private_bytes(keys.private_path(tmp_path).read_bytes())
    block = {k: v for k, v in doc["attestation"].items() if k not in ("signature", "report_digest")}
    block["report_digest"] = attest.signed_json.digest(body)
    block["signature"] = private.sign(attest._signing_bytes(block)).hex()
    forged = {**body, "attestation": block}
    verdict = _verify(forged)
    assert not verdict.holds and {c.name: c.code for c in verdict.checks if not c.ok} == {"statement": "STATEMENT_DATE"}
