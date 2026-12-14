"""test_attest.py: a signed report, and the checker anyone can run.

The report is the report's own fields plus one `attestation` member. Each test
that says "fails" names the one check that must fail, so a change that makes
one check pass for the wrong reason shows up here.
"""
import copy
import json
import re

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from sunglasses import attest, signed_json
from sunglasses.receipts import keys, wire

BODY = {
    "grade_format": 1,
    "date": "2026-12-15",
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


# While the signature does not hold, no row says ok.
UNCHECKED = {"document": "NOT_COUNTED", "statement": "NOT_COUNTED", "digest": "NOT_COUNTED"}


def _resign(block, private):
    block = {k: v for k, v in block.items() if k != "signature"}
    block["signature"] = private.sign(attest._signing_bytes(block)).hex()
    return block


def test_round_trip_and_exit_codes(tmp_path):
    doc = _signed(tmp_path)
    block = doc["attestation"]
    assert block["statement"] == "Result of an automated scan on 2026-12-15 UTC."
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
    if check == "statement":
        # a changed sentence shows as its own row only when the signature holds, so it is signed again
        private = ed25519.Ed25519PrivateKey.from_private_bytes(keys.private_path(tmp_path).read_bytes())
        doc["attestation"] = _resign(doc["attestation"], private)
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
    assert _failed(_verify(swapped)) == {**UNCHECKED, "signature": "SIGNATURE_INVALID",
                                         "key": "NOT_COUNTED"}
    # the attacker's key signs while the fingerprint stays the real one: the signature holds, the key row fails
    lied = copy.deepcopy(doc)
    lied["attestation"]["public_key"] = other_pub.hex()
    lied["attestation"] = _resign(lied["attestation"], other)
    assert _failed(_verify(lied)) == {"key": "KEY_INCONSISTENT"}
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
        assert _failed(_verify(moved)) == {**UNCHECKED, "signature": "SIGNATURE_INVALID",
                                           "key": "NOT_COUNTED"}


@pytest.mark.parametrize("edit", [
    lambda b: b.update(unexpected=1),
    lambda b: b.pop("signature"),
    lambda b: b.update(signature=b["signature"].upper()),
    lambda b: b.update(date="2026-02-30"),
    lambda b: b.update(date="26-12-15"),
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
    (BODY, {"tool_version": "0.6.37 audit"}),
    (BODY, {"tool_version": "certified"}),
    (BODY, {"tool_version": "1.0+local"}),
    (BODY, {"tool_version": "1." + "0" * 40}),
    (BODY, {"tool_version": ""}),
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
    assert attest.statement_for_report("2026-12-15", BODY) == "Result of an automated scan on 2026-12-15 UTC."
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


def _oversize_but_valid():
    """Valid JSON, every string and array inside the other limits, bigger than the file limit."""
    return json.dumps({"pad": ["a" * 16000] * 300}).encode()


def test_oversize_file_alone_is_refused_by_the_size_guard(monkeypatch):
    raw = _oversize_but_valid()
    assert len(raw) > attest.MAX_REPORT_BYTES
    # the document itself is fine: the same bytes parse when the limit is lifted
    assert signed_json.parse(raw, max_bytes=len(raw)) == json.loads(raw)
    v = attest.verify_report(raw)
    assert not v.readable and v.exit_code() == attest.EXIT_USAGE
    # red control: with the size guard lifted the file is read, and only lacks an attestation
    monkeypatch.setattr(attest, "MAX_REPORT_BYTES", len(raw))
    assert _failed(attest.verify_report(raw)) == {"document": "ATTESTATION_MISSING"}


# ---- every failure renders only true rows ---------------------------------------------

def _flip(sig):
    return ("0" if sig[0] != "0" else "1") + sig[1:]


def _cases(tmp_path):
    """(label, document, verify kwargs): one per failure code the checker can print."""
    good = _signed(tmp_path)
    fp = good["attestation"]["signer_fp"]
    out = []

    def make(label, edit, **kw):
        doc = copy.deepcopy(good)
        edit(doc)
        out.append((label, doc, kw))

    make("digest", lambda d: d.update(letter="A"))
    make("signature", lambda d: d["attestation"].update(
        signature=_flip(d["attestation"]["signature"])))
    make("signature-pinned", lambda d: d["attestation"].update(
        signature=_flip(d["attestation"]["signature"])), key_fp=fp)
    make("statement", lambda d: d["attestation"].update(statement="a different sentence"))
    other = ed25519.Ed25519PrivateKey.generate()
    other_pub = other.public_key().public_bytes_raw()
    make("key-swapped", lambda d: d["attestation"].update(public_key=other_pub.hex()))
    make("wrong-pin", lambda d: None, key_fp="1" * 64)
    make("no-attestation", lambda d: d.pop("attestation"))
    make("shape", lambda d: d["attestation"].update(extra=1))
    return out


def test_each_failure_code_renders_only_rows_that_are_true(tmp_path):
    for label, doc, kw in _cases(tmp_path):
        v = _verify(doc, **kw)
        text = attest.render(v)
        rows = {c.name: c for c in v.checks}
        assert not v.holds, label
        # no success sentence, and no signer line, unless every check held
        assert "This shows" not in text, label
        sig = rows.get("signature")
        if sig is not None and not sig.ok:
            # the signature failed: no key row says ok, and no line names a signer
            assert not rows["key"].ok, label
            assert "signer " not in text and "valid under" not in text, label
        if "key" in rows and rows["key"].code == "KEY_INCONSISTENT":
            assert "signer " not in text, label
        # the digest rows say what they compared and never claim a signature
        for c in v.checks:
            if c.code.startswith("DIGEST_"):
                assert "signed" not in c.text and "signature" not in c.text, label


def test_a_failed_signature_never_prints_a_key_row_that_says_ok(tmp_path):
    doc = _signed(tmp_path)
    doc["attestation"]["signature"] = _flip(doc["attestation"]["signature"])
    v = _verify(doc)
    assert _failed(v) == {**UNCHECKED, "signature": "SIGNATURE_INVALID", "key": "NOT_COUNTED"}
    text = attest.render(v)
    assert "KEY_UNTRUSTED" not in text and "KEY_TRUSTED" not in text
    assert "signer " not in text
    pinned = _verify(doc, key_fp=doc["attestation"]["signer_fp"])
    assert "KEY_TRUSTED" not in attest.render(pinned) and not pinned.trusted
    # red control: a signature that holds does print the key row and the signer line
    again = tmp_path / "again"
    again.mkdir()
    t = attest.render(_verify(_signed(again)))
    assert "KEY_UNTRUSTED" in t and "signer " in t


def test_inconsistent_key_prints_no_signer_line(tmp_path):
    doc = _signed(tmp_path)
    private = ed25519.Ed25519PrivateKey.generate()
    doc["attestation"]["public_key"] = private.public_key().public_bytes_raw().hex()
    doc["attestation"] = _resign(doc["attestation"], private)       # the signature holds; the fingerprint is not this key's
    v = _verify(doc)
    assert "KEY_INCONSISTENT" in {c.code for c in v.checks}
    assert "signer " not in attest.render(v) and v.signer_fp == ""


def test_a_wrong_pin_shows_the_key_that_was_found_and_nothing_else_about_the_signer(tmp_path):
    doc = _signed(tmp_path)
    v = _verify(doc, key_fp="1" * 64)
    assert _failed(v) == {"key": "EXPECTED_KEY_MISMATCH"}
    text = attest.render(v)
    assert "key found  " + doc["attestation"]["signer_fp"][:16] in text
    assert _signer_words(text) == [] and "date 2026" not in text and "tool 0." not in text
    assert (v.date, v.tool_version, v.signer_fp) == ("", "", "")
    # red control: a pin that matches prints the signer line
    assert "signer " in attest.render(_verify(doc, key_fp=doc["attestation"]["signer_fp"]))


def test_the_pass_says_content_not_bytes(tmp_path):
    text = attest.render(_verify(_signed(tmp_path)))
    assert "Any change to the report's content fails this check" in text
    assert "spacing and key order are not content" in text
    assert "byte for byte" not in text and "byte for byte" not in attest.__doc__


# ---- the tool version field cannot carry a word into the output ------------------------

@pytest.mark.parametrize("version", ["0.6.37", "1.0", "2.0a1", "1.2.3rc4", "0.6.37.post1",
                                     "0.6.37.dev0", "3.1.4.1"])
def test_plain_versions_sign_and_verify(tmp_path, version):
    doc = _signed(tmp_path, tool_version=version)
    assert _verify(doc).holds


@pytest.mark.parametrize("word", ["au" + "dit", "cert" + "ified", "assess" + "ment",
                                  "0.6.37-" + "au" + "dit", "0.6.37.post" + "x", "1.0.final"])
def test_a_tool_version_that_is_not_plain_is_unreadable_and_prints_nothing_of_it(tmp_path, word):
    doc = _signed(tmp_path)
    private = ed25519.Ed25519PrivateKey.from_private_bytes(
        keys.private_path(tmp_path).read_bytes())
    # even a file the real key signed with the word in the field is refused
    doc["attestation"]["tool_version"] = word
    doc["attestation"] = _resign(doc["attestation"], private)
    v = _verify(doc)
    assert not v.readable and v.exit_code() == attest.EXIT_USAGE
    assert v.exit_code(strict=True) == attest.EXIT_USAGE
    assert word not in attest.render(v) and v.tool_version == ""
    # red control: the same file with a plain version is read and holds
    doc["attestation"]["tool_version"] = "0.6.37"
    doc["attestation"] = _resign(doc["attestation"], private)
    assert _verify(doc).holds


def test_a_non_string_tool_version_is_unreadable_too(tmp_path):
    doc = _signed(tmp_path)
    doc["attestation"]["tool_version"] = ["0.6.37"]
    v = _verify(doc)
    assert not v.readable and v.exit_code() == attest.EXIT_USAGE


# ---- round 2: signer details only after a full pass; no "ok" beside a failed signature -----

def _signer_words(text):
    """["signer"] when the signer line (signer, date, tool) is printed, else []."""
    return ["signer"] if any(l.startswith("signer ") for l in text.splitlines()) else []


def test_a_digest_mismatch_prints_no_signer_details(tmp_path):
    doc = _signed(tmp_path)
    doc["letter"] = "A"
    v = _verify(doc)
    assert _failed(v) == {"digest": "DIGEST_MISMATCH"}      # the signature itself holds
    assert next(c for c in v.checks if c.name == "signature").ok
    assert _signer_words(attest.render(v)) == []
    assert (v.date, v.tool_version, v.signer_fp) == ("", "", "")


def test_a_changed_sentence_that_was_re_signed_prints_no_signer_details(tmp_path):
    doc = _signed(tmp_path)
    private = ed25519.Ed25519PrivateKey.from_private_bytes(
        keys.private_path(tmp_path).read_bytes())
    doc["attestation"]["statement"] = "a different sentence"
    doc["attestation"] = _resign(doc["attestation"], private)
    v = _verify(doc)
    assert _failed(v) == {"statement": "STATEMENT_CHANGED"}
    assert _signer_words(attest.render(v)) == []


def test_a_fingerprint_that_is_not_its_keys_hides_the_signer_when_the_signature_holds(tmp_path):
    doc = _signed(tmp_path)
    private = ed25519.Ed25519PrivateKey.from_private_bytes(
        keys.private_path(tmp_path).read_bytes())
    doc["attestation"]["signer_fp"] = "2" * 64               # not the fingerprint of its key
    doc["attestation"] = _resign(doc["attestation"], private)
    v = _verify(doc)
    assert next(c for c in v.checks if c.name == "signature").ok     # the signature holds
    assert _failed(v) == {"key": "KEY_INCONSISTENT"}
    assert _signer_words(attest.render(v)) == [] and "key found" not in attest.render(v)


def test_the_signer_line_prints_only_on_a_full_pass(tmp_path):
    doc = _signed(tmp_path)
    fp = doc["attestation"]["signer_fp"]
    for kw in ({}, {"key_fp": fp}):
        text = attest.render(_verify(doc, **kw))
        assert _signer_words(text) == ["signer"] and "date 2026-12-15  tool 0.6.36" in text


def test_a_failed_signature_leaves_no_ok_anywhere_in_the_output(tmp_path):
    good = _signed(tmp_path)
    fp = good["attestation"]["signer_fp"]
    for kw in ({}, {"key_fp": fp}, {"key_fp": "1" * 64}):
        doc = copy.deepcopy(good)
        doc["attestation"]["signature"] = _flip(doc["attestation"]["signature"])
        v = _verify(doc, **kw)
        text = attest.render(v)
        assert "SIGNATURE_INVALID" in text
        assert all(not c.ok for c in v.checks), kw
        assert not re.search(r"\bok\b", text, re.IGNORECASE), (kw, text)
        assert _signer_words(text) == []
        # every row but the signature's own reads the same: not counted, whatever the pin
        for c in v.checks:
            if c.name != "signature":
                assert c.code == "NOT_COUNTED", (kw, c)
    # red control: the same document with a signature that holds does print ok rows
    assert re.search(r"\bok\b", attest.render(_verify(good)))


def test_the_key_row_names_what_was_computed_when_the_signature_holds(tmp_path):
    good = _signed(tmp_path)
    # a wrong pin is reported as exactly that, and the text says so
    row = next(c for c in _verify(good, key_fp="1" * 64).checks if c.name == "key")
    assert row.code == "EXPECTED_KEY_MISMATCH" and "does not match the fingerprint you supplied" in row.text
    # nothing is called "not run" or "not checked": those words are gone
    assert "NOT_RUN" not in attest.CODES and "NOT_CHECKED" not in attest.CODES
    bad = copy.deepcopy(good)
    bad["attestation"]["signature"] = _flip(bad["attestation"]["signature"])
    for kw in ({}, {"key_fp": "1" * 64}, {"key_fp": good["attestation"]["signer_fp"]}):
        text = attest.render(_verify(bad, **kw)).lower()
        assert "not run" not in text and "not checked" not in text and "not counted" in text


def test_after_a_bad_signature_no_comparison_is_made(tmp_path, monkeypatch):
    good = _signed(tmp_path)
    bad = copy.deepcopy(good)
    bad["attestation"]["signature"] = _flip(bad["attestation"]["signature"])
    bad["attestation"]["statement"] = "another sentence"          # a failing row of its own
    bad["attestation"]["public_key"] = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    calls = []
    real = attest.signed_json.digest
    monkeypatch.setattr(attest.signed_json, "digest", lambda *a, **k: calls.append(1) or real(*a, **k))
    v = _verify(bad, key_fp="1" * 64)
    assert calls == []                                               # the digest was never computed
    assert {c.name: c.code for c in v.checks} == {
        "document": "NOT_COUNTED", "statement": "NOT_COUNTED", "digest": "NOT_COUNTED",
        "signature": "SIGNATURE_INVALID", "key": "NOT_COUNTED"}
    # red control: with a signature that holds the digest is computed
    _verify(good)
    assert calls == [1]


# ---- a key a signer cannot hold ------------------------------------------------------------

def _degenerate_report(public_hex, body=None):
    """A report that names a small-order key and carries a signature that no one made."""
    public = bytes.fromhex(public_hex)
    body = dict(BODY if body is None else body, date="2026-12-12")      # a grade's body names its date, and a report without one does not verify
    block = {"attestation_format": 1, "statement": attest.statement_for_report("2026-12-12", body), "date": "2026-12-12",
             "tool_version": "0.6.36", "formula_version": 2,
             "report_digest": signed_json.digest(body), "licence_ref": None,
             "signer_fp": wire.key_fingerprint(public), "public_key": public_hex,
             "signature": public_hex + "00" * 32}
    return {**body, "attestation": block}


DEGENERATE = ["01" + "00" * 31, "ec" + "ff" * 30 + "7f", "00" * 32,
              "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"]


@pytest.mark.parametrize("public_hex", DEGENERATE)
def test_a_report_under_a_small_order_key_passes_nothing(public_hex):
    doc = _degenerate_report(public_hex)
    fp = doc["attestation"]["signer_fp"]
    for kw in ({}, {"key_fp": fp}, {"key_fp": "1" * 64}):
        v = _verify(doc, **kw)
        text = attest.render(v)
        assert not v.holds and not v.trusted
        assert v.exit_code() == attest.EXIT_FAIL and v.exit_code(strict=True) == attest.EXIT_FAIL
        assert {c.name: c.code for c in v.checks} == {
            "document": "NOT_COUNTED", "statement": "NOT_COUNTED", "digest": "NOT_COUNTED",
            "signature": "NOT_COUNTED", "key": "KEY_UNUSABLE"}
        assert not re.search(r"\bok\b", text, re.IGNORECASE)
        assert "SIGNATURE_OK" not in text and "This shows" not in text and "holder" not in text
        assert _signer_words(text) == [] and "key found" not in text


def test_the_same_report_changed_afterwards_fares_the_same(tmp_path):
    base = _degenerate_report(DEGENERATE[0])
    changed = _degenerate_report(DEGENERATE[0], {**BODY, "letter": "A", "score": 100})
    assert changed["attestation"]["signature"] == base["attestation"]["signature"]
    odd = _degenerate_report(DEGENERATE[0])
    odd["attestation"]["statement"] = "another sentence"      # a failing row of its own, hidden under the unusable key
    want = {"document": "NOT_COUNTED", "statement": "NOT_COUNTED", "digest": "NOT_COUNTED",
            "signature": "NOT_COUNTED", "key": "KEY_UNUSABLE"}
    for doc in (base, changed, odd):
        assert {c.name: c.code for c in _verify(doc).checks} == want


def test_an_ordinary_key_is_untouched_by_the_guard(tmp_path):
    doc = _signed(tmp_path)
    assert _verify(doc, key_fp=doc["attestation"]["signer_fp"]).exit_code() == attest.EXIT_OK


def test_red_control_without_the_guard_the_degenerate_report_would_hold(monkeypatch):
    doc = _degenerate_report(DEGENERATE[0])
    monkeypatch.setattr(attest.point_order, "usable", lambda raw: True)
    v = _verify(doc)
    # on a build whose library accepts this key the guard is the only thing that stops it;
    # on a build that refuses it the signature row fails anyway, and either way the key row is not unusable
    assert "KEY_UNUSABLE" not in {c.code for c in v.checks}


# ---- one spelling of a signature, and a signer that only signs what verify reads ------------------

def _fail_codes(verdict):
    return {c.code for c in verdict.checks if not c.ok and c.code != "NOT_COUNTED"}


@pytest.mark.parametrize("spell", [
    lambda s: s.upper(),
    lambda s: next(s[:i] + s[i].upper() + s[i + 1:] for i, c in enumerate(s) if c.isalpha()),
    lambda s: s + "\n",
    lambda s: " " + s,
    lambda s: s[:2] + " " + s[2:],
])
def test_the_signature_has_one_spelling_and_any_other_fails(tmp_path, spell):
    doc = _signed(tmp_path)
    fp = doc["attestation"]["signer_fp"]
    assert attest.verify_report(json.dumps(doc).encode(), key_fp=fp).exit_code() == attest.EXIT_OK
    other = copy.deepcopy(doc)
    other["attestation"]["signature"] = spell(doc["attestation"]["signature"])
    assert other["attestation"]["signature"] != doc["attestation"]["signature"]
    verdict = attest.verify_report(json.dumps(other).encode(), key_fp=fp)
    assert verdict.exit_code() != attest.EXIT_OK and not verdict.holds


@pytest.mark.parametrize("member", ["report_digest", "signer_fp", "public_key", "licence_ref", "date"])
def test_no_other_member_of_the_attestation_takes_a_trailing_line_break(tmp_path, member):
    doc = _signed(tmp_path, licence_ref="lic-1")
    other = copy.deepcopy(doc)
    other["attestation"][member] += "\n"
    verdict = attest.verify_report(json.dumps(other).encode(), key_fp=doc["attestation"]["signer_fp"])
    assert verdict.exit_code() != attest.EXIT_OK


def test_the_signer_refuses_a_report_the_reader_cannot_take_with_the_attestation_added(tmp_path):
    keys.init(tmp_path)
    body = {"date": "2026-12-15", **{f"k{n}": n for n in range(attest.signed_json.MAX_KEYS - 1)}}      # the most members the reader takes
    with pytest.raises(attest.NotSignable) as caught:
        attest.sign_report(body, tmp_path, **KW)
    assert "verify takes" in str(caught.value)
    smaller = {"date": "2026-12-15", **{f"k{n}": n for n in range(attest.signed_json.MAX_KEYS - 2)}}
    signed = attest.sign_report(smaller, tmp_path, **KW)
    assert attest.verify_report(json.dumps(signed).encode()).checks[0].ok


def test_the_signer_refuses_a_report_whose_written_file_is_over_the_reader_limit(tmp_path):
    keys.init(tmp_path)
    # Many short strings: small as one canonical line, large once written with one line per value.
    body = {f"list{n}": ["x"] * 4096 for n in range(200)}
    assert len(signed_json.encode(body)) < attest.MAX_REPORT_BYTES < len(attest._written_text(body))
    with pytest.raises(attest.NotSignable):
        attest.sign_report(body, tmp_path, **KW)


def test_what_the_signer_returns_is_always_read_by_verify(tmp_path):
    keys.init(tmp_path)
    for body in (BODY, {"date": "2026-12-15"}, {"date": "2026-12-15", "a": "é€😀"}, {"date": "2026-12-15", "nested": {"deep": [1, 2, {"x": None}]}}):
        signed = attest.sign_report(copy.deepcopy(body), tmp_path, **KW)
        for raw in (signed_json.encode(signed), attest._written_text(signed)):
            assert attest.verify_report(raw).checks[0].ok


def test_the_signer_refuses_a_stored_public_half_that_is_not_the_keys_own(tmp_path):
    keys.init(tmp_path)
    fp = keys.load(tmp_path).fingerprint
    public = keys.public_path(tmp_path, fp)
    other = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    public.write_bytes(other)
    with pytest.raises(attest.KeyUnusable):
        attest.sign_report(copy.deepcopy(BODY), tmp_path, **KW)
    public.write_bytes(b"")
    with pytest.raises(attest.KeyUnusable):
        attest.sign_report(copy.deepcopy(BODY), tmp_path, **KW)
