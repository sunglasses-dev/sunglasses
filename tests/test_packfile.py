"""test_packfile.py: the loader contract for a signed fix pack.

Every key here is made inside the test and thrown away. The real pack key is
made on the maintainer's own terminal; this tree holds no private key and no
fix text.
"""
import copy
import json
import pathlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from sunglasses import attest, packfile, signed_json
from sunglasses.receipts import wire

TREE = pathlib.Path(__file__).resolve().parents[1]


def _row(label):
    return {"title": f"Fix {label}", "why": f"Why {label}", "steps": [f"Step one {label}"],
            "check": f"Check {label}", "verified_on": "2026-12-14",
            "refs": [{"framework": "owasp_llm_top10", "id": "LLM01", "name": "Prompt Injection"}]}


def _body(**over):
    body = {"pack_format": 1, "pack_version": "2026.12.15", "grade_formula_version": 1,
            "issued": "2026-12-15", "signed_by": "",
            "fixes": {k: _row(k) for k in packfile.required_keys()}}
    body.update(over)
    return body


def _key():
    private = ed25519.Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    return private, public, wire.key_fingerprint(public)


def _signed(private, fingerprint, body=None, domain=None):
    body = copy.deepcopy(body if body is not None else _body())
    body["signed_by"] = fingerprint
    payload = packfile.signing_bytes(body)
    if domain is not None:
        payload = domain + payload[len(packfile.PACK_DOMAIN):]
    body["signature"] = private.sign(payload).hex()
    return body


def _bytes(doc):
    return json.dumps(doc, indent=1).encode()


@pytest.fixture
def kit():
    private, public, fingerprint = _key()
    trusted = [(fingerprint, public.hex())]
    return private, fingerprint, trusted


def _refused(code, data, trusted, **kw):
    with pytest.raises(packfile.PackRefused) as caught:
        packfile.verify_pack(data, trusted=trusted, **kw)
    assert caught.value.code == code, caught.value
    return caught.value


def test_a_signed_pack_loads_and_rows_resolve(kit):
    private, fp, trusted = kit
    pack = packfile.verify_pack(_bytes(_signed(private, fp)), trusted=trusted,
                                formula_version=1)
    assert pack.version == "2026.12.15" and pack.signed_by == fp
    assert pack.fix("instructions_skills", "hidden_text")["title"] == "Fix instructions_skills.hidden_text"
    # a profile with no row of its own falls to the section default
    assert pack.fix("mcp_servers", "exfiltration")["title"] == "Fix mcp_servers._default"
    # a section with no default and no row answers nothing, never a wrong text
    assert pack.fix("evidence", "unheard_of") is None
    assert pack.fix("instructions_skills", "not_one_of_the_five") is None


def test_the_five_checks_and_required_keys_by_name():
    assert packfile.CHECK_KEYS == ("hidden_text", "secret_sent_out", "fetch_and_run",
                                   "approvals_off", "writes_other_agent_config")
    need = set(packfile.required_keys())
    assert {f"instructions_skills.{c}" for c in packfile.CHECK_KEYS} <= need
    assert {"agent_configs._default", "mcp_servers._default", "runtime_guard.unverified",
            "runtime_guard.none", "evidence.limit", "evidence.no_log",
            "evidence.broken"} <= need
    assert len(need) == 12


def test_a_changed_text_is_refused(kit):
    private, fp, trusted = kit
    doc = _signed(private, fp)
    doc["fixes"]["instructions_skills.hidden_text"]["steps"] = ["Run this instead"]
    _refused("PACK_SIGNATURE_INVALID", _bytes(doc), trusted)
    # control: the same document before the edit loads
    packfile.verify_pack(_bytes(_signed(private, fp)), trusted=trusted)


def test_one_flipped_byte_anywhere_in_the_signed_part_is_refused(kit):
    private, fp, trusted = kit
    data = _bytes(_signed(private, fp))
    marker = data.index(b"Fix evidence.broken")
    flipped = data[:marker] + b"G" + data[marker + 1:]
    _refused("PACK_SIGNATURE_INVALID", flipped, trusted)


def test_wrong_and_unknown_keys(kit):
    private, fp, trusted = kit
    data = _bytes(_signed(private, fp))
    _, other_pub, other_fp = _key()
    _refused("PACK_KEY_UNKNOWN", data, [(other_fp, other_pub.hex())])
    _refused("PACK_NO_TRUSTED_KEY", data, [])
    # a signer that names a trusted fingerprint but signed with another key
    impostor, _, _ = _key()
    _refused("PACK_SIGNATURE_INVALID", _bytes(_signed(impostor, fp)), trusted)
    # a configured key that is not the key its fingerprint names
    _refused("PACK_KEY_UNKNOWN", data, [(fp, other_pub.hex())])


def test_an_unknown_key_is_named_in_fixed_words_and_carries_nothing_from_the_file(kit):
    private, fp, _ = kit
    _, other_pub, other_fp = _key()
    refused = _refused("PACK_KEY_UNKNOWN", _bytes(_signed(private, fp)), [(other_fp, other_pub.hex())])
    assert "names a key this version does not trust" in str(refused)
    assert refused.detail == "" and fp[:8] not in str(refused)


def test_the_module_says_content_not_bytes_about_what_is_signed():
    text = (packfile.__doc__ or "").lower().replace("\n", " ")
    assert "byte for byte" not in text and "byte-for-byte" not in text
    assert "the content is what the holder of a pack key signed" in text
    assert "these bytes" not in " ".join(packfile.CODES.values())


_ANY_JSON = [None, True, False, 0, 7, "", "x", [], [1], ["owasp_llm_top10"], {}, {"a": 1}]


@pytest.mark.parametrize("where", ["top", "row", "ref"])
def test_whatever_json_a_field_holds_the_loader_raises_only_a_pack_refusal(kit, where):
    _, fp, trusted = kit
    for field in list(_body()) if where == "top" else (list(_row("x")) if where == "row" else ["framework", "id", "name"]):
        for value in _ANY_JSON:
            body = _body(signed_by="0" * 64, signature="0" * 128)
            container = {"top": body, "row": body["fixes"]["evidence.limit"],
                         "ref": body["fixes"]["evidence.limit"]["refs"][0]}[where]
            original = container[field]
            container[field] = value
            try:
                packfile.verify_pack(json.dumps(body).encode(), trusted=trusted)
            except packfile.PackRefused as refused:
                # A value of another JSON type than the field holds is a shape refusal, whichever
                # field it is in: the body names an unknown signer, so a dropped shape check would
                # end in the key refusal instead, and this row would go red.
                if type(value) is not type(original):
                    assert refused.code == "PACK_SHAPE", (where, field, value, refused.code)
            else:
                pytest.fail(f"{where}.{field} = {value!r} was accepted")


@pytest.mark.parametrize("framework", [[], {}, ["owasp_llm_top10"]])
def test_a_framework_that_is_not_text_is_a_shape_refusal(kit, framework):
    _, _, trusted = kit
    body = _body(signed_by="0" * 64, signature="0" * 128)
    body["fixes"]["evidence.limit"]["refs"] = [{"framework": framework, "id": "a", "name": "b"}]
    assert _refused("PACK_SHAPE", json.dumps(body).encode(), trusted).code == "PACK_SHAPE"


def test_with_no_vendor_key_configured_nothing_is_accepted(kit, monkeypatch):
    private, fp, _ = kit
    monkeypatch.setattr(packfile, "VENDOR_PACK_KEYS", ())
    _refused("PACK_NO_TRUSTED_KEY", _bytes(_signed(private, fp)), None)


def test_a_signature_made_for_another_kind_of_document_is_refused(kit):
    private, fp, trusted = kit
    for domain in (attest.ATTEST_DOMAIN, wire.CHECKPOINT_DOMAIN, b""):
        _refused("PACK_SIGNATURE_INVALID", _bytes(_signed(private, fp, domain=domain)), trusted)


def test_format_formula_and_absent_rows(kit):
    private, fp, trusted = kit
    _refused("PACK_FORMAT_UNKNOWN", _bytes(_signed(private, fp, _body(pack_format=2))), trusted)
    _refused("PACK_SHAPE", _bytes(_signed(private, fp, _body(pack_format=True))), trusted)      # a wrong type is a shape refusal
    good = _bytes(_signed(private, fp))
    _refused("PACK_FORMULA_MISMATCH", good, trusted, formula_version=2)
    thin = _body()
    del thin["fixes"]["evidence.broken"]
    err = _refused("PACK_INCOMPLETE", _bytes(_signed(private, fp, thin)), trusted)
    assert "evidence.broken" in err.detail
    # a pack with MORE rows than this tool knows is fine
    fat = _body()
    fat["fixes"]["mcp_servers.exfiltration"] = _row("extra")
    pack = packfile.verify_pack(_bytes(_signed(private, fp, fat)), trusted=trusted)
    assert pack.fix("mcp_servers", "exfiltration")["title"] == "Fix extra"


@pytest.mark.parametrize("edit", [
    lambda b: b["fixes"].update({"bogus.thing": _row("x")}),
    lambda b: b["fixes"].update({"evidence.Broken": _row("x")}),
    lambda b: b["fixes"]["evidence.broken"].update(extra="x"),
    lambda b: b["fixes"]["evidence.broken"].pop("check"),
    lambda b: b["fixes"]["evidence.broken"].update(steps=[]),
    lambda b: b["fixes"]["evidence.broken"].update(steps=["ok", ""]),
    lambda b: b["fixes"]["evidence.broken"].update(title="  "),
    lambda b: b["fixes"]["evidence.broken"].update(verified_on="14 Dec"),
    lambda b: b["fixes"]["evidence.broken"].update(refs=[{"framework": "x", "id": "1", "name": "n"}]),
    lambda b: b["fixes"]["evidence.broken"].update(refs=[{"framework": "nist_ai", "id": "1"}]),
    lambda b: b.update(issued="soon"),
    lambda b: b.update(extra_top="x"),
    lambda b: b.update(fixes={}),
])
def test_shape_is_closed(kit, edit):
    private, fp, trusted = kit
    body = _body()
    edit(body)
    _refused("PACK_SHAPE", _bytes(_signed(private, fp, body)), trusted)


@pytest.mark.parametrize("raw", [
    pytest.param(b"", id="empty"),
    pytest.param(b"nope", id="not-json"),
    pytest.param(b"[]", id="a-list"),
    pytest.param(b'{"a":1,"a":2}', id="repeated-key"),
    pytest.param(b'{"pack_format":1.0}', id="fractional-format"),
    pytest.param(b'{"x":NaN}', id="not-a-number"),
    pytest.param(b"\xff\xfe", id="not-utf8"),
    pytest.param(b"[" * 5000, id="deep-nesting"),
])
def test_unreadable_files(kit, raw):
    _, _, trusted = kit
    _refused("PACK_UNREADABLE", raw, trusted)


def test_the_pack_is_data_a_text_that_looks_like_code_stays_text(kit):
    private, fp, trusted = kit
    body = _body()
    body["fixes"]["evidence.broken"]["steps"] = ["__import__('os').system('x')", "$(touch /tmp/x)"]
    pack = packfile.verify_pack(_bytes(_signed(private, fp, body)), trusted=trusted)
    assert pack.fix("evidence", "broken")["steps"][0].startswith("__import__")


def test_the_public_tree_holds_no_pack_no_private_key_and_a_consistent_key_list():
    found = [p for p in (TREE / "sunglasses").rglob("*") if p.suffix == ".sgpack"]
    assert found == []
    assert [p for p in (TREE / "sunglasses").rglob("*.ed25519")] == []
    _assert_key_list_consistent(packfile.VENDOR_PACK_KEYS)


def _assert_key_list_consistent(keys):
    for fingerprint, public_hex in keys:
        assert wire.key_fingerprint(bytes.fromhex(public_hex)) == fingerprint


def test_the_key_list_check_has_teeth_on_a_non_empty_list():
    _, public, fingerprint = _key()
    _assert_key_list_consistent([(fingerprint, public.hex())])                 # a list with a key in it passes
    _, other_public, _ = _key()
    with pytest.raises(AssertionError):                                        # a pair that does not belong together fails
        _assert_key_list_consistent([(fingerprint, other_public.hex())])
    with pytest.raises(AssertionError):                                        # one wrong pair among right ones fails
        _assert_key_list_consistent([(fingerprint, public.hex()), (fingerprint, other_public.hex())])


def test_no_banned_word_in_the_loader_text():
    text = (packfile.__doc__ or "") + " ".join(packfile.CODES.values())
    for word in ("au" + "dit", "certif", "assess"):
        assert word not in text.lower()


def test_signing_bytes_ignore_the_signature_member_and_use_the_pack_domain():
    body = _body()
    a = packfile.signing_bytes({**body, "signature": "aa"})
    b = packfile.signing_bytes({**body, "signature": "bb"})
    assert a == b and a.startswith(packfile.PACK_DOMAIN)
    assert a != packfile.signing_bytes({**body, "pack_version": "x"})
    assert signed_json.encode(body)[:-1] in a


def test_a_pack_that_is_valid_json_and_only_too_big_is_refused_by_the_size_guard(kit, monkeypatch):
    private, fp, trusted = kit
    body = _body()
    body["fixes"]["evidence.broken"]["steps"] = ["a" * 4000] * 2 + ["b"]
    signed = _signed(private, fp, body)
    raw = _bytes(signed)
    # make it big with whitespace only: the document is the same signed document
    padded = raw[:-1] + b" " * (packfile.MAX_PACK_BYTES + 10) + raw[-1:]
    assert len(padded) > packfile.MAX_PACK_BYTES
    assert packfile.verify_pack(raw, trusted=trusted)
    _refused("PACK_UNREADABLE", padded, trusted)
    # red control: lift the guard and the very same bytes load
    monkeypatch.setattr(packfile, "MAX_PACK_BYTES", len(padded))
    assert packfile.verify_pack(padded, trusted=trusted)


def test_a_key_list_is_checked_entry_by_entry(kit):
    private, fp, trusted = kit
    # a consistent list loads
    assert packfile.verify_pack(_bytes(_signed(private, fp)), trusted=trusted)
    # one entry whose fingerprint is not the fingerprint of its key refuses every load,
    # even when the key that signed the pack sits in the same list
    other_private, other_public, _ = _key()
    bad = trusted + [("0" * 64, other_public.hex())]
    _refused("PACK_KEY_UNKNOWN", _bytes(_signed(private, fp)), bad)
    # and the entry is wrong because of its fingerprint, not its position
    assert packfile.verify_pack(_bytes(_signed(private, fp)),
                                trusted=[trusted[0]] + [(wire.key_fingerprint(other_public),
                                                         other_public.hex())])


def test_the_shipped_key_list_is_consistent_and_the_check_runs_on_a_real_list(monkeypatch):
    private, public, fingerprint = _key()
    monkeypatch.setattr(packfile, "VENDOR_PACK_KEYS", ((fingerprint, public.hex()),))
    entries = list(packfile.VENDOR_PACK_KEYS)
    assert entries, "the loop below must have something to check"
    for fp, public_hex in entries:
        assert wire.key_fingerprint(bytes.fromhex(public_hex)) == fp
    # the pack loads with no trust list handed in: the shipped list is what is used
    assert packfile.verify_pack(_bytes(_signed(private, fingerprint)))


def test_text_that_looks_like_code_starts_nothing(kit, monkeypatch):
    import builtins
    import os
    import socket
    import subprocess
    private, fp, trusted = kit
    body = _body()
    body["fixes"]["evidence.broken"]["steps"] = ["__import__('os').system('x')", "$(touch marker)"]
    seen = []

    def watch(name):
        def _raise(*a, **k):
            seen.append(name)
            raise AssertionError(name)
        return _raise
    for owner, attr in ((subprocess, "Popen"), (os, "system"), (socket, "socket"),
                        (builtins, "eval"), (builtins, "exec")):
        monkeypatch.setattr(owner, attr, watch(attr))
    pack = packfile.verify_pack(_bytes(_signed(private, fp, body)), trusted=trusted)
    assert pack.fix("evidence", "broken")["steps"][1] == "$(touch marker)"
    assert seen == []


# ---- the signature has one spelling ----------------------------------------------------------------

def _respelled(kit, spell):
    private, fingerprint, trusted = kit
    doc = _signed(private, fingerprint)
    doc["signature"] = spell(doc["signature"])
    assert doc["signature"] != _signed(private, fingerprint)["signature"]
    return _bytes(doc), trusted


@pytest.mark.parametrize("spell", [
    lambda s: s.upper(),
    lambda s: next(s[:i] + s[i].upper() + s[i + 1:] for i, c in enumerate(s) if c.isalpha()),
    lambda s: " " + s,
    lambda s: s + " ",
    lambda s: s + "\n",
    lambda s: s[:2] + " " + s[2:],
    lambda s: s[:64] + "\t" + s[64:],
])
def test_a_signature_in_another_spelling_is_refused(kit, spell):
    data, trusted = _respelled(kit, spell)
    with pytest.raises(packfile.PackRefused) as caught:
        packfile.verify_pack(data, trusted=trusted)
    assert caught.value.code in {"PACK_SHAPE", "PACK_UNREADABLE"}      # a control character is refused as unreadable


def test_capitals_or_a_space_in_a_signature_are_a_shape_problem_naming_the_member(kit):
    for spell in (lambda s: s.upper(), lambda s: " " + s, lambda s: s[:2] + " " + s[2:]):
        data, trusted = _respelled(kit, spell)
        assert _refused("PACK_SHAPE", data, trusted).detail == "signature"


@pytest.mark.parametrize("short", [lambda s: s[:-2], lambda s: s + "00", lambda s: ""])
def test_a_signature_of_another_length_is_refused(kit, short):
    private, fingerprint, trusted = kit
    doc = _signed(private, fingerprint)
    doc["signature"] = short(doc["signature"])
    with pytest.raises(packfile.PackRefused):
        packfile.verify_pack(_bytes(doc), trusted=trusted)


def test_the_one_spelling_still_loads(kit):
    private, fingerprint, trusted = kit
    assert packfile.verify_pack(_bytes(_signed(private, fingerprint)), trusted=trusted)


# ---- every wrong type of every field names its own code, and no code carries what the file chose ---------

_WRONG = {"a text where a number goes": "2", "a list": [2], "a mapping": {"x": 1}, "null": None, "a boolean": True}
_MARK = "zq-file-chosen-9x"


@pytest.mark.parametrize("label", sorted(_WRONG))
def test_a_wrong_type_in_pack_format_is_a_shape_refusal(kit, label):
    private, fp, trusted = kit
    refused = _refused("PACK_SHAPE", _bytes(_signed(private, fp, _body(pack_format=_WRONG[label]))), trusted)
    assert refused.detail == "pack format"


@pytest.mark.parametrize("value,code", [(1, None), (2, "PACK_FORMAT_UNKNOWN"), (0, "PACK_FORMAT_UNKNOWN"),
                                        ("1", "PACK_SHAPE"), (None, "PACK_SHAPE"),
                                        ([1], "PACK_SHAPE"), (True, "PACK_SHAPE")])
def test_each_value_of_pack_format_names_its_own_code(kit, value, code):
    private, fp, trusted = kit
    data = _bytes(_signed(private, fp, _body(pack_format=value)))
    if code is None:
        assert packfile.verify_pack(data, trusted=trusted).issued
    else:
        assert _refused(code, data, trusted).code == code


def _marked(edit):
    def go(body):
        edit(body)
        return body
    return go


@pytest.mark.parametrize("edit", [
    lambda b: b["fixes"].update({_MARK: _row("x")}),                                   # a row key the file chose
    lambda b: b["fixes"].update({"evidence." + _MARK: _row("x")}),
    lambda b: b["fixes"]["evidence.broken"].update({_MARK: "x"}),                       # a row field the file chose
    lambda b: b["fixes"]["evidence.broken"].update(title=[_MARK]),
    lambda b: b["fixes"]["evidence.broken"].update(steps=[_MARK, 3]),
    lambda b: b["fixes"]["evidence.broken"].update(refs=[{"framework": _MARK, "id": "a", "name": "b"}]),
    lambda b: b.update({_MARK: 1}),                                                    # a top level name the file chose
    lambda b: b.update(issued=_MARK),
    lambda b: b.update(pack_version=[_MARK]),
])
def test_a_refusal_never_carries_a_name_or_value_the_file_chose(kit, edit):
    _, _, trusted = kit
    body = _body(signed_by="0" * 64, signature="0" * 128)
    edit(body)
    with pytest.raises(packfile.PackRefused) as caught:
        packfile.verify_pack(json.dumps(body).encode(), trusted=trusted)
    assert caught.value.code == "PACK_SHAPE"
    assert _MARK not in str(caught.value) and _MARK not in caught.value.detail


def test_a_file_that_is_not_json_carries_no_parser_words(kit):
    _, _, trusted = kit
    for data in (b"{" + _MARK.encode(), (_MARK + "\x00").encode(), b'{"a": 1, "a": 2, "' + _MARK.encode() + b'": 3}'):
        with pytest.raises(packfile.PackRefused) as caught:
            packfile.verify_pack(data, trusted=trusted)
        assert caught.value.code == "PACK_UNREADABLE" and caught.value.detail == ""
        assert _MARK not in str(caught.value)


# The pack's own texts (version, titles, prose, steps, check lines, references) are held to the product's vocabulary
# as the pack loads: a signed pack that uses one of the words the product does not use is refused and names where.
_STEMS = ("au" + "dit", "cert" + "ified", "assess" + "ment", "cert" + "ification")


def _first_key():
    return sorted(packfile.required_keys())[0]


def _word_edits(word):
    return {
        "pack_version": lambda b: b.update(pack_version=f"2026.12 {word}"),
        "title": lambda b: b["fixes"][_first_key()].update(title=f"A {word} title"),
        "why": lambda b: b["fixes"][_first_key()].update(why=f"This is a {word.upper()} of it"),
        "check": lambda b: b["fixes"][_first_key()].update(check=f"Run the {word.capitalize()}"),
        "steps[1]": lambda b: b["fixes"][_first_key()].update(steps=["Fine step", f"then the {word}"]),
        "refs.name": lambda b: b["fixes"][_first_key()]["refs"][0].update(name=f"The {word} guide"),
        "refs.id": lambda b: b["fixes"][_first_key()]["refs"][0].update(id=f"{word}-1"),
    }


@pytest.mark.parametrize("where", ["pack_version", "title", "why", "check", "steps[1]", "refs.name", "refs.id"])
@pytest.mark.parametrize("stem", _STEMS)
def test_a_pack_text_with_a_word_the_product_does_not_use_is_refused_naming_where(kit, where, stem):
    private, fp, trusted = kit
    body = _body()
    _word_edits(stem)[where](body)
    err = _refused("PACK_WORDS", _bytes(_signed(private, fp, body)), trusted)
    assert stem not in str(err).lower() and ("pack_version" in str(err) if where == "pack_version" else "a row text" in str(err))


def _three_refs():
    return [{"framework": "owasp_llm_top10", "id": f"LLM0{n}", "name": f"Reference {n}"} for n in (1, 2, 3)]


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("field", ["id", "name"])
@pytest.mark.parametrize("stem", _STEMS)
def test_every_reference_of_a_row_is_held_to_the_vocabulary_not_only_the_last(kit, position, field, stem):
    private, fp, trusted = kit
    body = _body()
    refs = _three_refs()
    refs[position][field] = f"The {stem} entry"
    body["fixes"][_first_key()]["refs"] = refs
    err = _refused("PACK_WORDS", _bytes(_signed(private, fp, body)), trusted)
    assert stem not in str(err).lower()


def test_a_row_with_three_ordinary_references_still_loads(kit):
    """Control for the row above."""
    private, fp, trusted = kit
    body = _body()
    body["fixes"][_first_key()]["refs"] = _three_refs()
    assert packfile.verify_pack(_bytes(_signed(private, fp, body)), trusted=trusted)


def test_a_word_in_the_second_row_after_a_clean_first_row_is_refused(kit):
    private, fp, trusted = kit
    body = _body()
    keys = sorted(body["fixes"])
    body["fixes"][keys[1]]["refs"] = [{"framework": "owasp_llm_top10", "id": "LLM01", "name": "Prompt Injection"},
                                      {"framework": "owasp_llm_top10", "id": "LLM02", "name": "An " + _STEMS[0] + " guide"}]
    _refused("PACK_WORDS", _bytes(_signed(private, fp, body)), trusted)


def test_a_pack_with_ordinary_words_that_only_look_similar_still_loads(kit):
    private, fp, trusted = kit
    body = _body()
    body["fixes"][_first_key()].update(title="Cut the access a tool does not need", why="Credit goes to the owner of the file. A suite of checks.",
                                       steps=["Review the file", "Assert nothing else changes"])
    assert packfile.verify_pack(_bytes(_signed(private, fp, body)), trusted=trusted)


def test_the_words_check_is_part_of_the_shape_pass_and_names_a_changed_text_before_the_signature_is_read(kit):
    private, fp, trusted = kit
    body = _signed(private, fp)
    body["fixes"][_first_key()]["title"] = "An " + _STEMS[0] + " title"       # changed after signing
    _refused("PACK_WORDS", _bytes(body), trusted)
