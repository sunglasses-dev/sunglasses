"""The paid-report licence: signed file, checked offline, anything else = free.

Keys are made inside each test run. No private key is stored anywhere.
"""
import ast
import datetime
import json
import os
import pathlib
import socket
import sys

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519      # noqa: E402

from sunglasses import licence                                      # noqa: E402
from sunglasses.receipts import wire                                # noqa: E402

TODAY = "2026-12-20"
_RUNNING_FORMULA = licence.running_formula


@pytest.fixture(autouse=True)
def _formula_is_one(monkeypatch):
    """These rows hold the loader to a fixed formula number, so they read the same with or without the grade module beside them."""
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
BANNED = ("audit", "certified", "assessment")


def _raw(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)


@pytest.fixture
def vendor():
    return ed25519.Ed25519PrivateKey.generate()


def _body(vendor, **over):
    body = {"v": 1, "licence_id": "L-0001", "org": "Example Org", "plan": "report-card-annual",
            "issued": "2026-12-17", "expires": "2027-12-17",
            "key_id": wire.key_fingerprint(_raw(vendor))}
    body.update(over)
    return body


def _signed(vendor, **over):
    body = _body(vendor, **over)
    body["signature"] = vendor.sign(licence.signing_bytes(body)).hex()
    return body


def _drop(home, record, name="licence.json"):
    folder = pathlib.Path(home) / "paid"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(json.dumps(record, indent=2) if isinstance(record, dict) else record)
    return path


def _check(home, vendor, today=TODAY, trusted=None):
    keys = [_raw(vendor)] if trusted is None else trusted
    return licence.check_licence(home, today=today, trusted_keys=keys)


def test_valid_licence_is_ok_even_when_pretty_printed(tmp_path, vendor):
    _drop(tmp_path, _signed(vendor))
    result = _check(tmp_path, vendor)
    assert result.status == licence.OK and result.ok
    assert result.org == "Example Org" and result.expires == "2027-12-17"


def test_red_control_a_check_that_skips_the_signature_would_accept_these(tmp_path, vendor):
    # Proves the tamper rows below are testing the signature and nothing else:
    # the edited file is perfectly well formed and in date.
    record = _signed(vendor)
    record["org"] = "Someone Else"
    _drop(tmp_path, record)
    assert licence._shape_ok(record) is True
    assert _check(tmp_path, vendor).status == licence.TAMPERED


@pytest.mark.parametrize("field,value", [
    ("org", "Other Org"), ("plan", "other-plan"), ("expires", "2099-01-01"),
    ("issued", "2020-01-01"), ("licence_id", "L-9999")])
def test_any_edited_field_is_tampered(tmp_path, vendor, field, value):
    record = _signed(vendor)
    record[field] = value
    _drop(tmp_path, record)
    assert _check(tmp_path, vendor).status == licence.TAMPERED


def test_flipped_signature_byte_is_tampered(tmp_path, vendor):
    record = _signed(vendor)
    sig = record["signature"]
    record["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
    _drop(tmp_path, record)
    assert _check(tmp_path, vendor).status == licence.TAMPERED


def test_signature_hex_not_hex_is_malformed_or_tampered_never_ok(tmp_path, vendor):
    record = _signed(vendor)
    record["signature"] = "zz" * 64
    _drop(tmp_path, record)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def _upper_first_ten(t):
    """The first ten characters in upper case. A random signature starts with ten digits about once in a hundred, and upper case then changes nothing, so
    the first character is made a letter first: the result is never a lower-case signature."""
    return ("a" + t[1:10]).upper() + t[10:]


def test_the_upper_first_ten_spelling_changes_a_signature_that_starts_with_ten_digits():
    digits_first = "0123456789" + "ab" * 59
    assert len(digits_first) == 128 and digits_first[:10].upper() == digits_first[:10]          # the old spelling would have changed nothing
    assert _upper_first_ten(digits_first) != digits_first and _upper_first_ten(digits_first)[:10] != _upper_first_ten(digits_first)[:10].lower()


@pytest.mark.parametrize("spell", [str.upper, lambda t: t + "\n", lambda t: " " + t[1:], lambda t: t[:-1] + "\u00e9",
                                   _upper_first_ten, lambda t: t[:-2] + "\uff10\uff11"])
def test_a_signature_that_is_not_exactly_128_lower_case_hex_is_malformed(tmp_path, vendor, spell):
    record = _signed(vendor)
    record["signature"] = spell(record["signature"])
    _drop(tmp_path, record)
    result = _check(tmp_path, vendor)
    assert result.status == licence.MALFORMED, record["signature"]


@pytest.mark.parametrize("spell", [str.upper, lambda t: t[:-1] + "g", lambda t: t[:-1] + "\uff10"])
def test_a_key_id_that_is_not_exactly_64_lower_case_hex_is_malformed(tmp_path, vendor, spell):
    record = _body(vendor)
    record["key_id"] = spell(record["key_id"])
    record["signature"] = vendor.sign(licence.signing_bytes(record)).hex()
    _drop(tmp_path, record)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


@pytest.mark.parametrize("day", ["2026-W50-1", "20261217", "2026-12-17 ", "2026-12-1", "２０２６-12-17", "٢٠٢٦-١٢-١٧"])
def test_a_date_other_than_year_month_day_digits_is_malformed_on_every_python(tmp_path, vendor, day):
    # `fromisoformat` reads some of these on 3.11 and later and none of them before: one file must read the same everywhere.
    assert licence._date(day) is None
    record = _signed(vendor, issued=day)
    _drop(tmp_path, record)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_a_plain_year_month_day_is_read(tmp_path, vendor):
    assert licence._date("2026-12-17") == datetime.date(2026, 12, 17)
    assert licence._date("2026-12-17\n") is None and licence._date("2026-12-17\t") is None
    assert licence._date("2026-02-30") is None


def test_wrong_key_valid_signature_is_unknown_key(tmp_path, vendor):
    other = ed25519.Ed25519PrivateKey.generate()
    _drop(tmp_path, _signed(other))
    assert _check(tmp_path, vendor).status == licence.UNKNOWN_KEY


def test_key_id_claiming_a_trusted_key_but_signed_by_another_is_tampered(tmp_path, vendor):
    other = ed25519.Ed25519PrivateKey.generate()
    body = _body(vendor)
    body["signature"] = other.sign(licence.signing_bytes(body)).hex()
    _drop(tmp_path, body)
    assert _check(tmp_path, vendor).status == licence.TAMPERED


def test_no_trusted_key_fails_closed(tmp_path, vendor):
    _drop(tmp_path, _signed(vendor))
    assert licence.VENDOR_LICENCE_KEYS == ()
    assert licence.check_licence(tmp_path, today=TODAY).status == licence.UNKNOWN_KEY


def test_domain_separation_a_receipt_style_signature_is_refused(tmp_path, vendor):
    body = _body(vendor)
    body["signature"] = vendor.sign(wire.encode(body)).hex()      # no licence domain
    _drop(tmp_path, body)
    assert _check(tmp_path, vendor).status == licence.TAMPERED


@pytest.mark.parametrize("today,expected", [
    ("2027-12-16", licence.OK), ("2027-12-17", licence.OK),
    ("2027-12-18", licence.EXPIRED), ("2030-01-01", licence.EXPIRED),
    ("2026-12-17", licence.OK), ("2026-12-16", licence.NOT_YET), ("2026-12-15", licence.NOT_YET)])
def test_expiry_and_start_boundaries(tmp_path, vendor, today, expected):
    _drop(tmp_path, _signed(vendor))
    assert _check(tmp_path, vendor, today=today).status == expected


def test_a_licence_issued_tomorrow_is_not_valid_today(tmp_path, vendor):
    _drop(tmp_path, _signed(vendor, issued="2026-12-21", expires="2027-12-21"))
    assert _check(tmp_path, vendor, today="2026-12-20").status == licence.NOT_YET
    assert _check(tmp_path, vendor, today="2026-12-21").status == licence.OK


def test_the_earliest_representable_start_date_does_not_raise(tmp_path, vendor):
    _drop(tmp_path, _signed(vendor, issued="0001-01-01", expires="0001-06-01"))
    assert _check(tmp_path, vendor, today="0001-01-01").status == licence.OK
    assert _check(tmp_path, vendor, today="0001-06-02").status == licence.EXPIRED


def test_today_accepts_date_and_datetime(tmp_path, vendor):
    _drop(tmp_path, _signed(vendor))
    assert _check(tmp_path, vendor, today=datetime.date(2027, 12, 17)).ok
    assert not _check(tmp_path, vendor, today=datetime.datetime(2027, 12, 18, 1)).ok


def test_absent_licence(tmp_path, vendor):
    assert _check(tmp_path, vendor).status == licence.ABSENT


@pytest.mark.parametrize("text", [
    pytest.param("", id="empty"),
    pytest.param("not json", id="not-json"),
    pytest.param("[]", id="a-list"),
    pytest.param("null", id="null"),
    pytest.param("{}", id="empty-object"),
    pytest.param('{"v":1}', id="version-only"),
    pytest.param("\x00\xff", id="control-bytes"),
    pytest.param("{" * 5000, id="open-braces-only"),
])
def test_malformed_files(tmp_path, vendor, text):
    _drop(tmp_path, text)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_duplicate_key_is_malformed(tmp_path, vendor):
    record = _signed(vendor)
    text = json.dumps(record)[:-1] + ', "org": "Second"}'
    _drop(tmp_path, text)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_a_repeated_name_with_the_same_value_is_malformed(tmp_path, vendor):
    # Read with the last value winning, this file is a complete record with a good
    # signature, so only the repeated-name guard can refuse it.
    record = _signed(vendor)
    text = json.dumps(record)[:-1] + ', "org": "Example Org"}'
    assert json.loads(text) == record
    _drop(tmp_path, text)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_deep_nesting_that_is_valid_json_is_malformed(tmp_path, vendor):
    _drop(tmp_path, '{"a":' * 1200 + "1" + "}" * 1200)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_a_parser_that_runs_out_of_depth_is_malformed_not_a_crash(tmp_path, vendor, monkeypatch):
    def too_deep(data):
        raise RecursionError("maximum recursion depth exceeded")
    _drop(tmp_path, _signed(vendor))
    monkeypatch.setattr(licence, "_strict_loads", too_deep)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


@pytest.mark.parametrize("over", [
    {"v": 2}, {"v": True}, {"issued": "2026-13-01"}, {"issued": "26-12-17"},
    {"expires": "2026-01-01"}, {"org": ""}, {"org": "x" * 121},
    {"plan": 5}, {"key_id": "abc"}])
def test_bad_shape_is_malformed(tmp_path, vendor, over):
    _drop(tmp_path, _signed(vendor, **over))
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_extra_and_absent_members_are_malformed(tmp_path, vendor):
    record = _signed(vendor)
    record["extra"] = "x"
    _drop(tmp_path, record)
    assert _check(tmp_path, vendor).status == licence.MALFORMED
    record = _signed(vendor)
    del record["plan"]
    _drop(tmp_path, record)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


@pytest.fixture
def opened(monkeypatch):
    """The names handed to os.open while a test runs."""
    names = []
    real = os.open

    def recording(path, *args, **kwargs):
        names.append(os.fspath(path))
        return real(path, *args, **kwargs)
    monkeypatch.setattr(os, "open", recording)
    return names


def test_oversize_file_is_malformed_and_never_opened(tmp_path, vendor, opened):
    # Valid JSON and a good signature once the padding is read: only the size guard refuses it.
    text = json.dumps(_signed(vendor)).replace('"v": 1', '"v": 1' + " " * (licence.MAX_LICENCE_BYTES + 1), 1)
    path = _drop(tmp_path, text)
    assert len(path.read_bytes()) > licence.MAX_LICENCE_BYTES and json.loads(text)["v"] == 1
    assert _check(tmp_path, vendor).status == licence.MALFORMED
    assert str(path) not in opened


def test_symlink_to_a_complete_licence_is_malformed_and_never_opened(tmp_path, vendor, opened):
    real = tmp_path / "elsewhere.json"
    real.write_text(json.dumps(_signed(vendor)))
    folder = tmp_path / "paid"
    folder.mkdir()
    link = folder / "licence.json"
    link.symlink_to(real)
    assert licence.check_licence(path=real, today=TODAY, trusted_keys=[_raw(vendor)]).status == licence.OK
    del opened[:]
    assert _check(tmp_path, vendor).status == licence.MALFORMED
    assert str(link) not in opened


def test_a_folder_is_malformed(tmp_path, vendor):
    folder = tmp_path / "paid"
    (folder / "licence.json").mkdir(parents=True)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_a_file_swapped_after_the_look_is_not_the_file_read(tmp_path, vendor, monkeypatch):
    # The name is a plain file when it is looked at, and another plain file when it is opened.
    path = _drop(tmp_path, _signed(vendor, org="First Org"))
    replacement = tmp_path / "second.json"
    replacement.write_text(json.dumps(_signed(vendor, org="Second Org")))
    real = os.open
    swapped = []

    def swapping(target, *args, **kwargs):
        if os.fspath(target) == str(path) and not swapped:
            swapped.append(True)
            os.replace(replacement, path)
        return real(target, *args, **kwargs)
    monkeypatch.setattr(os, "open", swapping)
    result = _check(tmp_path, vendor)
    assert swapped == [True]
    assert result.status == licence.MALFORMED and result.org == ""


def test_every_line_is_plain_and_free_of_banned_words(tmp_path, vendor):
    lines = list(licence._LINES.values())
    assert len(lines) == 8
    for line in lines:
        assert "\n" not in line and line.endswith(".")
        assert not any(word in line.lower() for word in BANNED)
        assert "Traceback" not in line
    for state in (licence.PACK_ABSENT, licence.PACK_TOO_NEW, licence.PACK_NOT_CHECKED,
                  licence.PACK_OK):
        assert not any(w in licence._pack_line(state).lower() for w in BANNED)


def test_same_input_same_result(tmp_path, vendor):
    _drop(tmp_path, _signed(vendor))
    first = _check(tmp_path, vendor)
    assert first.status == licence.OK
    assert first == _check(tmp_path, vendor)


# ---------------------------------------------------------------- the pack loader

def _pack(issued="2026-12-15"):
    return {"pack_format": 1, "pack_version": "2026.12.15", "issued": issued}


def _verify_ok(raw, formula_version=None):
    return json.loads(raw)


def _setup(tmp_path, vendor, pack=True, **over):
    _drop(tmp_path, _signed(vendor, **over))
    if pack:
        _drop(tmp_path, json.dumps(_pack()), name="report-card-pack-2026.12.15.sgpack")


def _state(tmp_path, vendor, verify=_verify_ok, today=TODAY):
    return licence.paid_state(tmp_path, today=today, trusted_keys=[_raw(vendor)],
                              verify_pack=verify)


def test_licence_and_pack_unlock(tmp_path, vendor):
    _setup(tmp_path, vendor)
    state = _state(tmp_path, vendor)
    assert state.unlocked and state.pack["pack_version"] == "2026.12.15"


def test_absent_pack_with_good_licence_is_free_with_one_line(tmp_path, vendor):
    _setup(tmp_path, vendor, pack=False)
    state = _state(tmp_path, vendor)
    assert not state.unlocked and state.pack_status == licence.PACK_ABSENT
    assert "no pack file" in state.line


@pytest.mark.parametrize("make", ["expired", "absent", "tampered"])
def test_bad_licence_never_reads_the_pack(tmp_path, vendor, make, opened):
    calls = []
    _setup(tmp_path, vendor, pack=True)
    if make == "expired":
        today = "2030-01-01"
    else:
        today = TODAY
    if make == "absent":
        (tmp_path / "paid" / "licence.json").unlink()
    if make == "tampered":
        path = tmp_path / "paid" / "licence.json"
        path.write_text(path.read_text().replace("Example Org", "Other Org"))
    state = _state(tmp_path, vendor, verify=lambda raw, **kw: calls.append(raw), today=today)
    assert not state.unlocked and calls == []
    assert state.pack_status == licence.PACK_NOT_CHECKED
    assert not any(name.endswith(licence.PACK_SUFFIX) for name in opened)      # the pack file is not even opened
    assert any(name.endswith("licence.json") for name in opened) or make == "absent"


def test_pack_checker_refusal_is_free_and_names_only_the_class(tmp_path, vendor):
    class BadSignature(Exception):
        pass

    def refuse(raw, **kw):
        raise BadSignature("secret text that must not be printed")

    _setup(tmp_path, vendor)
    state = _state(tmp_path, vendor, verify=refuse)
    assert not state.unlocked and state.pack_status == licence.PACK_REFUSED
    assert "BadSignature" in state.line and "secret text" not in state.line


def test_a_refused_pack_is_explained_in_words_with_the_code_after_them(tmp_path, vendor):
    packfile = pytest.importorskip("sunglasses.packfile")

    def refuse(raw, **kw):
        raise packfile.PackRefused("PACK_SHAPE", "text from the file")

    _setup(tmp_path, vendor)
    state = _state(tmp_path, vendor, verify=refuse)
    assert state.pack_status == licence.PACK_REFUSED
    assert state.line == "The pack file was refused: the file is not a fix pack (PACK_SHAPE); showing the free summary."
    assert "text from the file" not in state.line


def test_every_code_the_pack_loader_can_give_has_plain_words():
    packfile = pytest.importorskip("sunglasses.packfile")
    assert set(packfile.CODES) <= set(licence._PACK_WHY)
    assert "FORMULA_UNKNOWN" in licence._PACK_WHY
    for code, words in licence._PACK_WHY.items():
        assert " " in words and code not in words and not any(word in words.lower() for word in BANNED)


def test_a_pack_refused_for_a_word_it_uses_has_plain_words():
    words = licence._PACK_WHY["PACK_WORDS"]
    assert " " in words and "PACK_WORDS" not in words and not any(word in words.lower() for word in BANNED)
    assert licence._refusal_words(type("PackRefused", (Exception,), {"code": "PACK_WORDS"})()) == f"{words} (PACK_WORDS)"


@pytest.mark.skipif(sys.platform == "win32", reason="a folder that is entered but not listed needs POSIX modes")
def test_a_paid_folder_that_cannot_be_listed_gives_the_free_summary_not_an_exception(tmp_path, vendor):
    if os.geteuid() == 0:
        pytest.skip("root can list any folder")
    _setup(tmp_path, vendor)
    folder = tmp_path / "paid"
    os.chmod(folder, 0o300)                                  # enter and write, not list
    try:
        assert _check(tmp_path, vendor).ok                    # control: the licence reads by name
        state = _state(tmp_path, vendor)
        assert not state.unlocked and state.pack_status == licence.PACK_REFUSED
        assert "cannot be listed" in state.line and "free summary" in state.line
    finally:
        os.chmod(folder, 0o700)


def test_pack_issued_after_licence_end_is_refused(tmp_path, vendor):
    _setup(tmp_path, vendor)
    state = _state(tmp_path, vendor, verify=lambda raw, **kw: _pack(issued="2028-01-01"))
    assert state.pack_status == licence.PACK_TOO_NEW and not state.unlocked


def test_pack_without_issue_date_is_refused(tmp_path, vendor):
    _setup(tmp_path, vendor)
    assert _state(tmp_path, vendor, verify=lambda raw, **kw: {}).pack_status == licence.PACK_REFUSED


def test_two_pack_files_is_refused(tmp_path, vendor):
    _setup(tmp_path, vendor)
    _drop(tmp_path, json.dumps(_pack()), name="old.sgpack")
    assert _state(tmp_path, vendor).pack_status == licence.PACK_REFUSED


def test_pack_symlink_to_a_complete_pack_is_refused_and_never_opened(tmp_path, vendor, opened):
    _setup(tmp_path, vendor, pack=False)
    real = tmp_path / "real.sgpack"
    real.write_text(json.dumps(_pack()))
    link = tmp_path / "paid" / "x.sgpack"
    link.symlink_to(real)
    assert _state(tmp_path, vendor).pack_status == licence.PACK_REFUSED
    assert str(link) not in opened
    link.unlink()
    link.write_text(json.dumps(_pack()))
    assert _state(tmp_path, vendor).pack_status == licence.PACK_OK         # the same bytes as a plain file


def test_oversize_pack_that_is_valid_json_is_refused_and_never_opened(tmp_path, vendor, opened):
    _setup(tmp_path, vendor, pack=False)
    big = tmp_path / "paid" / "x.sgpack"
    big.write_text(json.dumps({**_pack(), "pad": "0" * licence.MAX_PACK_BYTES}))
    assert big.stat().st_size > licence.MAX_PACK_BYTES
    assert _state(tmp_path, vendor).pack_status == licence.PACK_REFUSED
    assert str(big) not in opened


def test_loader_reads_only_the_drop_folder(tmp_path, vendor):
    # A pack file next to the licence folder (not in it) is never found.
    _setup(tmp_path, vendor, pack=False)
    (tmp_path / "report-card-pack-1.sgpack").write_text(json.dumps(_pack()))
    assert _state(tmp_path, vendor).pack_status == licence.PACK_ABSENT


def test_default_home_follows_the_sunglasses_home_variable(tmp_path, monkeypatch):
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path))
    assert licence.drop_dir() == tmp_path / "paid"


# ---------------------------------------------------------------- no network

def test_no_socket_is_opened_by_any_check(tmp_path, vendor, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network used")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    _setup(tmp_path, vendor)
    assert _state(tmp_path, vendor).unlocked
    assert _check(tmp_path / "nowhere", vendor).status == licence.ABSENT


def test_module_imports_no_network_or_process_library():
    tree = ast.parse(pathlib.Path(licence.__file__).read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.add(node.module.split(".")[0])
    banned = {"socket", "urllib", "http", "requests", "httpx", "ssl", "subprocess",
              "ftplib", "smtplib", "asyncio", "aiohttp", "webbrowser"}
    assert not (names & banned), names & banned
    source = pathlib.Path(licence.__file__).read_text().lower()
    assert "exec(" not in source and "eval(" not in source


def test_no_private_key_or_signing_function_ships_in_the_module():
    source = pathlib.Path(licence.__file__).read_text()
    assert ".sign(" not in source and "generate()" not in source
    assert "private" not in source.lower().replace("private key anywhere", "")


def test_control_character_in_a_field_is_malformed(tmp_path, vendor):
    record = _body(vendor, org="a\nb")
    record["signature"] = "0" * 128
    _drop(tmp_path, record)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_refusal_shows_the_checkers_code_not_its_message(tmp_path, vendor):
    class Refused(Exception):
        code = "PACK_SIGNATURE_INVALID"

    def refuse(raw, **kw):
        raise Refused("PACK_SIGNATURE_INVALID: detail with file text")

    _setup(tmp_path, vendor)
    state = _state(tmp_path, vendor, verify=refuse)
    assert "PACK_SIGNATURE_INVALID" in state.line and "detail" not in state.line


def test_checker_returning_an_object_and_the_formula_version_pass_through(tmp_path, vendor):
    seen = {}

    class Checked:
        issued = "2026-12-15"

    def check(raw, formula_version=None):
        seen["fv"] = formula_version
        return Checked()

    _setup(tmp_path, vendor)
    state = licence.paid_state(tmp_path, today=TODAY, trusted_keys=[_raw(vendor)],
                               verify_pack=check, formula_version=1)
    assert state.unlocked and seen["fv"] == 1 and isinstance(state.pack, Checked)


# ---------------------------------------------------------------- the real pack checker

def _real_pack(private, fingerprint, **over):
    import copy
    from sunglasses import packfile
    row = {"title": "Fix", "why": "Why", "steps": ["Step one"], "check": "Check",
           "verified_on": "2026-12-14",
           "refs": [{"framework": "owasp_llm_top10", "id": "LLM01", "name": "Prompt Injection"}]}
    body = {"pack_format": 1, "pack_version": "2026.12.15", "grade_formula_version": 1,
            "issued": "2026-12-15", "signed_by": fingerprint,
            "fixes": {k: copy.deepcopy(row) for k in packfile.required_keys()}}
    body.update(over)
    body["signature"] = private.sign(packfile.signing_bytes(body)).hex()
    return json.dumps(body, indent=1)


def test_licence_and_the_real_pack_checker_unlock_and_refuse_with_the_checkers_codes(tmp_path, vendor):
    import functools
    packfile = pytest.importorskip("sunglasses.packfile")
    pack_key = ed25519.Ed25519PrivateKey.generate()
    pack_public = _raw(pack_key)
    fingerprint = wire.key_fingerprint(pack_public)
    verify = functools.partial(packfile.verify_pack, trusted=[(fingerprint, pack_public.hex())])
    _drop(tmp_path, _signed(vendor))
    pack = _drop(tmp_path, _real_pack(pack_key, fingerprint), name="report-card-pack-2026.12.15.sgpack")

    state = _state(tmp_path, vendor, verify=verify)
    assert state.unlocked and state.pack.version == "2026.12.15"

    pack.write_text(pack.read_text().replace('"Fix"', '"Edited"', 1))
    state = _state(tmp_path, vendor, verify=verify)
    assert not state.unlocked and "PACK_SIGNATURE_INVALID" in state.line

    pack.write_text(_real_pack(pack_key, fingerprint, issued="2028-01-01"))
    assert _state(tmp_path, vendor, verify=verify).pack_status == licence.PACK_TOO_NEW

    pack.write_text(_real_pack(pack_key, fingerprint))
    other = functools.partial(packfile.verify_pack, trusted=[])
    assert "PACK_NO_TRUSTED_KEY" in _state(tmp_path, vendor, verify=other).line
    wrong_formula = functools.partial(packfile.verify_pack, trusted=[(fingerprint, pack_public.hex())])
    state = licence.paid_state(tmp_path, today=TODAY, trusted_keys=[_raw(vendor)],
                               verify_pack=wrong_formula, formula_version=2)
    assert "PACK_FORMULA_MISMATCH" in state.line


def _paid_with_a_real_pack(tmp_path, vendor, monkeypatch):
    packfile = pytest.importorskip("sunglasses.packfile")
    pack_key = ed25519.Ed25519PrivateKey.generate()
    public = _raw(pack_key)
    fingerprint = wire.key_fingerprint(public)
    monkeypatch.setattr(packfile, "VENDOR_PACK_KEYS", ((fingerprint, public.hex()),))
    _drop(tmp_path, _signed(vendor))
    _drop(tmp_path, _real_pack(pack_key, fingerprint), name="report-card-pack.sgpack")      # signed for formula 1


def test_by_default_the_loader_holds_a_pack_to_the_running_formula(tmp_path, vendor, monkeypatch):
    _paid_with_a_real_pack(tmp_path, vendor, monkeypatch)
    monkeypatch.setattr(licence, "running_formula", lambda: 2)
    state = licence.paid_state(tmp_path, today=TODAY, trusted_keys=[_raw(vendor)])     # no formula, no checker given
    assert not state.unlocked and state.pack_status == licence.PACK_REFUSED
    assert "PACK_FORMULA_MISMATCH" in state.pack_line
    loaded = licence.load_pack(licence.check_licence(tmp_path, today=TODAY, trusted_keys=[_raw(vendor)]), tmp_path)
    assert not loaded.unlocked and "PACK_FORMULA_MISMATCH" in loaded.pack_line
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
    assert licence.paid_state(tmp_path, today=TODAY, trusted_keys=[_raw(vendor)]).unlocked     # the same pack, its own formula


def test_by_default_the_loader_accepts_no_pack_when_the_formula_is_unknown(tmp_path, vendor, monkeypatch):
    _paid_with_a_real_pack(tmp_path, vendor, monkeypatch)
    monkeypatch.setattr(licence, "running_formula", lambda: None)
    state = licence.paid_state(tmp_path, today=TODAY, trusted_keys=[_raw(vendor)])
    assert not state.unlocked and "FORMULA_UNKNOWN" in state.pack_line


def test_a_given_checker_is_not_called_when_the_formula_cannot_be_told(tmp_path, vendor, monkeypatch):
    monkeypatch.setattr(licence, "running_formula", lambda: None)
    calls = []
    _setup(tmp_path, vendor)
    state = _state(tmp_path, vendor, verify=lambda raw, **kw: calls.append(raw))
    assert not state.unlocked and "FORMULA_UNKNOWN" in state.pack_line and calls == []


def test_the_running_formula_is_what_the_grade_module_says(monkeypatch):
    import sys
    import types
    fake = types.ModuleType("sunglasses.grade")
    fake.FORMULA_VERSION = 2
    monkeypatch.setitem(sys.modules, "sunglasses.grade", fake)
    assert _RUNNING_FORMULA() == 2
    fake.FORMULA_VERSION = True
    assert _RUNNING_FORMULA() is None
    fake.FORMULA_VERSION = "2"
    assert _RUNNING_FORMULA() is None


# ---------------------------------------------------------------- a file is read to its end or not at all

def test_a_file_read_in_small_pieces_is_the_whole_file(tmp_path, vendor, monkeypatch):
    _drop(tmp_path, _signed(vendor))
    real = licence._read_some
    monkeypatch.setattr(licence, "_read_some", lambda fd, count: real(fd, min(count, 7)))
    assert _check(tmp_path, vendor).ok


def test_a_file_that_ends_early_is_not_returned_in_part(tmp_path, vendor, monkeypatch):
    path = _drop(tmp_path, _signed(vendor))
    real = licence._read_some
    calls = []

    def half_then_end(fd, count):
        if calls:
            return b""
        calls.append(count)
        return real(fd, count)[:40]
    monkeypatch.setattr(licence, "_read_some", half_then_end)
    with pytest.raises(licence._Unstable):
        licence._read_regular(path, licence.MAX_LICENCE_BYTES)
    assert _check(tmp_path, vendor).status == licence.MALFORMED


def test_a_file_that_grows_while_it_is_read_is_not_returned(tmp_path, vendor, monkeypatch):
    path = _drop(tmp_path, _signed(vendor))
    real = licence._read_some
    grown = []

    def read_then_append(fd, count):
        data = real(fd, count)
        if data and not grown:
            grown.append(True)
            with open(path, "ab") as handle:
                handle.write(b" ")
        return data
    monkeypatch.setattr(licence, "_read_some", read_then_append)
    with pytest.raises(licence._Unstable):
        licence._read_regular(path, licence.MAX_LICENCE_BYTES)


@pytest.mark.parametrize("how", ["swapped for another file of the same size", "swapped for a longer file", "removed"])
def test_a_name_that_designates_another_file_after_the_read_is_not_returned(tmp_path, vendor, monkeypatch, how):
    path = _drop(tmp_path, _signed(vendor))
    original = path.read_bytes()
    longer = _drop(tmp_path, _signed(vendor, expires="2029-01-01"), name="other.json").read_bytes()
    real = licence._read_some
    done = []

    def swap_at_the_end(fd, count):
        data = real(fd, count)
        if not data and not done:                                    # the loop has reached the end of the file
            done.append(True)
            if how == "removed":
                path.unlink()
            else:
                fresh = path.with_name("fresh.tmp")
                fresh.write_bytes(original if how.startswith("swapped for another file of the same") else longer)
                os.replace(fresh, path)                               # a new file under the same name
        return data
    monkeypatch.setattr(licence, "_read_some", swap_at_the_end)
    with pytest.raises(licence._Unstable) as caught:
        licence._read_regular(path, licence.MAX_LICENCE_BYTES)
    assert done and caught.value.renamed is True                     # the swap happened, and it is called what it is
    done.clear()
    if how != "removed":
        path.write_bytes(original)
    assert licence.check_licence(tmp_path, today=TODAY, trusted_keys=[_raw(vendor)]).status in (
        licence.MALFORMED, licence.ABSENT)


def test_a_file_that_ends_early_is_unstable_but_its_name_did_not_move(tmp_path, vendor, monkeypatch):
    path = _drop(tmp_path, _signed(vendor))
    real = licence._read_some
    calls = []

    def half_then_end(fd, count):
        if calls:
            return b""
        calls.append(count)
        return real(fd, count)[:40]
    monkeypatch.setattr(licence, "_read_some", half_then_end)
    with pytest.raises(licence._Unstable) as caught:
        licence._read_regular(path, licence.MAX_LICENCE_BYTES)
    assert caught.value.renamed is False


@pytest.mark.parametrize("shape", ["arrays", "objects", "a valid licence with one deep member"])
def test_a_file_nested_as_deep_as_the_size_limit_allows_reaches_the_parser_and_is_malformed(
        tmp_path, vendor, monkeypatch, shape):
    if shape == "arrays":
        text = "[" * 3900 + "]" * 3900
    elif shape == "objects":
        text = '{"a":' * 1300 + "1" + "}" * 1300
    else:
        text = json.dumps(_signed(vendor))[:-1] + ', "x": ' + "[" * 3000 + "]" * 3000 + "}"
    assert len(text) <= licence.MAX_LICENCE_BYTES                    # under the size gate, so only the parser and the shape can refuse it
    reached = []
    real = licence._strict_loads
    monkeypatch.setattr(licence, "_strict_loads", lambda data: reached.append(len(data)) or real(data))
    _drop(tmp_path, text)
    assert _check(tmp_path, vendor).status == licence.MALFORMED
    assert reached == [len(text.encode())]


def test_a_parser_that_gives_up_on_depth_is_a_malformed_file_not_a_crash(tmp_path, vendor, monkeypatch):
    record = _signed(vendor)
    hits = []

    def too_deep(*args, **kwargs):
        hits.append(True)
        raise RecursionError("injected")
    monkeypatch.setattr(licence.json, "loads", too_deep)
    result = licence.check_licence_bytes(json.dumps(record).encode(), today=TODAY, trusted_keys=[_raw(vendor)])
    assert hits == [True] and result.status == licence.MALFORMED
    monkeypatch.undo()
    # red control: the same bytes are a good licence when the parser does not give up
    assert licence.check_licence_bytes(json.dumps(record).encode(), today=TODAY, trusted_keys=[_raw(vendor)]).ok


# ---------------------------------------------------------------- the pointer to the folder a pair lives in

def _pointer(tmp_path, text):
    (tmp_path / "paid").mkdir(exist_ok=True)
    (tmp_path / "paid" / licence.POINTER_FILE).write_text(text)


def test_with_no_pointer_the_paid_folder_itself_is_read(tmp_path):
    assert licence.live_folder(tmp_path) == tmp_path / "paid"


def test_a_pointer_names_the_folder_both_files_are_read_from(tmp_path, vendor):
    folder = tmp_path / "paid" / "gen-0123456789abcdef"
    folder.mkdir(parents=True)
    (folder / "licence.json").write_text(json.dumps(_signed(vendor)))
    (folder / "r.sgpack").write_text(json.dumps(_pack()))
    _pointer(tmp_path, "gen-0123456789abcdef\n")
    assert licence.live_folder(tmp_path) == folder
    assert _state(tmp_path, vendor).unlocked


@pytest.mark.parametrize("text", ["", "../x\n", "gen-0123456789abcde\n", "gen-0123456789abcdeg\n",
                                  "gen-0123456789abcdef\nextra", "\xff\xfe",
                                  "gen-0123456789abcdef\n\n", "gen-0123456789abcdef\r\n"])
def test_a_pointer_that_names_nothing_usable_gives_the_free_summary(tmp_path, vendor, text):
    _setup(tmp_path, vendor)                                 # a loose licence and pack beside it are not used
    _pointer(tmp_path, text)
    with pytest.raises(ValueError):
        licence.live_folder(tmp_path)
    state = _state(tmp_path, vendor)
    assert not state.unlocked and state.licence.status == licence.MALFORMED
    assert "free summary" in state.line


def test_a_pointer_that_is_a_link_is_not_followed(tmp_path, vendor):
    _setup(tmp_path, vendor)
    (tmp_path / "elsewhere").write_text("gen-0123456789abcdef\n")
    (tmp_path / "paid" / licence.POINTER_FILE).symlink_to(tmp_path / "elsewhere")
    assert not _state(tmp_path, vendor).unlocked


def test_the_licence_and_the_pack_are_read_from_one_folder_even_if_the_pointer_moves(tmp_path, vendor, monkeypatch):
    old, new = tmp_path / "paid" / "gen-0000000000000001", tmp_path / "paid" / "gen-0000000000000002"
    for folder, pack_version in ((old, "2026.12.15"), (new, "2026.12.16")):
        folder.mkdir(parents=True)
        (folder / "licence.json").write_text(json.dumps(_signed(vendor)))
        (folder / "r.sgpack").write_text(json.dumps(dict(_pack(), pack_version=pack_version)))
    _pointer(tmp_path, "gen-0000000000000001\n")
    real = licence.check_licence

    def move_after_the_licence(*args, **kwargs):
        result = real(*args, **kwargs)
        _pointer(tmp_path, "gen-0000000000000002\n")        # a new install lands between the two reads
        return result
    monkeypatch.setattr(licence, "check_licence", move_after_the_licence)
    state = _state(tmp_path, vendor)
    assert state.unlocked and state.pack["pack_version"] == "2026.12.15"      # both from the folder the pointer named first


# ---------------------------------------------------------------- rotating the vendor key

def test_rotation_old_and_new_keys_both_verify_and_each_retires_on_its_own_terms(tmp_path):
    old = ed25519.Ed25519PrivateKey.generate()
    new = ed25519.Ed25519PrivateKey.generate()
    both = [_raw(old), _raw(new)]

    # A licence sold under the old key, one under the new key, both in the list: both verify.
    _drop(tmp_path, _signed(old, licence_id="L-OLD"))
    assert licence.check_licence(tmp_path, today=TODAY, trusted_keys=both).ok
    _drop(tmp_path, _signed(new, licence_id="L-NEW"))
    assert licence.check_licence(tmp_path, today=TODAY, trusted_keys=both).ok

    # The old licence keeps verifying until its OWN end date, not the day the new key appears.
    _drop(tmp_path, _signed(old, licence_id="L-OLD"))
    assert licence.check_licence(tmp_path, today="2027-12-17", trusted_keys=both).ok
    assert licence.check_licence(tmp_path, today="2027-12-18", trusted_keys=both).status == licence.EXPIRED

    # Order does not matter, and a list holding only the new key is the point where old files stop.
    assert licence.check_licence(tmp_path, today=TODAY, trusted_keys=[_raw(new), _raw(old)]).ok
    assert licence.check_licence(tmp_path, today=TODAY, trusted_keys=[_raw(new)]).status == licence.UNKNOWN_KEY

    # A scanner that only knows the old key cannot read a file signed by the new one (why the next key ships first).
    _drop(tmp_path, _signed(new, licence_id="L-NEW"))
    assert licence.check_licence(tmp_path, today=TODAY, trusted_keys=[_raw(old)]).status == licence.UNKNOWN_KEY

    # One key in the list never lets the other key's signature pass.
    forged = _signed(new, licence_id="L-FORGED")
    forged["key_id"] = wire.key_fingerprint(_raw(old))
    _drop(tmp_path, forged)
    assert licence.check_licence(tmp_path, today=TODAY, trusted_keys=both).status == licence.TAMPERED


# ---------------------------------------------------------------- a licence made by the route's own code, checked here

ROUTE_MINTED = pathlib.Path(__file__).parent / "fixtures" / "route_minted_licences.json"


def _route_minted():
    return json.loads(ROUTE_MINTED.read_text(encoding="utf-8"))


@pytest.mark.parametrize("index", range(4))
def test_a_licence_the_route_signed_with_a_test_key_is_checked_ok_here(index):
    data = _route_minted()
    case = data["cases"][index]
    result = licence.check_licence_bytes(case["text"].encode("utf-8"), today="2026-12-20", trusted_keys=[bytes.fromhex(data["public_hex"])])
    assert result.status == licence.OK, case["label"]
    assert result.org == case["org_sent"][:120]
    assert (result.issued, result.expires) == (data["issued"], data["expires"])


def test_the_route_made_licences_cover_a_non_english_org_both_quotes_and_the_longest_org():
    cases = _route_minted()["cases"]
    orgs = [json.loads(c["text"])["org"] for c in cases]
    assert any(not o.isascii() for o in orgs)
    assert any('"' in o and "'" in o for o in orgs)
    assert any(len(o) == 120 for o in orgs)
    assert max(len(o) for o in orgs) == 120                        # the route cuts at 120 characters, the scanner accepts exactly that


@pytest.mark.parametrize("index", range(4))
def test_a_changed_character_in_a_route_made_licence_is_tampered(index):
    data = _route_minted()
    record = json.loads(data["cases"][index]["text"])
    record["org"] = record["org"][:-1] + ("Y" if record["org"][-1] != "Y" else "W")
    result = licence.check_licence_bytes(json.dumps(record).encode("utf-8"), today="2026-12-20", trusted_keys=[bytes.fromhex(data["public_hex"])])
    assert result.status == licence.TAMPERED


def test_the_route_made_licences_are_not_trusted_without_their_key(vendor):
    case = _route_minted()["cases"][0]
    assert licence.check_licence_bytes(case["text"].encode("utf-8"), today="2026-12-20", trusted_keys=[_raw(vendor)]).status == licence.UNKNOWN_KEY
