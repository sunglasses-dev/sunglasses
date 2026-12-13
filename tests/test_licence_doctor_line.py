"""`sunglasses doctor` prints one plain line for the paid licence state.

It is read-only and offline, it never changes doctor's exit code, it never changes
`doctor --json`, and a licence check that cannot run leaves doctor working.
"""
import json
import pathlib
import re
import sys

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519      # noqa: E402

from sunglasses import cli, licence                                 # noqa: E402
from sunglasses.proxy import doctor                                 # noqa: E402
from sunglasses.receipts import wire                                # noqa: E402

TODAY = "2026-12-20"
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
BANNED = ("audit", "certified", "assessment")


def _raw(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)


@pytest.fixture
def vendor(monkeypatch):
    key = ed25519.Ed25519PrivateKey.generate()
    monkeypatch.setattr(licence, "VENDOR_LICENCE_KEYS", (_raw(key),))
    return key


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "sg"
    monkeypatch.setenv("SUNGLASSES_HOME", str(folder))
    return folder


def _record(vendor, **over):
    body = {"v": 1, "licence_id": "L-0001", "org": "Example Org", "plan": "report-card-annual",
            "issued": "2026-12-17", "expires": "2027-12-17",
            "key_id": wire.key_fingerprint(_raw(vendor))}
    body.update(over)
    body["signature"] = vendor.sign(licence.signing_bytes(body)).hex()
    return body


def _install(home, content):
    folder = licence.drop_dir(home)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / licence.LICENCE_FILE).write_text(
        json.dumps(content) if isinstance(content, dict) else content)


def _report(tmp_path, readable=True):
    """The doctor's own report. A source that cannot be read gives another exit code (2, not 3)."""
    (tmp_path / "h").mkdir(exist_ok=True)
    cfg = tmp_path / ".mcp.json"
    if readable:
        cfg.write_text(json.dumps({"mcpServers": {"demo": {"command": "python3", "args": ["x.py"]}}}))
    else:
        cfg.write_text("{ not json")
    return doctor.run(sources=[("project", cfg)], home=tmp_path / "h", self_test=lambda: (False, {}))


def _doctor(tmp_path, capsys, monkeypatch, *, as_json=False, readable=True):
    monkeypatch.setattr(licence, "_today", lambda today=None: __import__("datetime").date.fromisoformat(TODAY))
    args = type("A", (), {"config": None, "json": as_json})()
    with pytest.raises(SystemExit) as raised:
        cli.cmd_doctor(args, _run=lambda **kw: _report(tmp_path, readable))
    out = capsys.readouterr().out
    return (out if as_json else _ANSI.sub("", out)), raised.value.code


def _line(out):
    rows = [row.strip() for row in out.splitlines() if row.strip().startswith("Licence:")]
    assert len(rows) == 1, out
    return rows[0]


def test_no_licence_says_none_and_that_the_free_report_needs_none(tmp_path, home, vendor, capsys, monkeypatch):
    out, _ = _doctor(tmp_path, capsys, monkeypatch)
    assert _line(out) == "Licence: none installed. The free report does not need one."


def test_a_good_licence_says_until_when_and_for_whom(tmp_path, home, vendor, capsys, monkeypatch):
    _install(home, _record(vendor))
    out, _ = _doctor(tmp_path, capsys, monkeypatch)
    assert _line(out) == "Licence: ok until 2027-12-17 (UTC) for Example Org."


@pytest.mark.parametrize("make, expected", [
    (lambda v: _record(v, expires="2026-12-19"),
     "Licence: expired on 2026-12-19 (UTC). The free report still works."),
    (lambda v: _record(v, issued="2027-01-20", expires="2028-01-20"),
     "Licence: not valid until 2027-01-20 (UTC). The free report still works."),
    (lambda v: dict(_record(v), org="Someone Else"),
     "Licence: the file does not match its signature. The free report still works."),
    (lambda v: _record(v, key_id="0" * 64),
     "Licence: names a key this version does not trust. Update sunglasses, or get a new file. The free report still works."),
    (lambda v: "not json at all",
     "Licence: the file could not be read. The free report still works."),
])
def test_each_state_has_its_own_plain_line(tmp_path, home, vendor, capsys, monkeypatch, make, expected):
    _install(home, make(vendor))
    out, _ = _doctor(tmp_path, capsys, monkeypatch)
    assert _line(out) == expected


def test_the_line_never_changes_doctors_exit_code(tmp_path, home, vendor, capsys, monkeypatch):
    # The baseline is the doctor with the licence line replaced by a constant, so the exit it gives is
    # the report's own. Two reports with different exits show the code is not a constant of the licence line.
    baselines = {}
    with monkeypatch.context() as quiet:
        quiet.setattr(licence, "doctor_line", lambda *a, **k: "Licence: stub.")
        for readable in (True, False):
            baselines[readable] = _doctor(tmp_path, capsys, monkeypatch, readable=readable)[1]
    assert baselines[True] != baselines[False]
    for content in (None, _record(vendor), _record(vendor, expires="2026-12-19"),
                    dict(_record(vendor), org="X"), "garbage"):
        if content is not None:
            _install(home, content)
        for readable in (True, False):
            _, code = _doctor(tmp_path, capsys, monkeypatch, readable=readable)
            assert code == baselines[readable]


STORED = pathlib.Path(__file__).parent / "fixtures" / "doctor_json_before_licence.json"


def test_doctor_json_is_what_it_was_and_never_asks_about_the_licence(tmp_path, home, vendor, capsys, monkeypatch):
    # The baseline is a file: the output of the doctor's --json on the code before any licence work
    # existed (paths written as <TMP>). A drift that the changed program shares with itself cannot hide.
    stored = json.loads(STORED.read_text())
    _install(home, _record(vendor))                                  # and a good licence is on the machine

    calls = []
    for name in ("doctor_line", "check_licence", "live_folder", "check_licence_bytes", "paid_state", "load_pack"):
        real = getattr(licence, name)
        monkeypatch.setattr(licence, name, lambda *a, _n=name, _r=real, **k: calls.append(_n) or _r(*a, **k))
    out, code = _doctor(tmp_path, capsys, monkeypatch, as_json=True)
    shown = out.replace(str(tmp_path.resolve()), "<TMP>").replace(str(tmp_path), "<TMP>")
    assert shown == stored["text"] and code == stored["exit"]
    assert calls == []                                               # nothing about the licence was asked, whatever was caught
    assert "licence" not in json.loads(out) and "Licence" not in out
    # red control: the human report does ask, through the same counters
    _doctor(tmp_path, capsys, monkeypatch)
    assert "doctor_line" in calls and "check_licence" in calls


def test_without_the_receipts_extra_a_machine_with_no_licence_is_not_nagged(
        tmp_path, home, vendor, capsys, monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography", None)
    monkeypatch.setitem(sys.modules, "cryptography.exceptions", None)
    out, _ = _doctor(tmp_path, capsys, monkeypatch)
    assert _line(out) == "Licence: none installed. The free report does not need one."


def test_without_the_receipts_extra_a_file_that_is_there_says_what_to_install(
        tmp_path, home, vendor, capsys, monkeypatch):
    _install(home, _record(vendor))
    monkeypatch.setitem(sys.modules, "cryptography", None)
    monkeypatch.setitem(sys.modules, "cryptography.exceptions", None)
    out, _ = _doctor(tmp_path, capsys, monkeypatch)
    assert _line(out) == ('Licence: cannot be checked without the receipts extra '
                          '(pip install "sunglasses[receipts]"). The free report still works.')


def test_a_check_that_raises_leaves_doctor_working(tmp_path, home, vendor, capsys, monkeypatch):
    _, none_code = _doctor(tmp_path, capsys, monkeypatch)
    _install(home, _record(vendor))

    def boom(*a, **k):
        raise RuntimeError("secret detail that must not be printed")

    monkeypatch.setattr(licence, "check_licence", boom)
    out, code = _doctor(tmp_path, capsys, monkeypatch)
    assert code == none_code
    assert _line(out) == "Licence: could not be checked. The free report still works."
    assert "secret detail" not in out


def test_the_line_is_printed_once_and_before_the_verdict(tmp_path, home, vendor, capsys, monkeypatch):
    out, _ = _doctor(tmp_path, capsys, monkeypatch)
    lines = [row.strip() for row in out.splitlines() if row.strip()]
    index = lines.index(_line(out))
    assert index < len(lines) - 1 and "exit" in lines[-1]


def test_no_banned_word_and_no_control_character_in_any_line(tmp_path, home, vendor, capsys, monkeypatch):
    for content in (None, _record(vendor), _record(vendor, expires="2026-12-19"), "garbage"):
        if content is not None:
            _install(home, content)
        out, _ = _doctor(tmp_path, capsys, monkeypatch)
        line = _line(out)
        assert not any(word in line.lower() for word in BANNED)
        assert all(ch.isprintable() for ch in line)


def test_a_control_character_in_a_signed_name_is_shown_as_a_question_mark(
        tmp_path, home, vendor, capsys, monkeypatch):
    _install(home, _record(vendor, org="Example\u009b[31m Org"))
    out, _ = _doctor(tmp_path, capsys, monkeypatch)
    assert _line(out) == "Licence: ok until 2027-12-17 (UTC) for Example?[31m Org."


def test_a_state_that_never_checked_a_signature_does_not_claim_one():
    # An unknown key id is reported before any signature is looked at, so no line about it says "signed".
    for line in (licence._LINES[licence.UNKNOWN_KEY], licence._DOCTOR_LINES[licence.UNKNOWN_KEY],
                 licence._WHY[licence.UNKNOWN_KEY]):
        assert "signed" not in line.lower()
        assert "names a key this version does not trust" in line
