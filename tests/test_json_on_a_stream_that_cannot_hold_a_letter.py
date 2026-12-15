"""The JSON a licensed run puts on a stream that is not UTF-8 is written with JSON's own escapes, so it parses on any stream, and the report file stays UTF-8.
A UTF-8 stream gets the text of the report file itself (test_json_screen_copy_is_the_report_file)."""
from __future__ import annotations

import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _locked, _unlocked, project  # noqa: E402,F401

from sunglasses import attest, cli, licence  # noqa: E402
from sunglasses.receipts import keys  # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")
LETTERS = {"latin1": "café", "bmp": "Āa", "beyond_bmp": "x\U0001f600"}


class _Bytes:
    """A text stream that holds only what its encoding can hold, and keeps the bytes."""

    def __init__(self, encoding):
        self.raw = io.BytesIO()
        self.stream = io.TextIOWrapper(self.raw, encoding=encoding, write_through=True)

    def text(self, encoding):
        self.stream.flush()
        return self.raw.getvalue().decode(encoding)


def _grade(monkeypatch, tmp_path, state, stdout, *argv):
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: state)
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", *argv])
    try:
        code = cli.main()
    except SystemExit as exc:
        code = exc.code
    return (0 if code is None else code), err.getvalue()


def _folder(tmp_path, name):
    root = tmp_path / "lettered"
    skill = root / ".claude" / "skills" / name
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# S\n\nRun the tests before you commit.\n", encoding="utf-8")
    return root


@pytest.mark.parametrize("which", sorted(LETTERS))
@pytest.mark.parametrize("encoding", ["ascii", "latin-1"])
def test_a_licensed_json_run_parses_on_a_stream_that_cannot_hold_the_letter(monkeypatch, tmp_path, which, encoding):
    keys.init(tmp_path / "home")
    folder = _folder(tmp_path, LETTERS[which])
    whole = io.StringIO()
    code0, _ = _grade(monkeypatch, tmp_path, _unlocked(), whole, str(folder), *ARGS, "--json", "--report", str(tmp_path / "control.json"))
    assert json.loads(whole.getvalue()) == json.loads((tmp_path / "control.json").read_text(encoding="utf-8"))
    stream, report = _Bytes(encoding), tmp_path / "r.json"
    code, err = _grade(monkeypatch, tmp_path, _unlocked(), stream.stream, str(folder), *ARGS, "--json", "--report", str(report))
    text = stream.text(encoding)
    assert code == code0, (code, code0, err[-300:])                   # the grade's own code, as on a stream that holds the letter
    assert json.loads(text) == json.loads(report.read_text(encoding="utf-8"))   # parses, and is the very document the file holds
    assert all(ord(c) < 128 for c in text)


def test_the_report_file_stays_utf_8_with_the_letter_as_it_is(monkeypatch, tmp_path):
    keys.init(tmp_path / "home")
    folder = _folder(tmp_path, LETTERS["beyond_bmp"])
    stream, report = _Bytes("ascii"), tmp_path / "r.json"
    _grade(monkeypatch, tmp_path, _unlocked(), stream.stream, str(folder), *ARGS, "--json", "--report", str(report))
    raw = report.read_bytes()
    assert LETTERS["beyond_bmp"].encode("utf-8") in raw                # the letter is in the file as UTF-8, not as an escape
    assert json.loads(raw.decode("utf-8"))["letter"]


def test_a_stream_that_holds_the_letter_gets_the_same_document(monkeypatch, tmp_path):
    keys.init(tmp_path / "home")
    folder = _folder(tmp_path, LETTERS["latin1"])
    a, b = _Bytes("utf-8"), _Bytes("ascii")
    _grade(monkeypatch, tmp_path, _unlocked(), a.stream, str(folder), *ARGS, "--json", "--report", str(tmp_path / "a.json"))
    _grade(monkeypatch, tmp_path, _unlocked(), b.stream, str(folder), *ARGS, "--json", "--report", str(tmp_path / "b.json"))
    for stream, encoding, name in ((a, "utf-8", "a.json"), (b, "ascii", "b.json")):
        assert json.loads(stream.text(encoding)) == json.loads((tmp_path / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("which", sorted(LETTERS))
def test_the_document_saved_from_standard_output_verifies_as_the_report_file_does(monkeypatch, tmp_path, which):
    keys.init(tmp_path / "home")
    folder = _folder(tmp_path, LETTERS[which])
    stream, report = _Bytes("ascii"), tmp_path / "r.json"
    _grade(monkeypatch, tmp_path, _unlocked(), stream.stream, str(folder), *ARGS, "--json", "--report", str(report))
    fingerprint = json.loads(report.read_text(encoding="utf-8"))["attestation"]["signer_fp"]
    from_file = attest.verify_report(report.read_bytes(), key_fp=fingerprint)
    from_screen = attest.verify_report(stream.text("ascii").encode("ascii"), key_fp=fingerprint)
    assert from_file.holds and from_file.exit_code() == 0
    assert from_screen.holds and from_screen.exit_code() == from_file.exit_code()
