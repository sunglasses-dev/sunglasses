"""The signed thing is the report FILE. With --json on a UTF-8 stream the screen gets the file's own text, byte for byte, so what is saved
from it verifies as the file does, also when JSON's escapes would have made it larger than the verifier reads. A stream that is not UTF-8
gets JSON's own escapes: plain ASCII that parses anywhere, a copy for reading and not one to verify."""
from __future__ import annotations

import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _locked, _unlocked, project  # noqa: E402,F401
from test_json_on_a_stream_that_cannot_hold_a_letter import ARGS, LETTERS, _Bytes, _folder, _grade  # noqa: E402

from sunglasses import attest, cli  # noqa: E402
from sunglasses.receipts import keys  # noqa: E402

WIDE = "\U0001f600" * 60           # a name of letters that JSON spells as twelve characters each (a surrogate pair); 240 bytes, so it fits the 255 a Linux file name may have


def test_every_name_these_tests_give_a_folder_fits_a_linux_file_name():
    """A file name may be 255 bytes on Linux. The first version of WIDE was 480 and passed on a Mac and failed on the runners."""
    for name in (WIDE, *LETTERS.values()):
        assert len(name.encode("utf-8")) <= 255, len(name.encode("utf-8"))


def _run(monkeypatch, tmp_path, name, encoding, label, cap=None):
    keys.init(tmp_path / "home")
    if cap is not None:
        monkeypatch.setattr(attest, "MAX_REPORT_BYTES", cap)
    folder = _folder(tmp_path, name)
    stream, report = _Bytes(encoding), tmp_path / (label + ".json")
    code, err = _grade(monkeypatch, tmp_path, _unlocked(), stream.stream, str(folder), *ARGS, "--json", "--report", str(report))
    stream.stream.flush()
    return code, err, stream, report


@pytest.mark.parametrize("which", sorted(LETTERS))
def test_a_utf_8_stream_gets_the_bytes_of_the_report_file(monkeypatch, tmp_path, which):
    code, err, stream, report = _run(monkeypatch, tmp_path, LETTERS[which], "utf-8", "r")
    assert report.exists(), err[-300:]
    assert stream.raw.getvalue() == report.read_bytes()          # the very bytes, not the same document spelled another way
    assert LETTERS[which].encode("utf-8") in stream.raw.getvalue()


@pytest.mark.parametrize("which", sorted(LETTERS))
def test_what_is_saved_from_a_utf_8_stream_verifies_as_the_file_does(monkeypatch, tmp_path, which):
    code, err, stream, report = _run(monkeypatch, tmp_path, LETTERS[which], "utf-8", "r")
    fingerprint = json.loads(report.read_text(encoding="utf-8"))["attestation"]["signer_fp"]
    from_file = attest.verify_report(report.read_bytes(), key_fp=fingerprint)
    from_screen = attest.verify_report(stream.raw.getvalue(), key_fp=fingerprint)
    assert from_file.holds and from_screen.holds and from_screen.exit_code() == from_file.exit_code() == 0


def test_a_report_whose_escaped_copy_is_over_the_verifier_cap_still_verifies_from_a_utf_8_stream(monkeypatch, tmp_path):
    # Measure the two sizes first, then put the verifier's read cap between them (the real case is a 1.88 MB report that JSON escapes to 4.70 MB).
    (tmp_path / "a").mkdir()
    _, _, ascii_stream, ascii_report = _run(monkeypatch, tmp_path / "a", WIDE, "ascii", "a")
    file_size, escaped_size = ascii_report.stat().st_size, len(ascii_stream.raw.getvalue())
    assert escaped_size > file_size + 400, (file_size, escaped_size)   # the fixture really is one that escaping makes larger
    cap = (file_size + escaped_size) // 2
    (tmp_path / "b").mkdir()
    code, err, stream, report = _run(monkeypatch, tmp_path / "b", WIDE, "utf-8", "b", cap=cap)
    assert report.exists(), err[-300:]
    fingerprint = json.loads(report.read_text(encoding="utf-8"))["attestation"]["signer_fp"]
    assert attest.verify_report(report.read_bytes(), key_fp=fingerprint).exit_code() == 0
    saved = stream.raw.getvalue()
    assert saved == report.read_bytes() and len(saved) <= cap
    assert attest.verify_report(saved, key_fp=fingerprint).exit_code() == 0
    # The escaped copy of the same report is over the cap: it is for reading, and says so by not verifying.
    (tmp_path / "c").mkdir()
    _, _, small, small_report = _run(monkeypatch, tmp_path / "c", WIDE, "ascii", "c", cap=cap)
    assert len(small.raw.getvalue()) > cap
    assert attest.verify_report(small.raw.getvalue(), key_fp=fingerprint).exit_code() == 2


@pytest.mark.parametrize("encoding", ["ascii", "latin-1", "utf-16", "utf-8-sig"])
def test_a_stream_that_is_not_utf_8_gets_plain_ascii_that_parses(monkeypatch, tmp_path, encoding):
    code, err, stream, report = _run(monkeypatch, tmp_path, LETTERS["beyond_bmp"], encoding, "r")
    assert report.exists(), err[-300:]
    text = stream.raw.getvalue().decode(encoding)
    assert json.loads(text) == json.loads(report.read_text(encoding="utf-8"))
    assert all(ord(c) < 128 for c in text)


def test_a_stream_that_says_no_encoding_gets_the_escapes(monkeypatch, tmp_path):
    keys.init(tmp_path / "home")
    folder = _folder(tmp_path, LETTERS["bmp"])
    out = io.StringIO()                                              # encoding is None
    report = tmp_path / "r.json"
    _grade(monkeypatch, tmp_path, _unlocked(), out, str(folder), *ARGS, "--json", "--report", str(report))
    assert json.loads(out.getvalue()) == json.loads(report.read_text(encoding="utf-8"))
    assert all(ord(c) < 128 for c in out.getvalue())


def test_a_lone_surrogate_is_spelled_as_an_escape_in_the_file_and_on_the_screen(monkeypatch):
    class Utf8:
        encoding = "utf-8"
    monkeypatch.setattr(sys, "stdout", Utf8())
    paid = {"name": "a\udc80b", "letter": "A"}
    text = cli._json_for_the_screen(paid)
    assert text == cli._report_text(paid)
    text.encode("utf-8")
    assert "\\udc80" in text
