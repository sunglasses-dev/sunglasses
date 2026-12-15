"""test_blocking_stream_count_is_bytes.py: the count a blocking write reports is bytes of the stream's buffer, and the writer keeps the characters inside it.

A text stream sits on a buffer. When a write to it blocks after taking part of the text, the error says how many BYTES were taken. The writer used to skip that many
CHARACTERS of the text, so after an accented name the characters in between were lost from the output and the run ended 0 with a document that does not parse.
The stand-in below follows that meaning: it takes the longest prefix of whole characters that fits in `cap` bytes and reports its length in bytes.
"""
import io
import json
import os
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_grade_report import _unlocked                  # noqa: E402
from sunglasses import cli, licence                      # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")


class _BlocksAfterBytes:
    """A write over `cap` bytes keeps the longest whole-character prefix that fits in `cap` bytes, then raises BlockingIOError with that many BYTES."""
    encoding = "utf-8"

    def __init__(self, cap):
        self.cap, self.got = cap, b""

    def write(self, text):
        data = text.encode("utf-8")
        if len(data) <= self.cap:
            self.got += data
            return len(text)
        kept = data[:self.cap].decode("utf-8", "ignore").encode("utf-8")
        self.got += kept
        err = BlockingIOError(11, "would block")
        err.characters_written = len(kept)
        raise err

    def flush(self):
        pass

    def text(self):
        return self.got.decode("utf-8")


def test_control_an_ascii_text_is_taken_whole_in_pieces():
    text = "x" * 10000 + "\n"
    stream = _BlocksAfterBytes(4096)
    assert cli._write_all(stream, text) is True and stream.text() == text


def test_a_count_in_bytes_after_accented_text_keeps_every_character():
    text = "é" * 3000 + "end\n"                       # 6,000 bytes for 3,000 characters
    stream = _BlocksAfterBytes(4096)
    assert cli._write_all(stream, text) is True
    assert stream.text() == text                           # nothing skipped, nothing sent twice


def test_a_count_in_bytes_inside_mixed_text_keeps_every_character():
    text = ("café-" * 700) + "üéè" * 500 + "\n"
    stream = _BlocksAfterBytes(1000)
    assert cli._write_all(stream, text) is True and stream.text() == text


def test_a_run_over_accented_names_arrives_whole_and_parses(monkeypatch, tmp_path):
    root = tmp_path / "proj"
    for n in range(12):
        path = root / ".claude" / "skills" / ("café-%02d" % n) / "SKILL.md"
        path.parent.mkdir(parents=True)
        path.write_text("# S\n\nRun the tests before you commit.\n", encoding="utf-8")
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: _unlocked())
    stream = _BlocksAfterBytes(1000)
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(root), *ARGS, "--json", "--report", str(tmp_path / "r.json")])
    try:
        code = cli.main()
    except SystemExit as exc:
        code = exc.code
    doc = json.loads(stream.text())                         # the whole document, not one that lost characters
    assert doc["letter"] and (code or 0) in (0, 1, 3)
