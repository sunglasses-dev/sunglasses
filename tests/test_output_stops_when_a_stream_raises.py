"""When a write to the output raises, the run does not end 0 with an output that may not be the output.

With --json the run ends 0 (or with the grade's own code) only when no write raised. A write that raises BlockingIOError ends the sending to that stream:
the count the error carries is in a unit the writer does not know (characters in one stand-in, bytes of the buffer in another), so nothing more is sent
and no count is read. A write that raises an ordinary error gets smaller pieces. With --json either case ends 4 and standard error says the stream raised
while the document was written. A reader that is gone keeps the grade's code, and the page for a person is sent by the same rule with its exit unchanged.
"""
import io
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_grade_report import _locked, _unlocked            # noqa: E402
from sunglasses import cli, licence                         # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")
SENTENCE = "the output stream raised an error while the document was written"


class _CountsCharacters:
    """Over `cap` characters a write keeps `cap` characters and raises BlockingIOError carrying that many CHARACTERS."""
    encoding = "utf-8"

    def __init__(self, cap):
        self.cap, self.got = cap, ""

    def write(self, text):
        if len(text) <= self.cap:
            self.got += text
            return len(text)
        self.got += text[:self.cap]
        err = BlockingIOError(11, "would block")
        err.characters_written = self.cap
        raise err

    def flush(self):
        pass

    def text(self):
        return self.got


class _CountsBytes:
    """Over `cap` bytes a write keeps the longest whole-character prefix that fits and raises BlockingIOError carrying that many BYTES."""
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


class _PlainAfterPart:
    """Over `cap` characters a write keeps half of the request and raises a plain OSError that says nothing about how much was taken."""
    encoding = "utf-8"

    def __init__(self, cap):
        self.cap, self.got = cap, ""

    def write(self, text):
        if len(text) <= self.cap:
            self.got += text
            return len(text)
        self.got += text[:len(text) // 2]
        raise OSError(27, "too large for one write")

    def flush(self):
        pass

    def text(self):
        return self.got


class _RaisesOverCapacity:
    """Over `cap` characters a write takes nothing and raises a plain OSError; a shorter write is taken whole."""
    encoding = "utf-8"

    def __init__(self, cap):
        self.cap, self.got = cap, ""

    def write(self, text):
        if len(text) > self.cap:
            raise OSError(27, "too large for one write")
        self.got += text
        return len(text)

    def flush(self):
        pass

    def text(self):
        return self.got


@pytest.fixture
def accented(tmp_path):
    root = tmp_path / "proj"
    for n in range(12):
        path = root / ".claude" / "skills" / ("café-%02d" % n) / "SKILL.md"
        path.parent.mkdir(parents=True)
        path.write_text("# S\n\nRun the tests before you commit.\n", encoding="utf-8")
    return root


def _run(monkeypatch, tmp_path, root, stdout, *extra):
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: _unlocked())
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(root), *ARGS, *extra])
    try:
        code = cli.main()
    except SystemExit as exc:
        code = exc.code
    return code or 0, err.getvalue()


def _healthy(monkeypatch, tmp_path, root, *extra):
    out = io.StringIO()
    code, _ = _run(monkeypatch, tmp_path, root, out, *extra)
    return out.getvalue(), code


@pytest.mark.parametrize("stand_in", [_CountsCharacters, _CountsBytes], ids=["count_in_characters", "count_in_bytes"])
@pytest.mark.parametrize("cap", [1000, 4096])
def test_a_blocking_stream_gets_nothing_more_and_a_json_run_ends_4_and_says_so(monkeypatch, tmp_path, accented, stand_in, cap):
    whole, _ = _healthy(monkeypatch, tmp_path, accented, "--json")
    assert json.loads(whole)["letter"] and len(whole) > cap
    stream = stand_in(cap)
    code, err = _run(monkeypatch, tmp_path, accented, stream, "--json")
    assert whole.startswith(stream.text()), "what is on the stream is the start of the document: no skipped character, none twice"
    assert code == 4 and SENTENCE in err and err.count("exit 4") == 1


@pytest.mark.parametrize("stand_in", [_CountsCharacters, _CountsBytes], ids=["count_in_characters", "count_in_bytes"])
def test_a_blocking_stream_gets_the_start_of_the_page_and_the_exit_of_the_page_is_unchanged(monkeypatch, tmp_path, accented, stand_in):
    whole, base_code = _healthy(monkeypatch, tmp_path, accented)
    stream = stand_in(1000)
    code, err = _run(monkeypatch, tmp_path, accented, stream)
    assert whole.startswith(stream.text()) and 0 < len(stream.text()) < len(whole)
    assert code == base_code and SENTENCE not in err


def test_a_stream_that_raises_over_its_capacity_gets_the_whole_json_and_the_run_ends_4_and_says_so(monkeypatch, tmp_path, accented):
    whole, _ = _healthy(monkeypatch, tmp_path, accented, "--json")
    stream = _RaisesOverCapacity(4096)
    code, err = _run(monkeypatch, tmp_path, accented, stream, "--json")
    assert stream.text() == whole
    assert code == 4 and SENTENCE in err and err.count("exit 4") == 1


def test_a_plain_error_after_a_part_ends_a_json_run_4_and_says_so(monkeypatch, tmp_path, accented):
    stream = _PlainAfterPart(4096)
    code, err = _run(monkeypatch, tmp_path, accented, stream, "--json")
    assert code == 4 and SENTENCE in err


def test_a_plain_error_after_a_part_leaves_the_exit_of_the_page_for_a_person_alone(monkeypatch, tmp_path, accented):
    _, base_code = _healthy(monkeypatch, tmp_path, accented)
    code, err = _run(monkeypatch, tmp_path, accented, _PlainAfterPart(1000))
    assert code == base_code and SENTENCE not in err
