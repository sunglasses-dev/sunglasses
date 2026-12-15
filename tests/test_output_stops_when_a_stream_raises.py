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


class _FlushRaises:
    """Takes every write whole and raises when it is flushed: the document sits in a buffer that never reaches the reader."""
    encoding = "utf-8"

    def __init__(self, fault):
        self.fault, self.got = fault, ""

    def write(self, text):
        self.got += text
        return len(text)

    def flush(self):
        raise self.fault


@pytest.mark.parametrize("fault", [OSError(5, "no space"), BlockingIOError(11, "would block")], ids=["oserror", "blocking"])
def test_a_flush_that_raises_ends_a_json_run_4_and_says_so(monkeypatch, tmp_path, accented, fault):
    code, err = _run(monkeypatch, tmp_path, accented, _FlushRaises(fault), "--json")
    assert code == 4 and SENTENCE in err and err.count("exit 4") == 1


def test_a_flush_that_works_leaves_the_exit_of_a_json_run_alone(monkeypatch, tmp_path, accented):
    whole, base_code = _healthy(monkeypatch, tmp_path, accented, "--json")

    class _FlushFine(_FlushRaises):
        def flush(self):
            pass

    stream = _FlushFine(None)
    code, err = _run(monkeypatch, tmp_path, accented, stream, "--json")
    assert code == base_code and stream.got == whole and SENTENCE not in err


def test_a_flush_to_a_reader_that_is_gone_keeps_the_grades_code(monkeypatch, tmp_path, accented):
    _, base_code = _healthy(monkeypatch, tmp_path, accented, "--json")
    code, err = _run(monkeypatch, tmp_path, accented, _FlushRaises(BrokenPipeError(32, "closed")), "--json")
    assert code == base_code and SENTENCE not in err


def test_a_flush_that_raises_leaves_the_exit_of_the_page_for_a_person_alone(monkeypatch, tmp_path, accented):
    _, base_code = _healthy(monkeypatch, tmp_path, accented)
    code, err = _run(monkeypatch, tmp_path, accented, _FlushRaises(OSError(5, "no space")))
    assert code == base_code and SENTENCE not in err


class _TakesNothingAndSaysSo:
    """A stream whose write says it took no characters, every time, and raises nothing."""
    encoding = "utf-8"

    def write(self, text):
        return 0

    def flush(self):
        pass


def test_a_stream_that_takes_nothing_is_named_on_standard_error_as_an_output_that_was_not_delivered(monkeypatch, tmp_path, accented):
    code, err = _run(monkeypatch, tmp_path, accented, _TakesNothingAndSaysSo(), "--json")
    assert code == 4 and err.count("exit 4") == 1
    assert "the output stream took nothing more" in err and "not delivered" in err
    assert "the page could not be made" not in err, "the page was made: it is the delivery that failed"
    assert "Sunglasses grade " in err, "the result is still on the stream that works"


class _StrictAscii:
    """A stream whose encoding is ASCII and strict: a write with a letter outside ASCII raises UnicodeEncodeError and takes nothing."""
    encoding = "ascii"

    def __init__(self):
        self.got = ""

    def write(self, text):
        text.encode("ascii")
        self.got += text
        return len(text)

    def flush(self):
        pass


@pytest.fixture
def beyond_ascii(tmp_path):
    """A folder with a letter outside ASCII in a name, and the report file the paid page is made for: the licensed document carries the name."""
    root = tmp_path / "proj"
    for n in range(3):
        path = root / ".claude" / "skills" / ("\U0001f600-%02d" % n) / "SKILL.md"
        path.parent.mkdir(parents=True)
        path.write_text("# S\n\nRun the tests before you commit.\n", encoding="utf-8")
    return root


def test_an_encoding_error_on_standard_output_is_a_raised_write(monkeypatch):
    """The document itself is spelled in ASCII now, so no run of the command meets this; the rule is for any text a stream cannot encode."""
    stream = _StrictAscii()
    raised = []
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    delivered = cli._emit("caf\u00e9 \U0001f600\n", "", raised)
    assert len(raised) == 1 and isinstance(raised[0], UnicodeEncodeError)
    assert delivered and stream.got == "caf\\xe9 \\U0001f600\n", "the retry still shows the text, with the letters written out"
    other = []
    cli._emit("", "caf\u00e9\n", other)
    assert other == [], "nothing is counted for a text that goes to standard error"


def test_a_json_document_with_a_letter_beyond_the_bmp_parses_and_ends_with_the_grades_code_on_a_strict_stream(monkeypatch, tmp_path, beyond_ascii):
    _, base_code = _healthy(monkeypatch, tmp_path, beyond_ascii, "--json", "--report", str(tmp_path / "base.json"))
    stream = _StrictAscii()
    code, err = _run(monkeypatch, tmp_path, beyond_ascii, stream, "--json", "--report", str(tmp_path / "report.json"))
    assert code == base_code and SENTENCE not in err
    assert stream.got.isascii() and json.loads(stream.got)["letter"]


def test_an_encoding_error_leaves_the_exit_of_the_page_for_a_person_alone_and_still_shows_the_page(monkeypatch, tmp_path, beyond_ascii):
    _, base_code = _healthy(monkeypatch, tmp_path, beyond_ascii, "--report", str(tmp_path / "base.json"))
    stream = _StrictAscii()
    code, err = _run(monkeypatch, tmp_path, beyond_ascii, stream, "--report", str(tmp_path / "report.json"))
    assert code == base_code and SENTENCE not in err and stream.got.startswith("Sunglasses grade")


def test_a_json_document_that_needs_no_letter_outside_ascii_ends_with_the_grades_code_on_a_strict_stream(monkeypatch, tmp_path):
    root = tmp_path / "plain"
    path = root / ".claude" / "skills" / "tests" / "SKILL.md"
    path.parent.mkdir(parents=True)
    path.write_text("# S\n\nRun the tests before you commit.\n", encoding="utf-8")
    whole, base_code = _healthy(monkeypatch, tmp_path, root, "--json", "--report", str(tmp_path / "base.json"))
    assert whole.isascii()
    stream = _StrictAscii()
    code, err = _run(monkeypatch, tmp_path, root, stream, "--json", "--report", str(tmp_path / "report.json"))
    assert code == base_code and stream.got.isascii() and json.loads(stream.got)["letter"] and SENTENCE not in err


# What a write may return, and what that establishes: an integer above zero is the count taken (the rest is sent again); None is a stream that
# does not say, taken as delivered, a LIMIT for adapters that return nothing; zero or below is nothing taken. One row per kind of stream.
class _ReturnsNone:
    encoding = "utf-8"

    def __init__(self):
        self.got = ""

    def write(self, text):
        self.got += text

    def flush(self):
        pass


class _ReturnsCountOfAtMost:
    encoding = "utf-8"

    def __init__(self, most):
        self.most, self.got = most, ""

    def write(self, text):
        self.got += text[:self.most]
        return len(text[:self.most])

    def flush(self):
        pass


class _ReturnsNegative:
    encoding = "utf-8"

    def write(self, text):
        return -1

    def flush(self):
        pass


def _text_wrapper():
    return io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True)


@pytest.mark.parametrize("make, delivers", [
    (io.StringIO, True), (_text_wrapper, True), (_ReturnsNone, True), (lambda: _ReturnsCountOfAtMost(700), True),
    (_TakesNothingAndSaysSo, False), (_ReturnsNegative, False)],
    ids=["StringIO", "TextIOWrapper", "returns_None_taken_as_delivered", "count_of_at_most_700", "returns_0", "returns_negative"])
def test_which_results_of_a_write_establish_delivery(monkeypatch, tmp_path, accented, make, delivers):
    whole, base_code = _healthy(monkeypatch, tmp_path, accented, "--json")
    stream = make()
    code, err = _run(monkeypatch, tmp_path, accented, stream, "--json")
    if delivers:
        got = stream.getvalue() if hasattr(stream, "getvalue") else (stream.got if hasattr(stream, "got") else stream.buffer.getvalue().decode("utf-8"))
        assert code == base_code and got == whole and "not delivered" not in err and SENTENCE not in err
    else:
        assert code == 4 and "not delivered" in err and err.count("exit 4") == 1
