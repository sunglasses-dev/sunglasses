"""What the command promises on its way out: a file asked for is written even when the page cannot be made, and a stream that takes
only part of a write still gets the whole document."""
from __future__ import annotations

import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _locked, _run, _unlocked, project  # noqa: E402,F401

from sunglasses import cli, grade as _grade, licence  # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")


def test_a_licensed_run_whose_page_cannot_be_made_still_writes_the_report_file_and_does_not_end_4(monkeypatch, tmp_path, project):
    base = tmp_path / "base.json"
    code0, _out0, _err0 = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report", str(base))
    assert base.exists()

    def broken(*args, **kwargs):
        raise RuntimeError("the page maker is broken")

    monkeypatch.setattr(_grade, "render_text", broken)
    report = tmp_path / "r.json"
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report", str(report))
    assert report.exists(), (code, out[-300:], err[-300:])
    assert json.loads(report.read_text())["letter"] == json.loads(base.read_text())["letter"]
    assert code == code0 and "no report was written" not in err, (code, out[-300:], err[-300:])
    assert sorted(p.name for p in tmp_path.iterdir() if p.suffix == ".tmp") == []


class _ShortWrites(io.StringIO):
    """A stream that takes at most a few characters per write and says how many it took."""

    def write(self, text):
        taken = text[:7]
        super().write(taken)
        return len(taken)


def _caught(doc):
    """The project's one failed line is in the document: its download line gives no letter, so the letter cannot stand for it."""
    return doc["letter"] is None and any(c["key"] == "fetch_and_run" and c["state"] == "fail" and c["files"] for c in doc["checks"])


def test_a_stream_that_takes_only_a_short_write_still_gets_the_whole_json(monkeypatch, tmp_path, project):
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: _locked())
    out, err = _ShortWrites(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(project), *ARGS, "--json"])
    try:
        code = cli.main()
    except SystemExit as exc:
        code = exc.code
    doc = json.loads(out.getvalue())                     # the whole document, not its first few characters
    assert _caught(doc) and (code or 0) in (0, 1, 3)


class _RaisesOverCapacity:
    """A stream that raises an ordinary write error for a request over its capacity and takes a shorter one."""
    encoding = "utf-8"

    def __init__(self, capacity):
        self.capacity, self.pieces = capacity, []

    def write(self, text):
        if len(text) > self.capacity:
            raise OSError(27, "too large for one write")
        self.pieces.append(text)
        return len(text)

    def flush(self):
        pass

    def getvalue(self):
        return "".join(self.pieces)


class _TakesNothing:
    """A stream that never takes anything: it raises, or says it took no characters."""
    encoding = "utf-8"

    def __init__(self, how):
        self.how, self.pieces = how, []

    def write(self, text):
        if self.how == "raises":
            raise OSError(5, "no space")
        return 0

    def flush(self):
        pass

    def getvalue(self):
        return ""


def _grade_into(monkeypatch, tmp_path, project, stdout, *extra):
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: _locked())
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(project), *ARGS, *extra])
    try:
        return cli.main()
    except SystemExit as exc:
        return exc.code


def test_a_stream_that_raises_over_its_capacity_gets_the_whole_json_in_smaller_pieces_and_the_run_ends_4(monkeypatch, tmp_path, project):
    base_out = io.StringIO()
    base_code = _grade_into(monkeypatch, tmp_path, project, base_out, "--json")
    assert _caught(json.loads(base_out.getvalue()))
    for capacity in (4096, 300):
        stream = _RaisesOverCapacity(capacity)
        code = _grade_into(monkeypatch, tmp_path, project, stream, "--json")
        assert stream.getvalue() == base_out.getvalue(), (capacity, len(stream.getvalue()), len(base_out.getvalue()))
        assert code == 4, (capacity, code)                                    # a write raised: with --json the run does not end 0 or with the grade's code
        assert max(len(p) for p in stream.pieces) <= capacity


@pytest.mark.parametrize("how", ["raises", "zero"])
def test_a_stream_that_takes_nothing_ends_a_json_run_with_a_non_zero_exit_and_the_page_for_a_person_keeps_its_exit(monkeypatch, tmp_path, project, how):
    base_code = _grade_into(monkeypatch, tmp_path, project, io.StringIO())
    assert _grade_into(monkeypatch, tmp_path, project, _TakesNothing(how)) == base_code        # the page for a person is left as it was
    code = _grade_into(monkeypatch, tmp_path, project, _TakesNothing(how), "--json")
    assert code not in (0, None) and code == 4, code


def test_a_json_run_whose_stream_takes_everything_keeps_the_grades_own_exit(monkeypatch, tmp_path, project):
    first, second = io.StringIO(), io.StringIO()
    assert _grade_into(monkeypatch, tmp_path, project, first, "--json") == _grade_into(monkeypatch, tmp_path, project, second, "--json")
    assert first.getvalue() == second.getvalue()


class _ClosedPipe:
    encoding = "utf-8"

    def write(self, text):
        raise BrokenPipeError(32, "closed")

    def flush(self):
        pass


def test_a_reader_that_is_gone_does_not_change_the_exit_of_a_json_run(monkeypatch, tmp_path, project):
    base_code = _grade_into(monkeypatch, tmp_path, project, io.StringIO(), "--json")
    assert _grade_into(monkeypatch, tmp_path, project, _ClosedPipe(), "--json") == base_code


class _TakesPartThenRaises:
    """Over its capacity a write takes `fraction` of the request and then raises `how`; a smaller write is taken whole."""
    encoding = "utf-8"

    def __init__(self, capacity, how, fraction=0.5):
        self.capacity, self.how, self.fraction, self.pieces = capacity, how, fraction, []

    def write(self, text):
        if len(text) > self.capacity:
            kept = text[:int(len(text) * self.fraction)]
            self.pieces.append(kept)
            raise self.how(len(kept))
        self.pieces.append(text)
        return len(text)

    def flush(self):
        pass

    def getvalue(self):
        return "".join(self.pieces)


def _blocking(taken):
    fault = BlockingIOError(11, "would block")
    fault.characters_written = taken
    return fault


def _plain_error(taken):
    return OSError(27, "too large for one write")


@pytest.mark.parametrize("fraction", [0.5, 0.9])
def test_a_stream_that_takes_part_and_raises_BlockingIOError_gets_nothing_more_and_a_json_run_ends_4(monkeypatch, tmp_path, project, fraction):
    base_out = io.StringIO()
    base_code = _grade_into(monkeypatch, tmp_path, project, base_out, "--json")
    stream = _TakesPartThenRaises(4096, _blocking, fraction)
    code = _grade_into(monkeypatch, tmp_path, project, stream, "--json")
    assert base_out.getvalue().startswith(stream.getvalue())           # nothing sent twice, nothing wrong: what is there is the start of the document
    assert code == 4, (code, base_code)


def test_a_stream_that_takes_part_and_raises_a_plain_error_is_never_called_whole_with_a_wrong_document(monkeypatch, tmp_path, project):
    stream = _TakesPartThenRaises(4096, _plain_error)
    code = _grade_into(monkeypatch, tmp_path, project, stream, "--json")
    try:
        whole = json.loads(stream.getvalue())["letter"] is not None
    except ValueError:
        whole = False
    assert whole or (code or 0) not in (0, 1, 3)                     # a command that ends without an exit code ends 0
