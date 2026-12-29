"""The table "The limits in numbers" in docs/report-card.md says the numbers the code stops at, and a number the code does not stop at is not in it.

Each row that names a cap of the code is held to that constant; a constant that moves makes its row wrong, and this test says which.
"""
import pathlib

import pytest

from sunglasses import _time_limit, grade, grade_clock, grade_code, grade_follow, grade_inputs, grade_starters, scan_worker

DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs" / "report-card.md"


def _rows():
    text = DOCS.read_text(encoding="utf-8")
    start = text.index("## The limits in numbers")
    out = {}
    for line in text[start:].split("\n## ", 1)[0].splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 3 and line.startswith("|") and cells[0] not in ("What", "---"):
            out[cells[0]] = cells
    return out


def _n(value):
    return "{:,}".format(value)


def _mib(value):
    return "%d MiB" % (value // (1024 * 1024))


def _expected():
    return {
        "An instruction file read whole": (_mib(grade_inputs.MAX_FILE_BYTES),),
        "A page that an instruction file only links to": ("{:,} bytes".format(grade_inputs.SCAN_FILE_BYTES),),
        "Files read in a run": (_n(grade_inputs.MAX_FILES),),
        "Bytes read in a run": (_mib(grade_inputs.MAX_TOTAL_BYTES),),
        "Steps from a file to a file it names": (str(grade_follow.MAX_STEPS),),
        "Files followed in a run": (str(grade_follow.MAX_FOLLOWED),),
        "Files a pattern may match": (str(grade_follow.MAX_GLOB_MATCHES),),
        "Command lines read from the prose of one file": (str(grade_starters.MAX_CANDIDATES),),
        "Goals read of one make command": (str(grade_follow.MAX_MAKE_TARGETS),),
        "Lines of one Python or JavaScript file that start a program and are read for a secret sent out": (str(grade_code.MAX_RUN_LINES),),
        "A line of an instruction file that is in a code block or holds a backtick": ("%d characters" % grade_starters.MAX_PROSE_LINE_CHARS,),
        "Files that could not be opened or were left unopened, counted in a run": (_n(grade_follow.MAX_UNREAD),),
        "Links in a row to one file": (str(grade_inputs.MAX_LINK_HOPS),),
        "First lines of the report: places of a download": (str(grade.MAX_FIRST_DOWNLOADS),),
        "Files and line numbers named under a check": ("the first %d, and the first %d line numbers of each" % (grade.MAX_FILES_SHOWN, grade.MAX_LINES_SHOWN),),
        "Rows shown in a group of what starts a run": ("%d a group, %d kept" % (grade.MAX_STARTERS_SHOWN, grade.MAX_STARTERS),),
        "Rows of not followed, followed and unopened held in `--json`": ("%d each" % grade.MAX_NOT_FOLLOWED_SHOWN,),
        "Command lines read from the prose of every rule and instruction file together": (_n(grade_starters.MAX_CANDIDATES_TOTAL),),
        "Command lines of one file that run a script, looked up": (str(grade_follow.MAX_ORDERED_RUNS),),
        "Command lines of one file that are followed, listed or not": (_n(grade_starters.MAX_SECOND_LOOK),),
    "Files that only command lines past the listed ones lead to": (_n(grade_follow.MAX_FOLLOWED_CUT),),
    "Command lines read for those later lines all together": (_n(grade_follow.MAX_LATER_READING) + ", and never less than %g seconds of the step" % grade_follow.LATER_SECONDS,),
    "The list of what starts a run, with the following of its names": ("%g seconds" % grade_clock.FOLLOW_SECONDS,),
        "The pattern scan: one file by the clock, one rule in CPU time, the whole scan in CPU time": (
            "%g seconds, %g seconds, %g seconds" % (scan_worker.DEFAULT_FILE_DEADLINE_S, _time_limit.DEFAULT_RULE_S, _time_limit.DEFAULT_SCAN_S),),
        "Agent files named as not graded": (str(grade.MAX_NOT_GRADED_SHOWN),),
        "Pattern matches and notes": (_n(grade.MAX_UNPRICED_SHOWN),),
        "A printed target": ("%d characters" % grade_starters.MAX_TARGET_CHARS,),
        "Names listed for a folder the grade does not enter": (_n(grade_inputs.MAX_LISTED_IN_LEFT_OUT),),
        "One read by the checks, one run, the scan": ("%g seconds, %g seconds, %d seconds" % (grade_clock.FILE_SECONDS, grade_clock.RUN_SECONDS, grade_inputs.SCAN_TIMEOUT_S),),
        "The backstop by the clock behind the first two: one read, one run": ("%g seconds, %g seconds" % (grade_clock.BACKSTOP_SECONDS, grade_clock.RUN_BACKSTOP_SECONDS),),
    }


def _wrong(rows, expected):
    return [(label, want, rows.get(label, ("", "absent"))[1]) for label, (want,) in expected.items() if rows.get(label, ("", "", ""))[1] != want]


def test_every_row_that_names_a_cap_of_the_code_says_the_number_of_that_cap():
    assert _wrong(_rows(), _expected()) == []


def test_the_count_past_the_names_of_a_left_out_folder_is_in_its_row():
    assert _n(grade_inputs.MAX_COUNTED_PAST_CUT) in _rows()["Names listed for a folder the grade does not enter"][2]


def test_the_two_numbers_of_the_download_row_are_the_ones_the_report_prints():
    row = _rows()["First lines of the report: places of a download"][2]
    assert "at most %d of these lines for each of at most %d files" % (grade.MAX_LINES_SHOWN, grade.MAX_FILES_SHOWN) in row and grade.MAX_LINES_SHOWN == 10


def test_planted_red_a_cap_that_moves_makes_its_row_wrong(monkeypatch):
    monkeypatch.setattr(grade_follow, "MAX_FOLLOWED", grade_follow.MAX_FOLLOWED + 1)
    assert [w[0] for w in _wrong(_rows(), _expected())] == ["Files followed in a run"]
