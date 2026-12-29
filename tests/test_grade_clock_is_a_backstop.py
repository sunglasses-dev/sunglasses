"""The clock of a read is a backstop well past the slowest honest file (the size limit is the bound): 30 seconds for a read of a file by the checks, 180 for a run, both in
processor time, and behind them a wait by the clock of four times as long. A script that two checks read can take up to 60 seconds, and the run's 180 seconds cover it. The help and the docs say these numbers and no others."""
import pathlib
import re

from sunglasses import cli, grade, grade_checks, grade_clock, grade_inputs

DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs" / "report-card.md"


def test_the_file_clock_and_the_child_clock_are_thirty_seconds_and_the_run_has_a_hundred_and_eighty():
    assert grade_clock.FILE_SECONDS == grade_checks.CHILD_SECONDS == 30.0
    assert grade_clock.RUN_SECONDS == grade_inputs.ORDER_SECONDS_TOTAL == 180.0


def test_the_backstop_by_the_clock_is_four_times_each_limit():
    assert grade_clock.BACKSTOP_SECONDS == 4 * grade_clock.FILE_SECONDS == 120.0
    assert grade_clock.RUN_BACKSTOP_SECONDS == 4 * grade_clock.RUN_SECONDS == 720.0


def test_a_script_that_two_checks_read_fits_in_the_time_of_the_run():
    assert 2 * grade_clock.FILE_SECONDS <= grade_clock.RUN_SECONDS


def test_the_help_says_the_numbers_of_the_clock_and_no_other():
    time_line = cli._grade_help().split("Time: ", 1)[1]
    flat = " ".join(time_line.split())
    assert "has 30 seconds of processor time" in flat and "stopped after 120 seconds" in flat and "together after 720 seconds" in flat and "at most 180 seconds" in flat and "up to 60 seconds" in flat
    assert sorted(set(re.findall(r"(\d+) seconds", flat))) == ["120", "180", "30", "60", "720", "900"]            # the scan has its own 900 seconds


def test_the_docs_say_the_same_numbers():
    text = DOCS.read_text(encoding="utf-8")
    paragraph = next(line for line in text.splitlines() if line.startswith("Time. "))
    assert "has 30 seconds of processor time" in paragraph and "stopped after 120 seconds" in paragraph and "together after 720 seconds" in paragraph and "at most 180 seconds" in paragraph and "up to 60 seconds" in paragraph
    assert sorted(set(re.findall(r"(\d+) seconds", paragraph))) == ["120", "180", "30", "60", "720", "900"]


def test_no_printed_limit_holds_the_old_ten_seconds():
    assert not any(re.search(r"\b10 seconds\b", limit) for limit in grade._known_limits())


def _sentences(text):
    return [part.strip() for part in re.split(r"(?<=\.) ", " ".join(text.split())) if part.strip()]


def test_the_help_and_the_docs_say_the_same_time_sentences():
    help_time = cli._grade_help().split("Time: ", 1)[1]
    docs_time = next(line for line in DOCS.read_text(encoding="utf-8").splitlines() if line.startswith("Time. ")).split("Time. ", 1)[1]
    assert _sentences(help_time)[1:] == _sentences(docs_time)[1:]
    assert _sentences(help_time)[0].replace("each read", "Each read", 1).replace("Each read", "each read") == _sentences(docs_time)[0].replace("Each read", "each read")


def test_the_time_words_tell_what_a_read_past_its_time_does_and_what_a_run_with_nothing_finished_does():
    help_time = " ".join(cli._grade_help().split("Time: ", 1)[1].split())
    docs_time = " ".join(next(line for line in DOCS.read_text(encoding="utf-8").splitlines() if line.startswith("Time. ")).split())
    for text in (help_time, docs_time):
        assert "A read that takes longer is named and the letter is limited, and the other files are still read." in text
        assert "When the 180 seconds are used up, the files not yet read are named and the letter is limited." in text
        assert "When no check and no scan finished on any file, no grade is made, the files are named and the exit is 2." in text
        assert "The scan has its own 900 seconds" in text
        assert "other programs running at the same time do not use it up" in text and "On Windows these limits count clock time" in text
        assert "A file stopped by the backstop is named with a sentence that says so" in text
        assert "and the run ends" not in text and "the letter is capped" not in text          # what an earlier wording said of a late read
