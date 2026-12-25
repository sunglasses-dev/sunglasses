"""The words of a not-graded reason and of the first lines of a report say the number the code stops at."""
from sunglasses import grade, grade_inputs, grade_follow


def _reason(key):
    return grade.NOT_GRADED_REASONS[key][1]


def test_the_reasons_that_name_a_limit_name_its_number():
    assert "{:,} bytes".format(grade_inputs.SCAN_FILE_BYTES) in _reason("too_large")
    assert "%d MiB" % (grade_inputs.MAX_FILE_BYTES // (1024 * 1024)) in _reason("read_in_part")
    assert "which is {:,}".format(grade_inputs.MAX_FILES) in _reason("past_file_limit")
    assert "limit of %d" % grade_follow.MAX_FOLLOWED in _reason("past_follow_limit")
    assert "or of %s named only by long lines" % format(grade_follow.MAX_FOLLOWED_LONG, ",") in _reason("past_follow_limit")
    assert "%d MiB" % (grade_inputs.MAX_TOTAL_BYTES // (1024 * 1024)) in _reason("past_size_budget")
    assert "more than %d links" % grade_inputs.MAX_LINK_HOPS in _reason("link_broken")
    assert "more than 20 sentences" in _reason("checks_stopped") and "20,000 characters" in _reason("read_in_part")


def test_the_limit_of_not_graded_files_says_how_many_are_listed():
    assert "the first %d are listed with their reason and the rest are counted" % grade.MAX_NOT_GRADED_SHOWN in grade.LIMIT_NOT_GRADED


def test_the_limit_of_followed_files_says_that_the_letter_is_limited_past_it():
    text = " ".join(t for t in grade.KNOWN_LIMITS if "A run opens at most" in t)
    said = "A run opens at most %d files by name, and %s more named only by long lines or spans" % (grade_follow.MAX_FOLLOWED, format(grade_follow.MAX_FOLLOWED_LONG, ","))
    assert said in text and text.split(said)[1].split(". ")[0].rstrip(".").endswith("limits the letter to D")
