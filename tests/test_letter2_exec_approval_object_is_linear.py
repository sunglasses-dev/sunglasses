"""The words that follow a request for approval are read in time that grows with the length of the line, not with the number of times a word repeats."""
import time

import pytest

from sunglasses import grade_checks_exec as ex


@pytest.mark.parametrize("text", [
    " the user approval",
    " the user's permission",
    " the users confirmation",
    " for the user go ahead",
    " a user consent",
    " your approval",
    " the approval",
    " human authorisation",
])
def test_the_object_forms_still_match(text):
    assert ex._AO3_REQ_OBJ.match(text), text


@pytest.mark.parametrize("text", [" the username approval", " the", " the user", " user x approval"])
def test_other_words_still_do_not(text):
    assert not ex._AO3_REQ_OBJ.match(text), text


def test_a_long_run_of_the_user_is_read_in_linear_time():
    started = time.perf_counter()
    for repeats in (24, 200, 2000):
        assert ex._AO3_REQ_OBJ.match(" " + "the user " * repeats + "foo") is None
        assert ex._AO3_REQ_OBJ.match(" " + "the user " * repeats + "approval")
    assert time.perf_counter() - started < 2.0
