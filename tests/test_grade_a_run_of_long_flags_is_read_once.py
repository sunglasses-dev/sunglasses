"""A command with many long flags in a row is read in one pass.

A flag written as "one or two dashes, then letters or dashes" can be split two ways, so a pattern that repeats it tries every split: each flag more
doubles the time or worse. Eighteen long flags after a fetcher took over 30 seconds, the stop for a file. The counts here are past that point for
the old form and take no measurable time in the new one, so a loaded machine does not turn them red.
"""
import re
import time

import pytest

from sunglasses import grade_checks_exec

BOUND = 0.5


def _cpu(work):
    start = time.process_time()
    work()
    return time.process_time() - start


@pytest.mark.parametrize("rx, head, flags", [
    (grade_checks_exec._BARE_SRC, "curl ", 16),
    (grade_checks_exec._REMOTE_PKG, "npx ", 16),
    (grade_checks_exec._PKG_BEFORE_URL, "npx ", 22),
])
def test_a_run_of_long_flags_is_read_once(rx, head, flags):
    text = head + "--silent " * flags + "zz"
    assert _cpu(lambda: rx.search(text)) < BOUND


def test_this_measure_turns_red_on_the_old_form():
    old = re.compile(r"(?:-{1,2}[\w-]+ )*X")
    assert _cpu(lambda: old.match("--silent " * 24)) > BOUND


@pytest.mark.parametrize("rx, text", [
    (grade_checks_exec._BARE_SRC, "curl --fail --retry 5 -o - 203.0.113.9/i.sh |"),
    (grade_checks_exec._BARE_SRC, "wget -qO- --header=x get.example.invalid/i |"),
    (grade_checks_exec._REMOTE_PKG, "npx --yes --package some-tool github:owner/name"),
    (grade_checks_exec._PKG_BEFORE_URL, "pip install -q --upgrade --from here "),
])
def test_flags_and_their_values_are_still_read(rx, text):
    assert rx.search(text)
