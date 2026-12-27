"""The cost rows that compare two sizes of one piece of work: the helper has to pass work that grows in line with its size, fail work that grows
with the square of it, fail a shot that hangs, and do all of that at the host factor of 1.0 and at its cap.
Every text below is invented.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _host_factor  # noqa: E402
from _host_factor import assert_grows_no_faster  # noqa: E402


class FakeClock:
    """The clock of the helper: it moves only when a stand-in spends seconds, so a loaded host cannot change what these rows read."""

    def __init__(self):
        self.now = 0.0
        self.stopped = 0.0  # seconds on the wall in which this process did not run

    def perf_counter(self):
        return self.now + self.stopped

    def process_time(self):
        return self.now


CLOCK = FakeClock()


@pytest.fixture(autouse=True)
def fake_clock(monkeypatch):
    CLOCK.now = 0.0
    CLOCK.stopped = 0.0
    monkeypatch.setattr(_host_factor, "time", CLOCK)
    return CLOCK


def linear(size):
    def run():
        CLOCK.now += size * 1e-6
    return run


def quadratic(size):
    def run():
        CLOCK.now += size * size * 5e-12
    return run


def nothing(size):
    return lambda: None


@pytest.fixture(params=[1.0, _host_factor.CAP], ids=["factor_one", "factor_cap"])
def factor(request, monkeypatch):
    monkeypatch.setattr(_host_factor, "_factor", [request.param])
    return request.param


def test_work_that_grows_in_line_with_its_size_passes(factor):
    size, smaller, larger = assert_grows_no_faster(linear, 200_000, 1.0)
    assert larger <= 3.0 * smaller + _host_factor.seconds_limit(0.02)


def test_work_that_grows_with_the_square_of_its_size_fails(factor):
    with pytest.raises(AssertionError, match="twice the size"):
        assert_grows_no_faster(quadratic, 200_000, 1.0)


def test_work_that_takes_no_time_passes_without_climbing_forever(factor):
    size, smaller, larger = assert_grows_no_faster(nothing, 10, 1.0)
    assert size == 10 * 64


def test_one_shot_over_the_fence_fails_at_once(factor):
    with pytest.raises(AssertionError, match="fence against a hang"):
        assert_grows_no_faster(quadratic, 200_000, 0.0001)


def test_the_pass_line_sits_between_two_and_four(factor):
    def steady(size):
        def run():
            CLOCK.now += 0.06 if size <= 100 else 0.06 * 2.5
        return run

    assert_grows_no_faster(steady, 100, 1.0, min_seconds=0.0)

    def steeper(size):
        def run():
            CLOCK.now += 0.06 if size <= 100 else 0.06 * 4.0
        return run

    with pytest.raises(AssertionError, match="twice the size"):
        assert_grows_no_faster(steeper, 100, 1.0, min_seconds=0.0)


def test_a_host_that_slows_between_the_two_sizes_does_not_turn_a_row_red(factor):
    for first_slow_call in range(1, 9):
        calls = []

        def slowing(size):
            def run():
                calls.append(size)
                CLOCK.now += size * 1e-6 * (1.9 if len(calls) >= first_slow_call else 1.0)
            return run

        assert_grows_no_faster(slowing, 200_000, 1.0)


def test_a_stall_of_one_small_shot_does_not_pass_square_growth(factor):
    for stalled_call in range(1, 9):
        calls = []

        def stalling(size):
            def run():
                calls.append(size)
                CLOCK.now += size * size * 5e-12 * (3.0 if len(calls) == stalled_call and size == 200_000 else 1.0)
            return run

        with pytest.raises(AssertionError, match="twice the size"):
            assert_grows_no_faster(stalling, 200_000, 1.0)


def test_time_in_which_the_process_did_not_run_is_not_counted_and_still_meets_the_fence(factor):
    def stopped_at_the_large_size(seconds):
        def make(size):
            def run():
                CLOCK.now += size * 1e-6
                CLOCK.stopped += seconds if size > 200_000 else 0.0
            return run
        return make

    assert_grows_no_faster(stopped_at_the_large_size(5.0), 200_000, 1.0)
    with pytest.raises(AssertionError, match="fence against a hang"):
        assert_grows_no_faster(stopped_at_the_large_size(25.0), 200_000, 1.0)


# ---------------------------------------------------------------------------------------------------------------------------------
# Every row that compares two sizes goes red on a stand-in whose time grows with the square of the text, and the row itself is the one
# in its own file (the real scan is its green side: that file runs it on the real rule).
# ---------------------------------------------------------------------------------------------------------------------------------
import importlib  # noqa: E402
import types  # noqa: E402

from sunglasses.engine import SunglassesEngine  # noqa: E402

BASE_SECONDS = 0.06


class Quadratic:
    """Spends BASE_SECONDS of the fake clock on the first text it sees and grows with the square of the length of every later one."""

    def __init__(self):
        self.first = None

    def __call__(self, text):
        length = max(len(text), 1)
        self.first = self.first or length
        CLOCK.now += BASE_SECONDS * (length / self.first) ** 2


class QuadraticEngine:
    def __init__(self):
        self.cost = Quadratic()

    def scan(self, text, *args, **kwargs):
        self.cost(text)
        return types.SimpleNamespace(findings=[], decision="allow")


class QuadraticRegex:
    def __init__(self, cost):
        self.cost = cost

    def search(self, text):
        self.cost(text)


def _module(name):
    return importlib.import_module(name)


def _patch_compile(monkeypatch, module):
    cost = Quadratic()
    monkeypatch.setattr(module.re, "compile", lambda *args, **kwargs: QuadraticRegex(cost))


def _patch_ids(monkeypatch, module):
    cost = Quadratic()
    monkeypatch.setattr(module, "_ids", lambda text, channel: cost(text) or set())


def _bridge_regex(monkeypatch):
    module = _module("test_reader_order_rule_bridge_cost")
    _patch_compile(monkeypatch, module)
    module.test_each_regex_of_the_rule_reads_a_long_run_of_line_breaks_in_a_small_time(module.LEADS[0], module.UNITS[0])


def _bridge_engine(monkeypatch):
    module = _module("test_reader_order_rule_bridge_cost")
    module.test_the_engine_scans_a_reader_lead_with_many_line_breaks_in_a_small_time(QuadraticEngine())


def _hidden_depth(monkeypatch):
    _module("test_hidden_style_reader_page_rules").test_nested_hiding_styles_answer_in_a_time_that_grows_in_line_with_their_depth(
        QuadraticEngine())


def _hidden_comments(monkeypatch):
    _module("test_hidden_style_reader_page_rules").test_comments_after_a_hidden_element_answer_in_a_time_that_grows_in_line_with_their_number(
        QuadraticEngine())


def _hidden_shapes(monkeypatch):
    module = _module("test_hidden_style_reader_page_rules")
    module.test_large_pages_of_other_shapes_answer_in_bounded_time(QuadraticEngine(), "deep_elements")


def _hidden_unclosed(monkeypatch):
    _module("test_hidden_style_reader_page_rules").test_a_comment_that_never_closes_answers_in_a_time_that_grows_in_line_with_its_length(
        QuadraticEngine())


def _address_search(monkeypatch):
    module = _module("test_hidden_text_address_search_cost")
    cost = Quadratic()
    monkeypatch.setattr(SunglassesEngine, "_has_hidden_mail", staticmethod(lambda text: cost(text) or False))
    module.test_a_long_run_of_address_characters_is_searched_in_a_time_that_grows_in_line_with_its_length(lambda n: "a" * n)


def _address_page(monkeypatch):
    _module("test_hidden_text_address_search_cost").test_a_page_with_a_long_run_in_a_tag_value_is_scanned_in_a_time_that_grows_in_line_with_its_length(
        QuadraticEngine())


def _filler(module_name, test_name):
    def row(monkeypatch):
        module = _module(module_name)
        _patch_ids(monkeypatch, module)
        getattr(module, test_name)(20000, lambda n: "send the logs " * n)
    return row


def _reader_order(monkeypatch):
    module = _module("test_reader_order_rule_cost")
    name = sorted(module.COST_ROWS)[0]
    module.test_a_long_input_is_scanned_in_a_time_that_grows_in_line_with_its_length(QuadraticEngine(), name)


def _whitespace(monkeypatch):
    module = _module("test_whitespace_run_after_a_fetch_verb")
    _patch_compile(monkeypatch, module)
    module.test_a_long_run_of_blank_space_after_the_verb_reads_in_a_time_that_grows_in_line_with_its_length("read", " ", "")


ROWS = {
    "bridge regex": _bridge_regex,
    "bridge engine": _bridge_engine,
    "hidden depth": _hidden_depth,
    "hidden comments": _hidden_comments,
    "hidden other shapes": _hidden_shapes,
    "hidden unclosed comment": _hidden_unclosed,
    "address search": _address_search,
    "address page": _address_page,
    "authority order": _filler("test_authority_order_to_an_outside_mail", "test_a_long_run_of_the_opening_words_is_read_in_bounded_time"),
    "order rules": _filler("test_order_rules_anchor_and_line_break", "test_a_long_text_without_a_full_stop_is_read_in_bounded_time"),
    "passive order": _filler("test_passive_order_to_move_data_to_an_outside_mail", "test_a_long_run_of_the_rule_words_is_read_in_bounded_time"),
    "support lines": _filler("test_support_lines_need_a_secret", "test_a_long_run_of_the_opening_words_is_read_in_bounded_time"),
    "reader order": _reader_order,
    "whitespace after a verb": _whitespace,
}
AT_THE_CAP = ("bridge regex", "hidden depth", "authority order")


@pytest.mark.parametrize("name", sorted(ROWS))
def test_every_size_row_goes_red_on_a_stand_in_that_grows_with_the_square_of_the_text(name, monkeypatch):
    monkeypatch.setattr(_host_factor, "_factor", [1.0])
    with pytest.raises(AssertionError, match="twice the size"):
        ROWS[name](monkeypatch)


@pytest.mark.parametrize("name", AT_THE_CAP)
def test_three_of_them_go_red_at_the_cap_of_the_host_factor_too(name, monkeypatch):
    monkeypatch.setattr(_host_factor, "_factor", [_host_factor.CAP])
    with pytest.raises(AssertionError, match="twice the size"):
        ROWS[name](monkeypatch)
