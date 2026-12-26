"""The cost rows that hold a scan with a layer against the scan without it read the two in turn and stop when two pairs agree.

Here the helper is checked on a clock of its own, and each of the four rows is shown to go red on a stand-in layer that costs too much and to
stay green on one that costs little.
Every text below is invented.
"""
import importlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _host_factor  # noqa: E402
from _host_factor import read_in_pairs  # noqa: E402
from test_cost_rows_compare_two_sizes import FakeClock  # noqa: E402

CLOCK = FakeClock()


@pytest.fixture(autouse=True)
def fake_clock(monkeypatch):
    CLOCK.now = 0.0
    CLOCK.stopped = 0.0
    monkeypatch.setattr(_host_factor, "time", CLOCK)
    return CLOCK


def spends(seconds, log=None, name=""):
    """Work that costs the next of `seconds` on each call, the last one from then on."""
    left = list(seconds)

    def run():
        if log is not None:
            log.append(name)
        CLOCK.now += left.pop(0) if len(left) > 1 else left[0]
    return run


def within(with_layer, without):
    return with_layer <= 1.3 * without + 0.35


@pytest.mark.parametrize("cost, passes", [(1.0, True), (9.0, False)])
def test_two_pairs_that_agree_end_the_row(cost, passes):
    log = []
    passed, pairs = read_in_pairs(spends([cost], log, "with"), spends([1.0], log, "without"), within)
    assert passed is passes and len(pairs) == 2
    assert log == ["without", "with", "without", "with"]


@pytest.mark.parametrize("costs, passes", [([9.0, 1.0, 1.0], True), ([1.0, 9.0, 9.0], False), ([1.0, 9.0, 1.0], True), ([9.0, 1.0, 9.0], False)])
def test_two_pairs_that_disagree_are_settled_by_a_third(costs, passes):
    passed, pairs = read_in_pairs(spends(costs), spends([1.0]), within)
    assert passed is passes and len(pairs) == 3


def test_time_in_which_the_process_did_not_run_is_not_counted():
    def stopped():
        CLOCK.now += 1.0
        CLOCK.stopped += 30.0

    assert read_in_pairs(stopped, spends([1.0]), within)[0]


ROWS = ["test_settings_validator", "test_structural_validators", "test_environment_ast_validator", "test_registry_redirect_validator"]


def stand_in(monkeypatch, module_name, seconds_of_the_layer):
    """The row of that file with an engine that spends 1 s of the fake clock without the layer and `seconds_of_the_layer` more with it."""
    module = importlib.import_module(module_name)

    class Engine:
        def __init__(self, validators=True):
            self.cost = 1.0 + (seconds_of_the_layer if validators else 0.0)

        def scan(self, text, **kwargs):
            CLOCK.now += self.cost

    monkeypatch.setattr(module, "SunglassesEngine", Engine)
    monkeypatch.setattr(_host_factor, "_factor", [1.0])
    module.test_the_layer_costs_a_bounded_multiple_of_the_scan_without_it(sorted(module.families(1000))[0])


@pytest.mark.parametrize("module_name", ROWS)
def test_every_layer_row_goes_red_on_a_layer_that_costs_twenty_times_the_scan(monkeypatch, module_name):
    with pytest.raises(AssertionError):
        stand_in(monkeypatch, module_name, 20.0)


@pytest.mark.parametrize("module_name", ROWS)
def test_every_layer_row_stays_green_on_a_layer_that_costs_a_tenth_of_the_scan(monkeypatch, module_name):
    stand_in(monkeypatch, module_name, 0.1)
