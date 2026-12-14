"""test_report_schema_exit_pairs.py: the paid report's exit member holds the code and the not-written word together or not at all.

Code 4 means an artifact was not written, and then the member says which; any other code names nothing as not written. The schema refuses
a code 4 with no word and a word beside another code, and still accepts every pair the command writes.
"""
import copy
import pathlib
import sys

import pytest

pytest.importorskip("jsonschema")
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_report_schema_files import PAID_ONLY, V_FREE, V_PAID, _errors, _report_on_disk, project            # noqa: E402,F401


@pytest.fixture
def report(monkeypatch, tmp_path, project):
    return _report_on_disk(monkeypatch, tmp_path, project, signed=True)


def _check(validator, doc):
    """The errors for the document as this schema describes it: the free schema describes the free members only."""
    view = doc if validator is V_PAID else {k: v for k, v in doc.items() if k not in PAID_ONLY}
    return _errors(validator, view)


def _with(report, **exit_members):
    doc = copy.deepcopy(report)
    doc["exit"].update(exit_members)
    return doc


VALIDATORS = pytest.mark.parametrize("validator", [V_PAID, V_FREE], ids=["paid", "free"])


@VALIDATORS
@pytest.mark.parametrize("pair", [dict(code=4, not_written="report"), dict(code=4, not_written="badge"), dict(code=4, not_written="report and badge")])
def test_a_code_4_with_a_word_for_what_was_not_written_validates(report, pair, validator):
    assert _check(validator, _with(report, **pair)) == []


@VALIDATORS
@pytest.mark.parametrize("code", [0, 1, 3])
def test_a_code_that_is_not_4_with_a_not_written_word_is_refused(report, code, validator):
    assert _check(validator, _with(report, code=code, not_written="report")) != []


@VALIDATORS
def test_a_code_4_with_no_not_written_word_is_refused(report, validator):
    doc = _with(report, code=4)
    doc["exit"].pop("not_written", None)
    assert _check(validator, doc) != []


@VALIDATORS
def test_the_report_the_command_writes_still_validates_with_no_not_written_word(report, validator):
    assert "not_written" not in report["exit"] and _check(validator, report) == []
