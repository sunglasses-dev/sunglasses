"""test_date_sentence_everywhere.py: the one sentence about when a grade was made is the same in every place that says it.

Four cases (the clock's date or a typed one, a scan made now or a saved one) are run through the whole command. In each, the grade's own
text, the badge title and label, the paid page, the signed document and `verify` all carry the sentence report_date gives for that case,
and both schemas accept those four sentences and no other.
"""
import json
import pathlib
import re
import sys

import pytest

jsonschema = pytest.importorskip("jsonschema")

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import test_grade                                                         # noqa: E402
import test_grade_report as helper                                        # noqa: E402
import test_report_schema_files as files                                  # noqa: E402
from test_grade_report import project                                     # noqa: E402,F401
from sunglasses import attest, cli, report_date                           # noqa: E402
from sunglasses.receipts import keys                                      # noqa: E402

CASES = [pytest.param(False, False, id="clock-live"), pytest.param(True, False, id="typed-live"),
         pytest.param(False, True, id="clock-saved"), pytest.param(True, True, id="typed-saved")]


def _args(tmp_path, project, by_hand, saved):
    base = ["--from-scan", str(_saved(tmp_path))] if saved else [str(project)]
    return base + ["--no-machine"] + (["--date", "2026-12-15"] if by_hand else [])


def _saved(tmp_path):
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(test_grade._scan((test_grade.FILE_OF["mcp_servers"], [("M-1", "low")]))))
    return path


@pytest.mark.parametrize("by_hand,saved", CASES)
def test_every_place_carries_the_sentence_for_the_report_s_own_case(monkeypatch, tmp_path, project, by_hand, saved):
    keys.init(tmp_path / "home")
    args = _args(tmp_path, project, by_hand, saved)
    _, free_json, _ = helper._run(monkeypatch, tmp_path, helper._locked(), *args, "--json")
    free = json.loads(free_json)
    sentence = report_date.statement(free["date"], by_hand, saved)
    assert report_date.statement_for(free) == sentence and free["date_given_by_hand"] is by_hand

    badge, report = tmp_path / "grade.svg", tmp_path / "report.json"
    _, text, _ = helper._run(monkeypatch, tmp_path, helper._locked(), *args, "--badge", str(badge))
    assert sentence in text.splitlines()[-1] or any(line.startswith(sentence) for line in text.splitlines())    # the grade's own text
    svg = badge.read_text()
    assert svg.count(sentence) == 2 and re.search(r'aria-label="[^"]*%s' % re.escape(sentence), svg)          # the badge's label and its title

    code, page, _ = helper._run(monkeypatch, tmp_path, helper._unlocked(), *args, "--report", str(report))
    assert sentence in page                                                                               # the paid page
    signed = json.loads(report.read_text())
    assert signed["attestation"]["statement"] == sentence                                                 # the signed document
    from sunglasses import paid_view
    assert paid_view.date_statement(signed) == sentence and sentence in paid_view.render_text(signed)       # the page's own line, with no free text beside it
    assert files._errors(files.V_PAID, signed) == []                                                      # and its schema
    assert attest.verify_report(report.read_bytes(), key_fp=signed["attestation"]["signer_fp"]).holds     # and verify

    _, as_json, _ = helper._run(monkeypatch, tmp_path, helper._unlocked(), *args, "--json", "--report", str(tmp_path / "second.json"))
    assert json.loads(as_json)["attestation"]["statement"] == sentence                                    # the JSON the command prints


@pytest.mark.parametrize("by_hand,saved", CASES)
def test_a_report_signed_for_one_case_is_not_accepted_with_another_case_s_sentence(monkeypatch, tmp_path, project, by_hand, saved):
    keys.init(tmp_path / "home")
    report = tmp_path / "report.json"
    helper._run(monkeypatch, tmp_path, helper._unlocked(), *_args(tmp_path, project, by_hand, saved), "--report", str(report))
    doc = json.loads(report.read_text())
    others = {report_date.statement(doc["attestation"]["date"], h, s) for h in (False, True) for s in (False, True)} - {doc["attestation"]["statement"]}
    assert len(others) == 3
    for other in others:
        doc["attestation"]["statement"] = other
        verdict = attest.verify_report(json.dumps(doc).encode(), key_fp=doc["attestation"]["signer_fp"])
        assert not verdict.holds


@pytest.mark.parametrize("schema", [pytest.param(files.V_PAID, id="paid"), pytest.param(files.V_FREE, id="free")])
def test_the_schemas_take_the_four_sentences_for_any_date_and_nothing_else(schema):
    node = next(n for n in _nodes(schema.schema) if "pattern" in n and "Graded on" in n["pattern"])
    pattern = re.compile(node["pattern"])
    for date in ("2026-12-15", "2027-01-01"):
        for h in (False, True):
            for s in (False, True):
                assert pattern.search(report_date.statement(date, h, s))
    for bad in ("result of an automated scan on this date", "Result of an automated scan on 2026-12-15.", "Result of an automated scan on 2026-12-15 UTC",
                "Result of an automated scan on 2026-12-15 UTC. ", "Graded on 2026-12-15.", "Graded on 15-12-2026 (date entered by hand).",
                "Result of an automated scan on 2026-12-15 UTC.\nGraded on 2026-12-15 (date entered by hand).", ""):
        assert not pattern.search(bad), bad


def _nodes(tree):
    if isinstance(tree, dict):
        yield tree
        for value in tree.values():
            yield from _nodes(value)
    elif isinstance(tree, list):
        for value in tree:
            yield from _nodes(value)
