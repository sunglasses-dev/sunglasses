"""test_report_schema.py: docs/report-card.schema.json describes the paid report file.

The report is made by the real command with a throwaway licence state and keys.
"""
import copy
import io
import json
import pathlib
import sys

import pytest

jsonschema = pytest.importorskip("jsonschema")

from sunglasses import cli, licence                                  # noqa: E402
from sunglasses.receipts import keys                                  # noqa: E402

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import test_grade_report as helper                                    # noqa: E402
from test_grade_report import project                                 # noqa: E402,F401  (the sample folder)

SCHEMA = json.loads((pathlib.Path(__file__).parent.parent / "docs" / "report-card.schema.json").read_text())
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)


@pytest.fixture
def report(monkeypatch, tmp_path, project):
    keys.init(tmp_path / "home")
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: helper._unlocked())
    out = tmp_path / "report.json"
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(project), "--no-machine", "--date", "2026-12-15", "--report", str(out)])
    try:
        cli.main()
    except SystemExit:
        pass
    doc = json.loads(out.read_text())
    # --no-machine keeps this machine out of the test; a machine block of the real shape stands in
    doc["machine"] = {"runtime_guard": {"state": "none", "line": "A line.", "command": "sunglasses install <server name>", "command_kind": "change"},
                      "evidence": {"state": "limit", "line": "A line.", "command": "sunglasses receipts --verify", "command_kind": "see"}}
    return doc


def _errors(doc):
    return list(VALIDATOR.iter_errors(doc))


def test_the_schema_is_a_valid_2020_12_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_a_real_signed_report_validates(report):
    assert _errors(report) == []


def test_a_real_unsigned_report_validates(report):
    del report["attestation"]
    report["unsigned"] = {"code": "no_receipts_key", "line": "Not signed: there is no receipts key on this machine.", "statement": "Result of an automated scan on 2026-12-15 UTC."}
    assert _errors(report) == []


def test_a_report_with_both_signature_statuses_or_neither_does_not_validate(report):
    both = copy.deepcopy(report)
    both["unsigned"] = {"code": "no_receipts_key", "line": "Not signed.", "statement": "Result of an automated scan on 2026-12-15 UTC."}
    assert _errors(both)                                                            # an attestation and an unsigned member together
    neither = copy.deepcopy(report)
    del neither["attestation"]
    assert _errors(neither)                                                         # a report that says nothing about its signature
    assert _errors(report) == []                                                    # control: the signed report as written


def test_a_report_with_findings_all_validates(report):
    report["findings_all"] = [{"id": "X-1", "name": "A name", "severity": "high", "category": "c", "section": "mcp_servers",
                               "file": ".mcp.json", "line": 3, "fix_key": None, "fix": None, "refs": []}]
    assert _errors(report) == []


@pytest.mark.parametrize("where", ["top", "attestation", "pack", "check", "machine", "finding"])
def test_a_planted_extra_member_is_refused_at_every_level(report, where):
    report["findings_all"] = [{"id": "X-1", "name": "n", "severity": "low", "category": "c", "section": "mcp_servers",
                               "file": "a", "line": None, "fix_key": None, "fix": None, "refs": []}]
    doc = copy.deepcopy(report)
    target = {"top": doc, "attestation": doc["attestation"], "pack": doc["pack"], "check": doc["checks"][0],
              "machine": doc["machine"]["evidence"], "finding": doc["findings_all"][0]}[where]
    target["excerpt"] = "text copied from a scanned file"
    assert _errors(doc), where


def test_scanned_text_cannot_ride_in_a_fixed_word_member(report):
    for path, value in ((("checks", 0, "state"), "text from a file"), (("letter",), "text"),
                        (("sections", 0, "state"), "text"), (("machine", "evidence", "state"), "text"),
                        (("capped_by",), "text")):
        doc = copy.deepcopy(report)
        node = doc
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = value
        assert _errors(doc), path


def test_a_control_character_or_a_long_value_in_a_name_is_refused(report):
    for value in ("two\nlines", "x" * 400):
        doc = copy.deepcopy(report)
        doc["checks"][0]["name"] = value
        assert _errors(doc), repr(value)[:20]


def test_a_changed_statement_or_format_is_refused(report):
    doc = copy.deepcopy(report)
    doc["attestation"]["statement"] = "a different sentence"
    assert _errors(doc)
    doc = copy.deepcopy(report)
    doc["paid_format"] = 2
    assert _errors(doc)


def test_every_member_the_report_has_is_named_in_the_schema(report):
    assert set(report) <= set(SCHEMA["properties"])
    assert set(SCHEMA["required"]) <= set(report)


def test_a_report_with_a_note_fix_validates_and_a_stray_member_in_it_does_not(report):
    fix = report["check_fixes"][0]["fix"]
    item = {"key": "fetch_and_run", "name": "Fetch and run", "files": [{"file": "CLAUDE.md", "lines": [7]}],
            "files_not_shown": 0, "lines_not_shown": 0,
            "fix_key": "instructions_skills.note_fetch_and_run", "fix": fix}
    report["note_fixes"] = [item]
    assert _errors(report) == []
    report["note_fixes"] = [{**item, "excerpt": "text from a scanned file"}]
    assert _errors(report)


def test_the_date_zone_is_named_and_is_the_one_the_grade_writes(report):
    assert report["date_zone"] == "UTC" and _errors(report) == []
    for bad in ("local", "utc", "", 3, None):
        report["date_zone"] = bad
        assert _errors(report), bad
    del report["date_zone"]
    assert _errors(report)                         # the member is required


def test_the_lines_to_look_at_carry_how_many_lines_they_leave_out(report):
    assert report["unpriced"]["lines_not_shown"] == 0 and _errors(report) == []
    report["unpriced"]["lines_not_shown"] = 7
    assert _errors(report) == []
    for bad in (-1, "7", 1.5, None):
        report["unpriced"]["lines_not_shown"] = bad
        assert _errors(report), bad
    del report["unpriced"]["lines_not_shown"]
    assert _errors(report)


def test_findings_not_shown_is_a_required_count(report):
    assert report["findings_not_shown"] == 0 and _errors(report) == []
    for bad in (-1, "0", 1.5, None):
        report["findings_not_shown"] = bad
        assert _errors(report), bad
    del report["findings_not_shown"]
    assert _errors(report)


def test_a_finding_with_no_file_validates_and_a_file_name_with_a_control_character_does_not(report):
    report["findings_all"] = [{"id": "R-1", "name": "n", "severity": "low", "category": "c", "section": "mcp_servers",
                               "file": None, "line": None, "fix_key": None, "fix": None, "refs": []}]
    assert _errors(report) == []
    report["findings_all"][0]["file"] = "a\tb.md"
    assert _errors(report)


def test_a_report_carries_how_it_was_made_and_the_schema_names_each_member(report):
    for member in ("graded_folder", "rule_set_digest", "rule_set_flags", "date_given_by_hand"):
        assert member in report and member in SCHEMA["properties"]
    assert _errors(report) == []


@pytest.mark.parametrize("change", [
    lambda d: d["graded_folder"].__setitem__("commit", "abc"),
    lambda d: d["graded_folder"].__setitem__("state", "maybe"),
    lambda d: d["graded_folder"].__setitem__("words", "Looks fine."),
    lambda d: d["graded_folder"].__setitem__("extra", 1),
    lambda d: d.__setitem__("rule_set_digest", "z" * 64),
    lambda d: d["rule_set_flags"].__setitem__("fail_below", "G"),
    lambda d: d["rule_set_flags"].__setitem__("exclude", ["a\nb"]),
    lambda d: d["rule_set_flags"].__setitem__("exclude", ["x"] * 21),
    lambda d: d["rule_set_flags"].__setitem__("no_machine", "yes"),
    lambda d: d["rule_set_flags"].__setitem__("extra", 1),
    lambda d: d.__setitem__("date_given_by_hand", "yes"),
])
def test_a_changed_how_it_was_made_member_is_refused(report, change):
    change(report)
    assert _errors(report)
