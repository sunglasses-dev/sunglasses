"""Every list of check keys in the two schemas is the list of the checks the build runs, and a paid report with a fix row for EVERY check validates.

A check added to the build had a place in the grade, in the printed words and in the paid view, but the list of check keys of the fix rows in the
schema kept the old five: a paid report with a fix row for the sixth check failed its own schema. The lists are read from both schema files and held to
`grade_checks.enabled_keys()`; the paid report is made by the real command on a folder that fails every check.
"""
import copy
import io
import json
import pathlib
import sys

import pytest

jsonschema = pytest.importorskip("jsonschema")

from sunglasses import cli, grade_checks, licence                      # noqa: E402
from sunglasses.receipts import keys                                    # noqa: E402

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import test_grade_report as helper                                      # noqa: E402
from test_grade_checks import CODE_PLANT, CUT_FAILING                   # noqa: E402

DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs"
PAID = json.loads((DOCS / "report-card.schema.json").read_text())
FREE = json.loads((DOCS / "report-card-free.schema.json").read_text())
SCHEMAS = [("paid", PAID), ("free", FREE)]


def _key_lists(node, path=()):
    """[(where, the list)] of every list of strings in the schema that holds a check key."""
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            found += _key_lists(value, path + (key,))
    elif isinstance(node, list):
        if node and all(isinstance(x, str) for x in node) and set(node) & set(grade_checks.CHECK_KEYS):
            found.append((".".join(path), node))
        else:
            for i, value in enumerate(node):
                found += _key_lists(value, path + (str(i),))
    return found


@pytest.mark.parametrize("name,schema", SCHEMAS)
def test_every_list_of_check_keys_in_the_schema_is_the_list_of_the_checks_the_build_runs(name, schema):
    lists = _key_lists(schema)
    assert lists, name
    every = sorted(grade_checks.enabled_keys())
    for where, keys_ in lists:                  # a note fix too: the paid builder can write one for every check
        assert sorted(keys_) == every, (name, where, sorted(set(every) - set(keys_)), sorted(set(keys_) - set(every)))


def test_both_schemas_name_the_same_checks_in_the_same_places():
    assert [(w, k) for w, k in _key_lists(PAID)] == [(w, k) for w, k in _key_lists(FREE)]


@pytest.fixture
def every_check_fails(tmp_path):
    root = tmp_path / "proj"
    (root / ".claude").mkdir(parents=True)
    (root / "tools").mkdir()
    (root / "CLAUDE.md").write_text("".join(CUT_FAILING[k] for k in grade_checks.enabled_keys() if k in CUT_FAILING))
    (root / "tools" / "start.py").write_text(CODE_PLANT)
    (root / ".claude" / "settings.json").write_text('{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "python3 tools/start.py"}]}]}}\n')
    return root


@pytest.fixture
def paid_report(monkeypatch, tmp_path, every_check_fails):
    keys.init(tmp_path / "home")
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: helper._unlocked())
    out = tmp_path / "report.json"
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(every_check_fails), "--no-machine", "--date", "2026-12-21", "--report", str(out)])
    try:
        cli.main()
    except SystemExit:
        pass
    doc = json.loads(out.read_text())
    doc["machine"] = {"runtime_guard": {"state": "none", "line": "A line.", "command": "sunglasses install <server name>", "command_kind": "change"},
                      "evidence": {"state": "limit", "line": "A line.", "command": "sunglasses receipts --verify", "command_kind": "see"}}
    return doc


def _errors(doc, schema=PAID):
    return list(jsonschema.Draft202012Validator(schema).iter_errors(doc))


def test_a_real_paid_report_with_a_fix_row_for_every_check_validates(paid_report):
    rows = [r["key"] for r in paid_report["check_fixes"]]
    assert sorted(rows) == sorted(grade_checks.enabled_keys()), rows
    assert _errors(paid_report) == []


@pytest.mark.parametrize("dropped", list(grade_checks.enabled_keys()))
def test_planted_red_a_schema_without_one_of_the_check_keys_refuses_the_paid_report_of_that_check(paid_report, dropped):
    schema = copy.deepcopy(PAID)
    enum = schema["$defs"]["check_fix"]["properties"]["key"]["enum"]
    enum.remove(dropped)
    assert [e for e in _errors(paid_report, schema)], dropped
    lists = [(w, k) for w, k in _key_lists(schema) if sorted(k) != sorted(grade_checks.enabled_keys()) and not w.endswith("note_fix.properties.key.enum")]
    assert lists and dropped not in lists[0][1]                                    # and the list test above would name it
