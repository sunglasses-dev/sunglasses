"""One display routine and one length for every string a scan supplies, and one number for each limit the schemas and the writers share."""
import io
import json
import pathlib
import sys

import pytest

jsonschema = pytest.importorskip("jsonschema")

from sunglasses import cli, grade, licence, packfile, signed_json         # noqa: E402
from sunglasses.receipts import keys                                      # noqa: E402

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import test_grade_report as helper                                        # noqa: E402
from test_grade_report import project                                     # noqa: E402,F401
from test_grade import live_run_with_scan                                  # noqa: E402

DOCS = pathlib.Path(__file__).parent.parent / "docs"
PAID = json.loads((DOCS / "report-card.schema.json").read_text())
FREE = json.loads((DOCS / "report-card-free.schema.json").read_text())
V_PAID = jsonschema.Draft202012Validator(PAID)
V_FREE = jsonschema.Draft202012Validator(FREE)
CAP = grade.MAX_SCAN_TEXT


def _caps(schema):
    d = schema["$defs"]
    got = {}
    for where in ("top_finding", "full_finding"):
        for name in ("id", "name", "category"):
            got[f"{where}.{name}"] = d[where]["properties"][name]["maxLength"]
    for name in ("id", "name"):
        got[f"scan_ref.{name}"] = d["scan_ref"]["properties"][name]["maxLength"]
    return got


# ---- the number is written once -------------------------------------------------------------------------------------

@pytest.mark.parametrize("schema", [PAID, FREE], ids=["paid", "free"])
def test_every_scan_text_limit_in_the_schemas_is_the_one_number_the_grade_cuts_at(schema):
    assert set(_caps(schema).values()) == {CAP}
    assert schema["$defs"]["full_finding"]["properties"]["refs"]["items"] == {"$ref": "#/$defs/scan_ref"}


def test_the_pack_version_limit_in_the_paid_schema_is_the_one_number_the_loader_refuses_at():
    assert PAID["properties"]["pack"]["properties"]["pack_version"]["maxLength"] == packfile.MAX_PACK_VERSION


@pytest.mark.parametrize("schema", [PAID, FREE], ids=["paid", "free"])
def test_no_string_in_a_schema_may_be_longer_than_a_signed_document_allows(schema):
    found = []

    def walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("maxLength"), int):
                found.append(node["maxLength"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(schema)
    assert found and max(found) <= signed_json.MAX_STRING


def test_the_free_schema_says_the_same_sentence_as_the_paid_one():
    for schema in (PAID, FREE):
        assert "no matched-text field is copied; names and ids come from the scan as given" in schema["description"]


# ---- the routine ------------------------------------------------------------------------------------------------------

def test_a_string_of_exactly_the_limit_is_unchanged_and_one_more_is_cut_to_the_limit():
    fits, over = "a" * CAP, "a" * (CAP + 1)
    assert grade.scan_text(fits) == fits
    cut = grade.scan_text(over)
    assert len(cut) == CAP and cut.endswith("…") and cut[:-1] == "a" * (CAP - 1)


def test_control_and_direction_characters_are_spelled_out_before_the_cut():
    assert grade.scan_text("a\nb‮c") == "a\\nb\\u202ec"
    escaped = grade.scan_text("\n" * CAP)
    assert len(escaped) == CAP and escaped.startswith("\\n")             # the cut is on what is printed, not on the raw text


def test_a_destination_the_command_prints_back_goes_through_the_same_routine_with_its_own_limit():
    assert grade.shown_path("a\tb") == "a\\tb"
    long = "x" * (grade.MAX_SHOWN_PATH + 5)
    assert len(grade.shown_path(long)) == grade.MAX_SHOWN_PATH


# ---- through the whole command, either side of the limit ---------------------------------------------------------------------

def _scan(tmp_path, rule_id, name="a rule", category="prompt_injection"):
    scan = {"files_scanned": 1, "files_incomplete": 0, "file_results": [
        {"file": ".mcp.json", "decision": "block", "threats": 1,
         "findings": [{"id": rule_id, "name": name, "severity": "high", "category": category, "matched_text": "x", "line": 1}]}]}
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(scan))
    return path


def _command(monkeypatch, tmp_path, *argv, state=None):
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: state or helper._unlocked())
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", *argv])
    try:
        cli.main()
    except SystemExit:
        pass
    return out.getvalue() + err.getvalue()


@pytest.mark.parametrize("length", [CAP - 1, CAP, CAP + 1, 5 * CAP])
def test_an_id_name_and_category_on_either_side_of_the_limit_give_files_that_validate_and_never_exceed_it(monkeypatch, tmp_path, length):
    keys.init(tmp_path / "home")
    scan = _scan(tmp_path, "R" * length, name="N" * length, category="c" * length)
    report = tmp_path / "report.json"
    free = _command(monkeypatch, tmp_path, live_run_with_scan(monkeypatch, tmp_path, scan), "--no-machine", "--date", "2026-12-15", "--json", state=helper._locked())
    said = _command(monkeypatch, tmp_path, live_run_with_scan(monkeypatch, tmp_path, scan), "--no-machine", "--date", "2026-12-15", "--report", str(report))
    assert report.exists(), said[-400:]
    paid = json.loads(report.read_text())
    assert [e.message[:80] for e in V_PAID.iter_errors(paid)] == []
    assert [e.message[:80] for e in V_FREE.iter_errors(json.loads(free))] == []
    for entry in paid["findings_all"]:
        assert len(entry["id"]) <= CAP and len(entry["name"]) <= CAP and len(entry["category"]) <= CAP
    assert (paid["findings_all"][0]["id"] == "R" * length) == (length <= CAP)


def test_an_id_with_control_characters_is_spelled_out_in_the_json_the_text_and_the_file(monkeypatch, tmp_path):
    keys.init(tmp_path / "home")
    scan = _scan(tmp_path, "GLS-\x1b[31m-X", name="bad\nname‮", category="cat\x07")
    report = tmp_path / "report.json"
    text = _command(monkeypatch, tmp_path, live_run_with_scan(monkeypatch, tmp_path, scan), "--no-machine", "--date", "2026-12-15", "--report", str(report))
    assert "\x1b" not in text and "‮" not in text and "\x07" not in text
    body = report.read_text()
    paid = json.loads(body)
    shown = paid["findings_all"][0]
    assert "\x1b" not in shown["id"] and "\n" not in shown["name"] and "‮" not in shown["name"] and "\x07" not in shown["category"]
    assert [e.message[:80] for e in V_PAID.iter_errors(paid)] == []


def test_a_badge_name_with_a_control_character_is_printed_spelled_out(monkeypatch, tmp_path, project):
    badge = tmp_path / "b\x1b[31m.svg"
    text = _command(monkeypatch, tmp_path, str(project), "--no-machine", "--date", "2026-12-15", "--badge", str(badge), state=helper._locked())
    assert "\x1b" not in text and "Badge written to" in text and "\\x1b" in text


def test_a_report_name_with_a_control_character_is_printed_back_spelled_out(monkeypatch, tmp_path, project):
    keys.init(tmp_path / "home")
    name = "r\x1b[31m.json"
    text = _command(monkeypatch, tmp_path, str(project), "--no-machine", "--date", "2026-12-15", "--report", str(tmp_path / name))
    shown = [line for line in text.splitlines() if line.startswith("Report written to")]
    assert shown and "\x1b" not in text.replace("\\x1b", "") and "\\x1b" in shown[0]


def test_the_framework_references_of_a_finding_go_through_the_routine_and_the_cut():
    from sunglasses import paid_view
    raw = {"id": "X", "name": "n", "severity": "low", "category": "c", "section": "mcp_servers", "file": ".mcp.json", "line": 1,
           "taxonomy": {"owasp_llm_top10": [{"id": "L\x1bX" + "9" * 300, "name": "n\u202e" + "m" * 300}]}}
    ref = paid_view._finding(raw, helper._pack())["refs"][0]
    assert "\x1b" not in ref["id"] and "\u202e" not in ref["name"] and len(ref["id"]) == CAP and len(ref["name"]) == CAP


# ---- the pack version limit, either side ---------------------------------------------------------------------------------------------

def test_the_loader_takes_a_pack_version_at_the_limit_and_refuses_one_more():
    import copy
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from sunglasses.receipts import wire
    private = ed25519.Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    fp = wire.key_fingerprint(public)
    row = lambda k: {"title": f"Fix {k}", "why": f"Why {k}", "steps": [f"Step {k}"], "check": f"Check {k}",
                     "verified_on": "2026-12-12", "refs": []}

    def make(version):
        body = {"pack_format": 1, "pack_version": version, "grade_formula_version": grade.FORMULA_VERSION,
                "issued": "2026-12-15", "signed_by": fp, "fixes": {k: row(k) for k in packfile.required_keys()}}
        body["signature"] = private.sign(packfile.signing_bytes(body)).hex()
        return packfile.verify_pack(json.dumps(body).encode(), trusted=[(fp, public.hex())])
    assert make("v" * packfile.MAX_PACK_VERSION).version == "v" * packfile.MAX_PACK_VERSION
    with pytest.raises(packfile.PackRefused) as caught:
        make("v" * (packfile.MAX_PACK_VERSION + 1))
    assert caught.value.code == "PACK_SHAPE"


# ---- a file name the scan supplied is escaped and cut like every other string it supplies

def _saved_scan_with_a_long_file_name(tmp_path, name):
    import test_grade
    path = tmp_path / "long.json"
    path.write_text(json.dumps(test_grade._scan((name, [("M-1", "high")]))))
    return path


def test_a_finding_file_name_in_a_saved_scan_is_cut_and_the_report_still_validates_signs_and_verifies(monkeypatch, tmp_path):
    import test_grade_report as helper
    import test_report_schema_files as schema_files
    from sunglasses import attest
    from sunglasses.receipts import keys
    keys.init(tmp_path / "home")
    long_name = "d/" * 9000 + ".mcp.json"                                               # a relative path well past the schema's own limit
    saved = _saved_scan_with_a_long_file_name(tmp_path, long_name)
    report = tmp_path / "r.json"
    code, out, err = helper._run(monkeypatch, tmp_path, helper._unlocked(), live_run_with_scan(monkeypatch, tmp_path, saved), "--no-machine", "--date", "2026-12-15",
                                 "--report", str(report))
    assert report.exists() and (code or 0) in (0, 1, 3), (code, err[-200:])
    doc = json.loads(report.read_text())
    names = [f["file"] for f in doc["findings_all"]]
    assert names and all(len(n) <= grade.MAX_SCAN_TEXT for n in names) and names[0].endswith("…")
    assert schema_files._errors(schema_files.V_PAID, doc) == []
    assert attest.verify_report(report.read_bytes(), key_fp=doc["attestation"]["signer_fp"]).holds
    assert long_name not in report.read_text() and long_name not in out


def test_a_short_finding_file_name_is_shown_whole_and_a_control_name_with_a_tab_is_escaped_not_cut(monkeypatch, tmp_path):
    import test_grade_report as helper
    saved = _saved_scan_with_a_long_file_name(tmp_path, "a\t/.mcp.json")
    code, out, err = helper._run(monkeypatch, tmp_path, helper._locked(), live_run_with_scan(monkeypatch, tmp_path, saved), "--no-machine", "--date", "2026-12-15", "--json")
    names = [f["file"] for f in json.loads(out)["top_findings"]]
    assert names == ["a\\t/.mcp.json"]
