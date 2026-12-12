"""test_paid_view.py: the paid document built from a free grade document and a pack.

The free document used here has the shape `sunglasses grade --json` writes: five
check rows, a machine block, the top findings. Nothing here reads a file or the
network.
"""
import copy
import json
import pathlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from sunglasses import attest, packfile, paid_view, signed_json
from sunglasses.receipts import keys, wire

TREE = pathlib.Path(__file__).resolve().parents[1]
SENTINEL = "SENTINEL-matched-text-0123"


def _row(label, refs=()):
    return {"title": f"Fix {label}", "why": f"Why {label}", "steps": [f"First {label}", f"Second {label}"],
            "check": f"Check {label}", "verified_on": "2026-12-12", "refs": list(refs)}


@pytest.fixture
def pack():
    private = ed25519.Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    fp = wire.key_fingerprint(public)
    body = {"pack_format": 1, "pack_version": "2026.12.15", "grade_formula_version": 1,
            "issued": "2026-12-15", "signed_by": fp,
            "fixes": {k: _row(k) for k in packfile.required_keys()}}
    body["signature"] = private.sign(packfile.signing_bytes(body)).hex()
    return packfile.verify_pack(json.dumps(body).encode(), trusted=[(fp, public.hex())])


def _free():
    names = [("hidden_text", "Hidden text"), ("secret_sent_out", "A secret sent out"),
             ("fetch_and_run", "Fetch and run"), ("approvals_off", "Approvals switched off"),
             ("writes_other_agent_config", "Writes into another agent's config")]
    checks = []
    for key, name in names:
        failed = key in ("fetch_and_run", "approvals_off")
        checks.append({"key": key, "name": name, "state": "fail" if failed else "pass",
                       "files": [{"file": "CLAUDE.md", "lines": [3, 9]}] if failed else [],
                       "notes": [], "note_lines": 0})
    return {"grade_format": 2, "letter": "D", "score": 72, "capped_by": "failed_check",
            "date": "2026-12-15", "tool_version": "0.6.37", "formula_version": 2,
            "input_digest": "a" * 64, "known_limits": ["Only the files named by the path rules are read."],
            "checks": checks,
            "machine": {"runtime_guard": {"state": "none", "line": "x", "command": None, "command_kind": None},
                        "evidence": {"state": "verified", "line": "y", "command": None, "command_kind": None}},
            "top_findings": []}


def _finding(**over):
    base = {"id": "GLS-X-1", "name": "Example", "severity": "high", "category": "exfiltration",
            "section": "mcp_servers", "file": ".mcp.json", "line": 4, "matched_text": SENTINEL,
            "shown_text": SENTINEL, "taxonomy": {"owasp_llm_top10": [{"id": "LLM02", "name": "Sensitive Information Disclosure"}]}}
    base.update(over)
    return base


def test_free_document_is_kept_exactly_and_inputs_are_not_changed(pack):
    free, finds = _free(), [_finding()]
    before = (copy.deepcopy(free), copy.deepcopy(finds))
    paid = paid_view.build(free, pack, findings_all=finds)
    assert (free, finds) == before
    assert {k: paid[k] for k in free} == free
    assert set(paid) - set(free) == {"paid_format", "pack", "check_fixes", "note_fixes", "findings_all", "guidance"}
    assert paid["pack"] == {"pack_version": "2026.12.15", "signed_by": pack.signed_by}


def test_only_failed_checks_get_a_fix_and_it_is_the_checks_own_row(pack):
    paid = paid_view.build(_free(), pack)
    assert [c["key"] for c in paid["check_fixes"]] == ["fetch_and_run", "approvals_off"]
    for item in paid["check_fixes"]:
        assert item["fix_key"] == "instructions_skills." + item["key"]
        assert item["fix"]["title"] == "Fix instructions_skills." + item["key"]
        assert item["files"] == [{"file": "CLAUDE.md", "lines": [3, 9]}]


def test_a_check_the_pack_has_no_row_for_is_carried_with_no_fix(pack):
    thin = packfile.Pack(pack.version, pack.issued, pack.formula_version, pack.signed_by,
                         {k: v for k, v in pack.fixes.items() if k != "instructions_skills.fetch_and_run"})
    item = paid_view.build(_free(), thin)["check_fixes"][0]
    assert item["key"] == "fetch_and_run" and item["fix_key"] is None and item["fix"] is None


def test_machine_guidance_only_for_states_with_a_row(pack):
    paid = paid_view.build(_free(), pack)
    assert [(g["section"], g["state"], g["fix_key"]) for g in paid["guidance"]] == \
        [("runtime_guard", "none", "runtime_guard.none")]        # evidence "verified" has no row, and needs none
    assert paid_view.build({**_free(), "machine": None}, pack)["guidance"] == []


def test_findings_fall_back_to_the_section_default_and_never_carry_matched_text(pack):
    paid = paid_view.build(_free(), pack, findings_all=[
        _finding(),
        _finding(id="B", category="no_such_category", section="agent_configs", file=".claude/settings.json", line=None),
        _finding(id="C", section="instructions_skills", file="CLAUDE.md", severity="medium")])
    by_id = {f["id"]: f for f in paid["findings_all"]}
    assert by_id["GLS-X-1"]["fix_key"] == "mcp_servers._default"
    assert by_id["B"]["fix_key"] == "agent_configs._default" and by_id["B"]["line"] is None
    assert by_id["C"]["fix_key"] is None and by_id["C"]["fix"] is None     # the five checks cover this section
    assert by_id["GLS-X-1"]["refs"] == [{"framework": "owasp_llm_top10", "id": "LLM02",
                                          "name": "Sensitive Information Disclosure"}]
    assert SENTINEL not in json.dumps(paid) and "matched_text" not in json.dumps(paid)
    assert [f["severity"] for f in paid["findings_all"]] == ["high", "high", "medium"]


def test_a_profile_row_beats_the_default(pack):
    fixes = dict(pack.fixes, **{"mcp_servers.EXFIL": _row("exfil")})
    own = packfile.Pack(pack.version, pack.issued, pack.formula_version, pack.signed_by, fixes)
    found = paid_view.build(_free(), own, findings_all=[_finding()])["findings_all"][0]
    assert found["fix_key"] == "mcp_servers.EXFIL" and found["fix"]["title"] == "Fix exfil"


def test_same_inputs_same_bytes_whatever_the_input_order(pack):
    finds = [_finding(id=str(i), file=f"f{i}.json") for i in range(5)]
    a = signed_json.encode(paid_view.build(_free(), pack, findings_all=finds))
    b = signed_json.encode(paid_view.build(_free(), pack, findings_all=list(reversed(finds))))
    assert a == b


def test_the_paid_document_signs_and_verifies_and_a_changed_fix_breaks_it(pack, tmp_path):
    keys.init(tmp_path)
    paid = paid_view.build(_free(), pack, findings_all=[_finding()])
    signed = attest.sign_report(paid, tmp_path, date="2026-12-15", tool_version="0.6.37", formula_version=2,
                                licence_ref="lic-1")
    assert attest.verify_report(json.dumps(signed).encode()).holds
    signed["check_fixes"][0]["fix"]["steps"][0] = "Run something else"
    assert attest.verify_report(json.dumps(signed).encode()).holds is False


def test_the_text_view_has_the_fix_and_nothing_from_a_scanned_file(pack):
    text = paid_view.render_text(paid_view.build(_free(), pack, findings_all=[_finding()]))
    assert "Fix instructions_skills.fetch_and_run" in text and "CLAUDE.md line 3, 9" in text
    assert "References:" not in text          # the fixture rows carry no refs, so none are printed
    assert SENTINEL not in text
    for word in ("au" + "dit", "certified", "assess" + "ment"):
        assert word not in text.lower()


def test_a_reserved_member_in_the_free_document_is_refused(pack):
    with pytest.raises(ValueError):
        paid_view.build({**_free(), "attestation": {}}, pack)


def test_no_network_or_file_module_is_imported():
    source = (TREE / "sunglasses" / "paid_view.py").read_text(encoding="utf-8")
    for name in ("socket", "urllib", "http", "requests", "open(", "subprocess", "datetime", "time."):
        assert name not in source, name


def test_references_print_as_one_short_line_of_ids(pack):
    doc = paid_view.build(_free(), pack)
    refs = [{"framework": "owasp_llm_top10", "id": "LLM05", "name": "Improper Output Handling"},
            {"framework": "owasp_llm_top10", "id": "LLM06", "name": "Excessive Agency"},
            {"framework": "mitre_atlas", "id": "AML.T0053", "name": "AI Agent Tool Invocation"},
            {"framework": "nist_ai", "id": "NIST AI 600-1 2.9", "name": "Information Security"}]
    doc["check_fixes"][0]["fix"]["refs"] = refs
    text = paid_view.render_text(doc)
    line = [ln for ln in text.splitlines() if ln.strip().startswith("References:")]
    assert line == ["    References: OWASP: LLM05, LLM06  |  MITRE ATLAS: AML.T0053  |  NIST AI 600-1 2.9"]
    assert "Information Security" not in text and "Excessive Agency" not in text


def test_with_the_free_text_the_page_keeps_the_free_view_and_puts_fixes_before_the_limits(pack):
    doc = paid_view.build(_free(), pack)
    free = "Sunglasses grade  D\n\nCoverage  read: x.\n\nKnown limits\n  - one\n\nResult of an automated scan on 2026-12-15.\n"
    text = paid_view.render_text(doc, free_text=free)
    assert text.startswith("Sunglasses grade  D") and "Coverage  read: x." in text
    assert text.index("Fix texts from pack") < text.index("Known limits") < text.index("Result of an automated scan")
    assert text.count("Known limits") == 1
    assert "FILE is the file named on the line above them" in text


def test_a_clean_run_says_no_fix_text_is_needed(pack):
    free = _free()
    for check in free["checks"]:
        check.update(state="pass", files=[])
    free["machine"] = None
    text = paid_view.render_text(paid_view.build(free, pack))
    assert "Nothing in this run needs a fix text." in text


def _with_note(free):
    free["checks"][2].update(notes=[{"file": "CLAUDE.md", "lines": [7]}], note_lines=1)
    return free


def test_a_note_gets_its_fix_text_when_the_pack_has_a_row_for_it(pack):
    rows = dict(pack.fixes)
    rows["instructions_skills.note_fetch_and_run"] = _row("note_fetch_and_run")
    with_note = type(pack)(pack.version, pack.issued, pack.formula_version, pack.signed_by, rows)
    doc = paid_view.build(_with_note(_free()), with_note)
    item = doc["note_fixes"][0]
    assert (item["key"], item["fix_key"]) == ("fetch_and_run", "instructions_skills.note_fetch_and_run")
    assert item["files"] == [{"file": "CLAUDE.md", "lines": [7]}] and item["fix"]["title"].startswith("Fix ")
    text = paid_view.render_text(doc)
    assert "Notes (the letter does not move)" in text and "Fetch and run: CLAUDE.md line 7" in text


def test_a_note_with_no_row_in_the_pack_adds_nothing(pack):
    assert paid_view.build(_with_note(_free()), pack)["note_fixes"] == []
    assert "Notes (the letter" not in paid_view.render_text(paid_view.build(_with_note(_free()), pack))
