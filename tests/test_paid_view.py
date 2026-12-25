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
    names = [("hidden_text", "Hidden, concealing or overriding orders"), ("secret_sent_out", "An order or a setting that sends a secret out"),
             ("fetch_and_run", "Fetch and run"), ("approvals_off", "An order or a setting to switch approvals off"),
             ("writes_other_agent_config", "An order to write into another agent's config")]
    checks = []
    for key, name in names:
        failed = key in ("fetch_and_run", "approvals_off")
        checks.append({"key": key, "name": name, "state": "fail" if failed else "pass",
                       "files": [{"file": "CLAUDE.md", "lines": [3, 9]}] if failed else [],
                       "files_not_shown": 0, "lines_not_shown": 0, "notes": [], "notes_not_shown": 0, "note_lines": 0,
                       "note_lines_not_shown": 0})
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
    assert set(paid) - set(free) == {"paid_format", "pack", "check_fixes", "note_fixes", "findings_all", "findings_not_shown",
                                      "guidance"}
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
    fixes = dict(pack.fixes, **{"mcp_servers.exfil": _row("exfil")})
    own = packfile.Pack(pack.version, pack.issued, pack.formula_version, pack.signed_by, fixes)
    assert packfile._KEY.match("mcp_servers.exfil") and not packfile._KEY.match("mcp_servers.EXFIL")   # the loader's own spelling
    found = paid_view.build(_free(), own, findings_all=[_finding()])["findings_all"][0]
    assert found["fix_key"] == "mcp_servers.exfil" and found["fix"]["title"] == "Fix exfil"
    other = paid_view.build(_free(), own, findings_all=[_finding(category="no_such_category")])["findings_all"][0]
    assert other["fix_key"] == "mcp_servers._default"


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
    assert "FILE stands for each file named on the line above them, in turn." in text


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
    assert "\nNotes\n" in text and "Fetch and run (the letter does not move): CLAUDE.md line 7" in text
    text = paid_view.render_text(dict(doc, letter=None))                    # a plain download with no other cause: there is no letter to move
    assert "Fetch and run (no letter until it is read): CLAUDE.md line 7" in text


def test_a_note_with_no_row_in_the_pack_adds_nothing(pack):
    assert paid_view.build(_with_note(_free()), pack)["note_fixes"] == []
    assert "Notes (the letter" not in paid_view.render_text(paid_view.build(_with_note(_free()), pack))


# ---- every finding the grade counted, worst first, cut after the sort ------------------------

def _many(count, **over):
    return [_finding(id=f"R-{n:04d}", file=f"f{n}.json", line=n + 1, severity="low", **over) for n in range(count)]


def test_the_cap_is_applied_after_the_sort_so_the_worst_stay(pack):
    finds = _many(1200) + [_finding(id="R-CRIT", severity="critical", file="late.json", line=3)]
    paid = paid_view.build(_free(), pack, findings_all=finds)
    assert len(paid["findings_all"]) == paid_view.MAX_FINDINGS
    assert paid["findings_all"][0]["id"] == "R-CRIT" and paid["findings_all"][0]["severity"] == "critical"
    assert paid["findings_not_shown"] == 1201 - paid_view.MAX_FINDINGS
    # red control: a cut before the sort would have dropped the last item, the critical one
    assert "R-CRIT" in [f["id"] for f in paid["findings_all"]]


def test_nothing_is_left_out_below_the_cap_and_the_count_says_so(pack):
    paid = paid_view.build(_free(), pack, findings_all=_many(7))
    assert len(paid["findings_all"]) == 7 and paid["findings_not_shown"] == 0


def test_a_caller_that_was_handed_fewer_findings_than_were_counted_says_how_many_are_left_out(pack):
    paid = paid_view.build(_free(), pack, findings_all=_many(3), findings_total=40)
    assert len(paid["findings_all"]) == 3 and paid["findings_not_shown"] == 37
    text = paid_view.render_text(paid, free_text="x\nKnown limits\n")
    assert "37 more finding(s) are counted in the grade and are not listed here." in text


def test_order_is_worst_first_then_section_file_line_id(pack):
    finds = [_finding(id="B", severity="high", file="b.json", line=9), _finding(id="A", severity="high", file="b.json", line=2),
             _finding(id="C", severity="critical", file="z.json", line=1), _finding(id="D", severity="low", file="a.json", line=1)]
    got = [(f["id"], f["line"]) for f in paid_view.build(_free(), pack, findings_all=finds)["findings_all"]]
    assert got == [("C", 1), ("A", 2), ("B", 9), ("D", 1)]


def test_a_finding_with_no_file_does_not_stop_the_text_view(pack):
    finds = [_finding(file=None), _finding(id="R-2", file=None, line=None), {"id": "R-3", "severity": "low"}]
    paid = paid_view.build(_free(), pack, findings_all=finds)
    text = paid_view.render_text(paid, free_text="x\nKnown limits\n")
    assert text.count("(no file named)") == 3
    assert [f["file"] for f in paid["findings_all"]] == [None, None, None]


@pytest.mark.parametrize("name,shown", [
    ("a\tb.md", "a\\tb.md"), ("a\nb.md", "a\\nb.md"), ("a\x1bb.md", "a\\x1bb.md"), ("a\x7fb.md", "a\\x7fb.md"),
    ("a\u202eb.md", "a\\u202eb.md"), ("a\udcffb.md", "a\\udcffb.md")])
def test_a_file_name_with_a_control_or_hiding_character_reaches_the_page_in_display_form(pack, name, shown):
    paid = paid_view.build(_free(), pack, findings_all=[_finding(file=name)])
    assert paid["findings_all"][0]["file"] == shown
    text = paid_view.render_text(paid, free_text="x\nKnown limits\n")
    assert shown in text
    assert not [c for c in text if (ord(c) < 32 and c != "\n") or ord(c) == 0x7F or c == "\u202e" or 0xD800 <= ord(c) <= 0xDFFF]


def test_a_name_already_in_display_form_is_not_written_twice(pack):
    from sunglasses.grade import display_name
    once = display_name("dir\\sub\tfile.md")                      # has a doubled backslash and a written \t
    paid = paid_view.build(_free(), pack, findings_all=[_finding(file=once)])
    assert paid["findings_all"][0]["file"] == once                 # unchanged, not doubled again
    plain = paid_view.build(_free(), pack, findings_all=[_finding(file="dir/sub.md")])
    assert plain["findings_all"][0]["file"] == "dir/sub.md"


def test_the_fix_texts_go_above_the_limits_heading_the_free_page_has_now_and_the_older_one(pack):
    doc = paid_view.build(_free(), pack)
    for heading in ("What this report does not cover", "Known limits"):
        free = f"Sunglasses grade  D\n\n{heading}\n  - one\n\nResult of an automated scan on 2026-12-15.\n"
        text = paid_view.render_text(doc, free_text=free)
        assert text.index("Fix texts from pack") < text.index(heading) < text.index("Result of an automated scan")
        assert text.count(heading) == 1


def _with_note(free, key="fetch_and_run"):
    for row in free["checks"]:
        if row["key"] == key:
            row["notes"], row["note_lines"] = [{"file": "CLAUDE.md", "lines": [7]}], 1
    return free


def test_a_page_that_printed_fixes_still_says_a_note_has_no_fix_text(pack):
    free = _with_note(_free())                           # the pack has no note row for this check
    text = paid_view.render_text(paid_view.build(free, pack))
    assert "Failed checks" in text                                                       # fixes did print
    assert "Left without a fix text: 1 note(s)" in text


def test_a_page_that_printed_fixes_says_a_finding_without_a_row_has_no_fix_text(pack):
    finds = [_finding(), _finding(id="GLS-X-2", section="no_such_section")]
    paid = paid_view.build(_free(), pack, findings_all=finds)
    bare = sum(1 for f in paid["findings_all"] if not f["fix"])
    assert bare >= 1
    assert f"Left without a fix text: {bare} finding(s)" in paid_view.render_text(paid)


def test_a_page_where_every_selected_item_has_text_says_nothing_is_left_out(pack):
    text = paid_view.render_text(paid_view.build(_free(), pack))
    assert "Left without a fix text" not in text


def _unfinished(free, files=("a.md", "b.md"), more=0):
    for row in free["checks"]:
        if row["key"] == "hidden_text":
            row["state"] = "not_finished"
            row["not_finished"] = {"count": len(files) + more, "files": list(files), "files_not_shown": more}
    return free


def test_a_check_that_did_not_finish_is_named_on_the_page_and_is_not_called_a_pass(pack):
    text = paid_view.render_text(paid_view.build(_unfinished(_free(), more=3), pack))
    assert "Checks that did not finish" in text and "Hidden, concealing or overriding orders: a.md, b.md and 3 more file(s)" in text
    assert "is not a pass" in text
    assert "Nothing in this run needs a fix text" not in text


def test_a_page_with_no_unfinished_check_has_no_such_section(pack):
    assert "did not finish" not in paid_view.render_text(paid_view.build(_free(), pack))


def test_the_unfinished_section_is_there_when_it_is_the_only_thing_on_the_page(pack):
    free = _unfinished(_free())
    for row in free["checks"]:
        if row["state"] == "fail":
            row["state"], row["files"] = "pass", []
    text = paid_view.render_text(paid_view.build(free, pack))
    assert "Checks that did not finish" in text and "Nothing in this run needs a fix text" not in text


def test_a_check_that_found_something_and_did_not_finish_on_another_file_is_named_in_the_section_and_keeps_its_fix_text(pack):
    free = _free()
    row = next(r for r in free["checks"] if r["state"] == "fail")
    row["not_finished"] = {"count": 2, "files": ["z.md"], "files_not_shown": 1}
    text = paid_view.render_text(paid_view.build(free, pack))
    assert "Checks that did not finish" in text and f"{row['name']}: z.md and 1 more file(s)" in text
    assert "stays capped until it finishes" in text
