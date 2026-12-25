"""The grade text names a match of the pattern scan as a pattern match, with no severity word, and lists it once. The JSON keeps every field."""
from sunglasses import grade


def _doc(line=3):
    found = {"id": "GLS-TEST-1", "name": "A rule title", "category": "c", "severity": "critical", "line": line, "matched_text": "x"}
    scan = {"files_scanned": 3, "files_incomplete": 0, "file_results": [{"file": ".claude/settings.json", "decision": "block", "threats": 1, "findings": [found]}]}
    note = [{"id": "TOOL-SERVER-UNPINNED", "name": "A note of the grade", "severity": "review", "file": ".mcp.json", "line": 2}]
    return grade.grade(scan, {"guard": "verified", "evidence": "verified"}, date="2026-12-22", tool_version="0.6.38",
                       staged={"agent_configs": 2, "instructions_skills": 0, "mcp_servers": 1}, checks={key: {} for key in grade.CHECK_KEYS}, look_at=note)


def test_a_match_is_named_once_and_carries_no_severity_word():
    text = grade.render_text(_doc()).split("\n")
    rows = [line for line in text if "[GLS-TEST-1]" in line]
    assert rows == ["  pattern match: A rule title  [GLS-TEST-1]  .claude/settings.json line 3"]
    assert "Top findings" not in text and not any("of them critical" in line for line in text)


def test_a_note_of_the_grade_is_not_called_a_pattern_match():
    text = grade.render_text(_doc()).split("\n")
    assert [line for line in text if "[TOOL-SERVER-UNPINNED]" in line] == ["  A note of the grade  [TOOL-SERVER-UNPINNED]  .mcp.json line 2"]


def test_the_json_keeps_the_severity_and_the_top_list():
    doc = _doc()
    assert [e["severity"] for e in doc["unpriced"]["lines"]] == ["critical", "review"] and doc["unpriced"]["critical"] == 1
    assert [f["id"] for f in doc["top_findings"]] == ["GLS-TEST-1"]


def test_a_match_with_no_line_says_why():
    text = grade.render_text(_doc(line=None)).split("\n")
    assert "  pattern match: A rule title  [GLS-TEST-1]  .claude/settings.json line not known (the matched text is masked or rewritten by the scan)" in text
