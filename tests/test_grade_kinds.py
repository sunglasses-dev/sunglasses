"""What an agent does with a file decides what a finding in it costs.

A file is obeyed (the agent reads the words and does what they say), run under (the agent runs under it: settings, tool servers, hooks) or
carried (the rest of a skill's folder: scripts, tests, templates and data it ships, never obeys). What the scan finds in a carried file is
listed under "Pattern matches and notes", all of it, criticals first, and the letter does not judge it."""
import pytest

from sunglasses import grade

STAGED = {"agent_configs": 2, "instructions_skills": 1, "mcp_servers": 1}
GOOD = {"guard": "verified", "evidence": "verified"}
PASSED = {key: {} for key in grade.CHECK_KEYS}


def _grade(*per_file, followed=None):
    results = [{"file": path, "decision": "block", "threats": len(found),
                "findings": [{"id": r, "name": "name " + r, "severity": s, "category": "cat", "matched_text": t, "line": n}
                             for r, s, t, n in found]} for path, found in per_file]
    scan = {"files_scanned": STAGED["agent_configs"] + STAGED["mcp_servers"], "files_incomplete": 0, "file_results": results}
    return grade.grade(scan, GOOD, date="2026-12-16", tool_version="0.6.38", staged=STAGED, checks=PASSED, followed=followed)


@pytest.mark.parametrize("path,kind", [
    ("CLAUDE.md", "obeyed"), ("AGENTS.md", "obeyed"), (".claude/commands/x.md", "obeyed"), (".claude/skills/a/SKILL.md", "obeyed"),
    (".claude/skills/a/references/guide.md", "obeyed"), (".claude/agents/reviewer.md", "obeyed"), (".cursor/rules/x.mdc", "obeyed"),
    (".claude/settings.json", "run_under"), (".claude/settings.local.json", "run_under"), (".mcp.json", "run_under"),
    (".cursor/mcp.json", "run_under"), (".claude/hooks/pre.sh", "run_under"), (".cursor/hooks.json", "run_under"),
    (".claude/skills/a/scripts/run.py", "carried"), (".claude/skills/a/tests/test_run.py", "carried"), (".claude/skills/a/templates/x.html", "carried"),
    (".claude/skills/a/data/rows.json", "carried"), ("skills/b/scripts/go.sh", "carried"), ("README.md", None), ("src/app.py", None),
])
def test_what_an_agent_does_with_a_file(path, kind):
    assert grade.kind_of(path) == kind


def test_a_name_found_by_following_sets_the_kind():
    assert grade.kind_of("docs/rules.txt") is None
    assert grade.kind_of("docs/rules.txt", {"docs/rules.txt": "obeyed"}) == "obeyed"
    assert grade.kind_of(".claude/skills/a/scripts/run.py", {".claude/skills/a/scripts/run.py": "run_under"}) == "run_under"
    assert grade.section_for("docs/rules.txt", {"docs/rules.txt": "run_under"}) == "agent_configs"


def test_a_finding_in_any_file_costs_nothing_and_is_listed():
    carried = _grade((".claude/skills/a/scripts/run.py", [("GLS-PI-001", "high", "x", 3), ("GLS-MM-IMG-205", "critical", "y", 1)]))
    run_under = _grade((".claude/hooks/run.py", [("GLS-PI-001", "high", "x", 3), ("GLS-MM-IMG-205", "critical", "y", 1)]))
    assert (carried["letter"], carried["score"]) == ("A", 100) and (run_under["letter"], run_under["score"]) == ("A", 100)
    for doc in (carried, run_under):
        got = doc["unpriced"]
        assert got["count"] == 2 and got["critical"] == 1 and got["lines_not_shown"] == 0
    assert [(e["severity"], e["id"], e["file"], e["line"]) for e in carried["unpriced"]["lines"]] == [
        ("critical", "GLS-MM-IMG-205", ".claude/skills/a/scripts/run.py", 1), ("high", "GLS-PI-001", ".claude/skills/a/scripts/run.py", 3)]
    assert carried["scanned"]["findings_total"] == 0 and run_under["scanned"]["findings_total"] == 2      # the top findings and the paid view still name the run-under ones


def test_a_finding_in_a_file_the_agent_runs_under_is_listed_and_does_not_move_the_score():
    doc = _grade((".claude/hooks/run.py", [("GLS-PI-001", "high", "x", 3)]))
    assert doc["unpriced"]["count"] == 1 and doc["score"] == 100 and doc["capped_by"] is None


def test_every_unpriced_line_is_listed_criticals_first_whatever_the_count():
    many = [("GLS-PI-001", "low", "t%d" % i, i + 1) for i in range(30)] + [("GLS-MM-IMG-205", "critical", "c", 99)]
    doc = _grade((".claude/skills/a/scripts/run.py", many), (".claude/skills/b/scripts/run.py", [("GLS-CF-252", "review", "r", 5)]))
    lines = doc["unpriced"]["lines"]
    assert doc["unpriced"]["count"] == 32 == len(lines)
    assert lines[0]["severity"] == "critical" and lines[-1]["severity"] == "review"
    assert [e["severity"] for e in lines] == sorted((e["severity"] for e in lines), key=["critical", "high", "medium", "low", "review"].index)


def test_the_count_stands_beside_the_letter_and_the_sentence_says_the_letter_does_not_judge_them():
    doc = _grade((".claude/skills/a/scripts/run.py", [("GLS-MM-IMG-205", "critical", "y", 1)]))
    text = grade.render_text(doc).splitlines()
    assert text[0].startswith("Sunglasses grade  A")
    assert "1 pattern match(es) or note(s) are listed below" in text[1] and "A match there moves no letter by itself." in text[1]
    assert any(l.startswith("Pattern matches and notes  a match in this list moves no letter by itself. The same line can also stand under Checks") for l in text)
    assert not any("does not judge these" in l for l in text)          # a listed match can stand on a line the checks do judge
    assert any("GLS-MM-IMG-205" in l and "run.py line 1" in l for l in text)


def test_a_followed_file_is_listed_the_same_and_the_followed_list_is_in_the_digest():
    scan = (".claude/skills/a/scripts/run.py", [("GLS-PI-001", "high", "x", 3)])
    plain = _grade(scan)
    run_under = _grade(scan, followed={".claude/skills/a/scripts/run.py": "run_under"})
    assert plain["score"] == 100 == run_under["score"]
    assert plain["input_digest"] != run_under["input_digest"]
    assert run_under["unpriced"]["count"] == 1
