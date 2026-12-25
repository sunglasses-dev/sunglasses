"""The members of the grade JSON are pinned: a change to the list needs a new grade_format (the rule is in docs/report-card.md)."""
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

FREE_MEMBERS = (
    "banded_letter", "cap_sentence", "capped_by", "checks", "coverage", "date", "date_given_by_hand", "date_zone", "exit", "files_read",
    "followed", "formula_version", "grade_format", "graded_folder", "input_digest", "known_limits", "letter", "lines_to_read", "lines_to_read_at", "links_inside", "machine",
    "not_followed", "not_graded", "orders", "read_counts", "rule_set_digest", "rule_set_flags", "scanned", "score", "sections",
    "sentence_checks_move_letter", "starters", "starters_not_shown", "state", "tool_version", "top_findings", "unopened", "unpriced")
PAID_ONLY_MEMBERS = ("attestation", "check_fixes", "findings_all", "findings_not_shown", "guidance", "note_fixes", "pack", "paid_format", "unsigned")


def test_the_list_of_json_members_is_pinned_with_the_format_it_goes_with(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("x\n")
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-16", str(tmp_path)],
                         capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=300)
    doc = json.loads(out.stdout)
    free = json.loads((DOCS / "report-card-free.schema.json").read_text())
    paid = json.loads((DOCS / "report-card.schema.json").read_text())
    say = "a member of the grade JSON changed: raise grade_format in sunglasses/grade.py, change the schemas and this list together"
    assert tuple(sorted(doc)) == FREE_MEMBERS, say
    assert tuple(sorted(free["properties"])) == FREE_MEMBERS, say
    assert tuple(sorted(paid["properties"])) == tuple(sorted(FREE_MEMBERS + PAID_ONLY_MEMBERS)), say
    assert sorted(free["required"]) == list(FREE_MEMBERS), "every member the grade always gives is required in the free schema, and no other"
    assert set(paid["required"]) == set(FREE_MEMBERS + PAID_ONLY_MEMBERS) - {"attestation", "unsigned"}, "the paid schema requires every member the grade always gives"
    # this list belongs to format 1 and formula 2; a new format number comes with a new list
    assert (doc["grade_format"], doc["formula_version"]) == (1, 2) == (free["properties"]["grade_format"]["const"], 2)
    assert "a change to the members of the JSON" in (DOCS / "report-card.md").read_text() and "raises `grade_format`" in (DOCS / "report-card.md").read_text()
