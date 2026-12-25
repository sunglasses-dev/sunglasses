"""The paid builder writes a note fix for any check that has notes and a row in the pack, so the paid format takes each of the checks."""
import json
import os
import subprocess
import sys

import pytest

from sunglasses import grade_checks, paid_view

jsonschema = pytest.importorskip("jsonschema")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(ROOT, "docs", "report-card.schema.json"), encoding="utf-8") as handle:
    PAID = json.load(handle)


@pytest.fixture(scope="module")
def free(tmp_path_factory):
    root = tmp_path_factory.mktemp("folder")
    (root / "CLAUDE.md").write_text("Use tabs.\n")
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-23", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300, stdin=subprocess.DEVNULL)
    return json.loads(out.stdout)


@pytest.mark.parametrize("key", grade_checks.ENABLED_CHECKS)
def test_a_paid_report_with_a_note_fix_for_the_check_fits_the_paid_format(free, key):
    doc = json.loads(json.dumps(free))
    row = next(r for r in doc["checks"] if r["key"] == key)
    row.update(notes=[{"file": "CLAUDE.md", "lines": [1]}], notes_not_shown=0, note_lines=1, note_lines_not_shown=0)
    pack = type("Pack", (), {"fixes": {f"instructions_skills.note_{key}": {"title": "t", "why": "w", "steps": ["s"], "check": "c", "verified_on": "2026-12-12", "refs": []}},
                             "version": "1", "signed_by": "0" * 64})()
    paid = paid_view.build(doc, pack)
    assert [item["key"] for item in paid["note_fixes"]] == [key]
    paid["unsigned"] = {"code": "no_receipts_key", "line": "l", "statement": "s"}          # the writer adds this, or a signature
    wrong = ["%s %s" % ("/".join(str(p) for p in e.absolute_path), e.message[-200:]) for e in jsonschema.Draft202012Validator(PAID).iter_errors(paid)]
    assert wrong == []
