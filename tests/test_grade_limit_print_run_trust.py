"""The limits say what a Claude Code run with no window does: no trust question, and the hooks of the folder run."""
from pathlib import Path

from sunglasses import grade

SENTENCE = "In Claude Code a -p or SDK run shows no trust question and runs the hooks a settings file of the folder holds."
DOC = (Path(__file__).resolve().parents[1] / "docs" / "report-card.md").read_text(encoding="utf-8")


def test_the_printed_limits_say_it_directly_after_what_starts_a_run():
    limits = list(grade.KNOWN_LIMITS)
    at = next(i for i, x in enumerate(limits) if x.startswith("What starts a run is the table's rows only"))
    assert limits[at + 1] == SENTENCE


def test_the_page_says_it_in_the_limits_list_and_beside_the_table_with_the_vendor_page():
    lines = DOC.splitlines()
    at = next(i for i, x in enumerate(lines) if x.startswith("- What starts a run is the table's rows only"))
    assert lines[at + 1] == "- " + SENTENCE
    assert SENTENCE[:-1] + " (code.claude.com/docs/en/permissions, read Dec 22 2026)." in DOC
