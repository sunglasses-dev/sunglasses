"""The table of what starts a run in the docs is made from the list in the code, and the list is held to the rows the grade prints.

Each place of the gates and each kind of row has a line in the list; each gate and each way a row runs that the code prints is the one the docs table
says; the docs page holds the table exactly as the list makes it.
"""
import pathlib

import pytest

from sunglasses import grade_starter_sources as sources
from sunglasses import grade_starters

DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs" / "report-card.md"
WORDS = {grade_starters.BY_ITSELF: sources.BY_ITSELF, grade_starters.AFTER_APPROVAL: sources.AFTER_APPROVAL, grade_starters.TOLD_TO_AGENT: sources.TOLD}
PLACE_TEXT = {                      # a place of the gates -> the words that name it in the list
    "claude_settings": ".claude/settings.json", ".mcp.json": ".mcp.json", ".gemini/settings.json": ".gemini/settings.json", ".codex/hooks.json": ".codex/hooks.json",
    ".codex/config.toml": ".codex/config.toml", ".cursor/hooks.json": ".cursor/hooks.json", ".grok/config.toml": ".grok/config.toml", "grok_hooks": ".grok/hooks/*.json",
    ".devin/config.json": ".devin/config.json", ".devin/config.local.json": ".devin/config.local.json", "github_hooks": ".github/hooks", "devin_hooks": ".devin/hooks.v1.json",
    "kiro_hooks": ".kiro/hooks", "opencode_config": "opencode.json", ".roo/mcp.json": ".roo/mcp.json", ".devin/mcp_config.json": ".devin/mcp_config.json",
    ".devin/mcp_config.local.json": ".devin/mcp_config.local.json", ".junie/mcp/mcp.json": ".junie/mcp/mcp.json", ".kiro/settings/mcp.json": ".kiro/settings/mcp.json", ".zed/settings.json": ".zed/settings.json",
}


def test_every_place_of_the_gates_has_a_line_that_says_how_it_runs_and_its_gate():
    assert set(PLACE_TEXT) == {place for place, _kind, _runs, _gate in grade_starters._GATES}
    for place, kind, runs, gate in grade_starters._GATES:
        lines = [row for row in sources.SOURCES if PLACE_TEXT[place] in row[1] and (kind is None or row[3] == kind)]
        assert lines, "no line of the docs table for %s %s" % (place, kind)
        assert any(row[4] == WORDS[runs] and row[5] == gate for row in lines), "%s %s: the code prints %s, %r" % (place, kind, runs, gate)


def test_every_kind_of_row_has_a_line_and_every_line_is_a_kind_of_the_table():
    kinds = {kind for kind, _runs, _field in grade_starters.TABLE}
    assert {row[3] for row in sources.SOURCES} == kinds
    for kind, runs, _field in grade_starters.TABLE:
        assert any(row[3] == kind for row in sources.SOURCES)


def test_the_rule_and_instruction_places_the_code_reads_have_a_line():
    text = " ".join(row[1] for row in sources.SOURCES).lower()
    for _grand, parent, _how in grade_starters._RULE_PLACES:
        assert (parent or ".clinerules") in text
    for name in ("claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", ".github/copilot-instructions.md", ".devin/global_rules.md",
                 ".windsurf/global_rules.md", ".windsurfrules", ".roorules", ".rules"):
        assert name in text, name


def test_every_instruction_file_name_and_folder_the_code_reads_has_a_line():
    """The names and folders the code takes for an instruction file are held to the docs table, as the gates are."""
    text = " ".join(row[1] for row in sources.SOURCES).lower()
    for name in sorted(grade_starters._INSTRUCTION_NAMES | grade_starters._INSTRUCTION_FOLDERS):
        assert name in text, "the code reads %s as an instruction file and the docs table has no line for it" % name


def test_the_docs_page_holds_the_table_exactly_as_the_list_makes_it():
    page = DOCS.read_text()
    begin, end = page.index(sources.BEGIN), page.index(sources.END) + len(sources.END)
    assert page[begin:end] == sources.docs_table()


def test_every_line_of_the_list_has_a_vendor_page_and_a_known_way_to_run():
    for tool, place, field, kind, runs, gate, page in sources.SOURCES:
        assert tool and place and field and page and "." in page
        assert runs in (sources.BY_ITSELF, sources.AFTER_APPROVAL, sources.TOLD)
        assert (runs == sources.TOLD) == (kind in ("always_on_rule", "instruction_file"))
