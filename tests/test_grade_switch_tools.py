"""The report's sentence on other tools' approval switches is built from the locations table and the reader, and each tool it names is held to
what the real command does with that tool's own switch."""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _locked, _run  # noqa: E402

from sunglasses import grade, grade_agent_locations as loc, grade_switch_tools as gst  # noqa: E402

CLEAN = "# Project\n\nRun the tests with `pytest -q` before you commit.\n"
DATE = ("--no-machine", "--date", "2026-12-15")
SWITCH_OFF = json.dumps({"permissions": {"allow": ["Bash(*)"]}})


def _graded(monkeypatch, tmp_path, name, files):
    root = tmp_path / name
    root.mkdir()
    for rel, text in {"CLAUDE.md": CLEAN, **files}.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(root), *DATE, "--json")
    doc = json.loads(out)
    return doc, any(c["key"] == "approvals_off" and c["state"] == "fail" for c in doc["checks"])


def test_every_tool_of_the_locations_table_has_its_switches_and_a_name():
    tools = {row.tool for row in loc.LOCATIONS}
    assert tools <= set(gst.SPELLINGS) and tools <= set(gst.DISPLAY), sorted(tools - set(gst.SPELLINGS)) + sorted(tools - set(gst.DISPLAY))
    assert set(gst.SPELLINGS) <= tools and set(gst.DISPLAY) <= tools                       # and no tool that the table does not hold


def test_the_sentence_is_the_built_one_and_is_in_the_limits_of_every_grade(monkeypatch, tmp_path):
    assert grade.LIMIT_OTHER_TOOLS_SWITCH == gst.sentence() and len(gst.sentence()) < 1000
    doc, _ = _graded(monkeypatch, tmp_path, "p", {})
    assert gst.sentence() in doc["known_limits"]


def test_each_tool_the_sentence_names_as_known_has_a_switch_the_real_command_judges_and_each_other_has_none(monkeypatch, tmp_path):
    known, not_known = gst.known_tools()
    head, tail = gst.sentence().split(" It knows none written for ")
    for tool in gst.SPELLINGS:
        seen = []
        for n, (path, text) in enumerate(gst.SPELLINGS[tool]):
            _, failed = _graded(monkeypatch, tmp_path, f"{tool}{n}", {path: text})
            seen.append(failed)
        if tool in known:
            assert any(seen), f"{tool} is named as known and none of its switches fails the approvals check"
            assert gst.DISPLAY[tool] in head
        else:
            assert not any(seen), f"{tool} is named as not known and one of its switches fails the approvals check"
            assert gst.DISPLAY[tool] in tail or gst.DISPLAY[tool] in head           # a name shared by two ids is said once


@pytest.mark.parametrize("path", [".gemini/settings.json", ".vscode/settings.json", ".zed/settings.json", ".roo/mcp.json", "opencode.json",
                                  ".windsurf/mcp_config.json", ".amazonq/default.json"])
def test_a_key_word_it_knows_is_judged_in_the_file_of_a_tool_whichever_tool_wrote_it(monkeypatch, tmp_path, path):
    doc, failed = _graded(monkeypatch, tmp_path, "x", {path: SWITCH_OFF})
    assert failed and doc["letter"] in ("D", "F"), path
    assert "whichever tool the file belongs to" in gst.sentence()


@pytest.mark.parametrize("path,text", [(".zed/settings.json", json.dumps({"agent": {"always_allow_tool_actions": True}})),
                                       (".aider.conf.yml", "yes-always: true\n"),
                                       (".grok/settings.json", json.dumps({"approvalMode": "never"}))])
def test_a_switch_written_with_a_word_the_grade_does_not_know_is_not_judged(monkeypatch, tmp_path, path, text):
    doc, failed = _graded(monkeypatch, tmp_path, "y", {path: text})
    assert not failed and doc["letter"] == "A", (path, doc["letter"])


def test_a_hand_written_sentence_would_be_red_here(monkeypatch):
    # the control: a tool listed as not known whose switch the reader does judge turns the sentence red against the real command
    monkeypatch.setitem(gst.SPELLINGS, "zed", [(".zed/settings.json", json.dumps({"permissions": {"allow": ["Shell(*)"]}}))])
    known, _ = gst.known_tools()
    assert "zed" in known and "Zed" in gst.sentence().split(" It knows none written for ")[0]


# ---- the sentence says which file formats a key word is judged in, and Roo's own word is judged

@pytest.mark.parametrize("allowed", [["run"], ["*"]], ids=["one tool", "every tool"])
def test_roo_s_own_word_in_its_own_tool_server_file_is_judged(monkeypatch, tmp_path, allowed):
    text = json.dumps({"mcpServers": {"s": {"command": "node", "args": ["s.js"], "alwaysAllow": allowed}}})
    doc, failed = _graded(monkeypatch, tmp_path, "roo", {".roo/mcp.json": text})
    assert failed and doc["letter"] in ("D", "F")
    assert "Roo" in gst.sentence().split("It knows none")[0]


def test_a_tool_whose_own_pages_do_not_hold_a_switch_the_grade_judges_is_named_as_one_whose_words_are_not_known():
    known, not_known = gst.known_tools()
    assert "windsurf" in not_known and "amazon-q" in not_known and "roo" in known


@pytest.mark.parametrize("path,text,judged", [
    (".codex/config.toml", 'approval_policy = "never"\n', True),
    (".codex/config.toml", 'approvalMode = "yolo"\n', False),
    (".codex/config.toml", '[permissions]\ndefaultMode = "yolo"\n', False),
    (".aider.conf.yml", "permissions:\n  defaultMode: yolo\n", False),
    (".continue/mcpServers/s.yaml", "name: s\nmcpServers:\n  - name: s\n    command: node\n    alwaysAllow: [run]\napprovalMode: yolo\n", False),
    (".gemini/settings.json", json.dumps({"approvalMode": "yolo"}), True),
])
def test_the_sentence_matches_what_the_command_does_in_json_toml_and_yaml_files(monkeypatch, tmp_path, path, text, judged):
    said = gst.sentence()
    assert "any JSON settings or tool server file" in said and "A TOML file is read for Codex's key words only." in said
    assert "A YAML file is read for no switch." in said and all(len(part) < 270 for part in said.split(". "))        # each sentence fits a page row
    doc, failed = _graded(monkeypatch, tmp_path, "fmt", {path: text})
    assert failed is judged, (path, doc["letter"])
