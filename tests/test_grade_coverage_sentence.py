"""The coverage sentence says "to the end" only when every instruction file's text was handed whole to the checks, and says "not all of them to
the end" only when some file was not. The fact is counted where the files are read (read_counts.instruction_files_cut), not guessed from the rows
that happen to be printed: a prompt file that is also scanned counts, rows that name a dependency or a config file never do."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_grade_report import _locked, _run  # noqa: E402

from sunglasses import grade, grade_inputs as gi  # noqa: E402

CLEAN = "# Project\n\nRun the tests with `pytest -q` before you commit.\n"
DATE = ("--no-machine", "--date", "2026-12-15")
PROSE = "Keep the changes small and run the unit tests before every commit.\n" * 120          # about 8 KB of harmless text
TO_THE_END = "instruction file(s) and skill(s) to the end"
NOT_ALL = "but not all of them to the end"


def _folder(root, files):
    root.mkdir(parents=True)
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _grade(monkeypatch, tmp_path, files, *extra):
    folder = _folder(tmp_path / "p", files)
    code, text, _ = _run(monkeypatch, tmp_path, _locked(), str(folder), *DATE, *extra)
    return code, text


def _doc(monkeypatch, tmp_path, files):
    folder = _folder(tmp_path / "p", files)
    return json.loads(_run(monkeypatch, tmp_path, _locked(), str(folder), *DATE, "--json")[1])


def test_every_file_read_whole_says_to_the_end_and_counts_no_cut(monkeypatch, tmp_path):
    files = {"CLAUDE.md": CLEAN, ".claude/agents/review.md": "---\nname: review\ndescription: reviews\n---\n" + PROSE}
    code, text = _grade(monkeypatch, tmp_path, files)
    assert TO_THE_END in text and NOT_ALL not in text


def test_a_prompt_file_that_is_also_scanned_and_was_cut_at_the_scan_limit_is_not_said_to_be_read_to_the_end(monkeypatch, tmp_path):
    monkeypatch.setattr(gi, "SCAN_FILE_BYTES", 2000)
    files = {"CLAUDE.md": CLEAN, ".claude/agents/review.md": "---\nname: review\ndescription: reviews\n---\n" + PROSE}
    code, text = _grade(monkeypatch, tmp_path, files)
    assert NOT_ALL in text and TO_THE_END not in text
    doc = _doc(monkeypatch, tmp_path / "b", files)
    assert doc["read_counts"]["instruction_files_cut"] == 1


def test_an_instruction_file_cut_at_the_size_limit_is_not_said_to_be_read_to_the_end(monkeypatch, tmp_path):
    monkeypatch.setattr(gi, "MAX_FILE_BYTES", 2000)
    code, text = _grade(monkeypatch, tmp_path, {"CLAUDE.md": CLEAN + PROSE})
    assert NOT_ALL in text and TO_THE_END not in text


def test_rows_that_name_config_files_and_are_not_all_printed_do_not_hold_back_to_the_end(monkeypatch, tmp_path):
    monkeypatch.setattr(gi, "SCAN_FILE_BYTES", 2000)
    big = json.dumps({"mcpServers": {"s": {"command": "node", "args": ["x.js"]}}, "note": "x" * 3000})
    files = {"CLAUDE.md": CLEAN}
    for i in range(grade.MAX_NOT_GRADED_SHOWN + 8):
        files[".cursor/mcp-%02d.json" % i] = big
    files[".mcp.json"] = big
    code, text = _grade(monkeypatch, tmp_path, files)
    doc = _doc(monkeypatch, tmp_path / "c", files)
    assert doc["not_graded"]["files_not_shown"] > 0 and doc["read_counts"]["instruction_files_cut"] == 0
    assert TO_THE_END in text and NOT_ALL not in text


def test_a_cut_instruction_file_among_hidden_rows_still_holds_the_claim_back(monkeypatch, tmp_path):
    monkeypatch.setattr(gi, "SCAN_FILE_BYTES", 2000)
    monkeypatch.setattr(gi, "MAX_FILE_BYTES", 6000)
    big = json.dumps({"mcpServers": {"s": {"command": "node", "args": ["x.js"]}}, "note": "x" * 3000})
    files = {"CLAUDE.md": CLEAN + PROSE}
    for i in range(grade.MAX_NOT_GRADED_SHOWN + 8):
        files[".cursor/mcp-%02d.json" % i] = big
    code, text = _grade(monkeypatch, tmp_path, files)
    assert NOT_ALL in text and TO_THE_END not in text


def test_a_stored_report_from_before_the_count_is_still_rendered(monkeypatch, tmp_path):
    doc = _doc(monkeypatch, tmp_path, {"CLAUDE.md": CLEAN})
    del doc["read_counts"]["instruction_files_cut"]
    assert TO_THE_END in grade.render_text(doc)
