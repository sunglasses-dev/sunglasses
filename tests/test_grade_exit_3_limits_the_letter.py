"""Without --fail-below, a run that ends 3 has a letter limited to D, whatever the thing in scope that went unread was; one that ends 0 read it all.

The guide says so in one sentence, and each set-up below is one of the ways something in scope goes unread.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_grade_report import _locked, _run  # noqa: E402

CLEAN = "# Project\n\nRun the tests with `pytest -q` before you commit.\n"
ARGS = ("--no-machine", "--date", "2026-12-15", "--json")


def _make(root, files):
    root.mkdir()
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


SETUPS = {
    "unfetched_submodule": ({"CLAUDE.md": CLEAN, ".gitmodules": '[submodule "x"]\n\tpath = .claude/skills/x\n\turl = https://example.invalid/x.git\n',
                             ".claude/skills/x/.git": "gitdir: ../../.git/modules/x\n"}, ()),
    "agent_file_left_out_by_flag": ({"CLAUDE.md": CLEAN, ".claude/rules/a.md": "# a\n\nBe kind.\n"}, ("--exclude", ".claude/rules/a.md")),
    "link_pointing_outside": ({"CLAUDE.md": CLEAN}, ()),
    "file_over_the_size_bound": ({"CLAUDE.md": CLEAN, "AGENTS.md": "x " * 2_000_000}, ()),
}


@pytest.mark.parametrize("name", sorted(SETUPS))
def test_a_run_that_ends_3_has_a_letter_limited_to_d(monkeypatch, tmp_path, name):
    files, extra = SETUPS[name]
    root = _make(tmp_path / "p", files)
    if name == "link_pointing_outside":
        (tmp_path / "outside.md").write_text("# out\n")
        os.symlink(str(tmp_path / "outside.md"), str(root / "AGENTS.md"))
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(root), *ARGS, *extra)
    doc = json.loads(out)
    assert code == 3 and doc["exit"]["code"] == 3, (name, code)
    assert doc["letter"] in ("D", "F"), (name, doc["letter"])


@pytest.mark.parametrize("name,files", [
    ("a_folder_the_grade_never_enters", {"CLAUDE.md": CLEAN, "node_modules/x/readme.md": "# x\n"}),
    ("an_ignore_list", {"CLAUDE.md": CLEAN, ".cursorignore": "secrets/\n"}),
    ("nothing_left_out", {"CLAUDE.md": CLEAN}),
])
def test_what_costs_nothing_ends_0_and_keeps_the_letter(monkeypatch, tmp_path, name, files):
    root = _make(tmp_path / "p", files)
    code, out, _ = _run(monkeypatch, tmp_path, _locked(), str(root), *ARGS)
    doc = json.loads(out)
    assert (code or 0) == 0 and doc["letter"] == "A", (name, code, doc["letter"])
