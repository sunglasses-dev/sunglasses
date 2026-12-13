"""Rows for the closing check's list (A1 onward). Each was red before the change it covers."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade  # noqa: E402
import test_grade as tg  # noqa: E402

TWO_CONFIGS = {"agent_configs": 1, "instructions_skills": 0, "mcp_servers": 1}


def test_a1_two_causes_on_different_files_leave_no_finished_file():
    """One file read in part and another that ran out of time are two files: with two scanned, none finished."""
    scan = tg._scan(scanned=2, incomplete=1, time_limit_files=1,
                    partially_read=[{"file": ".claude/settings.json", "reason": "cut"}],
                    time_limit_list=[{"file": ".mcp.json", "reason": "time"}])
    with pytest.raises(grade.GradeInputError) as err:
        tg._grade(scan, staged=TWO_CONFIGS)
    assert "nothing to grade" in str(err.value)


def test_a1_the_same_file_named_twice_is_one_file():
    scan = tg._scan(scanned=2, incomplete=1, time_limit_files=1,
                    partially_read=[{"file": ".mcp.json", "reason": "cut"}],
                    time_limit_list=[{"file": ".mcp.json", "reason": "time"}])
    doc = tg._grade(scan, staged=TWO_CONFIGS)
    assert doc["scanned"]["files_finished"] == 1


def test_a2_a_server_whose_route_is_unknown_is_not_printed_as_wrapped():
    from sunglasses import grade_inputs as gi
    doctor = {"aggregate": "ROUTE_UNVERIFIED", "inventory": [{"name": "a", "state": "UNVERIFIED"}]}
    state = gi.guard_state(doctor)
    sentence = grade.MACHINE_GUARD[state][0]
    assert not sentence.startswith("Every MCP server") and "could not tell" in sentence


def test_a2_all_wrapped_with_an_unverified_route_still_says_wrapped():
    from sunglasses import grade_inputs as gi
    doctor = {"aggregate": "ROUTE_UNVERIFIED", "inventory": [{"name": "a", "state": "WRAPPED"}]}
    assert "runs through the guard" in grade.MACHINE_GUARD[gi.guard_state(doctor)][0]


def test_a3_a_toml_file_past_the_row_limit_is_read_in_part():
    from sunglasses import grade_checks_config as cc
    rows = "\n".join(["# c"] * 200010 + ['approval_policy = "never"'])
    assert cc.read_in_part(rows, ".codex/config.toml") is True
    assert cc.read_in_part('approval_policy = "never"\n', ".codex/config.toml") is False


def test_a3_a_toml_value_open_past_the_join_limit_is_read_in_part():
    from sunglasses import grade_checks_config as cc
    text = 'args = [\n' + "\n".join('  "a",' for _ in range(300)) + "\n]\n"
    assert cc.read_in_part(text, ".codex/config.toml") is True
    assert cc.read_in_part('args = ["a", "b"]\n', ".codex/config.toml") is False


def test_a4_a_cut_list_inside_a_dependency_folder_does_not_cap_the_letter(tmp_path, monkeypatch):
    import json
    import subprocess
    from sunglasses import grade_inputs
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 2)
    folder = tmp_path / "f"
    (folder / "node_modules").mkdir(parents=True)
    (folder / "CLAUDE.md").write_text("Run the tests.\n")
    for i in range(6):
        (folder / "node_modules" / f"p{i}").mkdir()
        (folder / "node_modules" / f"p{i}" / "AGENTS.md").write_text("x\n")
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"))
    assert any(r == "names_cut_listed" for _n, r in staged.not_graded)
    assert not any(r == "names_cut" for _n, r in staged.not_graded)
    doc = tg._grade(tg._scan(), staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 0}, checks=tg.ALL_PASS,
                    not_graded=staged.not_graded)
    assert doc["capped_by"] is None


def test_a4_the_limits_say_a_dependency_folder_costs_nothing():
    assert any("costs nothing" in line and "Folders named" in line for line in grade.KNOWN_LIMITS)
