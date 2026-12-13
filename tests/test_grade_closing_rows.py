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
