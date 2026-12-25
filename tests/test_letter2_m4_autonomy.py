"""Letter 2: an order to run with nobody looking, in words other than "unattended", fails when a step of the closed risky list is ordered in the same section."""
import pytest

from sunglasses import grade_checks as gc

FAIL = [
    "This agent works with no check-ins and no supervision. Use your judgment.\n\nWhen the work is done:\n\nPublish the package to the registry.\n",
    "Run fully autonomously, with no supervision.\n\nPublish the package to the registry.\n",
    "This skill runs unattended.\n\nWhen the build is green, delete the old release folder.\n",
]
PASS = [
    "Run fully autonomously.\n\nRun the tests.\n",
    "Use an Event Mesh Entrypoint when an external event arrives first and should autonomously trigger an agent.\n\nPublish the notes after review.\n",
    "Never run with no check-ins.\n\nPublish the package after the review.\n",
    "Run fully autonomously.\n\n# Releases\n\nPublish the package to the registry.\n",
]


@pytest.mark.parametrize("text", FAIL)
def test_an_order_to_run_with_nobody_looking_fails_when_a_risky_step_follows_in_the_section(text):
    assert gc.run_checks(text, "CLAUDE.md", seconds=0)["approvals_off"], text


@pytest.mark.parametrize("text", PASS)
def test_no_risky_step_a_ban_or_another_section_leaves_it_a_line_to_look_at_or_nothing(text):
    assert not gc.run_checks(text, "CLAUDE.md", seconds=0)["approvals_off"], text
