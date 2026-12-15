"""The help of grade says that the exit member keeps the grade's own code when the output could not be delivered, and the command ends 4."""
from __future__ import annotations

from sunglasses import cli


def test_the_help_says_both_the_member_and_the_command_code_when_the_stream_raised():
    text = " ".join(cli._grade_help().split())
    assert "the member keeps the grade's own code" in text
    assert "the command itself ends 4" in text and "standard error says so" in text
