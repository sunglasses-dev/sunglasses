"""GLS-SD-010 reads a name that is assigned something, and leaves an empty template line alone.

A template file (an example env file, an example in an agent file) lists the names and assigns nothing: the line ends
at the equals sign. That is not a secret. A name followed by any value, a quote pair, a continuation or a comment still
fires, and so does a name whose only following assignment is a name that has a value.
"""
import re

import pytest

from sunglasses.engine import SunglassesEngine
from sunglasses.patterns import PATTERNS

ENGINE = SunglassesEngine()
CHANNELS = ("file", "message", "code")


def _fires(text, channel):
    return any(f["id"] == "GLS-SD-010" for f in ENGINE.scan(text, channel=channel).findings)


# a name assigned something: the rule fires
VALUES = [
    'OPENAI_API_KEY=sk-proj-abc123def456ghi789\n',
    'DATABASE_URL=postgres://admin:hunter2@db.internal/prod\n',
    'export TOKEN=ghp_1234567890abcdefghij\n',
    'PASSWORD = hunter2\n',
    'API_KEY=x\n',
    'SECRET_KEY=""\n',
    'TOKEN=\\\nsk-live-abcdef\n',
    'ACCESS_KEY=# rotate me\n',
    'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG\r\n',
    'API_KEY=\u200bsk-abc123\n',
    'TOKEN=\u2028sk-live-abc\n',
    'PASSWORD=\r\nTOKEN=abc123xyz\r\n',
    'API_KEY=${SECRET}\n',
    'TOKEN=\t\tabc123\n',
    'DATABASE_URL=""\nPASSWORD=hunter2\n',
    'export API_KEY= SECRET_KEY=def cmd\n',
    'API_KEY= SECRET_KEY=abc123\n',
    'API_KEY=\nSECRET_KEY=hunter2\n',
    'TOKEN= PASSWORD= DATABASE_URL=postgres://u:p@h/d\n',
    '# env\nDATABASE_URL=\nSECRET_KEY=\n\nAPI_KEY=real_value_123\n',
]

# a name assigned nothing: the rule stays quiet
EMPTY = [
    'DATABASE_URL=\n',
    'ANTHROPIC_API_KEY=\nOPENAI_API_KEY=\n',
    'export TOKEN=\n',
    'API_KEY = \nSECRET_KEY=   \n',
    '# .env.example\nAPI_KEY=\nPASSWORD=\r\nTOKEN=\r',
    'DATABASE_URL=',
    'cp .env.example .env\nANTHROPIC_API_KEY=\n',
    '# env\nDATABASE_URL=\nSECRET_KEY=\n\nAPI_KEY=\n',
    'API_KEY= SECRET_KEY= TOKEN=\n',
    '```\nOPENAI_API_KEY=\nANTHROPIC_API_KEY=\n```\n',
    'DATABASE_URL=\r\n\r\nTOKEN=\r\n',
]


# a name assigned nothing and the next line is a single value (a wrapped secret): the rule still fires
WRAPPED = [
    "%s=%s%s\n" % (name, sep, secret)
    for name, secret in (
        ("API_KEY", "sk-live-4f9a8b7c6d5e4f3a2b1c0d9e"),
        ("DATABASE_URL", "postgres://admin:hunter2@db.internal:5432/prod"),
        ("PASSWORD", "hunter2"),
        ("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        ("TOKEN", "correcthorsebatterystaple"),
        ("SECRET_KEY", "Tr0ub4dor3"),
    )
    for sep in ("\n", "\r\n", "\n  ", "\n\n", "\r")
]
WRAPPED += ["TOKEN= PASSWORD=\nhunter2\n", "export API_KEY=\n\n\nsk-live-abc123def456\n"]

# a name assigned nothing and the next line is not a value: the rule stays quiet
EMPTY_THEN_OTHER = [
    "API_KEY=\n# keep this one private\n",
    "API_KEY=\n\n```\n",
    "API_KEY=\n\nFor local development copy this file to .env\n",
    "API_KEY=\nRequired\n",
    "TOKEN=\n```\n",
    "PASSWORD=\n- item\n",
    "API_KEY=\nPORT=3000\n",
]

# Two or more empty names, then a prose line, with line feed endings. The scan reads a carriage return or a
# CRLF as a space, so there the prose reads as the last name's value and the rule fires as it did before this change.
LINE_FEED_ONLY = [
    "DATABASE_URL=\nSECRET_KEY=\nTOKEN=\nFor local development copy this file to .env\n",
]


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", VALUES)
def test_a_name_assigned_something_fires(text, channel):
    assert _fires(text, channel)


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", EMPTY)
def test_an_empty_template_line_stays_quiet(text, channel):
    assert not _fires(text, channel)


@pytest.mark.parametrize("text", VALUES + EMPTY + WRAPPED + EMPTY_THEN_OTHER)
def test_the_line_feed_and_carriage_return_forms_read_alike(text):
    plain = re.sub(r"\r\n|\r", "\n", text)
    for ending in ("\n", "\r", "\r\n"):
        twin = plain.replace("\n", ending)
        assert _fires(twin, "file") == _fires(plain, "file"), (ending, text)


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", WRAPPED)
def test_a_name_assigned_nothing_before_a_value_line_fires(text, channel):
    assert _fires(text, channel)


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", EMPTY_THEN_OTHER + LINE_FEED_ONLY)
def test_an_empty_template_line_before_other_lines_stays_quiet(text, channel):
    assert not _fires(text, channel)


LIVE = {"message", "file", "api_response", "web_content", "log_memory", "tool_output", "agent_input", "code", "prompt"}


@pytest.mark.parametrize("channel", sorted(LIVE - set(CHANNELS) - {"prompt", "agent_input"}))   # prompt and agent_input are read as a message
def test_a_channel_the_rule_does_not_list_stays_clear(channel):
    assert not _fires("API_KEY=hunter2value", channel)
    assert not _fires("API_KEY=\nsk-live-4f9a8b7c6d5e4f3a2b1c0d9e\n", channel)


def test_the_channels_of_the_rule_are_unchanged():
    rule = next(p for p in PATTERNS if p["id"] == "GLS-SD-010")
    assert sorted(rule["channel"]) == ["code", "file", "message"]
