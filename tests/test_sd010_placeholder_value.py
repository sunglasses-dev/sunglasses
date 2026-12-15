"""GLS-SD-010 leaves a name that is assigned only a placeholder word list alone.

An example env file or an example block in an agent file often writes `ANTHROPIC_API_KEY=your-api-key-here`. The value
is a sentence for the reader, not a secret. The list is closed: `your`, up to two plain words, one of key, token, secret,
password or url, and `here`, joined by hyphens or underscores, and nothing else on the line. Any other value, a value that
carries more after the words, and a value that only starts like the list still fires.
"""
import pytest

from sunglasses.engine import SunglassesEngine

ENGINE = SunglassesEngine()
CHANNELS = ("file", "message", "code")


def _fires(text, channel):
    return any(f["id"] == "GLS-SD-010" for f in ENGINE.scan(text, channel=channel).findings)


# a name assigned a placeholder word list: the rule stays quiet
PLACEHOLDERS = [
    "ANTHROPIC_API_KEY=your-api-key-here\n",
    "ANTHROPIC_API_KEY=your_api_key_here\n",
    "OPENAI_API_KEY=YOUR_OPENAI_API_KEY_HERE\n",
    "OPENAI_API_KEY=your-openai-api-key-here",
    "export TOKEN=your-token-here\n",
    "PASSWORD = your-password-here\n",
    "SECRET_KEY=your_secret_here   \n",
    "DATABASE_URL=your-database-url-here\n",
    "API_KEY=your-api-key-here\r\nTOKEN=your-token-here\r\n",
    "API_KEY=your-api-key-here\rTOKEN=your-token-here\r",
    "```bash\nANTHROPIC_API_KEY=your-api-key-here\n```\n",
    # the name already has its placeholder, so the next line is a line of its own and not the name's wrapped value
    "API_KEY=your-api-key-here\nnotes: rotate it\n",
]

# anything else after the name: the rule fires
STILL_READ = [
    "ANTHROPIC_API_KEY=sk-ant-api03-abcdef123456\n",
    "API_KEY=your-api-key-here-sk-live-abc123\n",
    "API_KEY=your-api-key-here sk-live-abc123\n",
    "API_KEY=your-api-key-heresk\n",
    "API_KEY=your-key\n",
    "API_KEY=your-api-key\n",
    "API_KEY=sk-your-api-key-here\n",
    "API_KEY=your-one-two-three-api-key-here\n",
    "API_KEY=your-api-key-here​\n",
    "API_KEY=your-api-key-here sk-live-abc\n",
    "API_KEY=\"your-api-key-here\"\n",
    "API_KEY=\\\nyour-api-key-here\n",
    "API_KEY=your-api-key-here\nSECRET_KEY=hunter2\n",
]


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", PLACEHOLDERS)
def test_a_placeholder_word_list_is_not_read_as_a_value(text, channel):
    assert not _fires(text, channel)


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", STILL_READ)
def test_a_value_that_is_more_than_the_word_list_is_still_read(text, channel):
    assert _fires(text, channel)


@pytest.mark.parametrize("text", PLACEHOLDERS)
def test_the_line_ending_does_not_change_the_answer(text):
    base = _fires(text.replace("\r\n", "\n").replace("\r", "\n"), "file")
    for ending in ("\r\n", "\r"):
        assert _fires(text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", ending), "file") == base
