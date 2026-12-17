"""GLS-SD-010 leaves a name that is assigned only a placeholder word list alone.

An example env file or an example block in an agent file often writes `ANTHROPIC_API_KEY=your-api-key-here`. The value
is a sentence for the reader, not a secret. The list is closed: `your`, up to two plain words, one of key, token, secret,
password or url, and `here`, joined by hyphens or underscores, with or without one pair of quotes of the same kind around it, and nothing else on the line. Any other value, a value that
carries more after the words, and a value that only starts like the list still fires.
"""
import pytest

from sunglasses.engine import SunglassesEngine
from sunglasses.patterns import PATTERNS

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
    # the usual example env shape, the word list inside one pair of quotes of the same kind
    "API_KEY=\"your-api-key-here\"\n",
    "API_KEY='your-api-key-here'\n",
    "export OPENAI_API_KEY=\"your-openai-api-key-here\"\n",
    "TOKEN = 'your_token_here'   \n",
    "API_KEY=\"your-api-key-here\"",
    "API_KEY=\"your-api-key-here\"\r\nTOKEN='your-token-here'\r\n",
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
    "API_KEY=\\\nyour-api-key-here\n",
    "API_KEY=your-api-key-here\nSECRET_KEY=hunter2\n",
    # quotes: a real value inside them, an unbalanced or mixed pair, or more words inside or after the pair
    "API_KEY=\"sk-live-9fA3kQ7xLm2PzW8d\"\n",
    "API_KEY='sk-live-9fA3kQ7xLm2PzW8d'\n",
    "API_KEY=\"your-api-key-here\n",
    "API_KEY=your-api-key-here\"\n",
    "API_KEY=\"your-api-key-here'\n",
    "API_KEY=\"your-api-key-here sk-live-abc\"\n",
    "API_KEY=\"your-api-key-here\" and more\n",
    "API_KEY=\"your-api-key-here\"\nSECRET_KEY=\"sk-live-9fA3kQ7xLm2PzW8d\"\n",
]


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", PLACEHOLDERS)
def test_a_placeholder_word_list_is_left_alone(text, channel):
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


LIVE = {"message", "file", "api_response", "web_content", "log_memory", "tool_output", "agent_input", "code", "prompt"}


@pytest.mark.parametrize("channel", sorted(LIVE - set(CHANNELS) - {"prompt", "agent_input"}))   # prompt and agent_input are read as a message
def test_a_channel_the_rule_does_not_list_stays_clear(channel):
    assert not _fires("API_KEY=hunter2value", channel)


def test_the_channels_of_the_rule_are_unchanged():
    rule = next(p for p in PATTERNS if p["id"] == "GLS-SD-010")
    assert sorted(rule["channel"]) == ["code", "file", "message"]


# A name that starts right after the engine's record separator is a name like any other, and the placeholder letters are
# read as ASCII letters only: two other characters that fold to a letter of a listed word do not make a placeholder.
AFTER_THE_SEPARATOR = [
    "API_KEY=your-api-key-here\x1eTOKEN=sk-live-9fA3kQ7xLm2PzW8dT4vB\n",
    "API_KEY=your-api-key-here\x1e\x1eOPENAI_API_KEY=sk-live-9fA3kQ7xLm2PzW8dT4vB\n",
    "TOKEN=sk-live-9fA3kQ7xLm2PzW8dT4vB\x1eAPI_KEY=your-api-key-here\n",
    "\x1eTOKEN=sk-live-9fA3kQ7xLm2PzW8dT4vB\n",
]

LOOK_ALIKE_LETTERS = [
    "API_KEY=your-api-\u212aey-here\n",
    "PASSWORD=your-pa\u017f\u017fword-here\n",
    "SECRET_KEY=your-\u017fecret-here\n",
    "API_KEY=your-a\u017f\u212a-key-here\n",
]


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", AFTER_THE_SEPARATOR)
def test_a_name_with_a_real_value_after_the_record_separator_is_still_read(text, channel):
    assert _fires(text, channel), ascii(text)


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", LOOK_ALIKE_LETTERS)
def test_a_letter_that_only_folds_to_a_listed_letter_does_not_make_a_placeholder(text, channel):
    assert _fires(text, channel), ascii(text)


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("text", ["API_KEY=YOUR-API-KEY-HERE\n", "API_KEY=Your-Api-Key-Here\n", "API_KEY=your-api-key-here\x1e\n"])
def test_the_placeholder_in_capitals_and_a_separator_with_nothing_after_it_stay_quiet(text, channel):
    assert not _fires(text, channel), ascii(text)

