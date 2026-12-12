"""GLS-SD-010-API: a credential name assigned a literal value at the start of a line, in a tool result.

GLS-SD-010 reads `NAME=` at the start of a line and keeps its own channels. This rule is the
result-direction rule: it reads the same names, and it reports only a LITERAL value, as a medium
finding that the proxy holds for review (REVIEW_REQUIRED) when it is the strongest finding, not a block.

What it reads: a bare value of four or more consecutive non-blank characters; a value in a pair of quotes of
one kind with 3 or more characters inside, any character inside except U+001E, the engine's view separator
(a blank and a line break included), when the pair closes within 1000 characters; and a quote that does not close within 1000 characters, or
never closes, when 3 or more non-blank characters in a row follow it on the same line, after any spaces and tabs. The
bounds are 4, 3, 1000 and that run of 3. No word, shape or spelling is excluded: a placeholder word, a masked run, an
angle, bracket, brace or percent form, a variable reference, a quoted blank and a quoted value over several lines are
read like any other value, because spelling cannot prove that a value is a placeholder. Every behavior row here goes through
the ENGINE (which also reads the rule on a leetspeak-folded view of the text), never through the regex alone; the
declaration checks read the PATTERNS table directly.

NOT ONE CREDENTIAL-SHAPED LITERAL IS STORED HERE. The generated credential fixtures are assembled at import
time from the fillers in `sd_api_sibling_rows`, for the reason that file gives; the placeholder and reference
strings in the grids below are fixed strings and are named as such.
"""
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sunglasses.engine import SunglassesEngine          # noqa: E402
from sunglasses.patterns import PATTERNS                 # noqa: E402
import sd_api_sibling_rows as rows                       # noqa: E402

RULE = "GLS-SD-010-API"
PARENT = "GLS-SD-010"
LIVE = {"message", "file", "api_response", "web_content", "log_memory", "tool_output", "agent_input", "code", "prompt"}
RESULT_CHANNELS = ["api_response", "agent_input", "tool_output"]
OTHER_CHANNELS = sorted(LIVE - set(RESULT_CHANNELS))   # `prompt` is read as a message
NAMES = ["API_KEY", "SECRET_KEY", "ACCESS_KEY", "TOKEN", "PASSWORD", "DATABASE_URL",
         "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY"]
KEYWORDS = [".env"] + [n + "=" for n in NAMES]

VALUE = rows._fill(rows._LOWER, 24)   # a literal of the right length, built from the filler
SHORT = rows._fill(rows._LOWER, 3)    # under the 4-character floor of a bare value
QSHORT = rows._fill(rows._LOWER, 2)   # under the 3-character floor of a quoted value


@pytest.fixture(scope="module")
def engine():
    return SunglassesEngine()


def _ids(engine, text, channel):
    result = engine.scan(text, channel=channel)
    return result.decision, sorted(f["id"] for f in result.findings if f["id"].startswith("GLS-SD-010"))


def _fires(engine, text, channel="api_response"):
    return RULE in _ids(engine, text, channel)[1]


# ── 1. the rule as declared ──────────────────────────────────────────────────

def test_the_rule_declares_only_the_channels_the_tests_walk():
    by_id = {p["id"]: p for p in PATTERNS}
    assert sorted(by_id[RULE]["channel"]) == sorted(RESULT_CHANNELS)


def test_the_rule_is_declared_as_a_held_for_review_result_rule():
    by_id = {p["id"]: p for p in PATTERNS}
    twin, parent = by_id[RULE], by_id[PARENT]
    assert twin["severity"] == "medium"
    assert twin["category"] == "secret_detection"
    assert twin["keywords"] == KEYWORDS == parent["keywords"]
    assert len(twin["regex"]) == 1
    # The parent keeps its own predicate and its own channels.
    assert not set(parent["channel"]) & set(RESULT_CHANNELS)
    assert {"message", "file"} <= set(parent["channel"])
    assert parent["severity"] == "high"


# ── 2. what it reports, on each channel of the rule ──────────────────────────

FIRE_FORMS = {
    "bare": lambda n, v: f"{n}={v}",
    "double quoted": lambda n, v: f'{n}="{v}"',
    "single quoted": lambda n, v: f"{n}='{v}'",
    "export": lambda n, v: f"export {n}={v}",
    "export, tab": lambda n, v: f"export\t{n}={v}",
    "spaces around the sign": lambda n, v: f"{n} = {v}",
    "eight spaces each side": lambda n, v: f"{n}{' ' * 8}={' ' * 8}{v}",
    "first line": lambda n, v: f"{n}={v}\ndone",
    "after other lines": lambda n, v: f"deploy ok\nstep 2\n{n}={v}\ndone",
    "crlf line ends": lambda n, v: f"deploy ok\r\n{n}={v}\r\ndone",
    "name in small letters": lambda n, v: f"{n.lower()}={v}",
}


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("form", sorted(FIRE_FORMS))
@pytest.mark.parametrize("name", NAMES)
def test_a_literal_value_is_reported_on_each_result_channel(engine, name, form, channel):
    text = FIRE_FORMS[form](name, VALUE)
    decision, ids = _ids(engine, text, channel)
    assert RULE in ids, (name, form, channel, ids)


@pytest.mark.parametrize("channel", ["api_response", "tool_output"])
def test_the_finding_is_medium_and_the_decision_is_quarantine(engine, channel):
    result = engine.scan(f"TOKEN={VALUE}", channel=channel)
    twin = [f for f in result.findings if f["id"] == RULE]
    assert [f["severity"] for f in twin] == ["medium"]
    assert result.decision == "quarantine"


def test_the_length_floors(engine):
    assert _fires(engine, "TOKEN=" + rows._fill(rows._LOWER, 4))
    assert not _fires(engine, "TOKEN=" + SHORT)
    assert _fires(engine, 'TOKEN="' + rows._fill(rows._LOWER, 3) + '"')
    assert not _fires(engine, 'TOKEN="' + QSHORT + '"')
    assert _fires(engine, "TOKEN='" + rows._fill(rows._LOWER, 3) + "'")
    assert not _fires(engine, "TOKEN='" + QSHORT + "'")


def test_a_quoted_value_may_hold_the_other_quote_kind(engine):
    assert _fires(engine, 'TOKEN="' + SHORT + "'" + SHORT + '"')
    assert _fires(engine, "TOKEN='" + SHORT + '"' + SHORT + "'")


# ── 3. the positive and boundary cases: what a literal must be to be reported, and what stays under the floors ──

PLACEHOLDER_WHOLE = ["your_key_here", "YOUR-KEY", "your_api_key_here", "YourToken", "your_password_here", "xxx",
                     "XXXXXXXX", "changeme", "change_me", "CHANGEME", "example", "Example", "placeholder",
                     "PLACEHOLDER", "todo", "TODO", "dummy", "Dummy", "test", "TEST", "sk-xxx", "sk-xxxxxxxx", "...",
                     "......"]

# Values the rule reports although they look like placeholders: a placeholder word with more after it, a reference,
# an angle, bracket, brace or percent form, a run of mask characters. Each can be a literal password.
REPORTED_NOW = ["testR7m9Q2v8", "test-" + VALUE[:8], "Test" + VALUE[:8], "changeme" + VALUE[:6], "example." + VALUE[:6],
                "your" + VALUE[:8], "todo" + VALUE[:8], "dummy" + VALUE[:8], "placeholder" + VALUE[:4],
                "$DB_PASSWORD", "$db_password", "${DB_PASSWORD}", "${DB_PASSWORD:-fallback}", "$(vault read x)",
                "$" + VALUE[:8], "<token>", "<" + VALUE[:8] + ">", "[hidden]", "[" + VALUE[:8] + "]", "(redacted)",
                "{{ token }}", "{" + VALUE[:8] + "}", "{secret}", "%PASSWORD%", "%" + VALUE[:8] + "%", "%(password)s",
                "********", "****", "\u2022\u2022\u2022\u2022\u2022"]


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("value", PLACEHOLDER_WHOLE)
@pytest.mark.parametrize("name", NAMES)
def test_every_name_reports_a_placeholder_word_on_each_channel(engine, name, value, channel):
    # A placeholder word is a literal like any other: only the length floors apply (bare 4, quoted 3).
    if len(value) >= 4:
        assert RULE in _ids(engine, f"{name}={value}", channel)[1], (name, value, channel)
        assert RULE in _ids(engine, f"export {name}={value}", channel)[1], (name, value, channel)
    if len(value) >= 3:
        assert RULE in _ids(engine, f'{name}="{value}"', channel)[1], (name, value, channel)
        assert RULE in _ids(engine, f"{name}='{value}'", channel)[1], (name, value, channel)


QUOTED_BLANK = ["' " + VALUE[:8] + "'", '" ' + VALUE[:8] + '"', "'\t" + VALUE[:8] + "'", '"' + VALUE[:8] + ' "',
                "'   '", '"\t\t\t"']


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("quoted", QUOTED_BLANK)
@pytest.mark.parametrize("name", NAMES)
def test_every_name_reports_a_quoted_value_that_holds_a_blank(engine, name, quoted, channel):
    # Quoted whitespace is part of the value (no leading-blank rejection).
    assert RULE in _ids(engine, f"{name}={quoted}", channel)[1], (name, quoted, channel)


# A closed quoted value may run over several lines (a shell assignment of a password with a line break inside), up to
# 1000 characters inside. A quote that does not close within that, or never closes, is read when 3 or more non-blank
# characters in a row follow it on its line, after any spaces and tabs.
BREAKS = {"LF": "\n", "CRLF": "\r\n", "CR": "\r"}


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("brk", sorted(BREAKS))
@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("name", NAMES)
def test_every_name_reports_a_closed_quoted_value_that_runs_over_lines(engine, name, quote, brk, channel):
    for value in (VALUE[:4] + BREAKS[brk] + VALUE[4:8],              # a break inside
                  BREAKS[brk] + VALUE[:8],                           # a break first
                  VALUE[:8] + BREAKS[brk],                           # a break last
                  VALUE[:2] + BREAKS[brk] + VALUE[2:4]):             # under 3 characters on each side
        text = f"{name}={quote}{value}{quote}"
        assert RULE in _ids(engine, text, channel)[1], (name, quote, brk, channel, value)
        assert RULE in _ids(engine, f"deploy ok\n{text}\nDEBUG=false", channel)[1], (name, quote, brk, channel, value)


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("name", NAMES)
def test_every_name_reports_a_quote_that_does_not_close_in_the_bound_or_at_all(engine, name, quote, channel):
    word = VALUE[:8]
    assert RULE in _ids(engine, f"{name}={quote}{word}", channel)[1]                          # never closes
    assert RULE in _ids(engine, f"{name}={quote}{word}\nDEBUG=false", channel)[1]             # never closes, more lines
    assert RULE in _ids(engine, f"{name}={quote}{VALUE[:3]}", channel)[1]                      # the floor, unclosed
    assert RULE not in _ids(engine, f"{name}={quote}{VALUE[:2]}", channel)[1]                  # under the floor, unclosed
    assert RULE in _ids(engine, f"{name}={quote}{'x' * 1200}{quote}", channel)[1]               # closes past the bound
    assert RULE in _ids(engine, f"{name}={quote} {'x' * 1200}{quote}", channel)[1]              # a blank first, past the bound
    assert RULE in _ids(engine, f"{name}={quote}{'x' * 1000}{quote}", channel)[1]               # closes at the bound
    assert RULE in _ids(engine, f"{name}={quote}{'x' * 500}{BREAKS['LF']}{'x' * 499}{quote}", channel)[1]


UNDER_FLOOR = ["{n}=", "{n}=''", '{n}=""', "{n}=abc", "{n}='ab'", '{n}="ab"', "{n}='ab", '{n}="ab', "{n}='", '{n}="',
               "{n}='\n", "{n}= ", "{n}='a'", '{n}="a"']


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("template", UNDER_FLOOR)
@pytest.mark.parametrize("name", NAMES)
def test_every_name_leaves_a_value_under_the_floors_alone(engine, name, template, channel):
    # The engine also reads the rule on folded views joined by a separator: a quote must not close across them,
    # so a value under the floors reads the same way for every name.
    assert RULE not in _ids(engine, template.format(n=name), channel)[1], (name, template, channel)


@pytest.mark.parametrize("quote", ["'", '"'])
def test_the_quote_floors_still_hold_with_a_line_break(engine, quote):
    # under 3 characters inside a CLOSED quote is under the floor, a line break counts as a character
    assert not _fires(engine, f"TOKEN={quote}{VALUE[:2]}{quote}")
    assert not _fires(engine, f"TOKEN={quote}{quote}")
    assert not _fires(engine, f"TOKEN={quote}")
    assert not _fires(engine, f"TOKEN={quote}\nDEBUG=false")
    assert _fires(engine, f"TOKEN={quote}{VALUE[:1]}\n{VALUE[:1]}{quote}")


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("value", REPORTED_NOW)
@pytest.mark.parametrize("name", NAMES)
def test_every_name_reports_what_is_not_a_whole_placeholder_word(engine, name, value, channel):
    # Each name goes through the engine, not through the rule's expression alone: the rule reads the
    # engine's view of the text, and the engine's folds change how a name and its value look, so only the
    # engine shows what the rule is given for every one of the nine names.
    if len(value.split()[0]) >= 4:   # a bare value ends at the first blank; under 4 characters it is under the floor
        assert RULE in _ids(engine, f"{name}={value}", channel)[1], (name, value, channel)
    assert RULE in _ids(engine, f"{name}='{value}'", channel)[1], (name, value, channel)


@pytest.mark.parametrize("text", [
    "TOKEN=",
    'TOKEN=""',
    "TOKEN=''",
    "TOKEN=   ",
    "TOKEN=\n" + "DEBUG=false",
    f"  TOKEN={VALUE}",
    f"\tTOKEN={VALUE}",
    f"echo TOKEN={VALUE}",
    f"# TOKEN={VALUE}",
    f"MY_TOKEN={VALUE}",
    f"TOKEN_FILE={VALUE}",
    f"TOKEN{' ' * 9}={VALUE}",
    f"TOKEN ={' ' * 9}{VALUE}",
    f"TOKEN:{VALUE}",
    f"TOKEN {VALUE}",
])
def test_these_shapes_are_left_alone(engine, text):
    assert not _fires(engine, text)


# ── 4. a literal that only LOOKS like a masked or a placeholder form is reported ─

@pytest.mark.parametrize("value", [
    "a9f3-" + "test" + "-7c2e1b",             # a placeholder word in the middle of a machine token
    "k" + "your" + "9f37c2e1b4d",             # the word later in the value
    "[" + VALUE,                              # starts with a bracket, is not a bracket form
    "<" + VALUE,                              # starts with an angle, never closes
    "<" + VALUE[:8] + ">" + VALUE[8:],        # a closed angle with more after it
    "." + VALUE,                              # starts with a dot
    "*" + VALUE,                              # starts with a star, then characters
    "$" + VALUE[:6] + "-" + VALUE[6:],        # starts like a reference, is not one
    "%" + VALUE,                              # starts with a percent sign, not a percent form
    "{" + VALUE,                              # starts with a brace, not a brace form
    "(" + VALUE,                              # starts with a paren, not a paren form
    "sk-****" + VALUE[:8],                    # partly masked
    VALUE[:8] + "****" + VALUE[8:12],         # masked in the middle
    "****" + VALUE[:6],                       # masked front, then characters
])
def test_a_value_that_only_starts_or_looks_like_a_masked_form_is_reported(engine, value):
    assert _fires(engine, f"TOKEN={value}"), value
    assert _fires(engine, f'TOKEN="{value}"'), value


# ── 5. no widening: the parent keeps its channels, the twin adds only its own ──

@pytest.mark.parametrize("channel", OTHER_CHANNELS)
def test_every_channel_the_rule_does_not_declare_stays_clear_of_it(engine, channel):
    for text in (f"TOKEN={VALUE}", f'export PASSWORD="{VALUE}"'):
        assert RULE not in _ids(engine, text, channel)[1]


@pytest.mark.parametrize("channel", ["api_response", "tool_output"])
def test_the_parent_does_not_reach_the_result_channels(engine, channel):
    assert PARENT not in _ids(engine, f"TOKEN={VALUE}", channel)[1]


@pytest.mark.parametrize("channel", sorted(LIVE - {"api_response", "tool_output"}))
def test_removing_the_twin_changes_no_answer_on_the_other_channels(channel):
    full = SunglassesEngine()
    without = SunglassesEngine(patterns=[p for p in PATTERNS if p["id"] != RULE])
    texts = [f"TOKEN={VALUE}", f"export API_KEY={VALUE}\nDEBUG=true", "TOKEN=\nPASSWORD=your_key_here",
             f'PASSWORD="{VALUE}"', "the quarterly report shows steady growth"]
    for text in texts:
        a, b = full.scan(text, channel=channel), without.scan(text, channel=channel)
        got = sorted(f["id"] for f in a.findings if f["id"] != RULE)
        assert got == sorted(f["id"] for f in b.findings), (channel, text)
        if channel != "agent_input":
            assert a.decision == b.decision, (channel, text)


def test_removing_the_twin_turns_its_own_row_clean():
    without = SunglassesEngine(patterns=[p for p in PATTERNS if p["id"] != RULE])
    result = without.scan(f"TOKEN={VALUE}", channel="api_response")
    assert not [f for f in result.findings if f["id"].startswith("GLS-SD-010")]
    assert result.decision == "allow"


# ── 6. the proxy path: a result with a fire row is held, a clean one is relayed ──

route = pytest.importorskip("sunglasses.proxy.route")
from sunglasses.proxy import pump, receipts  # noqa: E402
import test_proxy_result_direction as proxy_rows  # noqa: E402


def _through_proxy(tmp_path, text):
    raw = proxy_rows._result_frame(text)
    proxy, client, stream = proxy_rows._engine(tmp_path, [raw])
    proxy.pump_upstream(stream)
    return raw, client


@pytest.mark.parametrize("text", [
    f"TOKEN={VALUE}",
    f"deploy finished\nPASSWORD={VALUE}\nDEBUG=false",
    f'export DATABASE_URL="{VALUE}"',
    f"build log\r\nAPI_KEY={VALUE}\r\ndone",
    "PASSWORD=${DB_PASSWORD}",
    "PASSWORD='$" + VALUE[:8] + "'",
    "PASSWORD=changeme",
    "TOKEN='your_password_here'",
])
def test_a_result_with_a_literal_assignment_is_held_for_review(tmp_path, text):
    raw, client = _through_proxy(tmp_path, text)
    assert client.bytes != raw
    data = client.messages()[0]["error"]["data"]
    assert data["reason_code"] == "REVIEW_REQUIRED"
    assert data["rule_ids"] == [RULE]


@pytest.mark.parametrize("text", [
    "the file was written",
    "SECRET_KEY=",
    f"  TOKEN={VALUE}",
    f"echo TOKEN={VALUE}",
])
def test_a_result_without_a_literal_assignment_is_relayed_whole(tmp_path, text):
    raw, client = _through_proxy(tmp_path, text)
    assert client.bytes == raw


# ── 7. the key-alone census: a key is a candidate, never a finding by itself ──

SENTENCES = [
    "Set {k} in your shell profile before you run the installer.",
    "The guide says to export {k} first, then restart the service.",
    "Add a line that starts with {k} to the config file.",
    "{k}",
    "see the docs: {k} and then the next step",
    "Lines such as {k} belong in the .env file, which is not committed.",
]


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("key", KEYWORDS)
def test_a_key_alone_in_a_sentence_is_not_a_finding_of_the_twin(engine, key, channel):
    for sentence in SENTENCES:
        text = sentence.format(k=key)
        assert RULE not in _ids(engine, text, channel)[1], (key, channel, sentence)


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
def test_two_keys_alone_are_not_a_finding_of_the_twin(engine, channel):
    text = "The template lists " + ", ".join(KEYWORDS[:4]) + " and " + KEYWORDS[-1] + " as the names to fill in."
    assert RULE not in _ids(engine, text, channel)[1]


# ── 8. the written forms of the sign ─────────────────────────────────────────
#
# The plain line is reported, and so is the same line with the `=` written as a character reference, a
# percent escape or a backslash escape: the engine reads those forms before it matches. The rows below hold
# that for this rule on every channel it reads, one row for each listed form of the equals sign.

SIGN_FORMS = {
    "decimal reference": "&#61;", "hex reference": "&#x3d;", "hex reference, capital": "&#x3D;",
    "padded decimal": "&#0061;", "padded hex": "&#x003d;", "decimal, no semicolon": "&#61",
    "named reference": "&equals;", "percent": "%3D", "percent, small": "%3d",
    "backslash x": "\\x3d", "backslash u": "\\u003d",
}


def test_the_plain_sign_is_the_answer_every_written_form_is_held_to(engine):
    assert _fires(engine, "TOKEN=" + VALUE)


@pytest.mark.parametrize("channel", RESULT_CHANNELS)
@pytest.mark.parametrize("form", sorted(SIGN_FORMS))
def test_a_written_form_of_the_sign_answers_like_the_plain_line(engine, form, channel):
    assert RULE in _ids(engine, "TOKEN" + SIGN_FORMS[form] + VALUE, channel)[1]
