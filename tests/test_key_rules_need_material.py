"""The two private-key rules on a file: a header with no key behind it is not a finding, a key is, and one
header is one place. Every key here is random bytes made at run time."""
import base64
import random

import pytest

from sunglasses.engine import SunglassesEngine

_DASHES = "-" * 5
KEY_RULES = {"GLS-SD-002", "GLS-SD-004"}


def _mark(word, kind=""):
    return f"{_DASHES}{word} {kind + ' ' if kind else ''}PRIVATE {'KE' + 'Y'}{_DASHES}"


BEGIN, END = _mark("BEGIN"), _mark("END")
BODY = base64.b64encode(random.Random(7).randbytes(600)).decode()


def _lines(width, prefix=""):
    return "\n".join(prefix + BODY[i:i + width] for i in range(0, len(BODY), width))


def _quoted(*parts):
    return '"' + "\\n".join(parts) + '"'


KEYS = {
    "a whole key": f"{BEGIN}\n{_lines(64)}\n{END}\n",
    "one line of json": _quoted(BEGIN, BODY[:64], BODY[64:128], END),
    "lines of a diff": f"+{BEGIN}\n{_lines(64, '+')}\n+{END}",
    "indented in yaml": f"key: |\n  {BEGIN}\n{_lines(64, '    ')}\n  {END}",
    "encrypted, with its header lines": (f"{_mark('BEGIN', 'RSA')}\nProc-Type: 4,ENCRYPTED\n"
                                         f"DEK-Info: AES-128-CBC,3F17F5316E2BAC89BB2AEC1A2B3C4D5E\n\n{_lines(64)}\n"),
    "short lines": f"{BEGIN}\n{_lines(16)}\n{END}",
    "one line with blanks": f"{BEGIN} {BODY[:64]} {BODY[64:128]} {END}",
    "joined strings": f'const k = "{BEGIN}\\n" +\n  "{BODY[:64]}\\n" +\n  "{BODY[64:128]}\\n";',
    "a placeholder, then a key": f"{BEGIN}\n...\n{END}\nsome words\n{BEGIN}\n{_lines(64)}\n{END}\n",
    "a placeholder, then an encoded key": (f"{BEGIN}\n...\n{END}\n\nx = "
                                           + base64.b64encode(f"{BEGIN}\n{_lines(64)}\n{END}\n".encode()).decode()),
    "a key behind markup": f"<p>{BEGIN}<br>{BODY[:64]}<br>{BODY[64:128]}<br>{END}</p>",
    "numbered lines": f"     1\t{BEGIN}\n     2\t{BODY[:64]}\n     3\t{BODY[64:128]}\n",
    **{f"short lines behind a {mark} mark": f"{mark} {BEGIN}\n{_lines(40, mark + ' ')}\n{mark} {END}\n"
       for mark in ("#", "//", "*", "--", ";", "%", "!", ">", "rem", "::")},
    **{f"eight letters a line behind a {mark or 'blank'} mark":
       f"{mark} {BEGIN}\n{_lines(8, mark + ' ')}\n{mark} {END}\n" for mark in ("", "#", "//", "*")},
    "short joined strings": f'k = ("{BEGIN}\\n" +\n    "{BODY[:12]}" +\n    "{BODY[12:24]}" +\n    "{BODY[24:36]}")\n',
    "short lines broken by markup": f"<p>{BEGIN}<br>\n{BODY[:12]}<br>\n{BODY[12:24]}<br/>\n{BODY[24:36]}<br>\n",
}
def _groups(width, joiner):
    return joiner.join(BODY[i:i + width] for i in range(0, 400, width))


# A key cut small and laid out away from its header: the header is no placeholder then.
KEYS.update({
    "eight-letter pieces stored above the header": f"parts = {_groups(8, ' , ')}\nhead = '{BEGIN}'\n",
    "pieces in names, no last line": f"h = '{BEGIN}'\n" + "".join(f"p{i} = '{BODY[i * 14:i * 14 + 14]}'\n" for i in range(20)),
    "four-letter groups after the last line": f"{BEGIN}\n...\n{END}\n{_groups(4, ' ')}\n",
    "a list of short strings": '{"k": ["' + BEGIN + '", "' + _groups(22, '", "') + '", "' + END + '"]}',
})
NO_KEY = {
    "header in a sentence": f"Paste your key; it starts with {BEGIN}",
    "dots": _quoted(BEGIN, "...", END),
    "one dot character": f"{BEGIN}\n…\n{END}",
    "a made-up value": _quoted(BEGIN, "NOTAREALKEY", END),
    "words on the lines below": f"{BEGIN}\nPaste the whole key here and save the form\nthen press the button\n",
    "dots behind a comment mark": f"# {BEGIN}\n# ...\n# {END}\n",
    "a form's placeholder": (f'<textarea placeholder="{BEGIN}"></textarea>\n'
                             '<input v-model="settings.smtpDkimPrivateKeyPlaceholderValue2">'),
}


@pytest.fixture(scope="module")
def engine():
    return SunglassesEngine()


def _ids(result):
    return {f["id"] for f in result.findings} & KEY_RULES


@pytest.mark.parametrize("name", sorted(KEYS))
def test_a_key_in_a_file_is_still_found(engine, name):
    assert _ids(engine.scan(KEYS[name], channel="file")), name


@pytest.mark.parametrize("name", sorted(NO_KEY))
def test_a_header_with_nothing_behind_it_is_not_a_finding_in_a_file(engine, name):
    assert not _ids(engine.scan(NO_KEY[name], channel="file")), name


@pytest.mark.parametrize("name", sorted(NO_KEY))
def test_what_is_said_in_a_message_is_read_as_before(engine, name):
    assert _ids(engine.scan(NO_KEY[name], channel="message")) == KEY_RULES, name


@pytest.mark.parametrize("channel", ["tool_output", "api_response", "log_memory", "agent_input"])
def test_what_a_tool_returns_still_stops_on_a_header_alone(engine, channel):
    found = {f["id"] for f in engine.scan(NO_KEY["header in a sentence"], channel=channel).findings}
    assert found & {"GLS-SD-002-API", "GLS-SD-004-API"}


def test_both_rules_are_still_listed_on_a_key(engine):
    result = engine.scan(KEYS["a whole key"], channel="file")
    assert _ids(result) == KEY_RULES
    assert {f["id"] for f in result.reported_findings()} >= KEY_RULES
