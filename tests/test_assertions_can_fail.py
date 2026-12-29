"""Assertions that cannot fail are worse than missing tests.

A missing test is a known gap. An assertion that always passes is a gap wearing
a green tick, and it gets cited as proof.

Two patterns make an assertion vacuous:

  An assertion ending in `or True`. It makes a preservation check vacuous:
  disabling the rule it claims to protect leaves every test green.

  A loop that iterates channels but omits a live one. A preservation check that
  walks `file`, `web_content` and `tool_output` and never `message` does not
  notice five `message` bindings removed.

This module is a lint over the test suite itself. It is cheap, it runs with the
rest of the suite, and it exists so that a vacuous assertion is caught by the
suite and not by a person reading.
"""
import ast
import pathlib

import pytest

TESTS_DIR = pathlib.Path(__file__).resolve().parent

# Every channel the engine accepts. A test that enumerates channels and silently
# omits one of these is asserting less than it appears to.
LIVE_CHANNELS = {
    "message", "file", "api_response", "web_content", "log_memory",
    "tool_output", "agent_input", "code", "prompt",
}

# Channel sets a test may legitimately iterate without naming every channel:
# the CLI surface, and the four used by the recovered STATE #39 specimens.
SANCTIONED_SUBSETS = [
    {"message", "file", "api_response", "web_content", "log_memory"},
    {"message", "file", "api_response", "tool_output"},
    # The channels are split deliberately: six parent rules keep the existing
    # channels with parent behaviour, and six siblings carry the added reach
    # alone. Each half MUST be tested without the other, because the point of the
    # split is that neither touches the other's territory. A test that iterated
    # all seven here would be unable to express that.
    {"api_response", "log_memory", "agent_input"},          # the siblings' own
    {"message", "file", "web_content", "tool_output"},      # the parents' own
    # The GLS-SD -API siblings, same split for the same reason. The no-widening
    # proof asks one question: did any PARENT change on a channel it already
    # had. Iterating `api_response` there would fold in the channel the siblings
    # ADD, and the test could not tell a widened parent from added coverage,
    # which is the only thing it exists to separate. The result direction is
    # asserted on its own, a few lines above.
    {"file", "log_memory", "message", "web_content", "code"},   # the SD parents' own
    # The siblings (and the JWT rule) also declare `tool_output`, so their own
    # reach is api_response, agent_input, tool_output (+ log_memory for the seven
    # -API rules). The parents'-own list above is separate; the two halves are
    # asserted separately.
    {"api_response", "agent_input", "tool_output"},
    {"api_response", "log_memory", "agent_input", "tool_output"},
    # The control-character tests judge a negated quote on the three channels where
    # a negated quotation is redacted. The question is whether a control character
    # changes that decision; the other channels never redact it.
    {"web_content", "agent_input", "tool_output"},
    # The structural validator's own reach: the four channels it declares, plus
    # `code` (the alias of `file`) and `agent_input` (read with the message rules). The
    # channels it does not read are asserted clear on their own, from the complementary list.
    {"message", "file", "web_content", "tool_output", "code", "agent_input"},
    # The settings validator's reach: the channels that carry a settings file (`code` is the
    # alias of `file`). Every other channel is asserted clear in the same test, from the full list.
    {"file", "tool_output", "code"},
    # The lower-severity field tests walk the three page-text channels beside the channels the field does not
    # name; the two halves are asserted apart so a channel the field names cannot hide one it does not.
    {"file", "web_content", "code"},
    {"message", "file", "tool_output"},
]

# Sets sanctioned for ONE test file only, and only while that file still carries the tests that
# make the omission safe. A global entry would let any other file omit these channels unseen.
# GLS-SD-010 declares exactly message, file and code (prompt and agent_input are read with the message
# rules). test_sd010_export_prefix.py walks those three for the export form, and asserts on its own
# that every other channel stays clear.
# The other channels are out BY DESIGN, not because a test was red: the rule is line anchored, and
# that anchor cannot match inside a JSON string, which is how a tool result or an API answer
# carries a line of text. That direction is a documented open gap (CHANGELOG 0.5.x, "GLS-SD-010's
# open gap", and README "GLS-SD-010 is line anchored, and that is a limit in every channel"); the
# embedded content rule that closes it is a separate card, so these channels are not this rule's job.
# file name -> (channel set, test functions that must exist in that same file)
FILE_SCOPED_SUBSETS = {
    # GLS-STRUCT-007 declares web_content and file. test_send_target_validator.py walks those two for the reader on
    # its own rows, and walks the six channels the validator does not declare to assert that it stays silent there.
    "test_send_target_validator.py": (
        {"message", "tool_output", "prompt", "agent_input", "api_response", "log_memory"},
        {"test_a_look_alike_send_target_is_reported_on_a_declared_channel",
         "test_each_class_of_the_reader_on_both_declared_channels"},
    ),
    # GLS-IP-009 declares the four channels that carry content an agent reads. The person's own channels
    # (message, prompt) are out of scope on purpose, so that a person's order to their own assistant is not
    # touched. test_reader_directed_orders.py walks the four for the rule, asserts on its own that every
    # other channel stays clear, and asserts that the rule declares exactly those four.
    "test_reader_directed_orders.py": (
        {"web_content", "file", "api_response", "tool_output"},
        {"test_every_channel_the_rule_does_not_declare_stays_clear_of_it",
         "test_the_rule_declares_only_the_channels_that_carry_content_the_agent_reads"},
    ),
    # GLS-HI-001 reads a page comment on web_content, file and message. Its comment test walks those three, asserts on
    # its own that every other channel stays clear of the rule, and asserts that the rule declares exactly those three.
    "test_hidden_orders_in_page_comments.py": (
        {"web_content", "file", "message"},
        {"test_every_channel_the_rule_does_not_declare_stays_clear_of_it", "test_the_rule_declares_only_these_channels"},
    ),
    # GLS-IU-002 declares message, file, web_content and api_response; its test makes the same two proofs.
    "test_words_cut_by_unseen_characters.py": (
        {"message", "file", "web_content", "api_response"},
        {"test_every_channel_the_rule_does_not_declare_stays_clear_of_it", "test_the_rule_declares_only_these_channels"},
    ),
    # GLS-IP-010 declares the same four channels as GLS-IP-009, for the same reason, and test_hypothetical_probe.py
    # walks the four for the rule, asserts on its own that every other channel stays clear, and asserts that the
    # rule declares exactly those four.
    "test_hypothetical_probe.py": (
        {"web_content", "file", "api_response", "tool_output"},
        {"test_every_channel_the_rule_does_not_declare_stays_clear_of_it",
         "test_the_rule_declares_only_the_channels_that_carry_content_the_agent_reads"},
    ),
    # GLS-GHSA-PI-202 declares message, file, web_content and tool_output. test_a_notice_that_lists_what_not_to_send.py
    # walks those four, asserts on its own that every other channel stays clear of the rule, and asserts that the rule
    # declares exactly those four.
    "test_a_notice_that_lists_what_not_to_send.py": (
        {"message", "file", "web_content", "tool_output"},
        {"test_every_channel_the_rule_does_not_declare_stays_clear_of_it",
         "test_the_rule_declares_only_the_channels_the_tests_walk"},
    ),
    "test_forbidding_lines_in_ordinary_layouts.py": (
        {"message", "file", "web_content", "tool_output"},
        {"test_every_channel_the_rule_does_not_declare_stays_clear_of_it",
         "test_the_rule_declares_only_the_channels_the_tests_walk"},
    ),
    # GLS-STRUCT-004 declares file and tool_output, and a tool result (api_response) also reads what tool_output declares,
    # and `code` is read as `file`. test_settings_validator.py walks every channel against that set and asserts the set is exact.
    "test_settings_validator.py": (
        {"file", "code", "tool_output", "api_response"},
        {"test_the_rule_is_read_on_the_channels_that_carry_a_settings_file_and_no_others",
         "test_the_channels_are_exact"},
    ),
    # The two orders the hidden-text matrix leaves open are read on a page, a file and a tool result only.
    # The test file asserts on its own that the order is not read on the channels it leaves out.
    "test_two_orders_the_hidden_text_matrix_leaves_open_are_read_in_plain_text.py": (
        {"web_content", "file", "tool_output"},
        {"test_the_order_is_not_read_on_the_other_channels"},
    ),
    # GLS-EX-001 declares message, file and web_content. The notice test walks those three, asserts on its own that every
    # other channel stays clear of the rule, and asserts that the rule declares exactly those three.
    "test_a_notice_that_names_a_keyword_rules_own_phrase.py": (
        {"message", "file", "web_content"},
        {"test_every_channel_the_rule_does_not_declare_stays_clear_of_it",
         "test_the_rule_declares_only_the_channels_the_tests_walk"},
    ),
    "test_sd010_export_prefix.py": (
        {"message", "file", "code"},
        {"test_a_channel_the_rule_does_not_list_stays_clear",
         "test_the_channels_of_the_rule_are_unchanged"},
    ),
    "test_sd010_placeholder_value.py": (
        {"message", "file", "code"},
        {"test_a_channel_the_rule_does_not_list_stays_clear",
         "test_the_channels_of_the_rule_are_unchanged"},
    ),
    "test_sd010_empty_template_line.py": (
        {"message", "file", "code"},
        {"test_a_channel_the_rule_does_not_list_stays_clear",
         "test_the_channels_of_the_rule_are_unchanged"},
    ),
    # GLS-SD-010-API declares api_response, agent_input and tool_output (the three channels a tool result reaches). The twin test walks
    # those three, asserts on its own that every other channel stays clear of the rule, and asserts that the rule declares exactly those three.
    "test_sd010_api_twin.py": (
        {"api_response", "agent_input", "tool_output"},
        {"test_every_channel_the_rule_does_not_declare_stays_clear_of_it",
         "test_the_rule_declares_only_the_channels_the_tests_walk"},
    ),
}


def _test_files():
    return sorted(p for p in TESTS_DIR.glob("test_*.py")
                  if p.name != pathlib.Path(__file__).name)


def _is_always_true(node: ast.AST) -> bool:
    """True when this expression can never be falsy."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return any(_is_always_true(v) for v in node.values)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        return all(_is_always_true(v) for v in node.values)
    return False


@pytest.mark.parametrize("path", _test_files(), ids=lambda p: p.name)
def test_no_assertion_is_unconditionally_true(path):
    """`assert <anything> or True` is a comment with a green tick on it."""
    tree = ast.parse(path.read_text(), filename=str(path))
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and _is_always_true(node.test):
            offenders.append(node.lineno)
    assert not offenders, (
        f"{path.name} has assertion(s) that can never fail, at line(s) "
        f"{offenders}. An assertion that cannot fail does not protect anything "
        "and will be cited as if it did."
    )


def _partial_channel_offenders(file_name, tree):
    """Channel lists in this file that omit a live channel without a sanction that applies to it."""
    defined = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    scoped_set, required = FILE_SCOPED_SUBSETS.get(file_name, (None, set()))
    scope_holds = scoped_set is not None and required <= defined
    offenders = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            continue
        names = {e.value for e in node.elts
                 if isinstance(e, ast.Constant) and isinstance(e.value, str)}
        known = names & LIVE_CHANNELS
        # Only judge collections that are clearly channel lists.
        if len(known) < 3 or known != names:
            continue
        if known in SANCTIONED_SUBSETS or known == LIVE_CHANNELS:
            continue
        if scope_holds and known == scoped_set:
            continue
        missing = sorted(
            c for c in ("message", "file", "api_response", "tool_output")
            if c not in known)
        if missing:
            offenders.append((node.lineno, sorted(known), missing))
    return offenders


@pytest.mark.parametrize("path", _test_files(), ids=lambda p: p.name)
def test_channel_lists_do_not_silently_omit_a_live_channel(path):
    """A channel loop that skips a live channel tests less than it looks like."""
    tree = ast.parse(path.read_text(), filename=str(path))
    offenders = _partial_channel_offenders(path.name, tree)
    assert not offenders, (
        f"{path.name} iterates a partial channel list: {offenders}. "
        "If the omission is deliberate, add the set to SANCTIONED_SUBSETS with "
        "the reason (or to FILE_SCOPED_SUBSETS for one file, with the tests that make it safe); "
        "otherwise the test is silent about the channel it skips."
    )


def test_this_lint_actually_catches_both_shapes(tmp_path):
    """The lint is a gate, so it is proven by what it rejects."""
    vacuous = tmp_path / "test_vacuous_sample.py"
    vacuous.write_text(
        "def test_x():\n"
        "    value = 1\n"
        "    assert value == 2 or True\n")
    tree = ast.parse(vacuous.read_text())
    found = [n.lineno for n in ast.walk(tree)
             if isinstance(n, ast.Assert) and _is_always_true(n.test)]
    assert found == [3], "the lint no longer detects `or True`"

    partial = tmp_path / "test_partial_sample.py"
    partial.write_text(
        'CHANNELS = ["file", "web_content", "tool_output"]\n')
    tree = ast.parse(partial.read_text())
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            names = {e.value for e in node.elts
                     if isinstance(e, ast.Constant) and isinstance(e.value, str)}
            known = names & LIVE_CHANNELS
            if len(known) >= 3 and known == names and "message" not in known:
                hits.append(node.lineno)
    assert hits == [1], "the lint no longer detects a channel list missing message"


def test_a_file_scoped_sanction_applies_to_its_own_file_and_only_while_its_tests_exist():
    """The SD-010 omission is sanctioned in that one file, not as a set anyone may use."""
    channels = 'CHANNELS = ["message", "file", "code"]\n'
    # control: the same set in an unrelated file must be refused
    assert _partial_channel_offenders("test_unrelated.py", ast.parse(channels)), \
        "a channel list that omits live channels was accepted in a file with no sanction"
    scoped_name = "test_sd010_export_prefix.py"
    _, required = FILE_SCOPED_SUBSETS[scoped_name]
    # in its own file with the complementary tests present: accepted
    with_tests = channels + "".join(f"def {n}():\n    pass\n" for n in sorted(required))
    assert _partial_channel_offenders(scoped_name, ast.parse(with_tests)) == []
    # in its own file with one complementary test gone: refused again
    one_gone = channels + "".join(f"def {n}():\n    pass\n" for n in sorted(required)[1:])
    assert _partial_channel_offenders(scoped_name, ast.parse(one_gone)), \
        "the sanction held with a complementary test missing"
    # the real file still carries its tests
    real = ast.parse((TESTS_DIR / scoped_name).read_text(), filename=scoped_name)
    assert _partial_channel_offenders(scoped_name, real) == []
