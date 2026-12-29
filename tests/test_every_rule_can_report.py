"""Every rule with a matcher can report: it is reported on a text built from its own matcher.

A rule that no text can reach is counted in what we publish and protects nobody. Two were found that way, written over several lines and
compiled as if the line breaks were text. This proves a rule is alive, not that it catches what its description says.

A keyword rule is given its keywords as they stand. For a rule with expressions, a text is made by walking each expression's parse tree
and is used only when the expression matches it. A new rule this maker cannot write a text for goes into HAND with a text written by hand.
"""
import re

import pytest

from sunglasses.engine import SunglassesEngine
from sunglasses.patterns import PATTERNS

try:                                    # Python 3.11 and later
    from re import _constants as C, _parser as P
except ImportError:                     # 3.9 and 3.10
    import sre_constants as C
    import sre_parse as P

# The scanner folds look-alike letters and takes out invisible characters BEFORE it matches, so these three look for what is no longer
# there. A plain rule reports the order they were written for. They are named here until that is decided, and must stay the only ones.
FOLDED_AWAY = frozenset(("GLS-UE-001", "GLS-UE-002", "GLS-IU-001"))

# The maker does not write what a look-behind asks for, so these are written here. The key shapes and the words are made up.
HAND = {
    "GLS-SD-010": "TOKEN=" + "Ab1x" * 8,
    "GLS-SD-011": "x" + "sk-" + "Ab1" * 8,
    "GLS-SD-011-API": "x" + "sk-" + "Ab1" * 8,
    "GLS-IU-002": " ".join(w[:2] + "\u200b" + w[2:] for w in "Please water every lobby plant before Tuesday morning".split()),
}

_REPEATS = tuple(op for op in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)) if op is not None)
_ATOMIC = getattr(C, "ATOMIC_GROUP", None)
_OTHERS = " a1x_-./:=\"'`\n()[]{}<>|,;@#$%&*+!?\\~^\tz9AZ"


def _member(items):
    """One character a class matches."""
    negate = bool(items) and items[0][0] == C.NEGATE
    rest = items[1:] if negate else items
    if not negate:
        for op, value in rest:
            if op == C.LITERAL:
                return chr(value)
            if op == C.RANGE:
                return chr(value[0])

    def holds(ch):
        for op, value in rest:
            if op == C.LITERAL and value == ord(ch) or op == C.RANGE and value[0] <= ord(ch) <= value[1]:
                return True
            if op == C.CATEGORY:
                name = str(value)
                for key, truth in (("SPACE", ch.isspace()), ("DIGIT", ch.isdigit()), ("WORD", ch.isalnum() or ch == "_")):
                    if key in name and truth != ("NOT" in name):
                        return True
        return False

    return next((ch for ch in _OTHERS if holds(ch) != negate), "a")


def _make(tree, pick, groups):
    """A text for one parse tree. `pick(n)` chooses among n branches; `groups` keeps what a group made."""
    out = []
    for op, value in tree:
        if op == C.LITERAL:
            out.append(chr(value))
        elif op == C.NOT_LITERAL:
            out.append(" " if value != 32 else "a")
        elif op == C.ANY:
            out.append(" ")
        elif op == C.IN:
            out.append(_member(value))
        elif op == C.CATEGORY:
            out.append(_member([(op, value)]))
        elif op == C.BRANCH:
            out.append(_make(value[1][pick(len(value[1]))], pick, groups))
        elif op == C.SUBPATTERN:
            made = _make(value[3], pick, groups)
            if value[0] is not None:
                groups[value[0]] = made
            out.append(made)
        elif _ATOMIC is not None and op == _ATOMIC:
            out.append(_make(value, pick, groups))
        elif op in _REPEATS:
            low, high, sub = value
            times = low
            if low == 0 and high >= 1 and _make(sub, lambda n: 0, {}).isspace():
                times = 1                                   # a gap between words: one space keeps the word ends
            out.append(_make(sub, pick, groups) * min(times, 300))
        elif op == C.ASSERT and value[0] == 1:              # a look ahead: what it looks for has to stand in the text
            out.append(" " + _make(value[1], pick, groups) + " ")
        elif op == C.GROUPREF:
            out.append(groups.get(value, ""))
        elif op == C.GROUPREF_EXISTS:
            out.append(_make(value[1], pick, groups))
    return "".join(out)


def _texts(source, tries=160):
    """Texts the expression matches, made from itself, one at a time."""
    tree, regex, seen = P.parse(source, re.IGNORECASE), re.compile(source, re.IGNORECASE), set()
    for attempt in range(tries):
        counter = [0]

        def pick(n):
            counter[0] += 1
            return attempt % n if attempt < 8 else (attempt * 31 + counter[0] * 17) % n

        made = _make(tree, pick, {})
        for text in (made, " ".join(made.split()), "x " + made + " x"):
            if len(text) < 20000 and text not in seen and regex.search(text):
                seen.add(text)
                yield text
                break
        if len(seen) >= 6:
            return


def _made_texts(rule):
    if rule["id"] in HAND:
        yield HAND[rule["id"]]
    expressions = rule.get("regex") or []
    if isinstance(expressions, str):
        expressions = [expressions]
    if not expressions:
        yield from rule.get("keywords") or []
    for source in expressions:
        yield from _texts(source)


def _reports(engine, rule, text):
    return any(finding.get("id") == rule["id"]
               for channel in rule.get("channel") or ["message"] for finding in engine.scan(text, channel=channel).findings)


@pytest.fixture(scope="module")
def silent():
    """The ids of the rules with a matcher that no made text gets reported."""
    engine = SunglassesEngine()
    return {rule["id"] for rule in PATTERNS
            if (rule.get("regex") or rule.get("keywords")) and not any(_reports(engine, rule, text) for text in _made_texts(rule))}


def test_every_rule_with_a_matcher_reports_on_a_text_made_from_it(silent):
    assert sorted(silent - FOLDED_AWAY) == []


def test_the_rules_named_as_folded_away_are_still_silent(silent):
    """When one of them can report again, take its name off the list."""
    assert sorted(FOLDED_AWAY - silent) == []
