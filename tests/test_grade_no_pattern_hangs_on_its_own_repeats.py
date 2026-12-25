"""No pattern of the grade takes more than a second on a run of its own repeated part with an end that fails.

A repeated group that can split the same text two ways tries every split when what follows does not match, so each repeat more doubles the time. Three
such patterns took longer than the stop for a file on about eighteen long flags, and hand-written lines did not hold that shape. So the pieces are made
from the patterns themselves: every group that repeats is fed text of its own, 10, 20 and 40 times. What this cannot feed is named below.
"""
import ast
import importlib
import pathlib
import pkgutil
import random
import re
import signal
try:                                        # 3.11 and later
    from re import _constants as C
    from re import _parser
except ImportError:                         # 3.9 and 3.10
    import sre_constants as C
    import sre_parse as _parser
ATOMIC_GROUP, POSSESSIVE_REPEAT = (getattr(C, name, None) for name in ("ATOMIC_GROUP", "POSSESSIVE_REPEAT"))      # known to 3.11 and later

import pytest

import sunglasses

BOUND = 1.0                          # processor seconds for one pattern, all its pieces together
TIMES = (10, 20, 40)
SAMPLES = 40                         # pieces made for each repeated group
END = "\x01"
POOL = "aAx1_-.,:;=/\\ \t\n\"'`$~(){}[]<>|&#@!?*+%^"
NOT_FED = set()                      # patterns no piece can be made for, by name; filled only with a reason
RE_CALLS = {"compile", "search", "match", "fullmatch", "sub", "subn", "findall", "finditer", "split"}

pytestmark = pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="needs a processor-time alarm")


class _Slow(Exception):
    pass


class _Cannot(Exception):
    pass


def _alarm(*_):
    raise _Slow()


def _in_class(items, ch):
    negate = items[0][0] is C.NEGATE
    hit = False
    for op, value in items[1:] if negate else items:
        if op is C.LITERAL:
            hit = hit or ord(ch) == value
        elif op is C.RANGE:
            hit = hit or value[0] <= ord(ch) <= value[1]
        elif op is C.CATEGORY:
            name = str(value)
            found = ch.isdigit() if "DIGIT" in name else ch.isspace() if "SPACE" in name else ch == "\n" if "LINEBREAK" in name else ch.isalnum() or ch == "_"
            hit = hit or found != ("_NOT_" in name)
        else:
            raise _Cannot(str(op))
    return hit != negate


def _one_of(chars, rng):
    if not chars:
        raise _Cannot("no character fits")
    return rng.choice(chars)


def _make(nodes, rng, groups):
    """A text the parsed nodes are likely to match. Looks and anchors give nothing."""
    out = []
    for op, value in nodes:
        if op is C.LITERAL:
            out.append(chr(value))
        elif op is C.NOT_LITERAL:
            out.append(_one_of([c for c in POOL if ord(c) != value], rng))
        elif op is C.ANY:
            out.append(rng.choice("a- ."))
        elif op is C.IN:
            fits = [c for c in POOL if _in_class(value, c)]
            if not fits:                                        # a class of letters or of signs the pool does not hold
                fits = [chr(v) if o is C.LITERAL else chr(v[0]) for o, v in value if o in (C.LITERAL, C.RANGE)]
            out.append(_one_of(fits, rng))
        elif op is C.BRANCH:
            out.append(_make(rng.choice(value[1]), rng, groups))
        elif op is C.SUBPATTERN:
            text = _make(value[3], rng, groups)
            groups[value[0]] = text
            out.append(text)
        elif op is ATOMIC_GROUP:
            out.append(_make(value, rng, groups))
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT, POSSESSIVE_REPEAT):
            low, high, body = value
            times = min(low + rng.choice((0, 0, 1, 2)), high if high is not C.MAXREPEAT else low + 2)
            out.append("".join(_make(body, rng, groups) for _ in range(times)))
        elif op is C.GROUPREF:
            out.append(groups.get(value, ""))
        elif op is C.GROUPREF_EXISTS:
            out.append(_make(value[1], rng, groups))
        elif op not in (C.AT, C.ASSERT, C.ASSERT_NOT):
            raise _Cannot(str(op))
    return "".join(out)


def _is_a_group(body):
    return len(body) != 1 or body[0][0] not in (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN)


def _repeats(nodes, before=()):
    """(what stands before it, the body) of every group that may repeat ten times or more."""
    for i, (op, value) in enumerate(nodes):
        lead = before + tuple(nodes[:i])
        if op in (C.MAX_REPEAT, C.MIN_REPEAT):
            low, high, body = value
            if (high is C.MAXREPEAT or high >= TIMES[0]) and _is_a_group(body):
                yield lead, body
            yield from _repeats(body, lead)
        elif op is C.SUBPATTERN:
            yield from _repeats(value[3], lead)
        elif op is C.BRANCH:
            for branch in value[1]:
                yield from _repeats(branch, lead)
        elif op in (C.ASSERT, C.ASSERT_NOT):
            yield from _repeats(value[1], lead)


def _feed(rx):
    """Runs every repeated group of the pattern on pieces of its own. Returns False when no piece could be made; raises _Slow past the bound."""
    tree = list(_parser.parse(rx.pattern, rx.flags))
    jobs = []
    for lead, body in _repeats(tree):
        rng = random.Random(rx.pattern)
        texts = {}
        for _ in range(SAMPLES):
            try:
                groups = {}
                texts[(_make(lead, rng, groups), _make(body, rng, groups))] = None
            except _Cannot:
                pass
        pieces = [(lead_text, piece) for lead_text, piece in texts if piece]
        if not pieces:
            return False
        jobs += pieces
    signal.setitimer(signal.ITIMER_VIRTUAL, BOUND)
    try:
        for times in TIMES:
            for lead_text, piece in jobs:
                rx.search(lead_text + piece * times + END)
    finally:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
    return True


def _compiled(value):
    if isinstance(value, re.Pattern):
        yield value
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _compiled(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _compiled(item)


def _patterns():
    """{name: pattern} of the grade's modules: what a module holds, and what a function compiles from a string written where it stands."""
    out, seen = {}, set()
    for info in pkgutil.iter_modules(sunglasses.__path__):
        if not info.name.startswith("grade"):
            continue
        module = importlib.import_module("sunglasses." + info.name)
        for name, value in sorted(vars(module).items()):
            for rx in _compiled(value):
                if isinstance(rx.pattern, str) and (rx.pattern, rx.flags) not in seen:
                    seen.add((rx.pattern, rx.flags))
                    out["%s.%s#%d" % (info.name, name, len(out))] = rx
        for node in ast.walk(ast.parse(pathlib.Path(module.__file__).read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in RE_CALLS
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "re"
                    and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                rx = re.compile(node.args[0].value)
                if (rx.pattern, rx.flags) not in seen:
                    seen.add((rx.pattern, rx.flags))
                    out["%s:%d" % (info.name, node.lineno)] = rx
    return out


@pytest.fixture
def alarm():
    old = signal.signal(signal.SIGVTALRM, _alarm)
    yield
    signal.signal(signal.SIGVTALRM, old)


def test_no_pattern_of_the_grade_hangs_on_its_own_repeats(alarm):
    patterns = _patterns()
    slow, not_fed = [], set()
    for name, rx in patterns.items():
        try:
            if not _feed(rx):
                not_fed.add(name.split("#")[0])
        except _Slow:
            slow.append((name, rx.pattern[:80]))
    assert len(patterns) > 700
    assert slow == []
    assert not_fed == NOT_FED


@pytest.mark.parametrize("pattern", [
    r"(?:curl|wget)(?:\s+-{1,2}[\w-]+(?:[= ]\S+)?)*\s+[\"']?host\.invalid\s*\|",
    r"(?:npx|uvx)\s+(?:-{1,2}[\w-]+(?:[= ]\S+)?\s+)*[\"']?github:",
    r"\bnpx" + r"(?:\s+(?:-r|--from)\s+[^\s=-][^\s=]*|\s+-{1,2}[\w-]+)*" + r"\s*[\"'(]?(?:git\+)?\Z",
    "(?<![\\w.\\-/])[`\"']?[\\w.\\-/]{1,200}\\.\\w{1,12}[`\"']?(?:(?:[ \\t,()]|or\\b|and\\b){1,8}[`\"']?[\\w.\\-/]{1,200}\\.\\w{1,12}[`\"']?){0,12}[ \\t)]{0,8}[ \\t](?:from|in)[ \\t]{1,8}X",
])
def test_this_sweep_turns_red_on_the_old_forms(alarm, pattern):
    with pytest.raises(_Slow):
        _feed(re.compile(pattern))
