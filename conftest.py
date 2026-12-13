"""Pytest fixtures for SUNGLASSES test suite.

ONE ENGINE PER MODULE, NOT ONE PER TEST, WHERE THAT IS HONEST.

Compiling the full ruleset costs about 1.9 s locally and roughly 3 s on a
starved runner. A helper that builds an engine inside itself pays that once per
TEST, so a 78-test module spends two minutes compiling the same rules 78 times
and scanning for under a second. That is most of why #164's integrity job hit
the 180 minute cap at 30%.

The fix is a module-scoped engine, and the honest part is not the fixture, it is
proving the sharing is safe and keeping it that way:

  `shared_engine`   built once per module. For tests that only SCAN.
  `engine`          built per test, unchanged. For tests that MUTATE an engine,
                    toggle extractors or edit config, where sharing would make
                    one test's setup another test's surprise.
  `engine_budget`   a runtime guard. It counts real constructor calls during a
                    module and fails if a test builds its own engine anyway, so
                    the next author cannot quietly reintroduce 78 compiles.

`engine_budget` counts the CONSTRUCTOR rather than grepping the source for
`SunglassesEngine(`, because a source grep answers a question about text and
the question here is about calls. A comment, a docstring or a string literal
naming the class is not a compile; a helper three files away that builds one is.
"""
import atexit
import collections
import contextlib
import os
import re
import signal
import threading
import time

import pathlib
import sys
import pytest

from sunglasses.engine import SunglassesEngine


@contextlib.contextmanager
def _fails_rather_than_hangs(seconds):
    """Bound a BLOCKING call, so a row that would hang fails instead.

    A wall-clock assertion written after the call cannot do this, and that is
    not a nitpick -- it is the whole difference. `assert elapsed < N` only runs
    once the call has already returned, so against a genuinely stuck operation
    it is never reached and the row hangs until something outside kills it.
    Measured while writing this: a row whose deadline was mutated away sat for
    180 s with a 60 s "backstop" two lines below it, untouched.

    So the bound is armed BEFORE the call and interrupts it. The number is a
    hang guard and nothing else -- it is not a performance assertion, and it is
    set far above anything a loaded runner produces, because the thing these
    rows prove is the RECORDED OUTCOME and a clock next to that outcome can
    only add a way to fail while the outcome is right.

    SIGALRM and the main thread are required rather than optional. A guard
    that quietly becomes a no-op where it cannot arm is a check that skips
    itself, which is worse than no check: every row using it would keep
    passing and none of them would be bounded. The proxy suites that use this
    already require POSIX process groups, so there is no platform where the
    rows run and the guard could not.
    """
    if not hasattr(signal, "SIGALRM"):
        raise RuntimeError(
            "fails_rather_than_hangs needs SIGALRM; refusing to run unbounded "
            "rather than pass an unguarded row")
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError(
            "fails_rather_than_hangs must arm on the main thread; refusing to "
            "run unbounded rather than pass an unguarded row")

    def fire(_signum, _frame):
        raise TimeoutError(
            f"blocked for more than {seconds}s; the operation this row bounds "
            f"did not return, so the deadline it exists to prove never fired")

    previous = signal.signal(signal.SIGALRM, fire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.fixture
def fails_rather_than_hangs():
    """The guard above, as a fixture.

    A fixture rather than an import because `from conftest import ...` does not
    mean what it looks like: with a `conftest.py` in `tests/` as well, the name
    resolves to the NEARER one and the import fails at collection. pytest
    injects fixtures by name from the whole conftest chain, which is the
    mechanism that actually exists for sharing this.
    """
    return _fails_rather_than_hangs


# ── EVERY re.compile, TIMED, WHEN ASKED AND NEVER OTHERWISE ────────────────
#
# The question (CI_312_LEG.md §12): the 3.12 integrity leg carries 41 fixed
# waits against 3.13 on the same commit, counted twice, and the patch version
# is eliminated. Construction is where the frames land (§11), and on the box
# construction is 71% `re.compile` -- 3,075 calls over 2,986 distinct sources
# against a 512-entry cache, so nearly everything recompiles every time.
#
# That is a MULTIPLIER, not an answer. Locally 3.12 and 3.13 build within 4%,
# so this box cannot say why CI differs. But if per-compile cost is what
# differs on that runner, it is multiplied by 3,075 per construction. This
# measures exactly that, on both legs, and the 3.13 leg is the control: a
# difference visible on both is not the 3.12 gap.
#
# A FILE, NOT A STREAM. #193 measured that pytest replaces sys.stderr and
# redirects a dup of fd 2 as well, so a diagnostic written to either is lost
# and reads afterwards exactly like "nothing happened".
#
# The wrapper is a perf_counter pair around the original call and nothing else.
# Its own overhead is reported in the artifact rather than asserted to be
# small, so a reader can subtract it instead of trusting it.
if os.environ.get("SUNGLASSES_COMPILE_TIMER"):  # pragma: no cover - CI only
    _TIMER_PATH = os.environ["SUNGLASSES_COMPILE_TIMER"]
    _TOTALS = collections.Counter()
    _COUNTS = collections.Counter()
    _WALL = {"in_compile": 0.0, "calls": 0}
    _original_compile = re.compile

    def _timed_compile(pattern, flags=0):
        start = time.perf_counter()
        try:
            return _original_compile(pattern, flags)
        finally:
            spent = time.perf_counter() - start
            key = pattern if isinstance(pattern, str) else repr(pattern)
            _TOTALS[key[:200]] += spent
            _COUNTS[key[:200]] += 1
            _WALL["in_compile"] += spent
            _WALL["calls"] += 1

    re.compile = _timed_compile

    # WHY THE TABLE IS WRITTEN MORE THAN ONCE.
    #
    # Run 38661188195 (Oct 14): the 3.12 leg ran to the 300-minute job cap and
    # was killed. The table was only written at interpreter exit, so the
    # artifact was the 13 collection-time compiles and the question the run
    # existed to answer got no number. So the same report is now also written
    # every SUNGLASSES_COMPILE_TIMER_FLUSH_S seconds (default 1800) from a
    # daemon thread, and on SIGTERM. Each write goes to a temporary file and is
    # renamed over the report, so a kill in the middle of a write leaves the
    # previous complete table, never a half-written one. The `report` line says
    # whether the table is `final` (the process ended) or `partial` (it did
    # not, and how far in it was).
    #
    # SIGKILL cannot be caught, and a runner that cancels a job may go straight
    # to it; the interval write is what covers that case, at the cost of
    # losing at most one interval.
    _STARTED = time.perf_counter()
    _REPORT_LOCK = threading.Lock()

    def _write_compile_report(kind):  # pragma: no cover - CI only
        # One writer at a time (the interval thread, the SIGTERM handler and
        # the exit hook share one temporary file). A writer that cannot get the
        # lock in 20 s gives up rather than hang the process it is reporting on.
        if not _REPORT_LOCK.acquire(timeout=20):
            return
        try:
            _write_compile_report_locked(kind)
        finally:
            _REPORT_LOCK.release()

    def _write_compile_report_locked(kind):  # pragma: no cover - CI only
        for _attempt in range(5):
            try:
                totals = list(_TOTALS.items())
                counts = dict(_COUNTS)
                break
            except RuntimeError:  # the suite added a source mid-copy; try again
                continue
        else:
            return
        calls, spent_total = _WALL["calls"], _WALL["in_compile"]
        totals.sort(key=lambda item: item[1], reverse=True)
        tmp_path = _TIMER_PATH + ".tmp"
        with open(tmp_path, "w") as handle:
            handle.write(f"python {os.sys.version.split()[0]}\n")
            handle.write(f"re._MAXCACHE {getattr(re, '_MAXCACHE', '?')}\n")
            handle.write(f"total re.compile calls {calls}\n")
            handle.write(f"distinct sources {len(totals)}\n")
            handle.write(f"seconds inside re.compile {spent_total:.3f}\n")
            handle.write(f"report {kind} after {time.perf_counter() - _STARTED:.0f} s\n")
            # HOW MANY SOURCES THE TABLE CARRIES, and why it is settable.
            # The first run answered "is 3.12 slower to compile" with a top-50
            # table: 4.52x overall, every shared source at least 3x. It could
            # NOT answer "which construct", because a table selected by TOTAL
            # SECONDS is biased toward expensive patterns, and a construct
            # comparison drawn from it compares costly things with costly
            # things. That question needs the whole distribution.
            #
            # Default stays 50 so the ordinary artifact stays readable. `0` or
            # `all` writes every source -- about 3,400 rows, a few hundred KB.
            want = os.environ.get("SUNGLASSES_COMPILE_TIMER_TOP", "50").strip().lower()
            limit = None if want in ("0", "all") else int(want)
            shown = totals if limit is None else totals[:limit]
            handle.write(f"\n-- {'ALL' if limit is None else 'top ' + str(limit)} "
                         f"sources by TOTAL seconds ({len(shown)} rows) --\n")
            handle.write(f"{'total_s':>9} {'calls':>7} {'per_call_ms':>12}  source\n")
            for source, total in shown:
                n = counts[source]
                handle.write(f"{total:9.3f} {n:7d} {1000 * total / n:12.4f}  "
                             f"{source[:110]!r}\n")
        os.replace(tmp_path, _TIMER_PATH)

    def _flush_forever():  # pragma: no cover - CI only
        every = float(os.environ.get("SUNGLASSES_COMPILE_TIMER_FLUSH_S", "1800"))
        stop = threading.Event()
        while not stop.wait(every):
            try:
                _write_compile_report("partial")
            except Exception:  # noqa: BLE001 — a failed flush must not stop the suite
                pass

    def _flush_on_sigterm(signum, _frame):  # pragma: no cover - CI only
        try:
            _write_compile_report("partial")
        finally:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _flush_on_sigterm)
    threading.Thread(target=_flush_forever, name="compile-timer-flush",
                     daemon=True).start()
    atexit.register(_write_compile_report, "final")


# ── THE REGEX CACHE THE ENGINE ASSUMES AND DOES NOT GET ────────────────────
#
# `engine.py:457` says "re.compile caches, so two rules sharing a source share
# the object". That is true of two rules and false of this pattern database.
# Measured on one default construction:
#
#     re.compile calls per construction   3,075
#     DISTINCT regex sources              2,986
#     re._MAXCACHE (CPython default)        512   <- holds 17% of them
#
# So the cache is full and evicting before the engine has finished building
# once, and nothing survives to the next construction. The consequence is not
# subtle: 71% of a build is spent inside re.compile (1.376 s of 1.948 s), and a
# SECOND engine in the same process costs the same as the first --
# 1.912 s then 1.938 s. The cache buys nothing at this scale.
#
# Raising it changes that and nothing else:
#
#     repeat construction, _MAXCACHE=512     1.938 s
#     repeat construction, _MAXCACHE=4096    0.575 s   (70% faster)
#
# Identical on 3.12 and 3.13, and the bump was verified to take effect on
# 3.11 through 3.14 (the cache really does grow past 512). 3.9 and 3.10 are in
# the CI matrix and are not installed here, so the guard below is written to
# do nothing rather than fail if the private name ever goes away.
#
# THIS IS A TEST-ONLY MEASURE AND NOT THE REPAIR. It sets a CPython private
# from the suite, which is acceptable here because it changes only how fast the
# tests build engines, and unacceptable as a product fix: the real repair is
# for the engine to own a compiled-regex cache keyed by (source, flags) across
# instances, and to correct that comment in the same change. Filed separately.
#
# ON BY DEFAULT, because a saving the suite has to opt into is a saving the
# suite will not get. Set SUNGLASSES_TEST_RE_CACHE=off to measure without it.
_RE_CACHE_WANTED = 4096
if os.environ.get("SUNGLASSES_TEST_RE_CACHE", "on").strip().lower() not in (
        "0", "off", "false", "no"):
    if hasattr(re, "_MAXCACHE") and re._MAXCACHE < _RE_CACHE_WANTED:
        re._MAXCACHE = _RE_CACHE_WANTED


@pytest.fixture
def engine():
    """A fresh engine per test. For tests that mutate one.

    Kept function-scoped deliberately. Anything that changes an engine's
    config, rules or extractors must not hand the next test a modified one.
    """
    return SunglassesEngine()


@pytest.fixture(scope="module")
def shared_engine():
    """One engine for the whole module. For tests that only scan.

    Safe exactly when the tests using it treat the engine as read-only. The
    statelessness control each converted module carries is what establishes
    that, by running the module's own fixtures twice in two different orders
    through ONE engine and requiring identical findings.
    """
    return SunglassesEngine()


@pytest.fixture(scope="module")
def engine_budget():
    """Fail the module if it constructs more engines than it declared.

    Usage, in a converted module:

        @pytest.fixture(scope="module", autouse=True)
        def _budget(shared_engine, engine_budget):
            engine_budget(0)

    Request `shared_engine` FIRST. Fixtures in a signature are set up before the
    body runs, so that forces the module's one engine to exist before counting
    starts. Without it the shared engine is charged to the budget meant to catch
    the unshared ones, and the guard fails on a correctly converted module.

    Zero means every test in the module takes a fixture. The count is of real
    constructor calls, including ones made inside helpers, which is the
    property that actually costs the time.
    """
    original = SunglassesEngine.__init__
    state = {"built": 0, "allowed": None}

    def counted(self, *args, **kwargs):
        state["built"] += 1
        return original(self, *args, **kwargs)

    def declare(allowed):
        state["allowed"] = allowed
        # Only start counting AFTER the module's own module-scoped fixtures
        # have been built, so the shared engine is not charged to the budget.
        state["built"] = 0
        SunglassesEngine.__init__ = counted

    yield declare

    SunglassesEngine.__init__ = original
    if state["allowed"] is not None and state["built"] > state["allowed"]:
        pytest.fail(
            f"this module constructed {state['built']} engine(s) during its "
            f"tests, and declared a budget of {state['allowed']}. Each one "
            f"compiles the full ruleset, about 1.9 s locally and 3 s on a "
            f"runner. Take `shared_engine` if the test only scans, or `engine` "
            f"if it genuinely needs its own, and raise the declared budget in "
            f"the same commit if the extra engine is deliberate.")



# ── one full suite at a time, per REPOSITORY ─────────────────────────────────
#
# WHY THIS IS HERE AND NOT A RULE IN A DOCUMENT. 2026-09-22: the gauntlet
# boundary suite was reported FLAKY on runs that returned 15, 17, 16 and 20
# failures. It is not flaky -- five sequential runs of an untouched tree
# returned 15 every time with zero movers. The spread came from two and three
# pytest sessions running at once on one machine: both suites spawn real
# subprocesses, bind real files and drive timed barriers, so a number produced
# beside another run is VOID rather than merely noisy. A FALSE FINDING ABOUT
# THE HARNESS WAS WRITTEN UP AND REPORTED before anyone measured it alone.
#
# The scanner suite is the other half of that collision and, measured the same
# day, the louder half: a full run is 4,115 tests and 28 minutes, and three of
# them went through this machine in one morning. A rule in a manual is read by
# whoever already knows it. This refuses.
#
# ONLY A FULL SUITE IS GATED. A targeted run -- one file, one node id, `-k` --
# is how anyone iterates, it is short, and refusing it would make the guard
# something people switch off. The lock exists for the 28-minute runs.
#
# IT REFUSES, IT DOES NOT WARN. A warning at the top of a 28-minute run is read
# after the damage, if at all.
def _run_is_the_whole_tree(config):
    """True when this invocation means "everything", not "these rows".

    `config.args` is what the user actually typed, already absolutised. No
    arguments means the rootdir; `tests` or `tests/` means the tree. Anything
    naming a file, a node id or a `-k` selection is a targeted run and is left
    alone.
    """
    if config.option.keyword or config.option.markexpr:
        return False
    root = pathlib.Path(str(config.rootdir)).resolve()
    args = [pathlib.Path(a.split("::", 1)[0]).resolve() for a in config.args]
    if not args:
        return True
    return all(a == root or a == root / "tests" for a in args)


def pytest_configure(config):
    if not _run_is_the_whole_tree(config):
        return
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "tools"))
    try:
        from run_alone import current_holder, foreign_pytest, repo_lock_path
    except ImportError:                                      # pragma: no cover
        return          # the helper is the coordination point, not this file
    holder = current_holder(repo_lock_path())
    if holder is not None:
        raise pytest.UsageError(
            f"another full suite holds this repository's lock (pid {holder}). "
            f"Two pytest sessions on one machine invent failures in one "
            f"direction and hide them in the other, so a number produced now "
            f"would be VOID rather than noisy. Wait for it, or run the rows "
            f"you actually need -- a targeted run is not gated.")
    other = foreign_pytest()
    if other is not None:
        pid, command = other
        raise pytest.UsageError(
            f"a pytest is already running against this repository: pid {pid}, "
            f"{command[:120]}. It did not take the lock, so it is older than "
            f"this guard or was started by hand. Same reasoning: wait, or run "
            f"a targeted selection.")


# ── a BROAD filter is still a full run ──────────────────────────────────────
#
# The pre-collection guard exempts any `-k` or `-m`, on the reasoning that a
# filtered run is someone iterating on a few rows. That reasoning fails exactly
# when the expression is broad: `pytest tests -k "test_"` selects nearly
# everything and sails straight past a check that only looks at whether a filter
# is PRESENT. Presence is not breadth, and the guard was reading the wrong one.
#
# Breadth is not knowable before collection, which is why this lives here and
# not beside the other check.
#
# HOOK ORDER IS THE WHOLE MECHANISM. pytest's own `-k`/`-m` deselection happens
# inside `pytest_collection_modifyitems`, so a single hook sees either the
# collected set or the selected one depending on when it runs, and which one it
# got is invisible in the result. So there are two: `tryfirst` records what was
# COLLECTED, `trylast` reads what SURVIVED. Comparing a number to itself is the
# failure this shape invites, and the control below proves the two differ.
_COLLECTED = {"n": None}


def _filter_is_broad(selected, collected):
    """A filtered run wide enough to be a full suite in disguise.

    Split out so it can be tested WITHOUT spawning pytest inside pytest -- which
    would be both slow and, given what this file does, self-defeating: the child
    would be a foreign pytest to every other session on the machine.
    """
    if not collected or not selected:
        return False
    return selected >= BREADTH_ABSOLUTE or selected >= collected * BREADTH_FRACTION

BREADTH_FRACTION = 0.25          # a filter selecting more than this of the tree
BREADTH_ABSOLUTE = 500           # ...or more than this many rows outright


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(session, config, items):
    """BEFORE pytest's own -k/-m deselection, so this is what was COLLECTED."""
    _COLLECTED["n"] = len(items)


@pytest.hookimpl(trylast=True)
def pytest_collection_finish(session):
    config = session.config
    if not (config.option.keyword or config.option.markexpr):
        return                    # unfiltered: the pre-collection check owns it
    collected = _COLLECTED["n"]
    selected = len(session.items)
    if not collected or not selected:
        return                    # nothing collected is not this check's business
    if not _filter_is_broad(selected, collected):
        return                    # genuinely narrow: this is someone iterating
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "tools"))
    try:
        from run_alone import current_holder, foreign_pytest, repo_lock_path
    except ImportError:                                      # pragma: no cover
        return
    holder = current_holder(repo_lock_path())
    other = None if holder is not None else foreign_pytest()
    if holder is None and other is None:
        return
    who = (f"the repository lock (pid {holder})" if holder is not None
           else f"a live pytest (pid {other[0]})")
    pct = 100.0 * selected / collected
    raise pytest.UsageError(
        f"this run filtered, but it SELECTED {selected} of {collected} rows "
        f"({pct:.0f}%), which is a full suite wearing a `-k`. {who} is already "
        f"running against this repository, and two sessions here invent "
        f"failures in one direction and hide them in the other. Narrow the "
        f"expression, or wait.")


# ---------------------------------------------------------------------------
# Short ids for long parametrize values.
#
# pytest builds a test's id from its parameters. Older pytest (the one the
# Python 3.9 legs install) writes a long string or bytes value into the id whole,
# so a test that is parametrized with a 450 KB string has a 450 KB id. CI runs
# `--durations=0`, which prints the id three times per test; one such line is
# 4 MB, and a 3.9 leg that takes 45 minutes on 3.12 took up to six hours. This
# hook gives a long value a short readable id (its first characters, its length
# and a short digest, so two long values with one beginning stay distinct). A
# value of 48 characters or fewer keeps the id pytest would have given it, and an
# explicit `ids=` or `pytest.param(id=...)` still wins, so nothing already short
# changes its id.
# ---------------------------------------------------------------------------
PARAM_ID_MAX = 48


def pytest_make_parametrize_id(config, val, argname):
    import hashlib
    import re as _re
    if isinstance(val, _re.Pattern):
        val = val.pattern
    if isinstance(val, str):
        if len(val) <= PARAM_ID_MAX and len(val.encode("unicode_escape")) <= PARAM_ID_MAX:
            return None                    # short as pytest writes it (a non-ASCII character is written as six)
        head = val[:30].encode("unicode_escape").decode("ascii")[:30]
        digest = hashlib.sha1(val.encode("utf-8", "surrogatepass")).hexdigest()[:6]
    elif isinstance(val, (bytes, bytearray)):
        if len(val) <= PARAM_ID_MAX:
            return None
        head = bytes(val[:30]).decode("latin-1").encode("unicode_escape").decode("ascii")[:30]
        digest = hashlib.sha1(bytes(val)).hexdigest()[:6]
    else:
        return None
    return f"{head}~{len(val)}~{digest}"
