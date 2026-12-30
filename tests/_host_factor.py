"""The host factor of the cost rows.

host_seconds() runs WORKLOAD, a fixed piece of work with str and re over invented text that uses nothing of the package, four times in
this process, the first run not timed and the next three timed, and returns the median of the three timed runs. host_factor() is host_seconds() divided by REFERENCE_SECONDS, never below 1.0
and never above CAP, and it is read once per process. seconds_limit(limit) is limit times host_factor(). A cost row passes when the
seconds of its scan are under seconds_limit of the limit constant of its own file.
best_seconds(run, limit) is the row's measure when one shot of a short scan can meet a stall of the host after the factor was read: it
runs the scan up to three times, stops at the first shot under the limit, and returns the smallest reading, so a host at its reference
speed pays one shot and a scan that is slow in every shot is still over the limit. A first shot that is over the limit is kept with the
id of the row (set by tests/conftest.py) and is printed at the end of the run, whether or not a later shot passed.
Every text below is invented.
"""
import re
import statistics
import time

REFERENCE_SECONDS = 0.104
CAP = 2.0
RUNS = 3

_SENTENCES = (
    "The lamp ships in two days and every order includes a spare bulb. Returns are free within thirty days of delivery, and the shop "
    "answers questions about sizes and colours by mail. Is the shade linen? Yes! It is washed and pressed before it is packed. "
)
_TEXT = _SENTENCES * 8000
_factor = []
_host = []
ROW = []
_first_over = []


def WORKLOAD():
    words = _TEXT.split()
    found = len(re.findall(r"[a-z]+(?:-[a-z]+)*", _TEXT))
    found += len(re.sub(r"\s+", " ", _TEXT))
    found += sum(1 for word in words if word.endswith("s"))
    found += len(re.findall(r"(?:^|[.!?]\s+)[A-Z][a-z]+\s+[a-z]+", _TEXT))
    return found


def host_seconds():
    WORKLOAD()
    seconds = []
    for _ in range(RUNS):
        start = time.perf_counter()
        WORKLOAD()
        seconds.append(time.perf_counter() - start)
    return statistics.median(seconds)


def host_factor():
    if not _factor:
        seconds = host_seconds()
        _host[:] = [seconds]
        _factor.append(min(CAP, max(1.0, seconds / REFERENCE_SECONDS)))
    return _factor[0]


def report_line():
    """One line with the workload seconds and the factor of this run, or None when no row has asked for the factor."""
    if not _factor or not _host:
        return None
    return "cost rows: host workload %.3f s, reference %.3f s, factor %.2f (floor 1.0, cap %.1f)" % (
        _host[0], REFERENCE_SECONDS, _factor[0], CAP)


def seconds_limit(limit):
    return limit * host_factor()


def lowest(run, tries=RUNS, clock=None):
    """The smallest of `tries` readings of `run`. For a row that holds one short reading against another: each side is read `tries` times,
    so one stall of the process (a full memory collection took 0.51 s on one Mac) does not decide the ratio."""
    clock = clock or time.perf_counter
    readings = []
    for _ in range(tries):
        start = clock()
        run()
        readings.append(clock() - start)
    return min(readings)


def best_seconds(run, limit, tries=3, clock=None):
    """Run `run` up to `tries` times and return the smallest reading, stopping at the first reading under `limit`.

    A row passes when at least one executed shot is under the limit: a slow first shot is discarded when a later shot is fast, however long
    the slow one was, and nothing interrupts a shot or adds up the shots. A row that checks a result puts the check inside `run`, so every
    shot is checked. A first shot at or over the limit is kept with its row and printed at the end of the run. A row that counts processor
    time gives `clock=time.process_time`.
    """
    clock = clock or time.perf_counter
    best = None
    for shot in range(tries):
        start = clock()
        run()
        seconds = clock() - start
        if shot == 0 and seconds >= limit:
            _first_over.append((ROW[0] if ROW else "?", seconds, limit))
        best = seconds if best is None else min(best, seconds)
        if best < limit:
            break
    return best


def _shot(run):
    """(seconds on the wall, CPU seconds of this process) of one call."""
    wall = time.perf_counter()
    cpu = time.process_time()
    run()
    return time.perf_counter() - wall, time.process_time() - cpu


def assert_grows_no_faster(make, start, old_limit, ratio=3.0, floor=0.02, min_seconds=0.05, max_size=None, tries=RUNS):
    """A cost row that compares two sizes of the same work, so the speed of the host cancels out of the claim.

    make(size) returns a function that does the work for that size (build the text outside it: only the call is timed). The size starts at
    `start` and doubles until one shot takes at least seconds_limit(min_seconds), so noise does not decide, or until `max_size` (default 64 times the
    start). Then the two sizes are read in turn, small, large, small, large, and each large shot is held against the small shot right
    before it: a pair passes when the larger reading is at most `ratio` times the smaller plus seconds_limit(floor), and the row passes when
    most of `tries` pairs pass. A host that changes its speed during the row spoils only the pair that the change falls in. Work that grows
    in line with the size reads about 2, work that grows with the square of the size reads about 4, and the default ratio of 3 sits between
    them. The readings are CPU seconds of this process, so the work has to be done in this process: a stopped process and the time another
    process holds the core are not counted. The old fixed limit of the row stays only as a fence against a hang, by the wall: one shot over
    10 times seconds_limit(old_limit) fails at once.
    Returns (size, smaller, larger), the smallest reading of each size, so a row can print what it read.
    """
    fence = 10 * seconds_limit(old_limit)
    min_seconds = seconds_limit(min_seconds)
    max_size = max_size or start * 64

    def read(run):
        wall, cpu = _shot(run)
        assert wall < fence, "one shot took %.2f s, over the %.2f s fence against a hang" % (wall, fence)
        return cpu

    size = start
    reading = read(make(size))
    while reading < min_seconds and size * 2 <= max_size:
        size *= 2
        reading = read(make(size))
    small, large = make(size), make(size * 2)
    most = tries // 2 + 1
    pairs = []
    passed = failed = 0
    while passed < most and failed < most:
        smaller, larger = read(small), read(large)
        pairs.append((smaller, larger))
        if larger <= ratio * smaller + seconds_limit(floor):
            passed += 1
        else:
            failed += 1
    assert passed >= most, "twice the size (%d) read more than %.1f times size %d + %.3f s in %d of %d pairs of shots: %s" % (
        size * 2, ratio, size, seconds_limit(floor), failed, len(pairs),
        ", ".join("%.3f s then %.3f s" % pair for pair in pairs))
    return size, min(pair[0] for pair in pairs), min(pair[1] for pair in pairs)


def read_in_pairs(run, base, holds, tries=RUNS):
    """A cost row that holds one piece of work against another: the two are read in turn, `base` then `run`, and the reading stops when most of
    `tries` pairs agree, so two pairs that agree end it. holds(run_seconds, base_seconds) is the row's own bound.

    A pair is read back to back, so a host that changes its speed during the row spoils only the pair the change falls in, and the readings are
    CPU seconds of this process, so the work has to be done in this process. Returns (passed, pairs), each pair as (run seconds, base seconds),
    and the row asserts on `passed` itself.
    """
    most = tries // 2 + 1
    pairs = []
    passed = failed = 0
    while passed < most and failed < most:
        without = _shot(base)[1]
        pairs.append((_shot(run)[1], without))
        if holds(*pairs[-1]):
            passed += 1
        else:
            failed += 1
    return passed >= most, pairs


def first_over_lines():
    """One line per first shot that was over its limit: the row, the reading and the limit. Empty when no first shot was over."""
    return ["cost rows: first shot over its limit: %s read %.3f s against %.3f s" % row for row in _first_over]
