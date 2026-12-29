"""The exam must run against the tree that is being tested, and say so.

`source` inside the live exam root is what makes `probe_support` resolve SOURCE
and BOUNDARY, so it decides which candidate the whole exam measures. It used to
be created only when ABSENT, under a live root at a fixed path shared by every
checkout on the machine. The first worktree to build that root won: every other
one inherited a `source` pointing at the first one's code, ran the exam against
a tree it was not testing, and reported the result under its own branch's name.

There is no red run to show for that, which is the point — it fails by being
green about the wrong artifact. So the row is the postcondition instead.
"""
import hashlib
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))



def _boundary_conftest():
    """THIS directory's conftest, found by FILE and never by bare name.

    `import conftest` binds whichever conftest reached `sys.modules` first. Run
    alone that is this one; run beside `gauntlet/report/tests` it is the report
    suite's, and every attribute below then raises AttributeError. These rows
    passed for eight consecutive runs and failed the first time the two suites
    were invoked together — a test that depended on how it was called, inside
    the file written to catch exactly that.

    Located rather than imported, because importing it again would re-execute
    `_build_live_root` and wipe the evidence tree mid-session.
    """
    target = str(HERE / "conftest.py")
    for module in list(sys.modules.values()):
        if getattr(module, "__file__", None) == target:
            return module
    return None


def _conftest_or_skip():
    """These rows assert on what the boundary conftest BUILT, so without it
    they have no subject — and the reason it can be missing is worth saying in
    full rather than reporting as three AttributeErrors.

    `gauntlet/boundary/tests/conftest.py` and `gauntlet/report/tests/conftest.py`
    are both module `conftest`, and neither directory has an `__init__.py`.
    Under pytest's default prepend import mode the first one imported claims the
    name and THE OTHER IS NEVER LOADED. So naming both suites in one invocation
    silently runs one of them with no conftest at all: no exam root, no module
    binding, no run-alone lock.

    Not a live CI defect — `pytest.ini` sets `testpaths = tests,
    test_customer_zero.py`, so a bare run collects neither gauntlet suite and CI
    never names them. It is a trap for a human who runs both paths at once,
    which is exactly how it was found.
    """
    import pytest

    found = _boundary_conftest()
    if found is None:
        pytest.skip(
            "the boundary conftest was not loaded: it collides with "
            "gauntlet/report/tests/conftest.py under prepend import mode. Run "
            "this suite without the report suite on the same command line.")
    return found



def test_the_live_root_is_keyed_to_this_checkout():
    """Eighty-one worktrees share this repository; they may not share this."""
    conftest = _conftest_or_skip()
    assert conftest.LIVE.name.startswith("GATE2_FIT_LIVE-"), conftest.LIVE
    expected = hashlib.sha256(str(conftest.REPO).encode()).hexdigest()[:12]
    assert conftest.LIVE.name == f"GATE2_FIT_LIVE-{expected}", conftest.LIVE

    # A DIFFERENT checkout keys somewhere else. Without this the assertion above
    # would pass for a constant.
    other = hashlib.sha256(b"/somewhere/else/wt-other").hexdigest()[:12]
    assert other != expected


def test_the_exam_source_points_at_the_tree_under_test():
    """The one that would have been wrong, silently, for every worktree but one."""
    conftest = _conftest_or_skip()
    if conftest._live is None:
        import pytest
        pytest.skip("no exam delivery on this machine")

    source = conftest.LIVE / "source"
    assert source.is_symlink(), f"{source} is not a symlink to the tree under test"
    assert source.readlink() == conftest.REPO, (
        f"the exam would run against {source.readlink()} while reporting on "
        f"{conftest.REPO}")

    # And the tree it points at is really this one: a file only this checkout
    # has at this path, reached THROUGH the link.
    assert (source / "gauntlet" / "boundary" / "tests" / __file__.rsplit("/", 1)[-1]).is_file()


def test_the_modules_under_test_resolve_to_this_checkout():
    """`batch`, `grade`, `proxy` and `destination` must be THIS tree's.

    `probe_support` inserts a boundary directory of its own choosing at
    `sys.path[0]`, ahead of anything the conftest arranged, and every
    `test_astra_fit_*` module imports it BEFORE it imports these. So the
    conftest binds them first: once a module is in `sys.modules` no later path
    edit can re-point it.

    This is the row that would have caught the 2026-09-22 contamination, where
    two scratch copies both graded a third checkout and agreed with each other.
    """
    conftest = _conftest_or_skip()
    import batch
    import grade
    from proxy import passthrough
    from destination import sink

    repo = conftest.REPO
    for module in (batch, grade, passthrough, sink):
        resolved = pathlib.Path(module.__file__).resolve()
        assert resolved.is_relative_to(repo), (
            f"{module.__name__} came from {resolved}, not from the checkout "
            f"under test at {repo}")


def test_the_exam_cannot_re_point_a_module_once_it_is_bound():
    """The mechanism, not just the outcome.

    Putting the exam's boundary directory back at `sys.path[0]` — exactly what
    `probe_support` does — must not change what `batch` is, because it is
    already imported.
    """
    import batch

    before = batch.__file__
    intruder = "/private/tmp/some-other-checkout/gauntlet/boundary"
    sys.path.insert(0, intruder)
    try:
        import batch as again
        assert again.__file__ == before, (
            "an import after a path change re-pointed a bound module")
    finally:
        sys.path.remove(intruder)


# ── the delivery the root is built from ─────────────────────────────────────
def test_a_review_root_that_cannot_be_listed_says_so(tmp_path, monkeypatch):
    """`Path.glob` answered [] for such a folder, and the oldest delivery was then taken without a word."""
    import pytest

    conftest = _conftest_or_skip()

    def refused(_path):
        raise PermissionError("refused")

    monkeypatch.setattr(conftest.os, "listdir", refused)
    monkeypatch.setattr(conftest.time, "sleep", lambda _seconds: None)
    with pytest.raises(PermissionError):
        conftest._exams(tmp_path)


def test_a_listing_that_fails_once_is_asked_again(tmp_path, monkeypatch):
    conftest = _conftest_or_skip()
    (tmp_path / "GATE2_FIT_b").mkdir()
    (tmp_path / "GATE2_FIT_a").mkdir()
    (tmp_path / "OTHER").mkdir()
    real, asked = conftest.os.listdir, []

    def once(path):
        asked.append(path)
        if len(asked) == 1:
            raise OSError("not yet")
        return real(path)

    monkeypatch.setattr(conftest.os, "listdir", once)
    monkeypatch.setattr(conftest.time, "sleep", lambda _seconds: None)
    assert [p.name for p in conftest._exams(tmp_path)] == ["GATE2_FIT_a", "GATE2_FIT_b"]
    assert conftest._exams(tmp_path / "not-there") == []


def test_a_link_from_an_earlier_delivery_does_not_stay(tmp_path, monkeypatch):
    """Weeks of such links under /private/tmp hid that a delivery had been picked wrong."""
    conftest = _conftest_or_skip()
    old, new, live = tmp_path / "old", tmp_path / "new", tmp_path / "live"
    for exam in (old, new):
        (exam / "evidence").mkdir(parents=True)
        (exam / "adapter_entry.py").write_text("# %s\n" % exam.name)
    (old / "only_the_old_one.py").write_text("pass\n")
    live.mkdir()
    for name in ("adapter_entry.py", "only_the_old_one.py"):
        (live / name).symlink_to(old / name)
    monkeypatch.setattr(conftest, "EXAM", new)
    monkeypatch.setattr(conftest, "LIVE", live)

    assert conftest._build_live_root() == live
    assert (live / "adapter_entry.py").readlink() == new / "adapter_entry.py"
    assert not (live / "only_the_old_one.py").is_symlink()
    assert (live / "source").readlink() == conftest.REPO
