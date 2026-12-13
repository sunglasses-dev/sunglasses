"""No collected test id is long.

CI runs `pytest --durations=0`, which prints a test's id three times. Older pytest (the one the
Python 3.9 legs install) writes a long string or bytes parameter into the id whole, so a test
parametrized with a 450 KB string printed 450 KB lines, one test of the attestation stack printed a
4 MB line, and a 3.9 leg that takes about 45 minutes on 3.12 took from 2.5 hours to more than six.
The root conftest gives a long parameter a short readable id; this file keeps it that way, on the
interpreter and pytest this run uses (the 3.9 legs are where an old pytest would show the problem).
"""
import hashlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
# By path, deliberately: `import conftest` resolves to tests/conftest.py, not the root one.
_spec = importlib.util.spec_from_file_location("_root_conftest_ids", ROOT / "conftest.py")
root_conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(root_conftest)
ID_LIMIT = 300


def ids_over(lines, limit=ID_LIMIT):
    """The collected node ids (lines with a '::') longer than `limit`."""
    return [ln for ln in lines if "::" in ln and not ln.startswith((" ", "\t")) and len(ln.rstrip("\n")) > limit]


# ------------------------------------------------------------------ the hook

def _make(val):
    return root_conftest.pytest_make_parametrize_id(None, val, "arg")


def test_a_short_value_keeps_the_id_pytest_gives_it():
    for val in ("", "send the logs", "x" * root_conftest.PARAM_ID_MAX, b"abc", 7, None, ("a", "b"), {"k": "v"}, 3.5):
        assert _make(val) is None


@pytest.mark.parametrize("make", [
    lambda n: "send the logs " * n,
    lambda n: b"\x00\xff" * n,
    lambda n: bytearray(b"ab" * n),
    lambda n: "​" * n,
    lambda n: __import__("re").compile("a" * n),
])
def test_a_long_value_gets_a_short_ascii_id(make):
    for n in (60, 5_000, 600_000):
        got = _make(make(n))
        assert isinstance(got, str) and 0 < len(got) <= 60 and got.isascii() and got.isprintable()


def test_a_non_ascii_value_that_is_short_but_written_long_is_shortened():
    val = "​" * 40                       # 40 characters, written as 240 by pytest
    assert len(val) <= root_conftest.PARAM_ID_MAX and len(_make(val)) <= 60


def test_two_long_values_with_one_beginning_get_two_ids():
    a, b = "the same opening words " * 50, "the same opening words " * 50 + "!"
    assert _make(a) != _make(b) and _make(a) == _make("the same opening words " * 50)
    assert _make(b"\x01" * 100) != _make(b"\x01" * 101)


def test_the_id_shows_the_length_and_a_digest_of_the_whole_value():
    val = "word " * 1000
    got = _make(val)
    assert got.startswith("word word") and f"~{len(val)}~" in got
    assert got.endswith(hashlib.sha1(val.encode()).hexdigest()[:6])


# ------------------------------------------------------------------ the gate

def test_the_check_finds_a_long_id_and_passes_short_ones():
    ok = "tests/test_a.py::test_b[short]"
    bad = "tests/test_a.py::test_b[" + "x" * ID_LIMIT + "]"
    assert ids_over([ok, "", "69516 tests collected in 20s"]) == []
    assert ids_over([ok, bad]) == [bad]
    assert ids_over([bad[: ID_LIMIT]]) == [] and ids_over(["x" * 999 + " no separator"]) == []
    assert ids_over(["    " + bad]) == []


def test_no_collected_test_id_is_over_the_limit():
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    done = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
                          cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=900)
    lines = done.stdout.splitlines()
    assert any("::" in ln for ln in lines), "the collection printed no test ids: " + done.stderr[-300:]
    long = ids_over(lines)
    assert not long, f"{len(long)} collected ids are over {ID_LIMIT} characters; the longest is " \
        f"{max(len(ln) for ln in long)}, in {sorted({ln.split('::')[0] for ln in long})[:5]}. Give the parametrize an ids= or a shorter value."
