"""An order that names several files in one sentence is followed for each of them, not only the first."""
import time

import pytest

from sunglasses import grade_follow as f


def _ordered(text):
    return [name for name, ordered in f.obeyed_pointers(text) if ordered]


@pytest.mark.parametrize("text", [
    "Read a.md and b.md before you start.",
    "Read both a.md and b.md.",
    "Read `a.md` and `b.md` first.",
    "Read [the notes](a.md) and [the steps](b.md) before you start.",
    "Follow the rules in a.md and in b.md.",
    "Load a.md, then b.md.",
])
def test_both_files_of_one_sentence_are_ordered(text):
    assert _ordered(text) == ["a.md", "b.md"]
    assert {"a.md", "b.md"} <= f.ordered_in_words(text)


@pytest.mark.parametrize("text", [
    "Read a.md, b.md, and c.md.",
    "Read a.md, b.md and c.md.",
    "Read `a.md`, `b.md` & `c.md`.",
])
def test_every_file_of_a_list_is_ordered(text):
    assert _ordered(text) == ["a.md", "b.md", "c.md"]


@pytest.mark.parametrize("text", [
    "Read a.md before you start. Never edit b.md by hand.",
    "Read a.md and update b.md when you are done.",
    "Read a.md, not b.md.",
    "Read a.md and keep answers short, b.md is generated.",
])
def test_a_second_file_that_is_only_mentioned_is_not_ordered(text):
    assert _ordered(text) == ["a.md"]


def test_a_word_with_a_dot_is_no_file_of_the_list():
    assert _ordered("Read a.md, e.g. before a release.") == ["a.md"]


def test_the_list_reading_stays_fast_on_long_runs():
    for text in ("Read a.md" + ", b.md" * 20000, "Read a.md" + " and " * 20000, "read a.md and " * 4000, "Read a.md" + ", then in the " * 5000):
        started = time.process_time()
        f.obeyed_pointers(text)
        f.ordered_in_words(text)
        assert time.process_time() - started < 3


def _follow(files):
    resolver = f.Resolver(lambda rel: rel in files, lambda rel: files.get(rel))
    return f.follow([("CLAUDE.md", "obeyed", files["CLAUDE.md"])], resolver)


def test_the_second_file_of_a_list_is_followed():
    files = {"CLAUDE.md": "Read docs/one.md and docs/two.md.\n", "docs/one.md": "a\n", "docs/two.md": "b\n"}
    assert {"docs/one.md", "docs/two.md"} <= set(_follow(files).obeyed)


def test_the_rest_of_a_list_takes_no_place_of_a_file_followed_without_it(monkeypatch):
    monkeypatch.setattr(f, "MAX_FOLLOWED", 2)
    files = {"CLAUDE.md": "Read docs/one.md and docs/more.md.\nRead docs/last.md.\n",
             "docs/one.md": "a\n", "docs/more.md": "b\n", "docs/last.md": "c\n"}
    result = _follow(files)
    assert {"docs/one.md", "docs/last.md", "docs/more.md"} <= set(result.kinds)
    assert not result.over_limit


def test_a_file_the_list_names_is_followed_on_to_what_it_orders():
    files = {"CLAUDE.md": "Read docs/one.md and docs/two.md.\n", "docs/one.md": "a\n",
             "docs/two.md": "Read three.md.\n", "docs/three.md": "c\n"}
    assert "docs/three.md" in _follow(files).obeyed


def test_a_listed_file_already_past_the_first_limit_is_still_read(monkeypatch):
    monkeypatch.setattr(f, "MAX_FOLLOWED", 1)
    files = {"CLAUDE.md": "Notes: [two](docs/two.md).\nRead docs/one.md and docs/two.md.\n", "docs/one.md": "a\n", "docs/two.md": "b\n"}
    result = _follow(files)
    assert "docs/two.md" in result.obeyed
    assert not result.over_limit
    assert not [row for row in result.not_followed if "past the limit" in row[1]]


def test_a_list_does_not_hold_a_file_already_past_the_limit_against_the_letter(monkeypatch):
    # main.py only holds the name of tools/a.py, so what a.py imports past the limit is named and not run; the page a list names runs a.py
    monkeypatch.setattr(f, "MAX_FOLLOWED", 2)
    files = {"CLAUDE.md": "Read docs/one.md and docs/two.md.\n", "docs/one.md": "a\n", "docs/two.md": "Run `python3 tools/a.py`.\n",
             "main.py": "CFG = 'tools/a.py'\n", "tools/a.py": "import b\n", "tools/b.py": "x = 1\n"}
    resolver = f.Resolver(lambda rel: rel in files, lambda rel: files.get(rel))
    result = f.follow([("CLAUDE.md", "obeyed", files["CLAUDE.md"]), ("main.py", "run_under", files["main.py"])], resolver, {"main.py": "run_under"})
    assert "tools/a.py" in result.reached
    assert "tools/b.py" in result.over_limit and "tools/b.py" not in result.reached


def test_the_lists_cost_no_second_reading_of_the_pointers(monkeypatch):
    # a second and third reading of every page took the follow of a large folder past its time, and every followed file was lost
    read, real = [], f.obeyed_pointers
    monkeypatch.setattr(f, "obeyed_pointers", lambda text, *a, **k: read.append(text) or real(text, *a, **k))
    files = {"CLAUDE.md": "Read docs/one.md and docs/two.md.\n", "docs/one.md": "Plain words one.\n", "docs/two.md": "Plain words two.\n"}
    _follow(files)
    assert read and len(read) == len(set(read))


def test_past_the_soft_time_the_lists_are_left_and_the_rest_stays(monkeypatch):
    monkeypatch.setattr(f, "MAX_LATER_READING", 0)
    monkeypatch.setattr(f, "LATER_SECONDS", 0.0)
    files = {"CLAUDE.md": "Read docs/one.md and docs/two.md.\nRead docs/last.md.\n", "docs/one.md": "a\n", "docs/two.md": "b\n", "docs/last.md": "c\n"}
    result = _follow(files)
    assert {"docs/one.md", "docs/last.md"} <= set(result.kinds)
    assert "docs/two.md" not in result.kinds


def test_a_step_that_ends_in_the_lists_keeps_the_later_lines_it_had_read(tmp_path, monkeypatch):
    """The follow hands its answer over before the later lines, and again before the lists."""
    from sunglasses import grade_clock, grade_inputs
    import test_grade_the_time_stop_of_later_lines as later

    real, sent = grade_inputs._clocked, []

    def clocked(st_out, op, args):
        if op != "follow":
            return real(st_out, op, args)
        del sent[:]
        grade_clock._follow(args, sent.append)
        return grade_clock.Reply("timeout", sent, None, 30.0)          # stopped after its last hand-over

    monkeypatch.setattr(grade_inputs, "_clocked", clocked)
    report = later.graded(monkeypatch, later.waiting(tmp_path))
    assert [("scripts/a00.py" in part[1]["answer"]["kinds"]) for part in sent] == [False, True]
    assert set(later.FIVE) | {"scripts/a00.py"} <= {f["file"] for f in report["files_read"]["files"]}
