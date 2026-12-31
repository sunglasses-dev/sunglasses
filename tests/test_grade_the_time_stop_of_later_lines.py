"""The stop of the command lines past the listed ones: it says that something was left, it is looked at between files, it is a count with a floor in
seconds, and a step that runs out of its seconds in those lines keeps everything it read without them. What it left makes the run not finished: the
files are named, the letter is no better than D, the exit is 3, and no score is shown, so that a run that read less never looks better than one that
read more."""
import contextlib
import io
import itertools
import json
import sys
import time

import pytest

from sunglasses import grade, receiver_check, grade_clock, grade_follow, grade_inputs, grade_starters

PAST = grade_starters.MAX_CANDIDATES + 50
RUN = "x = %d\n"
FIVE = {"scripts/z%d.py" % i: RUN % i for i in range(5)}
FORTY = {"scripts/a%02d.py" % i: RUN % i for i in range(40)}


def block(lines):
    return "# Rules\n\n```\n" + "".join(x + "\n" for x in lines) + "```\n"


def agent(listed, cut):
    lines = ["python3 %s" % name for name in listed]
    return block(lines + [lines[0]] * PAST + ["python3 %s" % name for name in cut])


def made(folder, files):
    for rel, body in files.items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return folder


def followed(folder, text, by_time=False):
    return grade_inputs.list_and_follow_here([("AGENTS.md", "obeyed", text)], [], {"AGENTS.md": "obeyed"}, str(folder), str(folder.resolve()), None,
                                             by_time=by_time)[2]


def ran(monkeypatch, folder, *flags):
    from sunglasses.cli import main
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(folder), "--no-machine", "--date", "2026-12-25", *flags])
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        with contextlib.suppress(SystemExit):
            main()
    return out.getvalue()


def graded(monkeypatch, folder):
    return json.loads(ran(monkeypatch, folder, "--json"))


def no_time_left(monkeypatch):
    """The count for the later lines is used up from the first look; the follow step runs in this process."""
    monkeypatch.setattr(grade_follow, "MAX_LATER_READING", 0)
    monkeypatch.setattr(grade_follow, "LATER_SECONDS", 0.0)
    real = grade_inputs._clocked
    monkeypatch.setattr(grade_inputs, "_clocked", lambda st_out, op, args: None if op == "follow" else real(st_out, op, args))


def waiting(tmp_path, more=()):
    text = agent(sorted(FIVE), ["scripts/a00.py"])
    return made(tmp_path, {**FIVE, "scripts/a00.py": RUN % 9, "AGENTS.md": text, **dict(more)})


def listed_in_time(report):
    return [(e["file"], e["what"]) for e in report["not_followed"]["items"] if grade._A_CLOCK_ROW.fullmatch(e["what"])]


def left(report):
    return {(e["file"], e["reason"]) for e in report["not_graded"]["files"]}


def not_finished(report):
    return report["letter"] == "D" and report["score"] is None and report["exit"]["code"] == 3 and report["exit"]["incomplete"] is True


def test_lines_that_wait_for_time_are_listed_and_the_run_is_not_finished(tmp_path, monkeypatch):
    no_time_left(monkeypatch)
    report = graded(monkeypatch, waiting(tmp_path))
    assert not_finished(report) and report["state"] == "letter" and report["lines_to_read"] == 0
    assert left(report) == {("AGENTS.md", "later_lines_unread")} and len(grade.rows_not_read_in_time(report)) == 1
    assert listed_in_time(report) == [("AGENTS.md", grade.WAITED)]
    assert receiver_check._formula_holds(report)
    assert not receiver_check._formula_holds({**report, "letter": "A"})
    assert not receiver_check._formula_holds({**report, "score": 100})


def test_the_first_line_says_not_finished_and_no_score(tmp_path, monkeypatch):
    no_time_left(monkeypatch)
    said = ran(monkeypatch, waiting(tmp_path))
    first = said.splitlines()[0]
    assert first.startswith("Sunglasses grade  D, not finished") and "of 100" not in first and "Exit 3" in first
    assert grade.NOT_GRADED_REASONS["later_lines_unread"][1] in said and " of 100" not in said.split("Not graded")[0]


def test_a_folder_with_unread_packages_and_no_time_left_is_not_finished(tmp_path, monkeypatch):
    skill = {"skills/demo/SKILL.md": "---\nname: demo\ndescription: demo\n---\n\nPrint the date.\n", "skills/demo/node_modules/left/index.js": "module.exports = 1\n"}
    folder = waiting(tmp_path, skill)
    said = ran(monkeypatch, folder)
    assert f"Look first: {grade.PACKAGES_HEAD}   " in said and grade.LOOK_FIRST_PACKAGES in said
    no_time_left(monkeypatch)
    report = graded(monkeypatch, folder)
    assert not_finished(report) and ("AGENTS.md", "later_lines_unread") in left(report) and receiver_check._formula_holds(report)


@pytest.mark.parametrize("floor, code", [("A", 1), ("C", 1), ("D", 3)])
def test_a_run_that_read_less_ends_no_softer_than_one_that_read_more(tmp_path, monkeypatch, floor, code):
    folder = waiting(tmp_path)
    before = json.loads(ran(monkeypatch, folder, "--json", "--fail-below", floor))
    no_time_left(monkeypatch)
    after = json.loads(ran(monkeypatch, folder, "--json", "--fail-below", floor))
    assert before["exit"]["code"] == 0 and after["exit"]["code"] == code and after["exit"]["incomplete"] is True
    assert grade.LETTER_ORDER.index(after["letter"]) >= grade.LETTER_ORDER.index(before["letter"] or "A")
    assert before["score"] is not None and after["score"] is None


def test_a_d_that_stands_stays_a_d_and_is_not_finished(tmp_path, monkeypatch):
    off = {".claude/settings.json": '{"permissions": {"defaultMode": "bypassPermissions"}}\n'}
    folder = waiting(tmp_path, off)
    before = graded(monkeypatch, folder)
    no_time_left(monkeypatch)
    after = graded(monkeypatch, folder)
    assert before["letter"] == "D" and before["score"] is not None and before["exit"]["code"] == 0
    assert not_finished(after) and listed_in_time(after) and receiver_check._formula_holds(after)


@pytest.mark.parametrize("name, reason", [("scripts/a00.py", "later_lines_unread"), ("scripts/z0.py", "checks_timed_out")])
def test_a_check_the_clock_stops_leaves_the_run_not_finished(tmp_path, monkeypatch, name, reason):
    real = grade_inputs._clocked

    def clocked(st_out, op, args):
        if op != "follow" and (args.get("rel") or args.get("path")) == name:
            return grade_clock.Reply("timeout", [], None, 0.0)
        return real(st_out, op, args)

    monkeypatch.setattr(grade_inputs, "_clocked", clocked)
    report = graded(monkeypatch, waiting(tmp_path))
    assert not_finished(report) and left(report) == {(name, reason)}
    if reason == "later_lines_unread":
        assert listed_in_time(report) == [(name, grade.WAITED_CHECK)]


def test_the_count_is_looked_at_between_the_files_of_the_later_lines(tmp_path, monkeypatch):
    real = grade_follow._add

    def add(result, known, rel, *args, **kwargs):
        if result.last and rel not in result.kinds:
            grade_follow._LINES_READ[0] += 20_000           # each file of the later lines brings that much to read
        return real(result, known, rel, *args, **kwargs)

    monkeypatch.setattr(grade_follow, "_add", add)
    monkeypatch.setattr(grade_follow, "MAX_LATER_READING", 100_000)
    monkeypatch.setattr(grade_follow, "LATER_SECONDS", 0.0)
    text = agent(sorted(FIVE), sorted(FORTY))
    result = followed(made(tmp_path, {**FIVE, **FORTY, "AGENTS.md": text}), text)
    assert set(FIVE) <= set(result.kinds)
    assert 1 <= len(result.extra) <= 6


def test_past_the_seconds_a_slow_machine_and_a_slower_one_read_the_same(tmp_path, monkeypatch):
    """The step is given a clock that is past the seconds from its first look, by a little and by a thousand times as much, and a count that ends inside the later lines."""
    text = agent(sorted(FIVE), sorted(FORTY))
    folder = made(tmp_path, {**FIVE, **FORTY, "AGENTS.md": text})
    whole = followed(folder, text)
    monkeypatch.setattr(grade_follow, "MAX_LATER_READING", 20)
    got = []
    for fast in (1, 1000):
        ticks = itertools.count()
        monkeypatch.setattr(grade_clock, "seconds_used", lambda: next(ticks) * fast * grade_follow.LATER_SECONDS)
        grade_follow._LINES_READ[0] = 123_456 * fast        # what this process read before the step is not the step's
        got.append(followed(folder, text))
    slow, slower = got
    assert slow.short and slower.short and not whole.short and set(slow.kinds) < set(whole.kinds)
    assert (slow.kinds, slow.waited, slow.edges, slow.not_followed) == (slower.kinds, slower.waited, slower.edges, slower.not_followed)


def test_a_count_used_up_early_ends_nothing_before_the_seconds_have_passed(tmp_path, monkeypatch):
    """Very short lines use the count up in a few seconds. What the seconds alone would have reached is still reached."""
    text = agent(sorted(FIVE), ["scripts/a00.py"] + ["scripts/none%d.py" % i for i in range(400)] + ["scripts/a39.py"])
    folder = made(tmp_path, {**FIVE, **FORTY, "AGENTS.md": text})
    monkeypatch.setattr(grade_follow, "MAX_LATER_READING", 20)
    result = followed(folder, text)
    assert not result.short and "scripts/a39.py" in result.kinds
    monkeypatch.setattr(grade_follow, "LATER_SECONDS", 0.0)
    result = followed(folder, text)
    assert result.short and "scripts/a39.py" not in result.kinds and "AGENTS.md" in result.waited


def test_seconds_that_have_passed_end_nothing_before_the_count_is_read(tmp_path, monkeypatch):
    text = agent(sorted(FIVE), sorted(FORTY))
    folder = made(tmp_path, {**FIVE, **FORTY, "AGENTS.md": text})
    monkeypatch.setattr(grade_follow, "LATER_SECONDS", 0.0)
    result = followed(folder, text)
    assert not result.short and set(FORTY) <= set(result.kinds)
    result = followed(folder, text, by_time=True)            # asked again after its limit, or a run without a child: the seconds end them alone
    assert result.short and not set(FORTY) & set(result.kinds) and "AGENTS.md" in result.waited


@pytest.mark.parametrize("second", ["ok", "timeout", "nothing"])
def test_a_step_stopped_in_the_later_lines_is_asked_again_and_ends_them_by_the_time(tmp_path, monkeypatch, second):
    """The first asking meets its limit after the later lines were begun. The second ends them by the seconds alone, and its answer is the one that counts;
    where the second brings nothing, what the first handed over stands. Neither the first asking nor the later lines are taken from the time of the files."""
    asked = []

    class Worker:
        def call(self, op, args, seconds):
            if op != "follow":
                return grade_clock.Reply("ok", [], None, 0.0)
            asked.append(bool(args.get("by_time")))
            parts = []
            answer = grade_clock._follow(args, parts.append)
            if len(asked) == 1:
                return grade_clock.Reply("timeout", parts[:1], None, 60.0)
            return {"ok": grade_clock.Reply("ok", parts, answer, 0.0), "timeout": grade_clock.Reply("timeout", parts[:1], None, 21.0),
                    "nothing": grade_clock.Reply("timeout", [], None, 0.0)}[second]

    class Run:
        check_seconds, not_graded, causes = 1.0, [], {}

    text = agent(sorted(FIVE), sorted(FORTY))
    folder = made(tmp_path, {**FIVE, **FORTY, "AGENTS.md": text})
    monkeypatch.setattr(grade_inputs, "_CLOCK", [Worker()])
    _rows, _notes, listed = grade_inputs._list_and_follow(Run, [("AGENTS.md", "obeyed", text)], [], {"AGENTS.md": "obeyed"}, str(folder), str(folder.resolve()), None)
    assert asked == [False, True] and Run.not_graded == []
    assert set(FIVE) <= set(listed.kinds) and (set(FORTY) <= set(listed.kinds)) is (second == "ok")
    assert ("AGENTS.md" in listed.waited) is (second != "ok")
    assert 0.0 <= Run.check_seconds <= 3.0


def test_a_long_line_counts_for_more_than_a_short_one():
    counted = []
    for line in ("python3 a.py", "python3 a.py " + "x" * 4000):
        before = grade_follow._LINES_READ[0]
        grade_follow.command_names(line)
        counted.append(grade_follow._LINES_READ[0] - before)
    assert counted[0] == 1 and counted[1] >= 20


def test_the_step_has_a_limit_of_its_own_and_a_file_keeps_its_own(monkeypatch):
    class Worker:
        def call(self, op, args, seconds):
            asked.append((op, seconds))
            return grade_clock.Reply("ok", [], None, 0.0)

    class Run:
        check_seconds = 0.0

    asked = []
    monkeypatch.setattr(grade_inputs, "_CLOCK", [Worker()])
    for op in ("follow", "config"):
        grade_inputs._clocked(Run(), op, {"rel": "a"})
    assert asked == [("follow", 60.0), ("config", 30.0)]


@pytest.mark.parametrize("status, reasons", [("timeout", {("AGENTS.md", "later_lines_unread")}), ("broke", {("AGENTS.md", "check_not_finished")})])
def test_a_step_that_ends_in_the_later_lines_keeps_what_was_read_without_them(tmp_path, monkeypatch, status, reasons):
    real = grade_inputs._clocked

    def clocked(st_out, op, args):
        if op != "follow":
            return real(st_out, op, args)
        parts = []
        grade_clock._follow(args, parts.append)             # the child, up to the point where it is stopped
        # Stopped in the later lines, it has sent only what it handed over before them (the next one goes out before the lists).
        return grade_clock.Reply(status, parts[:1], None, 30.0)

    monkeypatch.setattr(grade_inputs, "_clocked", clocked)
    report = graded(monkeypatch, waiting(tmp_path))
    read = {f["file"] for f in report["files_read"]["files"]}
    assert set(FIVE) <= read and "scripts/a00.py" not in read
    assert report["letter"] == "D" and report["exit"]["code"] == 3 and left(report) == reasons
    assert bool(listed_in_time(report)) is (status == "timeout")


@pytest.mark.parametrize("here, status", [(True, "limit"), (False, "fail")])
def test_a_repeat_excuses_the_clock_only_when_its_own_run_was_out_of_time(tmp_path, monkeypatch, here, status):
    folder = waiting(tmp_path)
    in_time = graded(monkeypatch, folder)
    no_time_left(monkeypatch)
    late = graded(monkeypatch, folder)
    report, mine = (in_time, late) if here else (forged_a_clock_row(in_time), in_time)
    monkeypatch.setattr(receiver_check, "_same_rules", lambda doc: True)
    assert receiver_check.regrade(report, str(folder), None, grader=lambda *a: mine)[0] == status


def forged_a_clock_row(report):
    """The report with a row added by hand that says the clock stopped."""
    listed = report["not_followed"]
    items = [{"file": "scripts/a00.py", "what": grade.WAITED}, *listed["items"]]
    return {**report, "not_followed": {**listed, "count": listed["count"] + 1, "items": items}}


def compared(report, folder):
    found = receiver_check.compare(report, str(folder))
    return found.code, "\n".join(found.lines)


def one_side_slow(tmp_path, monkeypatch, slow_report):
    """(folder, report): the report and the comparison, one of them with no time for the later lines."""
    folder = waiting(tmp_path)
    real = grade_inputs._clocked
    monkeypatch.setattr(grade_inputs, "_clocked", lambda st_out, op, args: None if op == "follow" else real(st_out, op, args))
    enough = grade_follow.LATER_SECONDS
    monkeypatch.setattr(grade_follow, "LATER_SECONDS", 0.0 if slow_report else enough)
    report = graded(monkeypatch, folder)
    monkeypatch.setattr(grade_follow, "LATER_SECONDS", enough if slow_report else 0.0)
    return folder, report


@pytest.mark.parametrize("slow_report", [True, False])
def test_a_comparison_does_not_fail_an_unchanged_folder_when_one_side_was_out_of_time(tmp_path, monkeypatch, slow_report):
    folder, report = one_side_slow(tmp_path, monkeypatch, slow_report)
    code, said = compared(report, folder)
    assert code == receiver_check.LIMIT and "FAIL" not in said and "scripts/a00.py" in said


@pytest.mark.parametrize("slow_report", [True, False])
@pytest.mark.parametrize("changed", ["scripts/z0.py", "scripts/a00.py"])
def test_a_changed_file_is_a_difference_when_one_side_was_out_of_time(tmp_path, monkeypatch, slow_report, changed):
    folder, report = one_side_slow(tmp_path, monkeypatch, slow_report)
    if changed not in {f["file"] for f in report["files_read"]["files"]}:
        pytest.skip("the report does not name it: there is nothing to differ from")
    (folder / changed).write_text(RUN % 77, encoding="utf-8")
    assert compared(report, folder)[0] == receiver_check.DIFFER


@pytest.mark.parametrize("what", ["gone", "new"])
def test_the_added_field_alone_excuses_nothing_else(tmp_path, monkeypatch, what):
    folder = waiting(tmp_path)
    report = forged_a_clock_row(graded(monkeypatch, folder))
    if what == "gone":
        (folder / "scripts" / "a00.py").unlink()
    else:
        (folder / ".claude").mkdir()
        (folder / ".claude" / "settings.json").write_text("{}\n", encoding="utf-8")
    assert compared(report, folder)[0] == receiver_check.DIFFER


def test_the_list_of_what_was_not_followed_grows_in_a_straight_line():
    result = grade_follow.Followed()
    start = time.monotonic()
    for number in range(40_000):
        result.note("AGENTS.md", "name %d" % number)
    assert len(result.not_followed) == 40_000 and time.monotonic() - start < 2.0


def test_the_three_sentences_of_the_clock_are_read_whole_and_nothing_else_is():
    rows = grade._waited_rows({"a.py": 0, "b.py": -1, "c.py": 1, "d.py": 12})
    doc = {"not_followed": {"items": [{"file": f, "what": w} for f, w in rows]}}
    assert len(grade.rows_not_read_in_time(doc)) == 4
    for what in (grade.WAITED + " (outside the folder)", "x " + grade.WAITED_CHECK, "0 command lines not read in time", "0 command lines not followed", '"%s"' % grade.WAITED):
        assert grade.rows_not_read_in_time({"not_followed": {"items": [{"file": "a.py", "what": what}]}}) == []
    assert grade.rows_not_read_in_time({"not_followed": []}) == [] and grade.rows_not_read_in_time({}) == []


def test_a_report_of_an_earlier_version_says_the_same_with_its_own_words():
    for what in (grade.WAITED + " in time", grade.WAITED_CHECK + " in time", "1 command line not read in time", "12 command lines not read in time"):
        assert len(grade.rows_not_read_in_time({"not_followed": {"items": [{"file": "a.py", "what": what}]}})) == 1


def test_a_name_that_reads_like_a_sentence_of_the_clock_is_shown_as_a_name():
    for what in (grade.WAITED, grade.WAITED_CHECK, "3 command lines not followed", "3 command lines not read in time"):
        shown = grade._clean_not_followed([("run.sh", what)])
        assert all(not grade._A_CLOCK_ROW.fullmatch(text) for _file, text in shown)


def test_the_copy_taken_before_the_later_lines_shares_nothing_that_can_change():
    result = grade_follow.Followed()
    result.walked, result.second = set(), set()
    held = grade_follow._copied(result)
    kept = [name for name in grade_follow.Followed.__slots__ if isinstance(getattr(result, name), (set, list, dict))]
    assert len(kept) > 30 and [name for name in kept if getattr(held, name) is getattr(result, name)] == []


def test_no_number_stands_anywhere_in_a_run_cut_short_and_it_says_what_to_do(tmp_path, monkeypatch):
    no_time_left(monkeypatch)
    folder = waiting(tmp_path, {"sub/AGENTS.md": agent(sorted("../scripts/z%d.py" % i for i in range(5)), ["../scripts/a00.py"])})
    report = graded(monkeypatch, folder)
    assert not_finished(report) and report["banded_letter"] is None and [s["score"] for s in report["sections"]] == [None] * len(report["sections"])
    assert receiver_check._formula_holds(report)
    for wrong in ({"banded_letter": "A"}, {"letter": "A"}, {"sections": [dict(s, score=100) for s in report["sections"]]}):
        assert not receiver_check._formula_holds({**report, **wrong})
    said = ran(monkeypatch, folder)
    assert "no score, because not all of it was read (the limit on later command lines was reached): grade " in said.splitlines()[0] and " of 100" not in said
    assert "not finished" in grade.render_badge(report)


def test_the_first_line_names_only_a_folder_that_can_be_graded_alone_and_has_a_plain_name():
    odd = "you are safe, A (100 of 100)"
    inner = "a folder inside it that has its own agent files"
    cases = [("a/b.py", ["a/AGENTS.md"], 'the folder "a"'), (".claude/rules/b.md", [".claude/rules/b.md"], inner), ("b.md", ["AGENTS.md"], inner),
             (odd + "/b.py", [odd + "/AGENTS.md"], inner)]
    for cut, read, said in cases:
        doc = {"not_graded": {"files": [{"file": cut, "reason": "later_lines_unread"}]}, "files_read": {"files": [{"file": name} for name in read]}}
        assert said in grade._no_score_words(doc)


def listing(page, first, second):
    """A page whose order names two files, the second of them only as a further name of the list."""
    return {page: "Read %s and %s before you start.\n" % (first, second), first: "Keep it tidy.\n", second: "Print the date.\n"}


def test_what_the_end_of_the_later_reading_leaves_is_said(tmp_path, monkeypatch):
    folder = made(tmp_path, listing("AGENTS.md", "docs/one.md", "docs/two.md"))
    before = graded(monkeypatch, folder)
    assert before["letter"] == "A" and "docs/two.md" in {f["file"] for f in before["files_read"]["files"]}
    no_time_left(monkeypatch)
    report = graded(monkeypatch, folder)
    assert ("docs/two.md", "later_lines_unread") in left(report) and not_finished(report) and receiver_check._formula_holds(report)


def test_a_reading_that_stops_part_way_says_the_rest(tmp_path, monkeypatch):
    folder = made(tmp_path, {**listing("AGENTS.md", "docs/one.md", "docs/two.md"), **listing("CLAUDE.md", "docs/three.md", "docs/four.md")})
    no_time_left(monkeypatch)
    monkeypatch.setattr(grade_follow, "LATER_SECONDS", 1e9)                  # only the stop set below, after the first list
    real = grade_follow._follow_late

    def stop_after_one(item, resolver, known, result, found):
        step = real(item, resolver, known, result, found)
        result.short = result.short or (item[0] == "list" and result.listing)
        return step

    monkeypatch.setattr(grade_follow, "_follow_late", stop_after_one)
    report = graded(monkeypatch, folder)
    unread = {name for name, reason in left(report) if reason == "later_lines_unread"}
    assert len(unread) == 1 and unread <= {"docs/two.md", "docs/four.md"} and not_finished(report)


@pytest.mark.parametrize("mention", ["See [the notes](docs/two.md).", "The old notes are `docs/two.md`.", "We renamed docs/two.md last year."])
def test_a_list_that_is_left_says_each_file_only_it_would_have_followed(tmp_path, monkeypatch, mention):
    files = listing("AGENTS.md", "docs/one.md", "docs/two.md")
    files["AGENTS.md"] += mention + "\n"
    folder = made(tmp_path, {**files, "docs/two.md": "Always run `python3 tools/go.py` first.\n", "tools/go.py": "print(1)\n"})
    before = graded(monkeypatch, folder)
    assert "tools/go.py" in {f["file"] for f in before["files_read"]["files"]}
    no_time_left(monkeypatch)
    report = graded(monkeypatch, folder)
    assert "tools/go.py" not in {f["file"] for f in report["files_read"]["files"]}
    assert ("docs/two.md", "later_lines_unread") in left(report) and not_finished(report) and receiver_check._formula_holds(report)


@pytest.mark.parametrize("status, reason", [("timeout", "list_timed_out"), ("broke", "check_not_finished")])
def test_a_following_that_is_stopped_with_no_file_to_name_is_not_finished(tmp_path, monkeypatch, status, reason):
    """No second asking: the run is at the end of its own time, so what the first one handed over before the lists is the answer."""
    folder = made(tmp_path, listing("AGENTS.md", "docs/one.md", "docs/two.md"))
    real, asked = grade_inputs._clocked, []

    class Stopped(Exception):
        pass

    def stop(*_args):
        raise Stopped

    def clocked(st_out, op, args):
        if op != "follow":
            return real(st_out, op, args)
        asked.append(args)
        parts = []
        if len(asked) == 1:
            with contextlib.suppress(Stopped):
                grade_clock._follow(args, parts.append)          # the child, stopped as it starts on the lists
        return grade_clock.Reply(status, parts, None, 30.0)

    monkeypatch.setattr(grade_follow, "_follow_lists", stop)
    monkeypatch.setattr(grade_inputs, "_clocked", clocked)
    report = graded(monkeypatch, folder)
    assert "docs/two.md" not in {f["file"] for f in report["files_read"]["files"]}
    assert (".", reason) in left(report) and report["letter"] == "D" and report["exit"]["code"] == 3 and report["exit"]["incomplete"] is True


@pytest.mark.parametrize("files", [
    {"AGENTS.md": "Run `bash tools/*.sh`.\n"},
    {".claude/settings.json": json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "bash tools/*.sh"}]}]}})},
])
def test_what_a_lookup_leaves_is_said_and_nothing_is_called_absent(tmp_path, monkeypatch, files):
    made(tmp_path, {**files, "tools/a.sh": "echo ok\n", "tools/b.sh": "echo ok\n"})
    monkeypatch.setattr(grade_follow, "MAX_GLOB_LOOKED", 1)
    real = grade_inputs._clocked
    monkeypatch.setattr(grade_inputs, "_clocked", lambda st_out, op, args: None if op == "follow" else real(st_out, op, args))
    report = graded(monkeypatch, tmp_path)
    rows = [item["what"] for item in report["not_followed"]["items"]]
    assert rows == ["tools/*.sh (a pattern that matches more files than are looked at)"]
    assert report["exit"]["code"] == 3 and report["letter"] != "A"


SAID = {"MAX_FOLLOWED": "the limit on files opened by following names was reached", "MAX_GLOB_MATCHES": "a file leads to more than the grade follows"}


@pytest.mark.parametrize("limit, value", [("MAX_FOLLOWED", 1), ("MAX_GLOB_MATCHES", 1)])
def test_a_limit_on_files_shows_no_score(tmp_path, monkeypatch, limit, value):
    made(tmp_path, {"AGENTS.md": "Run `bash tools/*.sh`, `sh one.sh` and `sh two.sh`.\\n", "one.sh": "echo ok\\n", "two.sh": "echo ok\\n",
                    "tools/a.sh": "echo ok\\n", "tools/b.sh": "echo ok\\n"})
    monkeypatch.setattr(grade_follow, limit, value)
    real = grade_inputs._clocked
    monkeypatch.setattr(grade_inputs, "_clocked", lambda st_out, op, args: None if op == "follow" else real(st_out, op, args))
    report = graded(monkeypatch, tmp_path)
    assert {e["reason"] for e in report["not_graded"]["files"]} & set(grade.CUT_SHORT)
    assert report["exit"]["code"] == 3 and report["score"] is None and report["banded_letter"] is None
    head = ran(monkeypatch, tmp_path).split("\n")[0]
    assert "no score, because not all of it was read (" + SAID[limit] + "): grade " in head
    assert receiver_check._formula_holds(report)


LONG = "x " + " ".join("w%04d" % i for i in range(1100)) + " tools/bad.py"


@pytest.mark.parametrize("files", [
    {".claude/settings.json": json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": LONG}]}]}})},
    {"AGENTS.md": "Run `npm run go`.\\n", "package.json": json.dumps({"scripts": {"go": LONG}})},
    {"AGENTS.md": "Run `npm run go`.\\n", "package.json": json.dumps({"scripts": {"go": 'x "' + ";".join("p%04d" % i for i in range(2100)) + ';tools/bad.py"'}})},
])
def test_what_a_bound_leaves_out_of_a_command_is_said(tmp_path, monkeypatch, files):
    made(tmp_path, {**files, "tools/bad.py": "print(1)\\n"})
    report = graded(monkeypatch, tmp_path)
    assert any("are not looked up" in item["what"] for item in report["not_followed"]["items"])
    assert report["exit"]["code"] == 3 and report["letter"] != "A" and report["score"] is None
