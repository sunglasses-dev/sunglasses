"""The stop on time of the command lines past the listed ones: it says it is time, it is looked at between files, and a step that runs out of its
seconds in those lines keeps everything it read without them."""
import contextlib
import io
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


def followed(folder, text):
    return grade_inputs.list_and_follow_here([("AGENTS.md", "obeyed", text)], [], {"AGENTS.md": "obeyed"}, str(folder), str(folder.resolve()), None)[2]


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
    """The time for the later lines is up from the first look; the follow step runs in this process."""
    monkeypatch.setattr(grade_follow, "FOLLOW_SOFT_SECONDS", 0.0)
    real = grade_inputs._clocked
    monkeypatch.setattr(grade_inputs, "_clocked", lambda st_out, op, args: None if op == "follow" else real(st_out, op, args))


def waiting(tmp_path, more=()):
    text = agent(sorted(FIVE), ["scripts/a00.py"])
    return made(tmp_path, {**FIVE, "scripts/a00.py": RUN % 9, "AGENTS.md": text, **dict(more)})


def listed_in_time(report):
    return [(e["file"], e["what"]) for e in report["not_followed"]["items"] if "in time" in e["what"]]


def test_lines_that_wait_for_time_are_listed_and_give_no_d_and_no_a(tmp_path, monkeypatch):
    no_time_left(monkeypatch)
    report = graded(monkeypatch, waiting(tmp_path))
    assert report["state"] == "look_first" and report["letter"] is None and report["lines_to_read"] == 0
    assert report["not_graded"]["files"] == [] and report["exit"]["code"] == 0 and len(grade.rows_not_read_in_time(report)) == 1
    assert listed_in_time(report) == [("AGENTS.md", grade.WAITED)]
    assert receiver_check._formula_holds(report)
    assert not receiver_check._formula_holds({**report, "letter": "A", "state": "letter"})


def test_the_first_lines_say_that_time_ran_out(tmp_path, monkeypatch):
    no_time_left(monkeypatch)
    said = ran(monkeypatch, waiting(tmp_path))
    assert "Look first: not all read in time" in said and grade.LATE_SAID in said
    assert "0 lines to read" not in said and grade.LOOK_FIRST_SAID not in said
    assert "nothing in scope went unread inside the limits of following" in said


def test_a_folder_with_unread_packages_and_no_time_left_names_both(tmp_path, monkeypatch):
    skill = {"skills/demo/SKILL.md": "---\nname: demo\ndescription: demo\n---\n\nPrint the date.\n", "skills/demo/node_modules/left/index.js": "module.exports = 1\n"}
    folder = waiting(tmp_path, skill)
    said = ran(monkeypatch, folder)
    assert f"Look first: {grade.PACKAGES_HEAD}   " in said and grade.LOOK_FIRST_PACKAGES in said and grade.LATE_SAID not in said
    no_time_left(monkeypatch)
    said = ran(monkeypatch, folder)
    assert f"Look first: {grade.PACKAGES_HEAD}, {grade.LATE_HEAD}   " in said
    assert grade.LOOK_FIRST_PACKAGES in said and grade.LATE_SAID in said and grade.LOOK_FIRST_SAID not in said
    report = graded(monkeypatch, folder)
    assert report["letter"] is None and receiver_check._formula_holds(report)
    assert not receiver_check._formula_holds({**report, "letter": "A", "state": "letter"})


def test_a_d_that_stands_is_not_moved_by_the_clock(tmp_path, monkeypatch):
    off = {".claude/settings.json": '{"permissions": {"defaultMode": "bypassPermissions"}}\n'}
    folder = waiting(tmp_path, off)
    before = graded(monkeypatch, folder)
    no_time_left(monkeypatch)
    after = graded(monkeypatch, folder)
    assert before["letter"] == "D" and after["letter"] == "D" and after["exit"] == before["exit"]
    assert listed_in_time(after) and receiver_check._formula_holds(after)


@pytest.mark.parametrize("name, letter", [("scripts/a00.py", None), ("scripts/z0.py", "D")])
def test_a_check_the_clock_stops_gives_a_d_only_on_a_file_read_without_the_later_lines(tmp_path, monkeypatch, name, letter):
    real = grade_inputs._clocked

    def clocked(st_out, op, args):
        if op != "follow" and (args.get("rel") or args.get("path")) == name:
            return grade_clock.Reply("timeout", [], None, 0.0)
        return real(st_out, op, args)

    monkeypatch.setattr(grade_inputs, "_clocked", clocked)
    report = graded(monkeypatch, waiting(tmp_path))
    assert report["letter"] == letter
    stopped = {e["file"] for e in report["not_graded"]["files"] if e["reason"] == "checks_timed_out"}
    if letter is None:
        assert not stopped and listed_in_time(report) == [(name, grade.WAITED_CHECK)]
        assert not [r for r in report["checks"] if r["state"] == "not_finished"] and report["exit"]["code"] == 0
    else:
        assert stopped == {name}


def test_the_clock_is_looked_at_between_the_files_of_the_later_lines(tmp_path, monkeypatch):
    now = [0.0]

    class Clock:
        def monotonic(self):
            return time.monotonic() + now[0]                # the real clock, moved on

        def __getattr__(self, name):
            return getattr(time, name)

    real = grade_follow._add

    def add(result, known, rel, *args, **kwargs):
        if result.last and rel not in result.kinds:
            now[0] += 200.0                                 # each file of the later lines takes its time
        return real(result, known, rel, *args, **kwargs)

    monkeypatch.setattr(grade_follow, "time", Clock())
    monkeypatch.setattr(grade_follow, "_add", add)
    monkeypatch.setattr(grade_follow, "FOLLOW_SOFT_SECONDS", 1000.0)
    text = agent(sorted(FIVE), sorted(FORTY))
    result = followed(made(tmp_path, {**FIVE, **FORTY, "AGENTS.md": text}), text)
    assert set(FIVE) <= set(result.kinds)
    assert len(result.extra) <= 6


@pytest.mark.parametrize("status, letter, reasons", [("timeout", None, set()), ("broke", "D", {("AGENTS.md", "check_not_finished")})])
def test_a_step_that_ends_in_the_later_lines_keeps_what_was_read_without_them(tmp_path, monkeypatch, status, letter, reasons):
    real = grade_inputs._clocked

    def clocked(st_out, op, args):
        if op != "follow":
            return real(st_out, op, args)
        parts = []
        grade_clock._follow(args, parts.append)             # the child, up to the point where it is stopped
        return grade_clock.Reply(status, parts, None, 30.0)

    monkeypatch.setattr(grade_inputs, "_clocked", clocked)
    report = graded(monkeypatch, waiting(tmp_path))
    read = {f["file"] for f in report["files_read"]["files"]}
    assert set(FIVE) <= read and "scripts/a00.py" not in read
    assert report["letter"] == letter and {(e["file"], e["reason"]) for e in report["not_graded"]["files"]} == reasons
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
    soft = grade_follow.FOLLOW_SOFT_SECONDS
    monkeypatch.setattr(grade_follow, "FOLLOW_SOFT_SECONDS", 0.0 if slow_report else soft)
    report = graded(monkeypatch, folder)
    monkeypatch.setattr(grade_follow, "FOLLOW_SOFT_SECONDS", soft if slow_report else 0.0)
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
    for what in (grade.WAITED + " (outside the folder)", "x " + grade.WAITED_CHECK, "0 command lines not read in time", '"%s"' % grade.WAITED):
        assert grade.rows_not_read_in_time({"not_followed": {"items": [{"file": "a.py", "what": what}]}}) == []
    assert grade.rows_not_read_in_time({"not_followed": []}) == [] and grade.rows_not_read_in_time({}) == []


def test_a_name_that_reads_like_a_sentence_of_the_clock_is_shown_as_a_name():
    for what in (grade.WAITED, grade.WAITED_CHECK, "3 command lines not read in time"):
        shown = grade._clean_not_followed([("run.sh", what)])
        assert all(not grade._A_CLOCK_ROW.fullmatch(text) for _file, text in shown)


def test_the_copy_taken_before_the_later_lines_shares_nothing_that_can_change():
    result = grade_follow.Followed()
    result.walked, result.second = set(), set()
    held = grade_follow._copied(result)
    kept = [name for name in grade_follow.Followed.__slots__ if isinstance(getattr(result, name), (set, list, dict))]
    assert len(kept) > 30 and [name for name in kept if getattr(held, name) is getattr(result, name)] == []
