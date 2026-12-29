"""What only the command lines past the listed ones lead to is read after everything else, in its own places: it never takes a place, a read or the
checking time from a file that is read without those lines."""
import contextlib
import io
import json
import sys

from sunglasses import grade_follow, grade_inputs, grade_starters

PAST = grade_starters.MAX_CANDIDATES + 50
RUN = 'x = %d\n'


def block(lines):
    return "# Rules\n\n```\n" + "".join(x + "\n" for x in lines) + "```\n"


def made(folder, files):
    for rel, body in files.items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return folder


def graded(monkeypatch, folder):
    """The report, graded in this process, so a limit set by the test holds."""
    from sunglasses.cli import main
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(folder), "--no-machine", "--date", "2026-12-25", "--json"])
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        with contextlib.suppress(SystemExit):
            main()
    return json.loads(out.getvalue())


def files_read(report):
    return {f["file"] for f in report["files_read"]["files"]}


def listed_then_cut(listed, cut):
    """An agent file whose first lines run `listed` and whose lines past the limit on listed lines run `cut`."""
    lines = ["python3 %s" % name for name in listed]
    return block(lines + [lines[0]] * PAST + ["python3 %s" % name for name in cut])


FIVE = {"scripts/z%d.py" % i: RUN % i for i in range(5)}


def test_a_file_only_a_cut_line_runs_has_its_own_places(tmp_path, monkeypatch):
    many = {"scripts/s%04d.py" % i: RUN % i for i in range(grade_follow.MAX_FOLLOWED)}
    report = graded(monkeypatch, made(tmp_path, {**many, "scripts/a.py": RUN % 1, "AGENTS.md": listed_then_cut(sorted(many), ["scripts/a.py"])}))
    assert "scripts/a.py" in files_read(report) and report["followed"]["count"] == grade_follow.MAX_FOLLOWED + 1
    assert report["letter"] == "A" and not report["not_graded"]["files"]


def test_its_own_places_end(tmp_path, monkeypatch):
    many = {"scripts/c%04d.py" % i: RUN % i for i in range(grade_follow.MAX_FOLLOWED_CUT + 3)}
    report = graded(monkeypatch, made(tmp_path, {**FIVE, **many, "AGENTS.md": listed_then_cut(sorted(FIVE), sorted(many))}))
    assert report["followed"]["count"] == len(FIVE) + grade_follow.MAX_FOLLOWED_CUT and report["letter"] == "D"


def test_no_file_read_without_the_cut_line_is_pushed_out_by_the_limit_of_read_files(tmp_path, monkeypatch):
    without = graded(monkeypatch, made(tmp_path / "without", {**FIVE, "AGENTS.md": listed_then_cut(sorted(FIVE), [])}))
    monkeypatch.setattr(grade_inputs, "MAX_FILES", len(files_read(without)))
    report = graded(monkeypatch, made(tmp_path / "with", {**FIVE, "scripts/a.py": RUN % 9, "AGENTS.md": listed_then_cut(sorted(FIVE), ["scripts/a.py"])}))
    assert files_read(without) <= files_read(report) and "scripts/a.py" not in files_read(report)
    assert report["letter"] == "D"


def test_a_file_only_a_cut_line_runs_is_checked_after_every_other(tmp_path, monkeypatch):
    asked = []
    real = grade_inputs._clocked

    def clocked(st_out, op, args):
        if op in ("checks", "notes", "code", "acts", "config"):
            asked.append(args.get("rel") or args.get("path"))
        return real(st_out, op, args)

    monkeypatch.setattr(grade_inputs, "_clocked", clocked)
    graded(monkeypatch, made(tmp_path, {**FIVE, "scripts/a.py": RUN % 9, "AGENTS.md": listed_then_cut(sorted(FIVE), ["scripts/a.py"])}))
    assert "scripts/a.py" in asked
    assert max(i for i, rel in enumerate(asked) if rel != "scripts/a.py") < min(i for i, rel in enumerate(asked) if rel == "scripts/a.py")


def test_a_page_read_today_that_a_cut_file_hands_to_a_shell_is_checked_after_every_other(tmp_path, monkeypatch):
    asked = []
    real = grade_inputs._clocked

    def clocked(st_out, op, args):
        if op == "code":
            asked.append(args["rel"])
        return real(st_out, op, args)

    monkeypatch.setattr(grade_inputs, "_clocked", clocked)
    page = ".claude/rules/a.md"
    agent = block(["./" + page] + ["python3 scripts/z0.py"] * PAST + ["python3 scripts/go.sh", "bash scripts/go.sh"])
    report = graded(monkeypatch, made(tmp_path, {**FIVE, page: "# Rule\n\nBe kind.\n", "scripts/go.sh": "bash ./.claude/rules/*\n", "AGENTS.md": agent}))
    assert page in files_read(report) and "scripts/z0.py" in asked and page in asked
    assert asked.index(page) > asked.index("scripts/z0.py")


def test_when_the_follow_step_is_short_of_time_the_cut_lines_wait_and_the_rest_is_followed(tmp_path, monkeypatch):
    folder = made(tmp_path, {**FIVE, "scripts/a.py": RUN % 9, "AGENTS.md": listed_then_cut(sorted(FIVE), ["scripts/a.py"])})
    monkeypatch.setattr(grade_follow, "MAX_LATER_READING", 0)
    monkeypatch.setattr(grade_follow, "LATER_SECONDS", 0.0)
    text = (folder / "AGENTS.md").read_text(encoding="utf-8")
    _rows, _notes, result = grade_inputs.list_and_follow_here([("AGENTS.md", "obeyed", text)], [], {"AGENTS.md": "obeyed"}, str(folder), str(folder.resolve()), None)
    assert set(FIVE) <= set(result.kinds) and "scripts/a.py" not in result.kinds
    assert "AGENTS.md" in result.waited and "AGENTS.md" not in [rel for rel, _why in result.unread]        # listed, and no cap
