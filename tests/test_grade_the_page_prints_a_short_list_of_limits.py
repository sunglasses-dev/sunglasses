"""The text report prints a short list of limits and what is true of the run; the guide and the JSON keep the whole list."""
import json
import pathlib

from sunglasses import grade, grade_inputs

GUIDE = (pathlib.Path(__file__).resolve().parent.parent / "docs" / "report-card.md").read_text(encoding="utf-8")


def _report(tmp_path, files):
    root = tmp_path / "folder"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    staged = grade_inputs.stage_files(str(root), str(tmp_path / "stage"))
    return grade.grade({"files_scanned": 0, "file_results": []}, None, date="2026-12-17", tool_version="0", **grade_inputs.grade_arguments(staged))


def test_the_guide_holds_every_sentence_of_the_whole_list():
    missing = [s for s in grade._known_limits() if s not in GUIDE]
    assert missing == []


def test_the_text_prints_the_short_list_and_the_line_to_the_guide(tmp_path):
    report = _report(tmp_path, {"CLAUDE.md": "# Rules\n\nUse two spaces.\n"})
    page = grade.render_text(report)
    block = page.split("What this report does not cover\n", 1)[1].split("\n\n", 1)[0]
    printed = [line[4:] for line in block.split("\n")]
    run_only = [s for s in report["known_limits"] if s not in grade._known_limits()]
    assert printed == list(grade.SHORT_LIMITS) + run_only + [grade.FULL_LIST_LINE]
    assert report["known_limits"][:len(grade._known_limits())] == list(grade._known_limits())


def test_a_script_past_the_code_check_limit_says_its_own_size_and_that_limit(tmp_path):
    body = "x = 1\n" * 70000
    report = _report(tmp_path, {"CLAUDE.md": "# Rules\n\nRun `scripts/tool.py` first.\n", "scripts/tool.py": body})
    whys = {e["file"]: e["why"] for e in report["not_graded"]["files"]}
    assert whys == {"scripts/tool.py": "read only in part: it is %s bytes, and the code check reads the first 400,000" % format(len(body), ",")}
    assert grade.why_is_written("read_in_part", whys["scripts/tool.py"])


def test_a_link_and_its_file_are_one_row(tmp_path):
    root = tmp_path / "folder"
    root.mkdir()
    (root / "CLAUDE.md").write_text("# Rules\n\nRun this first:\n\n```\npython3 tool.py\n```\n", encoding="utf-8")
    (root / "tool.py").write_text("print(1)\n", encoding="utf-8")
    (root / "AGENTS.md").symlink_to("CLAUDE.md")
    staged = grade_inputs.stage_files(str(root), str(tmp_path / "stage"))
    assert [row[0] for row in staged.starters] == ["CLAUDE.md"]


def test_a_file_with_two_reasons_is_printed_once():
    rows = [{"file": "a.py", "reason": "read_in_part", "why": "one"}, {"file": "a.py", "reason": "scanner_skip", "why": "two"},
            {"file": "b.py", "reason": "scanner_skip", "why": "three"}]
    assert [(r["file"], r["why"]) for r in grade.one_row_a_file(rows)] == [("a.py", "one"), ("b.py", "three")]


def test_a_cause_that_is_not_written_here_is_not_accepted():
    assert not grade.why_is_written("read_in_part", "read only in part: it is fine")
    assert not grade.why_is_written("scanner_skip", "a link to nothing")
    assert grade.why_is_written("scanner_skip", "the scan declined it")


def test_a_link_to_a_file_that_was_read_is_not_said_to_be_past_the_follow_limit(tmp_path):
    root = tmp_path / "folder"
    root.mkdir()
    (root / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
    (root / "CLAUDE.md").symlink_to("AGENTS.md")
    staged = grade_inputs.stage_files(str(root), str(tmp_path / "stage"))
    staged.not_graded[:] = [("CLAUDE.md", "past_follow_limit"), ("other.yml", "past_follow_limit")]
    grade_inputs._one_name_a_file(staged)
    assert staged.not_graded == [("other.yml", "past_follow_limit")]
