"""Four printed statements that were not true in a named case, each red before its repair:
a file read to the end whose failing lines are more than the list holds is said to be read to the end; a count of names left out that
the walk stopped counting is said to be "at least" on the page, in the JSON and on the verify page; the list file of a checkout is recorded under
a name of its own, not as an agent config that the page says is not present; the sentence of the cap says what an empty folder named by a submodule
list is."""
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade, grade_inputs as gi, report_summary  # noqa: E402
from test_grade_agent_places import _folder, _grade_cli, tg  # noqa: E402
from test_grade_cut_counts_and_lists import CLEAN, SETTINGS, _prose, _settings  # noqa: E402

TO_THE_END = "instruction file(s) and skill(s) to the end"
NOT_ALL = "but not all of them to the end"
LIST = '[submodule ".claude/skills/a"]\n\tpath = .claude/skills/a\n\turl = https://example.invalid/a.git\n'


def _text_and_doc(root):
    code, doc, named = _grade_cli(root)
    return code, doc, named, grade.render_text(doc)


def _patient_text_and_doc(root, seconds=150.0):
    """`_text_and_doc` in a child process whose time limit for the checks of one file is `seconds` instead of 10.

    The rows that use it hold a 1.2 MB file. The checks take 5 s of it on a Mac and more than 10 s on a loaded runner, and then the
    grade says, rightly, that the file was not finished in time and exits 3. That limit is not what those rows are about."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(grade.__file__)))
    code = ("import sys; sys.path.insert(0, %r); import sunglasses.grade_checks as gc; gc.CHILD_SECONDS = %r; from sunglasses.cli import main; "
            "sys.argv = ['sunglasses', 'grade', %r, '--no-machine', '--json', '--date', %r]; raise SystemExit(main())"
            % (here, seconds, str(root), tg.DATE))
    done = subprocess.run([sys.executable, "-I", "-c", code], env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                          capture_output=True, text=True, timeout=600, cwd=str(root.parent))
    assert done.returncode in (0, 1, 3), (done.returncode, done.stderr[-300:])
    doc = json.loads(done.stdout)
    return done.returncode, doc, {(e["file"], e["reason"]) for e in doc["not_graded"]["files"]}, grade.render_text(doc)


def _in_process(root, tmp_path):
    """The grade of a folder made here, so a limit set by the test is the limit the reading uses."""
    staged = gi.stage_files(str(root), str(tmp_path / "stage"))
    doc = grade.grade({"files_scanned": 1, "file_results": []}, None, date="2026-12-15", tool_version="9.9.9",
                      staged={"agent_configs": 0, "instructions_skills": staged.counts["instructions_skills"], "mcp_servers": 0},
                      checks=staged.checks, checks_read=staged.checks_read, not_graded=staged.not_graded, files_read=staged.read_files,
                      cut_lists=frozenset(staged.cut_lists))
    return doc, set(staged.not_graded), grade.render_text(doc)


# ---- a file read whole with more failing lines than the list holds

@pytest.mark.parametrize("n", [11, 60, 400])
def test_an_instruction_file_read_whole_with_more_failing_lines_than_are_listed_is_said_to_be_read_to_the_end(tmp_path, monkeypatch, n):
    monkeypatch.setattr("sunglasses.grade_checks.MAX_EVIDENCE", 10)
    monkeypatch.setattr(gi, "MAX_RECORDED_LINES", 1_000_000)
    root = _folder(tmp_path, {"CLAUDE.md": _prose(n)})
    code = "import sys; sys.path.insert(0, %r); from sunglasses.cli import main; sys.argv = ['sunglasses','grade',%r,'--no-machine','--json','--date','2026-12-15']; raise SystemExit(main())"
    staged = gi.stage_files(str(root), str(tmp_path / "s"))
    assert "CLAUDE.md" in staged.cut_files and staged.not_graded == [] and staged.skipped == 0
    doc = grade.grade({"files_scanned": 1, "file_results": []}, None, date="2026-12-15", tool_version="9.9.9",
                      staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 0}, checks=staged.checks, checks_read=staged.checks_read,
                      not_graded=staged.not_graded, files_read=staged.read_files, cut_lists=frozenset(staged.cut_lists))
    text = grade.render_text(doc)
    assert doc["read_counts"]["instruction_files_cut"] == 0 and TO_THE_END in text and NOT_ALL not in text
    row = next(r for r in doc["checks"] if r["key"] == "fetch_and_run")
    assert row["lines_at_least"] is True and doc["not_graded"]["count"] == 0 and doc["not_graded"]["files"] == []


def test_a_file_cut_at_the_size_limit_is_still_not_said_to_be_read_to_the_end(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "MAX_FILE_BYTES", 2000)
    doc, _named, text = _in_process(_folder(tmp_path, {"CLAUDE.md": CLEAN + "Keep the changes small.\n" * 400}), tmp_path)
    assert doc["read_counts"]["instruction_files_cut"] == 1 and NOT_ALL in text and TO_THE_END not in text


def test_a_file_cut_at_the_size_limit_that_also_has_more_failing_lines_than_are_listed_counts_as_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "MAX_FILE_BYTES", 6000)
    monkeypatch.setattr("sunglasses.grade_checks.MAX_EVIDENCE", 10)
    doc, named, text = _in_process(_folder(tmp_path, {"CLAUDE.md": _prose(300)}), tmp_path)
    assert ("CLAUDE.md", "read_in_part") in named and doc["read_counts"]["instruction_files_cut"] == 1 and NOT_ALL in text


def test_a_cut_list_of_lines_has_no_reason_of_its_own_because_the_file_is_not_left_out():
    assert "lines_cut" not in grade.NOT_GRADED_REASONS


def test_a_settings_file_with_more_failing_lines_than_are_listed_says_the_same(tmp_path, monkeypatch):
    from sunglasses import grade_checks_config as cc
    monkeypatch.setattr(cc, "MAX_LINES", 50)
    staged = gi.stage_files(str(_folder(tmp_path / "r", {"CLAUDE.md": CLEAN, SETTINGS: _settings(80)})), str(tmp_path / "s"))
    assert SETTINGS in staged.cut_files and staged.not_graded == []


# ---- a count of names that the walk stopped counting

def _many_names(tmp_path, monkeypatch, count):
    monkeypatch.setattr(gi, "MAX_COUNTED_PAST_CUT", 40)
    monkeypatch.setattr(gi, "MAX_LISTED_IN_LEFT_OUT", 5)
    files = {"CLAUDE.md": CLEAN}
    files.update({"node_modules/pkg/.claude/agents/a%d.md" % i: "---\nname: a\n---\nx\n" for i in range(count)})
    return _folder(tmp_path, files)


def test_a_count_past_the_second_ceiling_says_at_least_on_the_page_in_the_json_and_on_the_verify_page(tmp_path, monkeypatch):
    root = _many_names(tmp_path, monkeypatch, 80)
    staged = gi.stage_files(str(root), str(tmp_path / "s"))
    doc = grade.grade({"files_scanned": 1, "file_results": []}, None, date="2026-12-15", tool_version="9.9.9",
                      staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 0}, checks=staged.checks, checks_read=staged.checks_read,
                      not_graded=staged.not_graded, files_read=staged.read_files)
    n = doc["not_graded"]["count"]
    assert doc["not_graded"]["count_at_least"] is True
    text = grade.render_text(doc)
    assert "Not graded: at least %d " % n in text and "at least %d file(s) not graded" % (n - doc["not_graded"]["folders"]) in text
    assert "at least %d agent file(s) not graded" % n in " ".join(report_summary.lines({**doc, "files_read": {"count": 3}}))


def test_a_count_under_the_ceiling_is_exact_and_carries_no_flag(tmp_path, monkeypatch):
    root = _many_names(tmp_path, monkeypatch, 20)
    staged = gi.stage_files(str(root), str(tmp_path / "s"))
    doc = grade.grade({"files_scanned": 1, "file_results": []}, None, date="2026-12-15", tool_version="9.9.9",
                      staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 0}, checks=staged.checks, checks_read=staged.checks_read,
                      not_graded=staged.not_graded, files_read=staged.read_files)
    assert "count_at_least" not in doc["not_graded"] and "at least" not in grade.render_text(doc).split("Not graded:")[1].splitlines()[0]


def test_a_report_with_no_floor_flag_prints_the_count_as_before():
    assert "3 agent file(s) not graded" in " ".join(report_summary.lines({"not_graded": {"count": 3}, "files_read": {"count": 2}, "checks": []}))


# ---- the list file is recorded under a name of its own

def test_the_list_file_is_recorded_as_a_submodule_list_not_as_an_agent_config(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": CLEAN, ".gitmodules": LIST.replace(".claude/skills/a", "libs/a"), "libs/a/lib.py": "x = 1\n"})
    code, doc, _named = _grade_cli(root)
    entry = next(e for e in doc["files_read"]["files"] if e["file"] == ".gitmodules")
    assert entry["section"] == "submodule_list"
    assert [e["file"] for e in doc["files_read"]["files"] if e["section"] == "submodule_list"] == [".gitmodules"]
    assert doc["read_counts"]["config_files_read"] == 2                      # the settings file and the tool-server list the test folder holds, not the submodule list
    assert code == 0 and doc["letter"] == "A"


def test_a_record_with_the_list_file_under_a_section_this_build_does_not_know_is_refused():
    with pytest.raises(grade.GradeInputError):
        grade._clean_files_read([(".gitmodules", "submodule_lists", "0" * 64)])
    assert grade._clean_files_read([(".gitmodules", "submodule_list", "0" * 64)])[0]["section"] == "submodule_list"


# ---- the sentence of the cap

def test_the_sentence_of_the_cap_covers_a_folder_that_a_submodule_list_names_or_may_stand_for():
    words = grade.CAP_SENTENCES["not_graded"]
    assert "found and not graded" in words and "each with its reason" in words and "limits the letter to %s" % grade.CAP_NOT_GRADED in words
    assert "submodule" in grade.NOT_GRADED_CAUSES["submodule_empty"][0] and "holds no files" in grade.NOT_GRADED_CAUSES["submodule_empty"][0]      # the reason beside the folder


def test_the_cap_sentence_is_the_one_printed_beside_an_unfetched_submodule(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": CLEAN, ".gitmodules": LIST})
    (root / ".claude" / "skills" / "a").mkdir(parents=True)
    _code, doc, named, text = _text_and_doc(root)
    assert (".claude/skills/a", "submodule_empty") in named and doc["cap_sentence"] == grade.CAP_SENTENCES["not_graded"]
    shown = " ".join(text.split("Not graded:")[1].split())
    assert ".claude/skills/a" in shown and "no folder with files stands at its path" in shown


# ---- a file whose only reason is a cut list of failing lines was read: the exit is the one a file just under the limit gets (round 28)

def _first_line(text):
    return text.splitlines()[0]


@pytest.mark.parametrize("n", [9_999, 10_000, 10_001, 12_000])
def test_an_instruction_file_with_ten_thousand_failing_lines_gives_the_exit_of_one_with_fewer(tmp_path, n):
    code, doc, named, text = _patient_text_and_doc(_folder(tmp_path, {"CLAUDE.md": _prose(n)}))
    assert code == 0 and not named and doc["not_graded"]["count"] == 0 and doc["scanned"]["files_skipped"] == 0
    assert doc["exit"]["incomplete"] is False and "not graded" not in _first_line(text) and TO_THE_END in text and NOT_ALL not in text
    row = next(r for r in doc["checks"] if r["key"] == "fetch_and_run")
    assert row["state"] == "fail" and (row.get("lines_at_least") is True) == (n >= 10_000)
    assert "Not graded:" not in text


def test_a_file_the_checks_cannot_finish_in_the_time_they_are_given_is_what_exits_3():
    """The control of the rows above: with a half second for the file, the grade names it as not finished and exits 3; with the time it
    needs, the same file exits 0. So a 3 there is a matter of time, which is why those rows lift the limit."""
    import tempfile
    from pathlib import Path
    root = _folder(Path(tempfile.mkdtemp()), {"CLAUDE.md": _prose(12_000)})
    short = _patient_text_and_doc(root, seconds=0.5)
    assert short[0] == 3 and ("CLAUDE.md", "checks_timed_out") in short[2]
    assert short[2] <= {("CLAUDE.md", "checks_timed_out"), (".", "list_timed_out")}       # on a busy machine half a second is not enough for the list of commands either
    assert _patient_text_and_doc(root)[0] == 0


@pytest.mark.parametrize("n", [9_999, 10_000, 12_000])
def test_a_settings_file_with_ten_thousand_failing_lines_gives_the_exit_of_one_with_fewer(tmp_path, n):
    code, doc, named, text = _patient_text_and_doc(_folder(tmp_path, {"CLAUDE.md": CLEAN, SETTINGS: _settings(n)}))
    assert code == 0 and not named and doc["not_graded"]["count"] == 0 and doc["exit"]["incomplete"] is False
    assert "not graded" not in _first_line(text) and "Not graded:" not in text


def test_a_cut_list_beside_a_file_that_was_really_left_out_still_exits_with_the_left_out_file(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "MAX_FILE_BYTES", 6000)
    monkeypatch.setattr("sunglasses.grade_checks.MAX_EVIDENCE", 10)
    doc, named, _text = _in_process(_folder(tmp_path, {"CLAUDE.md": _prose(300)}), tmp_path)
    assert ("CLAUDE.md", "read_in_part") in named and doc["not_graded"]["count"] == 1
