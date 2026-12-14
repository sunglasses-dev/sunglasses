"""Four printed statements that were not true in a named case, each red before its repair:
a file read to the end whose failing lines are more than the list holds is said to be read to the end; a count of names left out that
the walk stopped counting is said to be "at least" on the page, in the JSON and on the verify page; the list file of a checkout is recorded under
a name of its own, not as an agent config that the page says is not present; the sentence of the cap says what an empty folder named by a submodule
list is."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade, grade_inputs as gi, report_summary  # noqa: E402
from test_grade_agent_places import _folder, _grade_cli  # noqa: E402
from test_grade_cut_counts_and_lists import CLEAN, SETTINGS, _prose, _settings  # noqa: E402

TO_THE_END = "instruction file(s) and skill(s) to the end"
NOT_ALL = "but not all of them to the end"
LIST = '[submodule "libs/a"]\n\tpath = libs/a\n\turl = https://example.invalid/a.git\n'


def _text_and_doc(root):
    code, doc, named = _grade_cli(root)
    return code, doc, named, grade.render_text(doc)


def _in_process(root, tmp_path):
    """The grade of a folder made here, so a limit set by the test is the limit the reading uses."""
    staged = gi.stage_files(str(root), str(tmp_path / "stage"))
    doc = grade.grade({"files_scanned": 1, "file_results": []}, None, date="2026-12-15", tool_version="9.9.9",
                      staged={"agent_configs": 0, "instructions_skills": staged.counts["instructions_skills"], "mcp_servers": 0},
                      checks=staged.checks, checks_read=staged.checks_read, not_graded=staged.not_graded, files_read=staged.read_files)
    return doc, set(staged.not_graded), grade.render_text(doc)


# ---- a file read whole with more failing lines than the list holds

@pytest.mark.parametrize("n", [11, 60, 400])
def test_an_instruction_file_read_whole_with_more_failing_lines_than_are_listed_is_said_to_be_read_to_the_end(tmp_path, monkeypatch, n):
    monkeypatch.setattr("sunglasses.grade_checks.MAX_EVIDENCE", 10)
    monkeypatch.setattr(gi, "MAX_RECORDED_LINES", 1_000_000)
    root = _folder(tmp_path, {"CLAUDE.md": _prose(n)})
    code = "import sys; sys.path.insert(0, %r); from sunglasses.cli import main; sys.argv = ['sunglasses','grade',%r,'--no-machine','--json','--date','2026-12-15']; raise SystemExit(main())"
    staged = gi.stage_files(str(root), str(tmp_path / "s"))
    assert ("CLAUDE.md", "lines_cut") in staged.not_graded and ("CLAUDE.md", "read_in_part") not in staged.not_graded
    doc = grade.grade({"files_scanned": 1, "file_results": []}, None, date="2026-12-15", tool_version="9.9.9",
                      staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 0}, checks=staged.checks, checks_read=staged.checks_read,
                      not_graded=staged.not_graded, files_read=staged.read_files)
    text = grade.render_text(doc)
    assert doc["read_counts"]["instruction_files_cut"] == 0 and TO_THE_END in text and NOT_ALL not in text
    row = next(r for r in doc["checks"] if r["key"] == "fetch_and_run")
    assert row["lines_at_least"] is True and ("CLAUDE.md", "lines_cut") in {(e["file"], e["reason"]) for e in doc["not_graded"]["files"]}


def test_a_file_cut_at_the_size_limit_is_still_not_said_to_be_read_to_the_end(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "MAX_FILE_BYTES", 2000)
    doc, _named, text = _in_process(_folder(tmp_path, {"CLAUDE.md": CLEAN + "Keep the changes small.\n" * 400}), tmp_path)
    assert doc["read_counts"]["instruction_files_cut"] == 1 and NOT_ALL in text and TO_THE_END not in text


def test_a_file_cut_at_the_size_limit_that_also_has_more_failing_lines_than_are_listed_counts_as_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "MAX_FILE_BYTES", 6000)
    monkeypatch.setattr("sunglasses.grade_checks.MAX_EVIDENCE", 10)
    doc, named, text = _in_process(_folder(tmp_path, {"CLAUDE.md": _prose(300)}), tmp_path)
    assert ("CLAUDE.md", "read_in_part") in named and doc["read_counts"]["instruction_files_cut"] == 1 and NOT_ALL in text


def test_the_reason_for_a_cut_list_of_lines_says_the_file_was_read_to_the_end():
    kind, words = grade.NOT_GRADED_REASONS["lines_cut"]
    assert kind == "file" and words == "read to the end; it has more failing lines than are listed"


def test_a_settings_file_with_more_failing_lines_than_are_listed_says_the_same(tmp_path, monkeypatch):
    from sunglasses import grade_checks_config as cc
    monkeypatch.setattr(cc, "MAX_LINES", 50)
    staged = gi.stage_files(str(_folder(tmp_path / "r", {"CLAUDE.md": CLEAN, SETTINGS: _settings(80)})), str(tmp_path / "s"))
    assert (SETTINGS, "lines_cut") in staged.not_graded and (SETTINGS, "read_in_part") not in staged.not_graded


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
    root = _folder(tmp_path, {"CLAUDE.md": CLEAN, ".gitmodules": LIST, "libs/a/lib.py": "x = 1\n"})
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
    assert "submodule list" in words and "holds no files" in words and "limits the letter to %s" % grade.CAP_NOT_GRADED in words


def test_the_cap_sentence_is_the_one_printed_beside_an_unfetched_submodule(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": CLEAN, ".gitmodules": LIST})
    (root / "libs" / "a").mkdir(parents=True)
    _code, doc, named, _text = _text_and_doc(root)
    assert ("libs/a", "submodule_empty") in named and doc["cap_sentence"] == grade.CAP_SENTENCES["not_graded"]
