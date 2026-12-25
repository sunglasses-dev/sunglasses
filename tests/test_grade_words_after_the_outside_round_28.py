"""Printed sentences that were not true in a named case after the list reader changed, each red before its repair:
the cap sentence beside a list that is only named and no folder, an old word for a list that was read and recorded, the limits sentence about
skipped files for a list that was read whole, the words for a list with more paths than the reader takes, the words for a path where a plain file
stands, a path of ninety thousand characters printed whole, and a limits sentence for the two stated limits of the submodule rule."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade, grade_inputs as gi  # noqa: E402
from test_grade_agent_places import HONEST, _folder, _grade_cli  # noqa: E402

REFUSED = '[submodule "s"]\n\tpath = libs\\141\n'                  # a section git reads and this reader does not take: the list is named, no path is read from it
PLAIN = '[submodule ".claude/skills/a"]\n\tpath = .claude/skills/a\n\turl = https://example.invalid/a.git\n'
SKIPPED_SENTENCE = grade.LIMIT_FILES_SKIPPED
OLD_WORDS = "named and " + "not " + "re" + "ad"              # the words this round took out of the reason


def _doc_text(root):
    code, doc, named = _grade_cli(root)
    return code, doc, named, grade.render_text(doc)


# ---- C28-2: the cap sentence is true when the only thing listed is a list the grade is unsure of

def test_the_cap_sentence_names_a_list_the_grade_is_unsure_of():
    sentence = grade.CAP_SENTENCES["not_graded"]
    assert "found and not graded, or not graded in full (listed below under Not graded, each with its reason)" in sentence and sentence.endswith("limits the letter to D.")


def test_a_refused_list_alone_gives_d_exit_three_and_that_cap_sentence(tmp_path):
    code, doc, named, text = _doc_text(_folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": REFUSED}))
    assert code == 3 and doc["letter"] == "D" and named == {(".gitmodules", "submodule_list_unsure")}
    assert doc["cap_sentence"] == grade.CAP_SENTENCES["not_graded"] and doc["cap_sentence"] in text


# ---- C28-3: a list that was read and recorded is not called unread

def test_the_reason_for_a_list_the_grade_is_unsure_of_does_not_call_it_unread():
    words = grade.NOT_GRADED_REASONS["submodule_list_unsure"][1]
    assert "not relied on" in words and OLD_WORDS not in words


def test_a_refused_list_is_recorded_under_files_read_and_the_page_does_not_call_it_unread(tmp_path):
    _code, doc, _named, text = _doc_text(_folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": REFUSED}))
    assert any(f["file"] == ".gitmodules" and f["section"] == "submodule_list" for f in doc["files_read"]["files"])
    assert OLD_WORDS not in text and "named and not relied on" in text


# ---- C28-4: no limits sentence about skipped files for a list that was read whole

def test_a_refused_list_alone_adds_no_sentence_about_skipped_files(tmp_path):
    _code, doc, _named, _text = _doc_text(_folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": REFUSED}))
    assert SKIPPED_SENTENCE not in doc["known_limits"] and doc["scanned"]["files_skipped"] == 0


def test_a_list_that_could_not_be_opened_still_adds_it(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST})
    os.symlink(str(tmp_path / "elsewhere"), str(root / ".gitmodules"))
    _code, doc, _named, _text = _doc_text(root)
    assert SKIPPED_SENTENCE in doc["known_limits"] and doc["scanned"]["files_skipped"] == 1


# ---- C28-5: the words for a list with more paths than the reader takes

def test_the_words_for_a_cut_list_say_it_names_more_paths_than_the_reader_takes():
    assert "or it names more paths than the reader takes" in grade.NOT_GRADED_REASONS["read_in_part"][1]


def test_a_list_with_more_paths_than_the_reader_takes_is_named_as_read_in_part(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "_MAX_SUBMODULE_PATHS", 3)
    text = "".join('[submodule "s%d"]\n\tpath = p%d\n' % (i, i) for i in range(6))
    staged = gi.stage_files(str(_folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": text})), str(tmp_path / "stage"))
    doc = grade.grade({"files_scanned": 1, "file_results": []}, None, date="2026-12-15", tool_version="9.9.9",
                      staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 0}, checks=staged.checks, checks_read=staged.checks_read,
                      not_graded=staged.not_graded, files_read=staged.read_files, files_skipped=staged.skipped)
    assert (".gitmodules", "read_in_part") in staged.not_graded and "it names more paths than the reader takes" in grade.render_text(doc)


# ---- C28-6: a plain file at the path is named in words that are true of a plain file

def test_the_words_for_a_submodule_path_say_no_folder_with_files_stands_there():
    assert grade.NOT_GRADED_REASONS["submodule_empty"] == ("folder", "a submodule named in .gitmodules: no folder with files stands at its path")


def test_a_plain_file_at_the_path_is_named_and_not_called_a_folder_that_holds_no_files(tmp_path):
    _code, doc, named, text = _doc_text(_folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": PLAIN, ".claude/skills/a": "not a folder\n"}))
    assert (".claude/skills/a", "submodule_empty") in named and "no folder with files stands at its path" in text and "holds no files here" not in text


# ---- C28-7: a very long path in the list is printed cut, as other long names are

def test_a_path_of_ninety_thousand_characters_is_printed_cut_on_the_page_and_in_the_json(tmp_path):
    long_path = "a" * 90_001
    code, doc, _named, text = _doc_text(_folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = %s\n' % long_path}))
    assert code == 0 and all(len(line) < 1000 for line in text.splitlines())          # a path of a plain folder is listed apart, and cut the same
    names = [e["file"] for e in doc["unopened"]["files"]]
    assert len(names) == 1 and len(names[0]) <= grade.MAX_SHOWN_PATH and names[0].endswith("…")


# ---- the limits sentence for the two stated limits of the rule

def test_the_limits_sentence_names_a_folder_with_only_stray_files_and_a_list_read_from_elsewhere():
    sentence = grade.LIMIT_SUBMODULES
    assert sentence in grade.KNOWN_LIMITS and "stray files" in sentence and "another place" in sentence and sentence.endswith(".")
    assert len(sentence) <= 1000 and "\n" not in sentence


def test_a_folder_with_only_a_stray_file_grades_a_as_the_sentence_says(tmp_path):
    code, doc, named, _text = _doc_text(_folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": PLAIN, ".claude/skills/a/stray.txt": "x\n"}))
    assert (code, doc["letter"], named) == (0, "A", set()) and grade.LIMIT_SUBMODULES in doc["known_limits"]


def test_the_same_folder_with_nothing_in_it_is_named(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": PLAIN})
    (root / ".claude" / "skills" / "a").mkdir(parents=True)
    code, doc, named, _text = _doc_text(root)
    assert code == 3 and named == {(".claude/skills/a", "submodule_empty")}
