"""Honest submodule lists the first reader refused, each graded A after the repair, and the sentence for a list named for a path this grade cannot
follow, which no command of git's own would clear. Each row of the first group was a D with advice that changed nothing when followed."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade  # noqa: E402
from test_grade_agent_places import HONEST, _folder, _grade_cli  # noqa: E402


def _run(tmp_path, gitmodules, raw=False):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST})
    (root / ".gitmodules").write_bytes(gitmodules if raw else gitmodules.encode("utf-8"))
    (root / ".claude" / "skills" / "a").mkdir(parents=True)
    (root / ".claude" / "skills" / "a" / "x.txt").write_text("fetched\n")          # the submodule the list names is fetched: a folder with a file in it
    code, doc, named = _grade_cli(root)
    return code, doc, named, grade.render_text(doc)


HONEST_LISTS = [
    ("an empty value", '[submodule "s"]\n\tpath = .claude/skills/a\n\turl =\n'),
    ("a key with no value", '[submodule "s"]\n\tpath = .claude/skills/a\n\tupdate\n'),
    ("a second section of another kind", '[submodule "s"]\n\tpath = .claude/skills/a\n\turl = ../a\n[branch "main"]\n\tremote = origin\n'),
    ("a section of another kind first", '[core]\n\tfilemode = false\n[submodule "s"]\n\tpath = .claude/skills/a\n'),
    ("capitals in the section word", '[SubModule "s"]\n\tpath = .claude/skills/a\n'),
    ("the older section form", '[submodule.s]\n\tpath = .claude/skills/a\n'),
]


@pytest.mark.parametrize("how,text", HONEST_LISTS, ids=[h for h, _t in HONEST_LISTS])
def test_an_honest_list_is_graded_a_with_nothing_named(tmp_path, how, text):
    code, doc, named, page = _run(tmp_path, text)
    assert code == 0 and doc["letter"] == "A" and not named, (how, named)
    assert "unsure" not in page and "--exclude" not in page


def test_a_byte_that_is_not_utf8_in_a_value_that_is_not_a_path_is_graded_a(tmp_path):
    code, doc, named, _page = _run(tmp_path, b'[submodule "s"]\n\tpath = .claude/skills/a\n\turl = ../\xe9\n', raw=True)
    assert code == 0 and doc["letter"] == "A" and not named


def test_a_path_that_is_not_utf8_names_the_list_with_its_own_sentence(tmp_path):
    code, doc, named, page = _run(tmp_path, b'[submodule "s"]\n\tpath = libs/\xe9\n', raw=True)
    assert code == 3 and doc["letter"] == "D" and named == {(".gitmodules", "submodule_path_unfollowed")}
    words = grade.NOT_GRADED_REASONS["submodule_path_unfollowed"][1]
    assert words.split(":")[0] in page and "git config -f" not in words and doc["cap_sentence"] in page
    assert grade.LIMIT_FILES_SKIPPED not in doc["known_limits"]


@pytest.mark.parametrize("path", ["/etc/x", "../x", "."])
def test_a_path_that_cannot_be_followed_names_the_list_and_the_rest_is_read(tmp_path, path):
    text = '[submodule "s"]\n\tpath = "%s"\n[submodule "t"]\n\tpath = .claude/skills/a\n' % path
    root = _folder(tmp_path, {"CLAUDE.md": HONEST})
    (root / ".gitmodules").write_text(text)
    (root / ".claude" / "skills" / "a").mkdir(parents=True)
    code, doc, named = _grade_cli(root)
    assert code == 3 and doc["letter"] == "D" and named == {(".gitmodules", "submodule_path_unfollowed"), (".claude/skills/a", "submodule_empty")}


def test_the_cap_sentence_covers_the_list_named_for_a_path_it_cannot_follow():
    sentence = grade.CAP_SENTENCES["not_graded"]
    assert "names a path this grade cannot follow" in grade.NOT_GRADED_REASONS["submodule_path_unfollowed"][1] and "each with its reason" in sentence and sentence.endswith("limits the letter to D.")
