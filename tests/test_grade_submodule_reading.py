"""A .gitmodules file is read the way git reads a config file, and a submodule folder that was never fetched costs the same as any
other agent file that was not graded. Each row was red before the change that covers it."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade_inputs as gi  # noqa: E402
from test_grade_agent_places import HONEST, _folder, _grade_cli  # noqa: E402

SPELLINGS = {
    "plain": '[submodule "s"]\n\tpath = sub\n',
    "key in capitals": '[submodule "s"]\n\tPATH=sub\n',
    "key with a capital": '[submodule "s"]\n\tPath = sub\n\turl = https://example.invalid/s.git\n',
    "key on the section line": '[submodule "s"] path = sub\n',
    "section in mixed case": '[SubModule "s"]\n  pAtH   =   sub   # kept apart\n',
    "section with a dot": "[submodule.s]\n path = sub\n",
    "quoted value": '[submodule "s"]\n path = "sub"\n',
    "continued line": '[submodule "s"]\n path = su\\\nb\n',
    "windows line ends": '[submodule "s"]\r\n\tpath = sub\r\n',
    "comment before it": '# path = other\n; path = another\n[submodule "s"]\n path = sub ; note\n',
    "bracket inside the name": '[submodule "a]b"]\n path = sub\n',
}


def _named(tmp_path, text):
    root = _folder(tmp_path, {".gitmodules": text})
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    return root, staged.not_graded


@pytest.mark.parametrize("how", sorted(SPELLINGS))
def test_an_unfetched_submodule_is_named_whatever_the_spelling(tmp_path, how):
    _root, named = _named(tmp_path, SPELLINGS[how])
    assert ("sub", "submodule_empty") in named, how


def test_a_key_of_another_section_is_not_a_submodule(tmp_path):
    _root, named = _named(tmp_path, '[core]\n\tpath = sub\n[submodule "s"]\n\turl = https://example.invalid/s.git\n')
    assert not [n for n in named if n[1] == "submodule_empty"]


def test_an_entry_past_64_kib_of_comments_is_still_named(tmp_path):
    _root, named = _named(tmp_path, "# pad\n" * 14000 + '[submodule "s"]\n\tpath = sub\n')
    assert ("sub", "submodule_empty") in named and not [n for n in named if n[0] == ".gitmodules"]


def test_the_201st_path_is_named(tmp_path):
    body = "".join('[submodule "s%d"]\n\tpath = held%d\n' % (i, i) for i in range(200)) + '[submodule "x"]\n\tpath = sub\n'
    root = _folder(tmp_path, {".gitmodules": body})
    for i in range(200):
        (root / ("held%d" % i)).mkdir()
        (root / ("held%d" % i) / "README").write_text("x")
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert ("sub", "submodule_empty") in staged.not_graded


def test_a_list_longer_than_the_grade_reads_is_said_to_be_read_in_part(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "_MAX_SUBMODULE_PATHS", 3)
    body = "".join('[submodule "s%d"]\n\tpath = p%d\n' % (i, i) for i in range(5))
    _root, named = _named(tmp_path, body)
    assert (".gitmodules", "read_in_part") in named and ("p2", "submodule_empty") in named and ("p3", "submodule_empty") not in named


def test_a_file_longer_than_the_grade_reads_is_said_to_be_read_in_part(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "_MAX_GITMODULES", 200)
    _root, named = _named(tmp_path, '[submodule "s"]\n\tpath = sub\n' + "# pad\n" * 100)
    assert (".gitmodules", "read_in_part") in named and ("sub", "submodule_empty") in named


def test_a_gitmodules_in_utf16_is_named_and_not_taken_for_an_empty_list(tmp_path):
    root = _folder(tmp_path, {})
    (root / ".gitmodules").write_bytes(b"\xff\xfe" + '[submodule "s"]\n\tpath = sub\n'.encode("utf-16-le"))
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert (".gitmodules", "not_text") in staged.not_graded


def test_a_gitmodules_that_cannot_be_opened_as_a_plain_file_is_named(tmp_path):
    root = _folder(tmp_path, {})
    (root / ".gitmodules").mkdir()
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert (".gitmodules", "unreadable") in staged.not_graded
    link_root = _folder(tmp_path / "l", {})
    (tmp_path / "elsewhere").write_text('[submodule "s"]\n\tpath = sub\n')
    os.symlink(str(tmp_path / "elsewhere"), str(link_root / ".gitmodules"))
    staged = gi.stage_files(str(link_root), str(tmp_path / "stage2"), observe_only=True)
    assert (".gitmodules", "unreadable") in staged.not_graded


def test_no_gitmodules_and_a_fetched_submodule_name_nothing(tmp_path):
    root = _folder(tmp_path, {".gitmodules": SPELLINGS["plain"], "sub/README": "x"})
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert not [n for n in staged.not_graded if n[1] in ("submodule_empty", "unreadable", "not_text", "read_in_part")]
    bare = _folder(tmp_path / "b", {})
    assert not gi.stage_files(str(bare), str(tmp_path / "stage2"), observe_only=True).not_graded


def test_an_unfetched_submodule_costs_the_letter_and_ends_3_like_any_other_agent_file_not_graded(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": SPELLINGS["plain"]})
    code, doc, named = _grade_cli(root)
    assert ("sub", "submodule_empty") in named and code == 3 and doc["exit"]["incomplete"] is True
    assert doc["letter"] == "D" and doc["capped_by"] == "not_graded"
