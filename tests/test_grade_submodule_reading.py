"""A submodule that was not fetched leaves an empty folder, and that is what the grade looks for. The list file is NOT parsed: no path is read
out of it, so no spelling of a path can hide a folder and none can accuse a populated one. When the folder holds a submodule list, an empty
folder (nothing in it, or only the file a submodule checkout keeps to point at its git folder) is named when its own name, in one case with every
blank taken out, appears anywhere in the list's text folded the same way. A list with a quote, a backslash or a byte outside plain printable
ASCII, tab and line ends is the one case where every empty folder is named. Each row was red before the rule it covers."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade, grade_inputs as gi  # noqa: E402
from test_grade_agent_places import HONEST, _folder, _grade_cli  # noqa: E402

PLAIN = '[submodule "libs/a"]\n\tpath = libs/a\n\turl = https://example.invalid/a.git\n'
GITLINK = "gitdir: ../../.git/modules/libs/a\n"


def _staged(tmp_path, files, empty=(), text=None, raw=None):
    root = _folder(tmp_path, dict(files, **({} if text is None else {".gitmodules": text})))
    if raw is not None:
        (root / ".gitmodules").write_bytes(raw)
    for rel in empty:
        (root / rel).mkdir(parents=True, exist_ok=True)
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    return root, [n for n in staged.not_graded if n[1] == "submodule_empty"], staged


# ---- the plain case: an unfetched submodule is named, a fetched one is not

def test_an_unfetched_submodule_folder_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a"], text=PLAIN)
    assert named == [("libs/a", "submodule_empty")]


def test_a_folder_that_holds_only_the_git_pointer_of_a_submodule_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {"libs/a/.git": GITLINK}, text=PLAIN)
    assert named == [("libs/a", "submodule_empty")]


def test_a_fetched_submodule_is_not_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {"libs/a/README": "x\n", "libs/a/.git": GITLINK}, text=PLAIN)
    assert named == []


def test_an_honest_empty_folder_beside_a_fetched_submodule_is_not_named_and_the_grade_is_A(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN, "libs/a/lib.py": "x = 1\n", "libs/a/.git": GITLINK})
    for honest in ("logs", "tmp", "build", ".claude/agents", "docs/drafts"):
        (root / honest).mkdir(parents=True)
    code, doc, named = _grade_cli(root)
    assert code == 0 and doc["letter"] == "A" and not [n for n in named if n[1] == "submodule_empty"]


def test_an_unfetched_submodule_costs_the_letter_and_ends_3(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": PLAIN})
    (root / "libs" / "a").mkdir(parents=True)
    code, doc, named = _grade_cli(root)
    assert ("libs/a", "submodule_empty") in named and code == 3 and doc["exit"]["incomplete"] is True
    assert doc["letter"] == "D" and doc["capped_by"] == "not_graded"


def test_with_no_submodule_list_no_empty_folder_is_ever_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"])
    assert named == []


# ---- the name is compared with every blank taken out and in one case: the places git and the bytes of the file differ

@pytest.mark.parametrize("how,text,folder", [
    ("a tab inside the path", '[submodule "s"]\n\tpath = my\tlib\n', "my lib"),
    ("a doubled slash", '[submodule "s"]\n\tpath = libs//a\n', "libs/a"),
    ("the name in another case", '[submodule "s"]\n\tpath = Libs/A\n', "libs/a"),
    ("a trailing slash", '[submodule "s"]\n\tpath = libs/a/\n', "libs/a"),
    ("spaces round the equals sign", '[submodule "s"]\n  path   =   libs/a\n', "libs/a"),
    ("windows line ends", PLAIN.replace("\n", "\r\n"), "libs/a"),
    ("a key in capitals", PLAIN.replace("path", "PATH"), "libs/a"),
])
def test_the_name_is_found_whatever_the_blanks_and_case(tmp_path, how, text, folder):
    _root, named, _st = _staged(tmp_path, {}, empty=[folder], text=text)
    assert [n[0] for n in named] == [folder], how


@pytest.mark.parametrize("how,text", [
    ("a comment", '# libs/a is not used any more\n[submodule "s"]\n\tpath = other\n'),
    ("a url", '[submodule "s"]\n\tpath = other\n\turl = https://example.invalid/libs/a.git\n'),
])
def test_a_name_only_in_a_comment_or_a_url_is_still_named_it_is_the_price_of_reading_no_grammar(tmp_path, how, text):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a"], text=text)
    assert [n[0] for n in named] == ["libs/a"], how


def test_an_empty_folder_whose_name_is_not_in_the_list_is_not_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], text=PLAIN)
    assert [n[0] for n in named] == ["libs/a"]


# ---- the one case where every empty folder is named: a list a plain search may not find a path in

@pytest.mark.parametrize("how,text", [
    ("a quoted value", '[submodule "s"]\n\tpath = "libs/a"\n'),
    ("a quoted value that ends in a space", '[submodule "s"]\n\tpath = "dir "\n'),
    ("an escape", '[submodule "s"]\n\tpath = libs\\057a\n'),
    ("a comment that ends in a backslash", '# note \\\n[submodule "s"]\n\tpath = libs/a\n'),
    ("a continued line", '[submodule "s"]\n\tpath = li\\\nbs/a\n'),
])
def test_a_quote_or_a_backslash_names_every_empty_folder(tmp_path, how, text):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], text=text)
    assert sorted(n[0] for n in named) == ["libs/a", "logs"], how


@pytest.mark.parametrize("how,raw", [
    ("a byte order mark", b"\xef\xbb\xbf" + PLAIN.encode()),
    ("a non-ASCII letter", PLAIN.replace("libs/a", "libs/é").encode()),
    ("a no-break space", PLAIN.replace("= libs", "=  libs").encode()),
    ("a NUL byte", PLAIN.encode() + b"\x00"),
    ("a file in UTF-16", b"\xff\xfe" + PLAIN.encode("utf-16-le")),
    ("a form feed", PLAIN.encode().replace(b"\n", b"\x0c\n", 1)),
])
def test_a_byte_outside_plain_text_names_every_empty_folder(tmp_path, how, raw):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], raw=raw)
    assert sorted(n[0] for n in named) == ["libs/a", "logs"], how


@pytest.mark.parametrize("how,text", [
    ("a backslash in a section name", '[submodule "a\\b"]\n\tpath = libs/a\n'),
    ("a second quote in a section name", '[submodule "a"b"]\n\tpath = libs/a\n'),
    ("a quote on a key line", '[submodule "s"]\n\turl = "https://example.invalid/a.git"\n\tpath = libs/a\n'),
])
def test_a_quote_or_backslash_that_is_not_the_section_line_git_writes_names_every_empty_folder(tmp_path, how, text):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], text=text)
    assert sorted(n[0] for n in named) == ["libs/a", "logs"], how


def test_the_section_line_git_writes_does_not_by_itself_name_every_empty_folder(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], text=PLAIN)
    assert [n[0] for n in named] == ["libs/a"]


def test_the_reviewers_case_a_populated_folder_whose_name_ends_in_a_space_grades_as_its_plain_twin(tmp_path):
    quoted = _folder(tmp_path / "q", {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = "dir "\n\turl = ../s\n', "dir /lib.py": "x = 1\n"})
    plain = _folder(tmp_path / "p", {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = dir\n\turl = ../s\n', "dir/lib.py": "x = 1\n"})
    code_q, doc_q, named_q = _grade_cli(quoted)
    code_p, doc_p, _named_p = _grade_cli(plain)
    assert (code_q, doc_q["letter"]) == (code_p, doc_p["letter"]) == (0, "A")
    assert not [n for n in named_q if n[1] == "submodule_empty"]


def test_the_reviewers_case_with_the_folder_empty_is_still_named_and_costs_the_letter(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = "dir "\n\turl = ../s\n'})
    (root / "dir ").mkdir()
    code, doc, named = _grade_cli(root)
    assert ("dir ", "submodule_empty") in named and code == 3 and doc["letter"] == "D"


# ---- where the walk does not go, and the list itself

def test_an_empty_folder_under_a_left_out_name_is_not_met_and_not_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, empty=["node_modules/a", "vendor/libs/a"], text=PLAIN)
    assert [n[0] for n in named if n[0].startswith("node_modules")] == []


def test_the_graded_folder_itself_is_never_named(tmp_path):
    root = tmp_path / "bare"
    root.mkdir()
    (root / ".gitmodules").write_text(PLAIN)
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert [n for n in staged.not_graded if n[1] == "submodule_empty"] == []


def test_the_list_is_named_among_the_files_read_with_the_hash_of_its_bytes(tmp_path):
    import hashlib
    _root, _named, staged = _staged(tmp_path, {}, text=PLAIN)
    assert (".gitmodules", "agent_configs", hashlib.sha256(PLAIN.encode()).hexdigest()) in staged.read_files


def test_a_list_longer_than_the_grade_reads_is_said_to_be_read_in_part_and_names_every_empty_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "_MAX_GITMODULES", 200)
    _root, named, staged = _staged(tmp_path, {}, empty=["libs/a", "logs"], text=PLAIN + "# pad\n" * 100)
    assert (".gitmodules", "read_in_part") in staged.not_graded and sorted(n[0] for n in named) == ["libs/a", "logs"]


def test_more_empty_folders_than_the_walk_remembers_say_so_and_name_every_one_it_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "MAX_EMPTY_FOLDERS", 3)
    _root, named, staged = _staged(tmp_path, {}, empty=["e%d" % i for i in range(6)], text=PLAIN)
    assert (".gitmodules", "read_in_part") in staged.not_graded and len(named) == 3


def test_a_list_that_cannot_be_opened_as_a_plain_file_is_named(tmp_path):
    root = _folder(tmp_path, {})
    (root / ".gitmodules").mkdir()
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert (".gitmodules", "unreadable") in staged.not_graded
    link_root = _folder(tmp_path / "l", {})
    (tmp_path / "elsewhere").write_text(PLAIN)
    os.symlink(str(tmp_path / "elsewhere"), str(link_root / ".gitmodules"))
    staged = gi.stage_files(str(link_root), str(tmp_path / "stage2"), observe_only=True)
    assert (".gitmodules", "unreadable") in staged.not_graded


def test_the_old_reader_and_its_reason_are_gone():
    assert not any(hasattr(gi, name) for name in ("_submodule_paths", "_folder_state", "_MAX_SUBMODULE_PATHS", "_name_missing_submodules"))
    assert "submodule_list_unsure" not in grade.NOT_GRADED_REASONS


def test_the_sentence_for_the_reason_says_what_the_grade_saw():
    kind, words = grade.NOT_GRADED_REASONS["submodule_empty"]
    assert kind == "folder" and words == ("an empty folder whose name appears in the submodule list file; "
                                          "a submodule that was not fetched leaves exactly this")
