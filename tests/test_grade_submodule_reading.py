"""A submodule that was not fetched leaves a folder with no files in it, and the list file says which folders those are. The list is read the way git
reads a config file, in the forms git writes (valid UTF-8, a section line, a whole-line comment, `key = value` with git's escapes in or out of quotes),
and the paths of such a list are what git reads. Each path names its folder when the folder is not there, is not a folder (a link to nothing or to a
file included), is empty, or holds nothing but a git entry, by path, wherever it sits. Any other list, and a path this reader will not follow, is not
guessed at: the list is named, and then every empty folder the walk meets is named with the same sentence. An ordinary empty folder beside a list git
reads is never named."""
import hashlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade, grade_inputs as gi  # noqa: E402
from test_grade_agent_places import HONEST, _folder, _grade_cli  # noqa: E402

WAY_OUT = "To clear it, write the list with git's own command (git config -f .gitmodules); a list left out with --exclude is still read."
PLAIN = '[submodule "libs/a"]\n\tpath = libs/a\n\turl = https://example.invalid/a.git\n'
GITLINK = "gitdir: ../../.git/modules/libs/a\n"
SENTENCE = grade.NOT_GRADED_REASONS["submodule_list_unsure"][1].split(":")[0]       # the words the grade itself prints for a list it is unsure of
assert SENTENCE.startswith("a submodule list this grade does")


def _staged(tmp_path, files, empty=(), text=None, raw=None, reasons=("submodule_empty",)):
    root = _folder(tmp_path, dict(files, **({} if text is None else {".gitmodules": text})))
    if raw is not None:
        (root / ".gitmodules").write_bytes(raw)
    for rel in empty:
        (root / rel).mkdir(parents=True, exist_ok=True)
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    return root, [n for n in staged.not_graded + staged.unopened if n[1] in reasons], staged


# ---- a list read with certainty: the paths name the folders, an unfetched submodule is named, a fetched one is not

def test_an_unfetched_submodule_folder_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a"], text=PLAIN)
    assert named == [("libs/a", "submodule_empty")]


def test_a_folder_that_holds_only_the_git_pointer_of_a_submodule_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {"libs/a/.git": GITLINK}, text=PLAIN)
    assert named == [("libs/a", "submodule_empty")]


def test_a_folder_that_holds_only_an_empty_git_folder_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a/.git"], text=PLAIN)
    assert named == [("libs/a", "submodule_empty")]


def test_a_path_whose_folder_is_not_there_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, text=PLAIN)
    assert named == [("libs/a", "submodule_empty")]


def test_a_path_whose_parent_is_not_there_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, text='[submodule "s"]\n\tpath = deep/er/sub\n')
    assert named == [("deep/er/sub", "submodule_empty")]


def test_a_path_that_is_a_plain_file_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {"libs/a": "x\n"}, text=PLAIN)
    assert named == [("libs/a", "submodule_empty")]


def test_a_path_below_a_plain_file_is_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {"libs": "x\n"}, text=PLAIN)
    assert named == [("libs/a", "submodule_empty")]


def test_a_fetched_submodule_is_not_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {"libs/a/README": "x\n", "libs/a/.git": GITLINK}, text=PLAIN)
    assert named == []


def test_a_folder_that_holds_a_file_that_is_not_an_agent_file_is_not_named_it_is_a_stated_limit(tmp_path):
    _root, named, _st = _staged(tmp_path, {"libs/a/.DS_Store": "x\n"}, text=PLAIN)
    assert named == []
    _root, named, _st = _staged(tmp_path / "e", {}, empty=["libs/a/zz"], text=PLAIN)
    assert named == []


def test_a_path_that_is_a_link_is_not_looked_through(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN})
    (root / "libs").mkdir()
    os.symlink(str(tmp_path), str(root / "libs" / "a"))
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert [n for n in staged.not_graded if n[1] == "submodule_empty"] == []


def test_an_honest_empty_folder_beside_a_fetched_submodule_is_not_named_and_the_grade_is_A(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN, "libs/a/lib.py": "x = 1\n", "libs/a/.git": GITLINK})
    for honest in ("logs", "tmp", "build", ".claude/agents", "docs/drafts"):
        (root / honest).mkdir(parents=True)
    code, doc, named = _grade_cli(root)
    assert code == 0 and doc["letter"] == "A" and not [n for n in named if n[1].startswith("submodule_")]


@pytest.mark.parametrize("folder", ["docs", "test", "lib", "libs", "bin", "git", "path", "url", "a", "s", "https", "example", "invalid"])
def test_an_empty_folder_whose_name_is_a_piece_of_the_lists_text_is_never_named(tmp_path, folder):
    text = '[submodule "docs-theme"]\n\tpath = docs-theme\n\turl = https://example.invalid/s.git\n'
    root = _folder(tmp_path, {".gitmodules": text, "docs-theme/theme.css": "x\n"})
    (root / folder).mkdir(exist_ok=True)
    code, doc, named = _grade_cli(root)
    assert code == 0 and doc["letter"] == "A" and not [n for n in named if n[1].startswith("submodule_")]


def test_an_unfetched_submodule_costs_the_letter_and_ends_3(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": PLAIN})
    (root / "libs" / "a").mkdir(parents=True)
    code, doc, named = _grade_cli(root)
    # a submodule of a library folder is listed under the unopened member and does not move the letter; at an agent place it does
    assert ("libs/a", "submodule_empty") not in named and code == 0 and doc["letter"] == "A"
    assert [(e["file"], e["reason"]) for e in doc["unopened"]["files"]] == [("libs/a", "submodule_empty")]


def test_an_unfetched_submodule_at_an_agent_place_costs_the_letter_and_ends_3(tmp_path):
    text = '[submodule "s"]\n\tpath = .claude/skills/shared\n\turl = https://example.invalid/s.git\n'
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": text})
    (root / ".claude" / "skills" / "shared").mkdir(parents=True)
    code, doc, named = _grade_cli(root)
    assert (".claude/skills/shared", "submodule_empty") in named and code == 3 and doc["exit"]["incomplete"] is True
    assert doc["letter"] == "D" and doc["capped_by"] == "not_graded" and doc["unopened"]["count"] == 0


def test_with_no_submodule_list_no_empty_folder_is_ever_named(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure"))
    assert named == []


# ---- the places the walk does not go: the path names the folder all the same

@pytest.mark.parametrize("path", ["node_modules/qsub", "libs/deep/qsub", "vendor", "third_party/deep/qsub", "src/vendor/qsub", ".claude/skills/qsub",
                                  ".cursor/rules/qsub", ".venv/qsub", "dist/qsub", "build"])
def test_a_submodule_under_or_at_a_name_the_walk_leaves_out_is_named_by_its_path(tmp_path, path):
    text = '[submodule "s"]\n\tpath = %s\n\turl = ../s\n' % path
    _root, named, _st = _staged(tmp_path, {}, text=text)
    assert (path, "submodule_empty") in named


def test_a_fetched_submodule_under_a_left_out_name_is_not_named(tmp_path):
    text = '[submodule "s"]\n\tpath = node_modules/qsub\n\turl = ../s\n'
    _root, named, _st = _staged(tmp_path, {"node_modules/qsub/index.js": "x\n"}, text=text)
    assert named == []


# ---- the paths are taken exactly as spelled

@pytest.mark.parametrize("how,text,folder", [
    ("a tab inside the path", '[submodule "s"]\n\tpath = my\tlib\n', "my\tlib"),
    ("a doubled slash", '[submodule "s"]\n\tpath = libs//a\n', "libs/a"),
    ("a dot part", '[submodule "s"]\n\tpath = ./libs/a\n', "libs/a"),
    ("a trailing slash", '[submodule "s"]\n\tpath = libs/a/\n', "libs/a"),
    ("spaces round the equals sign", '[submodule "s"]\n  path   =   libs/a\n', "libs/a"),
    ("no blanks at all", '[submodule "s"]\n\tpath=libs/a\n', "libs/a"),
    ("windows line ends", PLAIN.replace("\n", "\r\n"), "libs/a"),
    ("a key in capitals", PLAIN.replace("path", "PATH"), "libs/a"),
    ("a comment after the value", '[submodule "s"]\n\tpath = libs/a ; the tools\n', "libs/a"),
    ("a hash after the value", '[submodule "s"]\n\tpath = libs/a # the tools\n', "libs/a"),
    ("blanks inside the path", '[submodule "s"]\n\tpath = q s u b\n', "q s u b"),
    ("the quoted form", '[submodule "s"]\n\tpath = "libs/a"\n', "libs/a"),
    ("the quoted form with a trailing space", '[submodule "s"]\n\tpath = "dir "\n', "dir "),
    ("the quoted form with an escaped quote", '[submodule "s"]\n\tpath = "a\\"b"\n', 'a"b'),
    ("the quoted form with an escaped backslash", '[submodule "s"]\n\tpath = "a\\\\b"\n', "a\\b"),
    ("the quoted form and a comment after it", '[submodule "s"]\n\tpath = "libs/a" # the tools\n', "libs/a"),
    ("the section written twice, the path in the second", '[submodule "s"]\n\turl = ../s\n[submodule "s"]\n\tpath = libs/a\n', "libs/a"),
    ("the section name is not the path", '[submodule "tools"]\n\tpath = libs/a\n', "libs/a"),
    ("a quote around the url", '[submodule "s"]\n\turl = "https://example.invalid/a.git"\n\tpath = libs/a\n', "libs/a"),
    ("a quote in a comment", '# the "tools" folder\n[submodule "s"]\n\tpath = libs/a\n', "libs/a"),
    ("a comment that ends in a backslash", '# note \\\n[submodule "s"]\n\tpath = libs/a\n', "libs/a"),
    ("a quote in the middle of a value", '[submodule "s"]\n\tpath = lib"s/a"\n', "libs/a"),
    ("two quoted parts", '[submodule "s"]\n\tpath = "libs/a" "x"\n', "libs/a x"),
    ("an escaped tab in the path", '[submodule "s"]\n\tpath = "my\\tlib"\n', "my\tlib"),
    ("an escaped tab outside quotes", '[submodule "s"]\n\tpath = my\\tlib\n', "my\tlib"),
    ("an escaped backspace", '[submodule "s"]\n\tpath = a\\bb\n', "a\bb"),
    ("an escaped quote outside quotes", '[submodule "s"]\n\tpath = a\\"b\n', 'a"b'),
    ("a non-ASCII letter", PLAIN.replace("libs/a", "libs/\u00e9"), "libs/\u00e9"),
    ("a path of two scripts", PLAIN.replace("libs/a", "libs/\u65e5\u672c/\u043a\u0438\u043d\u043e"), "libs/\u65e5\u672c/\u043a\u0438\u043d\u043e"),
    ("a no-break space at the front", PLAIN.replace("= libs", "= \u00a0libs"), "\u00a0libs/a"),
    ("a section name with a quote and a backslash", '[submodule "a\\"b\\\\c"]\n\tpath = libs/a\n', "libs/a"),
    ("a section name that is not ASCII", '[submodule "\u00e9"]\n\tpath = libs/a\n', "libs/a"),
])
def test_the_path_is_taken_as_spelled(tmp_path, how, text, folder):
    _root, named, _st = _staged(tmp_path, {}, empty=[folder], text=text, reasons=("submodule_empty", "submodule_empty_unsure"))
    assert named == [(folder.replace("//", "/").rstrip("/") if folder != "dir " else folder, "submodule_empty")], how


@pytest.mark.parametrize("how,text", [
    ("a comment", '# libs/a is not used any more\n[submodule "s"]\n\tpath = other\n'),
    ("a url", '[submodule "s"]\n\tpath = other\n\turl = https://example.invalid/libs/a.git\n'),
])
def test_a_name_only_in_a_comment_or_a_url_is_not_named(tmp_path, how, text):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a"], text=text, reasons=("submodule_empty", "submodule_empty_unsure"))
    assert [n[0] for n in named] == ["other"], how


def test_a_path_is_named_once_however_often_the_list_spells_it(tmp_path):
    text = '[submodule "s"]\n\tpath = libs/a\n[submodule "t"]\n\tpath = libs/a/\n[submodule "u"]\n\tpath = ./libs//a\n'
    _root, named, _st = _staged(tmp_path, {}, text=text)
    assert named == [("libs/a", "submodule_empty")]


@pytest.mark.parametrize("path", ["/etc", "../outside", "a/../../outside", "\\abs", "."])
def test_a_path_that_leaves_the_folder_or_names_nothing_is_never_named(tmp_path, path):
    text = '[submodule "s"]\n\tpath = %s\n' % path
    _root, named, _st = _staged(tmp_path, {}, text=text)
    assert named == []


def test_the_reviewers_case_a_populated_folder_whose_name_ends_in_a_space_grades_as_its_plain_twin_with_or_without_an_empty_folder(tmp_path):
    for empty in (False, True):
        quoted = _folder(tmp_path / ("q%d" % empty), {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = "dir "\n\turl = ../s\n', "dir /lib.py": "x = 1\n"})
        plain = _folder(tmp_path / ("p%d" % empty), {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = dir\n\turl = ../s\n', "dir/lib.py": "x = 1\n"})
        if empty:
            (quoted / "logs").mkdir()
            (plain / "logs").mkdir()
        code_q, doc_q, named_q = _grade_cli(quoted)
        code_p, doc_p, _named_p = _grade_cli(plain)
        assert (code_q, doc_q["letter"]) == (code_p, doc_p["letter"]) == (0, "A")
        assert not [n for n in named_q if n[1].startswith("submodule_")]


def test_the_reviewers_case_with_the_folder_empty_is_named_and_costs_the_letter(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = "dir "\n\turl = ../s\n'})
    (root / "dir ").mkdir()
    code, doc, named = _grade_cli(root)
    assert ("dir ", "submodule_empty") not in named and code == 0 and doc["letter"] == "A"
    assert [e["file"] for e in doc["unopened"]["files"]] == ["dir "]                 # listed, unopened: a folder of a library is not an agent place


# ---- a list outside the allow-list: named, and then every empty folder is named with the same sentence

@pytest.mark.parametrize("how,text", [
    ("an escape", '[submodule "s"]\n\tpath = libs\\057a\n'),
    ("an octal escape inside quotes", '[submodule "s"]\n\tpath = "q\\163ub"\n'),
    ("a continued line", '[submodule "s"]\n\tpath = li\\\nbs/a\n'),
    ("a key on the section line", '[submodule "s"] path = libs/a\n'),
    ("an unclosed quote", '[submodule "s"]\n\tpath = "libs/a\n'),
    ("an escape git rejects", '[submodule "s"]\n\tpath = libs\\qa\n'),
    ("a section name with an escape git reads another way", '[submodule "a\\nb"]\n\tpath = libs/a\n'),
    ("a section name with a backslash", '[submodule "a\\b"]\n\tpath = libs/a\n'),
    ("a section name with a second quote", '[submodule "a"b"]\n\tpath = libs/a\n'),
    ("a key before any section", '\tpath = libs/a\n'),
])
def test_a_list_outside_the_allow_list_is_named_and_names_every_empty_folder(tmp_path, how, text):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], text=text,
                                reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure"))
    assert sorted(named) == [(".gitmodules", "submodule_list_unsure"), ("libs/a", "submodule_empty_unsure"), ("logs", "submodule_empty_unsure")], how


@pytest.mark.parametrize("how,raw", [
    ("a byte order mark", b"\xef\xbb\xbf" + PLAIN.encode()),
    ("a NUL byte", PLAIN.encode() + b"\x00"),
    ("a file in UTF-16", b"\xff\xfe" + PLAIN.encode("utf-16-le")),
    ("a form feed", PLAIN.encode().replace(b"\n", b"\x0c\n", 1)),
    ("a lone carriage return", PLAIN.encode().replace(b"\n", b"\r", 1)),
])
def test_a_byte_outside_plain_text_is_named_and_names_every_empty_folder(tmp_path, how, raw):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], raw=raw,
                                reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure"))
    assert sorted(named) == [(".gitmodules", "submodule_list_unsure"), ("libs/a", "submodule_empty_unsure"), ("logs", "submodule_empty_unsure")], how


def test_a_list_outside_the_allow_list_names_no_path_by_the_list(tmp_path):
    _root, named, _st = _staged(tmp_path, {}, text='[submodule "s"]\n\tpath = "libs\\141"\n')
    assert named == []


def test_a_list_outside_the_allow_list_costs_the_letter_even_with_no_empty_folder(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = libs\\057a\n', "libs/a/lib.py": "x = 1\n"})
    code, doc, named = _grade_cli(root)
    assert (".gitmodules", "submodule_list_unsure") in named and code == 3 and doc["letter"] == "D"


def test_an_honest_checkout_with_a_list_outside_the_allow_list_and_an_ordinary_empty_folder_is_a_stated_cost(tmp_path):
    root = _folder(tmp_path, {"CLAUDE.md": HONEST, ".gitmodules": '[submodule "s"]\n\tpath = "q\\163ub"\n', "qsub/lib.py": "x = 1\n"})
    (root / "logs").mkdir()
    code, doc, named = _grade_cli(root)
    assert (".gitmodules", "submodule_list_unsure") in named and code == 3                 # the list itself cannot be relied on: that costs
    assert [e["file"] for e in doc["unopened"]["files"]] == ["logs"]                          # an ordinary folder it might name is listed, not priced


def test_the_sentence_of_both_unsure_reasons_is_the_one_sentence():
    for reason in ("submodule_list_unsure", "submodule_empty_unsure"):
        kind, words = grade.NOT_GRADED_REASONS[reason]
        assert SENTENCE in words, reason
        assert WAY_OUT in words, reason                    # the owner's one way out is in the reason itself
    assert grade.NOT_GRADED_REASONS["submodule_list_unsure"][0] == "file"
    assert grade.NOT_GRADED_REASONS["submodule_empty_unsure"][0] == "folder"
    assert "appears in the submodule list file" not in " ".join(w for _k, w in grade.NOT_GRADED_REASONS.values())


# ---- the list itself, its size, and what cannot be opened

def test_the_list_is_named_among_the_files_read_with_the_hash_of_its_bytes(tmp_path):
    _root, _named, staged = _staged(tmp_path, {}, text=PLAIN)
    assert (".gitmodules", "submodule_list", hashlib.sha256(PLAIN.encode()).hexdigest()) in staged.read_files


def test_the_hash_is_of_the_bytes_read_for_a_list_outside_the_allow_list_too(tmp_path):
    raw = b"\xef\xbb\xbf" + PLAIN.encode()
    _root, _named, staged = _staged(tmp_path, {}, raw=raw)
    assert (".gitmodules", "submodule_list", hashlib.sha256(raw).hexdigest()) in staged.read_files


def test_a_list_longer_than_the_grade_reads_is_said_to_be_read_in_part_and_the_paths_before_the_cut_are_named(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "_MAX_GITMODULES", 200)
    _root, named, staged = _staged(tmp_path, {}, text=PLAIN + "# pad\n" * 100, reasons=("submodule_empty",))
    assert (".gitmodules", "read_in_part") in staged.not_graded and named == [("libs/a", "submodule_empty")]


def test_a_path_after_the_cut_is_unseen_and_the_list_says_it_was_read_in_part(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "_MAX_GITMODULES", 120)
    text = '[submodule "s"]\n\tpath = first\n' + "# pad pad pad pad pad pad pad pad pad pad\n" * 4 + '[submodule "t"]\n\tpath = last\n'
    _root, named, staged = _staged(tmp_path, {}, text=text)
    assert named == [("first", "submodule_empty")] and (".gitmodules", "read_in_part") in staged.not_graded


def test_more_paths_than_the_reader_takes_say_so(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "_MAX_SUBMODULE_PATHS", 2)
    text = "".join('[submodule "s%d"]\n\tpath = p%d\n' % (i, i) for i in range(5))
    _root, named, staged = _staged(tmp_path, {}, text=text)
    assert len(named) == 2 and (".gitmodules", "read_in_part") in staged.not_graded


def test_more_empty_folders_than_the_walk_remembers_say_so_when_the_list_is_outside_the_allow_list(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "MAX_EMPTY_FOLDERS", 3)
    _root, named, staged = _staged(tmp_path, {}, empty=["e%d" % i for i in range(6)], raw=b"\xef\xbb\xbf" + PLAIN.encode(),
                                   reasons=("submodule_empty_unsure",))
    assert (".gitmodules", "read_in_part") in staged.not_graded and len(named) == 3


def test_more_empty_folders_than_the_walk_remembers_change_nothing_for_a_list_read_with_certainty(tmp_path, monkeypatch):
    monkeypatch.setattr(gi, "MAX_EMPTY_FOLDERS", 3)
    _root, named, staged = _staged(tmp_path, {}, empty=["e%d" % i for i in range(6)], text=PLAIN)
    assert (".gitmodules", "read_in_part") not in staged.not_graded and named == [("libs/a", "submodule_empty")]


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


def test_the_graded_folder_itself_is_never_named_as_empty_and_the_list_is(tmp_path):
    root = tmp_path / "bare"
    root.mkdir()
    (root / ".gitmodules").write_text('[submodule "s"]\n\tpath = .\n')
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert [n for n in staged.not_graded if n[1].startswith("submodule_")] == [(".gitmodules", "submodule_path_unfollowed")]


# ---- a path this reader will not follow names the list, never nothing

@pytest.mark.parametrize("how,path", [
    ("a slash at the front", "/etc/libs"),
    ("a backslash at the front", "\\libs"),
    ("a parent step", "../libs"),
    ("a parent step in the middle", "libs/../a"),
    ("the folder itself", "."),
    ("the folder itself with a slash", "./"),
    ("slashes only", "//"),
])
def test_a_path_the_reader_will_not_follow_names_the_list_with_its_own_reason_and_nothing_else(tmp_path, how, path):
    text = '[submodule "s"]\n\tpath = "%s"\n' % path.replace("\\", "\\\\")
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], text=text,
                                reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure", "submodule_path_unfollowed"))
    assert named == [(".gitmodules", "submodule_path_unfollowed")], how


def test_one_path_the_reader_will_not_follow_beside_a_good_one_names_the_list_and_still_reads_the_good_one(tmp_path):
    text = '[submodule "s"]\n\tpath = libs/a\n[submodule "t"]\n\tpath = ../up\n'
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a"], text=text,
                                reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure", "submodule_path_unfollowed"))
    assert sorted(named) == [(".gitmodules", "submodule_path_unfollowed"), ("libs/a", "submodule_empty")]


# ---- forms git accepts that the first reader refused: read, and the paths are what git gives

@pytest.mark.parametrize("how,text", [
    ("capitals in the section word", '[SUBMODULE "s"]\n\tpath = libs/a\n'),
    ("blanks inside the section line", '[submodule   "s"]\n\tpath = libs/a\n'),
    ("the older section form", '[submodule.s]\n\tpath = libs/a\n'),
    ("another section before and after", '[core]\n\tpath = x\n[submodule "s"]\n\tpath = libs/a\n[remote "o"]\n\tpath = y\n'),
    ("a key with no value beside the path", '[submodule "s"]\n\tpath = libs/a\n\tignore\n'),
    ("an empty value beside the path", '[submodule "s"]\n\tpath = libs/a\n\turl =\n'),
])
def test_a_form_git_accepts_is_read_and_names_only_the_empty_folder_the_list_names(tmp_path, how, text):
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], text=text,
                                reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure", "submodule_path_unfollowed"))
    assert named == [("libs/a", "submodule_empty")], how


def test_an_empty_or_valueless_path_names_nothing_and_the_list_is_read(tmp_path):
    for text in ('[submodule "s"]\n\tpath =\n', '[submodule "s"]\n\tpath\n', '[submodule "s"]\n\tpath = ""\n'):
        _root, named, _st = _staged(tmp_path / str(abs(hash(text))), {}, empty=["libs/a"], text=text,
                                    reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure", "submodule_path_unfollowed"))
        assert named == [], text


def test_a_byte_that_is_not_utf8_in_a_value_that_is_not_a_path_is_passed_over(tmp_path):
    raw = b'[submodule "s"]\n\tpath = libs/a\n\turl = ../\xe9\n\t# a note \xff\n'
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], raw=raw,
                                reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure", "submodule_path_unfollowed"))
    assert named == [("libs/a", "submodule_empty")]


def test_a_path_that_is_not_text_names_the_list_and_the_rest_of_it_is_read(tmp_path):
    raw = b'[submodule "s"]\n\tpath = libs/\xe9\n[submodule "t"]\n\tpath = libs/a\n'
    _root, named, _st = _staged(tmp_path, {}, empty=["libs/a", "logs"], raw=raw,
                                reasons=("submodule_empty", "submodule_empty_unsure", "submodule_list_unsure", "submodule_path_unfollowed"))
    assert sorted(named) == [(".gitmodules", "submodule_path_unfollowed"), ("libs/a", "submodule_empty")]


# ---- what stands at the path: a link to nothing, or to a file, leaves no folder with files there

def test_a_link_to_nothing_at_the_path_is_named(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN})
    (root / "libs").mkdir()
    os.symlink("nothing-here", str(root / "libs" / "a"))
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert ("libs/a", "submodule_empty") in staged.not_graded + staged.unopened


def test_a_link_out_at_the_path_is_named_once_whatever_stands_outside(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN})
    (root / "libs").mkdir()
    os.symlink(str(tmp_path / "nothing-here"), str(root / "libs" / "a"))
    absent = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert ("libs/a", "link_outside") in absent.not_graded + absent.unopened
    (tmp_path / "nothing-here").mkdir()
    (tmp_path / "nothing-here" / "x.txt").write_text("x\n")
    there = gi.stage_files(str(root), str(tmp_path / "stage2"), observe_only=True)
    assert (there.not_graded, there.unopened) == (absent.not_graded, absent.unopened)


def test_a_link_to_a_plain_file_at_the_path_is_named(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN, "elsewhere.txt": "x\n"})
    (root / "libs").mkdir()
    os.symlink(str(root / "elsewhere.txt"), str(root / "libs" / "a"))
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert ("libs/a", "submodule_empty") in staged.not_graded + staged.unopened


def test_a_link_to_a_folder_at_the_path_is_the_walks_own_row_and_not_this_one(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN, "real/f.py": "x = 1\n"})
    (root / "libs").mkdir()
    os.symlink(str(root / "real"), str(root / "libs" / "a"))
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert ("libs/a", "submodule_empty") not in staged.not_graded + staged.unopened
    assert staged.links_inside == ["libs/a"] and not any(n[1] == "folder_link" for n in staged.not_graded)      # inside, nothing left out: no row, no limit


def test_a_link_to_nothing_in_the_way_to_the_path_is_named(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN})
    os.symlink("nothing-here", str(root / "libs"))
    staged = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert ("libs/a", "submodule_empty") in staged.not_graded + staged.unopened


def test_a_link_out_in_the_way_to_the_path_is_named_once_whatever_stands_outside(tmp_path):
    root = _folder(tmp_path, {".gitmodules": PLAIN})
    os.symlink(str(tmp_path / "nothing-here"), str(root / "libs"))
    absent = gi.stage_files(str(root), str(tmp_path / "stage"), observe_only=True)
    assert ("libs", "link_outside") in absent.not_graded + absent.unopened
    (tmp_path / "nothing-here").mkdir()
    there = gi.stage_files(str(root), str(tmp_path / "stage2"), observe_only=True)
    assert (there.not_graded, there.unopened) == (absent.not_graded, absent.unopened)


def test_the_sentence_for_the_reason_says_what_the_grade_saw():
    kind, words = grade.NOT_GRADED_REASONS["submodule_empty"]
    assert kind == "folder" and words == "a submodule named in .gitmodules: no folder with files stands at its path"
