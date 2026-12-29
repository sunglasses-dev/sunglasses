"""A find is read the way find reads it: its patterns, what it leaves out, where it starts. What it hands to a program and the grade does not read is said,
and limits the letter. No case here holds anything harmful: what is asked is whether a file that runs is read, or said."""
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sunglasses import grade_follow, grade_inputs  # noqa: E402

FILES = ("hooks/a.sh", "hooks/xa.sh", "hooks/1.sh", "hooks/st*r.sh", "hooks/n.txt", "hooks/deep/a.sh")


def _stage(tmp_path, command, files=FILES, holder="hook"):
    root = tmp_path / "p"
    texts = {name: "echo fine\n" for name in files}
    texts["AGENTS.md"] = "Use tabs.\n"
    run = command
    if holder != "hook":
        texts[holder], run = "#!/bin/sh\n" + command + "\n", "sh " + holder
    texts[".claude/settings.json"] = json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": run}]}]}})
    for rel, text in texts.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    dest = tmp_path / "d"
    dest.mkdir()
    return grade_inputs.stage_files(str(root), str(dest))


def _said(staged, words):
    return any(words in str(row) for row in staged.not_followed) and any(reason == "past_file_limit" for _rel, reason in staged.not_graded)


@pytest.mark.parametrize("pattern,read", [
    ("*.sh", "*.sh"), ("[^x]*.sh", "[!x]*.sh"), ("[!x]*.sh", "[!x]*.sh"), ("[a-c].sh", "[a-c].sh"), ("[A-Z_.]*", "[A-Z_.]*"), ("\\a.sh", "a.sh"), ("st\\*r", "st[*]r"),
    ("a\\ b", "a b"), ("[[:alpha:]]*", None), ("[]a]", None), ("[a", None), ("[z-a]", None), ("a\\", None), ("\\[a]", None), ("[a\\-b]", None), ("[!a-]", None)])
def test_a_pattern_is_read_as_find_reads_it_or_not_at_all(pattern, read):
    assert grade_follow._as_find_reads(pattern) == read


@pytest.mark.parametrize("carry", ["find hooks %s -exec sh {} \\;", "find hooks %s | while read f; do sh \"$f\"; done", "l=$(find hooks %s); for f in $l; do sh $f; done"],
                         ids=["exec", "loop", "kept"])
@pytest.mark.parametrize("tests,runs", [
    ("-name '[^x]*.sh'", ["hooks/1.sh", "hooks/a.sh", "hooks/deep/a.sh", "hooks/st*r.sh"]), ("-name '\\a.sh'", ["hooks/a.sh", "hooks/deep/a.sh"]), ("-name 'st\\*r.sh'", ["hooks/st*r.sh"]),
    ("-type f ! -name '[^a-z]*.sh' -name '*.sh'", ["hooks/a.sh", "hooks/deep/a.sh", "hooks/st*r.sh", "hooks/xa.sh"]),
    ("-type d -name '[ad]*' -prune -o -name 'a.sh'", ["hooks/a.sh"])])
def test_what_the_find_gives_is_read(tmp_path, carry, tests, runs):
    staged = _stage(tmp_path, carry % tests)
    got = sorted(name for name in staged.followed if name in FILES)
    assert set(runs) <= set(got) and not _said(staged, "find")
    if "-exec" not in carry:                               # beside `-exec`, every script at the top of the start folder is read as well, as before
        assert got == runs


@pytest.mark.parametrize("command", [
    "find hooks -name '[[:alpha:]].sh' -exec sh {} \\;", "find hooks -name '*.sh' ! -name '[[:digit:]]*' -exec sh {} \\;", "find hooks -print -name '*.txt' | xargs sh",
    "find hooks -name '*.sh' -print ! -name '*' | while read f; do sh $f; done"])
def test_a_find_whose_tests_are_not_read_is_said(tmp_path, command):
    assert _said(_stage(tmp_path, command), "in a form this grade does not follow")


def test_a_find_with_no_print_lists_what_it_prunes(tmp_path):
    listed = _stage(tmp_path / "1", "find hooks -name 'a.sh' -prune -o -name '*.txt' | xargs sh")
    printed = _stage(tmp_path / "2", "find hooks -name 'a.sh' -prune -o -name '*.txt' -print | xargs sh")
    assert "hooks/n.txt" in listed.followed and "hooks/n.txt" in printed.followed
    assert "hooks/a.sh" in listed.followed and "hooks/a.sh" not in printed.followed


def test_a_second_action_that_runs_files_is_said():
    assert grade_follow.command_names("find hooks -name 'a.sh' -exec sh {} \\; -o -name '*.txt' -exec sh {} \\;").untold
    named = grade_follow.command_names("find hooks -name 'a.sh' -exec sh {} \\; -exec rm {} \\;")
    assert named.finds and not named.untold


@pytest.mark.parametrize("command", ["find .. -name '*.sh' -exec sh {} \\;", "find ../p/hooks -name '*.sh' | while read f; do sh $f; done", "find ../../t -name 'a.sh' | xargs sh"])
def test_a_find_that_starts_above_the_folder_is_said(tmp_path, command):
    assert _said(_stage(tmp_path / "h", command), "(outside the folder)")
    assert _said(_stage(tmp_path / "s", command, holder="hooks/all.sh"), "(outside the folder)")


def test_a_find_in_the_folder_is_not_called_above_it(tmp_path):
    assert not _said(_stage(tmp_path, "find ./tools/../hooks -name '*.sh' -exec sh {} \\;"), "outside the folder")


@pytest.mark.parametrize("command", ["find hooks/a.sh -exec sh {} \\;", "find hooks/a.sh | while read f; do sh $f; done"])
def test_a_find_that_starts_at_a_file_finds_that_file(tmp_path, command):
    assert "hooks/a.sh" in _stage(tmp_path, command).followed


INSTALLED = FILES + ("hooks/node_modules/k/a.sh", "hooks/build/m.sh")


@pytest.mark.parametrize("command,words", [
    ("find hooks -name '*.sh' -exec sh {} \\;", "left out (node_modules)"), ("find . -name 'a.sh' | xargs sh", "left out (node_modules)"), ("find hooks/build -name '*.sh' -exec sh {} \\;", "left out")])
def test_a_file_the_grade_leaves_out_and_a_find_runs_is_said(tmp_path, command, words):
    assert _said(_stage(tmp_path, command, INSTALLED), words)


@pytest.mark.parametrize("command", [
    "find hooks -path '*/node_modules/*' -prune -o -name 'a.sh' -exec sh {} \\;", "find hooks -name node_modules -prune -o -name 'a.sh' -print | xargs sh",
    "find . -name 'a.sh' -not -path '*/node_modules/*' -exec sh {} \\;", "find hooks -maxdepth 1 -name 'a.sh' -exec sh {} \\;"])
def test_installed_packages_a_find_does_not_enter_are_not_said(tmp_path, command):
    staged = _stage(tmp_path, command, INSTALLED)
    assert "hooks/a.sh" in staged.followed and not _said(staged, "left out (node_modules)")


@pytest.mark.parametrize("command", ["for f in hooks/[^x]*.sh; do sh $f; done", "sh hooks/[^x]*.sh"])
def test_a_star_of_a_shell_reads_a_set_turned_round(tmp_path, command):
    assert "hooks/a.sh" in _stage(tmp_path, command).followed


HIDDEN = FILES + ("hooks/.hid/q.sh", "hooks/.h.sh")


@pytest.mark.parametrize("command,file", [
    ("f=$(ls hooks/.h*/*.sh | head -1); sh $f", "hooks/.hid/q.sh"), ("a=(hooks/.*.sh); for f in \"${a[@]}\"; do sh $f; done", "hooks/.h.sh"),
    ("for f in $(ls -a hooks); do sh hooks/$f; done", "hooks/.h.sh"), ("for f in $(ls -1A hooks); do sh hooks/$f; done", "hooks/.h.sh"),
    ("f=$(ls hooks/[^x]*.sh | head -1); sh $f", "hooks/1.sh")])
def test_a_listing_gives_the_hidden_names_it_is_asked_for(tmp_path, command, file):
    assert file in _stage(tmp_path, command, HIDDEN, "all.sh").followed


def test_a_listing_leaves_the_hidden_names_out_where_it_does():
    find = grade_follow.command_names("for f in $(ls hooks); do sh hooks/$f; done").finds[0]
    assert [path for path, _leaves in grade_follow._found_in([(".h.sh", ".h.sh", None), ("a.sh", "a.sh", None)], find)] == ["a.sh"]


@pytest.mark.parametrize("command", ["a=(hooks/{a,b}*.sh); for f in \"${a[@]}\"; do sh $f; done", "a=(hooks/[[:alpha:]]*.sh); for f in \"${a[@]}\"; do sh $f; done"])
def test_a_kept_pattern_that_is_not_read_is_said(tmp_path, command):
    assert _said(_stage(tmp_path, command), "in a form this grade does not follow")


@pytest.mark.parametrize("command", ["f=$(ls ../p/hooks/*.sh | head -1); sh $f", "for f in $(ls ../p/hooks); do sh ../p/hooks/$f; done"])
def test_a_listing_that_starts_above_the_folder_is_said(tmp_path, command):
    assert _said(_stage(tmp_path, command), "(outside the folder)")


@pytest.mark.parametrize("tests,found", [
    ("-name '?.sh'", True), ("-name '??.sh'", True), ("-name '???.sh'", False), ("-name '*.sh' ! -name '?.sh'", True), ("-name '*.sh' ! -name '??.sh'", True),
    ("-name '*.sh' ! -name '*.sh'", False), ("-name '*.sh' ! -path '*/deep/*'", True)])
def test_a_name_that_is_not_plain_is_counted_in_letters_and_in_bytes(tests, found):
    find = grade_follow.command_names("find hooks %s | xargs sh" % tests).finds[0]
    assert bool(list(grade_follow._found_in([("\u00e9.sh", "\u00e9.sh", None)], find))) is found
