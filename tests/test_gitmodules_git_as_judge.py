"""The submodule list is read by an allow-list, and the local git is the judge of it: for every text, either this reader says it is unsure of the
file, or git reads exactly the same paths from it. A text this reader accepts and git reads another way is the one thing that must never happen
(a list read wrongly is a folder left out of the grade without a word). Skipped where git is absent."""
import os
import random
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade_inputs as gi  # noqa: E402

GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(GIT is None, reason="git is not on this machine")


def _git_paths(tmp_path, text):
    """The `path` values git reads from the text, or None when git refuses the file."""
    target = tmp_path / "gm"
    target.write_bytes(text.encode("utf-8"))
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    done = subprocess.run([GIT, "config", "-f", str(target), "-z", "--get-regexp", r"^submodule\..*\.path$"], capture_output=True, env=env, timeout=30)
    if done.returncode not in (0, 1):
        return None
    out = done.stdout.decode("utf-8", "replace")
    return sorted(v for v in (piece.split("\n", 1)[1] if "\n" in piece else "" for piece in out.split("\0") if piece) if v)


def _agrees(tmp_path, text):
    paths, state, _cut = gi._submodule_paths(text)
    if state == "unsure":
        return True                                     # unsure: always allowed, the file is named
    return _git_paths(tmp_path, text) == sorted(paths)


# (the text, the paths it must give). Each is a form the reader takes, and git must give the same paths.
READ = [
    ('[submodule "s"]\n\tpath = sub\n\turl = https://example.invalid/s.git\n', ["sub"]),
    ('[submodule "a/b"]\n\tpath = libs/a b\n\turl = ../b.git\n[submodule "c"]\n\tpath = c\n\turl = git@example.invalid:o/c.git\n\tbranch = main\n', ["c", "libs/a b"]),
    ('[submodule "s"]\r\n\tpath = sub\r\n\turl = ../s\r\n', ["sub"]),
    ('# kept\n; also kept\n[submodule "s"]\n\tpath = sub\n', ["sub"]),
    ('[submodule "s"]\n  path=sub\n', ["sub"]),
    ('[submodule "s"]\n\tPath = sub\n', ["sub"]),
    ('[submodule "s"]\n\tpath = sub', ["sub"]),
    ('[submodule "a]b"]\n\tpath = sub\n', ["sub"]),
    ('[submodule "s"]\n\tpath = sub \n', ["sub"]),
    ('[submodule "s"]\n\tpath = sub # x\n', ["sub"]),
    ('[submodule "s"]\n\tpath = sub ; x\n', ["sub"]),
    ('[submodule "s"]\n\tpath = sub#x\n', ["sub"]),
    ('[submodule "s"]\n\tpath = a  b\n', ["a  b"]),
    ('[submodule "s"]\n\tpath = a\tb\n', ["a\tb"]),
    ('[submodule "s"]\n\tpath = "sub"\n', ["sub"]),
    ('[submodule "s"]\n\tpath = "dir "\n', ["dir "]),
    ('[submodule "s"]\n\tpath = " dir"\n', [" dir"]),
    ('[submodule "s"]\n\tpath = "a b"\n', ["a b"]),
    ('[submodule "s"]\n\tpath = "a\\"b"\n', ['a"b']),
    ('[submodule "s"]\n\tpath = "a\\\\b"\n', ["a\\b"]),
    ('[submodule "s"]\n\tpath = "a#b;c"\n', ["a#b;c"]),
    ('[submodule "s"]\n\tpath = "sub" # note\n', ["sub"]),
    ('[submodule "s"]\n\tpath = "sub" ; note\n', ["sub"]),
    ('[submodule "s"]\n\tpath = "sub"   \n', ["sub"]),
    ('[submodule "s"]\n\turl = "https://example.invalid/s.git"\n\tbranch = "main"\n\tpath = sub\n', ["sub"]),
    ('[submodule "s"] # tools\n\tpath = sub\n', ["sub"]),
    ('  [submodule "s"]\n\tpath = sub\n', ["sub"]),
    ('[submodule "s"]\n\tpath = one\n[submodule "t"]\n\tpath = two\n[submodule "s"]\n\tpath = three\n', ["one", "three", "two"]),
    ('[submodule "s"]\n\turl = ../s\n', []),
    ('', []),
    ('# only a comment\n', []),
    ('[submodule "s"]\n\tpath = sub\x0c\n', ["sub\x0c"]),
    ('[submodule "s"]\n\tpath = a\x08b\x1b\n', ["a\x08b\x1b"]),
    ('[submodule "s"]\n\tpath = sub\xa0\n', ["sub\xa0"]),
    ('[submodule "s"]\n\tpath = é\n', ["é"]),
    ('[submodule "s"]\n\tpath = a"b"\n', ["ab"]),
    ('[submodule "s"]\n\tpath = "a" "b"\n', ["a b"]),
    ('[submodule "s"]\n\tpath = "su\\tb"\n', ["su\tb"]),
    ('[submodule "s"]\n\tpath = su\\tb\n', ["su\tb"]),
    ('# note \\\n[submodule "s"]\n\tpath = sub\n', ["sub"]),
    ('[submodule "s"]\n\tpath = ""\n', []),
    ('[SubModule "s"]\n\tpath = sub\n', ['sub']),
    ('[submodule  "s"]\n\tpath = sub\n', ['sub']),
    ('[submodule.s]\n\tpath = sub\n', ['sub']),
    ('[core]\n\tpath = sub\n', []),
    ('[submodule "s"]\n\tpath\n', []),
    ('[submodule "s"]\n\tpath = \n', []),
    ('[core]\n\tpath = sub\n[submodule "s"]\n\tpath = real\n[remote "o"]\n\tpath = other\n', ['real']),
    ('[submodule "s"]\n\tpath = real\n\turl = \n\tbranch\n[alias]\n\tx = \n', ['real']),
    ('[submodule "s"]\n\tpath = sub\rx\n', ['sub\rx']),
    ('[submodule "s"]\n\tpath = "sub\rx"\n', ['sub\rx']),
    ('[submodule "s"]\n\tpath = "sub\r"\n', ['sub\r']),
    ('[submodule "s"]\r\n\tpath = su\rb\r\n', ['su\rb']),
    ('[submodule "s"]\n\tpath = sub\r\r\n', ['sub']),
    ('[submodule ""]\n\tpath = sub\n', ['sub']),
    ('[submodule "s"]\n\tpath = a\r \rb\n', ['a\r \rb']),
]

# Forms outside the reader's forms: it names the file and reads no path from it.
UNSURE = [
    '[submodule "s"]\n\tpath = su\\142\n',
    '[submodule "s"]\n\tpath = "q\\163ub"\n',
    '[submodule "s"]\n\tpath = "a\n',
    '[submodule "s"] path = sub\n',
    '﻿[submodule "s"]\n\tpath = sub\n',
    '[submodule "s"]\n\tpath = sub\\\nb\n',
    '[submodule "s"]\n\tpath = sub\x00\n',
    '[submodule "s"]\n\t= sub\n',
    '[submodule "s"\n\tpath = sub\n',
    '[submodule "a\\b"]\n\tpath = sub\n',
    '[submodule "a"b"]\n\tpath = sub\n',
    '\tpath = sub\n',
    '[submodule "s"]\n\tpath = sub \\\n',
]


@pytest.mark.parametrize("text,expected", READ, ids=range(len(READ)))
def test_a_form_the_reader_takes_gives_the_paths_git_gives(tmp_path, text, expected):
    paths, state, cut = gi._submodule_paths(text)
    assert (state, cut) == ("ok", False) and sorted(paths) == expected
    assert _git_paths(tmp_path, text) == expected


@pytest.mark.parametrize("text", UNSURE, ids=range(len(UNSURE)))
def test_every_other_form_is_named_unsure(text):
    paths, state, _cut = gi._submodule_paths(text)
    assert (paths, state) == ([], "unsure")


def test_the_paths_are_taken_exactly_as_spelled_the_reviewers_trailing_space():
    paths, state, _cut = gi._submodule_paths('[submodule "s"]\n\tpath = "dir "\n\turl = ../s\n')
    assert (paths, state) == (["dir "], "ok")


def test_more_paths_than_the_reader_takes_are_said_to_be_cut(monkeypatch):
    monkeypatch.setattr(gi, "_MAX_SUBMODULE_PATHS", 3)
    text = "".join('[submodule "s%d"]\n\tpath = p%d\n' % (i, i) for i in range(6))
    paths, state, cut = gi._submodule_paths(text)
    assert state == "ok" and cut is True and len(paths) == 3


PLAIN = ['[submodule "s"]', '[submodule "a b"]', '[submodule "x/y"]', "# c", "; c", "  # c", "", "  ", "\tpath = sub", "\tpath = a b", "\tpath = libs/x",
         "\tpath=sub", "path = sub", "  path   =   sub", "\tPATH = sub", "\tPath = SUB", "\turl = https://example.invalid/s.git", "\turl = ../s",
         "\tbranch = main", "\tupdate = rebase", "\tfetchRecurseSubmodules = true", "\tignore = all", '\tpath = "dir "', '\tpath = "a\\"b"',
         '\tpath = "a\\\\b"', '\turl = "https://example.invalid/q.git"', "\tpath = sub # c", "\tpath = sub ; c", '\tpath = "sub" # c']
ODD = ["[core]", "[submodule.s]", '[SUBMODULE "s"]', '[submodule "x"] path = y', "# c \\", "\tpath = sub ", "\tpath = s\\tb", "\tpath = 'sub'",
       "\tpath = sub \\", "\tkey", "\tkey =", "\t= sub", "\tpath = s ", "\tpath = é", "\tpath = sub\r", "\tpath = a\tb", "\tpath = a  b", "\tpath = a\t b",
       '\tpath = "a" b', '\tpath = a "b"', '\tpath = "a\\q"', '\tpath = "a\\', '\tpath = "unclosed', '\tpath = \\"a\\"', "\tpath = a\\\\b", "\tpath = a;b", "\tpath = a#b"]


def _texts(count, odd_share, seed=26):
    rng = random.Random(seed)
    for _ in range(count):
        lines = [rng.choice(ODD) if rng.random() < odd_share else rng.choice(PLAIN) for _ in range(rng.randint(1, 8))]
        yield rng.choice(["\n", "\r\n"]).join(lines) + rng.choice(["", "\n"])


def test_random_texts_of_plain_lines_are_read_as_git_reads_them(tmp_path):
    compared = 0
    for text in _texts(600, 0.0):
        paths, state, _cut = gi._submodule_paths(text)
        if state == "ok":
            compared += 1
            assert _git_paths(tmp_path, text) == sorted(paths), repr(text)
    assert compared > 50                                 # the rows are not all refused before git is asked


def test_random_texts_with_odd_lines_never_make_the_reader_read_what_git_reads_another_way(tmp_path):
    for seed in (26, 27, 28):
        for text in _texts(500, 0.15, seed):
            assert _agrees(tmp_path, text), repr(text)


# ---- git as the writer: a list git itself wrote is taken whole, and the paths are the ones that were put in

_ATOMS = ["a", "b", "z", "0", " ", "  ", "\t", "\n", "\b", '"', "\\", "#", ";", "é", "日本", " ", "'", "=", "[", "]", "/", ".", "-", "_", "$", "`"]


def _written_by_git(tmp_path, entries):
    """The text of a list git wrote (config -f, one submodule at a time), or None when git refused to write one of them."""
    target = tmp_path / "written"
    if target.exists():
        target.unlink()
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    for name, path, url in entries:
        for key, value in (("path", path), ("url", url)):
            done = subprocess.run([GIT, "config", "-f", str(target), "submodule.%s.%s" % (name, key), value], capture_output=True, env=env, timeout=30)
            if done.returncode != 0:
                return None
    return target.read_bytes().decode("utf-8")


def _random_text(rng, low=1, high=7):
    return "".join(rng.choice(_ATOMS) for _ in range(rng.randint(low, high)))


def test_a_list_git_wrote_is_taken_whole_and_gives_the_paths_that_were_put_in(tmp_path):
    rng = random.Random(28)
    taken = 0
    for _ in range(300):
        entries = [(_random_text(rng), _random_text(rng, 1, 9), "https://example.invalid/" + _random_text(rng)) for _ in range(rng.randint(1, 3))]
        entries = list({name: (name, path, url) for name, path, url in entries}.values())          # one submodule per name: a second write of a name replaces the first
        text = _written_by_git(tmp_path, entries)
        if text is None:
            continue                                   # git refuses this spelling: no list to read
        paths, state, cut = gi._submodule_paths(text)
        wanted = sorted({p for _n, p, _u in entries if p.strip(" \t")})
        if any(p.strip(" \t") == "" for _n, p, _u in entries):
            continue
        assert state == "ok" and not cut, (state, entries, text)
        assert sorted(paths) == sorted(p for _n, p, _u in entries) == sorted(_git_paths(tmp_path, text)), (entries, text, paths)
        taken += 1
    assert taken > 100


@pytest.mark.parametrize("value", ["a\tb", "a\nb", "a\bb", 'a"b', "a\\b", "a\\", "\\a", 'a"', ' a', 'a ', "a  b", "a # b", "a ; b", "é/日本", " a", "a\\\\b", '""', "\\\"\\"])
def test_each_escape_git_writes_is_read_back_in_a_path_and_a_name(tmp_path, value):
    entries = [(value.replace("\n", " "), value, "../s")]           # git does not write a name with a line feed in it
    text = _written_by_git(tmp_path, entries)
    assert text is not None
    paths, state, _cut = gi._submodule_paths(text)
    assert (paths, state) == ([value], "ok"), text
    assert _git_paths(tmp_path, text) == [value]
