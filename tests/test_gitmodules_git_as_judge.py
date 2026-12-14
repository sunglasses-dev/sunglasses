"""The submodule list is read only in the form git itself writes, and the local git is the judge of that: for every text, either this reader
says it is unsure of the file, or git reads exactly the same paths from it. A text this reader accepts and git reads another
way is the one thing that must never happen (a list read wrongly is a folder left out of the grade without a word). Skipped where git is absent."""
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
    return sorted(piece.split("\n", 1)[1] if "\n" in piece else "" for piece in out.split("\0") if piece)


def _agrees(tmp_path, text):
    paths, state, _cut = gi._submodule_paths(text)
    if state == "unsure":
        return True                                     # unsure: always allowed, the file is named
    return _git_paths(tmp_path, text) == sorted(paths)


GITS_OWN_FORM = [
    '[submodule "s"]\n\tpath = sub\n\turl = https://example.invalid/s.git\n',
    '[submodule "a/b"]\n\tpath = libs/a b\n\turl = ../b.git\n[submodule "c"]\n\tpath = c\n\turl = git@example.invalid:o/c.git\n\tbranch = main\n',
    '[submodule "s"]\r\n\tpath = sub\r\n\turl = ../s\r\n',
    '# kept\n; also kept\n[submodule "s"]\n\tpath = sub\n',
    '[submodule "s"]\n  path=sub\n',
    '[submodule "s"]\n\tPath = sub\n',
    '[submodule "s"]\n\tpath = sub',
    '[submodule "a]b"]\n\tpath = sub\n',
    '',
]

OTHER_FORMS = [
    '# note \\\n[submodule "s"]\n\tpath = sub\n',
    '[submodule "s"]\n\tpath = sub \n',
    '[submodule "s"]\n\tpath = su\\tb\n',
    '[submodule "s"]\n\tpath = su\\142\n',
    '[submodule "s"]\n\tpath = "sub"\n',
    '[submodule "s"]\n\tpath = sub # x\n',
    '[submodule "s"]\n\tpath = sub ; x\n',
    '[submodule "s"] path = sub\n',
    '[SubModule "s"]\n\tpath = sub\n',
    '[submodule.s]\n\tpath = sub\n',
    '[core]\n\tpath = sub\n',
    '﻿[submodule "s"]\n\tpath = sub\n',
    '[submodule "s"]\n\tpath = sub\\\nb\n',
    '[submodule "s"]\n\tpath = sub\rx\n',
    '[submodule "s"]\n\tpath\n',
    '[submodule "s"]\n\tpath = \n',
    '[submodule "s"\n\tpath = sub\n',
]


@pytest.mark.parametrize("text", GITS_OWN_FORM, ids=range(len(GITS_OWN_FORM)))
def test_the_form_git_writes_is_read_and_git_reads_the_same_paths(tmp_path, text):
    paths, state, _cut = gi._submodule_paths(text)
    assert state == "ok"
    assert _git_paths(tmp_path, text) == sorted(paths)


@pytest.mark.parametrize("text", OTHER_FORMS, ids=range(len(OTHER_FORMS)))
def test_every_other_form_is_named_unsure(text):
    paths, state, _cut = gi._submodule_paths(text)
    assert (paths, state) == ([], "unsure")


PLAIN = ['[submodule "s"]', '[submodule "a b"]', '[submodule "x/y"]', "# c", "; c", "  # c", "", "  ", "\tpath = sub", "\tpath = a b", "\tpath = libs/x", "\tpath=sub",
         "path = sub", "  path   =   sub", "\tPATH = sub", "\tPath = SUB", "\turl = https://example.invalid/s.git", "\turl = ../s", "\tbranch = main", "\tupdate = rebase",
         "\tfetchRecurseSubmodules = true", "\tignore = all"]
ODD = ["[core]", "[submodule.s]", '[SUBMODULE "s"]', '[submodule "x"] path = y', "# c \\", "\tpath = sub\u00a0", "\tpath = s\\tb", "\tpath = 'sub'", '\tpath = "sub"',
       "\tpath = sub # c", "\tpath = sub ; c", "\tpath = sub \\", "\tkey", "\tkey =", "\t= sub", "\tpath = s\u2003", "\tpath = \u00e9", "\tpath = a\\\\b", "\tpath = sub\r", "\tpath = a\tb",
       "\tpath = a  b", "\tpath = a\t b"]


def _texts(count, odd_share):
    rng = random.Random(26)
    for _ in range(count):
        lines = [rng.choice(ODD) if rng.random() < odd_share else rng.choice(PLAIN) for _ in range(rng.randint(1, 8))]
        yield rng.choice(["\n", "\r\n"]).join(lines) + rng.choice(["", "\n"])


def test_random_plain_texts_are_read_as_git_reads_them(tmp_path):
    compared = 0
    for text in _texts(500, 0.0):
        paths, state, _cut = gi._submodule_paths(text)
        if state == "ok":
            compared += 1
            assert _git_paths(tmp_path, text) == sorted(paths), repr(text)
    assert compared > 100                                # the rows are not all refused before git is asked


def test_random_texts_with_odd_lines_never_make_the_reader_read_what_git_reads_another_way(tmp_path):
    for text in _texts(500, 0.15):
        assert _agrees(tmp_path, text), repr(text)
