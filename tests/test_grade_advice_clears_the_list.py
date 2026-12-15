"""The advice a refused submodule list prints is followed, and the grade is run again: for every list the grade is unsure of, writing the list with git's
own command gives a list this grade reads whole, and for a list named for a path it cannot follow the sentence does not promise that. A row here follows
the printed advice with git itself as the writer. Skipped where git is absent."""
import os
import random
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade, grade_inputs as gi  # noqa: E402
from test_gitmodules_git_as_judge import GIT, UNSURE, _git_paths, _texts  # noqa: E402

pytestmark = pytest.mark.skipif(GIT is None, reason="git is not on this machine")

ADVICE = "git config -f .gitmodules"


def _env(tmp_path):
    return {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


def _follow_the_advice(tmp_path, text):
    """What an owner does with the printed sentence: write the list again with git's own command. Where git reads the refused file, every setting it reads
    is written back; where git refuses the file, the list is written afresh with the one path it was meant to name."""
    src, dst = tmp_path / "refused", tmp_path / "again"
    src.write_bytes(text.encode("utf-8"))
    if dst.exists():
        dst.unlink()
    env = _env(tmp_path)
    done = subprocess.run([GIT, "config", "-f", str(src), "-z", "--list"], capture_output=True, env=env, timeout=30)
    pairs = []
    if done.returncode == 0:
        for piece in done.stdout.decode("utf-8", "surrogateescape").split("\0"):
            if piece:
                key, _sep, value = piece.partition("\n")
                pairs.append((key, value))
    if not pairs:
        pairs = [("submodule.s.path", "libs/a")]
    for key, value in pairs:
        if subprocess.run([GIT, "config", "-f", str(dst), key, value], capture_output=True, env=env, timeout=30).returncode != 0:
            return None
    return dst.read_bytes().decode("utf-8", "surrogateescape")


def _followable(text):
    paths, state, _cut = gi._submodule_paths(text)
    return state == "ok" and all(gi._path_parts(p) is not None and not gi._NOT_TEXT.search(p) for p in paths)


@pytest.mark.parametrize("text", UNSURE, ids=range(len(UNSURE)))
def test_a_refused_list_written_again_with_gits_command_is_read_whole(tmp_path, text):
    again = _follow_the_advice(tmp_path, text)
    if again is None:
        pytest.skip("git would not write the setting")
    paths, state, cut = gi._submodule_paths(again)
    assert state == "ok" and not cut, repr(again)
    assert sorted(paths) == _git_paths(tmp_path, again)


def test_random_refused_lists_written_again_with_gits_command_are_read_whole(tmp_path):
    cleared = 0
    for seed in (29, 30):
        for text in _texts(300, 0.4, seed):
            paths, state, _cut = gi._submodule_paths(text)
            if state != "unsure":
                continue
            again = _follow_the_advice(tmp_path, text)
            if again is None:
                continue
            got, state2, _cut2 = gi._submodule_paths(again)
            assert state2 == "ok", (repr(text), repr(again))
            assert sorted(got) == _git_paths(tmp_path, again), repr(again)
            cleared += 1
    assert cleared > 40


def test_the_two_unsure_sentences_promise_what_the_advice_does():
    for reason in ("submodule_list_unsure", "submodule_empty_unsure"):
        assert ADVICE in grade.NOT_GRADED_REASONS[reason][1]


def test_the_sentence_for_a_path_that_cannot_be_followed_does_not_promise_the_command():
    words = grade.NOT_GRADED_REASONS["submodule_path_unfollowed"][1]
    assert ADVICE not in words and "only changing the path clears it" in words and "--exclude" in words


@pytest.mark.parametrize("path", ["/etc/x", "\\x", "../x", "a/../b", ".", "./", "//"])
def test_a_path_git_writes_as_it_is_but_this_grade_cannot_follow_is_named_with_the_sentence_that_does_not_promise_the_command(tmp_path, path):
    target = tmp_path / "w"
    done = subprocess.run([GIT, "config", "-f", str(target), "submodule.s.path", path], capture_output=True, env=_env(tmp_path), timeout=30)
    assert done.returncode == 0
    text = target.read_bytes().decode("utf-8")
    assert not _followable(text)                          # git's own command wrote it and it still cannot be followed: the sentence must not say it clears
    paths, state, _cut = gi._submodule_paths(text)
    assert state == "ok" and any(gi._path_parts(p) is None for p in paths)
