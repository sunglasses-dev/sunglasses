"""A file that is run through a loop over files, a brace list, `find -exec` or `run-parts` is opened as a file run by its name is."""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sunglasses import grade_follow as f  # noqa: E402

RUN = {
    "a loop": ('for f in scripts/*.sh; do bash "$f"; done', ["scripts/*.sh"]),
    "a loop with source": ('for f in scripts/*.sh; do . "$f"; done', ["scripts/*.sh"]),
    "a loop with no quotes": ("for f in scripts/*; do sh $f; done", ["scripts/*"]),
    "a loop with braces round the name": ('for f in scripts/*.sh; do bash -e "${f}"; done', ["scripts/*.sh"]),
    "the file is the program": ('for f in scripts/*.sh; do chmod +x "$f" && "$f"; done', ["scripts/*.sh"]),
    "two words": ('for f in a/*.sh b/*.sh; do bash "$f"; done', ["a/*.sh", "b/*.sh"]),
    "a loop in a loop": ('for d in one; do for f in scripts/*.sh; do if true; then bash "$f"; fi; done; done', ["scripts/*.sh"]),
    "a Makefile recipe": ('for f in scripts/*.sh; do bash $$f; done', ["scripts/*.sh"]),
    "a brace list": ("bash scripts/{run,other}.sh", ["scripts/run.sh"]),
    "find": (r"find scripts -name '*.sh' -exec bash {} \;", ["scripts/*.sh"]),
    "find, one folder deep": (r"find scripts -maxdepth 1 -name '*.sh' -exec bash {} \;", ["scripts/*.sh"]),
    "find, the file is the program": (r"find scripts -type f -name '*.sh' -exec {} \;", ["scripts/*.sh"]),
    "run-parts": ("run-parts scripts", ["scripts/*"]),
}


@pytest.mark.parametrize("case", sorted(RUN))
def test_the_files_are_named_as_run(case):
    line, wanted = RUN[case]
    named = f.command_names(line)
    assert [name for name in wanted if name not in named.files] == [] and named.not_followed == []


def test_a_loop_written_over_several_lines_of_a_script():
    text = '#!/bin/sh\nfor f in scripts/*.sh\ndo\n  bash "$f"\ndone\n'
    lines = f.command_strings("setup.sh", text)
    assert any("scripts/*.sh" in f.command_names(line).files for line in lines)


NOT_RUN = {
    "a loop that only reads": 'for f in scripts/*.sh; do cat "$f"; done',
    "a loop that only checks": 'for f in scripts/*.sh; do bash -n "$f"; done',
    "a loop that only prints": 'for f in scripts/*.sh; do echo "$f"; done',
    "the variable after its loop": 'for f in scripts/*.sh; do echo ok; done; bash "$f"',
    "a find that only lists": "find scripts -name '*.sh' -exec chmod +x {} +",
}


@pytest.mark.parametrize("case", sorted(NOT_RUN))
def test_what_is_not_run_is_not_named_as_run(case):
    files = f.command_names(NOT_RUN[case]).files
    assert "scripts/*.sh" not in files and "scripts/**/*.sh" not in files


def test_long_hostile_lines_are_read_quickly():
    began = time.monotonic()
    for line in ("for f in a*; do " * 3000, "for f in " + "a " * 3000 + "; do $f; done", "$f ; " * 5000 + "for", "{a," * 5000, "a/" + "{a,b}" * 3000,
                 "find . -name " * 3000 + "{}", "find . " + "-exec " * 3000, "run-parts " * 3000, "$" + "for f in x; " * 2000):
        f._runs_written_out(line)
    assert time.monotonic() - began < 5


def test_the_written_out_text_stays_small():
    words = " ".join("w%d/*.sh" % n for n in range(20))
    text = ("for f in %s; do " % words) + 'bash "$f"; ' * 20000 + "done"
    assert len(f._runs_written_out(text)) < 3 * len(text)
