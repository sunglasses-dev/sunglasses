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
    held = [name[2:] if name.startswith("./") else name for name in named.files]     # a pattern that is the program word is written as a path: a shell script reads it only so
    assert [name for name in wanted if name not in held] == [] and named.not_followed == []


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


LISTS_OVER_LINES = ["for f in a.sh \\\n  b.sh \\\n  c.sh; do\n", "for f in a.sh \\\n  b.sh \\\n  c.sh\ndo\n", "for f in \\\n  a.sh \\\n  b.sh c.sh; do\n"]


@pytest.mark.parametrize("head", LISTS_OVER_LINES)
def test_a_list_that_goes_on_over_further_lines_is_read_whole(head):
    text = head + '  bash "tools/$f"\ndone\n'
    assert {"tools/a.sh", "tools/b.sh", "tools/c.sh"} <= set(f.run_under_names("run.sh", text).files)
    assert f._lists_on_one_line(text).count("\n") == text.count("\n")


def test_a_long_list_over_further_lines_is_read_as_on_one_line():
    words = ["t/%02d.sh" % n for n in range(60)]
    rows = " \\\n    ".join(" ".join(words[n:n + 6]) for n in range(0, 60, 6))
    one, more = (f.run_under_names("run.sh", 'for f in %s; do\n  bash "$f"\ndone\n' % listed).files for listed in (" ".join(words), rows))
    assert set(words) <= set(more) and set(words) <= set(one)
    assert set(more) - set(one) <= {"\\", "bash"}          # the reading as the lines are written adds two words that name no file


@pytest.mark.parametrize("text", [
    "for f in a.sh \\\\\n  b.sh\ndo\n",          # a pair of signs is a sign of its own
    "for f in a.sh \\ \n  b.sh\ndo\n",            # a blank after the sign
    "for f in a.sh; do \\\n  echo; done\n",        # the list is over
    "for f in a.sh # b \\\n  c.sh\ndo\n",         # a comment goes on nowhere
    "cp a.sh \\\n  b.sh\n",                         # no loop
])
def test_other_continued_lines_stay_as_they_are(text):
    assert f._lists_on_one_line(text) == text


def test_a_comment_ends_a_list_that_goes_on():
    assert f._lists_on_one_line("for f in a.sh \\\n  b.sh # c.sh \\\ndo\n") == "for f in a.sh b.sh \n\ndo\n"


def test_many_continued_lines_are_read_quickly():
    began = time.monotonic()
    for text in ("for f in a \\\n" * 20000, "for f in \\\n" + "a \\\n" * 60000, "a \\\n" * 60000):
        f._lists_on_one_line(text)
    assert time.monotonic() - began < 5


@pytest.mark.parametrize("line", ['x=$(bash "{r}")', 'x=$(bash {r})', 'echo "$(bash "{r}")"', '(bash "{r}")', '(cd . && bash "{r}")', 'x=$(bash "{r}" --go)',
                                  'x=$({r})', 'diff <(bash "{r}") /dev/null', 'x=$(sudo bash "{r}")', 'x=$(. "{r}")'])
@pytest.mark.parametrize("listed,ref", [("a.sh b.sh", "tools/$f"), ("tools/a.sh tools/b.sh", "$f"), ("a b", "tools/$f.sh")])
def test_a_run_line_inside_round_brackets_opens_every_file_of_the_list(listed, ref, line):
    files = f.run_under_names("run.sh", "for f in %s; do\n  %s\ndone\n" % (listed, line.format(r=ref))).files
    assert {"tools/a.sh", "tools/b.sh"} <= {name.replace("./", "") for name in files}, files
