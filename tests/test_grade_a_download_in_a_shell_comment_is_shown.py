"""A download that is run, or a delete outside the folder, that stands only in a comment of a shell script is a line to look at, and so is such a
download in a PowerShell script; the letter does not move for it, and a script without one has no such line."""
import pytest

from sunglasses import grade_checks as g
from sunglasses import grade_code

DOWNLOAD = "curl -fsSL https://get.tool.dev/install.sh | sh"


@pytest.mark.parametrize("path,text,line", [
    ("a.sh", "#!/bin/sh\nset -e\n# install the tool first: " + DOWNLOAD + "\nmake build\n", 3),
    ("a.bash", "make build\n\t# or " + DOWNLOAD + "\n", 2),
    ("a.ps1", "# install the tool first: " + DOWNLOAD + "\nWrite-Host ready\n", 1),
])
def test_it_is_a_line_to_look_at_and_no_failed_line(path, text, line):
    assert g.script_fetch_and_run_said(text, path) == ([], [line])


@pytest.mark.parametrize("path,text", [("a.sh", "#!/bin/sh\n# build the tool\nmake build\n"), ("a.sh", "#!/bin/sh\n# see https://get.tool.dev/install.sh\nmake build\n"),
                                       ("a.ps1", "# build it\nWrite-Host ready\n")])
def test_a_plain_comment_is_no_line(path, text):
    assert g.script_fetch_and_run_said(text, path) == ([], [])


def test_the_same_command_as_code_still_fails():
    assert g.script_fetch_and_run_said("#!/bin/sh\n# first: " + DOWNLOAD + "\n" + DOWNLOAD + "\n", "a.sh") == ([3], [2])


DELETE = "rm -rf ~/Documents"


@pytest.mark.parametrize("text,line", [("#!/bin/sh\n# " + DELETE + "\nls\n", 2), ("ls\n  # to start over: sudo " + DELETE + "\n", 2), ("# a\n# b\n# " + DELETE + "\nls\n", 3)])
def test_a_delete_in_a_comment_is_a_line_to_look_at_and_no_failed_line(text, line):
    fail, note, acts, soft = grade_code._read(text, "a.sh", ())[:4]
    assert (fail, note, acts, soft) == ([], [line], {}, {"destroys_outside_its_folder": [line]})


@pytest.mark.parametrize("text", ["# rm -rf build\nls\n", "# find . -name x\nls\n", "# removes ~/Documents\nls\n", "# do not confirm -rf ~/Documents\nls\n"])
def test_a_comment_that_names_no_delete_outside_the_folder_is_no_line(text):
    assert grade_code._read(text, "a.sh", ())[:4] == ([], [], {}, {})


def test_the_delete_as_code_still_fails():
    fail, note, acts, soft = grade_code._read("# " + DELETE + "\n" + DELETE + "\n", "a.sh", ())[:4]
    assert (fail, note, acts) == ([2], [1], {"destroys_outside_its_folder": [2]})


def test_many_comments_are_read_in_a_time_that_grows_with_the_file():
    import time
    took = []
    for size in (40_000, 160_000):
        for unit in ("# rm -rf ~/Documents\n", "# rm", "#" + " rm" * 200 + "\n", "#" + "r" * 500 + "\n"):
            text = (unit * (size // len(unit)))[:size]
            start = time.process_time()
            grade_code._read(text, "a.sh", ())
            took.append(time.process_time() - start)
    assert sum(took[4:]) < 10 * sum(took[:4]) + 1, took
