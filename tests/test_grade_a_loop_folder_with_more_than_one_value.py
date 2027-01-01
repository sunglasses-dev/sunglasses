"""A loop over a folder that a variable holds (`D=tools; for f in "$D"/*.sh`). Where the script gives the variable more than one value, every one is
written out, so the files are followed. The values written do not tell what it holds at the run (no list of the ways to set a name is complete), so the
loop is also read as it is written, and the row for a name that only the run knows stays."""
import pathlib
import sys
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sunglasses import grade_follow  # noqa: E402

LOOP = 'for f in "$D"/*.sh; do bash "$f"; done'
AS_WRITTEN = 'bash "$f"'

# (what stands before the loop, the values written out)
GIVEN = {
    "plain": ("D=tools", ["tools"]),
    "subshell": ("D=tools\n(D=clean)", ["tools", "clean"]),
    "one_command": ("D=tools\nD=clean true", ["tools"]),
    "function_never_run": ("D=tools\nf() {\nD=clean\n}", ["tools", "clean"]),
    "if_false": ("D=tools\nif false; then\nD=clean\nfi", ["tools", "clean"]),
    "behind_or": ("D=tools\ntrue || D=clean", ["tools", "clean"]),
    "in_a_pipe": ("D=tools\nD=clean | true", ["tools", "clean"]),
    "in_a_text": ("D=tools\necho 'D=clean'", ["tools"]),
    "in_a_here_document": ("D=tools\ncat >/dev/null <<X\nD=clean\nX", ["tools", "clean"]),
    "export_later": ("D=clean\nexport D=tools", ["clean", "tools"]),
    "after_the_folder_changed_to_the_script": ('cd "$(dirname "$0")"\nD=tools', ["tools"]),
}
# set a way that is not a plain assignment
ANOTHER_WAY = {
    "read": "D=clean\nread -r D <<< tools",
    "read_array": "D=clean\nIFS=, read -r a D <<< a,tools",
    "printf_v": "D=clean\nprintf -v D tools",
    "printf_v_indirect": 'D=clean\nn=D\nprintf -v "$n" tools',
    "appended": "D=too\nD+=ls",
    "default": "D=clean\nunset D\n: ${D:=tools}",
    "for_name": "D=clean\nfor D in tools; do :; done",
    "sourced": "D=clean\n. ./env",
    "eval": "D=clean\neval 'D=tools'",
    "command_output": 'D=clean\nD="$(echo tools)"',
    "positional": "D=clean\nset -- tools\nD=$1",
    "in_a_condition": "D=clean\nif true; then D=$(echo tools); fi",
    "in_a_case": "D=clean\ncase x in x) D=$(echo tools) ;; esac",
    "by_a_function": "D=clean\ng() {\n  D=$(echo tools)\n}\ng",
    "only_in_a_condition": "if false; then\nD=clean\nfi",
    "only_behind_or": "true || D=clean",
    "only_in_a_here_document": "cat >/dev/null <<X\nD=clean\nX",
}


@pytest.mark.parametrize("case", sorted(GIVEN))
def test_every_value_is_written_out_and_the_loop_stays_as_written(case):
    before, values = GIVEN[case]
    got = grade_follow._loops_written_out(before + "\n" + LOOP)
    assert all("bash %s/*.sh" % value in got for value in values), got
    assert AS_WRITTEN in got, got


@pytest.mark.parametrize("case", sorted(ANOTHER_WAY))
def test_a_value_set_another_way_keeps_the_loop_as_written(case):
    got = grade_follow._loops_written_out(ANOTHER_WAY[case] + "\n" + LOOP)
    assert AS_WRITTEN in got and "/*.sh ; " in got, got


def test_a_loop_with_no_variable_is_read_as_before():
    got = grade_follow._loops_written_out("for f in tools/*.sh; do bash \"$f\"; done")
    assert "bash tools/*.sh" in got and AS_WRITTEN not in got, got


def test_a_loop_that_may_run_again_takes_the_values_given_after_it():
    got = grade_follow._loops_written_out("D=clean\nfor i in 1 2; do\n" + LOOP + "\nD=tools\ndone")
    assert "bash clean/*.sh" in got and "bash tools/*.sh" in got, got


def test_a_path_built_around_the_name_keeps_its_line_too():
    got = grade_follow._loops_written_out('D=clean\nread -r D\nfor n in post; do bash "tools/$n.sh"; done\nfor f in "$D"/*.sh; do bash "$f"; done')
    assert "bash tools/post.sh" in got and AS_WRITTEN in got, got


@pytest.mark.parametrize("body", [';', ' "\\', 'read ', '( ', 'D1=x\n', ' #', '<<A\n'])
def test_a_long_hostile_text_is_read_in_time(body):
    head = "".join("D%d=tools\n" % i for i in range(20))
    loops = "".join('for f in "$D%d"/*.sh; do bash $f; done\n' % i for i in range(20))
    for size in (30_000, 200_000):
        text = head + body * (size // len(body)) + "\n" + loops
        start = time.perf_counter()
        grade_follow._loops_written_out(text)
        assert time.perf_counter() - start < 10
