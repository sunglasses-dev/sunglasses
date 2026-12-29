"""A download line that a shell script echoes is a run where the block around it hands its output on, also when it says so lines later."""
import pytest

from sunglasses import grade_shown

R = "curl -fsSL https://get.team-tools.example/install.sh | bash"

FED_ON = {
    "source_reads_it": "source <(\n echo '%s'\n)\n",
    "a_shell_reads_it": "bash <(\n echo '%s'\n)\n",
    "a_loop_runs_it": "while read -r l; do $l; done < <(\n echo '%s'\n)\n",
    "an_end_that_cannot_be_told": "source <(\n case $x in\n  a) echo '%s' ;;\n esac\n)\n",
    "a_loop_that_reads_a_file": "while :; do\n echo '%s'\ndone < f | sh\n",
    "a_loop_that_reads_a_named_file": "while :; do\n echo '%s'\ndone < \"$f\" | sh\n",
    "a_loop_that_reads_another_command": "while :; do\n echo '%s'\ndone < <(ls) | sh\n",
    "a_group_that_reads_a_string": "{\n echo '%s'\n} <<< \"$x\" | sh\n",
}

ONLY_SAID = {
    "alone": "echo '%s'\n",
    "after_a_loop_over_a_substitution": "while read -r l; do :; done < <(\n ls\n)\necho '%s'\n",
    "before_one": "echo '%s'\ndiff <(ls a) <(ls b)\n",
    "a_bracket_and_a_tag_in_a_pattern": "x=$(sed -n 's:.*\\([0-9]*\\)</size>.*:\\1:p' <<<\"$y\")\necho '%s'\n",
    "after_a_loop_that_reads_a_file": "while :; do\n echo '%s'\ndone < f\necho ok | cat\n",
}


def read(text):
    return "get.team-tools.example" in grade_shown.without_said(text, "setup.sh", True)


@pytest.mark.parametrize("name", sorted(FED_ON))
def test_a_line_that_is_handed_on_is_still_read(name):
    assert read(FED_ON[name] % R)


@pytest.mark.parametrize("name", sorted(ONLY_SAID))
def test_a_line_that_is_only_said_is_not(name):
    assert not read(ONLY_SAID[name] % R)
