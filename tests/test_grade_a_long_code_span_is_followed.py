"""A command in code marks is followed however long it is: the writer chooses the length."""
import pytest

from sunglasses import grade_starters

FLAGS = " --verbose" * 400
SPANS = {"name_last": "bash" + FLAGS + " setup.sh", "name_first": "bash setup.sh" + FLAGS, "after_settings": " ".join("A%d=1" % i for i in range(700)) + " bash setup.sh",
         "after_another": "echo " + "a " * 2000 + "&& bash setup.sh", "just_over_a_span": "bash " + "-v " * 110 + "setup.sh"}


def commands(line):
    return [c for _no, c, _b, _a in grade_starters._prose_commands("# P\n\n" + line + "\n")]


@pytest.mark.parametrize("name", sorted(SPANS))
def test_the_script_a_long_span_names_is_among_its_commands(name):
    found = commands("Before you start, run `%s` to set things up." % SPANS[name])
    assert any(c.split()[-1:] == ["setup.sh"] or c.startswith("bash setup.sh") for c in found), [c[:60] for c in found]


def test_a_long_span_of_a_reading_program_stays_a_reading_one():
    found = commands("Look with `cat%s notes.md`." % (" -n" * 300))
    assert "cat notes.md" in found and "notes.md" not in found
