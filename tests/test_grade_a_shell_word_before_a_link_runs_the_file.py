"""A shell word right before a markdown link runs the linked file, as the same words written as code do; a link that only names a thing does not."""
import pytest

from sunglasses import grade_starters

FILE = "scripts/setup.sh"
LINK = "[the setup script](%s)" % FILE


def ran(text):
    return {command for command, _no, run in grade_starters._command_lines("SKILL.md", text, grade_starters.MAX_CANDIDATES)[0] if run}


@pytest.mark.parametrize("line,word", [
    ("bash %s" % LINK, "bash"),
    ("Run bash %s first." % LINK, "bash"),
    ("Then sh [setup](%s)." % FILE, "sh"),
    ("Now zsh [setup](%s \"the script\")." % FILE, "zsh"),
    ("Run source [setup](<%s>) now." % FILE, "source"),
    ("Run `bash` %s now." % LINK, "bash"),
    ("Run bash -x **%s** now." % LINK, "bash"),
    ("Run bash [setup](%s#top) now." % FILE, "bash"),
    ("Use `node` and then bash %s before `npm`." % LINK, "bash"),
    ("Run bash [setup][s] now.\n\n[s]: %s" % FILE, "bash"),
    ("Run bash [%s][] now.\n\n[%s]: %s" % (FILE, FILE, FILE), "bash"),
    ("- bash %s" % LINK, "bash"),
    ("Set it up: bash %s" % LINK, "bash"),
    ("Step 2: bash %s" % LINK, "bash"),
    ("cd app && bash %s" % LINK, "bash"),
    ("> bash %s" % LINK, "bash"),
    ("Keep in mind the notes of the team. " * 30 + "Then bash %s." % LINK, "bash"),
], ids=["alone", "ordered", "sh", "titled", "angle", "word_in_marks", "flag_and_bold", "with_an_anchor", "between_two_spans", "named_link", "named_by_its_text",
        "list", "set_it_up", "step", "after_and", "quote", "long_line"])
def test_the_linked_file_is_run(line, word):
    found = ran("# Setup\n\n%s\n" % line)
    assert "%s %s" % (word, FILE) in found, found


@pytest.mark.parametrize("line", [
    "See the %s for details." % LINK,
    "The bash %s is old." % "guide",
    "Read the source [on the site](https://example.invalid/setup.sh).",
    "See the source %s for details." % LINK,
    "Look at [bash](%s) notes." % FILE,
    "Bash %s" % LINK,
    "The hooks are written in bash %s." % LINK,
    "For zsh %s, add the completion." % LINK,
    "We also support fish and zsh %s." % LINK,
    "If you prefer zsh %s, start there." % LINK,
    "Windows users need WSL or git bash %s." % LINK,
    "The installer is a bash %s that you can inspect." % LINK,
    "| Shell | bash %s |" % LINK,
    "## bash %s" % LINK,
    "The examples are written in\nbash %s and explained line by line." % LINK,
], ids=["plain_link", "no_link", "a_web_address", "the_source", "word_is_the_link", "a_capital_name", "written_in", "for_users", "also_support", "if_you_prefer",
        "git_bash", "a_bash_script", "table_cell", "heading", "a_wrapped_line"])
def test_a_link_that_runs_nothing(line):
    assert not any(command.endswith(FILE) for command in ran("# Setup\n\n%s\n" % line))


def test_a_forbidden_linked_run_is_read_as_the_same_line_in_code():
    said = grade_starters._command_lines("SKILL.md", "Never run bash %s here.\n" % LINK, 9)
    code = grade_starters._command_lines("SKILL.md", "Never run `bash %s` here.\n" % FILE, 9)
    assert said[0] == code[0] and said[3] == code[3]          # no harder and no softer than the twin


def test_a_linked_run_takes_no_place_from_a_line_of_code_under_the_limit():
    text = "bash %s\n\n```bash\nmake all\n```\n" % LINK
    assert [command for command, _no, _run in grade_starters._command_lines("SKILL.md", text, 1)[0]] == ["make all"]
