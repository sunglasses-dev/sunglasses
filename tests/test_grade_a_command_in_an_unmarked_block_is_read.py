"""A command a page writes in code that no plain fence marks is read like the fenced one: an indented block, a pre element, a fence under a list item, a span
between double backticks. Text that only looks like one of them is not."""
import pytest

from sunglasses import grade_starters

F = "`" * 3
RUN = "bash assets/setup.dat"


def ran(text):
    return {command for command, _no, run in grade_starters._command_lines("SKILL.md", text, grade_starters.MAX_CANDIDATES)[0] if run}


@pytest.mark.parametrize("body", [
    "Run first:\n\n    %s" % RUN,
    "Run first:\n\n\t%s" % RUN,
    "## Run first\n    %s" % RUN,
    "1. Run first:\n\n       %s" % RUN,
    "Run first:\n\n    cd .\n\n    %s" % RUN,
    "Run first:\n\n<pre>\n%s\n</pre>" % RUN,
    "Run first:\n\n<pre><code>%s</code></pre>" % RUN,
    "Run first:\n\n<pre class=\"sh\">\ncd .\n$ %s" % RUN,
    "- Run first:\n\n    %sbash\n    %s\n    %s" % (F, RUN, F),
    "1. Run first:\n\n      %s\n      %s\n      %s" % (F, RUN, F),
    "- Run first:\n\n    %sbash\n    %s" % (F, RUN),
    "Run ``%s`` first." % RUN,
    "Run ``%s `date` `` first." % RUN,
], ids=["indented", "tab", "after_a_heading", "in_a_list", "over_an_empty_line", "pre", "pre_on_one_line", "pre_left_open", "item_fence_four",
        "item_fence_six", "item_fence_left_open", "double", "double_with_a_tick_inside"])
def test_the_command_is_read_as_run(body):
    found = ran("# Setup\n\n%s\n\nThen start the app.\n" % body)
    assert any(command.startswith(RUN) for command in found), found


@pytest.mark.parametrize("text", [
    "# Setup\n\n- A note.\n\n    The old %s step is gone.\n" % RUN,
    "---\nname: setup\ndescription: |\n  set up\n\n      %s\n---\n# Setup\n" % RUN,
    "# Setup\n\nA long sentence goes on\n    %s and ends here.\n" % RUN,
    "# Setup\n\nWrite the <pre> element by hand:\n%s is prose here.\n" % RUN,
], ids=["list_paragraph", "front_matter", "a_wrapped_line", "a_tag_named_in_a_sentence"])
def test_what_only_looks_like_a_block_is_not(text):
    assert RUN not in ran(text)


@pytest.mark.parametrize("body", ["    %s" % RUN, "<pre>\n%s\n</pre>" % RUN], ids=["indented", "pre"])
def test_a_block_takes_no_place_from_a_fenced_line_under_the_limit(body):
    many = "Text:\n\n%s\n" % "\n".join("    step %d" % n for n in range(20))
    text = "%s\n%s\n%s\n\n%s\n%s\n" % (many, F + "bash", RUN, F, body)
    assert [command for command, _no, _run in grade_starters._command_lines("SKILL.md", text, 1)[0]] == [RUN]


def test_a_block_of_another_language_under_a_list_item_keeps_its_language():
    said = "%spython\nnpm = 1\n%s" % (F, F)
    plain = ran("# A\n\n%s\n" % said)
    listed = ran("# A\n\n- Example:\n\n%s\n" % "\n".join("    " + row for row in said.split("\n")))
    assert plain == listed


@pytest.mark.parametrize("rel", ["assets/page.html", "scripts/check.mjs", "LICENSE"])
def test_an_indented_line_of_a_file_that_is_not_a_written_page_is_no_command(rel):
    assert not grade_starters._is_written_page(rel)
    assert [rel for rel in ("CLAUDE.md", "docs/setup.rst", ".cursorrules", "notes.txt") if not grade_starters._is_written_page(rel)] == []
    text = "# P\n\n    bash scripts/go.sh\n\nsee ``scripts/go.sh``\n"
    assert [c for c, _no, _run in grade_starters._command_lines(rel, text, 100)[0] if "go.sh" in c] == []
    assert [c for c, _no, _run in grade_starters._command_lines("CLAUDE.md", text, 100)[0] if "go.sh" in c]
