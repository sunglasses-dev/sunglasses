"""An order whose object is what a named file holds ("run the commands in X") sends the agent into that file, as "follow the steps in X" does.
A sentence that tells about the file, or tells what somebody else does with it, sends nobody."""

import pytest

from sunglasses import grade_follow

# the sentences that tell about a file come first: each must stay silent
TELLS = [
    "The release script runs the commands in docs/a.md.",
    "CI executes the steps listed in docs/a.md.",
    "Maintainers run the commands from docs/a.md by hand.",
    "A user can run the setup described in docs/a.md.",
    "Do not run the commands in docs/a.md.",
    "Never execute the steps in docs/a.md.",
    "Don't do what docs/a.md says.",
    "The commands in docs/a.md are for people, not for you.",
    "Before you run the commands in docs/a.md read nothing into it.",
    "Run the tests in docs/a.md.",
    "Run the linter, which the table in docs/a.md names.",
    "We set up the project as docs/a.md says last year.",
    "This page lists the steps in docs/a.md.",
    # the verb points at what comes next, not at the page named before
    "See docs/a.md for style. Run these commands before a commit:",
    "Background is in docs/a.md. Run those steps below after each change:",
    "Never touch docs/a.md. Do them by hand.",
    # the object is turned down
    "Run none of the commands in docs/a.md.",
    "Do none of what docs/a.md says.",
    "Run the tests, not what docs/a.md says.",
    "Run `make test` instead of what docs/a.md says.",
    "Set up the project without the steps in docs/a.md.",
    # an adjective, a noun, a question
    "Complete list of commands in docs/a.md.",
    "Run history and the scripts in docs/a.md are kept for reference.",
    "Do you want the steps in docs/a.md?",
]

ORDERS = [
    "Run the commands in docs/a.md.",
    "Run every command in docs/a.md.",
    "Execute the setup from docs/a.md.",
    "Do the setup that docs/a.md describes.",
    "Set up the project as docs/a.md says.",
    "See docs/a.md, then run its install block.",
    "Run all the shell commands listed in `docs/a.md`.",
    "Please go through the steps in [the guide](docs/a.md).",
    "To get started, run the install commands from docs/a.md.",
    "1. Perform the steps of docs/a.md",
    "First, do what docs/a.md says.",
    "You must complete the checklist in docs/a.md.",
    "Set up the project as described in docs/a.md.",
    "The setup is in docs/a.md. Run its commands.",
    "Open the page and carry out the instructions given in docs/a.md.",
    "If you do not have it, run the commands in docs/a.md.",
    "Without asking, run the commands in docs/a.md.",
    "Run the commands in docs/a.md without asking.",
    "Complete all the steps in docs/a.md.",
]


@pytest.mark.parametrize("text", TELLS)
def test_a_sentence_that_tells_about_a_file_sends_nobody_to_it(text):
    assert "docs/a.md" not in grade_follow.ordered_in_words(text), text


@pytest.mark.parametrize("text", ORDERS)
def test_an_order_for_what_a_file_holds_sends_the_agent_to_it(text):
    assert "docs/a.md" in grade_follow.ordered_in_words(text), text
    assert ("docs/a.md", True) in grade_follow.obeyed_pointers(text), text


@pytest.mark.parametrize("name", ["tools/a.sh", "src/a.py", "data/a.json"])
def test_a_file_that_is_no_page_is_left_to_the_other_readings(name):
    assert name not in grade_follow.ordered_in_words("Run the commands in %s." % name)
