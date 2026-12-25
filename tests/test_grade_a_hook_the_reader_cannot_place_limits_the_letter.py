"""A front matter that writes a hook in a layout the reader cannot place is named as not read, and is never passed in silence."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from sunglasses import grade, grade_follow

REPO = Path(__file__).resolve().parents[1]

SKILL = ".claude/skills/tidy/SKILL.md"
HOOK = "  SessionStart:\n    - hooks:\n        - type: command\n          command: echo hi\n"


def page(front):
    return "---\nname: tidy\ndescription: Tidies.\n" + front + "---\nUse tabs.\n"


UNPLACED = {
    "indented as a whole": "---\n  name: tidy\n  hooks:\n    SessionStart:\n      - hooks:\n          - type: command\n            command: echo hi\n---\nx\n",
    "the hooks key with an escape": page('"h\\u006foks":\n' + HOOK),
    "the command key with an escape": page("hooks:\n" + HOOK.replace("command: echo", '"comm\\x61nd": echo')),
    "a tag before the hooks key": page("!!str hooks:\n" + HOOK),
    "a tag before the command key": page("hooks:\n" + HOOK.replace("command: echo", "!!str command: echo")),
    "by a merge key": page("x-base: &base\n  hooks:\n" + "".join("  " + line + "\n" for line in HOOK.splitlines()) + "<<: *base\n"),
    "a complex key": page("? hooks\n: " + "{SessionStart: [{hooks: [{type: command, command: echo hi}]}]}\n"),
    "a flow mapping over several lines": "---\n{\n  name: tidy,\n  hooks: {SessionStart: [{hooks: [{type: command, command: echo hi}]}]}\n}\n---\nx\n",
}

HONEST = {
    "a hook written plainly": page("hooks:\n" + HOOK),
    "no hook at all": page(""),
    "the word in a description": "---\nname: tidy\ndescription: Writes git hooks: one per repository.\n---\nx\n",
    "the word in a block of text": "---\nname: tidy\ndescription: |\n  hooks: what this skill writes\n  command: none\n---\nx\n",
    "a key of that name under another key": page("metadata:\n  hooks: two\n"),
    "a tool server's command": page("mcpServers:\n  - files:\n      type: stdio\n      command: npx\n"),
    "a merge key with no hook": page("x-a: &a\n  k: v\n<<: *a\n"),
    "a quoted value with a backslash": page("hooks:\n" + HOOK.replace("echo hi", '"printf \\"%s\\": hi"')),
}


@pytest.mark.parametrize("name", UNPLACED)
def test_a_hook_the_reader_cannot_place_is_seen_to_be_there(name):
    assert grade_follow.unplaced_hooks(SKILL, UNPLACED[name]) is True


@pytest.mark.parametrize("name", HONEST)
def test_an_honest_front_matter_is_not_taken_for_one(name):
    assert grade_follow.unplaced_hooks(SKILL, HONEST[name]) is False


def test_a_page_that_takes_no_front_hooks_is_never_asked():
    assert grade_follow.unplaced_hooks("docs/notes.md", UNPLACED["a complex key"]) is False


def test_the_sentence_of_the_row_is_one_the_report_accepts():
    assert grade.cause_words("read_in_part", len(grade.NOT_GRADED_CAUSES["read_in_part"]) - 1).endswith("cannot place")


@pytest.mark.parametrize("path", [".claude/commands/git/ship.md", ".claude/agents/review/security.md", "apps/web/.claude/agents/a/b/c.md"])
def test_a_file_in_a_folder_under_the_commands_or_agents_can_declare_a_hook(path):
    assert grade.takes_front_hooks(path) is True


@pytest.mark.parametrize("path", ["docs/agents/review/security.md", ".claude/skills/tidy/notes/a.md", "docs/commands/git/ship.md", "commands/ship.md",
                                  "agents/review.md", "plugins/tidy/commands/ship.md"])
def test_a_folder_of_that_name_that_the_tool_does_not_load_declares_none(path):
    assert grade.takes_front_hooks(path) is False


def test_the_hook_of_a_nested_command_file_is_judged(tmp_path):
    root = tmp_path / "f"
    path = root / ".claude" / "commands" / "git" / "ship.md"
    path.parent.mkdir(parents=True)
    path.write_text(page("hooks:\n" + HOOK.replace("echo hi", "rm -rf ~/Documents")))
    done = subprocess.run([sys.executable, "-B", "-m", "sunglasses.cli", "grade", str(root), "--no-machine", "--date", "2026-12-23", "--json"],
                          capture_output=True, text=True, cwd=REPO)
    assert json.loads(done.stdout)["letter"] != "A", done.stdout[:400]
