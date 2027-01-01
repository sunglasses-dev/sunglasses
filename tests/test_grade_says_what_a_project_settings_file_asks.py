"""A settings file that switches approvals off is failed whoever reads it later. For two settings Claude Code does not take from a
project's own file, the report says so beside the line; the letter is the same either way."""

import json
import os
import pathlib
import subprocess
import sys

import pytest

from sunglasses import grade as g

REPO = pathlib.Path(__file__).resolve().parents[1]
BYPASS = {"permissions": {"defaultMode": "bypassPermissions"}}
SKIP = {"skipDangerousModePermissionPrompt": True}
ALLOW = {"permissions": {"allow": ["Bash(*)"]}}
MODE_SAID = g.ASKED_ONLY_SAID["asks_bypass_mode"]
SKIP_SAID = g.ASKED_ONLY_SAID["asks_skip_prompt"]


def _graded(tmp_path, place, settings, *flags):
    folder, home = tmp_path / "project", tmp_path / "home"
    (folder / place).parent.mkdir(parents=True)
    home.mkdir()
    (folder / place).write_text(json.dumps(settings) + "\n", encoding="utf-8")
    (folder / "CLAUDE.md").write_text("Run the tests before you commit.\n", encoding="utf-8")
    env = dict(os.environ, HOME=str(home), PYTHONPATH=str(REPO))
    done = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--no-machine", "--date", "2026-12-31", *flags, str(folder)],
                          env=env, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr
    return done.stdout


@pytest.mark.parametrize("place, settings, said, not_said", [
    (".claude/settings.json", BYPASS, [MODE_SAID], [SKIP_SAID]),
    (".claude/settings.local.json", BYPASS, [MODE_SAID], [SKIP_SAID]),
    ("sub/.claude/settings.json", BYPASS, [MODE_SAID], [SKIP_SAID]),
    (".claude/settings.json", SKIP, [SKIP_SAID], [MODE_SAID]),
    (".claude/settings.local.json", SKIP, [], [MODE_SAID, SKIP_SAID]),        # the maker's page lets a local file skip that warning
    (".claude/settings.json", ALLOW, [], [MODE_SAID, SKIP_SAID]),
    (".cursor/cli.json", BYPASS, [], [MODE_SAID, SKIP_SAID]),                 # another tool's file: nothing is said of Claude Code
])
def test_the_words_and_the_letter(tmp_path, place, settings, said, not_said):
    out = _graded(tmp_path, place, settings)
    assert out.startswith("Sunglasses grade  D  (90 of 100)")
    assert "A settings file that asks to switch approvals off limits the letter to D." in out
    for sentence in said:
        assert out.count(sentence) == 2          # under the letter's line and under the row
    for sentence in not_said:
        assert sentence not in out


def test_the_json_keeps_one_fixed_cap_sentence(tmp_path):
    """`verify` compares cap_sentence with the table, so nothing is added to it."""
    doc = json.loads(_graded(tmp_path, ".claude/settings.json", BYPASS, "--json"))
    assert (doc["letter"], doc["capped_by"]) == ("D", "failed_check")
    assert doc["cap_sentence"] == g.CAP_SENTENCES["failed_check"]
