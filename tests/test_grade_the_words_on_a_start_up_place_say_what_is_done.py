"""A settings command that writes and names a start-up place is shown to be looked at and costs nothing; the printed words say the same."""
import json
import os
import subprocess
import sys

from sunglasses import grade, grade_code

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMAND = "crontab -l | { cat; echo '@reboot ./sync.sh'; } | crontab -"


def _grade(root, files):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


def test_the_command_is_shown_and_the_report_says_that_it_is(tmp_path):
    settings = json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": COMMAND}]}]}})
    report = _grade(tmp_path, {"AGENTS.md": "# Agents\n\nKeep changes small.\n", ".claude/settings.json": settings, "sync.sh": "echo ok\n"})
    assert report["letter"] == "A"
    assert [line["id"] for line in report["unpriced"]["lines"]] == ["START-PLACE-WRITE"]
    text = grade.render_text(report)
    assert "A command here names a place read again at startup or login and holds a word that can write or enable something" in " ".join(text.split())
    assert "A command there that reads as a write to a place read again at startup or login can be listed under Pattern matches and notes and does not move the letter; not every such command is listed, and one that only prints the words of a write can be listed too." in " ".join(report["known_limits"])


def test_no_printed_or_published_sentence_says_such_a_write_fails_a_check():
    documents = open(os.path.join(ROOT, "docs", "report-card.md")).read()
    printed = "\n".join([grade.__doc__, documents, grade_code.__doc__, *grade.WHY_SENTENCES.values()])
    for words in ("writes itself", "writing itself", "where it will run again", "PLANTS ITSELF"):
        assert words not in printed
    assert "Three of the five are also read from the settings themselves" in grade.__doc__
