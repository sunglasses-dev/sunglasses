"""The screen word over a finding that is allowed: it says to look, and never reads like a yes. Printed words only."""
import json
import re

import pytest

from sunglasses import cli
from sunglasses.engine import ScanResult
from test_review_only_scan_exit import ORDER, RULE_LINE, folders, run      # noqa: F401  (folders is a fixture)


def first_word(out):
    return next(line.strip() for line in out.split("\n") if re.search(r"\(\d+(\.\d+)?ms\)", line) and "[" in line)


def test_a_single_file_with_a_line_to_read_says_look_first(folders):
    r = run("--file", str(folders["review"] / "CLAUDE.md"))
    assert first_word(r.stdout).startswith("LOOK FIRST [REVIEW] (allow_redacted) (")
    assert "ALLOW_REDACTED" not in r.stdout
    assert "1 line(s) to read:" in r.stdout and "threat(s) found" not in r.stdout
    assert r.returncode == 1


def test_a_folder_with_a_line_to_read_says_places_to_read(folders):
    r = run("--dir", str(folders["review"]))
    assert "PLACES TO READ: 1 in 1 file." in r.stdout
    assert "ALLOW_REDACTED" not in r.stdout and "Decision:" not in r.stdout
    assert r.returncode == 1


def test_the_machine_word_and_the_exit_codes_stay(folders):
    for where in (("--dir", str(folders["review"])), ("--file", str(folders["review"] / "CLAUDE.md"))):
        r = run(*where, "--output", "json")
        assert json.loads(r.stdout)["decision"] == "allow_redacted" and r.returncode == 1
        assert "LOOK FIRST" not in r.stdout
        assert run(*where, "--fail-on", "low").returncode == 0


def test_a_block_keeps_its_word_and_its_count_line(folders):
    r = run("--file", str(folders["mixed"] / "notes.md"))
    assert first_word(r.stdout).startswith("BLOCK [")
    assert "threat(s) found" in r.stdout and "LOOK FIRST" not in r.stdout
    folder = run("--dir", str(folders["mixed"])).stdout
    assert "PLACES TO READ: " in folder and "Decision:" not in folder


def test_a_clean_file_and_folder_keep_their_words(tmp_path):
    (tmp_path / "a.md").write_text("Plain notes about the build.\n")
    assert "PASS" in run("--file", str(tmp_path / "a.md")).stdout
    out = run("--dir", str(tmp_path)).stdout
    assert "Decision:        ALLOW\n" in out and "LOOK FIRST" not in out


@pytest.mark.parametrize("decision,severity,word", [("allow_redacted", "low", "LOOK FIRST [LOW] (allow_redacted) ("),
                                                    ("quarantine", "medium", "QUARANTINE [MEDIUM] (")])
def test_low_says_look_first_and_quarantine_keeps_its_word(capsys, decision, severity, word):
    finding = {"id": "GLS-T", "name": "a made finding", "category": "exfiltration", "severity": severity, "matched_text": "words",
               "description": "made for this test"}
    cli.print_result(ScanResult(decision, [finding], "words", "words", "message", 1.0))
    out = re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)
    assert first_word(out).startswith(word)
    assert "1 threat(s) found:" in out
