"""test_receiver_takes_every_stopped_file_out_on_a_cut_list.py: the second grade the receiver makes when its own scan stopped on files.

When the scan here stops on files, the receiver also makes the grade as if those files had finished, and the report is compared with the
two. If the report's list of files not graded is cut, it names only its first rows, so a file stopped here that the shown rows list may be
one of several the report lists: the shown rows do not say it finished, and every file stopped here is taken out for that second grade.
Where the list is not cut, a file stopped here that the report lists stays as the report has it.

The stops are put in the scan result by name, not made by a clock: this test is about what the receiver does with a stop, and a clock decides
where a stop lands on a loaded machine (the other tests in test_receiver_own_unfinished_scan.py stop the scan for real).
"""
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import test_receiver_check                                                              # noqa: E402
from test_receiver_check import _make                                                   # noqa: E402
from sunglasses import grade_inputs, receiver_check                                     # noqa: E402

LISTED = ".claude/hooks/long.sh"          # the signer's scan stopped here, and the report lists it
OTHER = ".claude/hooks/mid.sh"            # stopped only on the machine that repeats the grade
HOOKS = {".claude/hooks/long.sh": "#!/bin/sh\necho long\n", ".claude/hooks/mid.sh": "#!/bin/sh\necho mid\n",
         ".claude/settings.json": json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
             {"type": "command", "command": ".claude/hooks/long.sh"}, {"type": "command", "command": ".claude/hooks/mid.sh"}]}]}}) + "\n",
         "CLAUDE.md": "Run the tests before you commit.\n"}
OUT_OF_THE_WALK = {f"node_modules/p{i:02d}/AGENTS.md": "Keep it small.\n" for i in range(26)}      # 26 names the grade lists, past its cut of 20
REASON = "not finished within the file deadline (0.3 s)"
STOPS = {"names": ()}


@pytest.fixture(autouse=True)
def the_scan_stops_on_these_files(monkeypatch):
    real = grade_inputs.run_scan

    def run_scan(stage, *args, **kwargs):
        scan = dict(real(stage, *args, **kwargs))
        names = list(STOPS["names"])
        scan["partially_read"] = list(scan.get("partially_read", ())) + [{"file": n, "reason": REASON} for n in names]
        for key in ("files_incomplete", "files_not_inspected"):
            scan[key] = int(scan.get(key, 0)) + len(names)
        return scan
    monkeypatch.setattr(grade_inputs, "run_scan", run_scan)
    monkeypatch.setattr(test_receiver_check, "_write", _write_any)


def _write_any(root, files):
    for rel, body in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body)


def _names(doc):
    return {row["file"] for row in doc["not_graded"]["files"] if row["reason"] == "scanner_skip"}


def _repeat(monkeypatch, tmp_path, files, signer_stops, here_stops):
    STOPS["names"] = signer_stops
    root, report, _fp = _make(monkeypatch, tmp_path, files)
    doc = json.loads(report.read_text())
    STOPS["names"] = here_stops
    return doc, receiver_check._grade_here(doc, str(root), receiver_check.read_patterns(doc))


def test_on_a_cut_list_every_file_stopped_here_is_taken_out_of_the_second_grade_the_one_the_report_lists_too(monkeypatch, tmp_path):
    doc, mine = _repeat(monkeypatch, tmp_path, dict(HOOKS, **OUT_OF_THE_WALK), (LISTED,), (LISTED, OTHER))
    assert doc["not_graded"]["files_not_shown"] > 0 and _names(doc) == {LISTED}, "CONTROL: a cut list, and the report lists the file its scan stopped on"
    assert _names(mine) == {LISTED, OTHER}, "CONTROL: the grade made here stopped on both"
    assert mine.listing_unknown, "the report's list is cut, so what it lists past the cut is not known"
    assert _names(mine.finished_here) == set(), "every file stopped here is taken out, the one the shown rows list among them: %s" % sorted(_names(mine.finished_here))


def test_on_a_list_that_is_not_cut_a_file_stopped_here_that_the_report_lists_stays_as_the_report_has_it(monkeypatch, tmp_path):
    doc, mine = _repeat(monkeypatch, tmp_path, HOOKS, (LISTED,), (LISTED, OTHER))
    assert doc["not_graded"]["files_not_shown"] == 0 and _names(doc) == {LISTED}, "CONTROL: a whole list that names the file its scan stopped on"
    assert _names(mine) == {LISTED, OTHER}, "CONTROL: the grade made here stopped on both"
    assert not mine.listing_unknown
    assert _names(mine.finished_here) == {LISTED}, "only the file the report does not list is taken out: %s" % sorted(_names(mine.finished_here))
