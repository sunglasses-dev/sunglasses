"""test_receiver_cut_names.py: a name that carries two reasons never has its rows split by the cut of the not-graded list.

The grade shows the first rows of the list and says how many names it left out. When one name's two rows would fall either side of the
cut, both go below it, so the count of names left out is never 0 while a row is left out, and the receiver reads the report back.
"""
import json
import pathlib
import shutil
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_receiver_check import FILES, _compare, _make, _verify                  # noqa: E402
from sunglasses import grade, grade_inputs, receiver_check                        # noqa: E402

LONG_LINE_SCRIPT = "#!/bin/sh\necho " + "a" * 4100 + "\n"                          # a line the reader cuts: one reason, made by a check


def _skip_the_script(monkeypatch):
    """The scan also declines the script: a second reason for the same name."""
    real = grade_inputs.run_scan

    def declining(stage, *a, **k):
        doc = real(stage, *a, **k)
        doc["skipped"] = [*doc.get("skipped", []), {"file": ".claude/hooks/a.sh", "reason": "stopped for this row"}]
        return doc
    monkeypatch.setattr(grade_inputs, "run_scan", declining)


def _two_reasons_across_the_cut(monkeypatch, tmp_path, cap):
    monkeypatch.setattr(grade, "MAX_NOT_GRADED_SHOWN", cap)
    _skip_the_script(monkeypatch)
    files = {**FILES, ".claude/hooks/0.sh": "#!/bin/sh\necho a\n", ".claude/hooks/a.sh": LONG_LINE_SCRIPT}
    return _make(monkeypatch, tmp_path, files, "--exclude", ".claude/hooks/0.sh")


def test_the_cut_never_falls_between_two_rows_of_one_name_and_the_receiver_reads_the_report_back(monkeypatch, tmp_path):
    root, report, fp = _two_reasons_across_the_cut(monkeypatch, tmp_path, 2)
    doc = json.loads(report.read_text())["not_graded"]
    names = [f["file"] for f in doc["files"]]
    rows = [(f["file"], f["reason"]) for f in doc["files"]]
    assert len(set(n for n, _r in rows)) == len(rows) or doc["files_not_shown"] >= 1       # a row left out means a name left out
    assert doc["files_not_shown"] >= 1 and ".claude/hooks/a.sh" not in names              # both rows of the name are below the cut
    result = _compare(report, root)
    assert result.code in (receiver_check.MATCH, receiver_check.LIMIT), result.lines
    assert "does not agree" not in "\n".join(result.lines)


@pytest.mark.parametrize("cap", [1, 2, 3, 4])
def test_the_report_of_every_cut_position_is_read_back_by_the_receiver_and_by_the_command(monkeypatch, tmp_path, cap):
    root, report, fp = _two_reasons_across_the_cut(monkeypatch, tmp_path, cap)
    assert _compare(report, root).code in (receiver_check.MATCH, receiver_check.LIMIT)
    copy = tmp_path / "copy"
    shutil.copytree(root, copy, symlinks=True)
    code, out = _verify(monkeypatch, report, copy, fp)
    assert code in (0, 3) and "The folder was not compared" not in out


def test_a_report_that_hides_a_row_and_says_no_name_is_hidden_is_refused(monkeypatch, tmp_path):
    root, report, fp = _two_reasons_across_the_cut(monkeypatch, tmp_path, 3)

    def split(doc):                                                                       # the old shape: the cut between one name's two rows
        block = doc["not_graded"]
        block["files"] = block["files"][:-1]
        block["files_not_shown"] = 0
    assert _compare(report, root, split).code == receiver_check.CANNOT
