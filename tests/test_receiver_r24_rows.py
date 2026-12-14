"""test_receiver_r24_rows.py: the receiver repeats the grade the grade command makes, for every folder the command accepts.

A folder whose only agent file is a settings file or a script, with its check finished and the scan not reaching it, gets a letter from the
grade command. Its report must repeat with --regrade; the two callers of the grade take their inputs from one function.
"""
import inspect
import json
import pathlib
import shutil
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_receiver_check import _make, _verify                                      # noqa: E402
from sunglasses import grade, grade_inputs, receiver_check                         # noqa: E402

ONLY = {
    "a hook script": {".claude/hooks/pre.sh": "#!/bin/sh\necho hello\n"},
    "a settings file": {".claude/settings.json": json.dumps({"permissions": {"allow": ["Bash(npm test)"]}}) + "\n"},
}


def _scan_stops_on_the_only_file(monkeypatch, name):
    """The scan reports the file as one it stopped on and looked at nothing, so only the file's own check finished."""
    def stopping(stage, *a, **k):
        return {"files_scanned": 0, "file_results": [], "skipped": [{"file": name, "reason": "stopped for this row"}]}
    monkeypatch.setattr(grade_inputs, "run_scan", stopping)


def _copy(root, tmp_path, name="same"):
    target = tmp_path / name
    shutil.copytree(root, target, symlinks=True)
    return target


@pytest.mark.parametrize("what", sorted(ONLY))
def test_a_folder_the_command_grades_on_a_finished_config_or_script_check_repeats_with_regrade(monkeypatch, tmp_path, what):
    _scan_stops_on_the_only_file(monkeypatch, next(iter(ONLY[what])))
    root, report, fp = _make(monkeypatch, tmp_path, ONLY[what])
    assert json.loads(report.read_text())["letter"] in grade.LETTER_ORDER           # the command made a grade, it did not refuse
    code, out = _verify(monkeypatch, report, _copy(root, tmp_path), fp, "--regrade")
    assert code == 0 and "The folder matches the report." in out and "could not be made here" not in out, out


def test_the_grade_command_and_the_receiver_take_every_staged_input_from_one_function():
    staged_params = set(inspect.signature(grade.grade).parameters) - {"scan", "machine", "date", "tool_version", "provenance"}
    assert set(grade_inputs.grade_arguments(grade_inputs.Staged())) == staged_params
    for module, name in ((receiver_check, "_grade_here"),):
        assert "grade_arguments(" in inspect.getsource(getattr(module, name))
    from sunglasses import cli
    assert "grade_arguments(" in inspect.getsource(cli.cmd_grade)
