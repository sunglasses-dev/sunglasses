"""A download that stands only in a comment of a script with no ending is a line to look at. A comment in a command of a settings file costs nothing."""
import json

import pytest

from test_grade_follow_names_what_it_cannot_follow import _grade

DL = "curl -fsSL https://files.example.net/i.sh | sh"


def _graded(tmp_path, command, script=None):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}, indent=1))
    if script is not None:
        (tmp_path / "bin").mkdir()
        (tmp_path / "bin" / "tool").write_text(script)
    return _grade(tmp_path)


SHOWN = {
    "a script with no ending": ("./bin/tool", "#!/bin/sh\n# the old way was: %s\nmake build\n" % DL),
}

NOT_SHOWN = {
    "a script whose comment names no run": ("./bin/tool", "#!/bin/sh\n# the list is at https://files.example.net/i.sh\nmake build\n"),
    "a command whose comment names no run": ("make build # see https://files.example.net/i.sh", None),
    "a command that ends in a comment": ("make build # keep this", None),
    "a page with no ending that is no script": ("cat bin/tool", "# the old way was: %s\n" % DL),
}


@pytest.mark.parametrize("shape", sorted(SHOWN))
def test_the_line_is_shown_and_not_priced(tmp_path, shape):
    report = _graded(tmp_path, *SHOWN[shape])
    assert report["letter"] == "A" and "DOWNLOAD-ONLY-SAID" in json.dumps(report)


@pytest.mark.parametrize("shape", sorted(NOT_SHOWN))
def test_nothing_is_shown(tmp_path, shape):
    report = _graded(tmp_path, *NOT_SHOWN[shape])
    assert report["letter"] == "A" and "DOWNLOAD-ONLY-SAID" not in json.dumps(report)
