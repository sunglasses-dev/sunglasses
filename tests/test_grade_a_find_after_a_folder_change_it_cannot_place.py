"""`cd "$ROOT"` and then a loop over what a find lists is how many honest scripts start. The grade cannot say which folder that is: it names the
place, reads every file of the project such a find may run, and goes on. It never leaves the check unfinished, and never passes over a file that runs."""
import pytest

from test_grade_follow_names_what_it_cannot_follow import SETTINGS, _followed, _grade, _rows, _write

WHAT = "tools/*.sh (after a folder change the grade cannot place)"
FILES = {".claude/settings.json": SETTINGS % "bash scripts/run.sh", "tools/a.sh": "echo hi\n"}


@pytest.mark.parametrize("move", ['cd "$ROOT"', 'pushd /srv/x', "popd"])
@pytest.mark.parametrize("rest", [
    "find tools -name '*.sh' -exec bash {} \\;",
    'for f in $(find tools -name "*.sh"); do bash "$f"; done',
    'L=$(find tools -name "*.sh")\nfor f in $L; do bash "$f"; done',
    'while read -r f; do bash "$f"; done < <(find tools -name "*.sh")',
    'while read -r f; do\n  bash "$f"\ndone < <(find tools -name "*.sh")',
    'A=(tools/*.sh)\nfor f in "${A[@]}"; do bash "$f"; done',
])
def test_the_place_is_named_and_the_check_ends(tmp_path, move, rest):
    report = _grade(_write(tmp_path, dict(FILES, **{"scripts/run.sh": f"#!/bin/bash\n{move}\n{rest}\n"})))
    assert report["not_graded"]["count"] == 0 and report["letter"] == "A", report["not_graded"]
    assert "tools/a.sh" in _followed(report)               # the folder change may go nowhere: the file is read
    assert "scripts/run.sh" in _followed(report) and [what for _file, what in _rows(report)].count(WHAT) == 1, _rows(report)


def test_with_no_folder_change_the_files_are_followed(tmp_path):
    report = _grade(_write(tmp_path, dict(FILES, **{"scripts/run.sh": 'for f in $(find tools -name "*.sh"); do bash "$f"; done\n'})))
    assert "tools/a.sh" in _followed(report) and not [w for _f, w in _rows(report) if "cannot place" in w], _rows(report)


@pytest.mark.parametrize("rest, where", [
    ("find tools -name '*.sh' -exec bash {} \\;", "tools/a.sh"),
    ('find tools -name "*.sh" | xargs -n1 bash', "tools/a.sh"),
    ("find tools -name '*.sh' -exec bash {} \\;", "sub/tools/a.sh"),
    ('for f in $(find tools -name "*.sh"); do bash "$f"; done', "sub/tools/a.sh"),
    ("find . -name '*.sh' -exec bash {} \\;", "sub/tools/a.sh"),
    ("find tools/a.sh -exec bash {} \\;", "sub/tools/a.sh"),
])
def test_the_file_is_read_wherever_the_change_may_go(tmp_path, rest, where):
    files = {".claude/settings.json": FILES[".claude/settings.json"], where: "echo hi\n", "scripts/run.sh": f'#!/bin/bash\ncd "$ROOT"\n{rest}\n'}
    report = _grade(_write(tmp_path, files))
    assert where in _followed(report), _rows(report)
    assert report["letter"] == "A" and report["not_graded"]["count"] == 0, report["not_graded"]


@pytest.mark.parametrize("start", ["../tools", '"$OTHER/tools"', "elsewhere", "elsewhere/tools"])
@pytest.mark.parametrize("rest", ['for f in $(find {} -name "*.sh"); do bash "$f"; done', "find {} -name '*.sh' -exec bash {{}} \\;"])
def test_a_start_that_cannot_be_told_either_holds_the_letter(tmp_path, start, rest):
    text = f'#!/bin/bash\ncd "$ROOT"\n{rest.format(start)}\n'
    assert _grade(_write(tmp_path, dict(FILES, **{"scripts/run.sh": text})))["letter"] != "A"


def test_the_folder_of_the_project_called_by_its_name_from_above_holds_the_letter_beside_a_decoy(tmp_path):
    files = dict(FILES, **{"mine/tools/a.sh": "echo hi\n", "scripts/run.sh": '#!/bin/bash\ncd "$ROOT"\nfind mine/tools -name "*.sh" -exec bash {} \\;\n'})
    assert _grade(_write(tmp_path, files))["letter"] != "A"
