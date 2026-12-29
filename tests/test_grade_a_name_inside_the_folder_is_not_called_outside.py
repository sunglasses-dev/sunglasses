"""A line under not followed that says "outside the folder" is about a place outside. A page or script in a folder of its own names the project's
other folders with `../`, and the word after an option is tried below the option's value too: neither is a way out. A real one keeps its line."""
import json

import pytest

from test_grade_follow_names_what_it_cannot_follow import SETTINGS, _followed, _grade, _rows, _write

FILES = {"docker/s/Dockerfile": "FROM scratch\n", "docker/s/app.yml": "services: {}\n", "docker/s/go.sh": "echo hi\n"}


def _page(root, line):
    return _grade(_write(root, dict(FILES, **{"app/AGENTS.md": "# App\n\n```\n%s\n```\n" % line})))


def _out(report):
    return [row for row in _rows(report) if "outside the folder" in row[1]]


@pytest.mark.parametrize("line", [
    "docker build -f ../docker/s/Dockerfile -t app:local ..",
    "docker compose -f ../docker/s/app.yml up -d",
    "some-tool --config ../docker/s/app.yml start now",
    "some-tool --directory ../docker/s go.sh",
])
def test_a_page_in_a_folder_of_its_own_names_the_project(tmp_path, line):
    report = _page(tmp_path, line)
    assert _out(report) == [] and report["letter"] == "A", _rows(report)


def test_the_file_the_name_leads_to_is_still_followed(tmp_path):
    report = _page(tmp_path, "some-tool --directory ../docker/s go.sh")
    assert "docker/s/go.sh" in _followed(report), report["followed"]


@pytest.mark.parametrize("command, names", [
    ("some-tool -f ../other/app.yml up", 2),
    ("some-tool ../other/go.sh", 1),
    ("some-tool --directory ../other go.sh", 2),
])
def test_a_hook_that_names_a_place_outside_keeps_its_line(tmp_path, command, names):
    report = _grade(_write(tmp_path, dict(FILES, **{".claude/settings.json": SETTINGS % command})))
    assert _out(report), _rows(report)
    said = sum(int(w.split()[0]) if w[0].isdigit() else 1 for _file, w in _out(report))
    assert said == names, _rows(report)


def test_a_script_that_names_the_folder_beside_it_and_one_outside(tmp_path):
    files = dict(FILES, **{".claude/settings.json": SETTINGS % "bash app/run.sh", "app/run.sh": "some-tool --config ../docker/s/app.yml start\nbash ../../far/x.sh\n"})
    assert [w for _f, w in _out(_grade(_write(tmp_path, files)))] == ["…/x.sh (outside the folder)"], json.dumps(files)


def test_a_script_of_the_project_that_is_missing_is_not_called_outside(tmp_path):
    files = dict(FILES, **{".claude/settings.json": SETTINGS % "bash app/run.sh", "app/run.sh": "bash ../docker/s/gone.sh\n"})
    report = _grade(_write(tmp_path, files))
    assert _out(report) == [] and [w for _f, w in _rows(report)] == ["docker/s/gone.sh (no such file in the folder)"], _rows(report)


def test_a_package_script_runs_beside_its_own_file(tmp_path):
    package = json.dumps({"name": "x", "scripts": {"build": "some-tool --dir .. start && some-tool ../../far/x.sh"}})
    files = dict(FILES, **{".claude/settings.json": SETTINGS % "npm --prefix desktop run build", "desktop/package.json": package})
    assert [w for f, w in _out(_grade(_write(tmp_path, files))) if f == "desktop/package.json"] == ["…/x.sh (outside the folder)"]
