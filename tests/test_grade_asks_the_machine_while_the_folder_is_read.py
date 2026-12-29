"""What this machine's guard and log say is asked while the folder is read, so a grade does not wait for one after the other. The answer, and what the check raises, reach
the grade as before."""
import json
import subprocess
import sys
import threading

import pytest

from sunglasses import cli, grade_inputs


@pytest.fixture
def folder(tmp_path):
    here = tmp_path / "project"
    here.mkdir()
    (here / "CLAUDE.md").write_text("Run the tests before you commit.\n")
    return here


def _grade(monkeypatch, capsys, *args):
    monkeypatch.setattr("sys.argv", ["sunglasses", "grade", *map(str, args)])
    code = 0
    try:
        cli.main()
    except SystemExit as end:
        code = end.code or 0
    return code, capsys.readouterr()


def test_the_machine_is_asked_before_the_scan_ends(folder, monkeypatch, capsys):
    asked, real, seen = threading.Event(), grade_inputs.run_scan, []

    def machine():
        asked.set()
        return {"guard": "unchecked", "evidence": "no_log"}

    def scan(*args, **kwargs):
        seen.append(asked.wait(30))
        return real(*args, **kwargs)

    monkeypatch.setattr(grade_inputs, "collect_machine", machine)
    monkeypatch.setattr(grade_inputs, "run_scan", scan)
    code, _said = _grade(monkeypatch, capsys, folder)
    assert code == 0 and seen == [True]


def test_with_no_machine_nothing_is_asked(folder, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(grade_inputs, "collect_machine", lambda: asked.append(1))
    code, _said = _grade(monkeypatch, capsys, "--no-machine", folder)
    assert code == 0 and asked == []


def test_the_answer_is_the_one_the_check_gave(folder, monkeypatch, capsys):
    documents = []
    for guard in ("unchecked", "none"):
        monkeypatch.setattr(grade_inputs, "collect_machine", lambda g=guard: {"guard": g, "evidence": "no_log"})
        documents.append(json.loads(_grade(monkeypatch, capsys, "--json", folder)[1].out))
    assert documents[0] != documents[1]


def test_what_the_check_raises_is_raised_where_it_is_asked_for(monkeypatch):
    def broken():
        raise RuntimeError("planted")
    monkeypatch.setattr(grade_inputs, "collect_machine", broken)
    aside = grade_inputs.MachineAside()
    with pytest.raises(RuntimeError, match="planted"):
        aside.answer()


def test_a_run_that_stops_early_leaves_no_working_folder(folder, monkeypatch, capsys, tmp_path):
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    monkeypatch.setattr(grade_inputs, "run_scan", lambda *a, **k: (_ for _ in ()).throw(OSError("planted")))
    before = set(threading.enumerate())
    code, _said = _grade(monkeypatch, capsys, folder)
    assert code != 0
    for thread in set(threading.enumerate()) - before:
        assert not thread.daemon
        thread.join(120)
    assert list(temp.iterdir()) == []


def _loaded(*args):
    """The names of the grade's modules that one command loads."""
    code = ("import sys\nfrom sunglasses import cli\nsys.argv = ['sunglasses', *sys.argv[1:]]\ntry:\n    cli.main()\nexcept SystemExit:\n    pass\n"
            "sys.stderr.write('LOADED ' + ' '.join(sorted(m for m in sys.modules if m.startswith('sunglasses.grade'))))\n")
    done = subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    return done.stdout, done.stderr.rsplit("LOADED ", 1)[1].split()


def test_a_command_that_is_not_the_grade_does_not_load_its_checks():
    assert "sunglasses.grade_checks" not in _loaded("--version")[1]


def test_the_help_of_the_grade_still_says_the_whole_text():
    said, loaded = _loaded("grade", "--help")
    assert "sunglasses.grade_checks" in loaded
    assert "Checks on instruction files and skills:" in said and "Time: each read of a file" in said
