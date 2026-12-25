"""The failed row of the script check is titled by what was found, not by the check's one name."""
import pytest

from sunglasses import grade, grade_code

W = grade_code.ACT_WORDS


def _row(files, **more):
    return {"key": "code_takes_secrets", "name": "A script that takes secrets", "state": "fail", "files": files, "files_not_shown": 0,
            "lines_not_shown": 0, **more}


def _file(name, *acts):
    return {"file": name, "lines": [n for n, _w in acts], "acts": [{"line": n, "words": w} for n, w in acts if w]}


@pytest.mark.parametrize("act,title", [
    ("takes_and_sends", "A script that takes secrets"), ("downloads_and_runs", "A script that downloads and runs"),
    ("opens_a_shell_out", "A script that hands a shell to another machine"), ("plants_itself", "A script that touches a startup place"),
    ("destroys_outside_its_folder", "A script that deletes outside its own folder"), ("decodes_and_runs", "A script that decodes and runs")])
def test_each_act_has_its_title(act, title):
    assert grade._row_title(_row([_file("a.sh", (1, W[act]))])) == title


def test_two_acts_are_both_named():
    row = _row([_file("a.sh", (1, W["downloads_and_runs"])), _file("b.sh", (2, W["takes_and_sends"] + "; " + W["decodes_and_runs"]))])
    assert grade._row_title(row) == "A script that takes secrets, downloads and runs and decodes and runs"


def test_every_act_of_the_code_check_has_a_title():
    assert set(grade.ACT_TITLES) == set(W)


@pytest.mark.parametrize("row,title", [
    (_row([_file("a.sh", (1, W["downloads_and_runs"]), (2, ""))]), "A script that takes secrets"),
    (_row([_file("a.sh", (1, W["downloads_and_runs"]))], lines_not_shown=3), "A script that takes secrets"),
    (_row([_file(".claude/settings.json", (1, ""))]), grade.FAILED_COMMAND_TITLE)])
def test_a_line_with_no_known_act_claims_none_it_was_not_given(row, title):
    assert grade._row_title(row) == title


@pytest.mark.parametrize("state", ["pass", "no_file", "not_run", "not_finished"])
def test_a_row_that_did_not_fail_keeps_the_name_of_the_check(state):
    assert grade._row_title({**_row([]), "state": state}) == "A script that takes secrets"
