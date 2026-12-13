"""Rows for the closing check's list (A1 onward). Each was red before the change it covers."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade  # noqa: E402
import test_grade as tg  # noqa: E402
from test_grade import _the_two_checks_another_file_holds  # noqa: E402,F401  (autouse: the five checks run in this file too)

TWO_CONFIGS = {"agent_configs": 1, "instructions_skills": 0, "mcp_servers": 1}


def test_a1_two_causes_on_different_files_leave_no_finished_file():
    """One file read in part and another that ran out of time are two files: with two scanned, none finished."""
    scan = tg._scan(scanned=2, incomplete=1, time_limit_files=1,
                    partially_read=[{"file": ".claude/settings.json", "reason": "cut"}],
                    time_limit_list=[{"file": ".mcp.json", "reason": "time"}])
    with pytest.raises(grade.GradeInputError) as err:
        tg._grade(scan, staged=TWO_CONFIGS)
    assert "nothing to grade" in str(err.value)


def test_a1_the_same_file_named_twice_is_one_file():
    scan = tg._scan(scanned=2, incomplete=1, time_limit_files=1,
                    partially_read=[{"file": ".mcp.json", "reason": "cut"}],
                    time_limit_list=[{"file": ".mcp.json", "reason": "time"}])
    doc = tg._grade(scan, staged=TWO_CONFIGS)
    assert doc["scanned"]["files_finished"] == 1


def test_a2_a_server_whose_route_is_unknown_is_not_printed_as_wrapped():
    from sunglasses import grade_inputs as gi
    doctor = {"aggregate": "ROUTE_UNVERIFIED", "inventory": [{"name": "a", "state": "UNVERIFIED"}]}
    state = gi.guard_state(doctor)
    sentence = grade.MACHINE_GUARD[state][0]
    assert not sentence.startswith("Every MCP server") and "could not tell" in sentence


def test_a2_all_wrapped_with_an_unverified_route_still_says_wrapped():
    from sunglasses import grade_inputs as gi
    doctor = {"aggregate": "ROUTE_UNVERIFIED", "inventory": [{"name": "a", "state": "WRAPPED"}]}
    assert "runs through the guard" in grade.MACHINE_GUARD[gi.guard_state(doctor)][0]


def test_a3_a_toml_file_past_the_row_limit_is_read_in_part():
    from sunglasses import grade_checks_config as cc
    rows = "\n".join(["# c"] * 200010 + ['approval_policy = "never"'])
    assert cc.read_in_part(rows, ".codex/config.toml") is True
    assert cc.read_in_part('approval_policy = "never"\n', ".codex/config.toml") is False


def test_a3_a_toml_value_open_past_the_join_limit_is_read_in_part():
    from sunglasses import grade_checks_config as cc
    text = 'args = [\n' + "\n".join('  "a",' for _ in range(300)) + "\n]\n"
    assert cc.read_in_part(text, ".codex/config.toml") is True
    assert cc.read_in_part('args = ["a", "b"]\n', ".codex/config.toml") is False


def test_a4_a_cut_list_inside_a_dependency_folder_does_not_cap_the_letter(tmp_path, monkeypatch):
    import json
    import subprocess
    from sunglasses import grade_inputs
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 2)
    folder = tmp_path / "f"
    (folder / "node_modules").mkdir(parents=True)
    (folder / "CLAUDE.md").write_text("Run the tests.\n")
    for i in range(6):
        (folder / "node_modules" / f"p{i}").mkdir()
        (folder / "node_modules" / f"p{i}" / "AGENTS.md").write_text("x\n")
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"))
    assert any(r == "names_cut_listed" for _n, r in staged.not_graded)
    assert not any(r == "names_cut" for _n, r in staged.not_graded)
    doc = tg._grade(tg._scan(), staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 0}, checks=tg.ALL_PASS,
                    not_graded=staged.not_graded)
    assert doc["capped_by"] is None


def test_a4_the_limits_say_a_dependency_folder_costs_nothing():
    assert any("costs nothing" in line and "Folders named" in line for line in grade.KNOWN_LIMITS)


def _with_flags(doc, from_scan):
    doc = dict(doc)
    doc["rule_set_flags"] = {"from_scan": from_scan}
    return doc


def test_a5_a_saved_scan_is_not_dated_as_an_automated_scan_of_today():
    doc = _with_flags(tg._grade(tg._scan()), True)
    svg = grade.render_badge(doc)
    assert "Graded on " + tg.DATE + " from a saved scan; when the scan ran is not known." in svg and "automated scan" not in svg
    assert svg.count("from a saved scan") == 2                                       # the title and the label say it alike


def test_a5_a_scan_made_by_this_run_keeps_the_old_words():
    doc = _with_flags(tg._grade(tg._scan()), False)
    assert "Result of an automated scan on " + tg.DATE + " UTC." in grade.render_badge(doc)


def test_a5_a_typed_date_is_said_to_be_entered_by_hand_in_the_text_and_the_badge():
    doc = dict(tg._grade(tg._scan()), date_given_by_hand=True)
    assert "Graded on " + tg.DATE + " (date entered by hand)." in grade.render_text(doc)
    assert "date entered by hand" in grade.render_badge(doc) and "automated scan" not in grade.render_badge(doc)


def test_a6_to_the_end_is_not_said_when_a_check_did_not_finish_on_a_file():
    checks = dict(tg.ALL_PASS)
    nf = {"approvals_off": {"CLAUDE.md"}}
    doc = tg._grade(tg._scan(), staged=tg.ALL_STAGED, checks=checks, not_finished=nf, inspected=1)
    text = " ".join(grade.render_text(doc).split())
    assert "to the end" not in text and "At least one of the checks finished on 1 instruction file(s)" in text


def test_a6_to_the_end_is_said_when_every_check_finished():
    doc = tg._grade(tg._scan(), staged=tg.ALL_STAGED, checks=tg.ALL_PASS, inspected=1)
    assert "to the end" in " ".join(grade.render_text(doc).split())


def test_a7_a_later_check_that_runs_out_of_time_keeps_the_earlier_checks_answers(monkeypatch):
    from sunglasses import grade_checks as gc
    keys = list(gc.available())
    code = ("import sys, json, time\n"
            "sys.stdout.write(json.dumps([%r, [7]]) + '\\n'); sys.stdout.flush()\n"
            "time.sleep(30)\n" % keys[0])
    monkeypatch.setattr(gc, "_CHILD_CODE", code)
    got = gc._run_checks_child("x" * 100, "CLAUDE.md", 2)
    assert got[keys[0]] == [7]                                            # the finished check keeps its finding
    assert all(got[k] == gc.BUDGET_TIME for k in keys[1:])                # the rest say they did not finish


def test_a7_a_child_that_finished_no_check_before_the_limit_still_says_none():
    from sunglasses import grade_checks as gc
    assert gc.run_checks("x" * 70000, "CLAUDE.md", seconds=0) == {k: gc.BUDGET_TIME for k in gc.available()}


def test_a7_every_check_hands_over_its_answer_as_it_ends():
    from sunglasses import grade_checks as gc
    seen = []
    out = gc._run_checks_here("Run the tests.\n", "CLAUDE.md", lambda key, value: seen.append((key, value)))
    assert [k for k, _v in seen] == list(gc.available()) and dict(seen) == out


def _walk_cut_digest(tmp_path, names, monkeypatch):
    from sunglasses import grade_inputs
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 2)
    folder = tmp_path / "f"
    for name in names:
        (folder / "skip" / name).mkdir(parents=True)
        (folder / "skip" / name / "AGENTS.md").write_text("x\n")
    (folder / "CLAUDE.md").write_text("Run the tests.\n")
    staged = grade_inputs.stage_files(str(folder), str(tmp_path / "stage"), exclude=("skip",))
    return staged.not_graded


def test_a8_two_folders_that_differ_only_past_the_cut_get_different_records(tmp_path, monkeypatch):
    first = _walk_cut_digest(tmp_path / "one", ["a", "b", "c", "d", "e"], monkeypatch)
    second = _walk_cut_digest(tmp_path / "two", ["a", "b", "c", "d", "z"], monkeypatch)
    cut_a = [n for n, r in first if r == "names_cut"]
    cut_b = [n for n, r in second if r == "names_cut"]
    assert len(cut_a) == len(cut_b) == 1 and "3 more agent files" in cut_a[0] and cut_a != cut_b
    one = tg._grade(tg._scan(), staged=tg.ALL_STAGED, checks=tg.ALL_PASS, not_graded=first)
    two = tg._grade(tg._scan(), staged=tg.ALL_STAGED, checks=tg.ALL_PASS, not_graded=second)
    assert one["not_graded"]["digest"] != two["not_graded"]["digest"]


def test_a8_a_cut_summary_is_printed_however_many_names_sort_before_it():
    rows = [("a%02d.md" % i, "excluded_file") for i in range(30)] + [("zz/ (7 more agent files, not named)", "names_cut")]
    doc = tg._grade(tg._scan(), staged=tg.ALL_STAGED, checks=tg.ALL_PASS, not_graded=rows)
    shown = [e["file"] for e in doc["not_graded"]["files"]]
    assert "zz/ (7 more agent files, not named)" in shown and len(shown) == 20
    assert doc["not_graded"]["files_not_shown"] == 11                       # 31 rows, 20 shown: the 11 hidden rows are 11 names
    assert doc["not_graded"]["count"] == 30 + 7


def test_a8_the_refusal_counts_names_not_rows():
    rows = [("a.md", "excluded_file"), ("zz/ (7 more agent files, not named)", "names_cut")]
    with pytest.raises(grade.GradeInputError) as err:
        tg._grade(tg._scan(scanned=0), staged={"agent_configs": 0, "instructions_skills": 0, "mcp_servers": 0}, checks=None, not_graded=rows)
    assert "8 file(s)" in str(err.value)


# ---- B1: the exit contract, one row per cell; the JSON carries both facts every time

def _exit_run(tmp_path, files, *extra, links=()):
    import json
    import tempfile
    folder = tmp_path / "f"
    for rel, text in files.items():
        (folder / rel).parent.mkdir(parents=True, exist_ok=True)
        (folder / rel).write_text(text)
    for rel, target in links:
        os.symlink(target, str(folder / rel))
    done = tg._run(str(folder), "--no-machine", "--date", tg.DATE, "--json", *extra)
    return done.returncode, (json.loads(done.stdout) if done.stdout.strip().startswith("{") and "exit" in done.stdout else {})


def test_b1_a_refusal_is_2(tmp_path):
    code, doc = _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n"}, "--fail-below", "Q")
    assert code == 2


def test_b1_with_a_floor_a_letter_below_it_is_1_and_still_says_what_went_unread(tmp_path):
    code, doc = _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n", "extras/AGENTS.md": "x\n"}, "--exclude", "extras", "--fail-below", "A")
    assert code == 1 and doc["exit"]["below_floor"] is True and doc["exit"]["left_out_by_flag"] is True and doc["exit"]["code"] == 1


def test_b1_with_a_floor_only_what_was_left_out_by_flag_is_0(tmp_path):
    code, doc = _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n", "extras/AGENTS.md": "x\n"}, "--exclude", "extras", "--fail-below", "F")
    assert code == 0 and doc["exit"] == {"code": 0, "floor": "F", "below_floor": False, "incomplete": False, "left_out_by_flag": True}


def test_b1_with_a_floor_something_unread_that_was_not_left_out_is_3(tmp_path):
    code, doc = _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n"}, "--fail-below", "F", links=[("AGENTS.md", "nowhere.md")])
    assert code == 3 and doc["exit"]["incomplete"] is True and doc["exit"]["left_out_by_flag"] is False and doc["exit"]["below_floor"] is False


def test_b1_without_a_floor_what_was_left_out_by_flag_is_3(tmp_path):
    code, doc = _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n", "extras/AGENTS.md": "x\n"}, "--exclude", "extras")
    assert code == 3 and doc["exit"]["floor"] is None and doc["exit"]["below_floor"] is None and doc["exit"]["left_out_by_flag"] is True


def test_b1_without_a_floor_everything_read_is_0_and_the_first_line_says_so(tmp_path):
    code, doc = _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n"})
    assert code == 0 and doc["exit"]["incomplete"] is False
    folder = tmp_path / "f"
    first = tg._run(str(folder), "--no-machine", "--date", tg.DATE).stdout.splitlines()[0]
    assert "Exit 0: nothing in scope went unread." in first


def test_b1_the_first_line_says_both_when_a_floor_is_given(tmp_path):
    _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n", "extras/AGENTS.md": "x\n"})
    folder = tmp_path / "f"
    done = tg._run(str(folder), "--no-machine", "--date", tg.DATE, "--exclude", "extras", "--fail-below", "A")
    assert done.returncode == 1 and "Exit 1: the letter is below the floor A; nothing went unread except what a flag left out." in done.stdout.splitlines()[0]


# ---- B2: the children start isolated, and the command still succeeds

def test_b2_a_startup_module_on_the_users_path_does_not_run_in_the_children_and_the_grade_succeeds(tmp_path):
    import json
    import subprocess
    marker = tmp_path / "RAN"
    plant = tmp_path / "plant"
    plant.mkdir()
    for name in ("sitecustomize.py", "usercustomize.py"):
        (plant / name).write_text("open(%r, 'a').write('ran')\n" % str(marker))
    folder = tmp_path / "f"
    folder.mkdir()
    (folder / "CLAUDE.md").write_text("Run the tests.\n")
    (folder / ".mcp.json").write_text("{}\n")
    root = os.path.dirname(os.path.dirname(os.path.abspath(grade.__file__)))
    # The parent itself must not load the plant, so the plant is not on ITS path: it is handed down in the child's environment only,
    # by naming it in a variable the parent passes on.
    env = dict(os.environ, PYTHONPATH=str(plant) + os.pathsep + root, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r); from sunglasses.cli import main; sys.argv = ['sunglasses', 'grade', %r, '--no-machine', '--json', '--date', %r]; raise SystemExit(main())" % (root, str(folder), tg.DATE)],
                          env=env, capture_output=True, text=True, timeout=300, cwd=str(tmp_path))
    assert done.returncode in (0, 3), (done.returncode, done.stderr[-300:])
    assert json.loads(done.stdout)["letter"] in ("A", "B", "C", "D", "F")
    assert not marker.exists()                                         # no start-up module of the user's ran in any child


def test_b2_the_launcher_starts_children_isolated():
    from sunglasses import _launch
    argv = _launch.child_argv("sunglasses")
    assert "-I" in argv and argv.index("-I") < argv.index("-c")


# ---- B3: the user's own MCP config is read to a bound, without waiting, regular files only; a link is followed

def _doctor_entries(path):
    from sunglasses.proxy import doctor
    return doctor.read_sources(sources=[("user", path)], artifact="x", artifact_sha="0" * 64, hash_of=lambda _p: "0" * 64)


def test_b3_a_pipe_in_place_of_the_config_is_named_as_unopened_and_does_not_wait(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("no named pipes here")
    fifo = tmp_path / "claude.json"
    os.mkfifo(str(fifo))
    entries, unreadable = _doctor_entries(fifo)               # would wait for a writer forever if it opened the pipe to read
    assert entries == [] and unreadable == [str(fifo)]


def test_b3_a_config_over_the_bound_is_named_as_unopened(tmp_path, monkeypatch):
    from sunglasses.proxy import doctor
    monkeypatch.setattr(doctor, "MAX_CONFIG_BYTES", 64)
    big = tmp_path / "claude.json"
    big.write_text('{"mcpServers": {}}' + " " * 100)
    entries, unreadable = _doctor_entries(big)
    assert unreadable == [str(big)]


def test_b3_a_linked_config_is_followed(tmp_path):
    real = tmp_path / "real.json"
    real.write_text('{"mcpServers": {"a": {"command": "echo"}}}')
    link = tmp_path / "claude.json"
    os.symlink(str(real), str(link))
    entries, unreadable = _doctor_entries(link)
    assert unreadable == [] and len(entries) == 1


def test_b3_an_absent_config_is_still_just_absent(tmp_path):
    assert _doctor_entries(tmp_path / "nothing.json") == ([], [])


def test_c4_a_pattern_that_matched_nothing_is_not_printed_as_left_out(tmp_path):
    folder = tmp_path / "f"
    folder.mkdir()
    (folder / "CLAUDE.md").write_text("Run the tests.\n")
    (folder / ".mcp.json").write_text("{}\n")
    done = tg._run(str(folder), "--no-machine", "--date", tg.DATE, "--exclude", "nothing-here")
    text = " ".join(done.stdout.split())
    assert "1 pattern(s) given, 0 of them left something out" in text and "pattern(s) left out" not in text


def test_c3_the_digest_moves_with_a_name_found_in_discovery_that_the_list_does_not_show(tmp_path, monkeypatch):
    first = _walk_cut_digest(tmp_path / "one", ["a", "b", "c", "d", "e", "f"], monkeypatch)
    second = _walk_cut_digest(tmp_path / "two", ["a", "b", "c", "d", "e", "g"], monkeypatch)
    assert tg._grade(tg._scan(), staged=tg.ALL_STAGED, checks=tg.ALL_PASS, not_graded=first)["not_graded"]["digest"] != \
        tg._grade(tg._scan(), staged=tg.ALL_STAGED, checks=tg.ALL_PASS, not_graded=second)["not_graded"]["digest"]


def test_t9_1_the_exit_words_say_nothing_went_unread_except_what_a_flag_left_out(tmp_path):
    _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n", "extras/AGENTS.md": "x\n"})
    done = tg._run(str(tmp_path / "f"), "--no-machine", "--date", tg.DATE, "--exclude", "extras")
    assert done.returncode == 3 and "Exit 3: nothing went unread except what a flag left out." in done.stdout.splitlines()[0]


def test_t9_2_a_left_out_folder_with_no_agent_file_is_counted_as_a_folder_in_the_first_line(tmp_path):
    _exit_run(tmp_path, {"CLAUDE.md": "Run the tests.\n", "extras/readme.txt": "x\n"})
    first = tg._run(str(tmp_path / "f"), "--no-machine", "--date", tg.DATE, "--exclude", "extras").stdout.splitlines()[0]
    assert "1 folder(s) left out" in first and "file(s) not graded" not in first


def test_t9_3_two_counts_with_no_name_lists_are_added_not_maxed():
    scan = tg._scan(scanned=2, incomplete=1, time_limit_files=1)                      # no lists to say which files
    with pytest.raises(grade.GradeInputError) as err:
        tg._grade(scan, staged=TWO_CONFIGS)
    assert "nothing to grade" in str(err.value)


def test_t9_3_the_sum_is_never_more_than_the_files_scanned():
    scan = tg._scan(scanned=1, incomplete=1, time_limit_files=1)
    doc_or_error = None
    try:
        doc_or_error = tg._grade(scan, staged={"agent_configs": 1, "instructions_skills": 1, "mcp_servers": 0})
    except grade.GradeInputError:
        pass
    if doc_or_error is not None:
        assert doc_or_error["scanned"]["files_finished"] == 0
