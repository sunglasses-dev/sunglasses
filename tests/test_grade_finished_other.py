"""A config file or a script on which its own check finished is a file read, even when the scan did not finish on it."""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade  # noqa: E402
from sunglasses import grade_inputs as gi  # noqa: E402
import test_grade as tg  # noqa: E402
from test_grade import _the_two_checks_another_file_holds  # noqa: E402,F401

ONE_CONFIG = {"agent_configs": 1, "instructions_skills": 0, "mcp_servers": 0}
UNFINISHED = dict(scanned=1, incomplete=1, time_limit_files=1, time_limit_list=[{"file": ".claude/settings.json", "reason": "time"}])


def test_a_config_whose_check_finished_is_graded_when_the_scan_did_not_finish():
    doc = tg._grade(tg._scan(**UNFINISHED), staged=ONE_CONFIG, finished_other=1)
    assert doc["scanned"]["files_finished"] == 0


def test_the_same_input_with_no_check_finished_still_refuses():
    with pytest.raises(grade.GradeInputError) as err:
        tg._grade(tg._scan(**UNFINISHED), staged=ONE_CONFIG, finished_other=0)
    assert "nothing to grade" in str(err.value)


def test_a_count_larger_than_the_staged_configs_and_scripts_is_cut_to_them():
    with pytest.raises(grade.GradeInputError):
        tg._grade(tg._scan(**UNFINISHED), staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 0}, inspected=0, finished_other=5)


@pytest.mark.parametrize("bad", [-1, 1.5, "1", True])
def test_the_finished_count_must_be_a_count(bad):
    with pytest.raises(grade.GradeInputError):
        tg._grade(tg._scan(), staged=ONE_CONFIG, finished_other=bad)


def _stage(files):
    root, dest = tempfile.mkdtemp(), tempfile.mkdtemp()
    for rel, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
        with open(os.path.join(root, rel), "w") as fh:
            fh.write(text)
    return gi.stage_files(root, dest)


def test_the_walk_counts_a_config_and_a_script_the_checks_finished_on():
    st = _stage({".claude/settings.json": '{"permissions": {"allow": ["Read"]}}', ".claude/hooks/a.sh": "echo hi\n"})
    assert st.finished_other == 2


def test_the_walk_does_not_count_a_config_read_in_part():
    deep = '{"a": ' * 400 + "1" + "}" * 400
    st = _stage({".claude/settings.json": deep})
    assert st.finished_other == 0


def test_the_walk_counts_nothing_for_an_instruction_file_alone():
    st = _stage({"CLAUDE.md": "Run the tests.\n"})
    assert st.finished_other == 0 and st.inspected == 1


def test_a6_to_the_end_is_not_said_when_a_failing_check_did_not_finish_on_another_file():
    checks = {k: {} for k in grade.CHECK_KEYS}
    key = grade.CHECK_KEYS[0]
    checks[key] = {"AGENTS.md": [3]}
    doc = tg._grade(tg._scan(), staged=tg.ALL_STAGED, checks=checks, not_finished={key: ["CLAUDE.md"]}, inspected=2)
    assert next(r for r in doc["checks"] if r["key"] == key)["state"] == "fail"
    text = " ".join(grade.render_text(doc).split())
    assert "to the end" not in text and "At least one of the checks finished" in text


def test_files_with_findings_counts_whole_names_not_the_shortened_ones():
    long_a = "pkg/" + "x" * 400 + "a/.mcp.json"
    long_b = "pkg/" + "x" * 400 + "b/.mcp.json"
    scan = tg._scan((long_a, [("GLS-1", "high")]), (long_b, [("GLS-2", "high")]))
    doc = tg._grade(scan)
    assert doc["scanned"]["files_with_findings"] == 2


def test_two_reasons_on_one_hidden_name_count_once():
    n = grade.MAX_NOT_GRADED_SHOWN
    rows = [("a%04d.md" % i, "read_in_part") for i in range(n)] + [("zz.md", "read_in_part"), ("zz.md", "not_text")]
    shown, hidden = grade._shown_not_graded(sorted(rows))
    assert hidden == 1


def test_a_name_with_two_rows_at_the_cut_is_wholly_left_out_and_counted_once():
    n = grade.MAX_NOT_GRADED_SHOWN
    rows = [("a%04d.md" % i, "read_in_part") for i in range(n - 1)] + [("m.md", "read_in_part"), ("m.md", "not_text")]
    shown, hidden = grade._shown_not_graded(sorted(rows))
    assert hidden == 1 and all(name != "m.md" for name, _r in shown)


def test_a3_a_command_and_arguments_joined_past_the_bound_are_read_in_part():
    from sunglasses import grade_checks_config as cc
    arg = "a" * 9000
    long_join = '{"mcpServers": {"x": {"command": "npx", "args": ["%s", "%s", "%s"]}}}' % (arg, arg, arg)
    assert cc.read_in_part(long_join, ".mcp.json") is True
    assert cc.read_in_part('{"mcpServers": {"x": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}}}', ".mcp.json") is False


def test_c_fd_the_path_fallback_of_the_folder_look_leaves_no_descriptor_open(monkeypatch, tmp_path):
    if not os.path.isdir("/dev/fd"):
        pytest.skip("no descriptor listing here")
    from sunglasses import grade_provenance as prov
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    monkeypatch.setattr(prov, "_FD_SAFE", False)
    prov.folder_state(str(tmp_path))                       # warm up lazy imports
    before = len(os.listdir("/dev/fd"))
    for _ in range(20):
        prov.folder_state(str(tmp_path))
    assert len(os.listdir("/dev/fd")) <= before


@pytest.mark.parametrize("files", [{".claude/settings.json": '{"permissions": {"allow": ["Read"]}}'},
                                   {".claude/hooks/a.sh": "echo hi\n"}], ids=["config_only", "script_only"])
def test_a1_a_config_only_and_a_script_only_input_is_graded_when_its_check_finished_and_the_scan_did_not(files):
    st = _stage(files)
    scan = tg._scan(**UNFINISHED)
    doc = tg._grade(scan, staged=st.counts, checks=st.checks, not_graded=st.not_graded, inspected=st.inspected,
                    finished_other=st.finished_other)
    assert doc["scanned"]["files_finished"] == 0 and doc["letter"]


@pytest.mark.parametrize("files", [{".claude/settings.json": '{"permissions": {"allow": ["Read"]}}'},
                                   {".claude/hooks/a.sh": "echo hi\n"}], ids=["config_only", "script_only"])
def test_a1_the_same_inputs_refuse_when_no_check_finished_on_them(files):
    st = _stage(files)
    with pytest.raises(grade.GradeInputError):
        tg._grade(tg._scan(**UNFINISHED), staged=st.counts, checks=st.checks, not_graded=st.not_graded, inspected=st.inspected, finished_other=0)
