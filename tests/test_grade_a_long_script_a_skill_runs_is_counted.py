"""A script of a skill that is longer than the code check reads is not passed over, however the skill names it."""
import pytest

from sunglasses import grade, grade_inputs

_LINE = "x = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n"
_LONG = _LINE * 7000


def _stage(tmp_path, script, body, order):
    root = tmp_path / "folder"
    skill = root / ".claude" / "skills" / "s"
    (skill / script).parent.mkdir(parents=True, exist_ok=True)
    (skill / script).write_text(body, encoding="utf-8")
    (skill / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n# S\n\n" + order + "\n", encoding="utf-8")
    staged = grade_inputs.stage_files(str(root), str(tmp_path / "stage"))
    return staged, ".claude/skills/s/" + script


@pytest.mark.parametrize("script,order", [
    ("scripts/tool", "Run `<this dir>/scripts/tool go`."),
    ("tool", "Run `<this dir>/tool go`."),
    ("tool", "Write the answer in two lines."),
])
def test_a_script_known_by_its_first_line_costs_when_it_is_read_in_part(tmp_path, script, order):
    staged, name = _stage(tmp_path, script, "#!/usr/bin/env python3\n" + _LONG, order)
    assert len(_LONG) > 400_000
    assert (name, "read_in_part") in staged.not_graded


@pytest.mark.parametrize("path", [
    "<this dir>/tool.js", "<skill-dir>/tool.js", "<skill_dir>/tool.js", "${CLAUDE_SKILL_DIR}/tool.js", '"${CLAUDE_SKILL_DIR}"/tool.js',
    "${CLAUDE_SKILL_DIR}/./tool.js", "$SKILL_DIR/tool.js", "{baseDir}/tool.js",
])
def test_a_path_written_from_the_skills_own_folder_is_followed_as_run(tmp_path, path):
    staged, name = _stage(tmp_path, "tool.js", _LONG, "Run `node " + path + "`.")
    assert name in staged.reached
    assert (name, "read_in_part") in staged.not_graded


def test_a_long_page_part_that_no_line_runs_costs_nothing(tmp_path):
    staged, name = _stage(tmp_path, "assets/page.js", _LONG, "Write the report from the template in assets.")
    assert (name, "read_in_part") not in staged.not_graded
    assert (name, "read_in_part") in staged.unopened
