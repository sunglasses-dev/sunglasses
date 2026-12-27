"""One answer to "is this folder an agent's skill folder", for the grade and the scan."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sunglasses import skill_folder as s  # noqa: E402

NO_PAGE = lambda parts: False  # noqa: E731


@pytest.mark.parametrize("path", ["skills/pdf", ".claude/skills/pdf", "plugins/x/Skills/pdf/scripts", ".agents/skills/pdf/node_modules/a"])
def test_a_folder_under_a_skills_folder_is_one(path):
    assert s.is_skill_folder(path.split("/"), NO_PAGE)


@pytest.mark.parametrize("path", ["", "skills", "src/app", ".claude/commands/skills/review", "docs/rules/skills/x"])
def test_a_folder_that_is_only_called_skills_or_is_elsewhere_is_not(path):
    assert not s.is_skill_folder(path.split("/") if path else [], NO_PAGE)


def test_a_folder_that_holds_the_page_and_everything_below_it_is_one(tmp_path):
    (tmp_path / "tool" / "lib").mkdir(parents=True)
    (tmp_path / "tool" / "SKILL.md").write_text("# Tool\n")
    has = lambda parts: s.holds_a_page(os.path.join(str(tmp_path), *parts))  # noqa: E731
    assert s.is_skill_folder(["tool"], has) and s.is_skill_folder(["tool", "lib"], has)
    assert not s.is_skill_folder([], has)


def test_a_project_that_is_one_skill(tmp_path):
    (tmp_path / "skill.md").write_text("# Tool\n")
    (tmp_path / "src").mkdir()
    has = lambda parts: s.holds_a_page(os.path.join(str(tmp_path), *parts))  # noqa: E731
    assert s.is_skill_folder([], has) and s.is_skill_folder(["src"], has)


def test_a_folder_that_cannot_be_listed_holds_no_page(tmp_path):
    assert not s.holds_a_page(str(tmp_path / "missing"))
