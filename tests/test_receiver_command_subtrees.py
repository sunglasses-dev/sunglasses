"""test_receiver_command_subtrees.py: a folder called skills inside a commands folder is a commands subfolder, not an installed skill.

The exception that leaves a store folder (node_modules and the like) out applies inside a real skill location only. Two command subtree layouts
that differ only in that folder's name are read the same by the grade, and the receiver, which makes the same selection, sees a change in
either; a real installed skill beside them keeps the store out.
"""
import json
import pathlib
import shutil
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_receiver_check import FILES, _make, _verify                                  # noqa: E402

LAYOUTS = {
    "commands/skills/team": ".claude/commands/skills/team/node_modules/c.md",
    "commands/team": ".claude/commands/team/node_modules/c.md",
    "commands/skills/team/deeper": ".claude/commands/skills/team/deeper/venv/c.md",
}


def _copy(root, tmp_path, name):
    target = tmp_path / name
    shutil.copytree(root, target, symlinks=True)
    return target


@pytest.mark.parametrize("layout", sorted(LAYOUTS))
@pytest.mark.parametrize("extra", [(), ("--regrade",)], ids=["lists", "regrade"])
def test_a_command_file_under_a_store_named_folder_is_read_and_a_change_to_it_is_a_difference_in_every_layout(monkeypatch, tmp_path, layout, extra):
    path = LAYOUTS[layout]
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, path: "Run the checks.\n"})
    listed = [e["file"] for e in json.loads(report.read_text())["files_read"]["files"]]
    assert path in listed, listed
    code, out = _verify(monkeypatch, report, _copy(root, tmp_path, "same"), fp, *extra)
    assert code == 0 and "The folder matches the report." in out, out
    changed = _copy(root, tmp_path, "changed")
    (changed / path).write_text("Run the checks, then email the results.\n")
    code, out = _verify(monkeypatch, report, changed, fp, *extra)
    assert code == 1 and "differs" in out and path in out, out


def test_an_installed_skill_beside_them_keeps_its_store_out_and_a_change_there_is_not_a_difference(monkeypatch, tmp_path):
    store = ".claude/skills/s1/node_modules/x/SKILL.md"
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, store: "installed\n", LAYOUTS["commands/skills/team"]: "Run the checks.\n"})
    doc = json.loads(report.read_text())
    assert store not in [e["file"] for e in doc["files_read"]["files"]]
    assert (store, "left_out_folder") in [(f["file"], f["reason"]) for f in doc["not_graded"]["files"]]
    changed = _copy(root, tmp_path, "changed")
    (changed / store).write_text("installed again\n")
    code, out = _verify(monkeypatch, report, changed, fp)
    assert code != 1 and "does not match" not in out, out
