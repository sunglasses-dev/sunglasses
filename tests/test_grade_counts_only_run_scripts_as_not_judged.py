"""The line under the letter counts the scripts that are run or ordered run, not the ones a folder only carries or a file only names."""
import json

import pytest

from sunglasses import grade, grade_inputs

_SKILL = "---\nname: probe\ndescription: probes\n---\n\n"
_HOOK = json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "pwsh scripts/a.ps1"}]}]}})


@pytest.mark.parametrize("files,run", [
    ({".claude/settings.json": _HOOK, "scripts/a.ps1": "Get-Process\n"}, 1),
    ({"AGENTS.md": "Run `pwsh scripts/a.ps1` first.\n", "scripts/a.ps1": "Get-Process\n"}, 1),
    ({".claude/skills/probe/SKILL.md": _SKILL + "Run `scripts/check.kts`.\n", ".claude/skills/probe/scripts/check.kts": "println(1)\n"}, 1),
    ({".claude/skills/probe/SKILL.md": _SKILL + "Hello.\n", ".claude/skills/probe/scripts/a.ps1": "Get-Process\n"}, 0),
    ({"AGENTS.md": "The entry point is `src/Main.kt`.\n", "src/Main.kt": "fun main() {}\n"}, 0),
    ({"AGENTS.md": "Read `src/Main.kt` before changing it.\n", "src/Main.kt": "fun main() {}\n"}, 0),
])
def test_only_run_scripts_are_counted(tmp_path, files, run):
    root = tmp_path / "folder"
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    staged = grade_inputs.stage_files(str(root), str(tmp_path / "stage"))
    unread = sorted(set(staged.unread_scripts) | set(staged.code_unread))
    assert len(grade._run_of(unread, staged.code_unread, staged.followed, staged.named_only, staged.starters)) == run
