"""Each group of what starts a run keeps its first rows before the cap for the whole list takes the rest, in the text and in the JSON.

A folder with more than 200 rows in one group left no row for the next group: the page said "and 1 more" and showed none. Every group now keeps up to 12 rows
(the rows the page shows) before the 200 rows of the whole list are filled in order, and "and N more" counts the rows that are not shown.
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

from sunglasses import grade

ROOT = pathlib.Path(__file__).resolve().parent.parent
AGENTS = "# Project\n\nNotes for the agent.\n"


def _folder(root, hooks, servers=1, tasks=0):
    (root / ".claude").mkdir(parents=True)
    (root / "AGENTS.md").write_text(AGENTS)
    lines = ',\n'.join('      {"type": "command", "command": "echo hook%d"}' % i for i in range(hooks))
    (root / ".claude" / "settings.json").write_text('{\n  "hooks": {"SessionStart": [{"hooks": [\n%s\n  ]}]}\n}\n' % lines)
    if servers:
        (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"s%d" % i: {"command": "echo", "args": ["s%d" % i]} for i in range(servers)}}, indent=2))
    return root


def _grade(root, *extra):
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", *extra, "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return out.returncode, out.stdout


def _doc(root):
    return json.loads(_grade(root, "--json")[1])


def _counts(doc):
    rows = doc["starters"]
    rows = rows["rows"] if isinstance(rows, dict) else rows
    kept = {}
    for r in rows:
        kept[r["runs"]] = kept.get(r["runs"], 0) + 1
    return kept, doc.get("starters_not_shown", {})


def test_two_hundred_and_one_hooks_and_one_tool_server_show_the_server_in_the_text_and_the_json(tmp_path):
    root = _folder(tmp_path / "p", 201)
    doc = _doc(root)
    kept, cut = _counts(doc)
    assert kept == {"by_itself": 199, "after_approval": 1}, kept
    assert cut["by_itself"] == 2 and cut["after_approval"] == 0 and sum(kept.values()) == grade.MAX_STARTERS
    text = _grade(root)[1]
    after = text.split("Runs after a second approval: 1", 1)[1].split("\n")[:3]
    assert ".mcp.json" in after[1] and not any(line.strip().startswith("and ") for line in after[1:2]), after
    assert "and 189 more" in text.split("Runs by itself: 201", 1)[1].split("Runs after a second approval")[0]


def test_every_group_keeps_up_to_twelve_rows_before_the_cap_takes_the_rest(tmp_path):
    root = _folder(tmp_path / "p", 250, servers=20)
    kept, cut = _counts(_doc(root))
    assert kept["after_approval"] == grade.MAX_STARTERS_SHOWN and kept["by_itself"] == grade.MAX_STARTERS - grade.MAX_STARTERS_SHOWN
    assert cut == {"by_itself": 250 - kept["by_itself"], "after_approval": 20 - grade.MAX_STARTERS_SHOWN, "told_to_agent": 0, "named": 0}


def test_the_page_counts_only_the_rows_it_does_not_show(tmp_path):
    root = _folder(tmp_path / "p", 30, servers=15)
    text = _grade(root)[1]
    assert "Runs by itself: 30" in text and "Runs after a second approval: 15" in text
    assert text.count("    and 18 more") == 1 and text.count("    and 3 more") == 1


def test_a_folder_under_the_cap_is_unchanged(tmp_path):
    root = _folder(tmp_path / "p", 5, servers=2)
    kept, cut = _counts(_doc(root))
    assert kept == {"by_itself": 5, "after_approval": 2} and not any(cut.values())


@pytest.mark.parametrize("sizes", [(201, 1), (300, 5), (13, 13), (12, 200), (200, 12), (0, 5)])
def test_the_rule_on_rows_made_in_memory(sizes):
    mk = lambda group, kind, i: ("f%d.json" % i, i + 1, kind, group, "t%d" % i, "")
    rows = [mk("by_itself", "hook", i) for i in range(sizes[0])] + [mk("after_approval", "tool_server_start", i) for i in range(sizes[1])]
    kept, cut = grade._clean_starters(rows)
    for group, n in (("by_itself", sizes[0]), ("after_approval", sizes[1])):
        got = sum(1 for e in kept if e["runs"] == group)
        assert got >= min(n, grade.MAX_STARTERS_SHOWN) and got + cut[group] == n
    assert len(kept) <= grade.MAX_STARTERS and len(kept) == min(grade.MAX_STARTERS, sizes[0] + sizes[1])
