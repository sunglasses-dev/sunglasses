"""'Tells the agent to run' lists only runs; an order to read a page or a file stands under 'Tells the agent to read'."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENTS = ("# A\n\nRun `scripts/check.sh` before a commit.\n\nBefore you change a path, read `docs/paths.md`.\n\nRun the steps in `docs/release.md`.\n\n"
          "Read `scripts/flags.sh` to learn the flags.\n")


def _folder(root):
    for rel, text in {"AGENTS.md": AGENTS, "scripts/check.sh": "echo hi\n", "scripts/flags.sh": "echo hi\n", "docs/paths.md": "# P\n",
                      "docs/release.md": "# R\n"}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return str(root)


def _grade(folder, *more):
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    return subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--no-machine", "--date", "2026-12-22", *more, folder],
                          capture_output=True, text=True, env=env, cwd=folder, timeout=600).stdout


def _under(text, head):
    lines = text.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("  " + head + ": "))
    out = []
    for line in lines[at + 1:]:
        if not line.startswith("    "):
            break
        out.append(line.split()[-1])
    return out


def test_the_two_orders_are_printed_apart(tmp_path):
    text = _grade(_folder(tmp_path))
    assert _under(text, "Tells the agent to run") == ["scripts/check.sh"]
    assert _under(text, "Tells the agent to read") == ["docs/paths.md", "docs/release.md", "scripts/flags.sh"]


def test_the_json_keeps_its_keys_and_its_group(tmp_path):
    rows = json.loads(_grade(_folder(tmp_path), "--json"))["starters"]
    assert {tuple(sorted(r)) for r in rows} == {("file", "gate", "kind", "line", "runs", "target")}
    assert {r["runs"] for r in rows} == {"told_to_agent"}
    assert sorted(r["target"] for r in rows if r["gate"] == "an order to read") == ["docs/paths.md", "docs/release.md", "scripts/flags.sh"]
