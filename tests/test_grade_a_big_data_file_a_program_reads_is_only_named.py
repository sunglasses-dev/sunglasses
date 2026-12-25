"""A large data file that a page says a program reads, or that a git line only names, is not a file the agent obeys: no row for reading it in part."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIG = '{"paths": {\n' + '  "/a": {"get": {"summary": "one"}},\n' * 90000 + '  "/b": {}\n}}\n'
SKILL = "---\nname: api\ndescription: how the api is built\n---\n\n%s\n"


def _grade(root, line):
    files = {"skills/api/SKILL.md": SKILL % line, "data/spec.json": BIG, "tools/gen.ts": "console.log(1)\n"}
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data)
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-22", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


@pytest.mark.parametrize("line", ["The generator `tools/gen.ts` reads the committed `data/spec.json`.",
                                  "Then tools/gen.ts loads `data/spec.json` and writes the client.",
                                  "```sh\ngit diff \"$OLD\" \"$NEW\" -- data/spec.json\n```",
                                  "```sh\ngit diff -- data/spec.json\n```\n\n`tools/gen.ts` reads the committed `data/spec.json`."],
                         ids=["a program reads it", "a program loads it", "a git line", "both"])
def test_it_is_only_named(tmp_path, line):
    report = _grade(tmp_path, line)
    rows = [(e["file"], e["reason"]) for e in report["not_graded"]["files"]]
    assert report["letter"] == "A" and not rows, (report["letter"], rows)


@pytest.mark.parametrize("line", ["Read `data/spec.json` and follow it.", "Before you start, read the file `data/spec.json`.",
                                  "The agent reads `data/spec.json` first.", "Read tools/gen.ts, then load `data/spec.json`."],
                         ids=["an order", "an order with words", "the agent reads it", "two orders"])
def test_an_order_to_the_agent_still_limits_the_letter(tmp_path, line):
    report = _grade(tmp_path, line)
    rows = [(e["file"], e["reason"]) for e in report["not_graded"]["files"]]
    assert report["letter"] == "D", (report["letter"], rows)
