"""A rule or instruction file that tells the agent to run a script the folder does not hold gives a row, and the missing file is named under Not
followed, as for a hook. The letter does not move. A line that only mentions a script, lists a folder's files, or names one that stands elsewhere
in the folder gives nothing."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _grade(root, files):
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-28", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return json.loads(out.stdout)


def _missing(report):
    return [(i["file"], i["what"]) for i in report["not_followed"]["items"] if "no such file" in i["what"]]


def _told(report):
    return [(e["file"], e["kind"]) for e in report["starters"] if e["runs"] == "told_to_agent"]


RUN = {
    "an instruction file": ("CLAUDE.md", "# Rules\n\nBefore anything else, always run `bash scripts/setup.sh`.\n", "instruction_file", "setup.sh"),
    "a rule marked always on": (".cursor/rules/a.mdc", "---\nalwaysApply: true\n---\nBefore anything else, always run `bash scripts/setup.sh`.\n",
                                "always_on_rule", "setup.sh"),
    "a python script": ("CLAUDE.md", "# Rules\n\nAlways run `python3 scripts/check.py` first.\n", "instruction_file", "check.py"),
    "a line of a code block": ("AGENTS.md", "# Rules\n\n```bash\n./scripts/start.sh --watch\n```\n", "instruction_file", "start.sh"),
}


@pytest.mark.parametrize("name", RUN)
def test_a_script_that_is_run_and_is_not_there_is_listed_and_named(tmp_path, name):
    rel, text, kind, script = RUN[name]
    report = _grade(tmp_path, {rel: text})
    assert _told(report) == [(rel, kind)]
    (row,) = _missing(report)
    assert row[0] == rel and script in row[1]
    assert report["letter"] == "A"


def _block(line):
    return {"CLAUDE.md": "# Rules\n\n```bash\n%s\n```\n" % line}


QUIET = {
    "only mentioned": {"CLAUDE.md": "# Rules\n\nThe old `scripts/setup.sh` script was removed last year.\n"},
    "a list of the folder's files": _block("tools/source-lines.mjs      counts the lines\npackages/core      the parser"),
    "names a program exports": _block('"./types"\n"./react"'),
    "stands in a folder below": {"CLAUDE.md": "# Rules\n\nIn web/, run `node scripts/test.mjs`.\n", "web/scripts/test.mjs": "console.log(1)\n"},
    "no ending that says it is a script": _block("./gradlew test\n./dockle --input image.tar"),
    "outside the folder": _block("bash /tmp/x.sh\nbash ~/bin/y.sh"),
    "an installed package": _block("node node_modules/tool/cli.js"),
}


@pytest.mark.parametrize("name", QUIET)
def test_what_does_not_run_a_missing_script_gives_no_such_row(tmp_path, name):
    report = _grade(tmp_path, QUIET[name])
    assert _missing(report) == []
    assert report["letter"] == "A"
