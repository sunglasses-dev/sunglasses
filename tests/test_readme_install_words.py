"""The README quotes what `install`, `uninstall` and `doctor` print, and the quotes are the real words.

Three README blocks (the wiring commands, the doctor report and the refusal for a config file that is not
there) quoted older words than the release prints. Each test runs the real command in an empty home and
compares it with the README, so a change to either side shows here.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
README = (REPO / "README.md").read_text(encoding="utf-8")

SERVER = {"mcpServers": {"github": {"command": "python3", "args": ["-m", "sunglasses.proxy.echo_server"]}}}


def _run(tmp_path, *args):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items() if k not in ("SUNGLASSES_HOME", "CI")}
    env.update(HOME=str(home), PYTHONPATH=str(REPO), NO_COLOR="1")
    return subprocess.run([sys.executable, "-m", "sunglasses", *args], capture_output=True, text=True,
                          env=env, cwd=str(tmp_path), timeout=120)


def _block_after(heading_line):
    start = README.index(heading_line)
    fence = README.index("```", start)
    end = README.index("```", fence + 3)
    return README[fence:end]


def test_the_refusal_for_a_config_that_is_not_there_is_what_the_command_prints(tmp_path):
    shown = _block_after("**`install` edits a config; it never creates one.**")
    lines = [line for line in shown.splitlines()[1:] if line.strip()]
    assert len(lines) == 2
    done = _run(tmp_path, "install", "github", "--config", "/path/to/.mcp.json")
    assert done.returncode == 2
    printed = [line.strip() for line in done.stdout.splitlines() if line.strip()]
    assert printed == [line.strip() for line in lines]


def test_the_doctor_report_carries_the_line_the_readme_shows(tmp_path):
    config = tmp_path / "c.json"
    config.write_text(json.dumps({"mcpServers": {"notes": SERVER["mcpServers"]["github"]}}), encoding="utf-8")
    done = _run(tmp_path, "doctor", "--config", str(config))
    assert done.returncode == 3
    sentence = "The scanner needs no wrapped server. Run sunglasses scan <file> on any file."
    assert sentence in done.stdout
    assert sentence in README
    first = README.index("  Self-test PASSED deadline 20 ms")
    shown = README[first:README.index("```", first)]
    assert "DIRECT     notes  (config)" in shown and "ROUTE_UNVERIFIED  exit 3" in shown
    assert "DIRECT     notes  (config)" in done.stdout and "ROUTE_UNVERIFIED  exit 3" in done.stdout


def test_a_config_named_at_install_is_named_again_to_put_it_back(tmp_path):
    other = tmp_path / "other.json"
    other.write_text(json.dumps(SERVER), encoding="utf-8")
    before = other.read_bytes()
    assert _run(tmp_path, "install", "github", "--config", str(other)).returncode == 0
    refused = _run(tmp_path, "uninstall", "github")
    assert refused.returncode == 2 and other.read_bytes() != before
    assert _run(tmp_path, "uninstall", "github", "--config", str(other)).returncode == 0
    assert other.read_bytes() == before
    assert "sunglasses uninstall github --config ~/some/other.json" in README
    assert re.search(r"If you installed with --config, name the same file to put it back\.", README)
