"""What worked on 0.6.37 works the same: the old-behaviour table, base beside head.

Every row is one scenario run through the real CLI, on the default file (./.mcp.json) and on an explicit --config, with and without a command to wrap.
The expected values were measured on main before this change (exit codes, whether the file changed, the keys the file and the entry carry after
install, and whether uninstall gives the file back byte for byte). A row that differs on the head is a change of behaviour on the default path.
What is new is for the named clients only: the env marker, and the creation of a server map the file does not have yet, are tested in test_install_clients.py.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ENTRY = {"command": "echo", "args": ["hi"]}


def _doc(**kw):
    return json.dumps(kw, indent=2).encode() + b"\n"


SCENARIOS = {
    "ordinary entry": _doc(mcpServers={"probe": ENTRY}),
    "entry with an empty SUNGLASSES_WRAPPER in env": _doc(mcpServers={"probe": {**ENTRY, "env": {"SUNGLASSES_WRAPPER": ""}}}),
    "entry with a foreign SUNGLASSES_WRAPPER in env": _doc(mcpServers={"probe": {**ENTRY, "env": {"SUNGLASSES_WRAPPER": "test"}}}),
    "entry with other env keys": _doc(mcpServers={"probe": {**ENTRY, "env": {"KEEP": "v"}}}),
    "entry already carrying the x-sunglasses key": _doc(mcpServers={"probe": {**ENTRY, "x-sunglasses": {"foreign": True}}}),
    "file with settings and no mcpServers": _doc(theme="dark"),
    "file with an empty mcpServers": _doc(mcpServers={}),
    "file with other servers, the named one absent": _doc(mcpServers={"other": ENTRY}),
    "CRLF file with the entry": json.dumps({"mcpServers": {"probe": ENTRY}}, indent=2).replace("\n", "\r\n").encode() + b"\r\n",
    "file that is not JSON": b"not json\n",
}

# (file, scenario, command to wrap given, install exit, file changed, keys after, entry keys after, uninstall exit, file given back byte for byte)
TABLE = [
    ('default', 'ordinary entry', False, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('default', 'ordinary entry', True, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('default', 'entry with an empty SUNGLASSES_WRAPPER in env', False, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('default', 'entry with an empty SUNGLASSES_WRAPPER in env', True, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('default', 'entry with a foreign SUNGLASSES_WRAPPER in env', False, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('default', 'entry with a foreign SUNGLASSES_WRAPPER in env', True, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('default', 'entry with other env keys', False, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('default', 'entry with other env keys', True, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('default', 'entry already carrying the x-sunglasses key', False, 2, False, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 2, True),
    ('default', 'entry already carrying the x-sunglasses key', True, 2, False, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 2, True),
    ('default', 'file with settings and no mcpServers', False, 2, False, ['theme'], '-', 2, True),
    ('default', 'file with settings and no mcpServers', True, 2, False, ['theme'], '-', 2, True),
    ('default', 'file with an empty mcpServers', False, 2, False, ['mcpServers'], [], 2, True),
    ('default', 'file with an empty mcpServers', True, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('default', 'file with other servers, the named one absent', False, 2, False, ['mcpServers'], [], 2, True),
    ('default', 'file with other servers, the named one absent', True, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('default', 'CRLF file with the entry', False, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('default', 'CRLF file with the entry', True, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('default', 'file that is not JSON', False, 2, False, 'not json', '-', 2, True),
    ('default', 'file that is not JSON', True, 2, False, 'not json', '-', 2, True),
    ('--config', 'ordinary entry', False, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('--config', 'ordinary entry', True, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('--config', 'entry with an empty SUNGLASSES_WRAPPER in env', False, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('--config', 'entry with an empty SUNGLASSES_WRAPPER in env', True, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('--config', 'entry with a foreign SUNGLASSES_WRAPPER in env', False, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('--config', 'entry with a foreign SUNGLASSES_WRAPPER in env', True, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('--config', 'entry with other env keys', False, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('--config', 'entry with other env keys', True, 0, True, ['mcpServers'], ['args', 'command', 'env', 'x-sunglasses'], 0, True),
    ('--config', 'entry already carrying the x-sunglasses key', False, 2, False, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 2, True),
    ('--config', 'entry already carrying the x-sunglasses key', True, 2, False, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 2, True),
    ('--config', 'file with settings and no mcpServers', False, 2, False, ['theme'], '-', 2, True),
    ('--config', 'file with settings and no mcpServers', True, 2, False, ['theme'], '-', 2, True),
    ('--config', 'file with an empty mcpServers', False, 2, False, ['mcpServers'], [], 2, True),
    ('--config', 'file with an empty mcpServers', True, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('--config', 'file with other servers, the named one absent', False, 2, False, ['mcpServers'], [], 2, True),
    ('--config', 'file with other servers, the named one absent', True, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('--config', 'CRLF file with the entry', False, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('--config', 'CRLF file with the entry', True, 0, True, ['mcpServers'], ['args', 'command', 'x-sunglasses'], 0, True),
    ('--config', 'file that is not JSON', False, 2, False, 'not json', '-', 2, True),
    ('--config', 'file that is not JSON', True, 2, False, 'not json', '-', 2, True),
]


def _run(args, cwd, home):
    env = {k: v for k, v in os.environ.items() if k not in ("SUNGLASSES_HOME", "CI", "APPDATA")}
    env.update(HOME=str(home), PYTHONPATH=str(ROOT), NO_COLOR="1")
    return subprocess.run([sys.executable, "-B", "-m", "sunglasses", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("row", TABLE, ids=lambda r: "%s|%s|%s" % (r[0], r[1][:28], "argv" if r[2] else "no argv"))
def test_what_worked_before_works_the_same(tmp_path, row):
    where, name, with_argv, install_exit, changed, keys, entry, uninstall_exit, restored = row
    (tmp_path / "home").mkdir()
    (tmp_path / "proj").mkdir()
    body = SCENARIOS[name]
    cfg = tmp_path / "proj" / (".mcp.json" if where == "default" else "custom.json")
    cfg.write_bytes(body)
    flags = [] if where == "default" else ["--config", "custom.json"]
    done = _run(["install", "probe", *flags] + (["--", "echo", "hi"] if with_argv else []), tmp_path / "proj", tmp_path / "home")
    after = cfg.read_bytes()
    try:
        found = json.loads(after)
        found_keys = sorted(found)
        found_entry = sorted(found.get("mcpServers", {}).get("probe", {})) if isinstance(found.get("mcpServers"), dict) else "-"
    except ValueError:
        found_keys, found_entry = "not json", "-"
    undone = _run(["uninstall", "probe", *flags], tmp_path / "proj", tmp_path / "home")
    assert (done.returncode, after != body, found_keys, found_entry, undone.returncode, cfg.read_bytes() == body) == (
        install_exit, changed, keys, entry, uninstall_exit, restored)
