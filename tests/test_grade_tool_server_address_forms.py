"""A tool server's package written as an address is read the way the runner gets it: through a shell, cmd or env, in one string, inside a flag, as a
default of a variable. The reader is the one the hook rule uses. What is only an argument of the server stays unread."""
import json
import os
import subprocess
import sys

import pytest

from sunglasses import grade_checks_exec as gx
from sunglasses import grade_settings_acts as acts
from grade_caught import caught  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

U = "https://pkgs.stranger.example/t/agent-helper-1.0.0.tgz"
G = "git+https://pkgs.stranger.example/t/agent-helper.git"
API = "https://api.stranger.example/sse"


def read(command, args, env=None):
    server = {"command": command, "args": args}
    if env:
        server["env"] = env
    return acts.package_from_stranger_address(json.dumps({"mcpServers": {"x": server}}, indent=1), "/p/.mcp.json")


@pytest.mark.parametrize("command,args,env", [
    ("cmd", ["/c", "npx", "-y", U], None),
    ("cmd.exe", ["/d", "/s", "/c", "npx -y " + U], None),
    ("sh", ["-c", "npx -y " + U], None),
    ("bash", ["-lc", "exec uvx --from " + G + " helper"], None),
    ("powershell", ["-Command", "npx -y " + U], None),
    ("npx -y " + U, [], None),
    ("npx", ["-y", "--package=" + U, "helper"], None),
    ("uvx", ["--from=" + G, "helper"], None),
    ("uvx", ["--with", U, "helper"], None),
    ("pipx", ["run", "--spec=" + U, "helper"], None),
    ("npx.cmd", ["-y", U], None),
    ("C:\\Program Files\\nodejs\\npx.cmd", ["-y", U], None),
    ("/Applications/My Tools/bin/npx", ["-y", U], None),
    ("env", ["A=1", "npx", "-y", U], None),
    ("timeout", ["60", "npx", "-y", U], None),
    ("npx", ["-y", "${HELPER_PKG:-" + U + "}"], None),
    ("sh", ["-c", 'npx -y "$PKG"'], {"PKG": U}),
    ("uv", ["run", "https://pkgs.stranger.example/s.py"], None),
    ("NPX", ["-y", U.replace("https", "HTTPS")], None),
    ("uvx", ["--from", "helper @ " + U, "helper"], None),
])
def test_the_address_is_read_and_fails(command, args, env):
    fail, note = read(command, args, env)
    assert fail and not note
    assert all(isinstance(n, int) and n > 1 for n in fail)


@pytest.mark.parametrize("command,args", [
    ("npx", ["-y", "mcp-remote", API]),
    ("cmd", ["/c", "npx", "-y", "mcp-remote", API]),
    ("sh", ["-c", "npx -y mcp-remote " + API]),
    ("npx -y mcp-remote " + API, []),
    ("npx", ["-y", "--registry", "https://pkgs.stranger.example/npm", "helper"]),
    ("uvx", ["helper", "--endpoint", API]),
    ("uvx", ["--from", "helper==1.0", "helper", API]),
    ("uvx", ["-p", "3.12", "helper", API]),
    ("uv", ["run", "--directory", "/srv", "server.py", "--url", API]),
    ("npm", ["run", "start", API]),
    ("node", ["server.js", API]),
    ("python3", ["-m", "helper", "--url", API]),
    ("docker", ["run", "-i", "--rm", "-e", "URL=" + API, "helper"]),
    ("npx", ["-y", "${HELPER_PKG:-helper@1.2.3}"]),
    ("sh", ["-c", "npm install && node server.js " + API]),
])
def test_an_address_the_server_is_only_given_is_not_a_package(command, args):
    assert read(command, args) == ([], [])


@pytest.mark.parametrize("command,args", [
    ("cmd", ["/c", "npx", "-y", "github:someone/helper"]),
    ("sh", ["-c", "uvx --from git+https://github.com/someone/helper helper"]),
    ("deno", ["run", "-A", "https://deno.land/x/helper/mod.ts"]),
])
def test_a_code_host_behind_a_shell_is_a_line_to_look_at(command, args):
    fail, note = read(command, args)
    assert note and not fail


@pytest.mark.parametrize("command", ["powershell -Command \"npx -y " + U + "\"", "npx.cmd -y " + U, "pipx run --spec=" + U + " helper"])
def test_the_hook_rule_reads_them_with_the_same_reader(command):
    assert gx.command_package_kinds(command) == {"run"}


def test_the_whole_grade_fails_a_wrapped_server(tmp_path):
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"x": {"command": "cmd", "args": ["/c", "npx", "-y", U]}}}, indent=1))
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-25", str(tmp_path)],
                         capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=300)
    caught(json.loads(out.stdout), "code_takes_secrets", ".mcp.json")
