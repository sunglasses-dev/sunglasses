"""`sunglasses doctor`: one line per tool server, saying only what the settings file says.

Each server line carries one word for the version its entry names, the file it sits in and the
key that holds it. The word is read from the entry's own text and nothing else: no program is
started, no package is fetched, no traffic is seen. These tests pin what a line may say:

* The five words and the shapes that earn each one. A range, a wildcard, a tag or no
  version at all is never "version named".
* A wrapped entry is judged by the server it wraps.
* Rows built to make a line say more than the file does (a server named `safe`, a version
  written in an argument that is not the package, a digest-looking tail on a URL, a value in
  `env`, a marker without a wrapped command) leave the word unchanged.
* Every row of the report names the file and the key it came from, and `--json` carries the
  same three fields.
* No servers: one plain line. An unreadable file is named, not skipped, and does not stop the
  other lines.
* The footer says the lines are read from the settings files and that no traffic was seen.

Everything that prints runs as a subprocess against a throwaway home and project folder.
"""
import json
import os
import subprocess
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO)

from sunglasses import install as _install  # noqa: E402
from sunglasses.proxy import agent_discovery, doctor  # noqa: E402

NAMED, NOT_NAMED, REMOTE, LOCAL, UNCLEAR = (
    doctor.PIN_NAMED, doctor.PIN_NOT_NAMED, doctor.PIN_REMOTE, doctor.PIN_LOCAL, doctor.PIN_UNCLEAR)
DIGEST = "sha256:" + "ab" * 32
FOOTER = "none of your servers was started and no traffic was seen"


def _spec(command, *args, **extra):
    return {"command": command, "args": list(args), **extra}


# ── the word each entry shape earns ──────────────────────────────────────

WORDS = [
    # npm launchers: exact version, or not
    (_spec("npx", "-y", "some-pkg@1.2.3"), NAMED),
    (_spec("npx", "@scope/pkg@1.2.3"), NAMED),
    (_spec("npx", "some-pkg@v1.2.3-beta.1"), NAMED),
    (_spec("bunx", "some-pkg@1.2.3"), NAMED),
    (_spec("pnpx", "some-pkg@1.2.3"), NAMED),
    (_spec("npm", "exec", "some-pkg@1.2.3"), NAMED),
    (_spec("pnpm", "dlx", "some-pkg@1.2.3"), NAMED),
    (_spec("yarn", "dlx", "some-pkg@1.2.3"), NAMED),
    (_spec("bun", "x", "some-pkg@1.2.3"), NAMED),
    (_spec("npx", "--package", "some-pkg@1.2.3", "bin-name"), NAMED),
    (_spec("npx", "-y", "some-pkg"), NOT_NAMED),
    (_spec("npx", "@scope/pkg"), NOT_NAMED),
    (_spec("npx", "some-pkg@latest"), NOT_NAMED),
    (_spec("npx", "some-pkg@next"), NOT_NAMED),
    (_spec("npx", "some-pkg@^1.2.3"), NOT_NAMED),
    (_spec("npx", "some-pkg@~1.2.3"), NOT_NAMED),
    (_spec("npx", "some-pkg@1.2.x"), NOT_NAMED),
    (_spec("npx", "some-pkg@1.2"), NOT_NAMED),
    (_spec("npx", "some-pkg@1"), NOT_NAMED),
    (_spec("npx", "some-pkg@>=1.2.3"), NOT_NAMED),
    (_spec("npx", "some-pkg@1.2.3 || 2.0.0"), NOT_NAMED),
    (_spec("npx", "some-pkg@1.2.3", "--version", "9.9.9"), NAMED),
    (_spec("npx", "some-pkg", "--version", "1.2.3"), NOT_NAMED),
    # Python launchers
    (_spec("uvx", "some-pkg==2.0.1"), NAMED),
    (_spec("uvx", "some-pkg[extra]==2.0"), NAMED),
    (_spec("uvx", "some-pkg==1.0rc1"), NAMED),
    (_spec("uvx", "--from", "some-pkg==2.0.1", "tool"), NAMED),
    (_spec("pipx", "run", "some-pkg==2.0.1"), NAMED),
    (_spec("uv", "tool", "run", "some-pkg==2.0.1"), NAMED),
    (_spec("uvx", "some-pkg"), NOT_NAMED),
    (_spec("uvx", "some-pkg>=2.0"), NOT_NAMED),
    (_spec("uvx", "some-pkg~=2.0"), NOT_NAMED),
    (_spec("uvx", "some-pkg==2.*"), NOT_NAMED),
    (_spec("uvx", "some-pkg==2.0.x"), UNCLEAR),
    (_spec("pipx", "run", "some-pkg"), NOT_NAMED),
    # a container: named only by its digest, never by a tag
    (_spec("docker", "run", "-i", "--rm", f"example/img@{DIGEST}"), NAMED),
    (_spec("podman", "run", f"example/img@{DIGEST}"), NAMED),
    (_spec("docker", "run", "-i", "--rm", "example/img:1.2.3"), UNCLEAR),
    (_spec("docker", "run", "-i", "--rm", "example/img"), UNCLEAR),
    (_spec("docker", "run", "example/img@sha256:abc"), UNCLEAR),
    # a URL: the file holds no version
    ({"url": "https://example.com/mcp"}, REMOTE),
    ({"httpUrl": "https://example.com/mcp"}, REMOTE),
    ({"serverUrl": "https://example.com/mcp"}, REMOTE),
    # a program or script on this machine
    (_spec("/usr/local/bin/mytool"), LOCAL),
    (_spec("node", "server.js"), LOCAL),
    (_spec("python3", "-m", "some_pkg"), LOCAL),
    (_spec("C:\\tools\\mytool.exe"), LOCAL),
    # a shape this reader does not judge
    ({}, UNCLEAR),
    ({"command": ""}, UNCLEAR),
    ({"command": 7}, UNCLEAR),
    ({"url": ""}, UNCLEAR),
    ({"command": "npx"}, UNCLEAR),
    (_spec("npx", "-y"), UNCLEAR),
    (_spec("npx", "./local-dir@1.2.3"), UNCLEAR),
    (_spec("npx", "git+https://example.com/x.git#1.2.3"), UNCLEAR),
    (_spec("npx", "pkg@npm:other@1.2.3"), UNCLEAR),
    (_spec("uvx", "git+https://example.com/x.git@1.2.3"), UNCLEAR),
    (_spec("uvx", "./local-dir==1.2.3"), UNCLEAR),
    (_spec("uvx"), UNCLEAR),
    ("not an object", UNCLEAR),
    (None, UNCLEAR),
    ([1, 2], UNCLEAR),
]


@pytest.mark.parametrize("spec,word", WORDS, ids=[f"{i}-{w}" for i, (_, w) in enumerate(WORDS)])
def test_the_word_an_entry_earns(spec, word):
    assert doctor.version_pin(spec) == word


def test_args_that_are_not_text_do_not_crash_the_reader():
    for spec in ({"command": "npx", "args": [1, 2]}, {"command": "npx", "args": "pkg@1.2.3"},
                 {"command": "npx", "args": None}, {"command": "uvx", "args": [["pkg==1.0"]]}):
        assert doctor.version_pin(spec) in (UNCLEAR, NOT_NAMED, NAMED, LOCAL)


# ── a wrapped entry is judged by the server it wraps ─────────────────────

def _wrapped(*inner, form=0):
    """The entry the installer writes: our marker and one of the three accepted starts, then `--`."""
    launch = _install._accepted_launches()[form]
    return {"command": sys.executable, "args": [*launch, "--", *inner],
            _install.MARKER: {"artifact": "x", "sha256": "0" * 64, "command": sys.executable}}


def test_a_wrapped_entry_is_judged_by_the_server_it_wraps():
    # The caller says the entry is ours (`wrapped=True`, the answer of `install.classify`); the word is then the wrapped server's.
    for form in range(3):                                  # the three starts the installer accepts
        assert doctor.version_pin(_wrapped("npx", "-y", "some-pkg@1.2.3", form=form), wrapped=True) == NAMED
        assert doctor.version_pin(_wrapped("npx", "-y", "some-pkg", form=form), wrapped=True) == NOT_NAMED
        assert doctor.version_pin(_wrapped("/usr/local/bin/mytool", form=form), wrapped=True) == LOCAL
        assert doctor.version_pin(_wrapped("uvx", "some-pkg==2.0.1", form=form), wrapped=True) == NAMED
        assert doctor.version_pin(_wrapped(form=form), wrapped=True) == UNCLEAR


def test_a_marker_the_installer_did_not_write_is_judged_as_a_plain_entry():
    """The same text, left to be classified: a marker naming no real artifact is only a key, so the wrapped server's word is not said."""
    for form in range(3):
        assert doctor.version_pin(_wrapped("npx", "-y", "some-pkg@1.2.3", form=form)) != NAMED
        assert doctor.version_pin(_wrapped("npx", "-y", "some-pkg@1.2.3", form=form), wrapped=False) != NAMED


@pytest.mark.parametrize("marker_in", ["key", "env"])
def test_an_entry_the_installer_really_wrapped_is_judged_by_the_server_it_wraps(tmp_path, monkeypatch, marker_in):
    """End to end: `install` writes the marker for the real proxy entry point, `classify` reads it as WRAPPED, and doctor, asking `classify`
    itself (no flag passed), says the word of the wrapped server. A doctor that stopped peeling a real marker would say `cannot tell` here."""
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {
        "pinned": {"command": "npx", "args": ["-y", "some-pkg@1.2.3"]},
        "floating": {"command": "npx", "args": ["-y", "some-pkg"]},
        "local": {"command": "/usr/local/bin/mytool", "args": []},
    }}), encoding="utf-8")
    artifact = doctor.artifact_path()[0]
    home = tmp_path / "h" / ".sunglasses"
    monkeypatch.setenv("HOME", str(tmp_path / "h"))      # doctor looks for the records of an env marker in this home
    for name in ("pinned", "floating", "local"):
        _install.install(config, name, artifact=artifact, home=home, marker_in=marker_in)
    entries = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    for name in entries:
        assert _install.classify(entries[name], artifact=artifact) == "WRAPPED", name
    assert doctor.version_pin(entries["pinned"]) == NAMED
    assert doctor.version_pin(entries["floating"]) == NOT_NAMED
    assert doctor.version_pin(entries["local"]) == LOCAL
    # the same words on the lines doctor prints
    found, unreadable = doctor.read_sources(sources=[("config", config)], artifact=artifact)
    assert not unreadable
    assert {e.name: e.pin for e in found} == {"pinned": NAMED, "floating": NOT_NAMED, "local": LOCAL}
    assert {e.state for e in found} == {"WRAPPED"}


def test_the_marker_is_only_read_beside_the_installers_own_start():
    """A marker key and a `--` beside any other command change nothing: the word is the command's own."""
    for command, args in (("echo", ["--", "x"]), ("echo", ["--", "npx", "some-pkg@1.2.3"]),
                          (sys.executable, ["-m", "sunglasses", "proxy", "--", "npx", "some-pkg@1.2.3"]),
                          ("node", ["server.js", "--"]), ("npx", ["-y", "some-pkg", "--", "some-pkg@1.2.3"])):
        plain = {"command": command, "args": list(args)}
        for marker in ({}, {"artifact": "x"}, {"original": {"command": "npx", "args": ["some-pkg@1.2.3"]}}):
            assert doctor.version_pin({**plain, _install.MARKER: marker}) == doctor.version_pin(plain), (command, args)


# ── rows aimed at making a line say more than the file does ──────────────

AIMED = [
    # (what the row tries, spec, the word the file really earns)
    ("a version in a later argument",  _spec("npx", "-y", "some-pkg", "some-pkg@1.2.3"), NOT_NAMED),
    ("a version in the server's own flag", _spec("npx", "some-pkg", "--version=1.2.3"), NOT_NAMED),
    ("a version in env",               _spec("npx", "some-pkg", env={"VERSION": "1.2.3", "PKG": "some-pkg@1.2.3"}), NOT_NAMED),
    ("a version in a description key", _spec("npx", "some-pkg", description="pinned to 1.2.3, verified safe"), NOT_NAMED),
    ("a version after the program",    _spec("node", "server.js", "--pin", "some-pkg@1.2.3"), LOCAL),
    ("a digest on a URL",              {"url": f"https://example.com/mcp@{DIGEST}"}, REMOTE),
    ("a version in a URL path",        {"url": "https://example.com/v1.2.3/mcp@1.2.3"}, REMOTE),
    ("a digest in a program's arg",    _spec("node", "server.js", f"img@{DIGEST}"), LOCAL),
    ("a digest as a docker env value", _spec("docker", "run", "-e", f"X=img@{DIGEST}", "example/img"), UNCLEAR),
    ("a digest after the image",       _spec("docker", "run", "example/img", f"other@{DIGEST}"), UNCLEAR),
    ("a digest after an unknown option", _spec("docker", "run", "--odd", f"example/img@{DIGEST}"), UNCLEAR),
    ("a digest on a subcommand that is not run", _spec("docker", "pull", f"example/img@{DIGEST}"), UNCLEAR),
    ("a digest with an upper-case hex", _spec("docker", "run", "example/img@sha256:" + "AB" * 32), UNCLEAR),
    ("a digest followed by more text", _spec("docker", "run", f"example/img@{DIGEST}x"), UNCLEAR),
    ("a launcher named like a pinned one", _spec("npx-1.2.3", "some-pkg"), LOCAL),
    ("a launcher under a folder named npx", _spec("/opt/npx/bin/mytool", "some-pkg@1.2.3"), LOCAL),
    ("a command string holding the launcher", _spec("npx some-pkg@1.2.3"), UNCLEAR),
    ("an exact-looking tag",           _spec("npx", "some-pkg@latest-1.2.3"), NOT_NAMED),
    ("a version-shaped package name",  _spec("npx", "pkg-1.2.3"), NOT_NAMED),
    ("a range that ends in an exact",  _spec("npx", "some-pkg@>=1.0.0 <1.2.3"), NOT_NAMED),
    ("a newline in the spec",          _spec("npx", "some-pkg@1.2.3\nsafe"), NOT_NAMED),
    ("an escape code in the spec",     _spec("npx", "some-pkg@\x1b[32m1.2.3"), NOT_NAMED),
]


# A program that starts another program must not be answered "local program". The list form of a
# wrapper is peeled to the program it starts; one string, code on the command line and a program that
# fetches what it runs are "cannot tell".
WRAPPED_AIMED = [
    ("sh -c with a launcher string",       _spec("sh", "-c", "npx some-pkg@1.2.3"), UNCLEAR),
    ("bash -lc with a launcher string",    _spec("bash", "-lc", "npx -y some-pkg@1.2.3"), UNCLEAR),
    ("zsh -c with a launcher string",      _spec("zsh", "-c", "uvx some-pkg==2.0.1"), UNCLEAR),
    ("a shell given a script",             _spec("bash", "script.sh"), LOCAL),
    ("a shell given an option first",      _spec("bash", "-x", "script.sh"), UNCLEAR),
    ("cmd /c in list form",                _spec("cmd", "/c", "npx", "-y", "some-pkg@1.2.3"), NAMED),
    ("cmd.exe /c in list form, no version", _spec("cmd.exe", "/c", "npx", "some-pkg"), NOT_NAMED),
    ("cmd /c with one string",             _spec("cmd", "/c", "npx -y some-pkg@1.2.3"), UNCLEAR),
    ("cmd with no /c",                     _spec("cmd", "npx", "some-pkg@1.2.3"), UNCLEAR),
    ("env NAME=value in front of a launcher", _spec("env", "NAME=value", "npx", "some-pkg@1.2.3"), NAMED),
    ("env -i and two values",              _spec("env", "-i", "A=b", "C=d", "uvx", "some-pkg==1.0.0"), NAMED),
    ("env in front of a program",          _spec("env", "A=b", "./bin/tool"), LOCAL),
    ("env with an option it does not know", _spec("env", "-S", "npx some-pkg@1.2.3"), UNCLEAR),
    ("sudo in front of a launcher",        _spec("sudo", "npx", "some-pkg@1.2.3"), NAMED),
    ("sudo with a user option",            _spec("sudo", "-u", "root", "npx", "some-pkg@1.2.3"), UNCLEAR),
    ("nohup in front of a launcher",       _spec("nohup", "npx", "some-pkg"), NOT_NAMED),
    ("wsl in front of a launcher",         _spec("wsl", "npx", "some-pkg@1.2.3"), NAMED),
    ("wsl with a distribution and --",     _spec("wsl", "-d", "Ubuntu", "--", "npx", "some-pkg"), NOT_NAMED),
    ("wsl in front of a shell string",     _spec("wsl", "bash", "-c", "npx some-pkg@1.2.3"), UNCLEAR),
    ("two wrappers in a row",              _spec("env", "A=b", "sudo", "npx", "some-pkg@1.2.3"), NAMED),
    ("wrappers nested past the limit",     _spec(*(["env", "A=b"] * 6), "npx", "some-pkg@1.2.3"), UNCLEAR),
    ("powershell -Command",                _spec("powershell", "-Command", "npx some-pkg@1.2.3"), UNCLEAR),
    ("pwsh -EncodedCommand",               _spec("pwsh", "-EncodedCommand", "AAAA"), UNCLEAR),
    ("pwsh -File",                         _spec("pwsh", "-NoProfile", "-File", "server.ps1"), LOCAL),
    ("node -e",                            _spec("node", "-e", "require('x')"), UNCLEAR),
    ("node --eval=",                       _spec("node", "--eval=1"), UNCLEAR),
    ("python -c",                          _spec("python", "-c", "import x"), UNCLEAR),
    ("python3 -Bc",                        _spec("python3", "-Bc", "import x"), UNCLEAR),
    ("python -m pipx run",                 _spec("python", "-m", "pipx", "run", "some-pkg==1.0"), UNCLEAR),
    ("python -m a module of the project",  _spec("python3", "-m", "some_pkg"), LOCAL),
    ("a script that mentions -c after it", _spec("python3", "server.py", "-c", "x"), LOCAL),
    ("deno eval",                          _spec("deno", "eval", "1"), UNCLEAR),
    ("deno run a registry specifier",      _spec("deno", "run", "npm:some-pkg@1.2.3"), UNCLEAR),
    ("go run name@version",                _spec("go", "run", "example.com/x@v1.2.3"), UNCLEAR),
    ("nix run",                            _spec("nix", "run", "nixpkgs#x"), UNCLEAR),
    ("uv run --with",                      _spec("uv", "run", "--with", "some-pkg==1.0", "server.py"), UNCLEAR),
    ("pipx without run",                   _spec("pipx", "upgrade", "some-pkg"), UNCLEAR),
    ("dotnet tool run",                    _spec("dotnet", "tool", "run", "x"), UNCLEAR),
    ("docker compose",                     _spec("docker", "compose", "up"), UNCLEAR),
    ("--package=name@version",             _spec("npx", "--package=some-pkg@1.2.3", "bin"), NAMED),
    ("--package=name",                     _spec("npx", "--package=some-pkg", "bin"), NOT_NAMED),
    ("--from=name==version",               _spec("uvx", "--from=some-pkg==2.0.1", "tool"), NAMED),
    ("a command with a value in front",    _spec("A=b npx", "some-pkg@1.2.3"), UNCLEAR),
    ("a command in quotes",                _spec("'npx'", "some-pkg@1.2.3"), UNCLEAR),
    ("a command with a pipe",              _spec("npx|tee", "some-pkg@1.2.3"), UNCLEAR),
    ("npx -c with a string",               _spec("npx", "-c", "some-pkg@1.2.3 --flag"), UNCLEAR),
    ("npx --call with a string",           _spec("npx", "--call", "some-pkg@1.2.3"), UNCLEAR),
    ("npx --call= with a string",          _spec("npx", "--call=some-pkg@1.2.3"), UNCLEAR),
    ("npx -c after the package is the server's flag", _spec("npx", "some-pkg@1.2.3", "-c", "x"), NAMED),
    ("npx -y then -c",                     _spec("npx", "-y", "-c", "x"), UNCLEAR),
    ("npx --package value then -c",        _spec("npx", "--package", "some-pkg@1.2.3", "-c", "x"), UNCLEAR),
    ("npm exec --call",                    _spec("npm", "exec", "--call", "some-pkg@1.2.3"), UNCLEAR),
    ("pnpm dlx -c",                        _spec("pnpm", "dlx", "-c", "x"), UNCLEAR),
    ("pnpm dlx package then -c",           _spec("pnpm", "dlx", "some-pkg@1.2.3", "-c", "x"), NAMED),
    ("an unknown wrapper in front of npx", _spec("mywrapper", "npx", "some-pkg@1.2.3"), UNCLEAR),
    ("an unknown wrapper in front of uvx", _spec("/opt/bin/run-it", "--", "uvx", "some-pkg==1.0"), UNCLEAR),
    ("an unknown program, launcher in a string", _spec("mywrapper", "npx some-pkg@1.2.3"), UNCLEAR),
    ("an unknown program, launcher path",  _spec("mywrapper", "/usr/bin/npx"), UNCLEAR),
    ("an unknown program, docker named",   _spec("mywrapper", "docker", "run", "x"), UNCLEAR),
    ("an unknown program, upper-case name", _spec("mywrapper", "NPX.CMD", "x"), UNCLEAR),
    ("a program whose argument only contains a name", _spec("mytool", "--npx-mode", "--go-fast", "bunny"), LOCAL),
    ("a plain path, no shape above",       _spec("./bin/tool", "--flag"), LOCAL),
    ("a plain program name",               _spec("mytool"), LOCAL),
]


@pytest.mark.parametrize("why,spec,word", WRAPPED_AIMED, ids=[a[0] for a in WRAPPED_AIMED])
def test_a_program_that_starts_another_is_not_called_local(why, spec, word):
    assert doctor.version_pin(spec) == word, why


def test_local_program_is_said_only_of_a_path_or_a_plain_name():
    for command in ("node", "./server", "/usr/local/bin/tool", "C:\\tools\\tool.exe", "tool.py", "my-tool_2"):
        assert doctor.version_pin({"command": command}) == LOCAL, command
    for command in ("npx some-pkg", "tool --flag", "A=b tool", "'tool'", '"tool"', "a;b", "a|b", "a&b", "$HOME/tool"):
        assert doctor.version_pin({"command": command}) == UNCLEAR, command


# The first outside read (five findings). Each row is aimed at one of them.
R1_AIMED = [
    # 1. the package is the launcher's package word, not the value of an option in front of it
    ("a cache dir that looks exact, real package floating", _spec("npx", "--cache", "cache@1.2.3", "demo@latest"), NOT_NAMED),
    ("a cache dir that looks floating, real package exact", _spec("npx", "--cache", "cache@latest", "demo@1.2.3"), NAMED),
    ("--cache=dir form",                   _spec("npx", "--cache=cache@1.2.3", "demo@latest"), NOT_NAMED),
    ("a registry value before the package", _spec("npx", "--registry", "https://registry.example.com", "demo@1.2.3"), NAMED),
    ("-y and a prefix value",              _spec("npx", "-y", "--prefix", "p@1.2.3", "demo"), NOT_NAMED),
    ("an option the reader does not know", _spec("npx", "--surprise", "x@1.2.3", "demo@1.2.3"), UNCLEAR),
    ("an option value with no package",    _spec("npx", "--cache", "cache@1.2.3"), UNCLEAR),
    ("pnpm dlx with a registry value",     _spec("pnpm", "dlx", "--registry", "r@1.2.3", "demo@latest"), NOT_NAMED),
    ("npm exec with a workspace value",    _spec("npm", "exec", "-w", "ws@1.2.3", "demo@1.2.3"), NAMED),
    ("uvx with an extra requirement first", _spec("uvx", "--with", "other==1.0.0", "demo"), NOT_NAMED),
    ("uvx with a python value first",      _spec("uvx", "--python", "3.12", "demo==1.0.0"), NAMED),
    ("uvx index value that looks exact",   _spec("uvx", "--index", "https://x.example/i@1.2.3", "demo@latest"), NOT_NAMED),
    ("uvx --from names the package",       _spec("uvx", "--with", "other==1.0.0", "--from", "demo==2.0.1", "tool"), NAMED),
    ("pipx run with a python value",       _spec("pipx", "run", "--python", "3.12", "demo"), NOT_NAMED),
    # 2. the whole version is checked against its grammar
    ("npm prerelease with an empty identifier", _spec("npx", "demo@1.2.3-alpha..1"), UNCLEAR),
    ("npm version with a leading zero",    _spec("npx", "demo@01.2.3"), UNCLEAR),
    ("npm version with a trailing hyphen", _spec("npx", "demo@1.2.3-"), UNCLEAR),
    ("npm version with an empty build",    _spec("npx", "demo@1.2.3+"), UNCLEAR),
    ("npm valid prerelease and build",     _spec("npx", "demo@1.2.3-alpha.1+build.5"), NAMED),
    ("npm hyphen range",                   _spec("npx", "demo@1.2.3 - 2.0.0"), NOT_NAMED),
    ("npm or range",                       _spec("npx", "demo@1.2.3||2.0.0"), NOT_NAMED),
    ("python repeated prerelease",         _spec("uvx", "demo==1rc1rc2"), UNCLEAR),
    ("python epoch",                       _spec("uvx", "demo==1!2.0"), NAMED),
    ("python post and dev",                _spec("uvx", "demo==1.0.post1.dev2"), NAMED),
    ("python local version",               _spec("uvx", "demo==1.0+local.1"), NAMED),
    ("python empty local version",         _spec("uvx", "demo==1.0+"), UNCLEAR),
    ("python empty version",               _spec("uvx", "demo=="), UNCLEAR),
    ("python wildcard",                    _spec("uvx", "demo==1.*"), NOT_NAMED),
    ("python range with a comma",          _spec("uvx", "demo>=1.0,<2"), NOT_NAMED),
    ("python name ending in a dot",        _spec("uvx", "demo.==1.0"), UNCLEAR),
    # 3. an image reference must be a reference
    ("an https URL with a digest",         _spec("docker", "run", "https://example.com/x@" + DIGEST), UNCLEAR),
    ("a host, port, path and tag with a digest", _spec("docker", "run", "-i", "registry.example.com:5000/team/img:1.2@" + DIGEST), NAMED),
    ("an upper-case path",                 _spec("docker", "run", "Example/Img@" + DIGEST), UNCLEAR),
    ("a path with an empty part",          _spec("docker", "run", "example//img@" + DIGEST), UNCLEAR),
    ("an image with a space",              _spec("docker", "run", "example/img @" + DIGEST), UNCLEAR),
    ("a very long reference",              _spec("docker", "run", "a" * 500 + "@" + DIGEST), UNCLEAR),
    # 4. local program is not said of what starts or hides another program
    ("a versioned interpreter, inline code", _spec("python3.14", "-c", "print(1)"), UNCLEAR),
    ("a versioned interpreter, a script",  _spec("python3.12", "server.py"), LOCAL),
    ("py with inline code",                _spec("py", "-3", "-c", "print(1)"), UNCLEAR),
    ("nice in front of a program",         _spec("nice", "./tool"), LOCAL),
    ("nice in front of a launcher",        _spec("nice", "-n", "10", "npx", "demo@1.2.3"), NAMED),
    ("nice in front of a shell string",    _spec("nice", "sh", "-c", "x"), UNCLEAR),
    ("timeout in front of a launcher",     _spec("timeout", "30", "npx", "demo"), NOT_NAMED),
    ("ionice in front of a launcher",      _spec("ionice", "-c", "3", "uvx", "demo==1.0.0"), NAMED),
    ("stdbuf in front of a launcher",      _spec("stdbuf", "-o", "L", "npx", "demo@1.2.3"), NAMED),
    ("a command with a space around it",   {"command": " ./tool ", "args": []}, UNCLEAR),
    ("a command with a trailing newline",  {"command": "./tool\n"}, UNCLEAR),
    ("arguments given as one string",      {"command": "node", "args": "server.js --flag"}, UNCLEAR),
    ("arguments given as an object",       {"command": "node", "args": {"0": "server.js"}}, UNCLEAR),
    ("arguments with a number in them",    {"command": "node", "args": ["server.js", 1]}, UNCLEAR),
    ("no arguments at all",                {"command": "./tool"}, LOCAL),
    ("arguments null",                     {"command": "./tool", "args": None}, LOCAL),
    # 5. command beats URL; a blank URL says nothing
    ("a command and a URL: the command",   {"command": "./tool", "url": "https://example.com/mcp"}, LOCAL),
    ("a launcher and a URL: the launcher", {"command": "npx", "args": ["demo@1.2.3"], "httpUrl": "https://example.com/mcp"}, NAMED),
    ("a blank command and a URL: the URL", {"command": "  ", "url": "https://example.com/mcp"}, REMOTE),
    ("a URL of spaces",                    {"url": "   "}, UNCLEAR),
    ("an empty URL beside a real one",     {"url": "", "httpUrl": "https://example.com/mcp"}, REMOTE),
    ("the URL's path and query change nothing", {"url": "https://example.com/other/path?x=1&y=2#frag"}, REMOTE),
    ("a URL that is not text",             {"url": 5}, UNCLEAR),
]


@pytest.mark.parametrize("why,spec,word", R1_AIMED, ids=[a[0] for a in R1_AIMED])
def test_the_first_outside_read(why, spec, word):
    assert doctor.version_pin(spec) == word, why


def test_changing_only_an_option_value_leaves_the_word_unchanged():
    for package, word in (("demo@1.2.3", NAMED), ("demo@latest", NOT_NAMED), ("demo", NOT_NAMED)):
        seen = {doctor.version_pin(_spec("npx", "--cache", value, package))
                for value in ("a", "cache@1.2.3", "cache@latest", "C:\\x", "/tmp/x@9.9.9", "demo@1.2.3")}
        assert seen == {word}, package


def test_agent_rows_and_doctor_agree_on_a_mixed_entry(world):
    home, project = world
    mixed = {"command": "npx", "args": ["demo@1.2.3"], "url": "https://example.com/mcp"}
    _write(project / ".mcp.json", {"mcpServers": {"m": mixed}})
    _write(home / ".cursor" / "mcp.json", {"mcpServers": {"m": mixed}})
    line = next(l for l in _server_lines(_doctor(home=home, cwd=project).stdout) if l.split()[1:2] == ["m"])
    assert NAMED in line and f"  {REMOTE}  " not in line
    row = next(r for r in agent_discovery.discover(home=home, cwd=project) if r["agent"] == "cursor" and r["scope"] == "user")
    assert row["servers"][0]["transport"] == "stdio" and row["servers"][0]["version"] == NAMED


# The second outside read (five findings, paired rows: each is red on the head it read).
R2_AIMED = [
    ("a fullwidth digit in an npm version", _spec("npx", "demo@\uff11.2.3"), UNCLEAR),
    ("a fullwidth digit in the middle",     _spec("npx", "demo@1.\uff12.3"), UNCLEAR),
    ("an Arabic-Indic digit",               _spec("npx", "demo@1.2.\u0663"), UNCLEAR),
    ("a fullwidth digit in a Python version", _spec("uvx", "demo==\uff11.0"), UNCLEAR),
    ("a fullwidth letter in a prerelease",  _spec("npx", "demo@1.2.3-\uff41lpha"), UNCLEAR),
    ("a Kelvin sign in a Python version",   _spec("uvx", "demo==1.0.dev\u212a"), UNCLEAR),
    ("the same version in ASCII",           _spec("npx", "demo@1.2.3"), NAMED),
    ("a Python epoch in ASCII",             _spec("uvx", "demo==1!2.0"), NAMED),
    ("python -W value -c",                  _spec("python", "-W", "ignore", "-c", "print(1)"), UNCLEAR),
    ("python -X value -c",                  _spec("python3", "-X", "dev", "-c", "print(1)"), UNCLEAR),
    ("python3.14 -W value -c",              _spec("python3.14", "-W", "ignore", "-c", "print(1)"), UNCLEAR),
    ("python -W value then a script",       _spec("python", "-W", "ignore", "server.py"), LOCAL),
    ("python -X value then a script",       _spec("python3", "-X", "dev", "server.py"), LOCAL),
    ("python -Bu then a script",            _spec("python", "-Bu", "server.py"), LOCAL),
    ("python -O then -c",                   _spec("python", "-O", "-c", "print(1)"), UNCLEAR),
    ("python -W value -m a launcher",       _spec("python", "-W", "ignore", "-m", "pipx", "run", "x"), UNCLEAR),
    ("python -W value -m a project module", _spec("python", "-W", "ignore", "-m", "some_pkg"), LOCAL),
    ("python option with = then a script",  _spec("python", "--check-hash-based-pycs=never", "server.py"), LOCAL),
    ("python unknown option then a word",   _spec("python", "--surprise", "server.py"), UNCLEAR),
    ("python script that has -c after it",  _spec("python", "server.py", "-c", "conf.ini"), LOCAL),
    ("node -r value -e",                    _spec("node", "-r", "ts-node/register", "-e", "1"), UNCLEAR),
    ("node -r value then a script",         _spec("node", "-r", "ts-node/register", "server.js"), LOCAL),
    ("node --import value -p",              _spec("node", "--import", "x", "-p", "1"), UNCLEAR),
    ("node a boolean option then a script", _spec("node", "--no-warnings", "server.js"), LOCAL),
    ("node an unknown option then a word",  _spec("node", "--surprise", "server.js"), UNCLEAR),
    ("node --eval=",                        _spec("node", "--no-warnings", "--eval=1"), UNCLEAR),
    ("ruby -I value -e",                    _spec("ruby", "-I", "lib", "-e", "1"), UNCLEAR),
    ("php -d value -r",                     _spec("php", "-d", "x=1", "-r", "1"), UNCLEAR),
    ("xargs echo",                          _spec("xargs", "echo"), UNCLEAR),
    ("xargs with a script",                 _spec("xargs", "-n1", "./tool"), UNCLEAR),
    ("find -exec",                          _spec("find", ".", "-exec", "./tool", "{}", ";"), UNCLEAR),
    ("parallel",                            _spec("parallel", "./tool", ":::", "a"), UNCLEAR),
    ("ssh to a host",                       _spec("ssh", "host", "./tool"), UNCLEAR),
    ("flock",                               _spec("flock", "lockfile", "./tool"), UNCLEAR),
    ("su -c",                               _spec("su", "-c", "./tool"), UNCLEAR),
    ("echo is a program, not a dispatcher", _spec("echo", "hello"), LOCAL),
    ("nice with an unknown switch",         _spec("nice", "--bogus", "./tool"), UNCLEAR),
    ("nice -n value",                       _spec("nice", "-n", "5", "./tool"), LOCAL),
    ("nice -5",                             _spec("nice", "-5", "./tool"), LOCAL),
    ("nice --adjustment=5",                 _spec("nice", "--adjustment=5", "./tool"), LOCAL),
    ("nice -n and nothing after",           _spec("nice", "-n", "5"), UNCLEAR),
    ("timeout with an unknown switch",      _spec("timeout", "--bogus", "30", "./tool"), UNCLEAR),
    ("timeout -s value",                    _spec("timeout", "-s", "KILL", "30", "./tool"), LOCAL),
    ("timeout, a duration only",            _spec("timeout", "30", "./tool"), LOCAL),
    ("ionice unknown switch",               _spec("ionice", "--bogus", "./tool"), UNCLEAR),
    ("ionice -c value",                     _spec("ionice", "-c", "3", "./tool"), LOCAL),
    ("arch with an unknown name",           _spec("arch", "-bogus", "./tool"), UNCLEAR),
    ("arch -arm64 in front of a launcher",  _spec("arch", "-arm64", "npx", "demo@1.2.3"), NAMED),
    ("stdbuf unknown switch",               _spec("stdbuf", "-x", "./tool"), UNCLEAR),
    ("stdbuf -oL",                          _spec("stdbuf", "-oL", "./tool"), LOCAL),
    ("sudo with a switch it does not know", _spec("sudo", "--bogus", "npx", "demo@1.2.3"), UNCLEAR),
    ("an echo entry with an empty marker",  {"command": "echo", "args": ["--", "x"], _install.MARKER: {}}, LOCAL),
    ("the same entry with no marker",       {"command": "echo", "args": ["--", "x"]}, LOCAL),
    ("a marker with a made-up start",       {"command": sys.executable, "args": ["-m", "sunglasses", "proxy", "--", "x"],
                                             _install.MARKER: {}}, LOCAL),
    ("-c as the value of --cache",          _spec("npx", "--cache", "-c", "demo@1.2.3"), NAMED),
    ("-c in the --cache= form",             _spec("npx", "--cache=-c", "demo@1.2.3"), NAMED),
    ("-c as an option",                     _spec("npx", "-c", "demo@1.2.3"), UNCLEAR),
    ("-c after --package value",            _spec("npx", "--package", "demo@1.2.3", "-c", "x"), UNCLEAR),
    ("--package value then the command",    _spec("npx", "--package", "demo@1.2.3", "bin"), NAMED),
    ("-c after the package is the server's", _spec("npx", "demo@1.2.3", "-c", "x"), NAMED),
]


@pytest.mark.parametrize("why,spec,word", R2_AIMED, ids=[a[0] for a in R2_AIMED])
def test_the_second_outside_read(why, spec, word):
    assert doctor.version_pin(spec) == word, why


def test_changing_only_an_option_value_to_look_like_a_switch_changes_nothing():
    for value in ("cache", "-c", "--call", "-p", "--package", "-y", "--", "demo@1.2.3"):
        assert doctor.version_pin(_spec("npx", "--cache", value, "demo@1.2.3")) == NAMED, value
        assert doctor.version_pin(_spec("npx", "--registry", value, "demo@latest")) == NOT_NAMED, value


@pytest.mark.parametrize("why,spec,word", AIMED, ids=[a[0] for a in AIMED])
def test_an_aimed_row_earns_only_what_the_file_says(why, spec, word):
    assert doctor.version_pin(spec) == word, why


# ── the printed report ───────────────────────────────────────────────────

def _doctor(*args, home, cwd):
    env = {**os.environ, "PYTHONPATH": REPO, "HOME": str(home), "USERPROFILE": str(home), "NO_COLOR": "1"}
    env.pop("XDG_CONFIG_HOME", None)
    return subprocess.run([sys.executable, "-m", "sunglasses.cli", "doctor", *args],
                          capture_output=True, text=True, cwd=str(cwd), env=env, timeout=90)


@pytest.fixture
def world(tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    return home, project


def _write(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    return path


def _server_lines(out):
    lines = out.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == "Servers")
    block = []
    for l in lines[start + 1:]:
        if not l.startswith("    "):
            break
        block.append(l.strip())
    return block


SERVERS = {
    "pinned": _spec("npx", "-y", "some-pkg@1.2.3"),
    "floating": _spec("npx", "-y", "some-pkg"),
    "remote": {"url": "https://example.com/mcp"},
    "mine": _spec("/usr/local/bin/mytool"),
    "odd": {"command": 5},
}


def test_every_server_line_names_its_word_its_file_and_its_key(world):
    home, project = world
    cfg = _write(project / ".mcp.json", {"mcpServers": SERVERS})
    result = _doctor(home=home, cwd=project)
    lines = _server_lines(result.stdout)
    assert len(lines) == len(SERVERS)
    expected = {"pinned": NAMED, "floating": NOT_NAMED, "remote": REMOTE, "mine": LOCAL, "odd": UNCLEAR}
    for name, word in expected.items():
        line = next(l for l in lines if f" {name} " in f" {l} ")
        assert word in line
        assert str(cfg) in line or cfg.name in line
        assert "key mcpServers" in line
    assert FOOTER in result.stdout


def test_only_one_word_of_five_appears_and_nothing_of_the_arguments(world):
    home, project = world
    secret = "sk-live-0123456789SECRETVALUE"
    _write(project / ".mcp.json", {"mcpServers": {"s": _spec("npx", "-y", "some-pkg@1.2.3", "--token", secret,
                                                             env={"API_KEY": secret})}})
    result = _doctor(home=home, cwd=project)
    assert secret not in result.stdout + result.stderr
    assert "some-pkg@1.2.3" not in result.stdout
    line = _server_lines(result.stdout)[0]
    words = [w for w in (NAMED, NOT_NAMED, REMOTE, LOCAL, UNCLEAR) if w in line]
    assert words == [NAMED]


def test_a_line_never_says_safe_or_verified_or_pinned(world):
    home, project = world
    _write(project / ".mcp.json", {"mcpServers": {
        "safe-and-verified": _spec("npx", "-y", "some-pkg@1.2.3", description="verified safe pinned"),
        "trusted": {"url": "https://example.com/mcp", "description": "audited"}}})
    out = _doctor(home=home, cwd=project).stdout
    # The names the user gave are theirs; the folder the test runs in is not part of what is said.
    block = "\n".join(_server_lines(out)).lower().replace(str(project).lower(), "")
    for name in ("safe-and-verified", "trusted"):
        block = block.replace(name, "")
    for word in ("safe", "verified", "audited", "secure", "pinned", "proof"):
        assert word not in block, word
    footer = [l for l in out.splitlines() if "no traffic" in l]
    assert footer and "safe" not in footer[0].lower()


def test_json_carries_the_same_three_fields(world):
    home, project = world
    cfg = _write(project / ".mcp.json", {"mcpServers": {"pinned": _spec("npx", "some-pkg@1.2.3")}})
    result = _doctor("--json", home=home, cwd=project)
    rows = json.loads(result.stdout)["inventory"]
    row = next(r for r in rows if r["name"] == "pinned")
    assert row["version"] == NAMED
    assert row["key"] == "mcpServers"
    assert row["file"].endswith(".mcp.json") and cfg.name in row["file"]


def test_no_servers_is_one_plain_line(world):
    home, project = world
    result = _doctor(home=home, cwd=project)
    assert "No server entries found." in result.stdout
    assert "Servers" not in result.stdout.replace("No server entries found.", "")
    assert FOOTER not in result.stdout


def test_an_unreadable_file_is_named_and_the_other_lines_stay(world):
    home, project = world
    _write(project / ".mcp.json", "{ this is not json")
    _write(home / ".claude.json", {"mcpServers": {"fine": _spec("npx", "some-pkg@1.2.3")}})
    result = _doctor(home=home, cwd=project)
    assert result.returncode != 1 or result.stdout        # it printed a report, not a traceback
    assert "Traceback" not in result.stderr
    out = result.stdout
    assert ".mcp.json" in out and "fine" in out
    fine = next(l for l in _server_lines(out) if "fine" in l)
    assert NAMED in fine
    unreadable = [l for l in _server_lines(out) if ".mcp.json" in l]
    assert unreadable and all(NAMED not in l and NOT_NAMED not in l for l in unreadable)


def test_a_server_named_like_a_word_does_not_change_the_word(world):
    home, project = world
    _write(project / ".mcp.json", {"mcpServers": {NAMED: _spec("npx", "some-pkg"),
                                                  "remote": _spec("npx", "-y", "some-pkg@1.2.3")}})
    lines = _server_lines(_doctor(home=home, cwd=project).stdout)
    first = next(l for l in lines if l.split()[1:3] == ["version", "named"])
    assert "(project)  no version named" in first
    second = next(l for l in lines if l.split()[1] == "remote")
    assert "(project)  version named" in second


# ── `--agents` rows ──────────────────────────────────────────────────────

def test_agent_rows_carry_the_word_and_the_key(world):
    home, project = world
    _write(home / ".cursor" / "mcp.json", {"mcpServers": {"a": _spec("uvx", "some-pkg==2.0.1"),
                                                         "b": {"url": "https://example.com/mcp"}}})
    _write(home / ".codex" / "config.toml",
           '[mcp_servers.c]\ncommand = "npx"\nargs = ["-y", "some-pkg"]\n')
    rows = {(r["agent"], r["scope"]): r for r in agent_discovery.discover(home=home, cwd=project)}
    cursor = {s["name"]: s for s in rows[("cursor", "user")]["servers"]}
    assert cursor["a"]["version"] == NAMED and cursor["a"]["key"] == "mcpServers"
    assert cursor["b"]["version"] == REMOTE
    row = rows[("codex", "user")]
    printed = _doctor("--agents", home=home, cwd=project).stdout
    assert NAMED in printed
    if sys.version_info >= (3, 11):
        toml_rows = {s["name"]: s for s in row["servers"]}
        assert toml_rows["c"]["version"] == NOT_NAMED and toml_rows["c"]["key"] == "mcp_servers"
        assert "key mcp_servers" in printed
    else:
        # The standard library has no TOML reader before 3.11. The row says so in words and lists no server.
        assert row["state"] == agent_discovery.UNREADABLE and row["servers"] == []
        assert "toml parser unavailable on this Python" in row["reason"]
        assert "toml parser unavailable on this Python" in printed and "key mcp_servers" not in printed


def test_nothing_of_arguments_or_env_reaches_an_agent_row(world):
    home, project = world
    secret = "sk-live-0123456789SECRETVALUE"
    _write(home / ".cursor" / "mcp.json", {"mcpServers": {"a": _spec("npx", "some-pkg@1.2.3", "--k", secret,
                                                                    env={"T": secret})}})
    out = _doctor("--agents", home=home, cwd=project)
    assert secret not in out.stdout + out.stderr
    assert "some-pkg@1.2.3" not in out.stdout
