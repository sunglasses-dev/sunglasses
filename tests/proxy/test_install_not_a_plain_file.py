"""`install` and `uninstall` open regular files and nothing else.

A pipe nobody writes to makes a plain `open` wait without end, and a link can
lead a read to a place the user never named. Every case here runs the command in
a child process with its own clock, so a command that waits fails its case
instead of stopping the suite. No device that never ends is opened.
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

from sunglasses import install as inst

pytestmark = pytest.mark.skipif(
    not hasattr(os, "mkfifo"), reason="needs FIFOs; install is POSIX only")

REPO = str(pathlib.Path(__file__).resolve().parents[2])
CLOCK = 60
CONFIG = json.dumps(
    {"mcpServers": {"probe": {"command": "echo", "args": ["hi"]}}}, indent=2) + "\n"

_RUN_CLI = (
    "import runpy, sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "sys.argv[1:2] = []\n"
    "runpy.run_module('sunglasses.cli', run_name='__main__', alter_sys=True)\n")


class Folder:
    def __init__(self, root):
        self.proj = root / "proj"
        self.home = root / "home"
        self.out = root / "out"
        for d in (self.proj, self.home, self.out):
            d.mkdir()
        self.config = self.proj / ".mcp.json"
        # The records live under the HOME-derived state root.
        self.store = self.home / ".sunglasses" / "proxy" / "installs"

    def run(self, *args):
        env = dict(os.environ, HOME=str(self.home),
                   SUNGLASSES_HOME=str(self.home / ".sunglasses"),
                   PYTHONDONTWRITEBYTECODE="1", NO_COLOR="1")
        # A command that waits on a pipe runs out of this clock and fails here.
        done = subprocess.run(
            [sys.executable, "-B", "-c", _RUN_CLI, REPO, *args],
            cwd=str(self.proj), env=env, capture_output=True, text=True,
            stdin=subprocess.DEVNULL, timeout=CLOCK)
        assert "Traceback" not in done.stderr, done.stderr
        return done.returncode, done.stdout + done.stderr

    def installed(self):
        self.config.write_text(CONFIG, encoding="utf-8")
        code, out = self.run("install", "probe")
        assert code == 0, out
        assert (self.store / "probe.json").is_file(), out
        return self


@pytest.fixture
def folder(tmp_path):
    return Folder(tmp_path)


def _replace_with_pipe(path):
    path.unlink()
    os.mkfifo(path)


def _records(folder):
    if not folder.store.is_dir():
        return {}
    return {p.name: p.read_bytes() for p in folder.store.iterdir() if p.is_file()}


COMMANDS = (("install", "probe"), ("uninstall", "probe"),
            ("install", "probe", "--", "echo", "hi"))


@pytest.mark.parametrize("command", COMMANDS, ids=lambda c: " ".join(c))
def test_a_pipe_at_the_configs_name_is_refused(folder, command):
    os.mkfifo(folder.config)
    code, out = folder.run(*command)
    assert code == 2 and "not a regular file" in out, out
    assert not folder.config.is_file() and folder.config.exists()
    assert _records(folder) == {}


@pytest.mark.parametrize("command", COMMANDS[:2], ids=lambda c: " ".join(c))
def test_a_pipe_where_an_installed_config_was(folder, command):
    folder.installed()
    before = _records(folder)
    _replace_with_pipe(folder.config)
    code, out = folder.run(*command)
    assert code == 2 and "not a regular file" in out, out
    assert _records(folder) == before


@pytest.mark.parametrize("command", COMMANDS[:2], ids=lambda c: " ".join(c))
def test_a_pipe_at_the_config_of_an_unfinished_install(folder, command):
    folder.installed()
    record = json.loads((folder.store / "probe.json").read_text(encoding="utf-8"))
    (folder.store / "probe.pending").write_text(
        json.dumps({**record, "state": "pending"}), encoding="utf-8")
    (folder.store / "probe.json").unlink()
    before = _records(folder)
    _replace_with_pipe(folder.config)
    code, out = folder.run(*command)
    assert code == 2 and "not a regular file" in out, out
    assert _records(folder) == before


@pytest.mark.parametrize("command", COMMANDS, ids=lambda c: " ".join(c))
@pytest.mark.parametrize("where", ["outside", "inside"])
def test_a_link_to_a_pipe_is_refused_before_anything_is_read(folder, command, where):
    pipe = (folder.out if where == "outside" else folder.proj) / "a.pipe"
    os.mkfifo(pipe)
    folder.config.symlink_to(pipe)
    code, out = folder.run(*command)
    assert code == 2 and "is a symbolic link" in out, out
    assert folder.config.is_symlink()
    assert _records(folder) == {}


@pytest.mark.parametrize("command", COMMANDS[:2], ids=lambda c: " ".join(c))
def test_a_folder_at_the_configs_name(folder, command):
    folder.config.mkdir()
    code, out = folder.run(*command)
    assert code == 2 and "not a regular file" in out, out
    assert folder.config.is_dir() and _records(folder) == {}


@pytest.mark.parametrize("name", ["probe.original", "probe.pending"])
def test_a_pipe_at_a_name_install_writes(folder, name):
    folder.config.write_text(CONFIG, encoding="utf-8")
    folder.store.mkdir(parents=True)
    os.mkfifo(folder.store / name)
    code, out = folder.run("install", "probe")
    assert code == 2, out
    assert folder.config.read_text(encoding="utf-8") == CONFIG


@pytest.mark.parametrize("name", ["probe.original", "probe.json"])
def test_a_pipe_at_a_name_uninstall_reads(folder, name):
    folder.installed()
    wrapped = folder.config.read_bytes()
    _replace_with_pipe(folder.store / name)
    code, out = folder.run("uninstall", "probe")
    assert code == 2, out
    assert folder.config.read_bytes() == wrapped


def _call(snippet, *args):
    """One function of the installer in a child with a clock."""
    return subprocess.run(
        [sys.executable, "-B", "-c",
         "import sys\nsys.path.insert(0, sys.argv[1])\n"
         "from sunglasses import install as inst\n" + snippet, REPO, *args],
        capture_output=True, text=True, timeout=CLOCK)


@pytest.mark.parametrize("function", ["_read_bytes", "_read_bytes_and_identity"])
def test_the_config_readers_do_not_wait_for_a_writer(tmp_path, function):
    """The type is looked at again where the file is opened, not only by the
    command's first look."""
    os.mkfifo(tmp_path / "a.pipe")
    done = _call(
        "try:\n"
        f"    inst.{function}(sys.argv[2])\n"
        "except inst.ConfigIOError as e:\n"
        "    print('refused', e)\n", str(tmp_path / "a.pipe"))
    assert done.stdout.startswith("refused") and "not a regular file" in done.stdout, done


def test_a_digest_is_taken_of_a_regular_file_only(tmp_path):
    os.mkfifo(tmp_path / "a.pipe")
    (tmp_path / "plain").write_bytes(b"abc")
    (tmp_path / "link").symlink_to(tmp_path / "plain")
    done = _call(
        "try:\n"
        "    inst._digest_file(sys.argv[2])\n"
        "except OSError:\n"
        "    print('refused')\n", str(tmp_path / "a.pipe"))
    assert done.stdout == "refused\n", done
    # A package may be installed as links, so a link to a file is that file.
    assert inst._digest_file(tmp_path / "link") == inst._digest_bytes(b"abc")


def test_a_config_is_not_read_through_a_link(tmp_path):
    (tmp_path / "real.json").write_text(CONFIG, encoding="utf-8")
    (tmp_path / "link.json").symlink_to(tmp_path / "real.json")
    for reader in (inst._read_bytes, inst._read_bytes_and_identity):
        with pytest.raises(inst.ConfigIOError):
            reader(tmp_path / "link.json")
