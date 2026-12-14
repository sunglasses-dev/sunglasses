"""`sunglasses sixty-seconds` runs the demo that ships inside the package.

The README's first screen used to tell a stranger to download demo/sixty-seconds.sh from `main` and run it:
nothing pinned or checked those bytes, and it is the act our own check refuses. The demo is now package data
and a command, so the only thing a stranger runs is the package they already chose to install. These rows hold
the three promises that make that true:

  1. the command exits 0 from the source tree and says all five outcomes matched;
  2. it scans with the interpreter that runs the command, not with whichever `sunglasses` is first on PATH
     (a decoy `sunglasses` that exits 9 sits first on PATH in the rows below, so a script that went back to
     `command -v sunglasses` fails them);
  3. the built wheel contains the file, and the command exits 0 from a clean virtualenv that has only that wheel.

The old URL still answers: demo/sixty-seconds.sh is a four-line notice that exits 2 and names the command.
The wheel rows build the wheel the way tests/test_receipts_wheel_contents.py does (a clean copy of the tree,
no cache, no skip on a failed build) and carry the `network` mark so an offline runner can deselect them.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import zipfile

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
MEMBER = "sunglasses/demo/sixty-seconds.sh"
needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="the demo is a bash script and this machine has no bash")


def _decoy_path(tmp_path):
    """A directory with a `sunglasses` that fails loudly, put first on PATH."""
    decoy = tmp_path / "decoy"
    decoy.mkdir(exist_ok=True)
    fake = decoy / "sunglasses"
    fake.write_text("#!/bin/sh\necho 'DECOY sunglasses was run' >&2\nexit 9\n")
    fake.chmod(0o755)
    return str(decoy) + os.pathsep + os.environ.get("PATH", "")


def _clean_env(tmp_path, **extra):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PATH"] = _decoy_path(tmp_path)
    env.update(extra)
    return env


@needs_bash
def test_the_command_exits_zero_from_the_source_tree(tmp_path):
    run = subprocess.run([sys.executable, "-m", "sunglasses", "sixty-seconds"], cwd=str(tmp_path),
                         env=_clean_env(tmp_path, PYTHONPATH=str(REPO)), capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stdout[-1500:] + run.stderr[-1500:]
    assert "All five demo outcomes matched" in run.stdout
    assert "DECOY" not in run.stderr


@needs_bash
def test_run_by_hand_the_script_uses_the_sunglasses_on_path(tmp_path):
    """The control for the decoy: with no interpreter named, the script does what it always did, so the decoy
    on PATH is what it scans with and it fails. This is what proves the rows above can go red."""
    env = _clean_env(tmp_path)
    run = subprocess.run(["bash", str(REPO / MEMBER)], cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=120)
    assert run.returncode != 0
    assert "DECOY" in run.stderr


def _stub_python(tmp_path, import_rc):
    """An interpreter that logs the PYTHONPATH it was started with, answers `-c 'import sunglasses'` with
    `import_rc` and otherwise runs the real interpreter with the source tree on its path."""
    log = tmp_path / "pythonpath.log"
    stub = tmp_path / "stubpy"
    stub.write_text("#!/bin/sh\n"
                    f"echo \"PP=${{PYTHONPATH-unset}}\" >> '{log}'\n"
                    f"[ \"$*\" = \"-c import sunglasses\" ] && exit {import_rc}\n"
                    f"PYTHONPATH='{REPO}' exec '{sys.executable}' \"$@\"\n")
    stub.chmod(0o755)
    return stub, log


@needs_bash
def test_an_interpreter_that_already_finds_the_package_gets_no_pythonpath(tmp_path):
    stub, log = _stub_python(tmp_path, 0)
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    run = subprocess.run(["bash", str(REPO / MEMBER), "--python", str(stub), "--path", "/not/used"], cwd=str(tmp_path),
                         env=env, capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stdout[-800:] + run.stderr[-800:]
    seen = set(log.read_text().split())
    assert seen == {"PP=unset"}, seen


@needs_bash
def test_a_source_checkout_gets_the_folder_on_pythonpath(tmp_path):
    stub, log = _stub_python(tmp_path, 1)
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    run = subprocess.run(["bash", str(REPO / MEMBER), "--python", str(stub), "--path", str(REPO)], cwd=str(tmp_path),
                         env=env, capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stdout[-800:] + run.stderr[-800:]
    seen = set(log.read_text().split())
    assert seen == {"PP=unset", f"PP={REPO}"}, seen   # the import check itself ran before the folder was added


def test_the_old_url_is_a_notice_that_names_the_command():
    run = subprocess.run(["bash", str(REPO / "demo" / "sixty-seconds.sh")], capture_output=True, text=True, timeout=30)
    assert run.returncode == 2
    assert "sunglasses sixty-seconds" in run.stderr and "0.6.37" in run.stderr


def test_the_demo_is_listed_as_package_data():
    assert "demo/sixty-seconds.sh" in (REPO / "setup.py").read_text()
    assert "include sunglasses/demo/sixty-seconds.sh" in (REPO / "MANIFEST.in").read_text()


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory):
    source = tmp_path_factory.mktemp("source") / "repo"
    shutil.copytree(REPO, source, ignore=shutil.ignore_patterns(
        ".git", "build", "dist", "*.egg-info", "__pycache__", ".pytest_cache"))
    out = tmp_path_factory.mktemp("wheel")
    build = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-cache-dir", "-w", str(out), str(source)],
                           capture_output=True, text=True, timeout=900)
    assert build.returncode == 0, f"the wheel did not build:\n{build.stdout[-2000:]}\n{build.stderr[-2000:]}"
    wheels = sorted(out.glob("sunglasses-*.whl"))
    assert wheels, f"pip wheel wrote no sunglasses wheel into {out}"
    return wheels[-1]


@pytest.mark.network
def test_the_wheel_carries_the_demo(built_wheel):
    with zipfile.ZipFile(built_wheel) as archive:
        names = set(archive.namelist())
    assert MEMBER in names


@pytest.mark.network
@needs_bash
def test_the_command_exits_zero_in_a_clean_virtualenv(built_wheel, tmp_path):
    venv = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=300)
    py = venv / ("Scripts" if os.name == "nt" else "bin") / "python"
    # No PYTHONPATH here: with the repo on it, pip sees sunglasses as already installed and installs nothing.
    install = subprocess.run([str(py), "-m", "pip", "install", "--no-deps", "--no-cache-dir", str(built_wheel)],
                             env=_clean_env(tmp_path), capture_output=True, text=True, timeout=600)
    assert install.returncode == 0, install.stdout[-1500:] + install.stderr[-1500:]
    work = tmp_path / "elsewhere"
    work.mkdir()
    run = subprocess.run([str(py), "-m", "sunglasses", "sixty-seconds"], cwd=str(work), env=_clean_env(tmp_path),
                         capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stdout[-1500:] + run.stderr[-1500:]
    assert "All five demo outcomes matched" in run.stdout
    assert "DECOY" not in run.stderr
