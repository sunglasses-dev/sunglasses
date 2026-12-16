"""Two installs of the SAME server name into two DIFFERENT config files must never leave a
config wrapped with no way back.

The records of an install live under the server name alone (`installs/<name>.json`, `.pending`,
`.original`), so two installs of one name into two files share them. The transaction lock is
keyed by the config file, so it does not serialise them. An install that read the records
before the other one wrote them then went on to overwrite or discard what the other one had
written, and one config was left wrapped with its record and its retained original gone:
`uninstall` then said "no recorded install".

The barrier makes this deterministic. Process B is parked after it has looked at the records
and before it writes anything. Process A then runs from start to end. Then B is released and
finishes from what it saw. Whatever each process answers (done, or refused), the end state
must satisfy one rule: every config that is still wrapped can be uninstalled back to its
original bytes, and a config whose install was refused is the original byte for byte.
No timing is involved. Nothing here touches the real home.
"""
import json
import os
import pathlib
import subprocess
import sys
import textwrap
import time

from sunglasses import install as I

NAME = "probe"
DOC = {"mcpServers": {NAME: {"command": "echo", "args": ["hi", "there"], "env": {"K": "v"}}}}

DRIVER = textwrap.dedent('''
    import pathlib, sys, time
    from sunglasses import install as I
    role, cfg, home, name, sig = sys.argv[1:6]
    sig = pathlib.Path(sig)
    I._LOCK_WAIT_SECONDS = 0.5          # a refused wait ends quickly; the outcome is judged, not the wait
    if role == "parked":
        real = I._earlier_originals
        def parked(*a, **k):
            # the records have been looked at; nothing has been written yet
            (sig / "parked").write_text("1")
            end = time.time() + 30
            while not (sig / "go").exists() and time.time() < end:
                time.sleep(0.01)
            return real(*a, **k)
        I._earlier_originals = parked
    try:
        I.install(pathlib.Path(cfg), name, artifact=I.resolve_artifact(), home=pathlib.Path(home))
        print("DONE")
    except Exception as e:
        print("REFUSED " + type(e).__name__)
        sys.exit(2)
''')


def _spawn(role, cfg, home, sig, script):
    return subprocess.Popen(
        [sys.executable, "-B", str(script), role, str(cfg), str(home), NAME, str(sig)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )


def _wait_for(path, seconds=30):
    end = time.time() + seconds
    while not path.exists() and time.time() < end:
        time.sleep(0.01)
    assert path.exists(), f"{path.name} never appeared"


def test_two_same_name_installs_never_leave_a_config_wrapped_with_no_undo(tmp_path):
    home = tmp_path / "home"
    proj = tmp_path / "proj"
    sig = tmp_path / "sig"
    for d in (home, proj, sig):
        d.mkdir()
    script = tmp_path / "driver.py"
    script.write_text(DRIVER)
    raw = (json.dumps(DOC, indent=2) + "\n").encode()
    cfgs = {}
    for label in ("a", "b"):
        cfgs[label] = proj / f"{label}.json"
        cfgs[label].write_bytes(raw)

    # B looks at the records and stops. A runs to its end. B is released.
    parked = _spawn("parked", cfgs["b"], home, sig, script)
    try:
        _wait_for(sig / "parked")
        a = _spawn("plain", cfgs["a"], home, sig, script)
        a_out, _ = a.communicate(timeout=60)
    finally:
        (sig / "go").write_text("1")
    b_out, _ = parked.communicate(timeout=60)

    answers = {"a": (a.returncode, a_out.strip()), "b": (parked.returncode, b_out.strip())}
    for label, cfg in cfgs.items():
        rc, said = answers[label]
        if rc != 0:
            assert cfg.read_bytes() == raw, f"{label} was refused ({said}) but its config changed"
        if cfg.read_bytes() != raw:
            try:
                I.uninstall(cfg, NAME, home=home)
            except (I.ConfigConflict, I.ConfigIOError) as e:
                raise AssertionError(
                    f"{label} is left wrapped and cannot be undone ({type(e).__name__}); "
                    f"installs said {answers}") from e
            assert cfg.read_bytes() == raw, f"{label}: uninstall did not give back the original bytes"
    # and at least one of the two installs went through
    assert 0 in (answers["a"][0], answers["b"][0]), answers


def test_a_second_same_name_install_is_refused_in_bounded_time_while_the_first_is_open(tmp_path):
    """The first install is parked inside its transaction, holding the lock of the name. A second
    install of that name into another file does not wait forever and does not touch its file."""
    home = tmp_path / "home"
    proj = tmp_path / "proj"
    sig = tmp_path / "sig"
    for d in (home, proj, sig):
        d.mkdir()
    script = tmp_path / "driver.py"
    script.write_text(DRIVER)
    raw = (json.dumps(DOC, indent=2) + "\n").encode()
    cfgs = {label: proj / f"{label}.json" for label in ("a", "b")}
    for cfg in cfgs.values():
        cfg.write_bytes(raw)
    parked = _spawn("parked", cfgs["b"], home, sig, script)
    try:
        _wait_for(sig / "parked")
        started = time.time()
        a = _spawn("plain", cfgs["a"], home, sig, script)
        a_out, _ = a.communicate(timeout=60)
        waited = time.time() - started
    finally:
        (sig / "go").write_text("1")
    parked.communicate(timeout=60)
    assert a.returncode == 2 and "ConfigIOError" in a_out, a_out
    assert waited < 20
    assert cfgs["a"].read_bytes() == raw
    assert parked.returncode == 0


def test_sequential_same_name_installs_into_two_files_still_refuse_the_second(tmp_path):
    home = tmp_path / "home"
    proj = tmp_path / "proj"
    for d in (home, proj):
        d.mkdir()
    raw = (json.dumps(DOC, indent=2) + "\n").encode()
    a, b = proj / "a.json", proj / "b.json"
    a.write_bytes(raw)
    b.write_bytes(raw)
    I.install(a, NAME, artifact=I.resolve_artifact(), home=home)
    try:
        I.install(b, NAME, artifact=I.resolve_artifact(), home=home)
    except I.ConfigConflict as e:
        assert "already has a completed install record" in str(e)
    else:
        raise AssertionError("the second install was not refused")
    assert b.read_bytes() == raw
    I.uninstall(a, NAME, home=home)
    assert a.read_bytes() == raw
