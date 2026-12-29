"""A field on our hook entry can leave it in the settings file and keep it from checking. `doctor`,
`init` and `receipts` name such an entry MUTED, the field and the way back, and change nothing."""
import json
import os
import stat
import subprocess
import sys

import pytest

from sunglasses import firewall

OURS = firewall.build_hook_entry()["hooks"][0]["command"]
THEIRS = {"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/bin/true", "async": True, "if": "Bash(git *)"}]}


def _settings(folder, extra, name="settings.json", command=OURS):
    p = folder / ".claude" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    hook = dict({"type": "command", "command": command}, **extra)
    p.write_text(json.dumps({"hooks": {"PreToolUse": [THEIRS, {"matcher": ".*", "hooks": [hook]}]}}))
    return p


@pytest.mark.parametrize("extra, field, words", [
    ({"async": True}, "async", "in the background"),
    ({"asyncRewake": True}, "asyncRewake", "in the background"),
    ({"if": "NoSuchTool(x)"}, "if", "only for the calls that match"),
    ({"if": "*"}, "if", "only for the calls that match"),
    ({"if": "Bash"}, "if", "only for the calls that match"),
    ({"async": "true"}, "async", "wrong kind"),
    ({"async": "false"}, "async", "wrong kind"),
    ({"async": None}, "async", "wrong kind"),
    ({"asyncRewake": 1}, "asyncRewake", "wrong kind"),
    ({"if": 5}, "if", "wrong kind"),
    ({"if": False}, "if", "wrong kind"),
])
def test_a_field_that_keeps_the_hook_from_checking_is_named(tmp_path, extra, field, words):
    rows = firewall.hook_launch_form([_settings(tmp_path, extra)])
    assert [r["state"] for r in rows] == ["MUTED"]           # the other tool's hook is not a row
    assert [m["field"] for m in rows[0]["muted_by"]] == [field]
    assert words in rows[0]["muted_by"][0]["effect"]


@pytest.mark.parametrize("extra", [{}, {"async": False}, {"asyncRewake": False}, {"if": ""}, {"statusMessage": "x"}])
def test_a_field_that_does_not_keep_it_from_checking_is_ok(tmp_path, extra):
    rows = firewall.hook_launch_form([_settings(tmp_path, extra)])
    assert [r["state"] for r in rows] == ["OK"] and "muted_by" not in rows[0]


def test_two_fields_are_both_named(tmp_path):
    rows = firewall.hook_launch_form([_settings(tmp_path, {"async": True, "if": "Read"})])
    assert [m["field"] for m in rows[0]["muted_by"]] == ["async", "if"]


def test_muted_is_said_before_the_form_of_the_line(tmp_path):
    command = f"{sys.executable} -I -m {firewall.HOOK_MARKER}"    # a line of the person's own
    rows = firewall.hook_launch_form([_settings(tmp_path, {"async": True}, command=command)])
    assert rows[0]["state"] == "MUTED" and rows[0]["by_hand"] is None


def test_the_fix_is_the_init_that_writes_that_file(tmp_path, monkeypatch):
    home, work = tmp_path / "home", tmp_path / "work"
    paths = [_settings(home, {"async": True}), _settings(work, {"async": True}),
             _settings(work, {"async": True}, name="settings.local.json")]
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(work)
    assert [r["fix"] for r in firewall.hook_launch_form(paths)] == ["sunglasses init --global", "sunglasses init", None]


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs a non-root POSIX user")
def test_no_init_is_offered_for_a_file_it_cannot_write(tmp_path, monkeypatch):
    p = _settings(tmp_path, {"async": True})
    monkeypatch.chdir(tmp_path)
    p.chmod(stat.S_IRUSR)
    try:
        assert firewall.hook_launch_form([p])[0]["fix"] is None
    finally:
        p.chmod(stat.S_IRUSR | stat.S_IWUSR)


def _run(tmp_path, *argv):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), SUNGLASSES_HOME=str(home / ".sunglasses"),
               PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    return subprocess.run([sys.executable, "-m", "sunglasses.cli", *argv], cwd=str(tmp_path), env=env,
                          capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)


def test_doctor_prints_muted_and_its_exit_and_the_file_are_unchanged(tmp_path):
    (tmp_path / "none").mkdir()
    without = _run(tmp_path / "none", "doctor")
    (tmp_path / "with").mkdir()
    p = _settings(tmp_path / "with", {"async": True})
    before = p.read_bytes()
    got = _run(tmp_path / "with", "doctor")
    assert got.returncode == without.returncode              # as for a hook that is not there
    assert "MUTED" in got.stdout and "`async`" in got.stdout and "delete `async`" in got.stdout
    assert "sunglasses init`" in got.stdout
    assert "OK" not in got.stdout.split("Hook launch form", 1)[1]
    assert p.read_bytes() == before
    rows = json.loads(_run(tmp_path / "with", "doctor", "--json").stdout)["hook_launch"]
    assert [r["state"] for r in rows] == ["MUTED"]


def test_init_writes_a_whole_entry_and_names_a_muted_one_in_another_file(tmp_path):
    local = _settings(tmp_path, {"if": "Read"}, name="settings.local.json")
    mine = _settings(tmp_path, {"async": True})
    before = local.read_bytes()
    got = _run(tmp_path, "init", "--no-policy")
    assert got.returncode == 0, got.stdout + got.stderr
    assert "A FIREWALL HOOK ENTRY IS MUTED" in got.stdout and "settings.local.json" in got.stdout
    assert local.read_bytes() == before
    states = {os.path.basename(r["path"]): r["state"] for r in firewall.hook_launch_form([mine, local])}
    assert states == {"settings.json": "OK", "settings.local.json": "MUTED"}


def test_init_says_nothing_of_muting_when_nothing_is_muted(tmp_path):
    got = _run(tmp_path, "init", "--no-policy")
    assert got.returncode == 0 and "MUTED" not in got.stdout


def test_receipts_says_it_where_it_says_the_hook_cannot_start(tmp_path):
    _settings(tmp_path, {"async": True})
    (tmp_path / "home" / ".sunglasses" / "receipts").mkdir(parents=True)
    (tmp_path / "home" / ".sunglasses" / "receipts" / "2026-01-01.jsonl").write_text("{}\n")
    got = _run(tmp_path, "receipts")
    assert "A FIREWALL HOOK ENTRY IS MUTED" in got.stdout
