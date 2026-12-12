"""`sunglasses licence install FILE [--pack FILE]` and `sunglasses licence status`.

Install checks a file BEFORE it copies anything, never puts a bad file where a good
one stands, never follows a link, and writes owner-only. Status says one plain line
per state and exits 0 only when the paid report would run. Offline throughout.
Keys are made inside each test; the production key list is empty, so the command
line itself is run in-process with a test key list and in a child with none.
"""
import functools
import json
import os
import stat
import subprocess
import sys

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519      # noqa: E402

from sunglasses import cli, licence                                 # noqa: E402
from sunglasses.receipts import wire                                # noqa: E402

TODAY = "2026-12-20"
BANNED = ("audit", "certified", "assessment")


def _raw(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)


@pytest.fixture
def vendor():
    return ed25519.Ed25519PrivateKey.generate()


def _licence(vendor, **over):
    body = {"v": 1, "licence_id": "L-0001", "org": "Example Org", "plan": "report-card-annual",
            "issued": "2026-12-17", "expires": "2027-12-17",
            "key_id": wire.key_fingerprint(_raw(vendor))}
    body.update(over)
    body["signature"] = vendor.sign(licence.signing_bytes(body)).hex()
    return body


def _write(path, record):
    path.write_text(json.dumps(record, indent=2) if isinstance(record, dict) else record)
    return path


PACK = {"pack_format": 1, "pack_version": "2026.12.15", "issued": "2026-12-15"}


def _verify_ok(raw):
    doc = json.loads(raw)
    if doc.get("pack_format") != 1:
        raise ValueError("bad pack")
    return doc


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


def _install(home, file, vendor, pack=None, verify=_verify_ok, today=TODAY):
    return licence.install(file, pack, home=home, today=today, trusted_keys=[_raw(vendor)],
                           verify_pack=verify)


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


# ---------------------------------------------------------------- install: the good road

def test_install_verifies_then_copies_owner_only(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = _install(home, source, vendor)
    assert result.ok and result.code == 0
    target = home / "paid" / "licence.json"
    assert json.loads(target.read_text()) == json.loads(source.read_text())
    assert _mode(target) == 0o600 and _mode(home / "paid") == 0o700
    assert any("Example Org" in line and "2027-12-17" in line for line in result.lines)


def test_install_licence_and_pack_together(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "report-card-pack-2026.12.15.sgpack", json.dumps(PACK))
    result = _install(home, source, vendor, pack=pack)
    assert result.ok
    assert _mode(home / "paid" / "report-card-pack-2026.12.15.sgpack") == 0o600
    state = licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    assert state.unlocked


def test_a_pack_name_that_is_not_plain_gets_the_plain_name(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "weird name (1).sgpack", json.dumps(PACK))
    assert _install(home, source, vendor, pack=pack).ok
    assert [p.name for p in (home / "paid").glob("*.sgpack")] == ["report-card-pack.sgpack"]


def test_a_new_pack_replaces_older_pack_files(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    folder = home / "paid"
    folder.mkdir(parents=True)
    (folder / "report-card-pack-old.sgpack").write_text(json.dumps(PACK))
    pack = _write(tmp_path / "report-card-pack-new.sgpack", json.dumps(PACK))
    result = _install(home, source, vendor, pack=pack)
    assert result.ok
    assert [p.name for p in folder.glob("*.sgpack")] == ["report-card-pack-new.sgpack"]


def test_a_renewal_replaces_a_licence_that_ends_sooner(tmp_path, home, vendor):
    _install(home, _write(tmp_path / "a.json", _licence(vendor)), vendor)
    newer = _licence(vendor, issued="2027-11-01", expires="2028-11-01", licence_id="L-0002")
    result = _install(home, _write(tmp_path / "b.json", newer), vendor, today="2027-11-02")
    assert result.ok
    assert json.loads((home / "paid" / "licence.json").read_text())["licence_id"] == "L-0002"


# ---------------------------------------------------------------- install: refusals copy nothing

@pytest.mark.parametrize("make", ["tampered", "wrong_key", "expired", "not_yet", "junk", "empty", "huge"])
def test_a_bad_file_is_refused_before_anything_is_copied(tmp_path, home, vendor, make):
    other = ed25519.Ed25519PrivateKey.generate()
    record = {
        "tampered": lambda: dict(_licence(vendor), org="Someone Else"),
        "wrong_key": lambda: _licence(other),
        "expired": lambda: _licence(vendor, issued="2025-01-01", expires="2025-02-01"),
        "not_yet": lambda: _licence(vendor, issued="2030-01-01", expires="2031-01-01"),
        "junk": lambda: "not json at all",
        "empty": lambda: "",
        "huge": lambda: " " * (licence.MAX_LICENCE_BYTES + 5) + json.dumps(_licence(vendor)),
    }[make]()
    source = _write(tmp_path / "licence.json", record)
    result = _install(home, source, vendor)
    assert not result.ok and result.code == 1
    assert not (home / "paid").exists()
    assert len(result.lines) == 1 and result.lines[0].endswith(".")


def test_a_bad_file_never_replaces_a_good_licence(tmp_path, home, vendor):
    good = _write(tmp_path / "good.json", _licence(vendor))
    assert _install(home, good, vendor).ok
    before = (home / "paid" / "licence.json").read_bytes()
    for bad in (dict(_licence(vendor), org="Someone Else"), _licence(vendor, issued="2025-01-01", expires="2025-02-01"), "junk"):
        result = _install(home, _write(tmp_path / "bad.json", bad), vendor)
        assert not result.ok
        assert (home / "paid" / "licence.json").read_bytes() == before
    assert [p.name for p in (home / "paid").iterdir()] == ["licence.json"]        # no temp file left


def test_an_older_licence_does_not_replace_one_that_runs_longer(tmp_path, home, vendor):
    longer = _write(tmp_path / "long.json", _licence(vendor, expires="2028-06-01", licence_id="L-LONG"))
    shorter = _write(tmp_path / "short.json", _licence(vendor, expires="2027-06-01", licence_id="L-SHORT"))
    assert _install(home, longer, vendor).ok
    result = _install(home, shorter, vendor)
    assert not result.ok and "runs longer" in result.lines[0]
    assert json.loads((home / "paid" / "licence.json").read_text())["licence_id"] == "L-LONG"


def test_a_bad_pack_stops_the_licence_too(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    for pack_text, why in [("junk", "unreadable"), (json.dumps(dict(PACK, issued="2028-01-01")), "too new"),
                           (json.dumps(dict(PACK, pack_format=2)), "refused")]:
        pack = _write(tmp_path / "p.sgpack", pack_text)
        result = _install(home, source, vendor, pack=pack)
        assert not result.ok, why
        assert not (home / "paid").exists(), why


def test_a_pack_is_not_installed_without_a_good_licence(tmp_path, home, vendor):
    bad = _write(tmp_path / "licence.json", dict(_licence(vendor), org="Someone Else"))
    pack = _write(tmp_path / "p.sgpack", json.dumps(PACK))
    assert not _install(home, bad, vendor, pack=pack).ok
    assert not (home / "paid").exists()


def test_absent_and_non_regular_sources_are_refused(tmp_path, home, vendor):
    assert _install(home, tmp_path / "nowhere.json", vendor).code == 2
    real = _write(tmp_path / "real.json", _licence(vendor))
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert _install(home, link, vendor).code == 2
    assert _install(home, tmp_path, vendor).code == 2
    pack_link = tmp_path / "p.sgpack"
    pack_link.symlink_to(_write(tmp_path / "pp.sgpack", json.dumps(PACK)))
    assert _install(home, real, vendor, pack=pack_link).code == 2
    assert not (home / "paid").exists()


def test_the_drop_folder_and_target_are_never_followed_as_links(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    home.mkdir()
    (home / "paid").symlink_to(elsewhere)
    result = _install(home, source, vendor)
    assert not result.ok and list(elsewhere.iterdir()) == []
    (home / "paid").unlink()
    (home / "paid").mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    (home / "paid" / "licence.json").symlink_to(victim)
    result = _install(home, source, vendor)
    assert not result.ok and victim.read_text() == "keep me"


def test_a_failed_write_leaves_the_old_licence_and_no_temp_file(tmp_path, home, vendor, monkeypatch):
    assert _install(home, _write(tmp_path / "a.json", _licence(vendor)), vendor).ok
    before = (home / "paid" / "licence.json").read_bytes()
    newer = _write(tmp_path / "b.json", _licence(vendor, expires="2028-12-17", licence_id="L-NEW"))

    def boom(*args, **kwargs):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", boom)
    result = _install(home, newer, vendor)
    assert not result.ok
    assert (home / "paid" / "licence.json").read_bytes() == before
    assert [p.name for p in (home / "paid").iterdir()] == ["licence.json"]


# ---------------------------------------------------------------- status

def test_status_lines_one_per_state_exit_zero_only_when_the_paid_report_runs(tmp_path, home, vendor):
    def status(**kw):
        return licence.status(home, today=kw.get("today", TODAY), trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    result = status()
    assert result.code == 1 and "No licence file" in result.lines[0]
    folder = home / "paid"
    folder.mkdir(parents=True)
    _write(folder / "licence.json", _licence(vendor))
    result = status()
    assert result.code == 1 and "Licence ok" in result.lines[0] and "Example Org" in result.lines[0]
    assert "no pack file" in result.lines[1]
    _write(folder / "r.sgpack", json.dumps(PACK))
    result = status()
    assert result.code == 0 and result.lines[0].startswith("Licence ok") and "2027-12-17" in result.lines[0]
    assert status(today="2028-01-01").code == 1 and "expired" in status(today="2028-01-01").lines[0]
    _write(folder / "licence.json", dict(_licence(vendor), org="Someone Else"))
    assert "signature" in status().lines[0] and status().code == 1
    _write(folder / "licence.json", "junk")
    assert status().code == 1


def test_every_line_the_command_can_print_is_plain(tmp_path, home, vendor):
    lines = []
    source = _write(tmp_path / "l.json", _licence(vendor))
    lines += _install(home, source, vendor).lines
    lines += licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok).lines
    lines += licence.status(home / "other", today=TODAY, trusted_keys=[_raw(vendor)]).lines
    lines += _install(home, tmp_path / "nowhere.json", vendor).lines
    for line in lines:
        assert line and "\n" not in line and "Traceback" not in line
        assert not any(word in line.lower() for word in BANNED)
        assert str(tmp_path) not in line                              # no path of the buyer's machine


# ---------------------------------------------------------------- the command line

def _live(vendor, **over):
    """A licence in date on the real clock, for the rows that run the command itself."""
    import datetime
    today = datetime.datetime.now(datetime.timezone.utc).date()
    return _licence(vendor, issued=str(today - datetime.timedelta(days=1)),
                    expires=str(today + datetime.timedelta(days=300)), **over)


def _main(monkeypatch, capsys, home, *argv, keys=None):
    monkeypatch.setenv("SUNGLASSES_HOME", str(home))
    monkeypatch.setattr(sys, "argv", ["sunglasses", *argv])
    if keys is not None:
        monkeypatch.setattr(licence, "VENDOR_LICENCE_KEYS", tuple(keys))
    try:
        cli.main()
        code = 0                                   # main returns on success and exits only on a non-zero code
    except SystemExit as exit_:
        code = exit_.code
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_install_then_status_end_to_end(tmp_path, home, vendor, monkeypatch, capsys):
    source = _write(tmp_path / "licence.json", _live(vendor))
    code, out, err = _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])
    assert code == 0 and "Example Org" in out and err == ""
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "status", keys=[_raw(vendor)])
    assert code == 1 and "Licence ok" in out                          # no pack yet: the paid report would not run


def test_cli_usage_errors_exit_two(tmp_path, home, vendor, monkeypatch, capsys):
    for argv in (["licence"], ["licence", "install"], ["licence", "status", "extra.json"],
                 ["licence", "status", "--pack", "x"], ["licence", "bogus"]):
        code, _, err = _main(monkeypatch, capsys, home, *argv, keys=[_raw(vendor)])
        assert code == 2, argv


def test_in_a_child_with_the_shipped_key_list_every_licence_fails_closed(tmp_path, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    home = tmp_path / "home"
    env = dict(os.environ, SUNGLASSES_HOME=str(home), NO_COLOR="1")
    done = subprocess.run([sys.executable, "-m", "sunglasses.cli", "licence", "install", str(source)],
                          capture_output=True, text=True, timeout=120, env=env, cwd=str(tmp_path))
    assert done.returncode == 1 and "does not trust" in done.stdout
    assert not (home / "paid").exists()
    done = subprocess.run([sys.executable, "-m", "sunglasses.cli", "licence", "status"],
                          capture_output=True, text=True, timeout=120, env=env, cwd=str(tmp_path))
    assert done.returncode == 1 and "No licence file" in done.stdout


def test_the_command_opens_no_socket(tmp_path, home, vendor, monkeypatch, capsys):
    import socket

    def boom(*args, **kwargs):
        raise AssertionError("network used")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    source = _write(tmp_path / "licence.json", _live(vendor))
    assert _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])[0] == 0
    _main(monkeypatch, capsys, home, "licence", "status", keys=[_raw(vendor)])


def test_the_bytes_that_land_are_the_bytes_that_were_checked(tmp_path, home, vendor, monkeypatch):
    # The file changes between the check and the copy: what was verified is what is written.
    source = _write(tmp_path / "licence.json", _licence(vendor))
    checked = source.read_bytes()
    real = licence.check_licence_bytes

    def check_then_swap(data, **kw):
        result = real(data, **kw)
        source.write_text(json.dumps(dict(_licence(vendor), org="Swapped In")))
        return result
    monkeypatch.setattr(licence, "check_licence_bytes", check_then_swap)
    assert _install(home, source, vendor).ok
    assert (home / "paid" / "licence.json").read_bytes() == checked
