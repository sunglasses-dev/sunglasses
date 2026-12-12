"""`sunglasses licence install FILE [--pack FILE]` and `sunglasses licence status`.

Install checks a file BEFORE it copies anything, never puts a bad file where a good
one stands, never follows a link, and writes owner-only. Status says one plain line
per state and exits 0 only when the paid report would run. Offline throughout.
Keys are made inside each test; the production key list is empty, so the command
line itself is run in-process with a test key list and in a child with none.
"""
import copy
import errno
import functools
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import threading

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519      # noqa: E402

from sunglasses import cli, licence                                 # noqa: E402
from sunglasses.receipts import wire                                # noqa: E402

TREE = pathlib.Path(__file__).resolve().parents[1]
TODAY = "2026-12-20"


@pytest.fixture(autouse=True)
def _formula_is_one(monkeypatch):
    """These rows hold the pack to a fixed formula number, so they read the same with or without the grade module beside them."""
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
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


def _verify_ok(raw, formula_version=None):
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


def _live(home):
    """The folder the paid report reads its licence and pack from after an install."""
    return licence.live_folder(home)


def _snapshot(home):
    """Every file and folder under the paid folder, with the bytes of each file."""
    root = home / "paid"
    return {str(p.relative_to(root)): (p.read_bytes() if p.is_file() else None) for p in sorted(root.rglob("*"))}


# ---------------------------------------------------------------- install: the good road

def test_install_verifies_then_copies_owner_only(tmp_path, home, vendor):
    # Spaced differently from what any serializer writes, so only a byte copy matches.
    source = tmp_path / "licence.json"
    source.write_text(json.dumps(_licence(vendor), indent=4, sort_keys=True) + "\n\n")
    result = _install(home, source, vendor)
    assert result.ok and result.code == 0
    target = _live(home) / "licence.json"
    assert target.read_bytes() == source.read_bytes()
    assert _mode(target) == 0o600 and _mode(home / "paid") == 0o700 and _mode(_live(home)) == 0o700
    assert any("Example Org" in line and "2027-12-17" in line for line in result.lines)


def test_a_licence_installed_with_no_pack_says_so_and_how_to_add_it(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = _install(home, source, vendor)
    assert result.ok and result.code == 0
    assert result.lines[0].startswith("Licence installed")
    assert result.lines[-1] == licence.NO_PACK_LINE and "--pack" in result.lines[-1]
    status = licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    assert status.code == 1                                         # and the two commands now agree on the story


def test_no_such_line_when_a_pack_is_installed_or_already_there(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", json.dumps(PACK))
    assert licence.NO_PACK_LINE not in _install(home, source, vendor, pack=pack).lines
    newer = _write(tmp_path / "b.json", _licence(vendor, expires="2028-06-01", licence_id="L-NEW"))
    assert licence.NO_PACK_LINE not in _install(home, newer, vendor).lines          # the pack already installed stays


def test_a_pack_that_is_not_a_pack_is_refused_in_plain_words(tmp_path, home, vendor, pack_key):
    from sunglasses import packfile
    verify = functools.partial(packfile.verify_pack,
                               trusted=[(wire.key_fingerprint(_raw(pack_key)), _raw(pack_key).hex())])
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", json.dumps({"hello": "world"}))
    result = licence.install(source, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)],
                             verify_pack=verify, formula_version=1)
    assert not result.ok
    assert result.lines == ("Not installed: the file is not a fix pack (PACK_SHAPE).",)


def test_install_licence_and_pack_together(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "report-card-pack-2026.12.15.sgpack", json.dumps(PACK))
    result = _install(home, source, vendor, pack=pack)
    assert result.ok
    assert _mode(_live(home) / "report-card-pack-2026.12.15.sgpack") == 0o600
    state = licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    assert state.unlocked


def test_a_pack_name_that_is_not_plain_gets_the_plain_name(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "weird name (1).sgpack", json.dumps(PACK))
    assert _install(home, source, vendor, pack=pack).ok
    assert [p.name for p in _live(home).glob("*.sgpack")] == ["report-card-pack.sgpack"]


def test_a_new_pack_replaces_older_pack_files(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    folder = home / "paid"
    folder.mkdir(parents=True)
    (folder / "report-card-pack-old.sgpack").write_text(json.dumps(PACK))
    pack = _write(tmp_path / "report-card-pack-new.sgpack", json.dumps(PACK))
    result = _install(home, source, vendor, pack=pack)
    assert result.ok
    assert [p.name for p in _live(home).glob("*.sgpack")] == ["report-card-pack-new.sgpack"]
    assert list(folder.glob("*.sgpack")) == []                       # the loose one is gone too


def test_a_renewal_replaces_a_licence_that_ends_sooner(tmp_path, home, vendor):
    _install(home, _write(tmp_path / "a.json", _licence(vendor)), vendor)
    newer = _licence(vendor, issued="2027-11-01", expires="2028-11-01", licence_id="L-0002")
    result = _install(home, _write(tmp_path / "b.json", newer), vendor, today="2027-11-02")
    assert result.ok
    assert json.loads((_live(home) / "licence.json").read_text())["licence_id"] == "L-0002"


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
    before = _snapshot(home)
    for bad in (dict(_licence(vendor), org="Someone Else"), _licence(vendor, issued="2025-01-01", expires="2025-02-01"), "junk"):
        result = _install(home, _write(tmp_path / "bad.json", bad), vendor)
        assert not result.ok
        assert _snapshot(home) == before                                      # nothing added, no temp file left


def test_an_older_licence_does_not_replace_one_that_runs_longer(tmp_path, home, vendor):
    longer = _write(tmp_path / "long.json", _licence(vendor, expires="2028-06-01", licence_id="L-LONG"))
    shorter = _write(tmp_path / "short.json", _licence(vendor, expires="2027-06-01", licence_id="L-SHORT"))
    assert _install(home, longer, vendor).ok
    result = _install(home, shorter, vendor)
    assert not result.ok and "runs longer" in result.lines[0]
    assert json.loads((_live(home) / "licence.json").read_text())["licence_id"] == "L-LONG"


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
    before = _snapshot(home)
    newer = _write(tmp_path / "b.json", _licence(vendor, expires="2028-12-17", licence_id="L-NEW"))

    def boom(*args, **kwargs):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", boom)
    result = _install(home, newer, vendor)
    assert not result.ok
    assert _snapshot(home) == before                                          # same files, no new folder, no temp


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

def _dated(vendor, **over):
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
    source = _write(tmp_path / "licence.json", _dated(vendor))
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
    env["PYTHONPATH"] = str(TREE)
    done = subprocess.run([sys.executable, "-m", "sunglasses.cli", "licence", "install", str(source)],
                          capture_output=True, text=True, timeout=120, env=env, cwd=str(tmp_path))
    assert done.returncode == 1 and "names a key this version does not trust" in done.stdout
    assert not (home / "paid").exists()
    where = subprocess.run([sys.executable, "-c", "import sunglasses; print(sunglasses.__file__)"],
                           capture_output=True, text=True, timeout=120, env=env, cwd=str(tmp_path))
    assert pathlib.Path(where.stdout.strip()).resolve() == TREE / "sunglasses" / "__init__.py"
    done = subprocess.run([sys.executable, "-m", "sunglasses.cli", "licence", "status"],
                          capture_output=True, text=True, timeout=120, env=env, cwd=str(tmp_path))
    assert done.returncode == 1 and "No licence file" in done.stdout


def test_the_command_opens_no_socket(tmp_path, home, vendor, monkeypatch, capsys):
    import socket

    def boom(*args, **kwargs):
        raise AssertionError("network used")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    source = _write(tmp_path / "licence.json", _dated(vendor))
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
    assert source.read_bytes() != checked                              # the hook ran and the source changed
    assert (_live(home) / "licence.json").read_bytes() == checked


# ---------------------------------------------------------------- how the folder is made and written

def _plain_install(tmp_path, home, vendor, **over):
    source = _write(tmp_path / f"l{len(list(tmp_path.iterdir()))}.json", _licence(vendor, **over))
    return source, _install(home, source, vendor)


def _umask(value):
    class Mask:
        def __enter__(self):
            self.old = os.umask(value)

        def __exit__(self, *exc):
            os.umask(self.old)
    return Mask()


@pytest.mark.parametrize("mask", [0o000, 0o277, 0o022])
def test_new_folders_are_private_whatever_the_umask(tmp_path, vendor, mask):
    home = tmp_path / "up" / "above" / "home"                  # none of these exist yet
    with _umask(mask):
        _, result = _plain_install(tmp_path, home, vendor)
    assert result.ok
    for folder in (home.parent.parent, home.parent, home, home / "paid"):
        assert _mode(folder) == 0o700, folder


@pytest.mark.parametrize("existing", [False, True])
def test_a_umask_that_takes_away_the_owners_read_refuses_and_leaves_nothing_behind(tmp_path, vendor, existing):
    home = tmp_path / "home"
    if existing:
        (home / "paid").mkdir(parents=True)
        os.chmod(home / "paid", 0o700)
    source = _write(tmp_path / "licence.json", _licence(vendor))
    with _umask(0o477):
        result = _install(home, source, vendor)
    assert not result.ok and len(result.lines) == 1
    if existing:
        assert os.listdir(home / "paid") == []
    else:
        assert not home.exists()


def test_a_file_gets_mode_600_from_the_install_not_from_the_umask(tmp_path, home, vendor):
    with _umask(0o277):                                         # a plain create would give 0400
        _, result = _plain_install(tmp_path, home, vendor)
    assert result.ok and _mode(_live(home) / "licence.json") == 0o600


def test_an_existing_folder_is_narrowed_only_after_every_check_passed(tmp_path, home, vendor):
    folder = home / "paid"
    folder.mkdir(parents=True)
    os.chmod(folder, 0o755)
    victim = tmp_path / "victim.sgpack"
    victim.write_text("keep me")
    (folder / "report-card-pack.sgpack").symlink_to(victim)
    source = _write(tmp_path / "l.json", _licence(vendor))
    pack = _write(tmp_path / "report-card-pack.sgpack", json.dumps(PACK))
    result = _install(home, source, vendor, pack=pack)
    assert not result.ok and "link" in result.lines[0]
    assert _mode(folder) == 0o755 and victim.read_text() == "keep me"
    (folder / "report-card-pack.sgpack").unlink()
    assert _install(home, source, vendor, pack=pack).ok
    assert _mode(folder) == 0o700


@pytest.mark.parametrize("swapped", ["paid", "home"])
def test_a_folder_swapped_for_a_link_during_the_install_is_not_followed(tmp_path, home, vendor, monkeypatch, swapped):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", json.dumps(PACK))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    real = licence._stage
    done = []

    def stage_after_a_swap(dir_fd, data, tag, name=None):
        if not done:
            done.append(True)
            moved = (home / "paid") if swapped == "paid" else home
            moved.rename(moved.with_name(moved.name + "_moved"))
            moved.symlink_to(elsewhere)
        return real(dir_fd, data, tag, name)
    monkeypatch.setattr(licence, "_stage", stage_after_a_swap)
    result = _install(home, source, vendor, pack=pack)
    assert done and not result.ok and "changed while" in result.lines[0]
    assert list(elsewhere.iterdir()) == []
    assert not list(tmp_path.rglob("CURRENT"))                         # nothing was made live anywhere
    left = [q for q in tmp_path.rglob("*") if q.is_file() and q.parent != tmp_path]
    assert left == []                                                  # no gen files, no temp files


def test_a_link_on_the_way_to_the_paid_folder_is_refused_before_anything_is_made(tmp_path, vendor):
    real = tmp_path / "real"
    (real / "home").mkdir(parents=True)
    os.chmod(real / "home", 0o755)
    (tmp_path / "linked").symlink_to(real)
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = _install(tmp_path / "linked" / "home", source, vendor)
    assert not result.ok and "on the way to the paid folder is a link" in result.lines[0]
    assert list((real / "home").iterdir()) == [] and _mode(real / "home") == 0o755


def test_a_link_deeper_down_is_refused_and_its_target_is_untouched(tmp_path, home, vendor):
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "paid").mkdir(parents=True)
    os.chmod(elsewhere, 0o755)
    home.mkdir()
    (home / "sub").symlink_to(elsewhere)
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = _install(home / "sub", source, vendor)
    assert not result.ok and "link" in result.lines[0]
    assert list((elsewhere / "paid").iterdir()) == [] and _mode(elsewhere) == 0o755


def test_a_link_at_the_users_own_home_folder_is_resolved_and_the_install_works(tmp_path, vendor, monkeypatch):
    real = tmp_path / "realhome"
    real.mkdir()
    (tmp_path / "homelink").symlink_to(real)
    monkeypatch.setenv("HOME", str(tmp_path / "homelink"))
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = _install(tmp_path / "homelink" / ".sunglasses", source, vendor)
    assert result.ok and (real / ".sunglasses" / "paid" / "CURRENT").is_file()


def test_a_paid_folder_that_is_a_link_is_refused_with_its_own_line(tmp_path, home, vendor):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    home.mkdir()
    (home / "paid").symlink_to(elsewhere)
    _, result = _plain_install(tmp_path, home, vendor)
    assert not result.ok and "paid folder is a link" in result.lines[0]


# ---------------------------------------------------------------- writing all of it

def _slow_writes(monkeypatch, limit):
    real = os.write

    def short(fd, data):
        return real(fd, bytes(data)[:limit])
    monkeypatch.setattr(os, "write", short)


def test_a_write_that_takes_the_bytes_a_few_at_a_time_still_lands_whole(tmp_path, home, vendor, monkeypatch):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", json.dumps(dict(PACK, pad="x" * 3000)))
    _slow_writes(monkeypatch, 7)
    result = _install(home, source, vendor, pack=pack)
    assert result.ok
    assert (_live(home) / "licence.json").read_bytes() == source.read_bytes()
    assert (_live(home) / "p.sgpack").read_bytes() == pack.read_bytes()


def test_a_write_that_stops_early_installs_nothing_and_keeps_the_old_pair(tmp_path, home, vendor, monkeypatch):
    first = _write(tmp_path / "a.json", _licence(vendor))
    old_pack = _write(tmp_path / "old.sgpack", json.dumps(PACK))
    assert _install(home, first, vendor, pack=old_pack).ok
    before = _snapshot(home)
    newer = _write(tmp_path / "b.json", _licence(vendor, expires="2028-12-17", licence_id="L-NEW"))
    new_pack = _write(tmp_path / "new.sgpack", json.dumps(dict(PACK, pack_version="2026.12.16")))
    monkeypatch.setattr(os, "write", lambda fd, data: 0)
    result = _install(home, newer, vendor, pack=new_pack)
    assert not result.ok and "Your earlier licence and pack are unchanged" in result.lines[0]
    assert _snapshot(home) == before


@pytest.mark.parametrize("failing", ["fsync", "fchmod"])
def test_a_failure_while_staging_leaves_no_temp_file_and_the_old_pair(tmp_path, home, vendor, monkeypatch, failing):
    first = _write(tmp_path / "a.json", _licence(vendor))
    assert _install(home, first, vendor).ok
    before = _snapshot(home)
    newer = _write(tmp_path / "b.json", _licence(vendor, expires="2028-12-17", licence_id="L-NEW"))
    real = getattr(os, failing)

    def fail_on_the_temp(fd, *args):
        if failing == "fchmod" and args == (0o700,):
            return real(fd, *args)                         # the folder itself, not the temp file
        raise OSError(errno.EIO, "injected")
    monkeypatch.setattr(os, failing, fail_on_the_temp)
    result = _install(home, newer, vendor)
    assert not result.ok and "unchanged" in result.lines[0]
    assert _snapshot(home) == before


# ---------------------------------------------------------------- one lock, one coherent pair

def test_two_renewals_at_once_end_with_the_longer_one_whichever_runs_last(tmp_path, home, vendor, monkeypatch):
    import fcntl
    short = _write(tmp_path / "short.json", _licence(vendor, expires="2027-06-01", licence_id="L-SHORT"))
    long = _write(tmp_path / "long.json", _licence(vendor, expires="2028-06-01", licence_id="L-LONG"))
    paused, release = threading.Event(), threading.Event()
    arrived, read_current = threading.Event(), threading.Event()
    real_stage, real_flock, real_current = licence._stage, fcntl.flock, licence._current_file

    def hold_the_short_one(dir_fd, data, tag, name=None):
        if threading.current_thread().name == "short" and not paused.is_set():
            paused.set()                                   # compared, not yet published
            assert release.wait(10)
        return real_stage(dir_fd, data, tag, name)

    def flock_seen(fd, how):
        if threading.current_thread().name == "long":
            arrived.set()                                  # the second install has reached the lock
        return real_flock(fd, how)

    def current_seen(dir_fd, name, limit, what):
        if threading.current_thread().name == "long" and name == licence.LICENCE_FILE:
            read_current.set()                             # it is comparing: it holds the lock
            arrived.set()
        return real_current(dir_fd, name, limit, what)
    monkeypatch.setattr(licence, "_stage", hold_the_short_one)
    monkeypatch.setattr(fcntl, "flock", flock_seen)
    monkeypatch.setattr(licence, "_current_file", current_seen)
    results = {}

    def run(name, source):
        results[name] = _install(home, source, vendor)
    first = threading.Thread(target=run, args=("short", short), name="short")
    second = threading.Thread(target=run, args=("long", long), name="long")
    first.start()
    assert paused.wait(10)
    second.start()
    assert arrived.wait(10)                                # no sleep: it is at the lock, or already past it
    comparing_while_the_short_one_is_paused = read_current.is_set()
    release.set()
    first.join(10)
    second.join(10)
    assert not first.is_alive() and not second.is_alive()
    assert not comparing_while_the_short_one_is_paused     # without the lock it compares and publishes first
    assert json.loads((_live(home) / "licence.json").read_text())["licence_id"] == "L-LONG"
    assert results["long"].ok


def test_a_licence_that_cannot_be_read_is_never_replaced(tmp_path, home, vendor, monkeypatch):
    first = _write(tmp_path / "a.json", _licence(vendor, expires="2028-06-01", licence_id="L-LONG"))
    assert _install(home, first, vendor).ok
    before = _snapshot(home)
    shorter = _write(tmp_path / "b.json", _licence(vendor, expires="2027-06-01", licence_id="L-SHORT"))
    real = licence._read_regular

    def unreadable(path, limit, **kw):
        if path == licence.LICENCE_FILE:
            raise OSError(errno.EIO, "injected")
        return real(path, limit, **kw)
    monkeypatch.setattr(licence, "_read_regular", unreadable)
    result = _install(home, shorter, vendor)
    assert not result.ok and "your current licence cannot be read in full" in result.lines[0]
    assert _snapshot(home) == before


def test_a_current_licence_that_ends_early_is_never_replaced_by_a_shorter_one(tmp_path, home, vendor, monkeypatch):
    first = _write(tmp_path / "a.json", _licence(vendor, expires="2028-06-01", licence_id="L-LONG"))
    assert _install(home, first, vendor).ok
    before = _snapshot(home)
    shorter = _write(tmp_path / "b.json", _licence(vendor, expires="2027-06-01", licence_id="L-SHORT"))
    real = licence._read_some
    calls = []
    current = os.stat(_live(home) / "licence.json").st_ino

    def half_then_end(fd, count):
        if os.fstat(fd).st_ino != current:
            return real(fd, count)
        if not calls:
            calls.append(count)
            return real(fd, count)[:40]                    # a short first read ...
        return b""                                         # ... and then the end of the file
    monkeypatch.setattr(licence, "_read_some", half_then_end)
    result = _install(home, shorter, vendor)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)          # undo() also lifts the pin above
    assert calls and not result.ok and "cannot be read in full" in result.lines[0]
    assert _snapshot(home) == before
    assert _install(home, shorter, vendor).ok is False                  # the longer one still holds
    assert json.loads((_live(home) / "licence.json").read_text())["licence_id"] == "L-LONG"


def test_a_current_licence_that_grows_while_it_is_read_is_never_replaced(tmp_path, home, vendor, monkeypatch):
    first = _write(tmp_path / "a.json", _licence(vendor, expires="2028-06-01", licence_id="L-LONG"))
    assert _install(home, first, vendor).ok
    before = _snapshot(home)
    shorter = _write(tmp_path / "b.json", _licence(vendor, expires="2027-06-01", licence_id="L-SHORT"))
    real = licence._read_some
    target = _live(home) / "licence.json"
    current = os.stat(target).st_ino

    grown = []

    def read_then_append(fd, count):
        data = real(fd, count)
        if data and os.fstat(fd).st_ino == current and not grown:
            grown.append(True)
            with open(target, "ab") as handle:
                handle.write(b" ")
        return data
    monkeypatch.setattr(licence, "_read_some", read_then_append)
    result = _install(home, shorter, vendor)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)          # undo() also lifts the pin above
    assert not result.ok and "cannot be read in full" in result.lines[0]
    assert _snapshot(home).keys() == before.keys()                         # nothing new was made live


def test_a_current_licence_swapped_between_the_look_and_the_open_is_never_replaced(tmp_path, home, vendor, monkeypatch):
    first = _write(tmp_path / "a.json", _licence(vendor, expires="2028-06-01", licence_id="L-LONG"))
    assert _install(home, first, vendor).ok
    before = _snapshot(home)
    shorter = _write(tmp_path / "b.json", _licence(vendor, expires="2027-06-01", licence_id="L-SHORT"))
    target = _live(home) / "licence.json"
    real = os.open

    def swap_then_open(path, flags, *args, **kw):
        if path == licence.LICENCE_FILE and not swapped:
            swapped.append(True)
            other = target.with_name("swap-in.json")
            other.write_bytes(target.read_bytes())         # the new file exists beside the old one, so it has its own inode
            os.replace(other, target)                      # same bytes, a new file
        return real(path, flags, *args, **kw)
    swapped = []
    monkeypatch.setattr(os, "open", swap_then_open)
    result = _install(home, shorter, vendor)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)          # undo() also lifts the pin above
    assert swapped and not result.ok and "cannot be read in full" in result.lines[0]
    assert _snapshot(home) == before


def test_a_complete_read_of_a_file_that_is_not_a_licence_does_not_block_a_good_one(tmp_path, home, vendor):
    assert _install(home, _write(tmp_path / "a.json", _licence(vendor)), vendor).ok
    (_live(home) / "licence.json").write_text("junk")
    newer = _write(tmp_path / "b.json", _licence(vendor, expires="2028-06-01", licence_id="L-NEW"))
    assert _install(home, newer, vendor).ok
    assert json.loads((_live(home) / "licence.json").read_text())["licence_id"] == "L-NEW"


# ---------------------------------------------------------------- the pair changes in one step

def _pair(home, vendor):
    state = licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    if not state.licence.ok:
        return None
    return (state.licence.licence_id, state.pack["pack_version"] if state.pack_status == licence.PACK_OK else None)


def _first_pair(tmp_path, home, vendor):
    pack = _write(tmp_path / "old.sgpack", json.dumps(PACK))
    assert _install(home, _write(tmp_path / "a.json", _licence(vendor, licence_id="L-OLD")), vendor, pack=pack).ok
    newer = _write(tmp_path / "b.json", _licence(vendor, expires="2028-12-17", licence_id="L-NEW"))
    new_pack = _write(tmp_path / "new.sgpack", json.dumps(dict(PACK, pack_version="2026.12.16")))
    return newer, new_pack


def test_at_every_step_of_an_install_a_reader_sees_the_old_pair_or_the_new_pair(tmp_path, home, vendor, monkeypatch):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    old, new = ("L-OLD", "2026.12.15"), ("L-NEW", "2026.12.16")
    assert _pair(home, vendor) == old
    seen = []
    real_stage, real_replace, real_fsync = licence._stage, os.replace, os.fsync

    def stage_seen(*args, **kw):
        seen.append(_pair(home, vendor))
        return real_stage(*args, **kw)

    def replace_seen(*args, **kw):
        seen.append(_pair(home, vendor))
        return real_replace(*args, **kw)

    def fsync_seen(fd):
        seen.append(_pair(home, vendor))
        return real_fsync(fd)
    monkeypatch.setattr(licence, "_stage", stage_seen)
    monkeypatch.setattr(os, "replace", replace_seen)
    monkeypatch.setattr(os, "fsync", fsync_seen)
    assert _install(home, newer, vendor, pack=new_pack).ok
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)          # undo() also lifts the pin above
    assert len(seen) >= 6 and set(seen) <= {old, new}
    assert seen[0] == old and old in seen                    # nothing is visible early
    assert _pair(home, vendor) == new


@pytest.mark.parametrize("step", [1, 2, 3, 4])
def test_stopping_after_any_step_leaves_the_old_pair_with_its_bytes(tmp_path, home, vendor, monkeypatch, step):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    before = _snapshot(home)
    real_stage, real_replace = licence._stage, os.replace
    calls = []

    def stage_stops(*args, **kw):
        calls.append("stage")
        if len(calls) == step:
            raise OSError(errno.ENOSPC, "injected")
        return real_stage(*args, **kw)

    def replace_stops(*args, **kw):
        raise OSError(errno.EIO, "injected")
    monkeypatch.setattr(licence, "_stage", stage_stops)
    monkeypatch.setattr(os, "replace", replace_stops)
    result = _install(home, newer, vendor, pack=new_pack)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)          # undo() also lifts the pin above
    assert not result.ok and "Your earlier licence and pack are unchanged" in result.lines[0]
    assert _snapshot(home) == before                          # the very same files and bytes
    assert _pair(home, vendor) == ("L-OLD", "2026.12.15")


def test_a_stop_at_the_switch_even_when_the_new_folder_cannot_be_removed_keeps_the_old_bytes(tmp_path, home, vendor, monkeypatch):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    before = _snapshot(home)
    real_replace, real_unlink = os.replace, os.unlink

    def replace_stops(*args, **kw):
        raise OSError(errno.EIO, "injected")

    def unlink_stuck(name, **kw):
        if name in (licence.LICENCE_FILE, "new.sgpack"):
            raise OSError(errno.EACCES, "injected")
        return real_unlink(name, **kw)
    monkeypatch.setattr(os, "replace", replace_stops)
    monkeypatch.setattr(os, "unlink", unlink_stuck)
    result = _install(home, newer, vendor, pack=new_pack)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)          # undo() also lifts the pin above
    assert not result.ok
    after = _snapshot(home)
    assert {k: v for k, v in after.items() if k in before} == before      # the old bytes, byte for byte
    assert _pair(home, vendor) == ("L-OLD", "2026.12.15")
    assert _install(home, newer, vendor, pack=new_pack).ok               # the leftover is swept by the next good install
    assert [n for n in os.listdir(home / "paid") if n.startswith("gen-")] == [_live(home).name]


def test_a_renewal_with_no_new_pack_keeps_the_pack_already_installed(tmp_path, home, vendor):
    newer, _ = _first_pair(tmp_path, home, vendor)
    assert _install(home, newer, vendor).ok
    assert _pair(home, vendor) == ("L-NEW", "2026.12.15")
    assert [p.name for p in _live(home).iterdir() if p.suffix == ".sgpack"] == ["old.sgpack"]


def test_only_the_new_pair_is_left_after_an_install(tmp_path, home, vendor):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    assert _install(home, newer, vendor, pack=new_pack).ok
    names = sorted(os.listdir(home / "paid"))
    assert names == sorted(["CURRENT", _live(home).name])
    assert sorted(os.listdir(_live(home))) == ["licence.json", "new.sgpack"]


def test_a_pointer_that_cannot_be_read_refuses_and_changes_nothing(tmp_path, home, vendor):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    (home / "paid" / "CURRENT").write_text("../../elsewhere\n")
    before = _snapshot(home)
    result = _install(home, newer, vendor, pack=new_pack)
    assert not result.ok and "pointer file" in result.lines[0] and "unchanged" in result.lines[0]
    assert _snapshot(home) == before


# ---------------------------------------------------------------- what is left behind, and the words about it

def test_an_older_item_that_cannot_be_removed_after_a_good_install_is_a_note_with_a_count_not_a_name(tmp_path, home, vendor, monkeypatch):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    real = os.unlink

    def stuck(name, **kw):
        if name == "old.sgpack":
            raise OSError(errno.EACCES, "injected")
        return real(name, **kw)
    monkeypatch.setattr(os, "unlink", stuck)
    result = _install(home, newer, vendor, pack=new_pack)
    assert result.ok and result.code == 0
    assert result.lines[0].startswith("Licence installed")
    notes = [line for line in result.lines if "could not be removed" in line]
    assert len(notes) == 1 and notes[0].startswith("1 older item(s)") and str(home / "paid") in notes[0]
    assert "old.sgpack" not in notes[0] and "gen-" not in notes[0]
    assert _pair(home, vendor) == ("L-NEW", "2026.12.16")                   # the paid report is not locked by it


def test_a_folder_with_a_pack_name_left_in_the_paid_folder_is_reported_like_a_file(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    folder = home / "paid"
    (folder / "stale.sgpack").mkdir(parents=True)
    (folder / "stale.sgpack" / "inside.txt").write_text("x")
    result = _install(home, source, vendor)
    assert result.ok
    assert any(line.startswith("1 older item(s)") and "could not be removed" in line for line in result.lines)
    assert licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok).lines[1].startswith("Licence ok, but no pack")


def test_a_stale_file_named_with_a_banned_word_puts_no_banned_word_in_the_output(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    folder = home / "paid"
    for bad in ("audit.sgpack", "certified.sgpack", "assessment.sgpack"):
        (folder / bad).mkdir(parents=True, exist_ok=True)
        (folder / bad / "inside.txt").write_text("x")
    result = _install(home, source, vendor)
    assert result.ok
    for line in result.lines:
        assert not any(word in line.lower() for word in BANNED), line


def test_folders_made_for_an_install_that_then_fails_are_removed(tmp_path, vendor, monkeypatch):
    home = tmp_path / "up" / "above" / "home"
    source = _write(tmp_path / "licence.json", _licence(vendor))

    def boom(*args, **kw):
        raise OSError(errno.ENOSPC, "injected")
    monkeypatch.setattr(licence, "_stage", boom)
    result = _install(home, source, vendor)
    assert not result.ok and len(result.lines) == 1
    assert not (tmp_path / "up").exists()


def test_a_folder_made_for_a_failed_install_that_cannot_be_removed_is_reported(tmp_path, vendor, monkeypatch):
    home = tmp_path / "up" / "home"
    source = _write(tmp_path / "licence.json", _licence(vendor))

    def boom(*args, **kw):
        raise OSError(errno.ENOSPC, "injected")

    def no_rmdir(*args, **kw):
        raise OSError(errno.EACCES, "injected")
    monkeypatch.setattr(licence, "_stage", boom)
    monkeypatch.setattr(os, "rmdir", no_rmdir)
    result = _install(home, source, vendor)
    assert not result.ok
    assert any("could not be removed" in line and "3 empty folder(s)" in line for line in result.lines)


def test_no_failure_line_claims_nothing_was_changed(tmp_path, home, vendor, monkeypatch):
    source = pathlib.Path(licence.__file__).read_text()
    assert "Nothing was changed" not in source


# ---------------------------------------------------------------- the lab's rows: names, lock, zone, listing

def _case_blind(folder):
    probe = folder / "CaseProbe.txt"
    probe.write_text("x")
    return (folder / "caseprobe.TXT").exists()


def test_a_pack_whose_name_differs_only_in_case_is_found_after_the_install(tmp_path, home, vendor):
    if not _case_blind(tmp_path):
        pytest.skip("this filesystem tells letter case apart")
    source = _write(tmp_path / "licence.json", _licence(vendor))
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    first = _write(tmp_path / "one" / "Pack-A.sgpack", json.dumps(PACK))
    second = _write(tmp_path / "two" / "pack-a.sgpack", json.dumps(PACK))
    assert _install(home, source, vendor, pack=first).ok
    result = _install(home, source, vendor, pack=second)
    assert result.ok and "Pack installed." in result.lines
    assert licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok).unlocked


def test_a_pack_name_that_ends_in_a_line_break_gets_the_plain_name_and_is_found(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    good = _write(tmp_path / "x.sgpack", json.dumps(PACK))
    assert _install(home, source, vendor, pack=good).ok
    odd = _write(tmp_path / "x.sgpack\n", json.dumps(PACK))
    result = _install(home, source, vendor, pack=odd)
    assert result.ok
    assert [p.name for p in _live(home).glob("*.sgpack")] == ["report-card-pack.sgpack"]
    assert licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok).unlocked
    assert licence._new_pack_name("x.sgpack\n") == licence.DEFAULT_PACK_NAME
    assert licence._new_pack_name("x.sgpack") == "x.sgpack"


def test_an_install_that_would_leave_a_pack_the_loader_cannot_find_is_refused(tmp_path, home, vendor, monkeypatch):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", json.dumps(PACK))
    monkeypatch.setattr(licence, "_new_pack_name", lambda path: "not-a-pack-name.txt")
    result = _install(home, source, vendor, pack=pack)
    assert not result.ok and "unchanged" in result.lines[0]
    assert not list(home.rglob("CURRENT"))
    assert not [p for p in home.rglob("*") if p.name.startswith("gen-")]


def test_an_install_waits_a_little_for_the_folder_lock_and_then_says_what_it_waited_for(tmp_path, home, vendor):
    import fcntl
    source = _write(tmp_path / "licence.json", _licence(vendor))
    assert _install(home, source, vendor).ok
    holder = os.open(home / "paid", os.O_RDONLY)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        result = licence.install(source, home=home, today=TODAY, trusted_keys=[_raw(vendor)],
                                 verify_pack=_verify_ok, lock_wait=0.2)
    finally:
        os.close(holder)
    assert not result.ok and result.lines == (licence.LOCK_BUSY_LINE,)
    assert "another install" in result.lines[0] and "unchanged" in result.lines[0]
    assert _install(home, source, vendor).ok                      # the lock is free again


def test_the_licence_dates_every_line_prints_say_utc(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    installed = _install(home, source, vendor)
    status = licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    doctor = licence.doctor_line(home, today=TODAY, trusted_keys=[_raw(vendor)])
    for line in (installed.lines[0], status.lines[0], doctor):
        assert "2027-12-17 (UTC)" in line, line
    assert "(UTC)" in licence.doctor_line(home, today="2028-01-01", trusted_keys=[_raw(vendor)])
    newer = _write(tmp_path / "old.json", _licence(vendor, expires="2027-06-01", licence_id="L-OLD"))
    assert "2027-12-17 (UTC)" in _install(home, newer, vendor).lines[0]       # the 'runs longer' line


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX folder modes")
def test_a_paid_folder_that_cannot_be_listed_is_a_line_not_a_traceback(tmp_path, home, vendor, monkeypatch, capsys):
    if os.geteuid() == 0:
        pytest.skip("root can list any folder")
    source = _write(tmp_path / "licence.json", _dated(vendor))
    assert _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])[0] == 0
    live = _live(home)
    os.chmod(live, 0o300)
    try:
        code, out, err = _main(monkeypatch, capsys, home, "licence", "status", keys=[_raw(vendor)])
    finally:
        os.chmod(live, 0o700)
    assert code == 1 and "cannot be listed" in out and "Traceback" not in out + err


def test_the_command_prints_a_line_when_something_unexpected_stops_it(tmp_path, home, vendor, monkeypatch, capsys):
    source = _write(tmp_path / "licence.json", _dated(vendor))

    def boom(*args, **kwargs):
        raise RuntimeError("secret detail that must not be printed")
    monkeypatch.setattr(licence, "status", boom)
    monkeypatch.setattr(licence, "install", boom)
    for argv in (("licence", "status"), ("licence", "install", str(source))):
        code, out, err = _main(monkeypatch, capsys, home, *argv, keys=[_raw(vendor)])
        assert code == 1 and out.strip() and "secret detail" not in out + err and "Traceback" not in out + err


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX folder modes")
def test_a_home_below_a_folder_that_cannot_be_listed_gets_a_named_refusal_and_a_way_forward(tmp_path, vendor):
    if os.geteuid() == 0:
        pytest.skip("root can list any folder")
    parent = tmp_path / "users"
    home = parent / "buyer" / ".sunglasses"
    home.mkdir(parents=True)
    os.chmod(parent, 0o311)                                       # pass through, not list
    try:
        source = _write(tmp_path / "licence.json", _licence(vendor))
        result = _install(home, source, vendor)
    finally:
        os.chmod(parent, 0o755)
    assert not result.ok and result.lines == (licence.SEARCH_ONLY_LINE,)
    assert "SUNGLASSES_HOME" in result.lines[0] and "yourself" in result.lines[0]
    assert not (home / "paid").exists()


# ---------------------------------------------------------------- the formula the pack is held to

def _real_pack(private, **over):
    from sunglasses import packfile
    fingerprint = wire.key_fingerprint(_raw(private))
    row = {"title": "Fix", "why": "Why", "steps": ["Step one"], "check": "Check",
           "verified_on": "2026-12-14",
           "refs": [{"framework": "owasp_llm_top10", "id": "LLM01", "name": "Prompt Injection"}]}
    body = {"pack_format": 1, "pack_version": "2026.12.15", "grade_formula_version": 1,
            "issued": "2026-12-15", "signed_by": fingerprint,
            "fixes": {k: copy.deepcopy(row) for k in packfile.required_keys()}}
    body.update(over)
    body["signature"] = private.sign(packfile.signing_bytes(body)).hex()
    return json.dumps(body, indent=1)


@pytest.fixture
def pack_key():
    return ed25519.Ed25519PrivateKey.generate()


def _real_verifier(pack_key):
    from sunglasses import packfile
    public = _raw(pack_key)
    return functools.partial(packfile.verify_pack, trusted=[(wire.key_fingerprint(public), public.hex())])


def test_install_refuses_a_correctly_signed_pack_for_another_formula(tmp_path, home, vendor, pack_key):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", _real_pack(pack_key))               # signed for formula 1
    verify = _real_verifier(pack_key)
    result = licence.install(source, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)],
                             verify_pack=verify, formula_version=2)
    assert not result.ok and "PACK_FORMULA_MISMATCH" in result.lines[0]
    assert not (home / "paid").exists()
    result = licence.install(source, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)],
                             verify_pack=verify, formula_version=1)
    assert result.ok and "Pack installed." in result.lines


def test_install_by_default_holds_the_pack_to_the_running_formula(tmp_path, home, vendor, pack_key, monkeypatch):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", _real_pack(pack_key))               # signed for formula 1
    verify = _real_verifier(pack_key)
    monkeypatch.setattr(licence, "running_formula", lambda: 2)
    result = licence.install(source, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify)
    assert not result.ok and "PACK_FORMULA_MISMATCH" in result.lines[0]
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
    assert licence.install(source, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify).ok


def test_status_refuses_a_correctly_signed_pack_for_another_formula(tmp_path, home, vendor, pack_key):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", _real_pack(pack_key))
    verify = _real_verifier(pack_key)
    assert licence.install(source, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)],
                           verify_pack=verify, formula_version=1).ok
    for formula, code in ((1, 0), (2, 1)):
        result = licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify,
                                formula_version=formula)
        assert result.code == code, formula
    assert "PACK_FORMULA_MISMATCH" in licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)],
                                                     verify_pack=verify, formula_version=2).lines[1]


def test_without_a_formula_number_no_pack_is_accepted(tmp_path, home, vendor, pack_key, monkeypatch):
    from sunglasses import packfile
    public = _raw(pack_key)
    monkeypatch.setattr(packfile, "VENDOR_PACK_KEYS", ((wire.key_fingerprint(public), public.hex()),))
    monkeypatch.setattr(licence, "running_formula", lambda: None)
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", _real_pack(pack_key))
    result = licence.install(source, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)])
    assert not result.ok and "FORMULA_UNKNOWN" in result.lines[0]
    assert licence.install(source, None, home=home, today=TODAY, trusted_keys=[_raw(vendor)]).ok
    (_live(home) / "p.sgpack").write_text(pack.read_text())
    state = licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)])
    assert state.code == 1 and "FORMULA_UNKNOWN" in state.lines[1]


@pytest.mark.parametrize("formula, install_code", [(1, 0), (2, 1)])
def test_both_command_line_calls_hold_the_pack_to_the_running_formula(
        tmp_path, home, vendor, pack_key, monkeypatch, capsys, formula, install_code):
    from sunglasses import packfile
    public = _raw(pack_key)
    monkeypatch.setattr(packfile, "VENDOR_PACK_KEYS", ((wire.key_fingerprint(public), public.hex()),))
    monkeypatch.setattr(licence, "running_formula", lambda: formula)
    source = _write(tmp_path / "licence.json", _dated(vendor))
    pack = _write(tmp_path / "p.sgpack", _real_pack(pack_key))                # signed for formula 1
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "install", str(source), "--pack", str(pack),
                         keys=[_raw(vendor)])
    assert code == install_code
    if install_code:
        assert "PACK_FORMULA_MISMATCH" in out
        assert _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])[0] == 0
        (_live(home) / "p.sgpack").write_text(pack.read_text())
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "status", keys=[_raw(vendor)])
    assert code == install_code and ("PACK_FORMULA_MISMATCH" in out) == bool(install_code)


# ---------------------------------------------------------------- a signed name with control characters, start to end

def test_a_signed_name_with_bidi_and_c1_characters_prints_plainly_everywhere(tmp_path, home, vendor, monkeypatch, capsys):
    org = "Evil\u202e Org\u009b[31m \u2066x"
    source = _write(tmp_path / "licence.json", _dated(vendor, org=org))
    code, installed, _ = _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])
    assert code == 0 and "Org" in installed
    _, status, _ = _main(monkeypatch, capsys, home, "licence", "status", keys=[_raw(vendor)])
    doctor = licence.doctor_line(home, trusted_keys=[_raw(vendor)])
    for text in (installed, status, doctor):
        assert all(ch.isprintable() or ch == "\n" for ch in text), repr(text)
    assert "Org" in status and "Org" in doctor
    assert json.loads((_live(home) / "licence.json").read_text())["org"] == org       # the file itself is untouched


# ---------------------------------------------------------------- opens no connection, starts no process

def test_install_status_and_verify_open_no_connection_and_start_no_process(tmp_path, home, vendor, monkeypatch, capsys):
    from sunglasses import attest
    from sunglasses.receipts import keys as receipt_keys
    receipt_keys.init(tmp_path)
    doc = attest.sign_report({"letter": "B", "score": 84, "findings_all": []}, tmp_path, date="2026-12-15",
                             tool_version="0.6.36", formula_version=1)
    report = tmp_path / "report.json"
    report.write_text(json.dumps(doc))
    fingerprint = doc["attestation"]["signer_fp"]
    source = _write(tmp_path / "licence.json", _dated(vendor))

    def refuse(*args, **kwargs):
        raise AssertionError("a connection or a process was started")
    for target, name in ((socket, "socket"), (socket, "create_connection"), (socket, "getaddrinfo"),
                         (subprocess, "Popen"), (os, "system"), (os, "posix_spawn"), (os, "execv")):
        monkeypatch.setattr(target, name, refuse)
    with pytest.raises(AssertionError):                                # the guard itself is live
        subprocess.run([sys.executable, "-c", "pass"])
    assert _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])[0] == 0
    assert _main(monkeypatch, capsys, home, "licence", "status", keys=[_raw(vendor)])[0] == 1
    assert _main(monkeypatch, capsys, home, "verify", str(report), "--key-fp", fingerprint)[0] == 0
