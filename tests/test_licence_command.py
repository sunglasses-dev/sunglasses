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
def _one_clock(monkeypatch):
    """Every row of this file runs on one fixed day. A row that gives no day (the command itself) is given TODAY, so no row reads the real
    date and the licences built here stay in date whatever day the suite runs on."""
    real = licence._today
    monkeypatch.setattr(licence, "_today", lambda today=None: real(TODAY if today is None else today))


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
    assert result.lines == ("Not installed: the file is not a fix pack.",)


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
    assert [p.name for p in folder.glob("*.sgpack")] == ["report-card-pack-old.sgpack"]       # the loose one was not written by this program: it stays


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
    """A licence in date on the fixed day, for the rows that run the command itself."""
    import datetime
    today = datetime.date.fromisoformat(TODAY)
    return _licence(vendor, issued=str(today - datetime.timedelta(days=1)),
                    expires=str(today + datetime.timedelta(days=300)), **over)


def test_every_row_of_this_file_runs_on_the_one_fixed_day(tmp_path, home, vendor):
    import datetime
    assert licence._today(None) == datetime.date.fromisoformat(TODAY)            # the command itself, with no day given
    source = _write(tmp_path / "licence.json", _dated(vendor))
    assert _install(home, source, vendor).ok
    issued = datetime.date.fromisoformat(json.loads(source.read_text())["issued"])
    assert issued < datetime.date.fromisoformat(TODAY)                          # in date on the fixed day, on any real day
    before = licence.status(home, today=str(issued - datetime.timedelta(days=1)), trusted_keys=[_raw(vendor)])
    assert before.lines and "not valid yet" in " ".join(before.lines)          # the bar sees a day before the issue day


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
    assert swapped and not result.ok and "changed while it was being read, run again" in result.lines[0]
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

    hits = []

    def replace_stops(*args, **kw):
        hits.append("replace")
        raise OSError(errno.EIO, "injected")

    def unlink_stuck(name, **kw):
        if name in (licence.LICENCE_FILE, "new.sgpack"):
            hits.append("unlink")
            raise OSError(errno.EACCES, "injected")
        return real_unlink(name, **kw)
    monkeypatch.setattr(os, "replace", replace_stops)
    monkeypatch.setattr(os, "unlink", unlink_stuck)
    result = _install(home, newer, vendor, pack=new_pack)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)          # undo() also lifts the pin above
    assert hits.count("replace") == 1 and hits.count("unlink") >= 1       # both injected errors really happened
    assert not result.ok
    assert any("left in place" in line and "gen-" in line for line in result.lines)     # and the folder that stayed is said
    after = _snapshot(home)
    assert {k: v for k, v in after.items() if k in before} == before      # the old bytes, byte for byte
    assert _pair(home, vendor) == ("L-OLD", "2026.12.15")
    earlier = _live(home).name
    assert _install(home, newer, vendor, pack=new_pack).ok               # the leftover is swept by the next good install
    gens = [n for n in os.listdir(home / "paid") if n.startswith("gen-")]
    assert sorted(gens) == sorted([_live(home).name, earlier])           # the live one and the one it replaced, which a reader may still be in
    assert _install(home, newer, vendor, pack=new_pack).ok


def test_a_renewal_with_no_new_pack_keeps_the_pack_already_installed(tmp_path, home, vendor):
    newer, _ = _first_pair(tmp_path, home, vendor)
    assert _install(home, newer, vendor).ok
    assert _pair(home, vendor) == ("L-NEW", "2026.12.15")
    assert [p.name for p in _live(home).iterdir() if p.suffix == ".sgpack"] == ["old.sgpack"]


def test_only_the_new_pair_is_left_after_an_install(tmp_path, home, vendor):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    first = _live(home).name
    assert _install(home, newer, vendor, pack=new_pack).ok
    second = _live(home).name
    # the live folder, and the one it replaced (a reader may still be in it); nothing else
    assert sorted(os.listdir(home / "paid")) == sorted(["CURRENT", first, second])
    assert sorted(os.listdir(_live(home))) == [licence.WRITTEN_FILE, "licence.json", "new.sgpack"]       # the pair and our own list of what we put there
    again = _write(tmp_path / "c.json", _licence(vendor, expires="2029-01-01", licence_id="L-NEWER"))
    assert _install(home, again, vendor, pack=new_pack).ok
    assert sorted(os.listdir(home / "paid")) == sorted(["CURRENT", second, _live(home).name])      # the oldest is gone now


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
    assert _install(home, newer, vendor, pack=new_pack).ok                   # the first folder is the one just replaced: it stays
    third = _write(tmp_path / "c.json", _licence(vendor, expires="2029-01-01", licence_id="L-THREE"))
    real = os.unlink
    hits = []

    def stuck(name, **kw):
        if name == "old.sgpack":
            hits.append(name)
            raise OSError(errno.EACCES, "injected")
        return real(name, **kw)
    monkeypatch.setattr(os, "unlink", stuck)
    result = _install(home, third, vendor, pack=new_pack)
    monkeypatch.setattr(os, "unlink", real)
    assert hits == ["old.sgpack"]                                           # the injected error happened, once
    assert result.ok and result.code == 0
    assert result.lines[0].startswith("Licence installed")
    notes = [line for line in result.lines if "left in place" in line]
    assert len(notes) == 1 and notes[0].startswith("1 older folder(s) or file(s)") and str(home / "paid") in notes[0]
    assert "old.sgpack" not in notes[0] and "gen-" not in notes[0]
    assert _pair(home, vendor) == ("L-THREE", "2026.12.16")                 # the paid report is not locked by it


def test_a_folder_with_a_pack_name_left_in_the_paid_folder_is_reported_like_a_file(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    folder = home / "paid"
    assert _install(home, source, vendor).ok                                  # a pointer now decides what is read
    (folder / "stale.sgpack").mkdir()
    (folder / "stale.sgpack" / "inside.txt").write_text("x")
    result = _install(home, _write(tmp_path / "l2.json", _licence(vendor, expires="2028-01-01", licence_id="L-2")), vendor)
    assert result.ok
    assert any(line.startswith("1 older folder(s) or file(s)") and "left in place" in line for line in result.lines)
    assert (folder / "stale.sgpack" / "inside.txt").read_text() == "x"       # what this program did not write is not deleted
    assert licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok).lines[1].startswith("Licence ok, but no pack")


def test_a_stale_file_named_with_a_banned_word_puts_no_banned_word_in_the_output(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    folder = home / "paid"
    assert _install(home, source, vendor).ok
    for bad in ("audit.sgpack", "certified.sgpack", "assessment.sgpack"):
        (folder / bad).mkdir(parents=True, exist_ok=True)
        (folder / bad / "inside.txt").write_text("x")
    result = _install(home, _write(tmp_path / "l2.json", _licence(vendor, expires="2028-01-01", licence_id="L-2")), vendor)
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
    assert any("3 folder(s) made for this install were left in place" in line for line in result.lines)
    assert not any("empty folder" in line for line in result.lines)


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
    assert not result.ok and "unchanged" in result.lines[0] and "was not found in the new folder" in result.lines[0]
    assert not list(home.rglob("CURRENT"))
    assert not [p for p in home.rglob("*") if p.name.startswith("gen-")]       # the odd name it wrote is removed with its folder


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
    assert not result.ok and result.lines == (licence._busy_line(0.2),)
    assert "after 0.2 seconds" in result.lines[0] and "another install" in result.lines[0] and "unchanged" in result.lines[0]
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
    assert not result.ok and "different grade formula" in result.lines[0] and "PACK_" not in result.lines[0]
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
    assert not result.ok and "different grade formula" in result.lines[0] and "PACK_" not in result.lines[0]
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
    assert not result.ok and "cannot tell which grade formula" in result.lines[0] and "FORMULA_UNKNOWN" not in result.lines[0]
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
        assert "different grade formula" in out and "PACK_" not in out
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
    doc = attest.sign_report({"letter": "B", "score": 84, "findings_all": [], "date": "2026-12-15"}, tmp_path, date="2026-12-15",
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
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "status", keys=[_raw(vendor)])
    # exit 1 is also what the blanket fallback gives, so the line it printed is what shows the check ran
    assert code == 1 and "Licence ok: Example Org" in out
    assert "no pack file was found" in out
    assert "Something unexpected" not in out
    assert _main(monkeypatch, capsys, home, "verify", str(report), "--key-fp", fingerprint)[0] == 0


def _signed_real_pack(tmp_path, monkeypatch):
    """A pack signed by a key made here, with that key as the only pack key this version trusts."""
    from sunglasses import packfile
    private = ed25519.Ed25519PrivateKey.generate()
    public = _raw(private)
    fingerprint = wire.key_fingerprint(public)
    monkeypatch.setattr(packfile, "VENDOR_PACK_KEYS", ((fingerprint, public.hex()),))
    row = {"title": "t", "why": "w", "steps": ["s"], "check": "c", "verified_on": "2026-12-14", "refs": []}
    body = {"pack_format": 1, "pack_version": "2026.12.15", "grade_formula_version": 1, "issued": "2026-12-15",
            "signed_by": fingerprint, "fixes": {k: dict(row) for k in packfile.required_keys()}}
    body["signature"] = private.sign(packfile.signing_bytes(body)).hex()
    path = tmp_path / "real.sgpack"
    path.write_text(json.dumps(body))
    return path


def test_install_status_and_verify_with_a_real_signed_pack_open_no_connection_and_start_no_process(
        tmp_path, home, vendor, monkeypatch, capsys):
    from sunglasses import attest
    from sunglasses.receipts import keys as receipt_keys
    receipt_keys.init(tmp_path)
    doc = attest.sign_report({"letter": "B", "score": 84, "findings_all": [], "date": "2026-12-15"}, tmp_path, date="2026-12-15",
                             tool_version="0.6.36", formula_version=1)
    report = tmp_path / "report.json"
    report.write_text(json.dumps(doc))
    source = _write(tmp_path / "licence.json", _dated(vendor))
    pack = _signed_real_pack(tmp_path, monkeypatch)

    def refuse(*args, **kwargs):
        raise AssertionError("a connection or a process was started")
    for target, name in ((socket, "socket"), (socket, "create_connection"), (socket, "getaddrinfo"),
                         (subprocess, "Popen"), (os, "system"), (os, "posix_spawn"), (os, "execv")):
        monkeypatch.setattr(target, name, refuse)
    with pytest.raises(AssertionError):
        subprocess.run([sys.executable, "-c", "pass"])
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "install", str(source), "--pack", str(pack), keys=[_raw(vendor)])
    assert code == 0 and "Pack installed." in out
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "status", keys=[_raw(vendor)])
    assert code == 0 and "Licence ok: Example Org" in out and "Pack ok." in out and "Something unexpected" not in out
    assert _main(monkeypatch, capsys, home, "verify", str(report), "--key-fp", doc["attestation"]["signer_fp"])[0] == 0


# ---------------------------------------------------------------- what the buyer reads, whole and plain

CUT_MARK = "…"


def _printed(monkeypatch, capsys, home, result, *argv):
    monkeypatch.setattr(licence, "install", lambda *a, **k: result)
    monkeypatch.setattr(licence, "status", lambda *a, **k: result)
    return _main(monkeypatch, capsys, home, "licence", *argv)


@pytest.mark.parametrize("line", [licence.LOCK_BUSY_LINE, licence.SEARCH_ONLY_LINE, licence.LINK_LINE, licence.ANCESTOR_LINK_LINE,
                                  licence.NO_PACK_LINE, licence.WINDOWS_INSTALL_LINE])
def test_every_sentence_of_ours_prints_whole(tmp_path, home, monkeypatch, capsys, line):
    code, out, _ = _printed(monkeypatch, capsys, home, licence.CommandResult(False, 1, (line,)), "install", str(tmp_path / "x.json"))
    assert line in out and CUT_MARK not in out


def test_the_stuck_item_note_prints_the_whole_folder_even_when_the_path_is_long(tmp_path, home, vendor, monkeypatch, capsys):
    deep = tmp_path / ("a-long-folder-name-" * 6 + "\u202e") / "home"           # and a direction mark in it
    newer, new_pack = _first_pair(tmp_path, deep, vendor)
    assert _install(deep, newer, vendor, pack=new_pack).ok
    third = _write(tmp_path / "c.json", _licence(vendor, expires="2029-01-01", licence_id="L-THREE"))
    real = os.unlink
    hits = []

    def stuck(name, *args, **kwargs):
        if str(name) == "licence.json":
            hits.append(name)
            raise PermissionError(errno.EACCES, "no")
        return real(name, *args, **kwargs)
    monkeypatch.setattr(os, "unlink", stuck)
    result = _install(deep, third, vendor, pack=new_pack)
    monkeypatch.setattr(os, "unlink", real)
    assert hits and result.ok and any("left in place" in line for line in result.lines)
    assert "\u202e" not in " ".join(result.lines)                      # made plain where the line is built, not only where it prints
    code, out, _ = _printed(monkeypatch, capsys, deep, result, "install", str(newer))
    from sunglasses.receipts._shown import printable
    assert printable(str(deep.resolve() / "paid")) in out and CUT_MARK not in out
    assert "\u202e" not in out and "\\xe2\\x80\\xae" in out


def test_an_org_with_both_kinds_of_quote_and_a_backslash_prints_as_it_is_written(tmp_path, home, vendor, monkeypatch, capsys):
    org = 'Bob\'s "Best" Shop \\ Co'
    source = _write(tmp_path / "licence.json", _dated(vendor, org=org))
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])
    assert code == 0 and f"Licence installed: {org}, valid until" in out


def test_an_org_of_120_characters_is_shortened_and_the_rest_of_the_line_prints_whole(tmp_path, home, vendor, monkeypatch, capsys):
    org = "é" * 60 + "字" * 60
    source = _write(tmp_path / "licence.json", _dated(vendor, org=org))
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])
    shown = "é" * 57 + "..."
    assert code == 0 and f"Licence installed: {shown}, valid until" in out and org not in out and CUT_MARK not in out
    assert " (UTC)." in out


def test_the_two_link_refusals_say_what_to_do(tmp_path):
    for line in (licence.LINK_LINE, licence.ANCESTOR_LINK_LINE):
        assert "SUNGLASSES_HOME" in line and "copy the licence and pack files" in line


def test_a_link_on_the_way_to_the_paid_folder_gets_the_line_with_the_next_step(tmp_path, vendor):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = _install(link / "home", source, vendor)
    assert not result.ok and result.lines[0] == licence.ANCESTOR_LINK_LINE


# ---------------------------------------------------------------- the paid folder keeps itself tidy

def test_a_pointer_temp_file_left_by_a_stopped_install_is_swept_and_nothing_else_by_that_name_shape(tmp_path, home, vendor):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    stale = home / "paid" / ".pointer.4242.0123abcd.tmp"
    stale.write_text("gen-0000000000000000\n")
    other = [home / "paid" / ".pointer.4242.0123abcd.tmp.keep", home / "paid" / ".pointer.x.0123abcd.tmp",
             home / "paid" / ".pointer.4242.0123abc.tmp", home / "paid" / ".pointer.4242.0123abcd.tmp\n"]
    for path in other:
        path.write_text("x")
    assert _install(home, newer, vendor, pack=new_pack).ok
    assert not stale.exists()
    assert all(path.exists() for path in other)


def test_a_folder_whose_name_ends_in_a_line_break_is_not_taken_for_a_generation_folder(tmp_path, home, vendor):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    odd = home / "paid" / "gen-0123456789abcdef\n"
    odd.mkdir()
    assert _install(home, newer, vendor, pack=new_pack).ok
    assert odd.is_dir()                                                  # not ours to remove


def test_a_pointer_with_a_second_line_break_is_refused_at_install_too(tmp_path, home, vendor):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    (home / "paid" / "CURRENT").write_text(_live(home).name + "\n\n")
    before = _snapshot(home)
    result = _install(home, newer, vendor, pack=new_pack)
    assert not result.ok and "pointer file" in result.lines[0]
    assert _snapshot(home) == before


def test_a_renewal_without_a_pack_says_the_old_pack_was_kept(tmp_path, home, vendor):
    newer, _pack = _first_pair(tmp_path, home, vendor)
    result = _install(home, newer, vendor)
    assert result.ok and "Pack kept." in result.lines and licence.NO_PACK_LINE not in result.lines
    assert [n for n in os.listdir(_live(home)) if n.endswith(".sgpack")]


def test_a_first_install_without_a_pack_says_there_is_none_and_not_that_one_was_kept(tmp_path, home, vendor):
    result = _install(home, _write(tmp_path / "a.json", _licence(vendor)), vendor)
    assert result.ok and licence.NO_PACK_LINE in result.lines and "Pack kept." not in result.lines


# ---------------------------------------------------------------- verify never ends in a traceback

def test_verify_ends_in_one_plain_line_when_the_check_itself_breaks(tmp_path, monkeypatch, capsys):
    from sunglasses import attest
    report = tmp_path / "report.json"
    report.write_text("{}")

    def boom(raw, key_fp=None):
        raise RuntimeError("x")
    monkeypatch.setattr(attest, "verify_report", boom)
    code, out, err = _main(monkeypatch, capsys, tmp_path / "home", "verify", str(report))
    assert code == 1 and "could not be checked" in out and "Traceback" not in out + err


def test_an_org_with_hidden_characters_is_plain_in_the_line_the_command_returns(tmp_path, home, vendor):
    source = _write(tmp_path / "a.json", _licence(vendor, org="Acme \u202eLtd\u0085 \u200b"))
    result = _install(home, source, vendor)
    assert result.ok and all(ch.isprintable() or ch == " " for ch in result.lines[0])
    assert "\u202e" not in result.lines[0] and "\u0085" not in result.lines[0]


# ================================================================ round three: what a renewal, a sweep and a swap may do

class _Coded(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


STRICT = dict(PACK, sig="good", formula=1)


def _verify_strict(raw, formula_version=None):
    """A pack checker with the three refusals the real one has: shape, signature, formula."""
    doc = json.loads(raw)
    if doc.get("pack_format") != 1:
        raise _Coded("PACK_SHAPE")
    if doc.get("sig") != "good":
        raise _Coded("PACK_SIGNATURE_INVALID")
    if doc.get("formula") != formula_version:
        raise _Coded("PACK_FORMULA_MISMATCH")
    return doc


def _installed_with_strict_pack(tmp_path, home, vendor, **licence_over):
    pack = _write(tmp_path / "kept.sgpack", json.dumps(STRICT))
    source = _write(tmp_path / "first.json", _licence(vendor, licence_id="L-FIRST", **licence_over))
    assert _install(home, source, vendor, pack=pack, verify=_verify_strict).ok
    return _live(home)


def _renewal(tmp_path, vendor, **over):
    return _write(tmp_path / "renewal.json", _licence(vendor, expires="2029-06-01", licence_id="L-RENEWED", **over))


# ---- M1: the staged folder is read back through the reader's own loader before the pointer moves

@pytest.mark.parametrize("label,change,code", [
    ("a bad signature", lambda live: (live / "kept.sgpack").write_text(json.dumps(dict(STRICT, sig="bad"))), "PACK_SIGNATURE_INVALID"),
    ("a pack for another formula", lambda live: (live / "kept.sgpack").write_text(json.dumps(dict(STRICT, formula=2))), "PACK_FORMULA_MISMATCH"),
    ("a file that is not a pack", lambda live: (live / "kept.sgpack").write_text(json.dumps({"x": 1})), "PACK_SHAPE"),
    ("a second pack", lambda live: (live / "second.sgpack").write_text(json.dumps(STRICT)), "more than one pack file"),
])
def test_a_renewal_that_would_carry_a_pack_the_reader_refuses_never_says_success(
        tmp_path, home, vendor, label, change, code):
    live = _installed_with_strict_pack(tmp_path, home, vendor)
    change(live)
    before = _snapshot(home)
    result = _install(home, _renewal(tmp_path, vendor), vendor, verify=_verify_strict)
    assert not result.ok and result.code == 1, label
    assert "kept from your earlier install" in result.lines[0] and code in result.lines[0], result.lines
    assert "--pack" in result.lines[0] and "unchanged" in result.lines[0]
    assert _snapshot(home) == before                                    # nothing was written that stays, nothing moved
    assert not any(n.startswith("gen-") and n != live.name for n in os.listdir(home / "paid"))


def test_a_renewal_carrying_a_good_pack_still_succeeds_and_the_reader_accepts_the_result(tmp_path, home, vendor):
    _installed_with_strict_pack(tmp_path, home, vendor)
    result = _install(home, _renewal(tmp_path, vendor), vendor, verify=_verify_strict)
    assert result.ok and "Pack kept." in result.lines
    state = licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_strict, formula_version=1)
    assert state.unlocked and state.licence.licence_id == "L-RENEWED"


def test_a_new_pack_given_with_the_renewal_replaces_a_carried_pack_that_would_have_been_refused(tmp_path, home, vendor):
    live = _installed_with_strict_pack(tmp_path, home, vendor)
    (live / "kept.sgpack").write_text(json.dumps(dict(STRICT, sig="bad")))
    fresh = _write(tmp_path / "fresh.sgpack", json.dumps(STRICT))
    assert _install(home, _renewal(tmp_path, vendor), vendor, pack=fresh, verify=_verify_strict).ok
    assert [p.name for p in _live(home).glob("*.sgpack")] == ["fresh.sgpack"]


def test_a_carried_pack_issued_after_the_new_licence_ends_is_refused(tmp_path, home, vendor):
    live = _installed_with_strict_pack(tmp_path, home, vendor)
    (live / "kept.sgpack").write_text(json.dumps(dict(STRICT, issued="2031-01-01")))
    (live / "licence.json").write_text("junk")                          # so the renewal is not refused for running shorter
    before = _snapshot(home)
    result = _install(home, _renewal(tmp_path, vendor), vendor, verify=_verify_strict)
    assert not result.ok and "issued after this licence ends" in result.lines[0]
    assert _snapshot(home) == before


def test_the_read_back_is_the_one_the_reader_makes(tmp_path, home, vendor, monkeypatch):
    live = _installed_with_strict_pack(tmp_path, home, vendor)
    calls = []
    real = licence.load_pack
    monkeypatch.setattr(licence, "load_pack", lambda *a, **k: calls.append(k.get("folder")) or real(*a, **k))
    assert _install(home, _renewal(tmp_path, vendor), vendor, verify=_verify_strict).ok
    staged = [c for c in calls if c is not None and c.name != live.name]
    assert len(staged) == 1 and staged[0].name == _live(home).name        # the folder that was then made live


def test_no_pack_anywhere_still_installs_the_licence_and_says_how_to_add_one(tmp_path, home, vendor):
    result = _install(home, _renewal(tmp_path, vendor), vendor, verify=_verify_strict)
    assert result.ok and result.lines[-1] == licence.NO_PACK_LINE


# ---- M2: the folder a install replaces is not swept by it, and a reader that loses it reads the pointer again

def test_the_folder_replaced_by_an_install_is_still_whole_after_it(tmp_path, home, vendor):
    first = _installed_with_strict_pack(tmp_path, home, vendor)
    assert _install(home, _renewal(tmp_path, vendor), vendor, verify=_verify_strict).ok
    assert sorted(os.listdir(first)) == [licence.WRITTEN_FILE, "kept.sgpack", "licence.json"]       # both files, readable by anyone who was in it
    third = _write(tmp_path / "third.json", _licence(vendor, expires="2030-06-01", licence_id="L-THIRD"))
    assert _install(home, third, vendor, verify=_verify_strict).ok
    assert not first.exists()                                               # one install later it goes


def test_a_read_that_spans_two_renewals_returns_one_whole_pair(tmp_path, home, vendor, monkeypatch):
    first = _installed_with_strict_pack(tmp_path, home, vendor)
    second = _write(tmp_path / "two.json", _licence(vendor, expires="2029-01-01", licence_id="L-TWO"))
    third = _write(tmp_path / "three.json", _licence(vendor, expires="2030-01-01", licence_id="L-THREE"))
    pack_two = _write(tmp_path / "two.sgpack", json.dumps(dict(STRICT, pack_version="2026.12.16")))
    pack_three = _write(tmp_path / "three.sgpack", json.dumps(dict(STRICT, pack_version="2026.12.17")))
    real = licence.check_licence
    done = []

    def read_then_renew(*args, **kwargs):
        result = real(*args, **kwargs)
        if not done:
            done.append(True)                                              # between the reader's two reads:
            assert _install(home, second, vendor, pack=pack_two, verify=_verify_strict).ok
            assert _install(home, third, vendor, pack=pack_three, verify=_verify_strict).ok      # the second renewal sweeps the first folder
        return result
    monkeypatch.setattr(licence, "check_licence", read_then_renew)
    state = licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_strict, formula_version=1)
    monkeypatch.setattr(licence, "check_licence", real)
    assert done and not first.exists()                                     # the folder the reader started in is really gone
    assert state.unlocked and state.licence.licence_id == "L-THREE" and state.pack["pack_version"] == "2026.12.17"


def test_a_pack_that_is_really_gone_is_reported_after_one_more_look_at_the_pointer(tmp_path, home, vendor, monkeypatch):
    live = _installed_with_strict_pack(tmp_path, home, vendor)
    (live / "kept.sgpack").unlink()
    looks = []
    real = licence.live_folder
    monkeypatch.setattr(licence, "live_folder", lambda *a, **k: looks.append(1) or real(*a, **k))
    state = licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_strict, formula_version=1)
    assert state.pack_status == licence.PACK_ABSENT and not state.unlocked
    assert len(looks) == 2                                                  # the pointer was read twice, not in a loop


# ---- M3: the sweep deletes only what this program wrote

def test_a_file_this_program_did_not_write_survives_the_sweep_and_one_note_says_so(tmp_path, home, vendor):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    first = _live(home)
    (first / "notes.txt").write_text("mine")
    assert _install(home, newer, vendor, pack=new_pack).ok
    third = _write(tmp_path / "c.json", _licence(vendor, expires="2029-01-01", licence_id="L-THREE"))
    result = _install(home, third, vendor, pack=new_pack)
    assert result.ok
    assert (first / "notes.txt").read_text() == "mine"                       # the stranger's file
    assert sorted(os.listdir(first)) == ["notes.txt"]                        # what this program wrote there is gone, and only that
    notes = [line for line in result.lines if "left in place" in line]
    assert len(notes) == 1 and notes[0].startswith("1 older folder(s) or file(s)")
    again = _write(tmp_path / "d.json", _licence(vendor, expires="2029-06-01", licence_id="L-FOUR"))
    assert _install(home, again, vendor, pack=new_pack).ok
    assert (first / "notes.txt").read_text() == "mine"                       # and a later install leaves it too


def test_names_that_only_look_like_a_generation_are_left_alone(tmp_path, home, vendor):
    paid = home / "paid"
    paid.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "keep.txt").write_text("x")
    (paid / "gen-0123456789abcdef\n").mkdir()                                # a line break at the end of the name
    (paid / "gen-0123456789abcdef\n" / "keep.sgpack").write_text("x")
    (paid / "gen-fedcba9876543210").write_text("a plain file")
    (paid / "gen-aaaaaaaaaaaaaaaa").symlink_to(elsewhere)                    # a link
    result = _install(home, _write(tmp_path / "l.json", _licence(vendor)), vendor)
    assert result.ok
    assert (paid / "gen-0123456789abcdef\n" / "keep.sgpack").read_text() == "x"
    assert (paid / "gen-fedcba9876543210").read_text() == "a plain file"
    assert (paid / "gen-aaaaaaaaaaaaaaaa").is_symlink() and (elsewhere / "keep.txt").read_text() == "x"
    notes = [line for line in result.lines if "left in place" in line]
    assert len(notes) == 1 and notes[0].startswith("2 older folder(s) or file(s)")      # the file and the link; the line-break name is not counted


def test_the_generation_name_has_no_trailing_line_break_form():
    assert licence._GEN_NAME.fullmatch("gen-0123456789abcdef")
    assert not licence._GEN_NAME.fullmatch("gen-0123456789abcdef\n")
    assert not licence._GEN_NAME.fullmatch("xgen-0123456789abcdef")


# ---- M4: the name of the licence file already here is looked at again after its bytes are read

@pytest.mark.parametrize("how", ["a longer licence under the same name", "the same bytes in a new file"])
def test_a_current_licence_whose_name_moves_while_it_is_read_is_never_published_over(tmp_path, home, vendor, monkeypatch, how):
    first = _write(tmp_path / "a.json", _licence(vendor, expires="2027-06-01", licence_id="L-SHORT"))
    assert _install(home, first, vendor).ok
    before = _snapshot(home)
    target = _live(home) / "licence.json"
    longer = _licence(vendor, expires="2029-01-01", licence_id="L-LONG")
    new_bytes = json.dumps(longer).encode() if how.startswith("a longer") else target.read_bytes()
    real = licence._read_some
    done = []

    def swap_at_the_end(fd, count):
        data = real(fd, count)
        if not data and not done and licence.os.fstat(fd).st_size == target.stat().st_size:
            done.append(True)
            fresh = target.with_name("fresh.tmp")
            fresh.write_bytes(new_bytes)
            os.replace(fresh, target)
        return data
    monkeypatch.setattr(licence, "_read_some", swap_at_the_end)
    renewal = _write(tmp_path / "b.json", _licence(vendor, expires="2027-09-01", licence_id="L-MID"))
    result = _install(home, renewal, vendor)
    monkeypatch.setattr(licence, "_read_some", real)
    assert done, "the swap did not happen"
    assert not result.ok and "the licence file changed while it was being read, run again" in result.lines[0]
    assert not any(n.startswith("gen-") and n != _live(home).name for n in os.listdir(home / "paid"))
    assert (_live(home) / "licence.json").read_bytes() == new_bytes         # the install wrote nothing over it


# ---- M5: a '..' in SUNGLASSES_HOME, a name that moved, a generation that was renamed

def test_a_home_with_a_parent_directory_part_is_refused_before_anything_is_made(tmp_path, vendor):
    real = tmp_path / "real"
    (real / "sub").mkdir(parents=True)
    (tmp_path / "link").symlink_to(real / "sub")                             # link/.. is "real", not tmp_path, to the system
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = _install(tmp_path / "link" / ".." / "home", source, vendor)
    assert not result.ok and result.lines == (licence.DOTDOT_LINE,)
    assert not (tmp_path / "home").exists() and not (real / "home").exists()
    assert not list((real / "sub").iterdir())


@pytest.mark.parametrize("swapped", ["paid", "home"])
def test_a_folder_swapped_for_a_link_to_itself_is_a_change(tmp_path, home, vendor, monkeypatch, swapped):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    pack = _write(tmp_path / "p.sgpack", json.dumps(PACK))
    real = licence._stage
    done = []

    def stage_after_a_swap(dir_fd, data, tag, name=None):
        if not done:
            done.append(True)
            moved = (home / "paid") if swapped == "paid" else home
            target = moved.with_name(moved.name + "_moved")
            moved.rename(target)
            moved.symlink_to(target)                                         # the old name now leads to the same folder
        return real(dir_fd, data, tag, name)
    monkeypatch.setattr(licence, "_stage", stage_after_a_swap)
    result = _install(home, source, vendor, pack=pack)
    monkeypatch.setattr(licence, "_stage", real)
    assert done and not result.ok and "changed while" in result.lines[0]
    assert not list(tmp_path.rglob("CURRENT"))
    assert not [p for p in tmp_path.rglob("*") if p.name.startswith("gen-")]


@pytest.mark.parametrize("how", ["renamed away", "replaced by another folder"])
def test_a_generation_folder_that_is_not_the_one_held_is_never_pointed_at(tmp_path, home, vendor, monkeypatch, how):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    real = licence._stage
    done = []

    def swap_the_generation(dir_fd, data, tag, name=None):
        if tag == "pointer" and not done:
            done.append(True)
            gen = next(n for n in os.listdir(dir_fd) if n.startswith("gen-"))
            os.rename(gen, "elsewhere-" + gen, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            if how.startswith("replaced"):
                os.mkdir(gen, 0o700, dir_fd=dir_fd)
        return real(dir_fd, data, tag, name)
    monkeypatch.setattr(licence, "_stage", swap_the_generation)
    result = _install(home, source, vendor)
    monkeypatch.setattr(licence, "_stage", real)
    assert done and not result.ok and "changed while" in result.lines[0]
    assert not list(home.rglob("CURRENT"))
    assert not [p for p in (home / "paid").iterdir() if p.name.endswith(".tmp") or p.name.startswith(".pointer")]


def test_the_generation_handle_is_open_when_the_pointer_moves(tmp_path, home, vendor, monkeypatch):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    held = []
    real_holds, real_replace = licence._name_holds, os.replace

    def watch_holds(root_fd, name, fd):
        held.append(fd)
        return real_holds(root_fd, name, fd)

    def replace_with_the_handle_still_open(*args, **kwargs):
        if kwargs.get("dst_dir_fd") is not None:
            for fd in held:
                os.fstat(fd)                                                 # raises if the handle was closed before the move
            seen.append(len(held))
        return real_replace(*args, **kwargs)
    seen = []
    monkeypatch.setattr(licence, "_name_holds", watch_holds)
    monkeypatch.setattr(os, "replace", replace_with_the_handle_still_open)
    assert _install(home, source, vendor).ok
    assert seen and held
    with pytest.raises(OSError):
        os.fstat(held[-1])                                                   # and it is closed once the install is over


# ---- M6: a folder sync that fails is said, and the replaced pair is still there

def test_a_folder_sync_that_fails_is_said_once_and_the_replaced_pair_is_still_there(tmp_path, home, vendor, monkeypatch):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    first = _live(home)
    real = os.fsync
    hits = []

    def folder_sync_fails(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            hits.append(fd)
            raise OSError(errno.EIO, "injected")
        return real(fd)
    monkeypatch.setattr(os, "fsync", folder_sync_fails)
    result = _install(home, newer, vendor, pack=new_pack)
    monkeypatch.setattr(os, "fsync", real)
    assert len(hits) == 2                                                    # the new folder and the paid folder both failed
    assert result.ok and result.lines.count(licence.SYNC_LINE) == 1
    assert "could not be confirmed as written to disk" in licence.SYNC_LINE and "run this command again" in licence.SYNC_LINE
    assert sorted(os.listdir(first)) == [licence.WRITTEN_FILE, "licence.json", "old.sgpack"]       # the pair that was live is whole
    assert _pair(home, vendor) == ("L-NEW", "2026.12.16")


def test_a_folder_sync_that_works_prints_no_such_line(tmp_path, home, vendor):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    assert licence.SYNC_LINE not in _install(home, newer, vendor, pack=new_pack).lines


# ---- M8: words, each driven through the real output

def test_a_stop_after_the_switch_never_says_the_earlier_files_are_unchanged(tmp_path, home, vendor, monkeypatch):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    boom = []

    def sweep_stops(*args, **kwargs):
        boom.append(True)
        raise RuntimeError("injected")
    monkeypatch.setattr(licence, "_sweep", sweep_stops)
    result = _install(home, newer, vendor, pack=new_pack)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
    assert boom and result.ok and result.lines[0].startswith("Licence installed")
    assert not any("unchanged" in line for line in result.lines)
    assert any("Tidying up the older files stopped early" in line for line in result.lines)
    assert _pair(home, vendor) == ("L-NEW", "2026.12.16")                    # and the new pair really is the live one


def test_the_last_resort_line_says_nothing_about_what_was_changed(tmp_path, home, vendor, monkeypatch, capsys):
    source = _write(tmp_path / "licence.json", _dated(vendor))

    def stops(*args, **kwargs):
        raise RuntimeError("injected")
    monkeypatch.setattr(licence, "install", stops)
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])
    assert code == 1 and "Something unexpected stopped the install" in out and "licence status" in out
    assert "unchanged" not in out and "Not installed" not in out


def test_a_listing_that_fails_gives_no_count(tmp_path, home, vendor, monkeypatch):
    newer, new_pack = _first_pair(tmp_path, home, vendor)
    moved = []
    hits = []
    real_replace, real_listdir = os.replace, os.listdir
    monkeypatch.setattr(os, "replace", lambda *a, **k: (real_replace(*a, **k), moved.append(True))[0])

    def listdir(arg="."):
        if moved and isinstance(arg, int):
            hits.append(arg)
            raise OSError(errno.EACCES, "injected")
        return real_listdir(arg)
    monkeypatch.setattr(os, "listdir", listdir)
    result = _install(home, newer, vendor, pack=new_pack)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
    assert hits and result.ok
    note = next(line for line in result.lines if "could not be listed" in line)
    assert not any(ch.isdigit() for ch in note.split("Folder:")[0])          # no count of anything
    assert not any("older item" in line or "older folder(s)" in line for line in result.lines)
    assert str(home / "paid") in note


def test_the_left_in_place_wording_never_says_empty(tmp_path, vendor, monkeypatch):
    # the folders made for an install that stopped: said as what they are, not as "empty"
    home = tmp_path / "up" / "home"
    source = _write(tmp_path / "licence.json", _licence(vendor))
    hits = []

    def boom(*args, **kwargs):
        hits.append(True)
        raise OSError(errno.ENOSPC, "injected")
    monkeypatch.setattr(licence, "_stage", boom)
    monkeypatch.setattr(os, "rmdir", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.EACCES, "injected")))
    result = _install(home, source, vendor)
    assert hits and not result.ok
    assert any("folder(s) made for this install were left in place" in line for line in result.lines)
    assert not any("empty" in line for line in result.lines)


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs a folder this account cannot search")
def test_the_doctor_line_tells_a_path_it_cannot_look_at_from_nothing_installed(tmp_path, home, vendor):
    assert licence.doctor_line(home, today=TODAY, trusted_keys=[_raw(vendor)]).startswith("Licence: none installed")
    assert _install(home, _write(tmp_path / "l.json", _licence(vendor)), vendor).ok
    folder = _live(home)
    os.chmod(folder, 0)
    try:
        line = licence.doctor_line(home, today=TODAY, trusted_keys=[_raw(vendor)])
    finally:
        os.chmod(folder, 0o700)
    assert line == "Licence: the file could not be read. The free report still works."
    assert "none installed" not in line


def test_the_note_prints_a_folder_path_exactly_as_it_is_written(tmp_path, vendor, monkeypatch):
    deep = tmp_path / "audit home é 字" / "home"                              # spaces, other scripts, and a word the product text avoids
    newer, new_pack = _first_pair(tmp_path, deep, vendor)
    assert _install(deep, newer, vendor, pack=new_pack).ok
    third = _write(tmp_path / "c.json", _licence(vendor, expires="2029-01-01", licence_id="L-THREE"))
    real = os.unlink
    hits = []

    def stuck(name, *args, **kwargs):
        if str(name) == "old.sgpack":
            hits.append(name)
            raise PermissionError(errno.EACCES, "no")
        return real(name, *args, **kwargs)
    monkeypatch.setattr(os, "unlink", stuck)
    result = _install(deep, third, vendor, pack=new_pack)
    monkeypatch.setattr(os, "unlink", real)
    assert hits
    note = next(line for line in result.lines if "left in place" in line)
    assert note.endswith("Folder: " + str(deep / "paid"))


# ---- M9: waiting for the folder lock says so on the first wait, with the real number

def _hold_the_lock(home, seconds, started):
    import fcntl
    import time
    fd = os.open(home / "paid", os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    started.set()
    time.sleep(seconds)
    os.close(fd)


def test_the_first_wait_for_the_lock_says_how_long_it_will_wait_and_it_really_waits(tmp_path, home, vendor):
    import time
    source = _write(tmp_path / "licence.json", _licence(vendor))
    assert _install(home, source, vendor).ok
    started = threading.Event()
    holder = threading.Thread(target=_hold_the_lock, args=(home, 1.2, started))
    holder.start()
    started.wait(5)
    told = []
    began = time.monotonic()
    result = licence.install(source, home=home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok,
                             lock_wait=0.5, notify=told.append)
    elapsed = time.monotonic() - began
    holder.join()
    assert told == [licence._waiting_line(0.5)] and "0.5 seconds" in told[0]       # said once, with the real number
    assert elapsed >= 0.45 and not result.ok and result.lines == (licence._busy_line(0.5),)
    assert "after 0.5 seconds" in result.lines[0]


def test_a_lock_that_frees_during_the_wait_installs_and_the_notice_came_first(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    assert _install(home, source, vendor).ok
    started = threading.Event()
    holder = threading.Thread(target=_hold_the_lock, args=(home, 0.4, started))
    holder.start()
    started.wait(5)
    told = []
    result = licence.install(source, home=home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok,
                             lock_wait=5, notify=told.append)
    holder.join()
    assert result.ok and told == [licence._waiting_line(5)] and "5 seconds" in told[0]


def test_no_notice_when_nothing_holds_the_lock(tmp_path, home, vendor):
    told = []
    result = licence.install(_write(tmp_path / "licence.json", _licence(vendor)), home=home, today=TODAY,
                             trusted_keys=[_raw(vendor)], verify_pack=_verify_ok, notify=told.append)
    assert result.ok and told == []


def test_the_command_prints_the_notice_before_it_prints_the_result(tmp_path, home, vendor, monkeypatch, capsys):
    source = _write(tmp_path / "licence.json", _dated(vendor))
    seen = []

    def fake_install(file, pack=None, **kwargs):
        kwargs["notify"]("Another install is using the paid folder; waiting up to 5 seconds.")
        seen.append(True)
        return licence.CommandResult(True, 0, ("Licence installed: X, valid until 2027-01-01 (UTC).",))
    monkeypatch.setattr(licence, "install", fake_install)
    code, out, _ = _main(monkeypatch, capsys, home, "licence", "install", str(source), keys=[_raw(vendor)])
    assert seen and code == 0 and out.index("waiting up to 5 seconds") < out.index("Licence installed")


# ---------------------------------------------------------------- words: the status line promises no summary; install speaks in words alone

def test_status_with_no_licence_says_so_and_promises_no_summary(home):
    result = licence.status(home, today=TODAY, trusted_keys=[])
    assert not result.ok and result.lines == ("No licence file found.",)


def test_status_lines_for_every_licence_state_end_without_a_promised_summary(tmp_path, home, vendor):
    source = _write(tmp_path / "licence.json", _dated(vendor))
    assert _install(home, source, vendor).ok
    # a pack that is not there: the licence is good, the pack line must not promise a summary either
    result = licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)])
    assert result.lines[0].startswith("Licence ok") and all("free summary" not in line for line in result.lines)
    expired = licence.status(home, today="2099-01-01", trusted_keys=[_raw(vendor)])
    assert expired.lines and all("free summary" not in line and line.endswith(".") for line in expired.lines)


def test_an_altered_pack_is_refused_in_words_with_no_code_word(tmp_path, home, vendor, pack_key):
    source = _write(tmp_path / "licence.json", _licence(vendor))
    document = json.loads(_real_pack(pack_key))
    document["pack_version"] = "2026.12.16"                                   # changed after it was signed
    pack = _write(tmp_path / "p.sgpack", json.dumps(document))
    result = licence.install(source, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)],
                             verify_pack=_real_verifier(pack_key), formula_version=1)
    assert result.lines == ("Not installed: the pack does not match its signature.",)
    assert not (home / "paid").exists()
