"""`sunglasses licence install` on Windows: one fixed line, before anything is read or written.

Windows is not reachable from CI, so this is a model: the module's own platform question is
answered "Windows" and every call that could write is made to fail the test. `licence status`
only reads and answers as it does anywhere else. A real Windows run is not part of this file.
"""
import json
import os
import pathlib
import sys

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519      # noqa: E402

from sunglasses import cli, licence                                 # noqa: E402
from sunglasses.receipts import wire                                # noqa: E402

TODAY = "2026-12-20"


@pytest.fixture(autouse=True)
def _formula_is_one(monkeypatch):
    """These rows hold the pack to a fixed formula number, so they read the same with or without the grade module beside them."""
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
BANNED = ("audit", "certified", "assessment")
PACK = {"pack_format": 1, "pack_version": "2026.12.15", "issued": "2026-12-15"}


def _raw(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _licence(vendor):
    body = {"v": 1, "licence_id": "L-0001", "org": "Example Org", "plan": "report-card-annual",
            "issued": "2026-12-17", "expires": "2027-12-17", "key_id": wire.key_fingerprint(_raw(vendor))}
    body["signature"] = vendor.sign(licence.signing_bytes(body)).hex()
    return body


def _verify_ok(raw, formula_version=None):
    doc = json.loads(raw)
    if doc.get("pack_format") != 1:
        raise ValueError("bad pack")
    return doc


@pytest.fixture
def vendor():
    return ed25519.Ed25519PrivateKey.generate()


@pytest.fixture
def files(tmp_path, vendor):
    source = tmp_path / "licence.json"
    source.write_text(json.dumps(_licence(vendor)))
    pack = tmp_path / "report-card-pack-2026.12.15.sgpack"
    pack.write_text(json.dumps(PACK))
    return source, pack


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.setattr(licence, "_windows", lambda: True)


@pytest.fixture
def nothing_may_be_written(monkeypatch):
    """Any call that opens for writing, makes a folder, renames, links or removes fails the test."""
    def boom(name):
        def refuse(*a, **k):
            raise AssertionError(f"{name} was called")
        return refuse
    for owner, names in ((os, ("open", "mkdir", "makedirs", "replace", "rename", "unlink", "remove", "chmod", "fchmod", "write")),
                         (pathlib.Path, ("mkdir", "write_bytes", "write_text", "unlink", "rename", "replace", "touch"))):
        for name in names:
            if hasattr(owner, name):
                monkeypatch.setattr(owner, name, boom(f"{owner.__name__}.{name}"))


def test_install_on_windows_says_the_one_line_and_exits_two(tmp_path, vendor, files, windows, nothing_may_be_written):
    result = licence.install(files[0], None, home=tmp_path / "home", today=TODAY, trusted_keys=[_raw(vendor)],
                             verify_pack=_verify_ok)
    assert (result.ok, result.code, result.lines) == (False, 2, (licence.WINDOWS_INSTALL_LINE,))
    assert not (tmp_path / "home").exists()


def test_install_with_a_pack_on_windows_writes_nothing_either(tmp_path, vendor, files, windows, nothing_may_be_written):
    result = licence.install(files[0], files[1], home=tmp_path / "home", today=TODAY, trusted_keys=[_raw(vendor)],
                             verify_pack=_verify_ok)
    assert result.code == 2 and result.lines == (licence.WINDOWS_INSTALL_LINE,)
    assert not (tmp_path / "home").exists()


def test_install_on_windows_refuses_before_it_reads_the_named_file(tmp_path, windows, nothing_may_be_written):
    result = licence.install(tmp_path / "does-not-exist.json", None, home=tmp_path / "home", today=TODAY)
    assert result.code == 2 and result.lines == (licence.WINDOWS_INSTALL_LINE,)


def test_the_line_is_one_plain_sentence_without_the_banned_words():
    line = licence.WINDOWS_INSTALL_LINE
    assert line.endswith(".") and line.count(". ") == 0 and "\n" not in line and len(line) <= 120
    assert not any(word in line.lower() for word in BANNED)


def test_the_command_line_prints_the_line_and_exits_two(tmp_path, files, windows, monkeypatch, capsys):
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(sys, "argv", ["sunglasses", "licence", "install", str(files[0])])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == 2
    assert licence.WINDOWS_INSTALL_LINE in capsys.readouterr().out
    assert not (tmp_path / "home").exists()


def test_status_on_windows_answers_exactly_as_it_does_elsewhere(tmp_path, vendor, files, monkeypatch):
    home = tmp_path / "home"
    installed = licence.install(files[0], files[1], home=home, today=TODAY, trusted_keys=[_raw(vendor)],
                                verify_pack=_verify_ok)
    assert installed.ok
    elsewhere = licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    # What differs for a reader on Windows are the three open flags, which that platform does not have
    # (the module sets each to 0 there). Status reads them on every file it opens, so the model sets those.
    monkeypatch.setattr(licence, "_windows", lambda: True)
    for flag in ("_NOFOLLOW", "_NONBLOCK", "_O_DIRECTORY"):
        monkeypatch.setattr(licence, flag, 0)
    opened = []
    real_open = os.open
    monkeypatch.setattr(os, "open", lambda path, flags, *a, **k: opened.append(flags) or real_open(path, flags, *a, **k))
    on_windows = licence.status(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    assert opened, "status opened no file, so the flags were never read"
    nofollow = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    assert all(not (flags & nofollow) for flags in opened)          # the model took effect on every open
    assert on_windows == elsewhere and on_windows.ok
    empty = licence.status(tmp_path / "other", today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify_ok)
    assert empty.code == 1 and "No licence file" in empty.lines[0]


def test_the_doctor_line_on_windows_reads_only(tmp_path, windows, nothing_may_be_written):
    assert licence.doctor_line(tmp_path / "home", today=TODAY).startswith("Licence:")


def test_off_windows_install_still_works(tmp_path, vendor, files):
    assert licence._windows() is (sys.platform == "win32")
    if sys.platform == "win32":
        pytest.skip("this row is for the machines the install runs on")
    result = licence.install(files[0], None, home=tmp_path / "home", today=TODAY, trusted_keys=[_raw(vendor)],
                             verify_pack=_verify_ok)
    assert result.ok and (licence.live_folder(tmp_path / "home") / "licence.json").is_file()
