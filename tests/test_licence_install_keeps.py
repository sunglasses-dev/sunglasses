"""What an install keeps, removes, reports and reads, when the files in the folder are odd or change under it.

Carry never skips; the sweep removes only what this program wrote and can show it wrote; once the pointer has moved the
install never says "unchanged"; a read broken by a renewal goes to one retry; a file stays open through the last
comparison; a failed sync deletes nothing older.
"""
import errno
import json
import os
import pathlib
import stat

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519      # noqa: E402

from sunglasses import licence                                      # noqa: E402
from sunglasses.receipts import wire                                # noqa: E402

TODAY = "2026-12-20"
PACK = {"pack_format": 1, "pack_version": "2026.12.15", "issued": "2026-12-15"}


@pytest.fixture(autouse=True)
def _formula_is_one(monkeypatch):
    monkeypatch.setattr(licence, "running_formula", lambda: 1)


@pytest.fixture
def vendor():
    return ed25519.Ed25519PrivateKey.generate()


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


def _raw(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _licence(vendor, **over):
    body = {"v": 1, "licence_id": "L-0001", "org": "Example Org", "plan": "report-card-annual",
            "issued": "2026-12-17", "expires": "2027-12-17", "key_id": wire.key_fingerprint(_raw(vendor))}
    body.update(over)
    body["signature"] = vendor.sign(licence.signing_bytes(body)).hex()
    return body


def _file(path, record):
    path.write_text(json.dumps(record) if isinstance(record, dict) else record)
    return path


def _verify(raw, formula_version=None):
    doc = json.loads(raw)
    if doc.get("pack_format") != 1:
        raise ValueError("bad pack")
    return doc


def _install(home, file, vendor, pack=None):
    return licence.install(file, pack, home=home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify,
                           formula_version=1)


def _renewal(tmp_path, vendor, n=1, **over):
    return _file(tmp_path / f"renewal{n}.json", _licence(vendor, expires=f"{2028 + n}-06-01", licence_id=f"L-R{n}", **over))


def _with_pack(tmp_path, home, vendor):
    pack = _file(tmp_path / "kept.sgpack", PACK)
    assert _install(home, _file(tmp_path / "first.json", _licence(vendor, licence_id="L-FIRST")), vendor, pack=pack).ok
    return licence.live_folder(home)


def _snapshot(home):
    root = home / "paid"
    return {str(p.relative_to(root)): (p.read_bytes() if p.is_file() else None) for p in sorted(root.rglob("*"))}


def _gens(home):
    return sorted(n for n in os.listdir(home / "paid") if n.startswith("gen-"))


def _state(home, vendor):
    return licence.paid_state(home, today=TODAY, trusted_keys=[_raw(vendor)], verify_pack=_verify, formula_version=1)


# ---- R1: carry never skips ------------------------------------------------------------------------------------------

def _empty_pack(live):
    (live / "kept.sgpack").write_bytes(b"")


def _pack_as_folder(live):
    (live / "kept.sgpack").unlink()
    (live / "kept.sgpack").mkdir()


def _pack_as_link(live):
    (live / "kept.sgpack").unlink()
    (live / "kept.sgpack").symlink_to(live / "licence.json")


def _second_pack_empty(live):
    (live / "second.sgpack").write_bytes(b"")


def _two_packs(live):
    (live / "second.sgpack").write_text(json.dumps(PACK))


@pytest.mark.parametrize("damage", [_empty_pack, _pack_as_folder, _pack_as_link, _second_pack_empty, _two_packs])
def test_a_renewal_over_a_pack_that_cannot_be_carried_refuses_and_changes_nothing(tmp_path, home, vendor, damage):
    live = _with_pack(tmp_path, home, vendor)
    damage(live)
    before = _snapshot(home)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    assert not result.ok and result.code == 1 and "unchanged" in result.lines[0] and "--pack" in result.lines[0]
    assert _snapshot(home) == before and _gens(home) == [live.name]
    assert licence.live_folder(home) == live


def test_a_renewal_over_a_pack_larger_than_the_bound_refuses(tmp_path, home, vendor, monkeypatch):
    live = _with_pack(tmp_path, home, vendor)
    monkeypatch.setattr(licence, "MAX_PACK_BYTES", 8)
    before = _snapshot(home)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    assert not result.ok and "unchanged" in result.lines[0] and _snapshot(home) == before


def test_a_new_pack_given_with_the_renewal_replaces_a_pack_that_could_not_be_carried(tmp_path, home, vendor):
    live = _with_pack(tmp_path, home, vendor)
    _empty_pack(live)
    new = _file(tmp_path / "fresh.sgpack", PACK)
    result = _install(home, _renewal(tmp_path, vendor), vendor, pack=new)
    assert result.ok
    assert _state(home, vendor).unlocked


def test_with_no_pack_at_all_the_renewal_still_installs(tmp_path, home, vendor):
    assert _install(home, _file(tmp_path / "a.json", _licence(vendor)), vendor).ok
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    assert result.ok and result.lines[-1] == licence.NO_PACK_LINE


# ---- R2: the sweep removes only what this program wrote ---------------------------------------------------------------

def _stranger_gen(home, name="gen-0123456789abcdef"):
    folder = home / "paid" / name
    folder.mkdir()
    (folder / "licence.json").write_text("someone else's")
    (folder / "backup.sgpack").write_text("someone else's pack")
    (folder / "notes.txt").write_text("notes")
    return folder


def test_a_folder_shaped_like_ours_with_no_list_of_ours_is_never_touched_and_is_said(tmp_path, home, vendor):
    _with_pack(tmp_path, home, vendor)
    stranger = _stranger_gen(home)
    first = licence.live_folder(home)
    assert _install(home, _renewal(tmp_path, vendor, 1), vendor).ok
    result = _install(home, _renewal(tmp_path, vendor, 2), vendor)                  # the second one sweeps
    assert result.ok
    assert {p.name: p.read_text() for p in stranger.iterdir()} == {
        "licence.json": "someone else's", "backup.sgpack": "someone else's pack", "notes.txt": "notes"}
    assert any("left in place" in line and "did not write" in line for line in result.lines), result.lines
    assert not first.exists()                                                       # the folder we made, with our list, was swept
    assert stranger.exists() and licence.live_folder(home).name != stranger.name


def test_an_empty_folder_shaped_like_ours_with_no_list_of_ours_stays_as_well_as_a_full_one(tmp_path, home, vendor):
    _with_pack(tmp_path, home, vendor)
    empty = home / "paid" / "gen-aaaaaaaaaaaaaaaa"
    empty.mkdir()
    stranger = _stranger_gen(home, "gen-bbbbbbbbbbbbbbbb")
    result = _install(home, _renewal(tmp_path, vendor, 1), vendor)
    assert result.ok
    assert empty.exists() and os.listdir(empty) == [] and stranger.exists()                 # what is not ours is not touched
    assert any("left in place" in line and "2 older" in line for line in result.lines), result.lines


def test_a_folder_with_our_list_loses_exactly_the_files_the_list_names_and_stays_if_anything_else_is_in_it(tmp_path, home, vendor):
    _with_pack(tmp_path, home, vendor)
    assert _install(home, _renewal(tmp_path, vendor, 1), vendor).ok                  # the first folder is now two behind after the next
    old = licence.live_folder(home)
    (old / "notes.txt").write_text("the buyer's own note")
    assert _install(home, _renewal(tmp_path, vendor, 2), vendor).ok
    result = _install(home, _renewal(tmp_path, vendor, 3), vendor)
    assert result.ok
    assert sorted(os.listdir(old)) == ["notes.txt"]                                   # our files and our list went, their note stayed
    assert any("left in place" in line and "did not write" in line for line in result.lines), result.lines


def test_the_list_of_a_folder_is_written_first_and_names_every_file_put_there(tmp_path, home, vendor):
    live = _with_pack(tmp_path, home, vendor)
    names = (live / licence.WRITTEN_FILE).read_text().split("\n")
    assert names == ["licence.json", "kept.sgpack", ""]
    assert sorted(os.listdir(live)) == sorted([licence.WRITTEN_FILE, "licence.json", "kept.sgpack"])


@pytest.mark.parametrize("bad", ["../escape\n", "a/b\n", "\n", "licence.json\nlicence.json\n", ".\n", "..\n", "\xff\n"])
def test_a_list_that_names_a_path_or_repeats_a_name_is_not_used(tmp_path, home, vendor, bad):
    _with_pack(tmp_path, home, vendor)
    assert _install(home, _renewal(tmp_path, vendor, 1), vendor).ok
    old = licence.live_folder(home)
    (old / licence.WRITTEN_FILE).write_bytes(bad.encode("utf-8", "surrogateescape") if "\xff" not in bad else b"\xff\xfe\n")
    outside = home / "paid" / "escape"
    outside.write_text("keep")
    assert _install(home, _renewal(tmp_path, vendor, 2), vendor).ok
    assert _install(home, _renewal(tmp_path, vendor, 3), vendor).ok
    assert outside.read_text() == "keep" and (old / "licence.json").exists()


def test_the_cleanup_of_a_refused_install_confirms_the_folder_is_still_the_one_it_made(tmp_path, home, vendor, monkeypatch):
    live = _with_pack(tmp_path, home, vendor)
    stranger = {}
    real = licence._staged_problem

    def swapped(gen_path, *a, **k):
        name = pathlib.Path(gen_path).name
        moved = pathlib.Path(gen_path).with_name("moved-aside")
        os.rename(gen_path, moved)
        os.mkdir(gen_path)
        (pathlib.Path(gen_path) / "licence.json").write_text("someone else's")
        stranger["path"] = pathlib.Path(gen_path)
        return "Not installed: forced for this row."
    monkeypatch.setattr(licence, "_staged_problem", swapped)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    assert not result.ok
    assert (stranger["path"] / "licence.json").read_text() == "someone else's"
    assert any("left in place" in line for line in result.lines), result.lines


def test_remove_gen_does_not_touch_a_folder_that_is_not_the_expected_one(tmp_path, home, vendor):
    live = _with_pack(tmp_path, home, vendor)
    fd = os.open(home / "paid", os.O_RDONLY | os.O_DIRECTORY)
    try:
        info = os.stat(live)
        assert licence._remove_gen(fd, live.name, expect=(info.st_dev, info.st_ino + 1)) is False
        assert live.exists() and (live / "licence.json").exists()
        assert licence._remove_gen(fd, live.name, expect=(info.st_dev, info.st_ino)) is True
        assert not live.exists()
    finally:
        os.close(fd)


def test_a_folder_that_could_not_be_set_up_and_could_not_be_removed_is_named_in_the_result(tmp_path, home, vendor, monkeypatch):
    assert _install(home, _file(tmp_path / "a.json", _licence(vendor)), vendor).ok
    calls = []
    real_fchmod, real_rmdir = os.fchmod, os.rmdir

    def fchmod(fd, mode):
        calls.append(fd)
        if len(calls) == 2:                                   # the first is the paid folder, the second the new generation
            raise OSError(errno.EIO, "injected")
        return real_fchmod(fd, mode)

    def rmdir(name, **kw):
        if str(name).startswith("gen-"):
            raise OSError(errno.EACCES, "injected")
        return real_rmdir(name, **kw)
    monkeypatch.setattr(os, "fchmod", fchmod)
    monkeypatch.setattr(os, "rmdir", rmdir)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    monkeypatch.undo()
    assert len(calls) == 2 and not result.ok
    leftover = [n for n in _gens(home) if n != licence.live_folder(home).name]
    assert len(leftover) == 1
    assert any("left in place" in line and leftover[0] in line for line in result.lines), result.lines


# ---- R3: after the switch it never says "unchanged" ------------------------------------------------------------------

def test_a_stop_after_the_pointer_moved_says_the_new_licence_is_installed(tmp_path, home, vendor, monkeypatch):
    assert _install(home, _file(tmp_path / "a.json", _licence(vendor, licence_id="L-OLD")), vendor).ok

    def stops(*a, **k):
        raise OSError(errno.EIO, "injected after the switch")
    monkeypatch.setattr(licence, "_short_org", stops)           # the first thing said once the new pair is live
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
    text = " ".join(result.lines)
    assert "unchanged" not in text and "Not installed" not in text
    assert "is installed" in text and "licence status" in text
    assert _state(home, vendor).licence.licence_id == "L-R1"


def test_a_stop_before_the_pointer_moved_still_says_unchanged(tmp_path, home, vendor, monkeypatch):
    assert _install(home, _file(tmp_path / "a.json", _licence(vendor, licence_id="L-OLD")), vendor).ok
    monkeypatch.setattr(licence, "_staged_problem", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.EIO, "injected")))
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    monkeypatch.undo()
    assert not result.ok and "unchanged" in result.lines[0]
    assert _state(home, vendor).licence.licence_id == "L-OLD"


# ---- R4: a read broken by a renewal goes to the one retry ----------------------------------------------------------------

def _renew_during_read(monkeypatch, tmp_path, home, vendor, marker, old_dir):
    """The first read of a chunk holding `marker` runs a whole renewal and removes what the reader opened."""
    real = licence._read_some
    done = []

    def pausing(fd, count):
        chunk = real(fd, count)
        if marker in chunk and not done:
            done.append(True)
            monkeypatch.setattr(licence, "_read_some", real)
            assert _install(home, _renewal(tmp_path, vendor, 5), vendor, pack=_file(tmp_path / "again.sgpack", PACK)).ok
            for name in os.listdir(old_dir):
                os.unlink(old_dir / name)
        return chunk
    monkeypatch.setattr(licence, "_read_some", pausing)
    return done


@pytest.mark.parametrize("marker", [b"licence_id", b"pack_format"])
def test_a_renewal_that_lands_inside_the_read_gives_the_new_pair_after_one_pointer_read(tmp_path, home, vendor, monkeypatch, marker):
    old = _with_pack(tmp_path, home, vendor)
    done = _renew_during_read(monkeypatch, tmp_path, home, vendor, marker, old)
    reads = []
    real_live = licence.live_folder
    monkeypatch.setattr(licence, "live_folder", lambda h=None: (reads.append(1), real_live(h))[1])
    state = _state(home, vendor)
    assert done, "the pause inside the read did not happen"
    assert state.unlocked and state.licence.licence_id == "L-R5"
    assert len(reads) == 2                                  # the pointer at the start, and once more; the retry uses that one


def test_a_read_that_fails_while_the_pointer_has_not_moved_is_not_retried_in_a_loop(tmp_path, home, vendor, monkeypatch):
    old = _with_pack(tmp_path, home, vendor)
    (old / "licence.json").write_text("broken")
    reads = []
    real_live = licence.live_folder
    monkeypatch.setattr(licence, "live_folder", lambda h=None: (reads.append(1), real_live(h))[1])
    state = _state(home, vendor)
    assert not state.unlocked and len(reads) == 2


# ---- M4: the file stays open through the last comparison; growth has its own reason --------------------------------------

def test_the_file_is_still_open_when_its_name_is_looked_at_the_last_time(tmp_path, monkeypatch):
    target = tmp_path / "f.bin"
    target.write_bytes(b"x" * 20)
    opened, checks = [], []
    real_open, real_lstat = os.open, os.lstat

    def watch_open(path, *a, **k):
        fd = real_open(path, *a, **k)
        if str(path) == str(target):
            opened.append(fd)
        return fd

    def watch_lstat(path, *a, **k):
        if str(path) == str(target) and opened:
            try:
                os.fstat(opened[-1])
                checks.append(True)
            except OSError:
                checks.append(False)
        return real_lstat(path, *a, **k)
    monkeypatch.setattr(os, "open", watch_open)
    monkeypatch.setattr(os, "lstat", watch_lstat)
    assert licence._read_regular(str(target), 100) == b"x" * 20
    assert checks == [True]                                  # the one look after the bytes, with the file held open


def test_a_file_that_grows_past_the_bound_while_it_is_read_is_its_own_reason(tmp_path, monkeypatch):
    target = tmp_path / "f.bin"
    target.write_bytes(b"x" * 90)
    real = licence._read_some
    fired = []

    def grows(fd, count):
        if not fired:
            fired.append(True)
            with open(target, "ab") as more:
                more.write(b"y" * 50)
        return real(fd, count)
    monkeypatch.setattr(licence, "_read_some", grows)
    with pytest.raises(licence._Unstable) as caught:
        licence._read_regular(str(target), 100)
    assert caught.value.grew and not caught.value.renamed


def test_a_file_that_is_larger_than_the_bound_from_the_start_is_still_a_plain_refusal(tmp_path):
    target = tmp_path / "f.bin"
    target.write_bytes(b"x" * 200)
    with pytest.raises(ValueError) as caught:
        licence._read_regular(str(target), 100)
    assert not isinstance(caught.value, licence._Unstable)


def test_an_installed_licence_that_grows_past_the_bound_during_the_read_refuses_the_install_in_its_own_words(tmp_path, home, vendor, monkeypatch):
    live = _with_pack(tmp_path, home, vendor)
    size = (live / "licence.json").stat().st_size
    monkeypatch.setattr(licence, "MAX_LICENCE_BYTES", size)
    real = licence._read_some
    fired = []

    def grows(fd, count):
        if not fired and os.fstat(fd).st_size == size:               # the read of the licence, not of the pointer
            fired.append(True)
            with open(live / "licence.json", "ab") as more:
                more.write(b" " * 10)
        return real(fd, count)
    before = _snapshot(home)
    monkeypatch.setattr(licence, "_read_some", grows)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    monkeypatch.undo()
    assert fired and not result.ok
    assert "grew" in result.lines[0] and "unchanged" in result.lines[0]
    assert {k: v for k, v in _snapshot(home).items() if k != f"{live.name}/licence.json"} == {
        k: v for k, v in before.items() if k != f"{live.name}/licence.json"}


# ---- M6: a failed sync deletes nothing older, and its note survives a later failure -----------------------------------------

def _dir_sync_fails(monkeypatch):
    real = os.fsync
    hits = []

    def failing(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            hits.append(fd)
            raise OSError(errno.EIO, "injected")
        return real(fd)
    monkeypatch.setattr(os, "fsync", failing)
    return hits


def test_a_failed_sync_then_a_failed_check_still_tells_the_buyer_about_the_sync(tmp_path, home, vendor, monkeypatch):
    assert _install(home, _file(tmp_path / "a.json", _licence(vendor)), vendor).ok
    hits = _dir_sync_fails(monkeypatch)
    monkeypatch.setattr(licence, "_staged_problem", lambda *a, **k: "Not installed: forced for this row.")
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    monkeypatch.undo()
    assert hits and not result.ok
    assert licence.SYNC_LINE in result.lines


def test_a_failed_sync_leaves_every_older_folder_and_the_loose_pair_in_place(tmp_path, home, vendor, monkeypatch):
    paid = home / "paid"
    paid.mkdir(parents=True)
    paid.chmod(0o700)
    (paid / "licence.json").write_text(json.dumps(_licence(vendor, licence_id="L-LOOSE")))
    (paid / "loose.sgpack").write_text(json.dumps(PACK))
    hits = _dir_sync_fails(monkeypatch)
    result = _install(home, _renewal(tmp_path, vendor, 1), vendor)
    monkeypatch.undo()
    assert result.ok and hits and licence.SYNC_LINE in result.lines
    assert (paid / "licence.json").exists() and (paid / "loose.sgpack").exists()      # the loose pair stays when a sync failed


def test_a_failed_sync_leaves_the_folders_older_than_the_replaced_one(tmp_path, home, vendor, monkeypatch):
    first = _with_pack(tmp_path, home, vendor)
    assert _install(home, _renewal(tmp_path, vendor, 1), vendor).ok
    second = licence.live_folder(home)
    hits = _dir_sync_fails(monkeypatch)
    assert _install(home, _renewal(tmp_path, vendor, 2), vendor).ok
    monkeypatch.undo()
    assert hits and first.exists() and second.exists()                              # nothing was swept in that run


def test_with_no_failed_sync_the_loose_pair_still_stays_because_this_program_did_not_write_it(tmp_path, home, vendor):
    paid = home / "paid"
    paid.mkdir(parents=True)
    paid.chmod(0o700)
    (paid / "licence.json").write_text(json.dumps(_licence(vendor, licence_id="L-LOOSE")))
    (paid / "loose.sgpack").write_text(json.dumps(PACK))
    result = _install(home, _renewal(tmp_path, vendor, 1), vendor)
    assert result.ok
    assert (paid / "licence.json").exists() and (paid / "loose.sgpack").exists()
    assert any("left in place" in line and "did not write" in line for line in result.lines), result.lines
    assert _state(home, vendor).licence.licence_id == "L-R1"                                  # the pointer decides what is read


# ---- the closing round: never touch what this program did not write ---------------------------------------------------------

def _two_installs(tmp_path, home, vendor):
    """A pair installed, then one renewal: the first folder is the one the next sweep looks at."""
    _with_pack(tmp_path, home, vendor)
    assert _install(home, _renewal(tmp_path, vendor, 1), vendor).ok
    return licence.live_folder(home)


def test_a_list_that_names_a_file_this_program_never_writes_is_not_used_and_the_folder_stays_whole(tmp_path, home, vendor):
    old = _two_installs(tmp_path, home, vendor)
    (old / "notes.txt").write_text("the buyer's own file")
    (old / licence.WRITTEN_FILE).write_text("licence.json\nnotes.txt\n")
    assert _install(home, _renewal(tmp_path, vendor, 2), vendor).ok
    result = _install(home, _renewal(tmp_path, vendor, 3), vendor)
    assert (old / "notes.txt").read_text() == "the buyer's own file" and (old / "licence.json").exists()
    assert any("left in place" in line for line in result.lines), result.lines


@pytest.mark.parametrize("listed", ["licence.json\nlicence.json\n", "a.sgpack\nb.sgpack\n", "licence.json\nb.sgpack\nc.sgpack\n", "notes.txt\n", "a.sgpack\n"])
def test_a_list_that_is_not_one_licence_and_at_most_one_pack_is_not_used(tmp_path, home, vendor, listed):
    old = _two_installs(tmp_path, home, vendor)
    (old / licence.WRITTEN_FILE).write_text(listed)
    fd = os.open(old, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert licence._listed_names(fd) is None
    finally:
        os.close(fd)


def test_a_pointer_temp_goes_only_when_it_holds_the_one_line_this_program_writes(tmp_path, home, vendor):
    _two_installs(tmp_path, home, vendor)
    paid = home / "paid"
    ours = paid / ".pointer.123.abcdef01.tmp"
    ours.write_text("gen-0123456789abcdef\n")
    theirs = paid / ".pointer.124.abcdef02.tmp"
    theirs.write_text("something the buyer keeps\n")
    assert _install(home, _renewal(tmp_path, vendor, 2), vendor).ok
    assert not ours.exists() and theirs.read_text() == "something the buyer keeps\n"


def test_an_early_failure_does_not_remove_an_empty_folder_a_stranger_put_under_the_name_it_made(tmp_path, home, vendor, monkeypatch):
    assert _install(home, _file(tmp_path / "a.json", _licence(vendor)), vendor).ok
    real_fchmod, real_mkdir = os.fchmod, os.mkdir
    calls, made = [], {}

    def mkdir(name, *a, **k):
        real_mkdir(name, *a, **k)
        if str(name).startswith("gen-"):
            made["name"] = str(name)
    monkeypatch.setattr(os, "mkdir", mkdir)

    def fchmod(fd, mode):
        calls.append(fd)
        if len(calls) == 2:                                   # the first is the paid folder, the second the new generation
            root = home / "paid"
            os.rename(root / made["name"], root / "moved-aside")        # the folder it made is moved away ...
            real_mkdir(root / made["name"])                              # ... and an empty one of a stranger takes the name
            raise OSError(errno.EIO, "injected after the folder was made")
        return real_fchmod(fd, mode)
    monkeypatch.setattr(os, "fchmod", fchmod)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    monkeypatch.undo()
    assert len(calls) == 2 and not result.ok
    assert (home / "paid" / made["name"]).is_dir()                       # not ours any more: it stays
    assert any("left in place" in line and made["name"] in line for line in result.lines), result.lines


def test_the_files_this_install_wrote_are_removed_through_the_folder_it_held_even_when_the_name_points_elsewhere(tmp_path, home, vendor, monkeypatch):
    assert _install(home, _file(tmp_path / "a.json", _licence(vendor)), vendor).ok

    def swapped(gen_path, *a, **k):
        moved = pathlib.Path(gen_path).with_name("moved-aside")
        os.rename(gen_path, moved)
        os.mkdir(gen_path)
        (pathlib.Path(gen_path) / "licence.json").write_text("someone else's")
        return "Not installed: forced for this row."
    monkeypatch.setattr(licence, "_staged_problem", swapped)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    monkeypatch.undo()
    assert not result.ok
    moved = home / "paid" / "moved-aside"
    assert sorted(os.listdir(moved)) == []                                   # what this install wrote there is gone


# ---- R4: the first pointer read is inside the one retry -------------------------------------------------------------------

def test_a_renewal_that_lands_inside_the_first_pointer_read_gives_the_new_pair_after_two_pointer_reads(tmp_path, home, vendor, monkeypatch):
    old = _with_pack(tmp_path, home, vendor)
    done = _renew_during_read(monkeypatch, tmp_path, home, vendor, b"gen-", old)
    reads = []
    real_live = licence.live_folder
    monkeypatch.setattr(licence, "live_folder", lambda h=None: (reads.append(1), real_live(h))[1])
    state = _state(home, vendor)
    assert done, "the pause inside the pointer read did not happen"
    assert state.unlocked and state.licence.licence_id == "L-R5"
    assert len(reads) == 2


def test_a_pointer_that_is_broken_for_good_is_read_twice_and_then_called_malformed(tmp_path, home, vendor, monkeypatch):
    _with_pack(tmp_path, home, vendor)
    (home / "paid" / "CURRENT").write_text("not a folder name\n")
    reads = []
    real_live = licence.live_folder
    monkeypatch.setattr(licence, "live_folder", lambda h=None: (reads.append(1), real_live(h))[1])
    state = _state(home, vendor)
    assert not state.unlocked and state.licence.status == licence.MALFORMED
    assert len(reads) == 2


# ---- M6: the sync note survives the two outer pre-switch returns ----------------------------------------------------------

@pytest.mark.parametrize("kind", ["os_error", "refusal"])
def test_a_failed_sync_then_a_cleanup_that_raises_still_tells_the_buyer_about_the_sync(tmp_path, home, vendor, monkeypatch, kind):
    assert _install(home, _file(tmp_path / "a.json", _licence(vendor)), vendor).ok
    hits = _dir_sync_fails(monkeypatch)
    monkeypatch.setattr(licence, "_staged_problem", lambda *a, **k: "Not installed: forced for this row.")

    def raises(*a, **k):
        if kind == "refusal":
            raise licence._Refuse("Not installed: forced for this row.")
        raise OSError(errno.EIO, "injected in the cleanup")
    monkeypatch.setattr(licence, "_remove_gen", raises)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    monkeypatch.undo()
    assert hits and not result.ok
    assert licence.SYNC_LINE in result.lines, result.lines


# ---- a name with a line break cannot be listed, so it is refused ------------------------------------------------------------

@pytest.mark.parametrize("name", ["two\nlines.sgpack", "a\rb.sgpack", "tab\there.sgpack", "next\u0085line.sgpack", "line\u2028sep.sgpack", "para\u2029sep.sgpack", "c1\u009fcontrol.sgpack"])
def test_a_kept_pack_whose_name_cannot_be_written_in_the_list_refuses_the_install_and_changes_nothing(tmp_path, home, vendor, name):
    live = _with_pack(tmp_path, home, vendor)
    (live / "kept.sgpack").rename(live / name)
    before = _snapshot(home)
    result = _install(home, _renewal(tmp_path, vendor), vendor)
    assert not result.ok and "cannot record" in result.lines[0] and "unchanged" in result.lines[0]
    assert _snapshot(home) == before and _gens(home) == [live.name]


# ---- M4: growth first seen at the last size comparison has its own reason ---------------------------------------------------

@pytest.mark.parametrize("when", ["fstat", "lstat"])
def test_growth_past_the_bound_first_seen_after_the_last_byte_is_its_own_reason(tmp_path, monkeypatch, when):
    target = tmp_path / "f.bin"
    target.write_bytes(b"x" * 90)
    real_read, real_fstat, real_lstat = licence._read_some, os.fstat, os.lstat
    state = {"eof": False, "grown": False}

    def grow():
        if not state["grown"]:
            state["grown"] = True
            with open(target, "ab") as more:
                more.write(b"y" * 50)

    def reading(fd, count):
        chunk = real_read(fd, count)
        if not chunk:
            state["eof"] = True
        return chunk

    def fstat(fd):
        if when == "fstat" and state["eof"]:
            grow()
        return real_fstat(fd)

    def lstat(path, *a, **k):
        if when == "lstat" and state["eof"] and str(path) == str(target):
            grow()
        return real_lstat(path, *a, **k)
    monkeypatch.setattr(licence, "_read_some", reading)
    monkeypatch.setattr(os, "fstat", fstat)
    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(licence._Unstable) as caught:
        licence._read_regular(str(target), 100)
    assert caught.value.grew and not caught.value.renamed
