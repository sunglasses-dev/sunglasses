"""test_report_file_write.py: the report file is published whole or not at all.

The report is written and synced under a temporary name in its own folder and then linked to the
final name without replacing anything. The final name never holds a part of a report, an existing
file or a link is never written over, and a failure leaves no file behind.
"""
import errno
import json
import os
import pathlib
import threading

import pytest

from sunglasses import cli

PAID = {"letter": "B", "note": "é€", "list": list(range(50))}


def _left(folder):
    return sorted(p.name for p in pathlib.Path(folder).iterdir())


def test_a_write_makes_one_whole_owner_only_file_and_leaves_nothing_else(tmp_path):
    target = tmp_path / "report.json"
    cli._write_report_file(str(target), PAID)
    assert json.loads(target.read_text()) == PAID
    assert (target.stat().st_mode & 0o777) == 0o600 and _left(tmp_path) == ["report.json"]


def test_the_final_name_does_not_exist_while_the_file_is_being_written(tmp_path, monkeypatch):
    target = tmp_path / "report.json"
    seen = []
    real = os.write

    def watching(fd, data):
        seen.append(target.exists())
        return real(fd, data[:7])              # also a short write
    monkeypatch.setattr(os, "write", watching)
    cli._write_report_file(str(target), PAID)
    monkeypatch.undo()
    assert seen and not any(seen) and json.loads(target.read_text()) == PAID


@pytest.mark.parametrize("fail", ["write", "fsync"])
def test_a_failed_write_or_sync_leaves_no_file_and_the_next_run_can_write(tmp_path, monkeypatch, fail):
    target = tmp_path / "report.json"
    real_write, calls = os.write, []

    def failing_write(fd, data):
        calls.append(1)
        if len(calls) == 1:
            return real_write(fd, data[:10])
        raise OSError(errno.ENOSPC, "no space left on device")

    def failing_fsync(fd):
        raise OSError(errno.EIO, "sync failed")
    monkeypatch.setattr(os, "write" if fail == "write" else "fsync", failing_write if fail == "write" else failing_fsync)
    with pytest.raises(OSError):
        cli._write_report_file(str(target), PAID)
    monkeypatch.undo()
    assert _left(tmp_path) == []
    cli._write_report_file(str(target), PAID)
    assert json.loads(target.read_text()) == PAID


def test_a_write_that_takes_no_bytes_fails_instead_of_looping(tmp_path, monkeypatch):
    calls = []

    def nothing(fd, data):
        calls.append(1)
        assert len(calls) < 50, "the writer keeps calling a write that takes nothing"
        return 0
    monkeypatch.setattr(os, "write", nothing)
    with pytest.raises(OSError):
        cli._write_report_file(str(tmp_path / "report.json"), PAID)
    monkeypatch.undo()
    assert _left(tmp_path) == []


def test_an_existing_file_is_never_replaced_and_no_temporary_is_left(tmp_path):
    target = tmp_path / "report.json"
    target.write_text("old")
    with pytest.raises(FileExistsError):
        cli._write_report_file(str(target), PAID)
    assert target.read_text() == "old" and _left(tmp_path) == ["report.json"]


def test_a_link_at_the_final_name_is_not_written_through(tmp_path):
    outside = tmp_path / "elsewhere.txt"
    outside.write_text("keep")
    target = tmp_path / "report.json"
    os.symlink(outside, target)
    with pytest.raises(FileExistsError):
        cli._write_report_file(str(target), PAID)
    assert outside.read_text() == "keep" and target.is_symlink() and _left(tmp_path) == ["elsewhere.txt", "report.json"]


def test_a_dangling_link_at_the_final_name_is_refused_too(tmp_path):
    target = tmp_path / "report.json"
    os.symlink(tmp_path / "nowhere", target)
    with pytest.raises(FileExistsError):
        cli._write_report_file(str(target), PAID)
    assert not (tmp_path / "nowhere").exists()


def test_two_writers_for_one_name_leave_one_whole_report_and_one_refusal(tmp_path):
    target = tmp_path / "report.json"
    results = []

    def go(tag):
        try:
            cli._write_report_file(str(target), dict(PAID, tag=tag))
            results.append("wrote")
        except FileExistsError:
            results.append("refused")
    threads = [threading.Thread(target=go, args=(n,)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results.count("wrote") == 1 and results.count("refused") == 5
    assert json.loads(target.read_text())["list"] == list(range(50)) and _left(tmp_path) == ["report.json"]


def test_a_folder_that_takes_no_hard_links_still_gets_a_whole_report(tmp_path, monkeypatch):
    def no_links(src, dst, **kw):
        raise OSError(errno.EPERM, "no hard links here")
    monkeypatch.setattr(os, "link", no_links)
    target = tmp_path / "report.json"
    cli._write_report_file(str(target), PAID)
    assert json.loads(target.read_text()) == PAID and _left(tmp_path) == ["report.json"]
    with pytest.raises(FileExistsError):
        cli._write_report_file(str(target), PAID)
    assert json.loads(target.read_text()) == PAID


def test_a_linked_folder_in_the_path_is_followed_once_and_both_names_use_the_resolved_folder(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(real, tmp_path / "alias")
    cli._write_report_file(str(tmp_path / "alias" / "report.json"), PAID)
    assert json.loads((real / "report.json").read_text()) == PAID and _left(real) == ["report.json"]
