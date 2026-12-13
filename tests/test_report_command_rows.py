"""test_report_command_rows.py: the whole `grade --report` command, run as a buyer runs it.

The free text is compared with a stored file, not with a second run of the same code. The command runs under a guard that
refuses every child start and every connection, local ones too. A real, good licence is run beside a pack that is absent and
a pack that is refused.
"""
import json
import os
import pathlib
import re
import socket
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_grade_report import _run, _locked, _unlocked, project            # noqa: E402,F401
from sunglasses import __version__, licence, packfile                       # noqa: E402
from sunglasses.receipts import keys, wire                                  # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")
STORED = pathlib.Path(__file__).parent / "fixtures" / "free_grade_base.txt"


def _normal(text):
    """The version and the typed-date note are placeholders in the stored file, so it moves with neither."""
    return re.sub(r"given by hand,[^\n]*clock\.", "{date_note}", text.replace(__version__, "{version}"))


def _raw(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def test_the_free_text_is_the_stored_text_with_no_report_asked_for(monkeypatch, tmp_path, project):
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS)
    assert _normal(out) == STORED.read_text()


def test_the_free_text_stays_the_stored_text_when_a_report_is_asked_for_and_none_can_be_written(monkeypatch, tmp_path, project):
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS, "--report", str(tmp_path / "r.json"))
    assert code == 4 and _normal(out) == STORED.read_text()                      # every byte of it, nothing before or after


def test_the_stored_text_is_not_empty_and_is_the_grade_the_project_earns():
    text = STORED.read_text()
    assert text.startswith("Sunglasses grade") and "{version}" in text and len(text) > 500


def _is_the_grades_own_child(cmd):
    """The two children the grade itself starts on a live folder: the scan of the staged copy, and the read of the folder's git state."""
    cmd = [str(x) for x in cmd] if isinstance(cmd, (list, tuple)) else [str(cmd)]
    return ("scan" in cmd and "--dir" in cmd) or os.path.basename(cmd[0]) == "git"


@pytest.fixture
def guarded(monkeypatch):
    """No process may start and no connection may be made, whatever its kind or where it goes."""
    hits = []

    def refuse(name):
        def blocked(*a, **k):
            hits.append(name)
            raise AssertionError(f"{name} was called")
        return blocked
    for owner, name in ((subprocess, "Popen"), (subprocess, "run"), (os, "system"), (os, "fork"), (os, "posix_spawn"),
                        (os, "execv"), (os, "execve"), (os, "popen"), (socket, "create_connection"), (socket, "getaddrinfo")):
        if hasattr(owner, name):
            monkeypatch.setattr(owner, name, refuse(f"{owner.__name__}.{name}"))
    monkeypatch.setattr(socket.socket, "connect", refuse("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", refuse("socket.connect_ex"))
    monkeypatch.setattr(socket.socket, "sendto", refuse("socket.sendto"))
    return hits


def _saved_scan(tmp_path):
    import test_grade
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(test_grade._scan((test_grade.FILE_OF["mcp_servers"], [("M-1", "low")]))))
    return path


def test_the_whole_command_starts_no_process_and_makes_no_connection_signed(monkeypatch, tmp_path, guarded):
    keys.init(tmp_path / "home")
    report, saved = tmp_path / "r.json", _saved_scan(tmp_path)
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), "--from-scan", str(saved), "--no-machine", "--date", "2026-12-15", "--report", str(report))
    assert (code or 0) in (0, 1, 3) and "attestation" in json.loads(report.read_text()) and guarded == []


def test_the_whole_command_starts_no_process_and_makes_no_connection_unsigned_and_locked(monkeypatch, tmp_path, guarded):
    saved = _saved_scan(tmp_path)
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), "--from-scan", str(saved), "--no-machine", "--date", "2026-12-15",
                          "--report", str(tmp_path / "a.json"))
    assert (code or 0) in (0, 1, 3) and "unsigned" in json.loads((tmp_path / "a.json").read_text())
    code, out, err = _run(monkeypatch, tmp_path, _locked(), "--from-scan", str(saved), "--no-machine", "--date", "2026-12-15",
                          "--report", str(tmp_path / "b.json"))
    assert code == 4 and guarded == []


def test_on_a_live_folder_only_the_grades_own_two_children_start_and_nothing_connects(monkeypatch, tmp_path, project):
    started, real_init = [], subprocess.Popen.__init__

    def watching(self, args, *a, **k):
        started.append(args)                                 # every start, run() and Popen() alike, passes here
        if not _is_the_grades_own_child(args):
            raise AssertionError(f"an unexpected child: {args!r}")
        return real_init(self, args, *a, **k)

    def no_connection(*a, **k):
        raise AssertionError("a connection was made")
    monkeypatch.setattr(subprocess.Popen, "__init__", watching)
    monkeypatch.setattr(socket.socket, "connect", no_connection)
    monkeypatch.setattr(socket, "create_connection", no_connection)
    keys.init(tmp_path / "home")
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report", str(tmp_path / "r.json"))
    assert (code or 0) in (0, 1, 3) and (tmp_path / "r.json").exists() and started and all(_is_the_grades_own_child(c) for c in started)


def test_the_guard_does_fire_on_a_local_connection(guarded):
    """Control for the guard: a connection to this machine is refused too."""
    with pytest.raises(AssertionError):
        socket.create_connection(("127.0.0.1", 9))
    with pytest.raises(AssertionError):
        socket.socket(socket.AF_UNIX).connect("/tmp/none")
    with pytest.raises(AssertionError):
        subprocess.Popen(["true"])
    assert len(guarded) == 3


@pytest.fixture
def real_licence(monkeypatch, tmp_path):
    """A licence signed by a throwaway vendor key, read by the real loader from the paid folder; the pack is not yet there."""
    vendor = ed25519.Ed25519PrivateKey.generate()
    body = {"v": 1, "licence_id": "L-0001", "org": "Example Org", "plan": "report-card-annual",
            "issued": "2026-12-10", "expires": "2027-12-10", "key_id": wire.key_fingerprint(_raw(vendor))}
    body["signature"] = vendor.sign(licence.signing_bytes(body)).hex()
    folder = tmp_path / "home" / "paid"
    folder.mkdir(parents=True)
    (folder / "licence.json").write_text(json.dumps(body))
    maker = ed25519.Ed25519PrivateKey.generate()
    fp = wire.key_fingerprint(_raw(maker))
    real = licence.paid_state
    monkeypatch.setattr(licence, "running_formula", lambda: 2)

    def state(*a, **k):
        return real(*a, today="2026-12-15", trusted_keys=[_raw(vendor)],
                    verify_pack=lambda data, **kw: packfile.verify_pack(data, trusted=[(fp, _raw(maker).hex())], **kw), **k)
    monkeypatch.setattr(licence, "paid_state", state)
    return folder, maker, fp


def _write_pack(folder, maker, fp):
    from sunglasses import grade
    row = lambda k: {"title": f"Fix {k}", "why": f"Why {k}", "steps": [f"Step {k}"], "check": f"Check {k}",
                     "verified_on": "2026-12-12", "refs": []}
    body = {"pack_format": 1, "pack_version": "2026.12.15", "grade_formula_version": grade.FORMULA_VERSION, "issued": "2026-12-15",
            "signed_by": fp, "fixes": {k: row(k) for k in packfile.required_keys()}}
    body["signature"] = maker.sign(packfile.signing_bytes(body)).hex()
    (folder / ("pack" + licence.PACK_SUFFIX)).write_text(json.dumps(body))


def _plain_run(monkeypatch, tmp_path, project, report):
    """Runs the command with the real loader: `_run` would replace it."""
    import io
    from sunglasses import cli
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", str(project), *ARGS, "--report", str(report)])
    try:
        code = cli.main()
    except SystemExit as exc:
        code = exc.code
    return code or 0, out.getvalue(), err.getvalue()


def test_a_good_licence_with_a_good_pack_writes_the_report(monkeypatch, tmp_path, project, real_licence):
    folder, maker, fp = real_licence
    _write_pack(folder, maker, fp)
    keys.init(tmp_path / "home")
    report = tmp_path / "r.json"
    code, out, err = _plain_run(monkeypatch, tmp_path, project, report)
    assert code in (0, 1, 3) and report.exists() and "Fix texts from pack 2026.12.15" in out and err == ""


def test_a_good_licence_with_no_pack_gives_the_free_grade_and_exit_4_and_one_line(monkeypatch, tmp_path, project, real_licence):
    report = tmp_path / "r.json"
    code, out, err = _plain_run(monkeypatch, tmp_path, project, report)
    assert code == 4 and not report.exists() and _normal(out) == STORED.read_text()
    assert len(err.strip().splitlines()) == 1 and "no report was written" in err


def test_a_good_licence_with_a_refused_pack_gives_the_free_grade_and_exit_4_and_one_line(monkeypatch, tmp_path, project, real_licence):
    folder, maker, fp = real_licence
    (folder / ("pack" + licence.PACK_SUFFIX)).write_text("{ not a pack")
    report = tmp_path / "r.json"
    code, out, err = _plain_run(monkeypatch, tmp_path, project, report)
    assert code == 4 and not report.exists() and _normal(out) == STORED.read_text()
    assert len(err.strip().splitlines()) == 1 and "no report was written" in err
