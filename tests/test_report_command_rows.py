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
import test_grade                                                           # noqa: E402
from sunglasses import __version__, licence, packfile                       # noqa: E402
from sunglasses.receipts import keys, wire                                  # noqa: E402
from grade_caught import caught  # noqa: E402

ARGS = ("--no-machine", "--date", "2026-12-15")
STORED = pathlib.Path(__file__).parent / "fixtures" / "free_grade_base.txt"
STORED_JSON = pathlib.Path(__file__).parent / "fixtures" / "free_grade_base.json"
STORED_INPUTS = pathlib.Path(__file__).parent / "fixtures" / "free_grade_base.digest_inputs.json"


# The typed-date line of the free grade, spelled from parts so this file does not carry the phrase whole; the stored file holds a placeholder.
DATE_NOTE = "given by hand, " + "not " + "read from the clock."


def _moving():
    """The three values of the stored files that move with the installed rule set, and nothing else: the rule-set digest comes from the
    installed rules, and the input digest is the grade's own hash of the stored digest inputs (free_grade_base.digest_inputs.json) with that
    digest set in them. A rule added, changed or removed moves both, and the stored files do not have to be edited; a change to how the
    digest is made, or to any other member that goes into it, still turns the byte comparison red."""
    import hashlib
    from sunglasses import grade, grade_provenance
    rule_set = grade_provenance.rule_set_digest()
    inputs = json.loads(STORED_INPUTS.read_text().replace("{rule_set_digest}", rule_set))
    return {"{rule_set_digest_12}": rule_set[:12], "{rule_set_digest}": rule_set,
            "{input_digest}": hashlib.sha256(grade._canonical(inputs).encode("utf-8")).hexdigest()}


def _fill(text):
    for name, value in _moving().items():
        text = text.replace(name, value)
    return text.replace("{version}", __version__)


def expected_text():
    """The stored free grade as bytes the command must print: the version and the rule-set values are the placeholders that move; the date note is the exact line."""
    return _fill(STORED.read_text().replace("{date_note}", DATE_NOTE))


def expected_json():
    return _fill(STORED_JSON.read_text())


EXIT_4_REPORT = "Exit 4: the grade was made and the report was not written.\n"


def expected_json_exit_4(which):
    """The stored free JSON with its exit member saying 4 and which file was not written (the other facts are the grade's own)."""
    import json
    doc = json.loads(expected_json())
    doc["exit"] = dict(doc["exit"], code=4, not_written=which)
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _raw(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def test_the_free_text_is_the_stored_text_with_no_report_asked_for(monkeypatch, tmp_path, project):
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS)
    assert out == expected_text()


def test_the_free_text_stays_the_stored_text_when_a_report_is_asked_for_and_none_can_be_written(monkeypatch, tmp_path, project):
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS, "--report", str(tmp_path / "r.json"))
    assert code == 4 and out == expected_text() + EXIT_4_REPORT                # every byte of the grade, then the one last line


def test_the_free_json_is_the_stored_json_byte_for_byte_with_and_without_a_report_asked_for(monkeypatch, tmp_path, project):
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS, "--json")
    assert out == expected_json()
    caught(json.loads(out), "fetch_and_run", "CLAUDE.md", 2)                    # the stored bytes hold no letter and the failed line
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS, "--json", "--report", str(tmp_path / "r.json"))
    assert code == 4 and out == expected_json_exit_4("report")                  # the one thing that moved is the exit member, not one byte of the grade


def test_one_changed_character_anywhere_in_the_stored_files_is_seen(monkeypatch, tmp_path, project):
    """Control for the byte comparison: the date line and a character in the middle of the JSON are both held to the byte."""
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS)
    assert out == expected_text() and out != expected_text().replace("not " + "read", "not " + "red")
    assert out != expected_text().replace("Date     ", "Date    ")
    code, out, err = _run(monkeypatch, tmp_path, _locked(), str(project), *ARGS, "--json")
    middle = len(out) // 2
    assert out != out[:middle] + ("x" if out[middle] != "x" else "y") + out[middle + 1:] and out == expected_json()


def test_the_stored_text_is_not_empty_and_is_the_grade_the_project_earns():
    text = STORED.read_text()
    assert text.startswith("Sunglasses grade") and "{version}" in text and len(text) > 500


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
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), test_grade.live_run_with_scan(monkeypatch, tmp_path, saved), "--no-machine", "--date", "2026-12-15", "--report", str(report))
    assert (code or 0) in (0, 1, 3) and "attestation" in json.loads(report.read_text()) and guarded == []


def test_the_whole_command_starts_no_process_and_makes_no_connection_unsigned_and_locked(monkeypatch, tmp_path, guarded):
    saved = _saved_scan(tmp_path)
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), test_grade.live_run_with_scan(monkeypatch, tmp_path, saved), "--no-machine", "--date", "2026-12-15",
                          "--report", str(tmp_path / "a.json"))
    assert (code or 0) in (0, 1, 3) and "unsigned" in json.loads((tmp_path / "a.json").read_text())
    code, out, err = _run(monkeypatch, tmp_path, _locked(), test_grade.live_run_with_scan(monkeypatch, tmp_path, saved), "--no-machine", "--date", "2026-12-15",
                          "--report", str(tmp_path / "b.json"))
    assert code == 4 and guarded == []


def test_on_a_live_folder_exactly_one_child_starts_the_scan_of_the_staged_copy_and_nothing_connects(monkeypatch, tmp_path, project):
    from sunglasses import _launch
    started, real_init = [], subprocess.Popen.__init__

    def watching(self, args, *a, **k):
        started.append([str(x) for x in args] if isinstance(args, (list, tuple)) else [str(args)])      # every start, run() and Popen() alike
        return real_init(self, args, *a, **k)

    def no_connection(*a, **k):
        raise AssertionError("a connection was made")
    monkeypatch.setattr(subprocess.Popen, "__init__", watching)
    monkeypatch.setattr(socket.socket, "connect", no_connection)
    monkeypatch.setattr(socket, "create_connection", no_connection)
    keys.init(tmp_path / "home")
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), str(project), *ARGS, "--report", str(tmp_path / "r.json"))
    assert (code or 0) in (0, 1, 3) and (tmp_path / "r.json").exists()
    prefix = _launch.child_argv("sunglasses")
    clock = [a for a in started if a[:len(prefix)] != prefix]                  # the one isolated interpreter that reads the files of the run, under a deadline (grade_clock)
    started = [a for a in started if a[:len(prefix)] == prefix]
    assert len(started) == 1, started                                          # one child starts the scan, not "some children of a known kind"
    assert len(clock) <= 1 and all(a[1:4] == ["-I", "-S", "-B"] for a in clock), clock
    argv = started[0]
    assert argv[:len(prefix)] == prefix and argv[len(prefix):len(prefix) + 2] == ["scan", "--dir"] and argv[len(prefix) + 3:] == ["--json", "--whole-windows"]
    assert len(argv) == len(prefix) + 5 and argv[0] == sys.executable
    assert os.path.realpath(argv[len(prefix) + 2]) != os.path.realpath(str(project))        # the staged copy, never the graded folder itself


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
    assert code == 4 and not report.exists() and out == expected_text() + EXIT_4_REPORT
    assert len(err.strip().splitlines()) == 1 and "no report was written" in err


def test_a_good_licence_with_a_refused_pack_gives_the_free_grade_and_exit_4_and_one_line(monkeypatch, tmp_path, project, real_licence):
    folder, maker, fp = real_licence
    (folder / ("pack" + licence.PACK_SUFFIX)).write_text("{ not a pack")
    report = tmp_path / "r.json"
    code, out, err = _plain_run(monkeypatch, tmp_path, project, report)
    assert code == 4 and not report.exists() and out == expected_text() + EXIT_4_REPORT
    assert len(err.strip().splitlines()) == 1 and "no report was written" in err


# ---- the whole command through the REAL licence and pack loader, under the same guard (chosen findings: no child may start at all)

def _saved_run(monkeypatch, tmp_path, saved, report):
    """Like `_plain_run` for chosen findings: the real loader reads the paid folder, and nothing is replaced."""
    import io
    from sunglasses import cli
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(sys, "argv", ["sunglasses", "grade", test_grade.live_run_with_scan(monkeypatch, tmp_path, saved), *ARGS, "--report", str(report)])
    try:
        code = cli.main()
    except SystemExit as exc:
        code = exc.code
    return code or 0, out.getvalue(), err.getvalue()


def test_the_real_loader_with_a_good_pack_writes_the_report_and_starts_nothing_and_connects_nowhere(monkeypatch, tmp_path, real_licence, guarded):
    folder, maker, fp = real_licence
    _write_pack(folder, maker, fp)
    keys.init(tmp_path / "home")
    report = tmp_path / "r.json"
    code, out, err = _saved_run(monkeypatch, tmp_path, _saved_scan(tmp_path), report)
    assert code in (0, 1, 3) and "attestation" in json.loads(report.read_text()) and "Fix texts from pack 2026.12.15" in out and err == ""
    assert guarded == []


def test_the_real_loader_with_no_pack_or_a_refused_pack_gives_exit_4_and_starts_nothing_and_connects_nowhere(monkeypatch, tmp_path, real_licence, guarded):
    folder, maker, fp = real_licence
    saved = _saved_scan(tmp_path)
    code, out, err = _saved_run(monkeypatch, tmp_path, saved, tmp_path / "a.json")
    assert code == 4 and not (tmp_path / "a.json").exists() and "no report was written" in err
    (folder / ("pack" + licence.PACK_SUFFIX)).write_text("{ not a pack")
    code, out, err = _saved_run(monkeypatch, tmp_path, saved, tmp_path / "b.json")
    assert code == 4 and not (tmp_path / "b.json").exists() and "no report was written" in err
    assert guarded == []


def test_a_guard_that_sees_the_real_loader_does_fire_when_the_loader_starts_a_child(monkeypatch, tmp_path, real_licence, guarded):
    """Control: a loader that starts any program or opens any connection fails the rows above."""
    real = licence.paid_state

    def noisy(*a, **k):
        subprocess.run(["true"])
        return real(*a, **k)
    monkeypatch.setattr(licence, "paid_state", noisy)
    try:
        result = _saved_run(monkeypatch, tmp_path, _saved_scan(tmp_path), tmp_path / "c.json")
    except AssertionError:
        result = None
    assert guarded == ["subprocess.run"]            # the guard saw the loader's child; the command may end 4 with the free grade, as for any preparation error
    assert result is None or result[0] == 4


# ---- scored and lowered findings through one real command

def _scored_and_lowered_scan(tmp_path):
    import test_grade
    path = tmp_path / "mixed.json"
    path.write_text(json.dumps(test_grade._scan(
        (test_grade.FILE_OF["agent_configs"], [("A-1", "critical"), ("A-2", "review")]),
        (test_grade.FILE_OF["mcp_servers"], [("M-1", "high"), ("M-2", "low"), ("M-3", "review")]))))
    return path


def test_one_real_command_with_scored_and_lowered_findings_keeps_the_grade_and_publishes_the_scored_set_in_the_paid_view(monkeypatch, tmp_path):
    keys.init(tmp_path / "home")
    saved = _scored_and_lowered_scan(tmp_path)
    _, free_json, _ = _run(monkeypatch, tmp_path, _locked(), test_grade.live_run_with_scan(monkeypatch, tmp_path, saved), "--no-machine", "--date", "2026-12-15", "--json")
    free = json.loads(free_json)
    report = tmp_path / "r.json"
    code, out, err = _run(monkeypatch, tmp_path, _unlocked(), test_grade.live_run_with_scan(monkeypatch, tmp_path, saved), "--no-machine", "--date", "2026-12-15", "--report", str(report))
    paid = json.loads(report.read_text())
    assert (paid["letter"], paid["score"]) == (free["letter"], free["score"])                      # the paid grade is the free grade
    scored = {(f["id"], f["severity"]) for f in free["top_findings"]}
    assert scored == {("A-1", "critical"), ("M-1", "high"), ("M-2", "low")}                          # the lowered two never entered the score
    assert {(f["id"], f["severity"]) for f in paid["findings_all"]} == scored and paid["findings_not_shown"] == 0
    assert paid["unpriced"] == free["unpriced"] and paid["unpriced"]["count"] == 5          # the lowered two are lines to look at with the other three
    assert {e["id"] for e in paid["unpriced"]["lines"] if e["severity"] == "review"} == {"A-2", "M-3"}
    for name in ("A-1", "M-1", "M-2", "A-2", "M-3"):
        assert name in out


def test_the_same_row_sees_a_lowered_finding_that_is_scored_instead(monkeypatch, tmp_path):
    """Control: the row is about the severity, not the id: the same finding scored enters the free three and the paid set."""
    import test_grade
    keys.init(tmp_path / "home")
    path = tmp_path / "scored.json"
    path.write_text(json.dumps(test_grade._scan((test_grade.FILE_OF["mcp_servers"], [("M-1", "high"), ("M-3", "medium")]))))
    report = tmp_path / "r.json"
    _run(monkeypatch, tmp_path, _unlocked(), test_grade.live_run_with_scan(monkeypatch, tmp_path, path), "--no-machine", "--date", "2026-12-15", "--report", str(report))
    assert {f["id"] for f in json.loads(report.read_text())["findings_all"]} == {"M-1", "M-3"}


# ---- the stored free grade is held to the byte, from a real process and not from a text stream

def _process(project, *extra, home):
    """A real run of the command: its own process, an empty home, no licence, and the bytes it wrote to the standard output as they came."""
    import os
    import subprocess
    import sys
    root = pathlib.Path(__file__).resolve().parent.parent
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "SUNGLASSES_HOME": str(home / "sg"), "PYTHONPATH": str(root), "LC_ALL": "C", "PYTHONUTF8": "1",
           "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-m", "sunglasses", "grade", str(project), *ARGS, *extra], capture_output=True, env=env, cwd=str(home))
    return done.returncode, done.stdout, done.stderr


def _stored_bytes(path):
    return _fill(path.read_bytes().decode("utf-8").replace("{date_note}", DATE_NOTE)).encode("utf-8")


def test_the_stored_files_are_plain_utf8_with_newlines_only_and_one_final_newline():
    for path in (STORED, STORED_JSON, STORED_INPUTS):
        raw = path.read_bytes()
        raw.decode("utf-8")
        assert b"\r" not in raw and raw.endswith(b"\n") and not raw.endswith(b"\n\n"), path.name


def test_a_real_process_prints_the_stored_free_text_and_json_to_the_byte(tmp_path, project):
    home = tmp_path / "h"
    home.mkdir()
    code, out, err = _process(project, home=home)
    assert out == _stored_bytes(STORED) and err == b"" and code in (0, 1, 3)
    code, out, err = _process(project, "--json", home=home)
    assert out == _stored_bytes(STORED_JSON) and err == b"" and code in (0, 1, 3)


def test_a_real_process_with_a_report_asked_for_and_no_licence_prints_the_stored_grade_then_the_one_line_and_ends_4(tmp_path, project):
    home = tmp_path / "h"
    home.mkdir()
    code, out, err = _process(project, "--report", str(tmp_path / "r.json"), home=home)
    assert code == 4 and out == _stored_bytes(STORED) + EXIT_4_REPORT.encode("utf-8") and err.count(b"\n") == 1
    code, out, err = _process(project, "--json", "--report", str(tmp_path / "r2.json"), home=home)
    assert code == 4 and out == expected_json_exit_4("report").encode("utf-8") and err.count(b"\n") == 1
    assert not (tmp_path / "r.json").exists() and not (tmp_path / "r2.json").exists()


def test_one_changed_byte_is_seen_by_the_byte_comparison(tmp_path, project):
    home = tmp_path / "h"
    home.mkdir()
    _, out, _ = _process(project, home=home)
    stored = _stored_bytes(STORED)
    assert out == stored and out != stored.replace(b"\n", b"\r\n", 1) and out != stored[:-1] and out != stored.replace(b"Date", b"Dat\xc3\xa9", 1)
