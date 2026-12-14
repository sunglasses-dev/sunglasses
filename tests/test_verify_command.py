"""test_verify_command.py: `sunglasses verify REPORT`, run the way a stranger runs it.

The command needs no licence, no key of ours and no network. Exit codes follow
the receipts contract: 0 all hold and the key matches the fingerprint given,
3 all hold with no fingerprint to compare, 1 a check fails, 2 unreadable.
"""
import json
import os
import pathlib
import subprocess
import sys

from sunglasses import attest
from sunglasses.receipts import keys

TREE = pathlib.Path(__file__).resolve().parents[1]
BODY = {"date": "2026-12-15", "letter": "B", "score": 84, "findings_all": [{"file": "CLAUDE.md", "line": 3}]}


def _cli(*argv, stdin=None):
    env = {**os.environ, "PYTHONPATH": str(TREE)}
    return subprocess.run([sys.executable, "-m", "sunglasses", "verify", *argv],
                          input=stdin, capture_output=True, env=env, timeout=60)


def _report(tmp_path):
    keys.init(tmp_path)
    doc = attest.sign_report(dict(BODY), tmp_path, date="2026-12-15",
                             tool_version="0.6.36", formula_version=1)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(doc, indent=2))
    return path, doc["attestation"]["signer_fp"]


def test_exit_codes_by_case(tmp_path):
    path, fp = _report(tmp_path)
    got = _cli(str(path))
    assert got.returncode == 3, got.stdout
    assert b"KEY_UNTRUSTED" in got.stdout and b"--key-fp" in got.stdout
    assert _cli(str(path), "--key-fp", fp).returncode == 0
    assert _cli(str(path), "--strict").returncode == 1
    assert _cli(str(path), "--key-fp", "0" * 64).returncode == 1
    path.write_text(path.read_text().replace('"B"', '"A"'))
    tampered = _cli(str(path), "--key-fp", fp)
    assert tampered.returncode == 1 and b"DIGEST_MISMATCH" in tampered.stdout


def test_unreadable_and_absent_files_are_exit_2(tmp_path):
    assert _cli(str(tmp_path / "nope.json")).returncode == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert _cli(str(bad)).returncode == 2
    assert _cli(str(tmp_path)).returncode == 2           # a folder


def test_report_without_an_attestation_is_a_failure(tmp_path):
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps(BODY))
    got = _cli(str(plain))
    assert got.returncode == 1 and b"ATTESTATION_MISSING" in got.stdout


def test_stdin_and_no_report_text_in_the_output(tmp_path):
    path, fp = _report(tmp_path)
    got = _cli("-", "--key-fp", fp, stdin=path.read_bytes())
    assert got.returncode == 0
    assert b"CLAUDE.md" not in got.stdout and b"findings_all" not in got.stdout
    assert fp[:16].encode() in got.stdout


def test_help_exits_zero():
    assert _cli("--help").returncode == 0


def test_strict_without_a_pin_says_why_it_exits_1(tmp_path):
    path, fp = _report(tmp_path)
    got = _cli(str(path), "--strict")
    assert got.returncode == 1
    assert b"no pinned key was given; --strict needs one" in got.stdout
    # the reason line is for that case only: a pinned strict pass is a plain 0,
    # a plain run keeps its own exit 3 line, and a real failure does not borrow it
    pinned = _cli(str(path), "--strict", "--key-fp", fp)
    assert pinned.returncode == 0 and b"--strict needs one" not in pinned.stdout
    plain = _cli(str(path))
    assert plain.returncode == 3 and b"--strict needs one" not in plain.stdout
    path.write_text(path.read_text().replace('"B"', '"A"'))
    broken = _cli(str(path), "--strict")
    assert broken.returncode == 1 and b"--strict needs one" not in broken.stdout


def test_spacing_changes_still_pass_and_the_output_says_content_is_what_counts(tmp_path):
    path, fp = _report(tmp_path)
    path.write_text(json.dumps(json.loads(path.read_text()), indent=7, sort_keys=True))
    got = _cli(str(path), "--key-fp", fp)
    assert got.returncode == 0
    assert b"Any change to the report's content fails this check" in got.stdout
    assert b"spacing and key order are not content" in got.stdout


def test_a_tool_version_with_a_word_in_it_is_exit_2_and_prints_none_of_it(tmp_path):
    path, fp = _report(tmp_path)
    doc = json.loads(path.read_text())
    doc["attestation"]["tool_version"] = "0.6.37-" + "au" + "dit"
    path.write_text(json.dumps(doc))
    got = _cli(str(path), "--key-fp", fp)
    assert got.returncode == 2
    assert b"au" + b"dit" not in got.stdout.lower() and b"au" + b"dit" not in got.stderr.lower()


def test_receipts_init_names_the_check_for_a_report_and_the_check_for_a_log(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(TREE), "SUNGLASSES_HOME": str(tmp_path)}
    got = subprocess.run([sys.executable, "-m", "sunglasses", "receipts", "init"],
                         capture_output=True, env=env, timeout=60)
    text = got.stdout.decode()
    assert got.returncode == 0, text
    fingerprint = [w for w in text.split() if len(w) == 64][0]
    # a buyer who signs reports finds the one command for a report beside the one for a log
    assert "sunglasses verify report.json --key-fp <it>" in text
    assert "sunglasses receipts --verify --fingerprint <it>" in text
    assert fingerprint in text


def test_the_verify_help_says_the_signature_covers_the_content_not_the_exact_bytes():
    import subprocess, sys
    out = subprocess.run([sys.executable, "-m", "sunglasses", "verify", "--help"], capture_output=True, text=True,
                         cwd=str(__import__("pathlib").Path(__file__).parent.parent)).stdout
    flat = " ".join(out.split())
    assert "not its exact bytes" in flat and "spacing and key order can differ" in flat
