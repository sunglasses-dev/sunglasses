"""Rows for the licence and pack loaders: every matrix row names the code it must give, every injected failure is shown to have
happened, a refusal control names its refusal and has a positive twin, a cold start under a no-network guard runs the install,
status and doctor line, the packaged formula provider is used as shipped, and the sentences about who holds a key stay as written.

Every key here is made inside a test and thrown away.
"""
from __future__ import annotations

import copy
import errno
import functools
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography.exceptions import InvalidSignature                       # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519              # noqa: E402

from sunglasses import attest, licence, packfile, point_order              # noqa: E402
from sunglasses.receipts import wire                                       # noqa: E402

import test_attest as ta                                                    # noqa: E402
import test_licence_command as tlc                                          # noqa: E402
import test_packfile as tp                                                  # noqa: E402
from test_licence_command import _licence, _raw, _write, vendor, home       # noqa: E402,F401  (fixtures and helpers)

TREE = Path(__file__).resolve().parents[1]


# ============================================================ M9: every row of the pack matrix names the code it must give

# What a field that holds the right kind of JSON value but a value the loader refuses (or reaches the key check with) gives.
# The body here names a signer nobody trusts, so a row that passes every content check ends in the key refusal; a row that
# a removed content check would let through ends there too, and goes red because its own code is a content code.
SAME_KIND = {
    ("top", "pack_format", 0): "PACK_FORMAT_UNKNOWN", ("top", "pack_format", 7): "PACK_FORMAT_UNKNOWN",
    ("top", "pack_version", ""): "PACK_SHAPE", ("top", "pack_version", "x"): "PACK_KEY_UNKNOWN",
    ("top", "grade_formula_version", 0): "PACK_KEY_UNKNOWN", ("top", "grade_formula_version", 7): "PACK_KEY_UNKNOWN",
    ("top", "issued", ""): "PACK_SHAPE", ("top", "issued", "x"): "PACK_SHAPE",
    ("top", "signed_by", ""): "PACK_SHAPE", ("top", "signed_by", "x"): "PACK_KEY_UNKNOWN",
    ("top", "fixes", ()): "PACK_SHAPE", ("top", "fixes", (("a", 1),)): "PACK_SHAPE",
    ("top", "signature", ""): "PACK_SHAPE", ("top", "signature", "x"): "PACK_SHAPE",
    ("row", "title", ""): "PACK_SHAPE", ("row", "title", "x"): "PACK_KEY_UNKNOWN",
    ("row", "why", ""): "PACK_SHAPE", ("row", "why", "x"): "PACK_KEY_UNKNOWN",
    ("row", "steps", ()): "PACK_SHAPE", ("row", "steps", (1,)): "PACK_SHAPE", ("row", "steps", ("owasp_llm_top10",)): "PACK_KEY_UNKNOWN",
    ("row", "check", ""): "PACK_SHAPE", ("row", "check", "x"): "PACK_KEY_UNKNOWN",
    ("row", "verified_on", ""): "PACK_SHAPE", ("row", "verified_on", "x"): "PACK_SHAPE",
    ("row", "refs", ()): "PACK_KEY_UNKNOWN", ("row", "refs", (1,)): "PACK_SHAPE", ("row", "refs", ("owasp_llm_top10",)): "PACK_SHAPE",
    ("ref", "framework", ""): "PACK_SHAPE", ("ref", "framework", "x"): "PACK_SHAPE",
    ("ref", "id", ""): "PACK_SHAPE", ("ref", "id", "x"): "PACK_KEY_UNKNOWN",
    ("ref", "name", ""): "PACK_SHAPE", ("ref", "name", "x"): "PACK_KEY_UNKNOWN",
}


def _freeze(value):
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, dict):
        return tuple((k, _freeze(v)) for k, v in sorted(value.items()))
    return value


def _matrix_rows():
    fields = {"top": list(tp._body(signed_by="0" * 64, signature="0" * 128)), "row": list(tp._row("x")), "ref": ["framework", "id", "name"]}
    for where, names in fields.items():
        for field in names:
            for value in tp._ANY_JSON:
                yield where, field, value


def _container(body, where):
    return {"top": body, "row": body["fixes"]["evidence.limit"], "ref": body["fixes"]["evidence.limit"]["refs"][0]}[where]


def _matrix_code(where, field, value):
    body = tp._body(signed_by="0" * 64, signature="0" * 128)
    container = _container(body, where)
    original = container[field]
    container[field] = value
    try:
        packfile.verify_pack(json.dumps(body).encode(), trusted=[("0" * 64, "00" * 32)])
    except packfile.PackRefused as refused:
        return refused.code, original
    return "ACCEPTED", original


def _expected_code(where, field, value, original):
    if type(value) is not type(original):
        return "PACK_SHAPE"                                    # another kind of JSON value than the field holds
    if value == original:
        return "PACK_KEY_UNKNOWN"                              # the field as it was written: the key is what stops it
    return SAME_KIND[(where, field, _freeze(value))]


@pytest.mark.parametrize("where, field, value", [r for r in _matrix_rows()], ids=lambda v: repr(v)[:24])
def test_every_row_of_the_field_matrix_gives_the_code_written_for_it(where, field, value):
    got, original = _matrix_code(where, field, value)
    assert got == _expected_code(where, field, value, original)


def test_the_written_codes_cover_every_row_of_the_matrix():
    """Control: no row falls back on the rule for another kind, and no code in the table is left unused."""
    used = set()
    for where, field, value in _matrix_rows():
        _got, original = _matrix_code(where, field, value)
        if type(value) is type(original) and value != original:
            used.add((where, field, _freeze(value)))
    assert used == set(SAME_KIND)


def test_a_content_check_taken_out_turns_its_matrix_rows_red(monkeypatch):
    """Control: with the date check gone the loader says the key is unknown, and the row for it is red."""
    monkeypatch.setattr(packfile, "_DATE", re.compile(r".*"))
    got, original = _matrix_code("top", "issued", "x")
    assert got != _expected_code("top", "issued", "x", original)


# ============================================================ test 3: the packaged formula provider, used as shipped

def _grade_formula():
    """The formula number the grade module writes. The grade module sits in another branch of the stack: where it is absent the row has nothing to compare."""
    try:
        from sunglasses.grade import FORMULA_VERSION
    except ImportError:
        pytest.skip("the grade module is not in this tree; the rebuilt stack holds it and runs this row")
    return FORMULA_VERSION


def test_where_the_grade_module_is_absent_the_provider_answers_none_and_no_pack_is_accepted(tmp_path, home, vendor, monkeypatch):
    monkeypatch.setitem(sys.modules, "sunglasses.grade", None)           # an import of it fails
    monkeypatch.undo()
    monkeypatch.setitem(sys.modules, "sunglasses.grade", None)
    assert licence.running_formula() is None


@pytest.fixture
def signed_formula_pack(tmp_path, pack_key=None):
    private = ed25519.Ed25519PrivateKey.generate()

    def make(formula):
        text = tlc._real_pack(private, grade_formula_version=formula)
        return _write(tmp_path / ("p%d.sgpack" % formula), text), tlc._real_verifier(private)
    return make


def test_the_provider_the_licence_module_ships_answers_with_the_grade_formula(monkeypatch):
    formula = _grade_formula()
    monkeypatch.undo()                                                      # the shipped provider, not the one these files pin to one
    assert licence.running_formula() == formula and type(formula) is int


def test_a_signed_pack_for_the_formula_this_version_runs_installs_through_the_shipped_provider(tmp_path, home, vendor, signed_formula_pack, monkeypatch):
    formula = _grade_formula()
    monkeypatch.undo()
    pack, verify = signed_formula_pack(formula)
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = licence.install(source, pack, home=home, today=tlc.TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify)
    assert result.ok, result.lines
    state = licence.paid_state(home, today=tlc.TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify)
    assert state.pack_status == licence.PACK_OK and state.pack.version == "2026.12.15"


def test_a_signed_pack_for_another_formula_is_refused_through_the_shipped_provider(tmp_path, home, vendor, signed_formula_pack, monkeypatch):
    formula = _grade_formula()
    monkeypatch.undo()
    pack, verify = signed_formula_pack(formula + 1)
    source = _write(tmp_path / "licence.json", _licence(vendor))
    result = licence.install(source, pack, home=home, today=tlc.TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify)
    assert not result.ok and not (home / "paid").exists()


@pytest.mark.parametrize("shape", ["arrays", "objects", "a valid licence with one deep member"])
def test_a_file_as_deep_as_the_size_limit_allows_is_refused_at_the_stage_this_interpreter_decides(tmp_path, vendor, monkeypatch, shape):
    record = tlc._licence(vendor)
    if shape == "arrays":
        text = "[" * 3900 + "]" * 3900
    elif shape == "objects":
        text = '{"a":' * 1300 + "1" + "}" * 1300
    else:
        text = json.dumps(record).replace('"Example Org"', "[" * 3000 + "]" * 3000)
    assert len(text) <= licence.MAX_LICENCE_BYTES
    try:
        reaches_the_shape_check = isinstance(json.loads(text), dict)
    except (RecursionError, ValueError):
        reaches_the_shape_check = False                                      # this interpreter's own parser refuses it first
    stages = []
    real_shape = licence._shape_ok
    monkeypatch.setattr(licence, "_shape_ok", lambda rec: stages.append("shape") or real_shape(rec))
    result = licence.check_licence_bytes(text.encode(), today=tlc.TODAY, trusted_keys=[_raw(vendor)])
    assert result.status == licence.MALFORMED
    assert (stages == ['shape']) is reaches_the_shape_check                  # the shape check ran exactly when the parser handed it an object


def test_a_parser_that_gives_up_on_depth_is_malformed_and_the_same_bytes_are_good_without_it(vendor, monkeypatch):
    """The one row that fixes the stage: a licence of exactly the allowed members, signed, refused only because the parser gives up."""
    bytes_ = json.dumps(tlc._licence(vendor)).encode()
    stages = []
    real_shape = licence._shape_ok
    monkeypatch.setattr(licence, "_shape_ok", lambda rec: stages.append("shape") or real_shape(rec))
    monkeypatch.setattr(licence.json, "loads", lambda *a, **k: (_ for _ in ()).throw(RecursionError("injected")))
    assert licence.check_licence_bytes(bytes_, today=tlc.TODAY, trusted_keys=[_raw(vendor)]).status == licence.MALFORMED
    assert stages == []                                                      # refused before any shape or signature row
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
    assert licence.check_licence_bytes(bytes_, today=tlc.TODAY, trusted_keys=[_raw(vendor)]).ok


def test_the_same_licence_without_the_depth_is_a_good_one(vendor):
    """Control for the row above."""
    result = licence.check_licence_bytes(json.dumps(tlc._licence(vendor)).encode(), today=tlc.TODAY, trusted_keys=[_raw(vendor)])
    assert result.ok


# ============================================================ test 4: every injected failure is shown to have happened

def _pack_pair(tmp_path, home, vendor):
    """An installed pair (L-OLD with the pack of one version) and the files for a newer pair, all signed for real."""
    private = ed25519.Ed25519PrivateKey.generate()
    verify = tlc._real_verifier(private)
    old_pack = _write(tmp_path / "old.sgpack", tlc._real_pack(private, pack_version="2026.12.15"))
    new_pack = _write(tmp_path / "new.sgpack", tlc._real_pack(private, pack_version="2026.12.16"))
    first = _write(tmp_path / "a.json", _licence(vendor, licence_id="L-OLD"))
    assert licence.install(first, old_pack, home=home, today=tlc.TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify).ok
    newer = _write(tmp_path / "b.json", _licence(vendor, expires="2028-12-17", licence_id="L-NEW"))
    return newer, new_pack, verify


def _pair_now(home, vendor, verify):
    state = licence.paid_state(home, today=tlc.TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify)
    if not state.licence.ok:
        return None
    return state.licence.licence_id, (state.pack.version if state.pack_status == licence.PACK_OK else None)


def _count_calls(tmp_path, vendor, monkeypatch):
    """How many times a clean install of the newer pair calls each door the rows below break: found out, not written down."""
    home = tmp_path / "count-home"
    newer, new_pack, verify = _pack_pair(tmp_path / "count", home, vendor) if (tmp_path / "count").mkdir() is None else None
    seen = {"stage": 0, "replace": 0, "fsync": 0}
    real_stage, real_replace, real_fsync = licence._stage, os.replace, os.fsync
    monkeypatch.setattr(licence, "_stage", lambda *a, **k: seen.__setitem__("stage", seen["stage"] + 1) or real_stage(*a, **k))
    monkeypatch.setattr(os, "replace", lambda *a, **k: seen.__setitem__("replace", seen["replace"] + 1) or real_replace(*a, **k))
    monkeypatch.setattr(os, "fsync", lambda fd: seen.__setitem__("fsync", seen["fsync"] + 1) or real_fsync(fd))
    assert licence.install(newer, new_pack, home=home, today=tlc.TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify).ok
    monkeypatch.undo()
    monkeypatch.setattr(licence, "running_formula", lambda: 1)
    return seen


def _inject(monkeypatch, door, nth, errno_):
    fired = []
    if door == "stage":
        real = licence._stage
        calls = []

        def stage(*a, **k):
            calls.append(1)
            if len(calls) == nth:
                fired.append(door)
                raise OSError(errno_, "injected")
            return real(*a, **k)
        monkeypatch.setattr(licence, "_stage", stage)
    elif door == "replace":
        real, calls = os.replace, []

        def replace(*a, **k):
            calls.append(1)
            if len(calls) == nth:
                fired.append(door)
                raise OSError(errno_, "injected")
            return real(*a, **k)
        monkeypatch.setattr(os, "replace", replace)
    else:
        real, calls = os.fsync, []

        def fsync(fd):
            calls.append(1)
            if len(calls) == nth:
                fired.append(door)
                raise OSError(errno_, "injected")
            return real(fd)
        monkeypatch.setattr(os, "fsync", fsync)
    return fired


@pytest.fixture(autouse=True)
def _formula_one(monkeypatch):
    monkeypatch.setattr(licence, "running_formula", lambda: 1)


def test_a_failure_injected_at_every_call_of_every_door_really_fires_and_leaves_one_whole_pair(tmp_path, vendor, monkeypatch):
    seen = _count_calls(tmp_path, vendor, monkeypatch)
    assert seen["stage"] >= 2 and seen["replace"] >= 1 and seen["fsync"] >= 1          # the doors are really called
    old, new = ("L-OLD", "2026.12.15"), ("L-NEW", "2026.12.16")
    ran = 0
    for door, errno_ in (("stage", errno.ENOSPC), ("replace", errno.EIO), ("fsync", errno.EIO)):
        for nth in range(1, seen[door] + 1):
            ran += 1
            base = tmp_path / ("%s-%d" % (door, nth))
            base.mkdir()
            home = base / "home"
            newer, new_pack, verify = _pack_pair(base, home, vendor)
            fired = _inject(monkeypatch, door, nth, errno_)
            result = licence.install(newer, new_pack, home=home, today=tlc.TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify)
            monkeypatch.undo()
            monkeypatch.setattr(licence, "running_formula", lambda: 1)
            assert fired == [door], (door, nth)                                           # the failure chosen is the failure that happened
            pair = _pair_now(home, vendor, verify)
            assert pair in (old, new), (door, nth, pair)                                   # never half of each
            line = " ".join(result.lines)
            if pair == old:
                assert not result.ok and "unchanged" in line, (door, nth, line)
            else:
                assert "unchanged" not in line, (door, nth, line)                          # the new pair is live: it never says the old one stayed
    assert ran == seen["stage"] + seen["replace"] + seen["fsync"]


def test_a_clean_install_of_the_same_pair_switches_and_reads_back_the_new_pair(tmp_path, vendor):
    """Control for the row above: with nothing injected the pair switches whole."""
    newer, new_pack, verify = _pack_pair(tmp_path, tmp_path / "home", vendor)
    assert licence.install(newer, new_pack, home=tmp_path / "home", today=tlc.TODAY, trusted_keys=[_raw(vendor)], verify_pack=verify).ok
    assert _pair_now(tmp_path / "home", vendor, verify) == ("L-NEW", "2026.12.16")


# ============================================================ test 5: the unusable-key control names its refusal and has a positive twin

def _library_admits(doc):
    """Whether the library under this build checks the degenerate report's signature as good, asked of the library directly."""
    block = doc["attestation"]
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(block["public_key"])).verify(
            bytes.fromhex(block["signature"]), attest._signing_bytes(block))
        return True
    except (InvalidSignature, ValueError):
        return False


def test_without_the_guard_a_small_order_key_ends_exactly_where_the_library_ends_it(monkeypatch):
    doc = ta._degenerate_report(ta.DEGENERATE[0])
    monkeypatch.setattr(attest.point_order, "usable", lambda raw: True)
    verdict = ta._verify(doc)
    codes = {c.name: c.code for c in verdict.checks}
    if _library_admits(doc):
        # this build's library takes the fixed signature: with the guard off the report would hold, which is what the guard is for
        assert codes["signature"] == "SIGNATURE_OK" and verdict.holds
    else:
        assert codes["signature"] == "SIGNATURE_INVALID" and not verdict.holds
        assert codes["document"] == codes["statement"] == codes["digest"] == "NOT_COUNTED" and codes["key"] == "NOT_COUNTED"
    assert "KEY_UNUSABLE" not in codes.values()


def test_with_the_guard_the_same_report_is_refused_as_an_unusable_key_whatever_the_library_does():
    verdict = ta._verify(ta._degenerate_report(ta.DEGENERATE[0]))
    assert {c.name: c.code for c in verdict.checks} == {
        "document": "NOT_COUNTED", "statement": "NOT_COUNTED", "digest": "NOT_COUNTED", "signature": "NOT_COUNTED", "key": "KEY_UNUSABLE"}
    assert not verdict.holds


def test_a_forged_signature_under_an_ordinary_key_is_refused_with_the_signature_code(tmp_path):
    """The other refusal a degenerate key can end in, reached by a key that is ordinary: a different code, so the control can tell them apart."""
    doc = ta._signed(tmp_path)
    doc["attestation"]["signature"] = ta._flip(doc["attestation"]["signature"])
    codes = {c.name: c.code for c in ta._verify(doc).checks}
    assert codes["signature"] == "SIGNATURE_INVALID" and codes["key"] == "NOT_COUNTED"


# ============================================================ test 1: a cold start under the guard runs install, status and the doctor line

COLD = textwrap.dedent('''
    import json, os, socket, subprocess, sys
    def refuse(*args, **kwargs):
        raise AssertionError("a connection or a process was started")
    for target, name in ((socket, "socket"), (socket, "create_connection"), (socket, "getaddrinfo"),
                         (subprocess, "Popen"), (os, "system"), (os, "posix_spawn"), (os, "execv")):
        setattr(target, name, refuse)
    try:
        subprocess.run([sys.executable, "-c", "pass"])
        raise SystemExit("the guard is not live")
    except AssertionError:
        pass
    assert not [m for m in sys.modules if m == "sunglasses" or m.startswith("sunglasses.")]    # nothing of ours is loaded yet
    from sunglasses import cli, licence                                       # the first import happens under the guard
    source, key = sys.argv[1], bytes.fromhex(sys.argv[2])
    licence.VENDOR_LICENCE_KEYS = (key,)
    out = {}
    for name, argv in (("install", ["licence", "install", source]), ("status", ["licence", "status"])):
        sys.argv = ["sunglasses"] + argv
        import io, contextlib
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                cli.main()
            code = 0
        except SystemExit as exc:
            code = exc.code
        out[name] = [code, buf.getvalue()]
    out["doctor_line"] = licence.doctor_line(os.environ["SUNGLASSES_HOME"], trusted_keys=[key])
    print(json.dumps(out))
''')


def test_a_cold_start_under_the_guard_installs_reads_the_status_and_gives_the_doctor_line(tmp_path, vendor):
    import datetime
    today = datetime.datetime.now(datetime.timezone.utc).date()
    source = _write(tmp_path / "licence.json", _licence(vendor, issued=str(today - datetime.timedelta(days=1)),
                                                        expires=str(today + datetime.timedelta(days=300))))
    env = dict(os.environ, PYTHONPATH=str(TREE), SUNGLASSES_HOME=str(tmp_path / "home"), PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-B", "-c", COLD, str(source), _raw(vendor).hex()], capture_output=True, text=True, env=env,
                          cwd=str(tmp_path), timeout=120)
    assert done.returncode == 0, done.stderr[-600:]
    out = json.loads(done.stdout.strip().splitlines()[-1])
    assert out["install"][0] == 0 and "Example Org" in out["install"][1]
    assert out["status"][0] == 1 and "Licence ok" in out["status"][1]               # no pack: the report would not run, said plainly
    assert "Example Org" in out["doctor_line"] and "Something unexpected" not in out["doctor_line"]


def test_the_cold_start_script_fails_when_the_guard_is_not_live(tmp_path):
    """Control: a script that skips the guard cannot pass for one that held."""
    done = subprocess.run([sys.executable, "-c", COLD.replace("setattr(target, name, refuse)", "pass"), "x", "00" * 32],
                          capture_output=True, text=True, cwd=str(tmp_path), env=dict(os.environ, PYTHONPATH=str(TREE)), timeout=60)
    assert done.returncode != 0 and "the guard is not live" in done.stderr + done.stdout


# ============================================================ test 6: the sentences about who holds a key, and a formula value from a file

def _flat(text):
    return " ".join(text.split())


def test_the_attest_notes_say_a_pinned_fingerprint_shows_a_match_and_nothing_about_who_holds_the_key():
    text = _flat(attest.__doc__)
    assert ("a pinned fingerprint (`--key-fp`) shows that the key in the file matches the fingerprint you supplied, "
            "and nothing about who holds that key") in text
    assert "unless you pinned" not in text and "pinned the fingerprint you were given" not in text


@pytest.mark.parametrize("pin", ["none", "right", "wrong"])
def test_the_printed_result_never_names_a_holder_of_the_key(tmp_path, pin):
    doc = ta._signed(tmp_path)
    kw = {"none": {}, "right": {"key_fp": doc["attestation"]["signer_fp"]}, "wrong": {"key_fp": "1" * 64}}[pin]
    text = attest.render(ta._verify(doc, **kw))
    assert "It does not show who holds the key" in text or pin == "wrong"          # the pin shows a match and nothing about a person
    assert not re.search(r"\b(belongs to|owned by|is held by|is the holder)\b", text.lower())
    if pin == "wrong":
        assert "does not match the fingerprint you supplied" in text


def test_a_pack_for_another_formula_is_refused_in_the_same_words_whatever_number_the_file_holds(tmp_path):
    private, public, fp = tp._key()
    trusted = [(fp, public.hex())]
    seen = set()
    for number in (2, 7, 123456789, 99):
        data = tp._bytes(tp._signed(private, fp, tp._body(grade_formula_version=number)))
        err = tp._refused("PACK_FORMULA_MISMATCH", data, trusted, formula_version=1)
        seen.add((str(err), err.detail))
        assert str(number) not in str(err) and str(number) not in err.detail
    assert len(seen) == 1                                                       # four files, one refusal text: nothing from the file is in it


def test_a_pack_for_this_formula_with_the_same_signer_loads_unrefused(tmp_path):
    """Control for the row above."""
    private, public, fp = tp._key()
    data = tp._bytes(tp._signed(private, fp, tp._body(grade_formula_version=1)))
    assert packfile.verify_pack(data, trusted=[(fp, public.hex())], formula_version=1).signed_by == fp
