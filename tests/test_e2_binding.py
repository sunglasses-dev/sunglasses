"""test_e2_binding.py: what the signed report says was graded, one clause at a time.

The report is the grade's own document plus the paid view, signed by the buyer's key. Each row
below changes exactly one member of that signed report (the file list and its hashes, the agent
files that were not graded and why, the digest over every file read, the findings list) and
shows `verify` refuses it, with the check that catches it named. A control row shows the
untouched report passes. The sweep row changes every member in turn, so a member the grade
adds later is bound the day it appears.

Members the grade does not carry yet (the commit and its dirty flag, the rule-set digest and
flags, the hand-given date mark) have a row that is expected to fail until the grade fills them;
when it starts to pass, that row has to be replaced by a tamper row of its own.
"""
import copy
import json

import pytest

from sunglasses import attest, cli, licence
from sunglasses.receipts import keys

from test_grade import _grade, _scan
from test_grade_report import _unlocked

FILES = [("pkg%d/mcp.json" % i, "mcp_servers", "%064x" % (i + 1)) for i in range(4)] + [("CLAUDE.md", "instructions_skills", "%064x" % 99)]
NOT_GRADED = [("big/AGENTS.md", "too_large"), ("link/CLAUDE.md", "link_outside")]


@pytest.fixture
def signed(monkeypatch, tmp_path):
    scan = _scan(*[("pkg%d/mcp.json" % i, [("R-%d" % i, "high")]) for i in range(4)], ("sub/.mcp.json", [("R-x", "critical")]))
    doc = _grade(scan, staged={"agent_configs": 0, "instructions_skills": 1, "mcp_servers": 5}, files_read=FILES, not_graded=NOT_GRADED)
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: _unlocked())
    keys.init(tmp_path / "home")
    paid, lines = cli._paid_report(str(tmp_path / "r.json"), doc)
    assert paid is not None and "attestation" in paid, lines
    return paid, paid["attestation"]["signer_fp"]


def _verdict(report, fp):
    return attest.verify_report(json.dumps(report).encode(), key_fp=fp)


def _refused_by_digest(report, fp):
    verdict = _verdict(report, fp)
    assert verdict.exit_code() != 0 and not verdict.holds
    failed = {c.name: c.code for c in verdict.checks if not c.ok and c.code != "NOT_CHECKED"}
    assert "digest" in failed, failed            # the content no longer matches the digest the signature covers
    return failed


def _tampered(paid, change):
    other = copy.deepcopy(paid)
    change(other)
    assert other != paid
    return other


def test_control_the_untouched_report_passes(signed):
    paid, fp = signed
    verdict = _verdict(paid, fp)
    assert verdict.holds and verdict.exit_code() == 0


# ---- files read, with their hashes -------------------------------------------------------------

def test_a_file_hash_changed(signed):
    paid, fp = signed
    assert paid["files_read"]["files"]
    _refused_by_digest(_tampered(paid, lambda d: d["files_read"]["files"][0].__setitem__("sha256", "f" * 64)), fp)


def test_a_file_dropped_from_the_list(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d["files_read"]["files"].pop()), fp)


def test_a_file_added_to_the_list(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d["files_read"]["files"].append(
        {"file": "extra.md", "section": "instructions_skills", "sha256": "a" * 64})), fp)


def test_a_file_renamed_or_moved_to_another_section(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d["files_read"]["files"][0].__setitem__("file", "other.json")), fp)
    _refused_by_digest(_tampered(paid, lambda d: d["files_read"]["files"][0].__setitem__("section", "agent_configs")), fp)


def test_the_count_of_files_read_changed(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d["files_read"].__setitem__("count", d["files_read"]["count"] + 1)), fp)


# ---- the digest over every file read ------------------------------------------------------------

def test_the_digest_over_all_files_read_changed(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d["files_read"].__setitem__("digest", "0" * 64)), fp)


def test_the_digest_is_the_one_over_every_file_the_grade_read_not_only_the_listed_ones(signed):
    from sunglasses import grade
    paid, _ = signed
    expected = grade.hashlib.sha256(grade._canonical([[n, s, h] for n, s, h in sorted(FILES, key=lambda e: (e[0], e[2], e[1]))]).encode("utf-8")).hexdigest()
    assert paid["files_read"]["digest"] == expected


def test_the_whole_files_read_member_removed_or_emptied(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d.pop("files_read")), fp)
    _refused_by_digest(_tampered(paid, lambda d: d.__setitem__("files_read", None)), fp)


# ---- agent files that were not graded, and why --------------------------------------------------

def test_a_not_graded_file_removed_so_the_report_reads_as_complete(signed):
    paid, fp = signed
    assert paid["not_graded"]["count"] == 2
    _refused_by_digest(_tampered(paid, lambda d: (d["not_graded"]["files"].pop(), d["not_graded"].__setitem__("count", 1))), fp)
    _refused_by_digest(_tampered(paid, lambda d: d["not_graded"].__setitem__("count", 0)), fp)


def test_a_not_graded_reason_or_name_changed(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d["not_graded"]["files"][0].__setitem__("reason", "excluded")), fp)
    _refused_by_digest(_tampered(paid, lambda d: d["not_graded"]["files"][0].__setitem__("why", "fine")), fp)
    _refused_by_digest(_tampered(paid, lambda d: d["not_graded"]["files"][0].__setitem__("file", "ok.md")), fp)


def test_the_scanned_counter_for_not_graded_files_changed(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d["scanned"].__setitem__("not_graded", 0)), fp)


# ---- the findings list ----------------------------------------------------------------------------

def test_a_finding_dropped_added_or_changed(signed):
    paid, fp = signed
    assert len(paid["findings_all"]) == 5
    _refused_by_digest(_tampered(paid, lambda d: d["findings_all"].pop()), fp)
    _refused_by_digest(_tampered(paid, lambda d: d["findings_all"].append(dict(d["findings_all"][0]))), fp)
    _refused_by_digest(_tampered(paid, lambda d: d["findings_all"][0].__setitem__("severity", "low")), fp)
    _refused_by_digest(_tampered(paid, lambda d: d["findings_all"][0].__setitem__("file", "other.json")), fp)


def test_the_count_of_findings_not_shown_changed(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d.__setitem__("findings_not_shown", 7)), fp)


def test_the_letter_the_score_and_the_input_digest_are_bound(signed):
    paid, fp = signed
    _refused_by_digest(_tampered(paid, lambda d: d.__setitem__("letter", "A")), fp)
    _refused_by_digest(_tampered(paid, lambda d: d.__setitem__("score", 100)), fp)
    _refused_by_digest(_tampered(paid, lambda d: d.__setitem__("input_digest", "1" * 64)), fp)


# ---- every member, one at a time ------------------------------------------------------------------

def _paths(value, prefix=()):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _paths(item, prefix + (key,))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _paths(item, prefix + (index,))
    else:
        yield prefix


def _other(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        return value + "x"
    return "x"


def test_sweep_every_member_of_the_signed_report_changed_in_turn_is_refused(signed):
    paid, fp = signed
    body = {k: v for k, v in paid.items() if k != "attestation"}
    paths = list(_paths(body))
    assert len(paths) > 100
    seen_top = {path[0] for path in paths}
    assert {"files_read", "not_graded", "findings_all", "input_digest", "letter"} <= seen_top
    for path in paths:
        def change(doc, path=path):
            target = doc
            for step in path[:-1]:
                target = target[step]
            target[path[-1]] = _other(target[path[-1]])
        _refused_by_digest(_tampered(paid, change), fp)


# ---- what the grade does not carry yet ---------------------------------------------------------------

@pytest.mark.parametrize("member", ["commit", "commit_dirty", "rule_set_digest", "rule_set_flags", "date_given_by_hand"])
@pytest.mark.xfail(strict=True, reason="the grade does not carry this member yet; when it does, add its tamper row and delete this one")
def test_not_in_the_grade_yet(signed, member):
    paid, _ = signed
    assert any(member in str(path) for path in _paths(paid)) or member in paid
