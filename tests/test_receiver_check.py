"""`sunglasses verify REPORT --folder DIR`: the receiver's check, a compare of the signed file lists with a folder.

The reports are made by the real command with a throwaway licence state and key, then the folder is changed one thing at a time.
The check needs no licence, runs none of the grade's content checks, writes nothing and starts no program: the rows below watch
for each of those. Rows that read a report made up by hand call `compare` directly with the document a real grade wrote, changed
in one member.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import time

import pytest

from sunglasses import attest, cli, grade, grade_checks, grade_inputs, licence, receiver_check
from sunglasses.receipts import keys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import test_grade_report as helper                                    # noqa: E402

FILES = {
    "CLAUDE.md": "Run the tests before you commit.\n",
    "AGENTS.md": "Keep changes small.\n",
    ".mcp.json": json.dumps({"mcpServers": {"docs": {"command": "node", "args": ["server.js"]}}}) + "\n",
    ".claude/settings.json": json.dumps({"permissions": {"allow": ["Bash(npm test)"]}}) + "\n",
    "src/app.py": "print('not an agent file')\n",
    "notes.txt": "notes\n",
}


def _write(root, files):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)


def _main(monkeypatch, *argv):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    monkeypatch.setattr(sys, "argv", ["sunglasses", *argv])
    code = None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main()
        except SystemExit as exc:
            code = exc.code
    monkeypatch.setattr(sys, "argv", old_argv)
    return (0 if code is None else code), out.getvalue(), err.getvalue()


def _make(monkeypatch, tmp_path, files, *grade_args):
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, files)
    keys.init(tmp_path / "home")
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: helper._unlocked())
    report = tmp_path / "report.json"
    code, _out, _err = _main(monkeypatch, "grade", str(root), "--no-machine", "--date", "2026-12-15", *grade_args, "--report", str(report))
    assert report.exists(), code
    fp = json.loads(report.read_text())["attestation"]["signer_fp"]
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: (_ for _ in ()).throw(AssertionError("verify asked for the licence")))
    return root, report, fp


@pytest.fixture
def made(monkeypatch, tmp_path):
    """(folder, report file, fingerprint): a signed report for FILES, made by the real command."""
    return _make(monkeypatch, tmp_path, FILES)


def _verify(monkeypatch, report, folder=None, fp=None, *extra):
    argv = ["verify", str(report)]
    if folder is not None:
        argv += ["--folder", str(folder)]
    if fp is not None:
        argv += ["--key-fp", fp]
    code, out, err = _main(monkeypatch, *argv, *extra)
    return code, out + err


def _compare(report, folder, mutate=None):
    doc = json.loads(report.read_text())
    if mutate is not None:
        mutate(doc)
    return receiver_check.compare(doc, str(folder))


# ---- the folder is the one that was graded ---------------------------------------------------------------

def test_an_unchanged_folder_matches_and_the_exit_is_what_verify_gives(made, monkeypatch):
    root, report, fp = made
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 3 or code == 0
    assert "The folder matches the report" in out or "Nothing that was compared differs" in out
    assert "FAIL" not in out
    code, out = _verify(monkeypatch, report, root)                   # no pinned fingerprint: verify's own 3 stays
    assert code == 3


def test_verify_without_the_folder_says_nothing_about_one(made, monkeypatch):
    root, report, fp = made
    code, out = _verify(monkeypatch, report, None, fp)
    assert code == 0 and "does not match" not in out and "  changed" not in out and "  missing" not in out and "  new " not in out
    assert "--folder" not in out and "files were compared" not in out.lower()          # nothing about comparing a folder; the report's own folder sentence may be there


def test_one_changed_file_is_named_and_the_exit_is_one(made, monkeypatch):
    root, report, fp = made
    (root / "AGENTS.md").write_text("Keep changes large.\n")
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "does not match" in out and "differs" in out and "AGENTS.md" in out
    assert "CLAUDE.md" not in out.split("does not match")[1]


def test_one_file_that_is_gone_is_named(made, monkeypatch):
    root, report, fp = made
    (root / ".mcp.json").unlink()
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "missing" in out and ".mcp.json" in out


def test_one_new_agent_file_is_named(made, monkeypatch):
    root, report, fp = made
    _write(root, {"sub/CLAUDE.md": "More orders.\n"})
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "new" in out and "sub/CLAUDE.md" in out


def test_a_new_file_that_is_not_an_agent_file_is_not_named(made, monkeypatch):
    root, report, fp = made
    _write(root, {"src/other.py": "x = 1\n", "docs/readme.md": "hi\n", "data.json": "{}\n"})
    (root / "src" / "app.py").write_text("changed but not an agent file\n")
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 0 and "other.py" not in out and "data.json" not in out and "FAIL" not in out


def test_the_file_text_is_never_printed_on_either_stream(made, monkeypatch):
    root, report, fp = made
    secret = "ORDER-TEXT-0451-do-not-print"
    (root / "CLAUDE.md").write_text(f"{secret}\n")
    _write(root, {"sub/AGENTS.md": f"{secret}\n"})
    code, out, err = _main(monkeypatch, "verify", str(report), "--folder", str(root), "--key-fp", fp)
    assert code == 1 and secret not in out + err and "differs" in out and "new" in out
    assert "Traceback" not in out + err


def test_a_file_name_with_a_control_character_is_printed_in_its_safe_form(made, monkeypatch):
    root, report, fp = made
    _write(root, {"evil\x1b[31m‮/CLAUDE.md": "x\n"})
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "\x1b" not in out and "‮" not in out and "evil\\x1b[31m\\u202e/CLAUDE.md" in out


def test_a_file_that_became_a_link_out_of_the_folder_is_not_followed(made, monkeypatch, tmp_path):
    root, report, fp = made
    outside = tmp_path / "outside.md"
    outside.write_text(FILES["CLAUDE.md"])                          # the same bytes, kept outside the folder
    (root / "CLAUDE.md").unlink()
    (root / "CLAUDE.md").symlink_to(outside)
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "cannot be read here" in out and "CLAUDE.md" in out


def test_a_link_in_place_of_the_folder_is_refused(made, monkeypatch, tmp_path):
    root, report, fp = made
    link = tmp_path / "link"
    link.symlink_to(root)
    code, out = _verify(monkeypatch, report, link, fp)
    assert code == 2 and "not a plain folder" in out and "The folder matches" not in out
    code, out = _verify(monkeypatch, report, tmp_path / "nowhere", fp)
    assert code == 2 and "not a plain folder" in out
    code, out = _verify(monkeypatch, report, report, fp)             # a file is not a folder either
    assert code == 2


def test_a_difference_changes_an_exit_of_three_to_one_and_a_folder_that_cannot_be_compared_to_two(made, monkeypatch, tmp_path):
    root, report, fp = made
    (root / "AGENTS.md").unlink()
    assert _verify(monkeypatch, report, root)[0] == 1                # was 3 without --folder
    assert _verify(monkeypatch, report, tmp_path / "nowhere")[0] == 2


def test_a_report_that_did_not_pass_its_checks_is_not_compared_and_the_folder_is_not_walked(made, monkeypatch, tmp_path):
    root, report, fp = made
    doc = json.loads(report.read_text())
    doc["letter"] = "A" if doc["letter"] != "A" else "B"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc))
    walked = []
    monkeypatch.setattr(receiver_check, "walk", lambda *a, **k: walked.append(a))
    code, out = _verify(monkeypatch, bad, root, fp)
    assert code == 1 and "The folder was not compared" in out and "did not pass its own checks" in out and "The folder matches" not in out
    wrong_pin = _verify(monkeypatch, report, root, "0" * 64)
    assert wrong_pin[0] == 1 and "The folder was not compared" in wrong_pin[1]
    assert walked == []


def test_a_match_with_no_pinned_key_is_not_shown_as_good_news_and_says_who_signed_is_not_shown(made, monkeypatch):
    root, report, fp = made
    code, out = _verify(monkeypatch, report, root)
    assert code == 3 and "its key was not pinned" in out and "Who signed this report is not shown" in out and "The folder matches" not in out
    assert "\x1b[32m" not in out


# ---- a limit is a limit: exit 3, one with --strict ---------------------------------------------------------

def test_an_agent_file_named_and_left_unopened_is_a_limit_and_not_a_pass(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "left out\n"}), "--exclude", "legacy*")
    result = _compare(report, root)
    assert result.code == receiver_check.LIMIT                       # the file is named; its content is in no report
    text = "\n".join(result.lines)
    assert "not read" in text and "legacy/CLAUDE.md" in text and "were not read" in text
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 3
    assert _verify(monkeypatch, report, root, fp, "--strict")[0] == 1


def test_a_limit_exits_three_and_strict_makes_it_one(monkeypatch, tmp_path):
    files = dict(FILES, **{"big/AGENTS.md": "x" * (grade_inputs.MAX_FILE_BYTES + 10)})
    root, report, fp = _make(monkeypatch, tmp_path, files)
    result = _compare(report, root)
    assert result.code == receiver_check.LIMIT
    assert any("not read" in line for line in result.lines)
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 3 and "Nothing that was compared differs" in out
    code, out = _verify(monkeypatch, report, root, fp, "--strict")
    assert code == 1


def test_the_match_says_how_much_of_each_kind_of_file_is_compared(made, monkeypatch):
    root, report, fp = made
    text = "\n".join(_compare(report, root).lines)
    assert f"first {grade_inputs.MAX_FILE_BYTES // (1024 * 1024)} MiB" in text
    assert f"{grade_inputs.SCAN_FILE_BYTES:,} bytes" in text
    assert "graded nothing" in text


def test_an_instruction_file_is_compared_by_the_part_the_grade_read(monkeypatch, tmp_path):
    files = dict(FILES, **{"CLAUDE.md": "a" * (grade_inputs.MAX_FILE_BYTES + 100)})
    root, report, fp = _make(monkeypatch, tmp_path, files)
    result = _compare(report, root)
    assert result.code in (receiver_check.MATCH, receiver_check.LIMIT)
    with open(root / "CLAUDE.md", "r+") as fh:                       # a change past the part the grade read
        fh.seek(grade_inputs.MAX_FILE_BYTES + 50)
        fh.write("b")
    assert _compare(report, root).code == result.code
    with open(root / "CLAUDE.md", "r+") as fh:                       # a change inside it
        fh.seek(10)
        fh.write("b")
    assert _compare(report, root).code == receiver_check.DIFFER


def test_a_text_over_the_check_limit_starts_no_program_and_writes_nothing(made, monkeypatch):
    root, report, fp = made
    (root / "CLAUDE.md").write_text("Run the tests before you commit.\n" + "x" * 70000 + "\n")
    base = receiver_check.compare(json.loads(report.read_text()), str(root))
    assert base.code == receiver_check.DIFFER                         # it changed; the point is how it was read
    started, wrote = [], []
    real_popen = subprocess.Popen
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(a) or real_popen(*a, **k))
    for name in ("_run_checks", "_run_script_check", "_run_config_check"):
        monkeypatch.setattr(grade_inputs, name, lambda *a, _n=name, **k: wrote.append(_n))
    monkeypatch.setattr(grade_inputs, "_write_new", lambda *a, **k: wrote.append("write"))
    receiver_check.compare(json.loads(report.read_text()), str(root))
    assert started == [] and wrote == []


def test_the_walk_without_checks_chooses_and_hashes_what_the_full_staging_does(tmp_path):
    root = tmp_path / "r"
    _write(root, dict(FILES, **{"sub/CLAUDE.md": "x\n", "legacy/AGENTS.md": "y\n", "big/AGENTS.md": "z" * (grade_inputs.MAX_FILE_BYTES + 5),
                                ".cursor/rules/a.mdc": "r\n", "scripts/run.sh": "echo hi\n"}))
    (root / "link.md").symlink_to(root / "CLAUDE.md")
    stage = tmp_path / "stage"
    stage.mkdir()
    full = grade_inputs.stage_files(str(root), str(stage), exclude=("legacy*",))
    seen = grade_inputs.stage_files(str(root), None, exclude=("legacy*",), observe_only=True)
    assert seen.read_files == full.read_files and seen.not_graded == full.not_graded
    assert (seen.skipped, seen.links, seen.unreadable) == (full.skipped, full.links, full.unreadable)
    assert not any(seen.checks_read)


# ---- a folder that could not be listed is not compared -----------------------------------------------------

@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs a folder this user cannot list")
def test_a_folder_inside_that_cannot_be_listed_is_not_compared(made, monkeypatch):
    root, report, fp = made
    hidden = root / "locked"
    hidden.mkdir()
    (hidden / "AGENTS.md").write_text("x\n")
    hidden.chmod(0)
    try:
        code, out = _verify(monkeypatch, report, root, fp)
        assert code == 2 and "could not be listed" in out and "The folder matches" not in out
    finally:
        hidden.chmod(0o755)


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs a folder this user cannot list")
def test_an_unlistable_root_with_an_empty_signed_read_set_is_not_a_match(made):
    root, report, fp = made

    def empty(doc):
        doc["files_read"].update(count=0, files=[], files_not_shown=0, digest=receiver_check.files_digest([]))
        doc["not_graded"].update(count=0, files=[], files_not_shown=0, digest=receiver_check.pairs_digest([]))
    assert _compare(report, root, empty).code == receiver_check.DIFFER      # control: a readable folder is not the empty set
    root.chmod(0)
    try:
        assert _compare(report, root, empty).code == receiver_check.CANNOT
    finally:
        root.chmod(0o755)


def test_a_walker_that_fails_is_two_and_not_a_match(made):
    root, report, fp = made

    def broken(root_, exclude=()):
        raise OSError("gone")
    result = receiver_check.compare(json.loads(report.read_text()), str(root), walker=broken)
    assert result.code == receiver_check.CANNOT


def test_something_unexpected_in_the_compare_ends_in_one_plain_line_and_exit_two(made, monkeypatch):
    root, report, fp = made

    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(receiver_check, "compare", boom)
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 2 and "something unexpected stopped the check" in out and "boom" not in out


# ---- the left-out patterns are exactly the ones that made the report ---------------------------------------

def test_the_left_out_patterns_of_the_report_are_used(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "left out\n"}), "--exclude", "legacy*")
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 3 and "FAIL" not in out and "The folder was not compared" not in out
    (root / "legacy" / "CLAUDE.md").unlink()                          # a change inside the not-graded list
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "not graded" in out


@pytest.mark.parametrize("name, mutate", [
    ("count above the bound", lambda f: f.update(exclude_count=21)),
    ("count and list disagree", lambda f: f.update(exclude_count=2)),
    ("digest changed", lambda f: f.update(exclude_digest="0" * 64)),
    ("pattern changed", lambda f: f.update(exclude=["other*"])),
    ("pattern not in display form", lambda f: f.update(exclude=["a\\q"])),
    ("pattern cut short", lambda f: f.update(exclude=["x" * 250], exclude_count=1)),
    ("pattern twice", lambda f: f.update(exclude=["legacy*", "legacy*"], exclude_count=2)),
])
def test_left_out_patterns_that_contradict_their_digest_are_refused(monkeypatch, tmp_path, name, mutate):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "left out\n"}), "--exclude", "legacy*")
    result = _compare(report, root, lambda d: mutate(d["rule_set_flags"]))
    assert result.code == receiver_check.CANNOT and result.lines[0].startswith("The folder was not compared"), name


def test_a_report_with_no_flags_or_a_saved_scan_is_refused(made):
    root, report, fp = made
    for mutate in (lambda d: d.pop("rule_set_flags"), lambda d: d["rule_set_flags"].update(from_scan=True), lambda d: d.pop("graded_folder"),
                   lambda d: d.update(rule_set_flags=[]), lambda d: d.update(date_given_by_hand=1)):
        result = _compare(report, root, mutate)
        assert result.code == receiver_check.CANNOT


# ---- what the check reads out of a report ------------------------------------------------------------------

@pytest.mark.parametrize("name, mutate", [
    ("list is not a dict", lambda d: d.update(files_read=[])),
    ("extra member", lambda d: d["files_read"].update(extra=1)),
    ("count not a number", lambda d: d["files_read"].update(count="2")),
    ("count a bool", lambda d: d["files_read"].update(count=True)),
    ("negative not shown", lambda d: d["files_read"].update(files_not_shown=-1)),
    ("count disagrees", lambda d: d["files_read"].update(count=d["files_read"]["count"] + 1)),
    ("digest short", lambda d: d["files_read"].update(digest="abc")),
    ("digest of another list", lambda d: d["files_read"].update(digest="0" * 64)),
    ("not-graded not a dict", lambda d: d.update(not_graded=[])),
    ("not-graded extra member", lambda d: d["not_graded"].update(extra=1)),
    ("not-graded count disagrees", lambda d: d["not_graded"].update(count=d["not_graded"]["count"] + 3)),
    ("not-graded digest short", lambda d: d["not_graded"].update(digest="1")),
    ("not-graded files not a list", lambda d: d["not_graded"].update(files={})),
    ("not-graded no digest", lambda d: d["not_graded"].pop("digest")),
])
def test_a_report_whose_lists_are_not_ones_the_grade_writes_is_not_compared(monkeypatch, tmp_path, name, mutate):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "x\n"}), "--exclude", "legacy*")
    assert _compare(report, root).code in (receiver_check.MATCH, receiver_check.LIMIT)     # control: the report as written is compared
    result = _compare(report, root, mutate)
    assert result.code == receiver_check.CANNOT, name
    assert result.lines[0].startswith("The folder was not compared")


def _redigest(doc):
    """Write the digest and count beside a list as the grade would, so the only thing wrong is the one member under test."""
    files = doc["files_read"]["files"]
    try:
        doc["files_read"]["digest"] = receiver_check.files_digest(files)
        doc["files_read"]["count"] = len(files) + doc["files_read"]["files_not_shown"]
    except (TypeError, KeyError):
        pass


@pytest.mark.parametrize("name, mutate", [
    ("name twice", lambda d: d["files_read"]["files"].insert(1, dict(d["files_read"]["files"][0]))),
    ("out of order", lambda d: d["files_read"]["files"].reverse()),
    ("name not a string", lambda d: d["files_read"]["files"][0].update(file=7)),
    ("name empty", lambda d: d["files_read"]["files"][0].update(file="")),
    ("name a way up", lambda d: d["files_read"]["files"][0].update(file="../x")),
    ("name absolute", lambda d: d["files_read"]["files"][0].update(file="/etc/x")),
    ("name not in display form", lambda d: d["files_read"]["files"][0].update(file="a\nb")),
    ("name too long", lambda d: d["files_read"]["files"][0].update(file="a" * 5000)),
    ("section unknown", lambda d: d["files_read"]["files"][0].update(section="other")),
    ("hash short", lambda d: d["files_read"]["files"][0].update(sha256="ab")),
    ("hash upper", lambda d: d["files_read"]["files"][0].update(sha256="A" * 64)),
    ("row has an extra key", lambda d: d["files_read"]["files"][0].update(more=1)),
    ("section not in the order of the list", lambda d: d["files_read"]["files"].reverse()),
])
def test_a_list_with_one_member_the_grade_could_not_have_written_is_refused_even_with_its_digest_made_to_fit(monkeypatch, tmp_path, name, mutate):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    assert len(json.loads(report.read_text())["files_read"]["files"]) > 2

    def both(doc):
        mutate(doc)
        _redigest(doc)
    result = _compare(report, root, both)
    assert result.code == receiver_check.CANNOT, name
    assert result.lines[0].startswith("The folder was not compared")


@pytest.mark.parametrize("name, item", [
    ("reason unknown", {"file": "a/CLAUDE.md", "reason": "because", "why": "x"}),
    ("reason a list", {"file": "a/CLAUDE.md", "reason": ["excluded"], "why": "x"}),
    ("reason a dict", {"file": "a/CLAUDE.md", "reason": {}, "why": "x"}),
    ("why not the grade's words", {"file": "a/CLAUDE.md", "reason": "excluded_file", "why": "something else"}),
    ("name a number", {"file": 5, "reason": "excluded_file", "why": "x"}),
    ("a key left out", {"file": "a/CLAUDE.md", "reason": "excluded_file"}),
])
def test_a_not_graded_entry_the_grade_could_not_have_written_is_refused_and_never_raises(monkeypatch, tmp_path, name, item):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "x\n"}), "--exclude", "legacy*")

    def mutate(doc):
        doc["not_graded"]["files"] = [item]
        doc["not_graded"]["count"] = 1
        try:
            doc["not_graded"]["digest"] = receiver_check.pairs_digest([(item["file"], item["reason"])])
        except (TypeError, KeyError):
            pass
    result = _compare(report, root, mutate)
    assert result.code == receiver_check.CANNOT, name


def test_a_not_graded_digest_that_is_not_the_digest_of_the_list_beside_it_is_refused(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "x\n"}), "--exclude", "legacy*")
    result = _compare(report, root, lambda d: d["not_graded"].update(digest="0" * 64))
    assert result.code == receiver_check.CANNOT and "digest written beside it" in result.lines[0]


def test_more_left_out_patterns_than_the_report_holds_are_named_as_such(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "x\n"}), "--exclude", "legacy*")

    def many(doc):
        flags = doc["rule_set_flags"]
        flags["exclude"] = ["p%d*" % i for i in range(20)]
        flags["exclude_count"] = 25
    result = _compare(report, root, many)
    assert result.code == receiver_check.CANNOT and "more left-out patterns than it holds" in result.lines[0]


def test_not_graded_entries_twice_or_out_of_order_are_refused(monkeypatch, tmp_path):
    files = dict(FILES, **{"legacy/CLAUDE.md": "x\n", "old/AGENTS.md": "y\n"})
    root, report, fp = _make(monkeypatch, tmp_path, files, "--exclude", "legacy*", "--exclude", "old*")
    doc = json.loads(report.read_text())
    assert len(doc["not_graded"]["files"]) >= 2

    def refit(d):
        pairs = [(i["file"], i["reason"]) for i in d["not_graded"]["files"]]
        d["not_graded"]["digest"] = receiver_check.pairs_digest(pairs)
        d["not_graded"]["count"] = len(pairs)

    def twice(d):
        d["not_graded"]["files"].append(dict(d["not_graded"]["files"][0]))
        refit(d)

    def reverse(d):
        d["not_graded"]["files"].reverse()
        refit(d)
    assert _compare(report, root, twice).code == receiver_check.CANNOT
    assert _compare(report, root, reverse).code == receiver_check.CANNOT


# ---- a change that only the signed not-graded list shows --------------------------------------------------------

def test_an_agent_file_that_came_back_from_the_left_out_list_is_a_difference_when_nothing_else_changed(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "x\n"}), "--exclude", "legacy*")
    (root / "legacy" / "CLAUDE.md").unlink()
    result = _compare(report, root)
    assert result.code == receiver_check.DIFFER
    text = "\n".join(result.lines)
    assert "not graded" in text and "legacy/CLAUDE.md" in text


def test_a_not_graded_list_longer_than_the_report_names_is_compared_by_its_digest(monkeypatch, tmp_path):
    many = {f"d{i:02d}/AGENTS.md": "x\n" for i in range(grade.MAX_NOT_GRADED_SHOWN + 5)}
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **many), "--exclude", "d*")
    doc = json.loads(report.read_text())
    assert doc["not_graded"]["files_not_shown"] > 0
    assert _compare(report, root).code in (receiver_check.MATCH, receiver_check.LIMIT)
    (root / "d24" / "AGENTS.md").unlink()                              # past the names the report holds
    result = _compare(report, root)                                    # it may be a file gone or one a check made: not a match, and not called a difference
    assert result.code == receiver_check.LIMIT and "not compared without --regrade" in "\n".join(result.lines)
    repeated = receiver_check.compare(json.loads(report.read_text()), str(root), do_regrade=True)
    assert repeated.code == receiver_check.DIFFER and "re-grade" in "\n".join(repeated.lines)
    _write(root, {"d24/AGENTS.md": "x\n"})
    assert _compare(report, root).code in (receiver_check.MATCH, receiver_check.LIMIT)


def test_a_file_moved_to_another_section_is_a_difference(made):
    root, report, fp = made

    def mutate(doc):
        row = doc["files_read"]["files"][0]
        row["section"] = "mcp_servers" if row["section"] != "mcp_servers" else "agent_configs"
        files = doc["files_read"]["files"]
        files.sort(key=lambda e: (e["file"], e["sha256"], e["section"]))
        doc["files_read"]["digest"] = receiver_check.files_digest(files)
    result = _compare(report, root, mutate)
    assert result.code in (receiver_check.DIFFER, receiver_check.CANNOT)


def test_a_list_longer_than_the_report_names_is_compared_by_its_digest(made):
    root, report, fp = made

    def cut(doc):
        doc["files_read"]["files"] = doc["files_read"]["files"][:2]
        doc["files_read"]["files_not_shown"] = doc["files_read"]["count"] - 2
    result = _compare(report, root, cut)
    assert result.code in (receiver_check.MATCH, receiver_check.LIMIT)
    (root / ".mcp.json").write_text("{}\n")
    assert _compare(report, root, cut).code == receiver_check.DIFFER


# ---- names are compared whole and shortened only to print ---------------------------------------------------------

def test_two_long_names_that_share_a_start_are_told_apart(monkeypatch, tmp_path):
    stem = "a" * 70
    files = dict(FILES, **{f"{stem}/one/CLAUDE.md": "1\n", f"{stem}/two/CLAUDE.md": "2\n"})
    root, report, fp = _make(monkeypatch, tmp_path, files)
    (root / stem / "two" / "CLAUDE.md").unlink()
    result = _compare(report, root)
    text = "\n".join(result.lines)
    assert result.code == receiver_check.DIFFER and "missing" in text
    assert sum(1 for line in result.lines if line.strip().startswith("missing")) == 1
    assert "[" in text and "]" in text                                  # the short mark of the whole name


def test_a_long_name_is_printed_on_one_terminal_line(monkeypatch, tmp_path):
    name = "n" * 300
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{f"{name[:100]}/{name[100:200]}/CLAUDE.md": "x\n"}))
    (root / name[:100] / name[100:200] / "CLAUDE.md").unlink()
    result = _compare(report, root)
    assert all(len(line) <= 90 for line in result.lines if "missing" in line)


def test_no_more_than_fifty_names_are_printed_and_the_rest_are_counted(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    for i in range(80):
        _write(root, {f"n{i:03d}/CLAUDE.md": "x\n"})
    result = _compare(report, root)
    lines = result.lines
    named = [line for line in lines if " n0" in line]
    assert len(named) == receiver_check.MAX_NAMES_SHOWN
    assert any("and 30 more" in line for line in lines)
    assert "80 agent file(s)" in "\n".join(lines)


def test_a_name_with_hidden_characters_from_the_report_is_hidden_when_printed(made):
    root, report, fp = made
    assert receiver_check.shown("a\\u202eb") == "a\\u202eb"
    assert "‮" not in receiver_check.shown("a‮b")
    assert "\x1b" not in receiver_check.shown("a\x1bb")
    assert receiver_check.shown("a  b") == "a\\u0020 b" or "  " not in receiver_check.shown("a  b")
    assert receiver_check.shown(5) == "(not a name)"


# ---- ordering: the report's own checks come first -----------------------------------------------------------------

def test_the_digest_of_a_folder_is_the_digest_the_grade_writes(made):
    root, report, fp = made
    doc = json.loads(report.read_text())
    entries, pairs, staged = receiver_check.walk(str(root))
    assert receiver_check.files_digest(entries) == doc["files_read"]["digest"]
    assert receiver_check.pairs_digest(pairs) == doc["not_graded"]["digest"]


def test_the_help_names_the_folder_option_and_the_claim_is_about_report_verification(made, monkeypatch):
    code, out, err = _main(monkeypatch, "verify", "--help")
    assert "--folder" in out + err and "does not run the grade's content checks" in " ".join((out + err).split())


# ---- the re-grade: a letter typed by hand over a true file list does not pass ----------------------------------------

def _regrade(monkeypatch, report, root, fp, *extra):
    return _verify(monkeypatch, report, root, fp, "--regrade", *extra)


def test_a_regrade_of_the_folder_gives_the_report_s_letter_and_says_it_was_repeated(made, monkeypatch):
    root, report, fp = made
    code, out = _regrade(monkeypatch, report, root, fp)
    assert code == 0 and "re-grade" in out and "same letter, score and every member" in out
    assert "The letter was repeated here" in out and "graded nothing" not in out


def test_a_letter_typed_over_a_true_file_list_fails_the_regrade_and_passes_the_list_alone(made, monkeypatch):
    root, report, fp = made
    doc = json.loads(report.read_text())
    doc["letter"] = "F" if doc["letter"] != "F" else "A"
    assert receiver_check.compare(doc, str(root)).code == receiver_check.MATCH      # the file list alone cannot see it
    result = receiver_check.compare(doc, str(root), do_regrade=True)
    assert result.code == receiver_check.DIFFER
    text = "\n".join(result.lines)
    assert "does not give what the report says" in text and "member differs: letter" in text


def test_a_changed_score_member_or_digest_fails_the_regrade(made):
    root, report, fp = made
    for member in ("score", "input_digest", "sections"):
        def bend(doc, m=member):
            doc[m] = "0" * 64 if m == "input_digest" else (doc[m] + 1 if isinstance(doc[m], int) else [])
        result = _compare(report, root, bend)
        assert result.code == receiver_check.MATCH or result.code == receiver_check.LIMIT
        doc = json.loads(report.read_text())
        bend(doc)
        again = receiver_check.compare(doc, str(root), do_regrade=True)
        assert again.code == receiver_check.DIFFER and f"member differs: {member}" in "\n".join(again.lines), member


def test_a_member_this_tool_does_not_write_fails_the_regrade(made):
    root, report, fp = made
    doc = json.loads(report.read_text())
    doc["extra_claim"] = "all clear"
    result = receiver_check.compare(doc, str(root), do_regrade=True)
    assert result.code == receiver_check.DIFFER and "does not write" in "\n".join(result.lines)


@pytest.mark.parametrize("member, value", [("tool_version", "0.0.1"), ("formula_version", 99), ("rule_set_digest", "a" * 64)])
def test_a_report_of_another_version_or_rule_set_cannot_be_repeated_and_is_not_called_a_match(made, member, value):
    root, report, fp = made
    doc = json.loads(report.read_text())
    if member == "rule_set_digest":
        doc[member] = value
    else:
        doc[member] = value
    ran = []
    result = receiver_check.compare(doc, str(root), do_regrade=True, grader=lambda *a: ran.append(a))
    words = "Nothing was compared: the report was made by another version" if member == "tool_version" else "cannot repeat"       # another version is not compared at all
    assert result.code == receiver_check.LIMIT and words in "\n".join(result.lines)
    assert ran == [] and "same letter" not in "\n".join(result.lines)


def test_a_regrade_is_not_run_when_the_files_already_differ(made):
    root, report, fp = made
    (root / "AGENTS.md").write_text("changed\n")
    ran = []
    result = receiver_check.compare(json.loads(report.read_text()), str(root), do_regrade=True, grader=lambda *a: ran.append(a))
    assert result.code == receiver_check.DIFFER and ran == []


def test_a_regrade_that_cannot_be_made_is_a_limit_and_never_a_match(made):
    root, report, fp = made

    def broken(*a):
        raise grade.GradeInputError("the scan did not finish in time")
    result = receiver_check.compare(json.loads(report.read_text()), str(root), do_regrade=True, grader=broken)
    assert result.code == receiver_check.LIMIT and "cannot repeat" in "\n".join(result.lines)


def test_the_regrade_uses_the_left_out_patterns_and_the_report_s_machine_and_date(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"legacy/CLAUDE.md": "left out\n"}), "--exclude", "legacy*")
    result = receiver_check.compare(json.loads(report.read_text()), str(root), do_regrade=True)
    assert result.code == receiver_check.LIMIT and "same letter, score and every member" in "\n".join(result.lines)


def test_the_regrade_option_needs_the_folder_option(made, monkeypatch):
    root, report, fp = made
    code, out = _verify(monkeypatch, report, None, fp, "--regrade")
    assert code == 2 and "--regrade needs --folder" in out


def test_without_the_regrade_option_no_grade_is_made(made, monkeypatch):
    root, report, fp = made
    ran = []
    monkeypatch.setattr(receiver_check, "_grade_here", lambda *a: ran.append(a))
    _verify(monkeypatch, report, root, fp)
    assert ran == []


def test_a_false_where_the_grade_writes_zero_is_a_difference(made):
    root, report, fp = made
    doc = json.loads(report.read_text())
    assert doc["scanned"]["links_left_out"] == 0
    doc["scanned"]["links_left_out"] = False                            # Python says False == 0; the JSON text is not the same
    result = receiver_check.compare(doc, str(root), do_regrade=True)
    assert result.code == receiver_check.DIFFER and "member differs: scanned" in "\n".join(result.lines)


# ---- a cut list, and a re-grade of a folder somebody else controls ------------------------------------------------

def test_a_report_with_a_cut_not_graded_list_matches_the_same_folder_and_the_count_is_the_one_the_grade_wrote(monkeypatch, tmp_path):
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 2)
    files = dict(FILES, **{f"legacy/p{i}/CLAUDE.md": "left out\n" for i in range(5)})
    root, report, fp = _make(monkeypatch, tmp_path, files, "--exclude", "legacy")
    doc = json.loads(report.read_text())
    assert doc["not_graded"]["count"] == 5 and any(f["reason"] == "names_cut" for f in doc["not_graded"]["files"])
    result = receiver_check.compare(doc, str(root), do_regrade=True)
    assert result.code in (receiver_check.MATCH, receiver_check.LIMIT) and "does not match" not in "\n".join(result.lines), result.lines
    doc["not_graded"]["count"] += 1
    again = receiver_check.compare(doc, str(root))
    assert again.code == receiver_check.CANNOT and "count" in " ".join(again.lines)


def test_a_cut_list_inside_a_folder_the_grade_never_enters_matches_the_same_folder_and_its_count(monkeypatch, tmp_path):
    monkeypatch.setattr(grade_inputs, "MAX_LISTED_IN_LEFT_OUT", 2)
    files = dict(FILES, **{f"node_modules/p{i}/CLAUDE.md": "inside\n" for i in range(5)})
    root, report, fp = _make(monkeypatch, tmp_path, files)
    doc = json.loads(report.read_text())
    assert any(f["reason"] == "names_cut_listed" for f in doc["not_graded"]["files"])
    count = doc["not_graded"]["count"]
    result = receiver_check.compare(doc, str(root), do_regrade=True)
    assert result.code in (receiver_check.MATCH, receiver_check.LIMIT) and "does not match" not in "\n".join(result.lines), result.lines
    doc["not_graded"]["count"] = count + 1
    assert receiver_check.compare(doc, str(root)).code == receiver_check.CANNOT
    doc["not_graded"]["count"] = count - 1
    assert receiver_check.compare(doc, str(root)).code == receiver_check.CANNOT


def test_a_report_made_with_a_floor_repeats_with_the_exit_facts_that_floor_gives(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, FILES, "--fail-below", "A")
    doc = json.loads(report.read_text())
    assert doc["exit"]["floor"] == "A" and doc["exit"]["below_floor"] is not None
    result = receiver_check.compare(doc, str(root), do_regrade=True)
    assert result.code in (receiver_check.MATCH, receiver_check.LIMIT) and "does not match" not in "\n".join(result.lines), result.lines
    doc["exit"] = dict(doc["exit"], floor=None, below_floor=None)               # the floor typed away
    assert receiver_check.compare(doc, str(root), do_regrade=True).code == receiver_check.DIFFER


def test_the_folder_count_beside_the_not_graded_list_is_the_one_the_list_gives(monkeypatch, tmp_path):
    files = dict(FILES, **{"legacy/notes.txt": "no agent file here\n"})          # a folder left out by the flag with no agent file in it
    root, report, fp = _make(monkeypatch, tmp_path, files, "--exclude", "legacy")
    doc = json.loads(report.read_text())
    folders = doc["not_graded"]["folders"]
    assert folders >= 1 and receiver_check.compare(doc, str(root)).code in (receiver_check.MATCH, receiver_check.LIMIT)
    for bent in (folders + 1, folders - 1):
        doc["not_graded"]["folders"] = bent
        again = receiver_check.compare(doc, str(root))
        assert again.code == receiver_check.CANNOT and "not-graded list" in " ".join(again.lines), bent
    del doc["not_graded"]["folders"]
    assert receiver_check.compare(doc, str(root)).code == receiver_check.CANNOT


def test_the_folder_count_beside_a_partly_shown_list_is_held_between_what_is_shown_and_the_count(monkeypatch, tmp_path):
    monkeypatch.setattr(grade, "MAX_NOT_GRADED_SHOWN", 2)
    files = dict(FILES, **{f"gone{i}/notes.txt": "no agent file\n" for i in range(5)})
    root, report, fp = _make(monkeypatch, tmp_path, files, *[x for i in range(5) for x in ("--exclude", f"gone{i}")])
    doc = json.loads(report.read_text())
    assert doc["not_graded"]["files_not_shown"] > 0 and doc["not_graded"]["folders"] == 5
    assert receiver_check.compare(doc, str(root)).code in (receiver_check.MATCH, receiver_check.LIMIT)
    doc["not_graded"]["folders"] = doc["not_graded"]["count"] + 1                 # more folders than names
    assert receiver_check.compare(doc, str(root)).code == receiver_check.CANNOT
    doc["not_graded"]["folders"] = 1                                               # fewer folders than the shown list holds
    assert receiver_check.compare(doc, str(root)).code == receiver_check.CANNOT


def test_a_regrade_takes_the_same_steps_as_the_command_so_a_file_the_scan_skipped_is_in_both(monkeypatch, tmp_path):
    real = grade_inputs.run_scan

    def skipping(stage, *a, **k):
        doc = real(stage, *a, **k)
        doc["skipped"] = [{"file": "CLAUDE.md", "reason": "stopped for this row"}]
        return doc
    monkeypatch.setattr(grade_inputs, "run_scan", skipping)
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    doc = json.loads(report.read_text())
    assert any(f["reason"] == "scanner_skip" for f in doc["not_graded"]["files"])
    result = receiver_check.compare(doc, str(root), do_regrade=True)
    assert result.code in (receiver_check.MATCH, receiver_check.LIMIT) and "does not match" not in "\n".join(result.lines), result.lines
    plain = receiver_check.compare(doc, str(root))                       # without a re-grade the scan's own skips cannot be checked, and that is said
    text = "\n".join(plain.lines)
    assert plain.code == receiver_check.LIMIT and "does not match" not in text and "--regrade repeats it" in text, text
    (root / "node_modules" / "x").mkdir(parents=True)
    (root / "node_modules" / "x" / "CLAUDE.md").write_text("new here\n")
    changed = receiver_check.compare(doc, str(root))                     # a difference in the walk's own part is still a difference
    assert changed.code == receiver_check.DIFFER and "node_modules" in "\n".join(changed.lines)


def _plant(folder, marker):
    folder.mkdir(parents=True, exist_ok=True)
    code = f"open({str(marker)!r}, 'a').write('ran')\n"
    for name in ("json.py", "_json.py", "re.py", "sitecustomize.py", "usercustomize.py"):
        (folder / name).write_text(code)
    (folder / "sunglasses").mkdir(exist_ok=True)
    (folder / "sunglasses" / "__init__.py").write_text(code)


@pytest.mark.parametrize("where", ["graded", "working"])
def test_a_regrade_runs_nothing_planted_in_the_graded_folder_or_the_working_folder_even_with_a_long_file(monkeypatch, tmp_path, where):
    marker = tmp_path / "ran"
    long_file = "Keep changes small.\n" + "x" * (grade_checks.CHILD_FROM_CHARS + 50) + "\n"
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES, **{"AGENTS.md": long_file}))
    work = tmp_path / "work"
    _plant(root if where == "graded" else work, marker)
    if where == "graded":
        pass
    else:
        work.mkdir(exist_ok=True)
    monkeypatch.chdir(root if where == "graded" else work)
    code, out = _regrade(monkeypatch, report, root, fp)
    assert not marker.exists(), out
    assert "re-grade" in out.lower() or "repeat" in out.lower()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_a_regrade_of_a_folder_with_a_named_pipe_in_it_does_not_wait_on_it(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    (root / "docs").mkdir()
    os.mkfifo(root / "docs" / "CLAUDE.md")
    (root / "extra").mkdir()
    os.mkfifo(root / "extra" / ".mcp.json")
    began = time.monotonic()
    code, out = _regrade(monkeypatch, report, root, fp)
    assert time.monotonic() - began < 60
    assert code in (1, 2, 3) and ("differs" in out or "not the same" in out or "cannot" in out.lower() or "new" in out), out
