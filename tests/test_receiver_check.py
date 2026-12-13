"""`sunglasses verify REPORT --folder DIR`: the receiver's check, a compare of the signed file list with a folder.

The reports here are made by the real command with a throwaway licence state and key, then the folder is changed one
thing at a time. The check needs no licence: the verify runs below do not look at one.
"""
import contextlib
import hashlib
import io
import json
import os
import pathlib
import sys

import pytest

from sunglasses import attest, cli, grade, licence, receiver_check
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
    return (0 if code is None else code), out.getvalue()


@pytest.fixture
def made(monkeypatch, tmp_path):
    """(folder, report file, fingerprint): a signed report for FILES, made by the real command."""
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, FILES)
    keys.init(tmp_path / "home")
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: helper._unlocked())
    report = tmp_path / "report.json"
    code, _ = _main(monkeypatch, "grade", str(root), "--no-machine", "--date", "2026-12-15", "--report", str(report))
    assert report.exists(), code
    fp = json.loads(report.read_text())["attestation"]["signer_fp"]
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: (_ for _ in ()).throw(AssertionError("verify asked for the licence")))
    return root, report, fp


def _verify(monkeypatch, report, folder=None, fp=None, *extra):
    argv = ["verify", str(report)]
    if folder is not None:
        argv += ["--folder", str(folder)]
    if fp is not None:
        argv += ["--key-fp", fp]
    return _main(monkeypatch, *argv, *extra)


# ---- the folder is the one that was graded ---------------------------------------------------------------

def test_an_unchanged_folder_matches_and_the_exit_is_what_verify_gives(made, monkeypatch):
    root, report, fp = made
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 0 and "The folder matches the report" in out
    code, out = _verify(monkeypatch, report, root)                   # no pinned fingerprint: verify's own 3 stays
    assert code == 3 and "The folder matches the report" in out


def test_verify_without_the_folder_says_nothing_about_one(made, monkeypatch):
    root, report, fp = made
    code, out = _verify(monkeypatch, report, None, fp)
    assert code == 0 and "folder" not in out.lower()


def test_one_changed_file_is_named_and_the_exit_is_one(made, monkeypatch):
    root, report, fp = made
    (root / "AGENTS.md").write_text("Keep changes large.\n")
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "does not match" in out and "  changed   AGENTS.md" in out
    assert "CLAUDE.md" not in out.split("does not match")[1]


def test_one_file_that_is_gone_is_named(made, monkeypatch):
    root, report, fp = made
    (root / ".mcp.json").unlink()
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "  missing   .mcp.json" in out


def test_one_new_agent_file_is_named(made, monkeypatch):
    root, report, fp = made
    _write(root, {"sub/CLAUDE.md": "More orders.\n"})
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "  new       sub/CLAUDE.md" in out and "an agent file the report does not list" in out


def test_a_new_file_that_is_not_an_agent_file_is_not_named(made, monkeypatch):
    root, report, fp = made
    _write(root, {"src/other.py": "x = 1\n", "docs/readme.md": "hi\n", "data.json": "{}\n"})
    (root / "src" / "app.py").write_text("changed but not an agent file\n")
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 0 and "matches" in out and "other.py" not in out and "data.json" not in out


def test_the_file_text_is_never_printed(made, monkeypatch):
    root, report, fp = made
    secret = "ORDER-TEXT-0451-do-not-print"
    (root / "CLAUDE.md").write_text(f"{secret}\n")
    _write(root, {"sub/AGENTS.md": f"{secret}\n"})
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and secret not in out and "changed" in out and "new" in out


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
    assert code == 1 and "not graded now   CLAUDE.md" in out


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


def test_a_report_that_did_not_pass_its_checks_is_not_compared(made, monkeypatch, tmp_path):
    root, report, fp = made
    doc = json.loads(report.read_text())
    doc["letter"] = "A" if doc["letter"] != "A" else "B"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc))
    code, out = _verify(monkeypatch, bad, root, fp)
    assert code == 1 and "The folder was not compared" in out and "did not pass its own checks" in out and "The folder matches" not in out


def test_the_left_out_patterns_of_the_report_are_used(monkeypatch, tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, dict(FILES, **{"legacy/CLAUDE.md": "left out\n"}))
    keys.init(tmp_path / "home")
    monkeypatch.setenv("SUNGLASSES_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(licence, "paid_state", lambda *a, **k: helper._unlocked())
    report = tmp_path / "r.json"
    _main(monkeypatch, "grade", str(root), "--no-machine", "--date", "2026-12-15", "--exclude", "legacy*", "--report", str(report))
    fp = json.loads(report.read_text())["attestation"]["signer_fp"]
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 0 and "matches" in out


def test_a_report_made_with_patterns_that_cannot_be_repeated_is_not_compared(made, monkeypatch):
    root, report, fp = made
    doc = json.loads(report.read_text())
    for patterns, count in ((["a\\b"], 1), (["a"], 2), (["x" * 250], 1)):
        doc["rule_set_flags"]["exclude"], doc["rule_set_flags"]["exclude_count"] = patterns, count
        result = receiver_check.compare(doc, str(root))
        assert result.code == 2 and "cannot repeat" in result.lines[0], patterns


# ---- what the check reads out of a report -----------------------------------------------------------------

def _doc(entries, more=0, digest=None, skipped=(), flags=None):
    listed = [{"file": n, "section": s, "sha256": h} for n, s, h in entries]
    full = grade._clean_files_read(entries)
    out = {"files_read": {"count": len(listed) + more, "files": listed, "files_not_shown": more,
                          "digest": digest or hashlib.sha256(grade._canonical([[e["file"], e["section"], e["sha256"]] for e in full]).encode()).hexdigest()},
           "not_graded": {"count": len(skipped), "files": [{"file": n, "reason": r, "why": "x"} for n, r in skipped], "files_not_shown": 0}}
    if flags is not None:
        out["rule_set_flags"] = flags
    return out


H = lambda n: hashlib.sha256(str(n).encode()).hexdigest()           # noqa: E731


def _reader(entries, not_graded=()):
    return lambda root, exclude=(): (list(entries), list(not_graded))


def test_the_digest_of_a_folder_is_the_digest_the_grade_writes(tmp_path):
    entries = [("b/CLAUDE.md", "instructions_skills", H(1)), (".mcp.json", "mcp_servers", H(2)), ("a\nb/AGENTS.md", "instructions_skills", H(3))]
    scan = {"files_scanned": 1, "files_incomplete": 0, "file_results": []}
    made = grade.grade(scan, None, date="2026-12-15", tool_version="9.9.9", staged={"agent_configs": 0, "instructions_skills": 2, "mcp_servers": 1},
                       checks={k: {} for k in grade.CHECK_KEYS}, files_read=entries)
    assert receiver_check._digest(entries)[1] == made["files_read"]["digest"]


def test_a_matching_list_matches_and_a_changed_hash_is_named():
    entries = [("CLAUDE.md", "instructions_skills", H(1)), (".mcp.json", "mcp_servers", H(2))]
    assert receiver_check.compare(_doc(entries), str(pathlib.Path.cwd()), reader=_reader(entries)).code == 0
    other = [entries[0], (".mcp.json", "mcp_servers", H(9))]
    result = receiver_check.compare(_doc(entries), str(pathlib.Path.cwd()), reader=_reader(other))
    assert result.code == 1 and "  changed   .mcp.json" in result.lines


def test_a_file_that_moved_to_another_section_is_a_change():
    entries = [("x/CLAUDE.md", "instructions_skills", H(1))]
    other = [("x/CLAUDE.md", "agent_configs", H(1))]
    result = receiver_check.compare(_doc(entries), ".", reader=_reader(other))
    assert result.code == 1 and "  changed   x/CLAUDE.md" in result.lines


def test_a_file_the_report_left_out_that_is_graded_now_is_said_so():
    entries = [("CLAUDE.md", "instructions_skills", H(1))]
    doc = _doc(entries, skipped=[("big/AGENTS.md", "too_large")])
    now = entries + [("big/AGENTS.md", "instructions_skills", H(5))]
    result = receiver_check.compare(doc, ".", reader=_reader(now))
    assert result.code == 1 and any(line.startswith("  graded now   big/AGENTS.md") for line in result.lines)


def test_a_long_list_is_compared_by_its_digest_and_only_the_listed_files_are_named():
    names = [(f"d{n:03d}/CLAUDE.md", "instructions_skills", H(n)) for n in range(grade.MAX_FILES_READ_SHOWN + 30)]
    scan = {"files_scanned": 1, "files_incomplete": 0, "file_results": []}
    made = grade.grade(scan, None, date="2026-12-15", tool_version="9.9.9", staged={"agent_configs": 0, "instructions_skills": len(names), "mcp_servers": 0},
                       checks={k: {} for k in grade.CHECK_KEYS}, files_read=names)
    doc = {"files_read": json.loads(json.dumps(made["files_read"])), "not_graded": made["not_graded"]}
    assert doc["files_read"]["files_not_shown"] == 30
    assert receiver_check.compare(doc, ".", reader=_reader(names)).code == 0
    listed_change = [(names[0][0], names[0][1], H("x"))] + names[1:]
    result = receiver_check.compare(doc, ".", reader=_reader(listed_change))
    assert result.code == 1 and f"  changed   {names[0][0]}" in result.lines and any("only those are named" in line for line in result.lines)
    beyond = names[:-1] + [(names[-1][0], names[-1][1], H("y"))]
    result = receiver_check.compare(doc, ".", reader=_reader(beyond))
    assert result.code == 1 and any("only those are named" in line for line in result.lines)
    assert not any(line.startswith("  new") for line in result.lines)


def test_no_more_than_fifty_names_are_printed():
    entries = [(f"d{n:03d}/CLAUDE.md", "instructions_skills", H(n)) for n in range(80)]
    result = receiver_check.compare(_doc(entries), ".", reader=_reader([(n, s, H("z")) for n, s, _ in entries]))
    assert result.code == 1 and sum(line.startswith("  changed") for line in result.lines) == 50 and "  and 30 more" in result.lines


@pytest.mark.parametrize("change", [
    lambda d: d.__setitem__("files_read", None),
    lambda d: d.__setitem__("files_read", []),
    lambda d: d["files_read"].pop("digest"),
    lambda d: d["files_read"].__setitem__("extra", 1),
    lambda d: d["files_read"].__setitem__("count", 5),
    lambda d: d["files_read"].__setitem__("count", True),
    lambda d: d["files_read"].__setitem__("files_not_shown", -1),
    lambda d: d["files_read"].__setitem__("digest", "z" * 64),
    lambda d: d["files_read"]["files"].append(dict(d["files_read"]["files"][0])),
    lambda d: d["files_read"]["files"][0].__setitem__("section", "other"),
    lambda d: d["files_read"]["files"][0].__setitem__("sha256", "abc"),
    lambda d: d["files_read"]["files"][0].__setitem__("extra", 1),
    lambda d: d["files_read"].__setitem__("files", "x"),
    lambda d: d.__setitem__("rule_set_flags", []),
    lambda d: d.__setitem__("rule_set_flags", {"from_scan": True, "exclude": [], "exclude_count": 0}),
    lambda d: d.__setitem__("rule_set_flags", {"exclude": "a", "exclude_count": 1}),
    lambda d: d.__setitem__("rule_set_flags", {"exclude": [], "exclude_count": "0"}),
])
def test_a_report_whose_list_is_not_in_the_shape_this_check_reads_is_not_compared(change):
    entries = [("CLAUDE.md", "instructions_skills", H(1)), (".mcp.json", "mcp_servers", H(2))]
    doc = _doc(entries)
    change(doc)
    result = receiver_check.compare(doc, ".", reader=_reader(entries))
    assert result.code == 2 and result.lines[0].startswith("The folder was not compared:")


def test_a_report_name_with_hidden_characters_is_hidden_when_printed():
    entries = [("a\x1b[2J/CLAUDE.md", "instructions_skills", H(1))]
    result = receiver_check.compare(_doc(entries), ".", reader=_reader([]))
    assert result.code == 1 and any("(a name with hidden characters)" in line for line in result.lines)
    assert not any("\x1b" in line for line in result.lines)


def test_a_reader_that_cannot_read_the_folder_gives_two_and_not_a_match():
    entries = [("CLAUDE.md", "instructions_skills", H(1))]

    def broken(root, exclude=()):
        raise OSError("no")
    result = receiver_check.compare(_doc(entries), ".", reader=broken)
    assert result.code == 2 and "could not be read" in result.lines[0]


def test_something_unexpected_in_the_compare_ends_in_one_plain_line_and_exit_two(made, monkeypatch):
    root, report, fp = made

    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(receiver_check, "compare", boom)
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 2 and "something unexpected stopped the check" in out and "Traceback" not in out


def test_a_not_graded_folder_name_with_hidden_characters_is_printed_in_its_safe_form():
    shown = grade.display_name("a\x1b[2J\u202e/CLAUDE.md")
    entries = [(shown, "instructions_skills", H(1))]
    result = receiver_check.compare(_doc(entries), ".", reader=_reader([], not_graded=[("a\x1b[2J\u202e/CLAUDE.md", "unreadable")]))
    assert result.code == 1 and any(line.startswith("  not graded now   ") for line in result.lines)
    assert not any("\x1b" in line or "\u202e" in line for line in result.lines)


def test_a_line_that_still_held_a_hidden_character_is_written_out_before_it_reaches_the_terminal(made, monkeypatch):
    root, report, fp = made
    monkeypatch.setattr(receiver_check, "compare", lambda doc, folder: receiver_check.Result(1, ["bad \x1b[2J‮ line"]))
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "\x1b" not in out and "‮" not in out and "bad " in out


def test_a_report_that_lists_one_name_twice_is_not_compared():
    entries = [("CLAUDE.md", "instructions_skills", H(1)), ("CLAUDE.md", "instructions_skills", H(2))]
    result = receiver_check.compare(_doc(entries), ".", reader=_reader(entries))
    assert result.code == 2 and "not in the shape" in result.lines[0]


def _folder_lines(monkeypatch, report, root, fp):
    """What `verify --folder` prints for the folder, with the colours marked (main() switches them off when there is no terminal)."""
    for name, mark in (("GREEN", "<G>"), ("YELLOW", "<Y>"), ("RED", "<R>"), ("RESET", "</>")):
        monkeypatch.setattr(cli, name, mark)
    raw = report.read_bytes()
    verdict = attest.verify_report(raw, key_fp=fp)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli._verify_folder(str(root), raw, verdict, verdict.exit_code())
    return code, out.getvalue()


def test_a_match_with_no_pinned_key_is_not_shown_as_good_news_and_says_who_signed_is_not_shown(made, monkeypatch):
    root, report, fp = made
    code, out = _folder_lines(monkeypatch, report, root, None)
    line = next(l for l in out.splitlines() if "The folder matches the report" in l)
    assert code == 3 and "<G>" not in line
    assert "the report's key was not pinned, so who signed it is not shown" in out
    code, out = _folder_lines(monkeypatch, report, root, fp)
    line = next(l for l in out.splitlines() if "The folder matches the report" in l)
    assert code == 0 and "<G>" in line and "was not pinned" not in out


def test_the_match_says_a_file_over_the_read_limit_is_compared_by_the_part_the_grade_read(made, monkeypatch):
    root, report, fp = made
    code, out = _verify(monkeypatch, report, root, fp)
    assert "A file over 2 MiB is compared by the part the grade read, its first 2 MiB; a change after that part is not seen." in out
    (root / "AGENTS.md").write_text("x\n")
    assert "compared by the part the grade read" not in _verify(monkeypatch, report, root, fp)[1]
