"""What a grade says about how it was made: the folder's commit, the rule set, the flags and a hand-given date.

The collector never runs a program a folder names, so the rows that matter most plant one and look for what it would leave.
Every member is tied to the input digest, so a signed report that carries them carries a change to any of them as a change
of digest.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sunglasses import cli, grade, grade_checks, grade_provenance as gp

ROOT = Path(__file__).resolve().parents[1]
DATE = "2026-12-12"
HAVE_GIT = shutil.which("git") is not None
needs_git = pytest.mark.skipif(not HAVE_GIT, reason="git is not installed here")


def _git(cwd, *argv):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    done = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                           "-c", "init.defaultBranch=main", *argv], cwd=cwd, env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def _repo(path, files=None):
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q")
    for name, text in (files or {"CLAUDE.md": "Be careful.\n"}).items():
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    _git(path, "add", "--", *(files or {"CLAUDE.md": ""}))
    _git(path, "commit", "-q", "-m", "one")
    return path


# ---------------------------------------------------------------- the folder

@needs_git
def test_a_clean_git_folder_names_its_commit(tmp_path):
    repo = _repo(tmp_path / "r")
    got = gp.folder_state(repo)
    assert got == {"state": "git", "commit": _git(repo, "rev-parse", "HEAD"), "commit_dirty": False, "words": gp.WORDS["git"]}


@needs_git
def test_a_changed_file_and_a_new_file_each_make_the_folder_dirty(tmp_path):
    repo = _repo(tmp_path / "r")
    (repo / "CLAUDE.md").write_text("Changed.\n")
    assert gp.folder_state(repo)["commit_dirty"] is True
    _git(repo, "checkout", "--", "CLAUDE.md")
    assert gp.folder_state(repo)["commit_dirty"] is False
    (repo / "new.md").write_text("new\n")
    assert gp.folder_state(repo)["commit_dirty"] is True


@needs_git
def test_a_change_beside_the_graded_folder_does_not_make_it_dirty(tmp_path):
    repo = _repo(tmp_path / "r", {"sub/CLAUDE.md": "x\n", "other/notes.md": "y\n"})
    (repo / "other" / "notes.md").write_text("changed\n")
    assert gp.folder_state(repo / "sub")["commit_dirty"] is False
    assert gp.folder_state(repo / "other")["commit_dirty"] is True
    assert gp.folder_state(repo / "sub")["commit"] == _git(repo, "rev-parse", "HEAD")


@needs_git
def test_a_folder_with_no_commit_yet_says_so(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "CLAUDE.md").write_text("x\n")
    got = gp.folder_state(repo)
    assert got == {"state": "git", "commit": None, "commit_dirty": True, "words": gp.WORDS["git_no_commit"]}


def test_a_folder_with_no_git_folder_around_it_says_so_and_names_no_commit(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("x\n")
    got = gp.folder_state(tmp_path)
    assert got == {"state": "not_a_git_folder", "commit": None, "commit_dirty": None, "words": gp.WORDS["not_a_git_folder"]}


def test_a_grade_made_from_a_saved_scan_names_no_folder():
    assert gp.collect(None, formula_version=2, from_scan=True)["graded_folder"] == gp.no_folder()
    assert gp.no_folder()["commit"] is None and gp.no_folder()["commit_dirty"] is None


def test_without_git_installed_the_state_says_so(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(shutil, "which", lambda name: None)
    got = gp.folder_state(tmp_path)
    assert got["state"] == "unavailable" and got["words"] == gp.WORDS["no_git"] and got["commit"] is None


def test_git_that_does_not_answer_is_said_plainly(tmp_path):
    (tmp_path / ".git").mkdir()

    class Done:
        def __init__(self, code, out=b""):
            self.returncode, self.stdout = code, out

    def broken(cmd, cwd, timeout):
        return Done(128)

    def hung(cmd, cwd, timeout):
        raise subprocess.TimeoutExpired(cmd, timeout)

    def odd_commit(cmd, cwd, timeout):
        return Done(0, b"not a commit\n")
    if not HAVE_GIT:
        pytest.skip("git is not installed here")
    for runner in (broken, hung, odd_commit):
        got = gp.folder_state(tmp_path, runner=runner)
        assert got["state"] == "unavailable" and got["words"] == gp.WORDS["git_failed"] and got["commit"] is None


@needs_git
def test_every_git_command_is_started_with_the_hooks_and_monitor_switched_off(tmp_path):
    repo = _repo(tmp_path / "r")
    seen = []

    class Done:
        returncode, stdout = 0, b"a" * 40 + b"\n"

    def record(cmd, cwd, timeout):
        seen.append(list(cmd))
        return Done()
    gp.folder_state(repo, runner=record)
    assert len(seen) == 2 and seen[0][0] == "git"
    for cmd in seen:
        joined = " ".join(cmd)
        assert "core.fsmonitor=false" in joined and "core.hooksPath=" + os.devnull in joined and "diff.external=" in joined


@needs_git
def test_a_link_in_place_of_the_git_folder_is_not_followed(tmp_path):
    real = _repo(tmp_path / "real")
    shell = tmp_path / "shell"
    shell.mkdir()
    (shell / "CLAUDE.md").write_text("x\n")
    (shell / ".git").symlink_to(real / ".git")
    got = gp.folder_state(shell)
    assert got["state"] == "unavailable" and got["commit"] is None


@needs_git
def test_a_git_file_pointing_at_a_worktree_is_read(tmp_path):
    repo = _repo(tmp_path / "r")
    _git(repo, "worktree", "add", "-q", "--detach", str(tmp_path / "wt"))
    got = gp.folder_state(tmp_path / "wt")
    assert got["state"] == "git" and got["commit"] == _git(repo, "rev-parse", "HEAD") and got["commit_dirty"] is False


# A folder's git settings can name a program that `git status` would run. Each of these plants one that leaves a mark if it runs.
def _mark_program(repo, tmp_path):
    marker = tmp_path / "ran"
    script = tmp_path / "prog.sh"
    script.write_text(f"#!/bin/sh\ntouch '{marker}'\ncat\n")
    script.chmod(0o755)
    return marker, script


@needs_git
@pytest.mark.parametrize("kind", ["fsmonitor", "filter", "include", "pager", "external_diff", "hooks_path", "lfs_transfer", "editor"])
def test_a_program_named_in_the_folders_git_settings_is_never_run(tmp_path, kind):
    repo = _repo(tmp_path / "r")
    marker, script = _mark_program(repo, tmp_path)
    body = {
        "fsmonitor": f'[core]\n\tfsmonitor = {script}\n',
        "filter": f'[filter "x"]\n\tclean = {script}\n\tsmudge = {script}\n',
        "include": f'[include]\n\tpath = {tmp_path / "more"}\n',
        "pager": f'[core]\n\tpager = {script}\n',
        "external_diff": f'[diff]\n\texternal = {script}\n',
        "hooks_path": f'[core]\n\thooksPath = {tmp_path}\n',
        "lfs_transfer": f'[lfs "customtransfer.x"]\n\tpath = {script}\n',
        "editor": f'[core]\n\teditor = {script}\n',
    }[kind]
    (tmp_path / "more").write_text(f'[filter "x"]\n\tclean = {script}\n')
    with open(repo / ".git" / "config", "a") as fh:
        fh.write(body)
    if kind == "filter":
        (repo / ".gitattributes").write_text("*.md filter=x\n")
    (repo / "CLAUDE.md").write_text("Be carefuL.\n")       # the same size, written at once: git has to read it through the filter
    got = gp.folder_state(repo)
    assert got["state"] == "unavailable" and got["words"] == gp.WORDS["unsafe_config"]
    assert got["commit"] is None and got["commit_dirty"] is None
    assert not marker.exists()


@needs_git
def test_the_planted_program_would_have_run_without_the_guard(tmp_path):
    """Control for the rows above: the same settings do run the program when git is asked directly, so those rows can fail."""
    repo = _repo(tmp_path / "r")
    marker, script = _mark_program(repo, tmp_path)
    with open(repo / ".git" / "config", "a") as fh:
        fh.write(f'[filter "x"]\n\tclean = {script}\n')
    (repo / ".gitattributes").write_text("*.md filter=x\n")
    (repo / "CLAUDE.md").write_text("Be carefuL.\n")       # the same size, written at once: git has to read it through the filter
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run(["git", "status", "--porcelain"], cwd=repo, env=env, capture_output=True)
    assert marker.exists()


@needs_git
def test_plain_settings_are_read_and_the_state_is_the_real_one(tmp_path):
    repo = _repo(tmp_path / "r")
    with open(repo / ".git" / "config", "a") as fh:
        fh.write('[remote "origin"]\n\turl = https://example.invalid/x.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
                 '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n[user]\n\tname = t\n')
    got = gp.folder_state(repo)
    assert got["state"] == "git" and got["commit"] == _git(repo, "rev-parse", "HEAD")


@pytest.mark.parametrize("text, plain", [
    ("", True),
    ("[core]\n\tfilemode = true\n", True),
    ("[core]\n\tfsmonitor = x\n", False),
    ("[core]\n\tfilemode = true \\\n\t  more\n", False),             # a continued line is refused
    ("[core.sub]\n\tfilemode = true\n", False),
    ("[CORE]\n\tFileMode = true\n", True),
    ("[includeIf \"gitdir:/\"]\n\tpath = x\n", False),
    ("filemode = true\n", False),                                    # a setting before any section
    ("[core]\n\t= true\n", False),
    ("[remote \"o\"]\n\tvcs = x\n", False),
    ("[remote \"o\"]\n\turl = u\n", True),
    ("[alias]\n\tst = !x\n", False),
    ("[gc]\n\tauto = 1\n", False),
    ("# a comment\n; another\n[core]\n\tbare = false\n", True),
])
def test_which_git_settings_are_plain(text, plain):
    assert gp._config_is_plain(text) is plain


@needs_git
def test_an_oversize_or_unreadable_settings_file_is_not_run(tmp_path):
    repo = _repo(tmp_path / "r")
    (repo / ".git" / "config").write_text("[core]\n\tfilemode = true\n" + "# pad\n" * 60000)
    assert gp.folder_state(repo)["words"] == gp.WORDS["unsafe_config"]


@needs_git
def test_a_link_in_place_of_the_settings_file_is_not_run(tmp_path):
    repo = _repo(tmp_path / "r")
    real = tmp_path / "elsewhere"
    real.write_text("[core]\n\tfilemode = true\n")
    (repo / ".git" / "config").unlink()
    (repo / ".git" / "config").symlink_to(real)
    assert gp.folder_state(repo)["words"] == gp.WORDS["unsafe_config"]


@needs_git
def test_the_system_and_user_git_settings_are_left_out(tmp_path, monkeypatch):
    repo = _repo(tmp_path / "r")
    marker, script = _mark_program(repo, tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(f'[core]\n\tfsmonitor = {script}\n[filter "x"]\n\tclean = {script}\n')
    (repo / ".gitattributes").write_text("*.md filter=x\n")
    (repo / "CLAUDE.md").write_text("Be carefuL.\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    got = gp.folder_state(repo)
    assert got["state"] == "git" and got["commit_dirty"] is True
    assert not marker.exists()


# ---------------------------------------------------------------- the rule set and the flags

def test_the_rule_set_digest_is_one_hash_that_does_not_move_between_calls():
    first = gp.rule_set_digest()
    assert len(first) == 64 and all(c in "0123456789abcdef" for c in first)
    assert gp.rule_set_digest() == first


def test_the_rule_set_digest_moves_when_a_rule_changes(monkeypatch):
    from sunglasses import patterns
    before = gp.rule_set_digest()
    changed = [dict(rule) for rule in patterns.PATTERNS]
    changed[0]["severity"] = "low" if changed[0].get("severity") != "low" else "high"
    monkeypatch.setattr(patterns, "PATTERNS", changed)
    assert gp.rule_set_digest() != before


def test_the_rule_set_digest_moves_when_a_rule_is_added_or_dropped(monkeypatch):
    from sunglasses import patterns
    before = gp.rule_set_digest()
    monkeypatch.setattr(patterns, "PATTERNS", list(patterns.PATTERNS)[1:])
    assert gp.rule_set_digest() != before


def test_the_rule_set_digest_moves_when_a_check_is_switched_off(monkeypatch):
    before = gp.rule_set_digest()
    keys = tuple(k for k, _n in grade_checks.ALL_CHECKS)
    monkeypatch.setattr(grade_checks, "ENABLED_CHECKS", frozenset(keys[:-1]) if isinstance(grade_checks.ENABLED_CHECKS, frozenset)
                        else keys[:-1])
    assert gp.rule_set_digest() != before


def test_the_flags_say_what_the_run_was_told():
    got = gp.flags(formula_version=2, exclude=["b*", "a*", "a*"], fail_below="C", no_machine=True, from_scan=False)
    assert got["formula_version"] == 2 and got["exclude"] == ["a*", "b*"] and got["exclude_count"] == 2
    assert got["fail_below"] == "C" and got["no_machine"] is True and got["from_scan"] is False
    assert len(got["exclude_digest"]) == 64


def test_the_flags_show_a_pattern_in_the_display_safe_form_and_cap_the_list():
    got = gp.flags(formula_version=2, exclude=["a\nb", "x‮y"])
    assert got["exclude"] == ["a\\nb", "x\\u202ey"]
    many = [f"p{n:03d}" for n in range(gp.MAX_EXCLUDE + 5)]
    got = gp.flags(formula_version=2, exclude=many)
    assert len(got["exclude"]) == gp.MAX_EXCLUDE and got["exclude_count"] == len(many)
    long_a, long_b = "q" * 400 + "a", "q" * 400 + "b"
    one, two = gp.flags(formula_version=2, exclude=[long_a]), gp.flags(formula_version=2, exclude=[long_b])
    assert one["exclude"] == two["exclude"] and len(one["exclude"][0]) == gp.MAX_EXCLUDE_CHARS
    assert one["exclude_digest"] != two["exclude_digest"]


# ---------------------------------------------------------------- inside the grade

SCAN = {"files_scanned": 1, "files_incomplete": 0, "file_results": []}
STAGED = {"agent_configs": 1, "instructions_skills": 1, "mcp_servers": 0}
PASS = {key: {} for key in grade.CHECK_KEYS}


def _prov(**over):
    base = {"graded_folder": {"state": "git", "commit": "a" * 40, "commit_dirty": False, "words": gp.WORDS["git"]},
            "rule_set_digest": "b" * 64,
            "rule_set_flags": gp.flags(formula_version=grade.FORMULA_VERSION),
            "date_given_by_hand": False}
    base.update(over)
    return base


def _g(provenance="none"):
    kw = {} if provenance == "none" else {"provenance": provenance}
    return grade.grade(SCAN, None, date=DATE, tool_version="0.6.37", staged=STAGED, checks=PASS, **kw)


def test_without_provenance_the_document_is_what_it_was():
    plain = _g()
    for member in ("graded_folder", "rule_set_digest", "rule_set_flags", "date_given_by_hand"):
        assert member not in plain
    assert _g(None) == plain


def test_with_provenance_the_four_members_are_in_the_document_and_nothing_else_moves():
    plain, full = _g(), _g(_prov())
    assert full["graded_folder"] == _prov()["graded_folder"] and full["rule_set_digest"] == "b" * 64
    assert full["date_given_by_hand"] is False and full["rule_set_flags"]["formula_version"] == grade.FORMULA_VERSION
    for key in plain:
        if key != "input_digest":
            assert full[key] == plain[key], key
    assert full["input_digest"] != plain["input_digest"]


def _changes():
    def folder(**kw):
        return lambda p: p["graded_folder"].update(kw)

    def flag(**kw):
        return lambda p: p["rule_set_flags"].update(kw)
    return {
        "commit": folder(commit="c" * 40), "dirty": folder(commit_dirty=True),
        "state": lambda p: p.update(graded_folder={"state": "not_a_git_folder", "commit": None, "commit_dirty": None,
                                                    "words": gp.WORDS["not_a_git_folder"]}),
        "rule_set_digest": lambda p: p.update(rule_set_digest="d" * 64),
        "exclude": flag(exclude=["a*"], exclude_count=1), "exclude_count": flag(exclude_count=3),
        "exclude_digest": flag(exclude_digest="e" * 64), "fail_below": flag(fail_below="B"),
        "no_machine": flag(no_machine=True), "from_scan": flag(from_scan=True),
        "by_hand": lambda p: p.update(date_given_by_hand=True),
    }


@pytest.mark.parametrize("name", sorted(_changes()))
def test_a_change_to_any_member_changes_the_input_digest(name):
    base = _prov()
    other = copy.deepcopy(base)
    _changes()[name](other)
    assert _g(other)["input_digest"] != _g(base)["input_digest"]


def _bad():
    def folder(**kw):
        return lambda p: p["graded_folder"].update(kw)

    def flag(**kw):
        return lambda p: p["rule_set_flags"].update(kw)
    return {
        "extra member": lambda p: p.update(extra=1), "no folder": lambda p: p.pop("graded_folder"),
        "state word": folder(state="maybe"), "commit short": folder(commit="abc"), "commit upper": folder(commit="A" * 40),
        "commit not a string": folder(commit=7), "dirty not a bool": folder(commit_dirty="no"),
        "dirty on a non-git state": lambda p: p.update(graded_folder={"state": "no_folder", "commit": None, "commit_dirty": True,
                                                                     "words": gp.WORDS["no_folder"]}),
        "git without dirty": folder(commit_dirty=None), "words invented": folder(words="Looks fine."),
        "digest short": lambda p: p.update(rule_set_digest="b" * 63), "digest not hex": lambda p: p.update(rule_set_digest="z" * 64),
        "by hand not a bool": lambda p: p.update(date_given_by_hand=1),
        "formula version": flag(formula_version=1), "floor word": flag(fail_below="G"), "no_machine": flag(no_machine="yes"),
        "from_scan": flag(from_scan=None), "exclude not a list": flag(exclude="a*"), "exclude item": flag(exclude=[1]),
        "exclude too many": flag(exclude=["a"] * (gp.MAX_EXCLUDE + 1), exclude_count=gp.MAX_EXCLUDE + 1),
        "count below shown": flag(exclude=["a", "b"], exclude_count=1), "count not int": flag(exclude_count=True),
        "flag member dropped": lambda p: p["rule_set_flags"].pop("no_machine"),
        "flag member extra": flag(other=1), "not a dict": lambda p: p.update(rule_set_flags=[]),
    }


@pytest.mark.parametrize("name", sorted(_bad()))
def test_a_provenance_that_is_not_the_collectors_shape_is_refused(name):
    bad = _prov()
    _bad()[name](bad)
    with pytest.raises(grade.GradeInputError):
        _g(bad)


def test_the_provenance_input_must_be_a_dict():
    for junk in ([], "x", 3, ()):
        with pytest.raises(grade.GradeInputError):
            _g(junk)


def test_the_text_report_says_how_it_was_made():
    text = grade.render_text(_g(_prov()))
    assert "How this was made" in text and "commit " + "a" * 12 in text and "no changes outside it" in text
    assert "Flags    none" in text and "given by hand" not in text
    dirty = _prov()
    dirty["graded_folder"]["commit_dirty"] = True
    dirty["date_given_by_hand"] = True
    dirty["rule_set_flags"] = gp.flags(formula_version=2, exclude=["a*"], fail_below="C", no_machine=True, from_scan=True)
    text = grade.render_text(_g(dirty))
    assert "changes that are not in that commit" in text and "given by hand, not read from the clock" in text
    assert "1 pattern(s) left out, floor C, machine left out, from a saved scan" in text
    assert "How this was made" not in grade.render_text(_g())


def test_the_text_report_says_plainly_when_no_commit_is_named():
    nogit = _prov(graded_folder={"state": "not_a_git_folder", "commit": None, "commit_dirty": None, "words": gp.WORDS["not_a_git_folder"]})
    assert "Not a git folder: no commit is named." in grade.render_text(_g(nogit))


def test_the_published_formula_text_still_matches_the_constants():
    assert str(grade.FORMULA_VERSION) in grade.formula_text()


# ---------------------------------------------------------------- the command

def _run(*argv, cwd=ROOT):
    out, err = io.StringIO(), io.StringIO()
    old_argv, old_cwd, code = sys.argv, os.getcwd(), 0
    sys.argv = ["sunglasses", "grade", *argv]
    os.chdir(cwd)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                result = cli.main()
                code = result if isinstance(result, int) else 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
        os.chdir(old_cwd)
    return code, out.getvalue()


@pytest.fixture
def folder(tmp_path):
    root = tmp_path / "f"
    root.mkdir()
    (root / "CLAUDE.md").write_text("Be careful.\n")
    return root


def test_the_command_carries_the_four_members(folder):
    code, out = _run(str(folder), "--no-machine", "--json")
    doc = json.loads(out)
    assert doc["graded_folder"]["state"] in gp.FOLDER_STATES and doc["date_given_by_hand"] is False
    assert doc["rule_set_digest"] == gp.rule_set_digest()
    assert doc["rule_set_flags"] == gp.flags(formula_version=grade.FORMULA_VERSION, no_machine=True)


def test_a_date_typed_on_the_command_line_is_marked(folder):
    by_hand = json.loads(_run(str(folder), "--no-machine", "--json", "--date", DATE)[1])
    clock = json.loads(_run(str(folder), "--no-machine", "--json")[1])
    assert by_hand["date_given_by_hand"] is True and clock["date_given_by_hand"] is False
    assert by_hand["input_digest"] != clock["input_digest"]
    text = _run(str(folder), "--no-machine", "--date", DATE)[1]
    assert "given by hand, not read from the clock" in text


def test_the_flags_of_the_command_are_in_the_document(folder):
    doc = json.loads(_run(str(folder), "--no-machine", "--json", "--exclude", "vendor*", "--exclude", "tmp*", "--fail-below", "c")[1])
    flags = doc["rule_set_flags"]
    assert flags["exclude"] == ["tmp*", "vendor*"] and flags["exclude_count"] == 2 and flags["fail_below"] == "C"
    assert flags["no_machine"] is True and flags["from_scan"] is False


def test_a_grade_from_a_saved_scan_says_no_folder_was_read(tmp_path):
    scan = tmp_path / "scan.json"
    finding = {"id": "GLS-X-001", "name": "n", "severity": "low", "category": "c", "matched_text": "x"}
    scan.write_text(json.dumps({"files_scanned": 1, "files_incomplete": 0, "file_results": [
        {"file": ".mcp.json", "decision": "allow", "threats": 1, "findings": [finding]}]}))
    doc = json.loads(_run("--from-scan", str(scan), "--json", "--date", DATE)[1])
    assert doc["graded_folder"] == gp.no_folder() and doc["rule_set_flags"]["from_scan"] is True


@needs_git
def test_the_command_names_the_commit_of_a_git_folder(tmp_path):
    repo = _repo(tmp_path / "r")
    doc = json.loads(_run(str(repo), "--no-machine", "--json")[1])
    assert doc["graded_folder"]["commit"] == _git(repo, "rev-parse", "HEAD") and doc["graded_folder"]["commit_dirty"] is False
    (repo / "CLAUDE.md").write_text("Changed.\n")
    again = json.loads(_run(str(repo), "--no-machine", "--json")[1])
    assert again["graded_folder"]["commit_dirty"] is True and again["input_digest"] != doc["input_digest"]


def test_the_free_output_holds_no_absolute_path_for_the_new_members(folder):
    code, out = _run(str(folder), "--no-machine", "--json")
    assert str(folder) not in out and str(folder.parent) not in out
