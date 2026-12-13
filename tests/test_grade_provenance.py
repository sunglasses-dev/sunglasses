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
# The commit is found by this module's own code from plain files; no git program is started. Git is used below only to make
# the folders the rows look at.

# folder_state runs in its own interpreter so a wait that never ends is a timeout here and not a stuck test run
CHILD = "import json,sys\nfrom sunglasses import grade_provenance as gp\nprint(json.dumps(gp.folder_state(sys.argv[1])))\n"


def _state(folder):
    return gp.folder_state(folder)


def _unavailable(got, key):
    assert got == {"state": "unavailable", "commit": None, "commit_dirty": None, "words": gp.WORDS[key]}


@needs_git
def test_a_clean_git_folder_names_its_commit(tmp_path):
    repo = _repo(tmp_path / "r")
    assert _state(repo) == {"state": "git", "commit": _git(repo, "rev-parse", "HEAD"), "commit_dirty": None, "words": gp.WORDS["git"]}


@needs_git
def test_the_files_are_not_compared_with_the_commit(tmp_path):
    repo = _repo(tmp_path / "r")
    before = _state(repo)
    (repo / "CLAUDE.md").write_text("Changed.\n")
    (repo / "new.md").write_text("new\n")
    assert _state(repo) == before and before["commit_dirty"] is None
    assert "were not compared with it" in before["words"]


@needs_git
def test_a_git_folder_higher_up_is_never_named_as_the_graded_folders(tmp_path):
    """A repository above the graded folder (a home folder that is itself a repository, a monorepo) names no commit for it."""
    repo = _repo(tmp_path / "r", {"sub/CLAUDE.md": "x\n", "other/notes.md": "y\n"})
    assert _state(repo)["commit"] == _git(repo, "rev-parse", "HEAD")                 # control: the top of the repository
    for below in (repo / "sub", repo / "other", repo / "sub" / "deeper"):
        below.mkdir(parents=True, exist_ok=True)
        assert _state(below) == {"state": "not_a_git_folder", "commit": None, "commit_dirty": None,
                                 "words": gp.WORDS["not_a_git_folder"]}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_nothing_above_the_graded_folder_is_opened(tmp_path):
    above = tmp_path / "above"
    (above / "g").mkdir(parents=True)
    os.mkfifo(above / ".git")                                    # a wait for ever if anything above were opened
    (above / "HEAD").write_text("x\n")
    (above / "objects").mkdir()
    done = subprocess.run([sys.executable, "-c", CHILD, str(above / "g")], cwd=ROOT, capture_output=True, timeout=20,
                          stdin=subprocess.DEVNULL, env=dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1"))
    assert done.returncode == 0 and json.loads(done.stdout)["state"] == "not_a_git_folder"


@needs_git
def test_a_branch_with_no_commit_yet_says_so(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "CLAUDE.md").write_text("x\n")
    assert _state(repo) == {"state": "git", "commit": None, "commit_dirty": None, "words": gp.WORDS["git_no_commit"]}


@needs_git
def test_a_detached_head_and_a_packed_ref_name_their_commit(tmp_path):
    repo = _repo(tmp_path / "r")
    want = _git(repo, "rev-parse", "HEAD")
    _git(repo, "pack-refs", "--all", "--prune")
    assert not (repo / ".git" / "refs" / "heads" / "main").exists() and (repo / ".git" / "packed-refs").exists()
    assert _state(repo)["commit"] == want
    _git(repo, "checkout", "-q", "--detach")
    assert _state(repo)["commit"] == want


@needs_git
def test_a_loose_ref_wins_over_an_older_packed_one(tmp_path):
    repo = _repo(tmp_path / "r")
    _git(repo, "pack-refs", "--all", "--prune")
    (repo / "CLAUDE.md").write_text("two\n")
    _git(repo, "commit", "-q", "-am", "two")
    assert _state(repo)["commit"] == _git(repo, "rev-parse", "HEAD")


def test_a_folder_with_no_git_folder_around_it_says_so_and_names_no_commit(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("x\n")
    assert _state(tmp_path) == {"state": "not_a_git_folder", "commit": None, "commit_dirty": None, "words": gp.WORDS["not_a_git_folder"]}


def test_a_grade_made_from_a_saved_scan_names_no_folder():
    assert gp.collect(None, formula_version=2, from_scan=True)["graded_folder"] == gp.no_folder()
    assert gp.no_folder()["commit"] is None and gp.no_folder()["commit_dirty"] is None


# ---- what is not a real git folder is not looked up, and says why

@needs_git
def test_a_link_in_place_of_the_git_folder_is_not_followed(tmp_path):
    real = _repo(tmp_path / "real")
    shell = tmp_path / "shell"
    shell.mkdir()
    (shell / ".git").symlink_to(real / ".git")
    _unavailable(_state(shell), "git_file")


@needs_git
def test_a_git_file_names_no_commit_in_this_version(tmp_path):
    repo = _repo(tmp_path / "r")
    _git(repo, "worktree", "add", "-q", "--detach", str(tmp_path / "wt"))
    assert (tmp_path / "wt" / ".git").is_file()
    _unavailable(_state(tmp_path / "wt"), "git_file")


@needs_git
def test_a_git_folder_that_points_at_shared_settings_is_not_looked_up(tmp_path):
    repo = _repo(tmp_path / "r")
    (repo / ".git" / "commondir").write_text("elsewhere\n")
    _unavailable(_state(repo), "git_pointer")


@needs_git
def test_a_folder_that_holds_the_parts_of_a_git_folder_is_not_looked_up(tmp_path):
    repo = _repo(tmp_path / "r")
    for name in ("HEAD", "refs"):
        src = repo / ".git" / name
        if src.is_dir():
            shutil.copytree(src, repo / name)
        else:
            shutil.copy2(src, repo / name)
    _unavailable(_state(repo), "git_parts")


@needs_git
def test_the_parts_of_a_git_folder_beside_an_empty_dot_git_are_not_looked_up(tmp_path):
    repo = _repo(tmp_path / "r")
    recv = tmp_path / "recv"
    recv.mkdir()
    for name in os.listdir(repo / ".git"):
        src = repo / ".git" / name
        (shutil.copytree if src.is_dir() else shutil.copy2)(src, recv / name)
    (recv / ".git").mkdir()
    _unavailable(_state(recv), "git_parts")


@needs_git
def test_a_subfolder_of_a_clone_that_holds_the_parts_as_tracked_files_is_not_looked_up(tmp_path):
    inner = _repo(tmp_path / "inner")
    outer = tmp_path / "outer"
    kit = outer / "kit"
    kit.mkdir(parents=True)
    for name in os.listdir(inner / ".git"):
        src = inner / ".git" / name
        if name == "hooks":
            continue
        (shutil.copytree if src.is_dir() else shutil.copy2)(src, kit / name)
    (outer / "README.md").write_text("outer\n")
    _git(outer, "init", "-q")
    _git(outer, "add", "--", "README.md", "kit")
    _git(outer, "commit", "-q", "-m", "x")
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", str(outer), str(clone))
    _unavailable(_state(clone / "kit"), "git_parts")
    assert _state(clone)["state"] == "git"


@needs_git
def test_a_git_file_whose_path_starts_with_a_space_is_not_followed(tmp_path):
    repo = _repo(tmp_path / "r")
    os.rename(repo / ".git", repo / " realgit")
    (repo / ".git").write_text("gitdir:  realgit\n")
    _unavailable(_state(repo), "git_file")


@needs_git
def test_a_git_file_naming_another_folders_git_folder_does_not_name_that_commit(tmp_path):
    other = _repo(tmp_path / "other", {"private.txt": "x\n"})
    root = tmp_path / "root"
    root.mkdir()
    (root / ".git").write_text("gitdir: %s\n" % (other / ".git"))
    got = _state(root)
    _unavailable(got, "git_file")
    assert got["commit"] != _git(other, "rev-parse", "HEAD")


def _git_with_head(tmp_path, head, **extra):
    repo = tmp_path / "r"
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_bytes(head)
    for name, data in extra.items():
        (repo / ".git" / name.replace("__", "/")).write_bytes(data)
    return repo


GOOD = b"a" * 40
@pytest.mark.parametrize("head", [
    b"", b"\n", b"nonsense\n", b"ref: \n", b"ref: HEAD\n", b"ref: refs/heads/.invalid\n", b"ref: refs/heads/../../x\n",
    b"ref: refs/heads//x\n", b"ref: refs/heads/x.lock\n", b"ref: refs/heads/x \n", b"ref: /refs/heads/x\n", b"ref: refs/heads/x\\y\n",
    b"ref: refs/heads/a b\n", b"ref: refs/heads/\xc3\xa9\n", b"A" * 40 + b"\n", b"a" * 64 + b"\n", b"a" * 39 + b"\n", b"a" * 41 + b"\n",
    b"ref: refs/heads/" + b"x" * 300 + b"\n", b"x" * 5000, b"ref: refs/heads/main\x00\n",
])
def test_a_head_file_that_is_not_a_plain_ref_or_commit_is_not_looked_up(tmp_path, head):
    _unavailable(_state(_git_with_head(tmp_path, head)), "unreadable")


def test_a_head_file_that_names_a_commit_or_a_branch_is_read(tmp_path):
    assert _state(_git_with_head(tmp_path, GOOD + b"\n"))["commit"] == GOOD.decode()
    repo = tmp_path / "b"
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_bytes(b"ref: refs/heads/main\n")
    (repo / ".git" / "refs" / "heads" / "main").write_bytes(b"b" * 40 + b"\n")
    assert _state(repo)["commit"] == "b" * 40


def test_a_ref_file_that_holds_anything_but_a_commit_is_not_looked_up(tmp_path):
    for data in (b"", b"ref: refs/heads/other\n", b"b" * 41 + b"\n", b"B" * 40, b"x" * 5000):
        repo = tmp_path / ("r%d" % len(data))
        (repo / ".git" / "refs" / "heads").mkdir(parents=True)
        (repo / ".git" / "HEAD").write_bytes(b"ref: refs/heads/main\n")
        (repo / ".git" / "refs" / "heads" / "main").write_bytes(data)
        _unavailable(_state(repo), "unreadable")


def test_a_packed_list_is_matched_on_the_whole_name(tmp_path):
    lines = (b"# pack-refs with: peeled\n" + b"c" * 40 + b" refs/heads/main2\n" + b"^" + b"d" * 39 + b"\n"
             + b"e" * 40 + b" refs/heads/xmain\n" + b"b" * 40 + b" refs/heads/main\n")
    repo = _git_with_head(tmp_path, b"ref: refs/heads/main\n")
    (repo / ".git" / "packed-refs").write_bytes(lines)
    assert _state(repo)["commit"] == "b" * 40
    (repo / ".git" / "packed-refs").write_bytes(b"c" * 40 + b" refs/heads/main2\n")
    assert _state(repo) == {"state": "git", "commit": None, "commit_dirty": None, "words": gp.WORDS["git_no_commit"]}


def test_an_oversize_packed_list_is_not_looked_up(tmp_path):
    repo = _git_with_head(tmp_path, b"ref: refs/heads/main\n")
    (repo / ".git" / "packed-refs").write_bytes(b"#" * (gp.MAX_PACKED_BYTES + 1))
    _unavailable(_state(repo), "unreadable")


@pytest.mark.parametrize("where", ["HEAD", "refs/heads/main", "packed-refs"])
def test_a_link_in_place_of_a_file_of_the_git_folder_is_not_followed(tmp_path, where):
    repo = _git_with_head(tmp_path, b"ref: refs/heads/main\n")
    real = tmp_path / "elsewhere"
    real.write_bytes(b"a" * 40 + b"\n")
    target = repo / ".git" / where
    if target.exists():
        target.unlink()
    target.symlink_to(real)
    assert _state(repo)["commit"] is None
    assert _state(repo)["state"] == "unavailable"


def test_a_link_in_place_of_a_folder_on_the_way_to_a_ref_is_not_followed(tmp_path):
    repo = _git_with_head(tmp_path, b"ref: refs/heads/main\n")
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "main").write_bytes(b"a" * 40 + b"\n")
    os.rmdir(repo / ".git" / "refs" / "heads")
    (repo / ".git" / "refs" / "heads").symlink_to(real)
    _unavailable(_state(repo), "unreadable")




@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
@pytest.mark.parametrize("where", [".git", ".git/HEAD", ".git/refs/heads/main", ".git/packed-refs", ".git/commondir", ".git/config"])
def test_a_pipe_in_place_of_a_git_file_does_not_make_the_grade_wait(tmp_path, where):
    repo = _git_with_head(tmp_path, b"ref: refs/heads/main\n")
    target = repo / where
    if target.is_dir() and not target.is_symlink():
        shutil.rmtree(target)
    elif target.exists():
        target.unlink()
    os.mkfifo(target)
    done = subprocess.run([sys.executable, "-c", CHILD, str(repo)], cwd=ROOT, capture_output=True, timeout=20,
                          stdin=subprocess.DEVNULL, env=dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1"))
    assert done.returncode == 0, done.stderr
    got = json.loads(done.stdout)
    if where == ".git/config":
        assert got["state"] == "git"                          # the settings file is not opened at all
    else:
        assert got["state"] == "unavailable" and got["commit"] is None


def test_the_look_up_works_where_the_platform_has_no_descriptor_opens(tmp_path, monkeypatch):
    monkeypatch.setattr(gp, "_FD_SAFE", False)
    repo = tmp_path / "b"
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_bytes(b"ref: refs/heads/main\n")
    (repo / ".git" / "refs" / "heads" / "main").write_bytes(b"b" * 40 + b"\n")
    assert _state(repo)["commit"] == "b" * 40
    (repo / ".git" / "commondir").write_bytes(b"x\n")
    _unavailable(_state(repo), "git_pointer")
    (repo / ".git" / "commondir").unlink()
    (repo / ".git" / "refs" / "heads" / "main").unlink()
    (repo / ".git" / "refs" / "heads" / "main").symlink_to(tmp_path)
    _unavailable(_state(repo), "unreadable")


# ---- no git program is started: the folder names programs, and none of them can run

def _plant(repo, tmp_path):
    marker = tmp_path / "ran"
    script = tmp_path / "prog.sh"
    script.write_text(f"#!/bin/sh\ntouch '{marker}'\ncat\n")
    script.chmod(0o755)
    with open(repo / ".git" / "config", "a") as fh:
        fh.write(f'[filter "x"]\n\tclean = {script}\n[core]\n\tfsmonitor = {script}\n\tpager = {script}\n')
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_text("* filter=x\n")
    (repo / "CLAUDE.md").write_text("Be carefuL.\n")
    return marker


class _Started:
    """Records every program the process starts by any of the usual doors, so a row can say that none was named git."""

    def __init__(self, monkeypatch):
        self.argv = []
        real_popen = subprocess.Popen

        def popen(args, *a, **kw):
            self.argv.append(list(args) if isinstance(args, (list, tuple)) else [str(args)])
            return real_popen(args, *a, **kw)
        monkeypatch.setattr(subprocess, "Popen", popen)
        for name in ("system", "execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp", "popen"):
            if hasattr(os, name):
                def guard(*a, _n=name, **kw):
                    self.argv.append([_n] + [str(x) for x in a[:2]])
                    raise OSError("a program start was refused by the row")
                monkeypatch.setattr(os, name, guard)

    def git(self):
        return [a for a in self.argv if a and os.path.basename(str(a[0])) in ("git", "git.exe")]


@needs_git
def test_the_recorder_sees_a_git_start(tmp_path, monkeypatch):
    """Control for the rows below: a git start made through subprocess is seen, so those rows can fail."""
    seen = _Started(monkeypatch)
    subprocess.run(["git", "--version"], capture_output=True)
    assert len(seen.git()) == 1


@needs_git
def test_the_planted_program_would_have_run_with_git_asked_directly(tmp_path):
    """Control: the planted settings do run the program when git itself is asked, so the rows below can fail."""
    repo = _repo(tmp_path / "r")
    marker = _plant(repo, tmp_path)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run(["git", "status", "--porcelain"], cwd=repo, env=env, capture_output=True)
    assert marker.exists()


@needs_git
@pytest.mark.parametrize("way", ["plain", "commondir", "parts_in_root", "git_file_leading_space", "subfolder_of_clone"])
def test_grading_a_folder_that_names_programs_starts_no_git_and_runs_none(tmp_path, monkeypatch, way):
    repo = _repo(tmp_path / "r")
    marker = _plant(repo, tmp_path)
    target = repo
    if way == "commondir":
        (repo / ".git" / "commondir").write_text("sub\n")
    elif way == "parts_in_root":
        for name in os.listdir(repo / ".git"):
            src = repo / ".git" / name
            (shutil.copytree if src.is_dir() else shutil.copy2)(src, repo / name)
    elif way == "git_file_leading_space":
        os.rename(repo / ".git", repo / " realgit")
        (repo / ".git").write_text("gitdir:  realgit\n")
    elif way == "subfolder_of_clone":
        kit = repo / "kit"
        kit.mkdir()
        for name in os.listdir(repo / ".git"):
            src = repo / ".git" / name
            if name != "hooks":
                (shutil.copytree if src.is_dir() else shutil.copy2)(src, kit / name)
        (kit / "CLAUDE.md").write_text("x\n")
        target = kit
    seen = _Started(monkeypatch)
    code, out = _run(str(target), "--no-machine", "--json", "--date", DATE)
    assert code in (0, 1, 2, 3) and json.loads(out)["graded_folder"]["state"] in gp.FOLDER_STATES
    assert seen.git() == [] and not marker.exists()


def test_the_provenance_module_has_no_way_to_start_a_program():
    for name in ("subprocess", "shutil", "child_env", "_run", "_git_env", "_config_is_plain", "_PLAIN_SECTIONS", "GIT_SECONDS"):
        assert not hasattr(gp, name), name
    source = Path(gp.__file__).read_text()
    for word in ("subprocess", "os.system", "os.exec", "os.spawn", "os.popen", "posix_spawn", "shutil.which"):
        assert word not in source.replace("No git program is started here", ""), word


def test_the_grade_command_takes_no_runner_for_the_state():
    import inspect
    assert "runner" not in inspect.signature(gp.folder_state).parameters
    assert "runner" not in inspect.signature(gp.collect).parameters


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


def test_the_rule_set_digest_moves_when_a_path_rule_is_dropped_and_the_file_is_no_longer_read(monkeypatch):
    place = ".kiro/steering/a.md"
    assert grade.section_of(place) == "instructions_skills"
    before = gp.rule_set_digest()
    monkeypatch.setattr(grade, "_COMPILED_RULES", tuple((name, tuple(p for p in pats if "kiro" not in p.pattern))
                                                       for name, pats in grade._COMPILED_RULES))
    assert grade.section_of(place) is None                  # control: this build no longer reads the file at all
    assert gp.rule_set_digest() != before


def test_the_rule_set_digest_moves_when_a_path_rule_changes_in_pattern_or_flags(monkeypatch):
    import re
    before = gp.rule_set_digest()
    name, pats = grade._COMPILED_RULES[0]
    wider = tuple((n, ((re.compile(pats[0].pattern + "x?", pats[0].flags),) + pats[1:]) if n == name else p)
                  for n, p in grade._COMPILED_RULES)
    monkeypatch.setattr(grade, "_COMPILED_RULES", wider)
    assert gp.rule_set_digest() != before
    flagged = tuple((n, ((re.compile(pats[0].pattern, pats[0].flags ^ re.M),) + pats[1:]) if n == name else p)
                    for n, p in grade._COMPILED_RULES)
    monkeypatch.setattr(grade, "_COMPILED_RULES", flagged)
    assert gp.rule_set_digest() != before


def test_the_rule_set_digest_moves_when_a_place_in_the_locations_table_changes(monkeypatch):
    import dataclasses
    from sunglasses import grade_agent_locations as places
    before = gp.rule_set_digest()
    monkeypatch.setattr(places, "LOCATIONS", places.LOCATIONS[1:])
    assert gp.rule_set_digest() != before
    rows = list(places.LOCATIONS)
    rows[0] = dataclasses.replace(rows[0], path=rows[0].path + "x")
    monkeypatch.setattr(places, "LOCATIONS", tuple(rows))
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
    base = {"graded_folder": {"state": "git", "commit": "a" * 40, "commit_dirty": None, "words": gp.WORDS["git"]},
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
        "commit": folder(commit="c" * 40), "no commit yet": lambda p: p.update(graded_folder={
            "state": "git", "commit": None, "commit_dirty": None, "words": gp.WORDS["git_no_commit"]}),
        "not looked up": lambda p: p.update(graded_folder={"state": "unavailable", "commit": None, "commit_dirty": None,
                                                           "words": gp.WORDS["git_file"]}),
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
        "dirty true": folder(commit_dirty=True), "dirty false": folder(commit_dirty=False),
        "commit on a not-looked-up state": lambda p: p.update(graded_folder={"state": "unavailable", "commit": "a" * 40,
                                                                             "commit_dirty": None, "words": gp.WORDS["git_file"]}),
        "dirty on a non-git state": lambda p: p.update(graded_folder={"state": "no_folder", "commit": None, "commit_dirty": True,
                                                                     "words": gp.WORDS["no_folder"]}),
        "words invented": folder(words="Looks fine."),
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
    assert "How this was made" in text
    assert "Folder   the folder's HEAD file names commit " + "a" * 12 + "; the files were not compared with it" in text
    assert "changes" not in text.split("How this was made")[1].split("Rules")[0]
    assert "Flags    none" in text and "given by hand" not in text
    other = _prov()
    other["date_given_by_hand"] = True
    other["rule_set_flags"] = gp.flags(formula_version=2, exclude=["a*"], fail_below="C", no_machine=True, from_scan=True)
    text = grade.render_text(_g(other))
    assert "given by hand, not read from the clock" in text
    assert "1 pattern(s) given, 0 of them left something out, floor C, machine left out, from a saved scan" in text
    assert "How this was made" not in grade.render_text(_g())


def test_the_text_report_says_why_a_folder_was_not_looked_up():
    for key in ("git_file", "git_pointer", "git_parts", "unreadable"):
        nolook = _prov(graded_folder={"state": "unavailable", "commit": None, "commit_dirty": None, "words": gp.WORDS[key]})
        assert "Folder   " + gp.WORDS[key] in grade.render_text(_g(nolook))


def test_the_text_report_says_plainly_when_no_commit_is_named():
    nogit = _prov(graded_folder={"state": "not_a_git_folder", "commit": None, "commit_dirty": None, "words": gp.WORDS["not_a_git_folder"]})
    assert gp.WORDS["not_a_git_folder"] in grade.render_text(_g(nogit))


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
def test_the_command_names_the_commit_of_a_git_folder_and_says_the_files_were_not_compared(tmp_path):
    repo = _repo(tmp_path / "r")
    doc = json.loads(_run(str(repo), "--no-machine", "--json")[1])
    assert doc["graded_folder"]["commit"] == _git(repo, "rev-parse", "HEAD") and doc["graded_folder"]["commit_dirty"] is None
    text = _run(str(repo), "--no-machine")[1]
    assert "the folder's HEAD file names commit " + doc["graded_folder"]["commit"][:12] + "; the files were not compared with it" in text


def test_the_free_output_holds_no_absolute_path_for_the_new_members(folder):
    code, out = _run(str(folder), "--no-machine", "--json")
    assert str(folder) not in out and str(folder.parent) not in out
