"""scripts/sync-stats.py changes nothing unless it is told to, and never guesses a site folder.

On Dec 12 2026 a `python3 scripts/sync-stats.py --help` (the script had no argument parser, so it ran in
full) rewrote 15 pages in the shared landing clone: the script's default site folder was
~/Desktop/sunglasses-dev-landing, which is that clone, and the numbers it wrote were those of whichever
worktree ran it. These rows hold the new rule: a bare run and `--help` write nothing anywhere, `--write`
writes this repo's README files only, and site pages are written only with `--write` AND `--website DIR`.
The subprocess rows put a stale decoy site where the old default pointed (under a fake HOME) and compare
bytes before and after; the in-process rows are the controls that show the writes still happen when asked,
so the "nothing written" rows are not green for the wrong reason.
"""
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "sync-stats.py"

OLD = {"patterns": 9876, "keywords": 5432, "categories": 99}
STALE_PAGE = "<p>Sunglasses has 9,876 detection patterns across 99 attack categories and 5,432 keywords.</p>\n"
UNDER_TABLE = "The ruleset lists {}; the other {} carry neither. Carrying a matcher is not proof."


def _load():
    spec = importlib.util.spec_from_file_location("sync_stats_dry_default_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _site(folder):
    (folder / "stats").mkdir(parents=True)
    (folder / "stats" / "current.json").write_text(json.dumps(OLD))
    (folder / "index.html").write_text("<html></html>\n")
    (folder / "compare.html").write_text(STALE_PAGE)
    return folder


def _digest(*roots):
    out = {}
    for root in roots:
        for path in sorted(pathlib.Path(root).rglob("*")):
            if path.is_file() and ".git" not in path.parts and "__pycache__" not in path.parts:
                out[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def _fake_home_with_decoy_at_the_old_default(tmp_path):
    home = tmp_path / "home"
    return home, _site(home / "Desktop" / "sunglasses-dev-landing")


def _run(args, home):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = str(home)
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *args], capture_output=True, text=True,
                          env=env, cwd=str(home), timeout=300)


def _repo_files():
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT / "README.md", ROOT / "attack-db" / "README.md")}


def test_a_bare_run_writes_nothing_even_with_a_stale_site_at_the_old_default_folder(tmp_path):
    home, decoy = _fake_home_with_decoy_at_the_old_default(tmp_path)
    before_site, before_repo = _digest(decoy), _repo_files()
    run = _run([], home)
    assert run.returncode == 0, run.stdout[-800:] + run.stderr[-800:]
    assert "dry run" in run.stdout and "UPDATED" not in run.stdout.replace("WOULD UPDATE", "")
    assert _digest(decoy) == before_site, "a bare run changed the site folder under the old default path"
    assert _repo_files() == before_repo, "a bare run changed a README in this repo"


def test_help_prints_usage_and_writes_nothing(tmp_path):
    home, decoy = _fake_home_with_decoy_at_the_old_default(tmp_path)
    before_site, before_repo = _digest(decoy), _repo_files()
    run = _run(["--help"], home)
    assert run.returncode == 0
    assert "--write" in run.stdout and "--website" in run.stdout
    assert "Source of truth" not in run.stdout, "--help ran the sync instead of printing usage"
    assert _digest(decoy) == before_site and _repo_files() == before_repo


def test_write_alone_writes_the_repo_readmes_and_still_leaves_a_site_alone(tmp_path, monkeypatch, capsys):
    sync = _load()
    stats = {**sync.get_real_stats(), "patterns": 1513, "listed_patterns": 1590, "categories": 118}
    repo = tmp_path / "repo"
    (repo / "attack-db").mkdir(parents=True)
    (repo / "README.md").write_text(UNDER_TABLE.format("1,583", "71") + "\n")
    (repo / "attack-db" / "README.md").write_text("x\n")
    home, decoy = _fake_home_with_decoy_at_the_old_default(tmp_path)
    before_site = _digest(decoy)
    monkeypatch.setattr(sync, "REPO_ROOT", repo)
    monkeypatch.setattr(sync, "get_real_stats", lambda: dict(stats))
    monkeypatch.setenv("HOME", str(home))
    assert sync.main(["--write"]) == 0
    assert (repo / "README.md").read_text() == UNDER_TABLE.format("1,590", "77") + "\n"   # the control: a write happens
    assert _digest(decoy) == before_site
    assert sync.WEBSITE_ROOT is None


def test_site_pages_change_only_with_write_and_an_explicit_website_folder(tmp_path, monkeypatch, capsys):
    sync = _load()
    stats = {**sync.get_real_stats(), "patterns": 1513, "listed_patterns": 1590, "categories": 118, "keywords": 6700}
    repo = tmp_path / "repo"
    (repo / "attack-db").mkdir(parents=True)
    (repo / "README.md").write_text("nothing to sync\n")
    (repo / "attack-db" / "README.md").write_text("nothing to sync\n")
    site = _site(tmp_path / "site")
    monkeypatch.setattr(sync, "REPO_ROOT", repo)
    monkeypatch.setattr(sync, "get_real_stats", lambda: dict(stats))
    before = _digest(site)

    assert sync.main(["--website", str(site)]) == 0            # a folder without --write: reports only
    assert _digest(site) == before
    assert "WOULD UPDATE website/compare.html" in capsys.readouterr().out

    assert sync.main(["--write"]) == 0                          # --write without a folder: no site at all
    assert _digest(site) == before

    assert sync.main(["--write", "--website", str(site)]) == 0  # both: the control, the page moves
    moved = (site / "compare.html").read_text()
    assert moved != STALE_PAGE and "1,513 patterns" in moved
