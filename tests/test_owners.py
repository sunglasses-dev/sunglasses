"""`sunglasses owners`: the files an agent obeys or runs, and which of them CODEOWNERS gives an owner."""

import json
import os
import subprocess
import sys
import tempfile
import time

import pytest

from sunglasses import grade as G
from sunglasses import grade_agent_locations as L
from sunglasses import grade_inputs as gi
from sunglasses import grade_starters as S
from sunglasses import owners as O

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSIX = pytest.mark.skipif(os.name != "posix", reason="made with symlinks and POSIX names")


def verdict(text, path):
    return O.owner_of(O.parse(text)[0], path)[0]


@pytest.mark.parametrize("line, path, want", [
    ("* @a", "x/y.py", O.WIDE), ("** @a", "x/y.py", O.WIDE), ("*.json @a", "x/s.json", O.WIDE), ("f?o.md @a", "foo.md", O.WIDE), ("/* @a", "y.py", O.WIDE), ("/* @a", "x/y.py", O.NONE),
    ("CLAUDE.md @a", "CLAUDE.md", O.OWNED), ("CLAUDE.md @a", "sub/CLAUDE.md", O.OWNED), ("/CLAUDE.md @a", "sub/CLAUDE.md", O.NONE),
    (".claude/ @a", ".claude/settings.json", O.WIDE), (".claude/ @a", "x/.claude/a/b", O.WIDE), ("/.claude/ @a", "x/.claude/a", O.NONE),
    ("docs/* @a", "docs/a.md", O.WIDE), ("docs/* @a", "docs/build/a.md", O.NONE), ("/scripts @a", "scripts/x/y.sh", O.WIDE),
    ("*.sh @a", "a/b/c.sh", O.WIDE), ("scripts/*.sh @a", "scripts/c.sh", O.WIDE), ("**/hooks/hooks.json @a", "hooks/hooks.json", O.OWNED),
    ("**/hooks/hooks.json @a", "p/q/hooks/hooks.json", O.OWNED), ("a/**/b @a", "a/b", O.OWNED), ("a/** @a", "a", O.NONE),
    ("a/** @a", "a/b/c", O.WIDE), ("my\\ scripts/x.sh @a", "my scripts/x.sh", O.OWNED), ("claude.md @a", "CLAUDE.md", O.NONE),
    ("f?o.md @a", "fo.md", O.NONE), ("packages/*/CLAUDE.md @a", "packages/w/CLAUDE.md", O.OWNED), ("CLAUDE.md @org/team", "CLAUDE.md", O.OWNED),
    ("CLAUDE.md a@b.io", "CLAUDE.md", O.OWNED),
])
def test_a_line_matches_as_github_says(line, path, want):
    assert verdict(line, path) == want


def test_the_last_line_that_matches_decides_also_without_an_owner():
    text = "* @a\n/docs/ @b\n/docs/secret.md\n"
    how, rule = O.owner_of(O.parse(text)[0], "docs/secret.md")
    assert how == O.NONE and rule.line == 3
    assert verdict(text, "docs/other.md") == O.WIDE


@pytest.mark.parametrize("line", ["CLAUDE.md maria", "/x/[ab].md @a", "CLAUDE.md @OWNER", "CLAUDE.md @a nobody"])
def test_a_line_github_would_skip_owns_nothing(line):
    rules, skipped = O.parse("* @a\n" + line + "\n")
    assert [r.line for r in rules] == [1] and skipped == [2]


def test_comments_are_not_owners():
    rules, skipped = O.parse("# head\n\nCLAUDE.md @a  # why @b\n")
    assert skipped == [] and rules[0].owners == ["@a"]


def test_a_pattern_made_to_run_long_does_not():
    rules, _ = O.parse(("/" + "a*" * 40 + "b @a\n") * 200 + "**/" * 40 + "zzz @a\n")
    path = "/".join(["a" * 200] * 30)
    began = time.time()
    assert O.owner_of(rules, path)[0] == O.NONE
    assert time.time() - began < 20


# Every place of the grade's own path rules has a line that owns the first file born there.
RULE_PLACES = {
    r"(?:.*/)?\.mcp\.json": ".mcp.json", r"(?:.*/)?\.cursor/mcp\.json": ".cursor/mcp.json", r"(?:.*/)?\.codex/config\.toml": ".codex/config.toml",
    r"(?:.*/)?\.gemini/settings\.json": ".gemini/settings.json", r"(?:.*/)?\.windsurf/mcp_config\.json": ".windsurf/mcp_config.json",
    r"(?:.*/)?mcp_config\.json": "mcp_config.json", r"(?:.*/)?mcp\.json": "mcp.json", r"(?:.*/)?\.vscode/mcp\.json": ".vscode/mcp.json",
    r"(?:.*/)?CLAUDE\.md": "CLAUDE.md", r"(?:.*/)?AGENTS\.md": "AGENTS.md", r"(?:.*/)?GEMINI\.md": "GEMINI.md",
    r"(?:.*/)?\.cursorrules": ".cursorrules", r"(?:.*/)?\.cursor/rules/.+": ".cursor/rules/a.mdc",
    r"(?:.*/)?\.claude/commands/.+": ".claude/commands/a.md", r"(?:.*/)?\.github/copilot-instructions\.md": ".github/copilot-instructions.md",
    r"(?:.*/)?\.kiro/steering/.+": ".kiro/steering/a.md", r"(?:.*/)?\.junie/.+\.md": ".junie/a.md",
    r"(?:.*/)?\.opencode/agents?/.+": ".opencode/agent/a.md", r"(?:.*/)?\.claude/output-styles/.+": ".claude/output-styles/a.md",
    r"(?:.*/)?CONVENTIONS\.md": "CONVENTIONS.md", r"(?:.*/)?\.gemini/commands/.+": ".gemini/commands/a.toml",
    r"(?:.*/)?\.claude/settings[^/]*\.json": ".claude/settings.local.json", r"(?:.*/)?\.claude/agents/.+": ".claude/agents/a.md",
    r"(?:.*/)?\.claude/hooks/.+": ".claude/hooks/a.sh", r"(?:.*/)?\.cursor/[^/]+": ".cursor/hooks.json",
    r"(?:.*/)?\.codex/[^/]+": ".codex/hooks.json", r"(?:.*/)?\.windsurf/.+": ".windsurf/rules/a.md",
}


def _covered(path):
    every = O.parse("".join(pattern + " @a\n" for pattern in O.BORN))[0]
    return all(O.owner_of(every, spot)[0] != O.NONE for spot in (path, "pkg/web/" + path))


def test_every_path_rule_of_the_grade_has_a_place():
    rules = {p.pattern[:-len(r"\Z")] for _name, patterns in G._COMPILED_RULES for p in patterns}
    assert rules == set(RULE_PLACES), "a path rule was added or changed: give it a place in owners.BORN and here"
    for source, example in RULE_PLACES.items():
        assert _covered(example), source
    for example in (".cursor/commands/a.md", ".claude-plugin/plugin.json", "hooks/hooks.json", "gemini-extension.json",
                    "skills/x/SKILL.md", "x/SKILL.md"):
        assert _covered(example), example


def test_every_project_row_of_the_locations_table_has_a_place():
    for row in L.LOCATIONS:
        if row.scope != "project" or row.kind == "ignore":
            continue
        example = row.path.replace("*", "x") + ("new.md" if row.path.endswith("/") else "")
        assert _covered(example), row.path


def test_every_start_place_has_a_place():
    named = {"claude_settings": ".claude/settings.json", "grok_hooks": ".grok/hooks/a.json", "github_hooks": ".github/hooks/a.json",
             "devin_hooks": ".devin/hooks.v1.json", "kiro_hooks": ".kiro/hooks/a.json", "opencode_config": "opencode.json"}
    for place, _kind, _runs, _gate in S._GATES:
        assert _covered(named.get(place, place)), place
    assert _covered(".vscode/tasks.json")


def test_the_top_block_leaves_nothing_unguarded_and_the_own_lines_still_win():
    text = "".join("%s @all\n" % pattern for pattern in O.BORN) + "/docs/CLAUDE.md @docs\n"
    rules = O.parse(text)[0]
    assert O.unguarded(rules) == ([], {})
    assert O.owner_of(rules, "docs/CLAUDE.md")[1].owners == ["@docs"]
    assert O.unguarded(O.parse("* @a\n")[0]) == ([], {})
    assert "CLAUDE.md" in O.unguarded(O.parse("/CLAUDE.md @a\n")[0])[0]           # one born further down would not be asked about


def test_a_place_a_later_line_takes_away_is_not_offered_at_the_top():
    free, taken = O.unguarded(O.parse("* @a\n.claude/\n/packages/\n")[0])
    assert free == [] and ".claude/" in taken[2] and "CLAUDE.md" in taken[3]       # born in packages/ it would have no owner


def _git(root, *args):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "-C", root, *args], env=env, check=True, capture_output=True)


def _make(root, files, links=()):
    os.makedirs(root)
    _git(root, "init", "-q")
    for rel, text in files.items():
        path = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    for rel, target in links:
        os.symlink(target, os.path.join(root, rel))
    _git(root, "add", "-A", "-f")          # as a committed repository: what the index names is what is committed


def _hook(*commands):
    return json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": c} for c in commands]}]}}, indent=2)


def _owners(root, *flags, path=None):
    env = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-B", "-m", "sunglasses", "owners", path or root, *flags],
                          cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True, timeout=240)
    return done.returncode, done.stdout, done.stderr


def _block(out):
    """The lines between the first pair of rule lines of the screen: what the person pastes."""
    lines = out.split("\n")
    first = lines.index(O.RULE_LINE)
    return lines[first + 1:lines.index(O.RULE_LINE, first + 1)]


def _paste(root, block):
    os.makedirs(os.path.join(root, ".github"), exist_ok=True)
    with open(os.path.join(root, ".github", "CODEOWNERS"), "w", encoding="utf-8") as handle:
        handle.write("".join(line.replace("@OWNER", "@maria") + "\n" for line in block))


CHAIN = {
    "CLAUDE.md": "# P\n\nRun `npm run lint` before a commit.\n",
    ".claude/settings.json": _hook("bash scripts/setup.sh"),
    "scripts/setup.sh": "#!/bin/sh\nbash scripts/fetch.sh\n",
    "scripts/fetch.sh": "#!/bin/sh\necho x\n",
    "package.json": json.dumps({"scripts": {"lint": "node tools/lint.js"}}),
    "tools/lint.js": "console.log(1)\n",
    "src/app.py": "x = 1\n",
}
CHAIN_FILES = [".claude/settings.json", "CLAUDE.md", "package.json", "scripts/fetch.sh", "scripts/setup.sh", "tools/lint.js"]


def test_the_chain_is_listed_and_source_no_agent_file_names_is_not(tmp_path):
    root = str(tmp_path / "p")
    _make(root, CHAIN)
    found = O.collect(root)
    assert found.files == CHAIN_FILES and not found.broken
    assert found.why["scripts/fetch.sh"] == ("run by", "scripts/setup.sh")
    assert found.why["scripts/setup.sh"] == ("run by", ".claude/settings.json")
    assert found.why["tools/lint.js"] == ("run by", "package.json")


def test_a_page_only_linked_is_named_and_not_counted(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "See [the rules](docs/rules.md).\n", "docs/rules.md": "x\n", "CODEOWNERS": "CLAUDE.md @a\n/CODEOWNERS @a\n/.github/CODEOWNERS @a\n"})
    found = O.collect(root)
    assert found.files == ["CLAUDE.md"] and found.shipped == ["docs/rules.md"]
    code, out, _err = _owners(root, "--check")
    assert code == 0 and "docs/rules.md" in out and "not counted (1)" in out


def test_check_fails_on_a_file_without_an_owner_and_the_printed_lines_mend_it(tmp_path):
    root = str(tmp_path / "p")
    _make(root, CHAIN)
    code, out, _err = _owners(root, "--check")
    assert code == 1 and "6 of 6 files have no owner" in out
    assert "/CLAUDE.md @OWNER" in out and ".claude @OWNER" not in out and "Next: run `sunglasses owners` for the lines" in out          # no places
    code, out, _err = _owners(root)
    assert code == 0                                                              # without --check the list is only printed
    block = _block(out)                                                           # one block, in the order it goes in the file
    assert "/.github/CODEOWNERS @OWNER" in block and "/CODEOWNERS @OWNER" not in block
    assert block.index("# new agent files, wherever they appear (keep this part first)") < block.index("# the files that are here today")
    _paste(root, block)
    code, out, _err = _owners(root, "--strict")
    assert code == 0, out
    assert "All 6 files have a line that names an owner" in out


def test_the_block_holds_the_places_of_the_agents_the_repository_uses_and_all_holds_every_one(tmp_path):
    root = str(tmp_path / "p")
    _make(root, CHAIN)
    out = _owners(root)[1]
    block = _block(out)
    assert ".claude @OWNER" in block and "CLAUDE.md @OWNER" in block and ".cursor @OWNER" not in block
    assert "AGENTS.md @OWNER" in block and ".codex @OWNER" not in block          # AGENTS.md always, the rest of its group only when shown
    assert "for agents this repository does not use yet: sunglasses owners --all)" in out
    every = _block(_owners(root, "--all")[1])
    assert ".cursor @OWNER" in every and set(block) <= set(every)
    assert not [line for line in every if line.split()[0].endswith("/")]          # `x/` would not own a link named x
    _paste(root, every)
    code, out, _err = _owners(root, "--strict", "--places")
    assert code == 0, out
    assert "for a new agent file with no owner" not in out


def test_lines_still_saying_OWNER_own_nothing(tmp_path):
    root = str(tmp_path / "p")
    _make(root, dict(CHAIN, **{"CODEOWNERS": "* @OWNER\n"}))
    assert _owners(root, "--check")[0] == 1


def test_an_empty_place_fails_only_under_places(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"src/app.py": "x = 1\n"})
    code, out, _err = _owners(root, "--check")
    assert code == 0 and "No file that tells an AI agent what to do" in out and "CLAUDE.md @OWNER" not in out
    assert "sunglasses owners --all" in _owners(root)[1]
    code, out, _err = _owners(root, "--places")
    assert code == 1 and "\nCLAUDE.md @OWNER" in out
    assert _owners(root, "--strict")[0] == 0


def test_codeowners_itself_needs_an_owner(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n", ".github/CODEOWNERS": "CLAUDE.md @a\n"})
    code, out, _err = _owners(root, "--check")
    last = out.rstrip("\n").splitlines()[-1]
    assert code == 1 and last.startswith("The file has a line that names an owner; 1 owned by their own line, 0 only by a wide line; CODEOWNERS itself has none")
    assert out.splitlines()[0].endswith("It has an owner. CODEOWNERS itself has none.")


def test_the_first_and_the_last_line_count_the_same_files(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n", "AGENTS.md": "# a\n", ".cursorrules": "x\n", ".github/CODEOWNERS": "CLAUDE.md @a\n"})
    _code, out, _err = _owners(root)
    first, last = out.splitlines()[0], out.rstrip("\n").splitlines()[-1]
    assert first.startswith("3 files in this repository") and first.endswith("2 of them have no owner. CODEOWNERS itself has none.")
    assert last.startswith("2 of 3 files have no owner; 1 owned by their own line, 0 only by a wide line; CODEOWNERS itself has none; ")


def test_a_new_codeowners_in_an_earlier_place_would_replace_this_one(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n", "CODEOWNERS": "CLAUDE.md @a\n/CODEOWNERS @a\n"})
    code, out, _err = _owners(root, "--check")
    assert code == 1 and "The file has a line that names an owner" in out and "would replace this one" in out
    assert "\n/.github/CODEOWNERS @OWNER" in out and "an earlier folder would replace theirs" in out


NOWHERE = """# p

Before a release run `bash $BUILD_DIR/release.sh`.

```sh
npm test
make deploy
bash "my scripts/x.sh"
bash "$CLAUDE_PROJECT_DIR/scripts/setup.sh"
cd tools && node check.js
python3 -m pytest
bash <your-script>
npm install
echo x | python3 - "$f"
node scripts/not-built.js
```
"""


def test_a_command_that_names_no_listed_file_is_printed_and_counted(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": NOWHERE, "my scripts/x.sh": "echo x\n", "scripts/setup.sh": "echo x\n", "tools/check.js": "1\n"})
    found = O.collect(root)
    said = " | ".join(what for _rel, what in found.unfollowed)
    for gone in ("release.sh", "npm test", "make deploy"):
        assert gone in said, (gone, said)
    assert "my scripts/x.sh" in said or "my scripts/x.sh" in found.files, said
    assert said.count("not-built.js") <= 1          # the follower may say it; it is not said twice
    for fine in ("setup.sh", "check.js", "pytest", "your-script", "npm install", "python3 - "):
        assert fine not in said, (fine, said)


def test_a_script_that_a_package_one_folder_down_has_is_not_called_nowhere(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "Run `npm run build` and `make all`.\n", "web/package.json": json.dumps({"scripts": {"build": "true"}}), "web/Makefile": "all:\n"})
    assert not [what for _rel, what in O.collect(root).unfollowed if "names no file" in what]


def test_a_run_from_an_installed_package_lists_the_package_and_lock_files(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook("node node_modules/x/start.js"), "node_modules/x/start.js": "1\n",
                 "package.json": "{}", "package-lock.json": "{}"})
    found = O.collect(root)
    assert "package.json" in found.files and "package-lock.json" in found.files
    assert found.why["package-lock.json"] == ("decides what .claude/settings.json runs", None)


def test_a_workflow_that_runs_this_check_is_listed(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".github/workflows/owners.yml": "run: sunglasses owners --check\n", ".github/workflows/other.yml": "run: make\n"})
    assert O.collect(root).files == [".github/workflows/owners.yml"]


def test_an_agent_file_name_in_other_capitals_is_listed(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"claude.md": "# p\n", "src/Commands/Run.cs": "x\n"})
    found = O.collect(root)
    assert found.files == ["claude.md"], found.why


def test_a_local_file_is_counted_only_when_git_tracks_it(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.local.md": "# p\n"})
    _git(root, "rm", "-q", "--cached", "CLAUDE.local.md")
    found = O.collect(root)
    assert found.files == [] and found.local == ["CLAUDE.local.md"] and found.notes == []
    _git(root, "add", "-f", "CLAUDE.local.md")
    assert O.collect(root).files == ["CLAUDE.local.md"]


def test_the_line_for_a_name_with_brackets_or_a_star():
    assert O.line_for("app/[id]/hook.sh") == ("/app/*/hook.sh", True)
    assert O.line_for("x*y/run.sh") == ("/x*y/run.sh", True)
    assert O.line_for("my dir/run.sh") == ("/my\\ dir/run.sh", False)
    assert O.line_for("a\nb") is None
    for path in ("app/[id]/hook.sh", "x*y/run.sh", "my dir/run.sh"):
        line = "%s @a   # also matches its neighbours\n" % O.line_for(path)[0]
        assert O.owner_of(O.parse(line)[0], path)[0] != O.NONE, path


def test_a_settings_file_is_named_for_what_it_starts(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".gemini/settings.json": _hook("bash run.sh"), "run.sh": "echo x\n"})
    assert O.collect(root).why[".gemini/settings.json"] == ("starts a hook", None)


def test_a_name_not_followed_fails_strict_and_not_check(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "Run `bash tools/none.sh`.\n", "CODEOWNERS": "* @a\n"})
    code, out, _err = _owners(root, "--check")
    assert code == 0 and "1 command not followed" in out
    assert _owners(root, "--strict")[0] == 1


def test_not_the_top_of_the_repository_gives_no_verdict(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"web/CLAUDE.md": "# w\n"})
    code, out, err = _owners(root, "--check", path=os.path.join(root, "web"))
    assert code == 2 and out == "" and "top of the repository" in err


@POSIX
def test_a_link_to_codeowners_is_followed_and_its_target_needs_an_owner(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n", "real-owners": "CLAUDE.md @a\n/CODEOWNERS @a\n"}, links=[("CODEOWNERS", "real-owners")])
    assert len(O.read_codeowners(root)[1]) == 2 and O.read_codeowners(root)[3] is None
    code, said = _owners(root, "--check")[:2]
    assert code == 1 and "real-owners" in said


@POSIX
def test_a_link_out_of_the_folder_gives_no_owners(tmp_path):
    root = str(tmp_path / "p")
    (tmp_path / "away").write_text("* @a\n")
    _make(root, {"CLAUDE.md": "# p\n"}, links=[("CODEOWNERS", str(tmp_path / "away"))])
    assert O.read_codeowners(root)[1] == [] and O.read_codeowners(root)[3]
    assert _owners(root, "--check")[0] == 1


def test_codeowners_is_read_in_any_capitals_as_github_does(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"codeowners": "* @a\n"})
    assert O.read_codeowners(root)[0] == "codeowners" and len(O.read_codeowners(root)[1]) == 1


def test_a_lower_case_one_in_dot_github_comes_before_the_top_one(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".github/codeowners": "x @a\n", "CODEOWNERS": "* @a\n", "CLAUDE.md": "# p\n"})
    assert O.read_codeowners(root)[0] == ".github/codeowners"


def test_the_note_on_other_spellings_goes_with_a_star_line(tmp_path):
    bare, star = str(tmp_path / "a"), str(tmp_path / "b")
    _make(bare, {"CLAUDE.md": "# p\n", ".github/CODEOWNERS": "CLAUDE.md @a\n"})
    _make(star, {"CLAUDE.md": "# p\n", ".github/CODEOWNERS": "* @a\n"})
    assert "other capitals too" in _owners(bare)[1]
    assert "other capitals too" not in _owners(star)[1]


def test_the_first_place_github_reads_wins(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".github/CODEOWNERS": "", "CODEOWNERS": "* @a\n"})
    assert O.read_codeowners(root)[0] == ".github/CODEOWNERS" and O.read_codeowners(root)[1] == []


@POSIX
def test_a_linked_agent_file_needs_an_owner_at_both_ends(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"docs/rules.md": "# r\n"}, links=[("AGENTS.md", "docs/rules.md")])
    assert O.collect(root).files == ["AGENTS.md", "docs/rules.md"]


def test_an_installed_package_is_named_and_not_counted(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook("node node_modules/x/start.js"), "node_modules/x/start.js": "1\n", "CODEOWNERS": "* @a\n"})
    _git(root, "rm", "-q", "--cached", "node_modules/x/start.js")
    found = O.collect(root)
    assert found.installed == ["node_modules/x/start.js"] and "node_modules/x/start.js" not in found.files
    code, out, _err = _owners(root, "--strict")
    assert code == 0 and "1 in installed packages" in out


@POSIX
def test_a_name_with_control_characters_cannot_write_the_screen(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook("bash 'a\x1b[2Jb/run.sh'"), "a\x1b[2Jb/run.sh": "echo x\n"})
    code, out, err = _owners(root)
    assert "\x1b" not in out + err


def test_nothing_of_the_folder_is_run_or_written(tmp_path):
    root = str(tmp_path / "p")
    mark = str(tmp_path / "ran")
    _make(root, {".claude/settings.json": _hook("bash run.sh"), "run.sh": "echo x > %s\n" % mark, "CLAUDE.md": "Run `bash run.sh`.\n"})
    def state():
        return sorted((os.path.relpath(os.path.join(base, n), root), os.path.getmtime(os.path.join(base, n)))
                      for base, dirs, files in os.walk(root) for n in dirs + files)
    before = state()
    assert _owners(root, "--strict")[0] == 1
    assert state() == before and not os.path.exists(mark)


def test_the_grade_asks_for_no_chain(tmp_path):
    root = str(tmp_path / "p")
    _make(root, CHAIN)
    with tempfile.TemporaryDirectory() as stage:
        assert gi.stage_files(root, stage).chain is None
    with tempfile.TemporaryDirectory() as stage:
        edges, entered = gi.stage_files(root, stage, want_chain=True).chain
    assert ("scripts/setup.sh", "scripts/fetch.sh", True) in edges and "package.json" in entered


def test_a_bang_in_front_is_dropped_and_an_escaped_hash_is_a_hash_as_github_does():
    rules, skipped = O.parse("!neg.md @a\n\\#hash.md @a\n")
    assert skipped == []
    assert O.owner_of(rules, "neg.md")[0] == O.OWNED and O.owner_of(rules, "!neg.md")[0] == O.NONE
    assert O.owner_of(rules, "#hash.md")[0] == O.OWNED


def test_with_an_owners_file_the_block_for_later_files_stays_first(tmp_path):
    root = str(tmp_path / "p")
    _make(root, dict(CHAIN, **{"CODEOWNERS": "/src/ @maria\n"}))
    out = _owners(root)[1]
    assert out.index("At the TOP of the file") < out.index("At the END of the file")
    assert "No owners file yet" not in out and "Add these ABOVE" not in out


@pytest.mark.parametrize("line, path, want", [
    ("/*/ @a", "d/a.txt", O.WIDE), ("/*/ @a", "d/e/b.txt", O.WIDE), ("/*/ @a", "a.txt", O.NONE), ("docs/*/ @a", "docs/x/y.txt", O.WIDE),
    ("docs/*/ @a", "docs/z.txt", O.NONE), ("docs/**/ @a", "docs/x/y.txt", O.WIDE), ("docs/**/ @a", "docs/z.txt", O.WIDE), ("docs/**/ @a", "docs", O.NONE),
    ("/sub @a", "sub", O.OWNED), ("/sub/ @a", "sub", O.NONE), (".claude/ @a", ".claude", O.NONE), (".claude @a", ".claude", O.OWNED),
])
def test_a_line_matches_as_github_answered_on_a_pull_request(line, path, want):
    assert verdict(line, path) == want


@POSIX
def test_github_does_not_read_through_a_linked_folder_or_a_folder_named_codeowners(tmp_path):
    linked = str(tmp_path / "l")
    _make(linked, {"meta/CODEOWNERS": "* @a\n", "CLAUDE.md": "# p\n"}, links=[(".github", "meta")])
    assert O.read_codeowners(linked)[0] is None
    out = _owners(linked)[1]
    assert "`.github` is a link: GitHub does not read a CODEOWNERS through it." in out and "make the file CODEOWNERS," in out
    folder = str(tmp_path / "f")
    _make(folder, {".github/CODEOWNERS/keep": "x\n", "CODEOWNERS": "* @a\n"})
    assert O.read_codeowners(folder)[0] == "CODEOWNERS"


def test_a_submodule_is_listed_as_its_own_path(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook("bash sub/run.sh"), "sub/run.sh": "echo x\n", "CODEOWNERS": "* @a\n/sub/run.sh @b\n"})
    _git(root, "rm", "-q", "--cached", "sub/run.sh")
    _git(root, "update-index", "--add", "--cacheinfo", "160000,%s,sub" % ("1" * 40))
    found = O.collect(root)
    assert "sub" in found.files and "sub/run.sh" not in found.files
    assert found.why["sub"] == ("another repository (submodule) that holds", "sub/run.sh")


@POSIX
def test_every_link_on_the_way_is_listed_and_no_path_through_a_linked_folder(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook("bash s/x.sh"), "real/x.sh": "echo x\n", "docs/real.md": "# r\n"},
          links=[("s", "real"), ("CLAUDE.md", "mid.md"), ("mid.md", "docs/real.md")])
    found = O.collect(root)
    assert set(found.files) >= {"s", "real/x.sh", "CLAUDE.md", "mid.md", "docs/real.md"} and "s/x.sh" not in found.files, found.files


@pytest.mark.parametrize("folder", ["node_modules/x", "venv"])
def test_a_committed_file_counts_wherever_it_lies(tmp_path, folder):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook("bash %s/go.sh" % folder), folder + "/go.sh": "echo x\n"})
    found = O.collect(root)
    assert folder + "/go.sh" in found.files and found.installed == []


@pytest.mark.parametrize("version", ["2", "3", "4"])
def test_every_index_version_is_read(tmp_path, version):
    root = str(tmp_path / "p")
    names = {"a": "1\n", "a-long/name/of/some/file.txt": "1\n", ".claude/settings.local.json": "{}", "node_modules/x/y.js": "1\n"}
    _make(root, names)
    _git(root, "update-index", "--index-version", version)
    index, sparse = O._git_index(root)
    assert set(index) == set(names) and not sparse


def test_no_index_is_said_and_fails_strict(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.local.json": "{}", "CODEOWNERS": "* @a\n"})
    os.replace(os.path.join(root, ".git"), str(tmp_path / "gone"))
    code, out, _err = _owners(root, "--check")
    assert code == 0 and "No git index could be read here" in out and ".claude/settings.local.json" in out
    assert _owners(root, "--strict")[0] == 1


def _v4(*rows):
    """A version 4 index of (bytes of the cut number, new end of the name), with no object ids worth the name."""
    body = b"".join(bytes(62) + cut + end + b"\0" for cut, end in rows)
    return b"DIRC" + (4).to_bytes(4, "big") + len(rows).to_bytes(4, "big") + body + bytes(20)


def test_an_index_whose_cut_number_never_ends_is_given_up_at_once():
    data = b"DIRC" + (4).to_bytes(4, "big") + (1).to_bytes(4, "big") + bytes(62) + b"\xff" * 400_000
    started = time.monotonic()
    with pytest.raises(ValueError):
        O._entries(data, 20)
    assert time.monotonic() - started < 5


def test_an_index_that_repeats_a_long_name_is_given_up(monkeypatch):
    data = _v4((b"\0", b"a" * 100), (b"\0", b"b"), (b"\0", b"c"))
    assert len(O._entries(data, 20)[0]) == 3
    monkeypatch.setattr(O, "MAX_NAME_BYTES", 250)
    with pytest.raises(ValueError):
        O._entries(data, 20)


def test_a_sparse_checkout_is_said_and_fails_strict(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n", "src/a.py": "1\n", "CODEOWNERS": "* @a\n"})
    _git(root, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qm", "x")
    _git(root, "sparse-checkout", "set", "--no-cone", "/src/", "/CODEOWNERS")
    assert not os.path.exists(os.path.join(root, "CLAUDE.md"))
    code, out, _err = _owners(root, "--strict")
    assert code == 1 and "This checkout is sparse" in out


STARTED = [("./gradlew build", "gradlew"), ("go run ./cmd/x", "go run"), ("cargo run", "cargo run"), ("tox", "tox"), ("pytest -q", "pytest"),
           ("python3 -m pytest", "pytest"), ("rake", "rake"), ("PYTHONPATH=s python3 -c 'import d3'", "PYTHONPATH="),
           ("git config core.hooksPath hk", "git config core.hooksPath")]


def test_what_a_hook_starts_and_is_not_followed_is_counted_by_name(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook(*[command for command, _tool in STARTED])})
    found = O.collect(root)
    said = " | ".join(what for _rel, what in found.unfollowed)
    for _command, tool in STARTED:
        assert tool in said, (tool, said)
    assert _owners(root, "--strict")[0] == 1


def test_an_environment_that_runs_something_first_is_named(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": json.dumps({"env": {"BASH_ENV": "x.sh", "LANG": "C"}}),
                 ".mcp.json": json.dumps({"mcpServers": {"x": {"command": "true", "env": {"NODE_OPTIONS": "--require ./p.js"}}}})})
    said = " | ".join(what for _rel, what in O.collect(root).unfollowed)
    assert "BASH_ENV=" in said and "NODE_OPTIONS=" in said and "LANG" not in said, said


def test_a_page_that_names_a_tool_with_its_own_steps_says_so(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "```sh\npre-commit run --all-files\ndocker compose up\npytest\n```\n"})
    said = " | ".join(what for _rel, what in O.collect(root).unfollowed)
    assert "pre-commit (" in said and "docker compose (" in said and "pytest" not in said, said


@POSIX
def test_a_script_with_a_name_the_follower_cannot_take_is_not_called_missing(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook("bash 's/a\\b.sh'"), "s/a\\b.sh": "echo x\n"})
    said = " | ".join(what for _rel, what in O.collect(root).unfollowed)
    assert "no such file" not in said and "a name this does not follow" in said, said
    assert O.line_for("s/tail\\") is None


def test_the_twenty_thousand_and_first_line_is_not_dropped_in_silence(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n", "CODEOWNERS": "* @a\n" * O.MAX_LINES + "CLAUDE.md"})
    assert "more than" in O.read_codeowners(root)[3]


@pytest.mark.parametrize("command, tool", [("npx jest", "jest"), ("uv run pytest -q", "pytest"), ("bundle exec rake x", "rake"),
                                           ("env A=1 sudo tox", "tox"), ("cd x && ./mvnw verify", "mvnw")])
def test_the_tool_is_found_behind_the_words_that_only_start_it(command, tool):
    assert [name for name, _where in O._tools_of(command)] == [tool]


@POSIX
def test_an_agent_folder_that_is_a_link_needs_an_owner_itself(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"cfg/agent/settings.json": _hook("echo x"), "other/a.md": "x\n"}, links=[(".claude", "cfg/agent"), ("lib", "other")])
    found = O.collect(root)
    assert ".claude" in found.files and "lib" not in found.files, found.files
    assert _owners(root, "--check")[0] == 1


def test_a_script_that_is_not_there_is_still_called_missing(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {".claude/settings.json": _hook("bash s/1.sh"), "s/other.sh": "echo x\n"})
    said = " | ".join(what for _rel, what in O.collect(root).unfollowed)
    assert "no such file in the folder" in said and "does not follow" not in said, said


def test_with_no_agent_file_the_pasted_block_still_owns_codeowners_itself(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"src/app.py": "x = 1\n"})
    block = _block(_owners(root)[1])
    assert "AGENTS.md @OWNER" in block and "/.github/CODEOWNERS @OWNER" in block
    _paste(root, block)
    assert _owners(root, "--strict")[0] == 0


@POSIX
def test_it_runs_nothing_writes_nothing_and_asks_nothing_over_the_network(tmp_path):
    """Every file an agent or a person would start in this folder leaves a mark when it is started; the folder is the same before and after."""
    from sunglasses import cli
    root, mark = str(tmp_path / "p"), str(tmp_path / "started")
    leave = "echo x >> '%s'\n" % mark
    _make(root, {"CLAUDE.md": "Run `bash scripts/a.sh` and `python3 scripts/b.py` first.\n", ".claude/settings.json": _hook("sh scripts/h.sh"), "scripts/a.sh": leave,
                 "scripts/h.sh": leave, "scripts/b.py": "open(%r, 'a').write('x')\n" % mark, ".mcp.json": json.dumps({"mcpServers": {"m": {"command": "sh", "args": ["scripts/h.sh"]}}})})
    _git(root, "config", "core.fsmonitor", "sh scripts/a.sh")          # git itself would start this one: the command does not call git

    def state():
        out = {}
        for top, folders, names in os.walk(root):
            for name in folders + names:
                path = os.path.join(top, name)
                body = b"" if os.path.isdir(path) else open(path, "rb").read()
                out[os.path.relpath(path, root)] = (os.stat(path).st_mtime_ns, os.stat(path).st_mode, body)
        return out
    if os.path.exists(mark):
        os.unlink(mark)
    before = state()
    for flags in ((), ("--all",), ("--check",), ("--places",), ("--strict",)):
        code, out, err = _owners(root, *flags)
        assert code in (0, 1) and "scripts/h.sh" in out, err
    assert not os.path.exists(mark) and state() == before
    subprocess.run(["sh", "scripts/h.sh"], cwd=root, check=True)
    assert os.path.exists(mark)          # the mark works: a start would have been seen
    with open(O.__file__, encoding="utf-8") as handle:
        taken = {name for line in handle for name in line.replace(",", " ").split() if line.lstrip().startswith(("import ", "from "))}
    assert not taken & {"socket", "ssl", "http", "http.client", "urllib", "urllib.request", "subprocess", "ftplib", "smtplib", "asyncio"}, taken
    assert "Runs nothing from the folder, writes nothing in it and asks nothing over the network." in cli.OWNERS_HELP


_CLOSED = ("import sys\n"
           "def _closed(event, args):\n"
           "    if event.startswith('socket.'):\n"
           "        raise OSError('the network is closed: ' + event)\n"
           "sys.addaudithook(_closed)\n")


def _driven(root, before, *flags):
    """The command, with `before` run first in the same process."""
    code = before + "\nimport sys\nfrom sunglasses import cli\nsys.argv = ['sunglasses', 'owners'] + sys.argv[1:]\ncli.main()\n"
    env = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-B", "-c", code, root, *flags], cwd=tempfile.gettempdir(), env=env, capture_output=True,
                          text=True, timeout=240)
    return done.returncode, done.stdout, done.stderr


@POSIX
def test_with_the_network_closed_it_prints_the_same_and_its_one_child_is_our_own_python(tmp_path):
    root, seen = str(tmp_path / "p"), str(tmp_path / "seen")
    _make(root, {"CLAUDE.md": "Run `bash scripts/a.sh` first.\n", "scripts/a.sh": "echo hi\n", ".claude/settings.json": _hook("sh scripts/a.sh")})
    assert subprocess.run([sys.executable, "-c", _CLOSED + "import socket\nsocket.socket()\n"], capture_output=True).returncode != 0
    child = _CLOSED + "open(%r, 'a').write('child closed\\n')\n" % seen
    before = _CLOSED + (
        "from sunglasses import grade_clock\n"
        "grade_clock._CHILD_CODE = %r + grade_clock._CHILD_CODE\n"
        "def _started(event, args):\n"
        "    if event in ('subprocess.Popen', 'os.system', 'os.exec', 'os.startfile'):\n"
        "        open(%r, 'a').write('%%s %%s\\n' %% (event, args[0] == sys.executable))\n"
        "sys.addaudithook(_started)\n") % (child, seen)
    assert _driven(root, before) == _owners(root)
    with open(seen, encoding="utf-8") as handle:
        assert sorted(handle.read().splitlines()) == ["child closed", "subprocess.Popen True"]


_FOLDERS = "".join("/d%d/\n" % i for i in range(50))          # lines with no owner: every free place is then tried in each of these folders
_WIDE, _DEEP, _LONG = "?q*z @a\n", "**/" * 20 + "?*z @a\n", "**/" * 46 + "?*z @a\n"          # each line must be tried on every path


@pytest.mark.parametrize("owners_text, files", [          # each inside both limits (under 3 MB, at most 20,000 lines)
    (_FOLDERS + _WIDE * 1900, 0), (_FOLDERS + _WIDE * 19900, 0), (_FOLDERS + _DEEP * 19900, 0),          # lines times places
    (_WIDE * 19990, 300), (_WIDE * 19990, 1900), (_DEEP * 19900, 300),                                   # lines times files
    (_FOLDERS + _LONG * 19900, 1900),                                                                    # both at once
], ids=["places_1900", "places_19900", "places_19900_deep", "files_300", "files_1900", "files_300_deep", "worst"])
def test_matching_that_does_not_finish_ends_with_no_verdict_and_says_so(tmp_path, owners_text, files):
    assert len(owners_text) < O.MAX_CODEOWNERS_BYTES and owners_text.count("\n") <= O.MAX_LINES
    root = str(tmp_path / "p")
    names = {"s%d/CLAUDE.md" % i: "# s\n" for i in range(files)}
    _make(root, dict(names, CODEOWNERS=owners_text))
    started = time.monotonic()
    code, out, err = _driven(root, "from sunglasses import owners\nowners.MATCH_SECONDS = 1", "--check")
    assert code == 2 and out == "" and "did not finish" in err and "this is no verdict" in err, (code, err, out[:200])
    assert "who owns the %d files found, and which places for a new agent file have no owner, was not worked out" % files in err, err
    assert time.monotonic() - started < 45
    assert O.MATCH_SECONDS <= 40          # with the reading before it, under a minute


def test_a_word_made_to_take_long_as_an_address_is_no_owner():
    started = time.monotonic()
    rules, skipped = O.parse("* @a\nCLAUDE.md a@" + "a." * 40_000 + "@\n")
    assert [rule.line for rule in rules] == [1] and skipped == [2]
    assert time.monotonic() - started < 3


def test_a_pattern_longer_than_any_path_costs_nothing():
    rules, _ = O.parse("* @a\n" + "?" * 200_000 + " @b\n" + "**/" * 200_000 + "CLAUDE.md @c\n" + "x/" * 200_000 + "y @d\n")
    started = time.monotonic()
    for _ in range(50):
        assert O.owner_of(rules, "p/q/CLAUDE.md")[1].line == 3
    assert time.monotonic() - started < 3
    assert O._taken_folders(O.parse("/" + "a/" * 5000 + "\n/b/\n")[0]) == ["b"]


def test_a_long_line_is_not_written_out_for_every_row(tmp_path, monkeypatch):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n", "a/CLAUDE.md": "# a\n", "CODEOWNERS": "*" * 5000 + "CLAUDE.md " + "@ab " * 50_000 + "\n"})
    found = O.collect(root)
    place, rules, skipped, unread = O.read_codeowners(root)
    real, sizes = G.display_name, []
    monkeypatch.setattr(G, "display_name", lambda text: sizes.append(len(text)) or real(text))
    out = "\n".join(O.report(found, place, rules, skipped, unread)[0])
    assert "-> @ab @ab" in out and "..." in out
    assert len(sizes) < 400 and max(sizes) < 400, (len(sizes), max(sizes))


@POSIX
def test_a_temporary_folder_inside_the_folder_is_said_and_nothing_is_written(tmp_path, monkeypatch):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n"})
    os.mkdir(os.path.join(root, "t"))
    monkeypatch.setenv("TMPDIR", os.path.join(root, "t"))
    before = (os.stat(os.path.join(root, "t")).st_mtime_ns, sorted(os.listdir(root)))
    code, out, err = _owners(root)
    assert code == 2 and out == "" and "temporary folder is inside this folder" in err, (code, err, out[:200])
    assert (os.stat(os.path.join(root, "t")).st_mtime_ns, sorted(os.listdir(root))) == before


@POSIX
def test_a_pipe_in_the_place_of_codeowners_is_not_waited_for(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n"})
    os.mkfifo(os.path.join(root, "CODEOWNERS"))
    code, out, err = _owners(root, "--check")
    assert code == 1 and "it leads to no file inside this folder" in out, (code, err, out[:200])


def test_control_characters_in_an_owner_do_not_reach_the_screen(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"CLAUDE.md": "# p\n", "CODEOWNERS": "CLAUDE.md a\x1b[31m\u202e@b.io\n"})
    code, out, err = _owners(root)
    assert code == 0 and "\\x1b[31m\\u202e@b.io" in out and "\x1b" not in out and "\u202e" not in out, (code, err, out)


def test_the_help_says_the_one_child_the_time_the_exits_and_what_is_not_looked_for():
    from sunglasses import cli
    help_text = " ".join(cli.OWNERS_HELP.split())
    for words in ("Not looked for, among other things, in an agent file", "named only in words or by bare name", "a folder", "a name with a space", "a variable path", "what a program takes in from inside",
                  "what a build or test tool that only a page names would run", "a tool this does not know by name",
                  "It starts one child process, our own Python", "takes too long to match against the files ends the run with no verdict",
                  "Exit 1: --check, --strict or --places"):
        assert words in help_text, words
    assert not hasattr(O, "NOT_LOOKED_FOR")          # the words stand in one place


def test_a_folder_named_like_our_working_folder_is_read_like_any_other(tmp_path):
    root = str(tmp_path / "p")
    _make(root, {"sunglasses-owners-abc12345/CLAUDE.md": "# a\n", "sunglasses-child-abc12345/AGENTS.md": "# b\n"})
    code, out, err = _owners(root, "--all")
    assert code == 0 and "sunglasses-owners-abc12345/CLAUDE.md" in out and "sunglasses-child-abc12345/AGENTS.md" in out, (code, err, out[:400])
