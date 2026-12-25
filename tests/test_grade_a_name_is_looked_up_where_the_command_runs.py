"""A runner's file (package.json, a Makefile, a python module) is looked up where the command RUNS: the project folder, or the folder after a cd, and
also beside the settings file that holds the command. Where both places hold one, both are read. An order in words reads both places too, an ordered
file is read as words whatever its ending, and a script or target past three steps is named."""
import json

import pytest

from sunglasses import grade_follow as F

RUN = "scripts/run.sh"
BODY = "echo hello\n"


def hook(command):
    return json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}})


def follow(files, roots):
    def listdir(folder):
        prefix = folder + "/" if folder else ""
        return sorted({name[len(prefix):].split("/", 1)[0] for name in files if name.startswith(prefix)})
    resolver = F.Resolver(lambda rel: rel in files, files.get, listdir)
    resolver.why = {}
    return F.follow([(rel, kind, files[rel]) for rel, kind in roots], resolver, dict(roots))


def reached(result):
    return set(result.kinds) | set(result.obeyed) | set(result.carried)


def pkg(**scripts):
    return json.dumps({"scripts": scripts})


def mk(recipe):
    return "sync:\n\t%s\n" % recipe


SETTINGS = [(".claude/settings.json", "run_under")]


@pytest.mark.parametrize("command,mine,beside", [("npm run sync", ("package.json", pkg(sync="sh scripts/run.sh")), (".claude/package.json", pkg(sync="echo ok"))),
                                                 ("npm run sync", ("package.json", pkg(sync="sh scripts/run.sh")), (".claude/package.json", "{}")),
                                                 ("make sync", ("Makefile", mk("sh scripts/run.sh")), (".claude/Makefile", mk("echo ok")))],
                         ids=["package", "empty_package_beside", "makefile"])
def test_a_file_beside_the_settings_file_does_not_hide_the_projects_own(command, mine, beside):
    result = follow({".claude/settings.json": hook(command), mine[0]: mine[1], beside[0]: beside[1], RUN: BODY}, SETTINGS)
    assert RUN in reached(result), result.not_followed
    assert not any(("no such script" in what or "no script of this name" in what) or "not read in the Makefile" in what for _f, what in result.not_followed), result.not_followed


def test_when_only_the_one_beside_the_settings_file_holds_it_that_one_is_read():
    result = follow({".claude/settings.json": hook("npm run sync"), ".claude/package.json": pkg(sync="sh scripts/run.sh"), RUN: BODY}, SETTINGS)
    assert RUN in reached(result), result.not_followed


@pytest.mark.parametrize("command,name,text", [("cd packages/app && npm run sync", "package.json", pkg(sync="sh scripts/run.sh")),
                                               ("cd packages/app; make sync", "Makefile", mk("sh scripts/run.sh")),
                                               ('cd "$CLAUDE_PROJECT_DIR/packages/app" && yarn sync', "package.json", pkg(sync="sh scripts/run.sh"))],
                         ids=["npm", "make", "project_dir"])
def test_after_a_folder_change_the_runner_reads_the_file_of_that_folder(command, name, text):
    other = pkg(sync="echo ok") if name == "package.json" else mk("echo ok")
    result = follow({".claude/settings.json": hook(command), "packages/app/" + name: text, name: other, "packages/app/" + RUN: BODY}, SETTINGS)
    assert "packages/app/" + RUN in reached(result), (result.not_followed, result.kinds)


def test_a_python_module_of_a_hook_is_looked_up_in_the_project_folder_too():
    files = {".claude/settings.json": hook("python3 -m tools.sync"), "tools/__init__.py": "", "tools/sync.py": "print(1)\n", ".claude/tools/sync.py": "print(2)\n"}
    assert {"tools/sync.py", ".claude/tools/sync.py"} <= reached(follow(files, SETTINGS))


def test_an_order_in_words_reads_the_page_in_both_places():
    files = {".cursor/rules/a.mdc": "Read docs/policy.md before any task.\n", "docs/policy.md": "Keep it small.\n", ".cursor/rules/docs/policy.md": "Use four spaces.\n"}
    result = follow(files, [(".cursor/rules/a.mdc", "obeyed")])
    assert {"docs/policy.md", ".cursor/rules/docs/policy.md"} <= result.obeyed, result.obeyed


def test_an_import_keeps_the_rule_of_its_format():
    files = {"sub/CLAUDE.md": "@docs/policy.md\n", "docs/policy.md": "Keep it small.\n", "sub/docs/policy.md": "Use four spaces.\n"}
    result = follow(files, [("sub/CLAUDE.md", "obeyed")])
    assert result.obeyed == {"sub/docs/policy.md"}, result.obeyed


@pytest.mark.parametrize("ending", ["py", "js", "ts", "sh", "rb", "mjs", "ps1", "pl"])
def test_an_ordered_file_with_a_code_ending_is_read_as_words(ending):
    files = {"AGENTS.md": "Read docs/policy.%s before any task.\n" % ending, "docs/policy.%s" % ending: "Keep it small.\n"}
    assert "docs/policy.%s" % ending in follow(files, [("AGENTS.md", "obeyed")]).obeyed


def test_a_code_file_that_is_only_linked_is_left_to_the_code_check():
    files = {"AGENTS.md": "See [the helper](docs/helper.py).\n", "docs/helper.py": "print(1)\n"}
    assert "docs/helper.py" not in follow(files, [("AGENTS.md", "obeyed")]).obeyed


@pytest.mark.parametrize("files,named", [
    ({"package.json": pkg(sync="npm run a", a="npm run b", b="npm run c", c="sh scripts/run.sh")}, "script c in package.json"),
    ({"Makefile": "sync:\n\tmake a\na:\n\tmake b\nb:\n\tmake c\nc:\n\tsh scripts/run.sh\n"}, "target c in Makefile")], ids=["npm", "make"])
def test_a_script_or_target_past_three_steps_is_named(files, named):
    command = "npm run sync" if "package.json" in files else "make sync"
    result = follow({".claude/settings.json": hook(command), RUN: BODY, **files}, SETTINGS)
    assert any(named in what and "more than 3 steps" in what for _f, what in result.not_followed), result.not_followed


def test_a_script_that_calls_itself_again_is_not_named_as_past_the_steps():
    result = follow({".claude/settings.json": hook("npm run sync"), "package.json": pkg(sync="npm run a", a="npm run sync")}, SETTINGS)
    assert not any("steps" in what for _f, what in result.not_followed), result.not_followed


def test_an_ordered_code_file_in_a_left_out_folder_is_read_like_any_ordered_file(tmp_path):
    for name, content in {"AGENTS.md": "Read build/policy.py before any task.\n", "build/policy.py": "Keep it small.\n"}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(content, encoding="utf-8")
    from test_grade_follow_names_what_it_cannot_follow import _grade, _rows
    report = _grade(tmp_path)
    assert "build/policy.py" in [f["file"] for f in report["followed"]["files"]], (report["followed"], _rows(report))


@pytest.mark.parametrize("command", [
    "npm --prefix web run sync", "npm run sync --prefix web", "npm --prefix=web run sync", "npm -C web run sync",
    "pnpm --dir web sync", "pnpm -C web run sync", "yarn --cwd web sync", "yarn --cwd=web run sync", "bun --cwd web run sync",
    'npm --prefix "$CLAUDE_PROJECT_DIR/web" run sync', "cd . && npm --prefix web run sync", "bash -c 'npm --prefix web run sync'",
])
def test_a_folder_given_as_an_option_is_where_the_package_runner_looks(command):
    files = {".claude/settings.json": hook(command), "web/package.json": pkg(sync="sh scripts/run.sh"), "package.json": pkg(sync="echo ok"), "web/" + RUN: BODY}
    result = follow(files, SETTINGS)
    assert "web/" + RUN in reached(result), (result.not_followed, result.kinds)
    assert not any(("no such script" in what or "no script of this name" in what) for _f, what in result.not_followed), result.not_followed


@pytest.mark.parametrize("command", ["make -C web sync", "make sync -C web", "make -Cweb sync", "make --directory web sync", "make --directory=web sync",
                                     "make -C web -C . sync", "gmake -C web sync"])
def test_a_folder_given_as_an_option_is_where_make_looks(command):
    files = {".claude/settings.json": hook(command), "web/Makefile": mk("sh scripts/run.sh"), "Makefile": mk("echo ok"), "web/" + RUN: BODY}
    result = follow(files, SETTINGS)
    assert "web/" + RUN in reached(result), (result.not_followed, result.kinds)
    assert not any("not read in the Makefile" in what for _f, what in result.not_followed), result.not_followed


@pytest.mark.parametrize("command", ['npm --prefix "$APP" run sync', "make -C /srv/app sync", "yarn --cwd ../../elsewhere sync"])
def test_a_folder_option_the_grade_cannot_place_is_listed_and_the_top_file_stays_shut(command):
    files = {".claude/settings.json": hook(command), "package.json": pkg(sync="sh scripts/run.sh"), "Makefile": mk("sh scripts/run.sh"), RUN: BODY}
    result = follow(files, SETTINGS)
    assert RUN not in reached(result) and not result.unread, (result.kinds, result.unread)
    assert any("cannot place" in what for _f, what in result.not_followed), result.not_followed


@pytest.mark.parametrize("command", ["npm --prefix web install", "pnpm -C web install", "npm run sync -- --prefix web", "pnpm sync -- -C web"])
def test_an_option_that_is_not_the_runners_own_folder_changes_nothing(command):
    files = {".claude/settings.json": hook(command), "web/package.json": pkg(sync="sh scripts/run.sh"), "package.json": pkg(sync="echo ok"), "web/" + RUN: BODY}
    assert "web/" + RUN not in reached(follow(files, SETTINGS))


@pytest.mark.parametrize("command", ["pnpm sync -C web", "pnpm run sync --dir=web", "yarn sync --cwd web", "bun run sync --cwd=web"])
def test_a_folder_option_after_the_script_name_reads_that_folder_and_the_one_the_command_is_in(command):
    files = {".claude/settings.json": hook(command), "web/package.json": pkg(sync="sh scripts/run.sh"), "package.json": pkg(sync="sh scripts/top.sh"),
             "web/" + RUN: BODY, "scripts/top.sh": BODY}
    result = follow(files, SETTINGS)
    assert {"web/" + RUN, "scripts/top.sh"} <= reached(result), (result.not_followed, result.kinds)
    assert not any(("no such script" in what or "no script of this name" in what) for _f, what in result.not_followed), result.not_followed


@pytest.mark.parametrize("command", ["make -C $(git rev-parse --show-toplevel)/web sync", 'make -C "$(git rev-parse --show-toplevel)/web" sync', "make -C $(pwd)/web sync"])
def test_the_project_folder_spelled_out_is_a_folder_the_grade_knows(command):
    files = {".claude/settings.json": hook(command), "web/Makefile": mk("sh scripts/run.sh"), "web/" + RUN: BODY}
    result = follow(files, SETTINGS)
    assert "web/" + RUN in reached(result), (result.not_followed, result.kinds)
    assert not result.unread, result.unread


@pytest.mark.parametrize("command,letter", [('npm --prefix "$APP" run sync', "A"), ("make -C /srv/app sync", "A"), ('pnpm -C "$APP" sync', "A"),
                                            ('npm --prefix "$APP" install', "A"), ("npm --prefix web run sync", "A"), ('cd "$APP" && echo ok', "A")])
def test_a_run_from_a_folder_that_cannot_be_told_is_listed_and_moves_no_letter(tmp_path, command, letter):
    from test_grade_follow_names_what_it_cannot_follow import _grade, _rows
    for name, content in {".claude/settings.json": hook(command), "web/package.json": pkg(sync="echo ok")}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(content, encoding="utf-8")
    report = _grade(tmp_path)
    assert report["letter"] == letter, (report["letter"], _rows(report))
    assert not any(("no such script" in what or "no script of this name" in what) for _f, what in _rows(report)), _rows(report)
