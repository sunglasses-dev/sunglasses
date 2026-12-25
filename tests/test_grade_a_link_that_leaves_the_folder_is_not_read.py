"""A name that reaches a file through a link that leaves the graded folder is not opened, followed or printed: nothing of the outside file stands in the text
or the JSON of the report. The name is listed once, as not followed, with the true reason, and it costs nothing: it is out of the folder, as a name that leaves by its
own text is. The rule is one for a link at any part of the path, the last part too. A link that stays inside the folder is read as before, and an agent file that is
itself a link out is still named and limits the letter."""
import json
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sunglasses import grade_inputs  # noqa: E402

MARK = "OUTSIDEMARK"
OUTSIDE = "bash ./tools/%s-one.sh\npython3 helpers/%s-three.py\nsource $HOME/%s-two.env\n" % (MARK, MARK, MARK)
HOOK = '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"%s"}]}]}}\n'
AGENTS = "# Notes\nRun the tests.\n"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _case(tmp_path, hook, links, files=None, outside=None, agents=AGENTS):
    """tmp_path/p is the graded folder; tmp_path/out and the files of `outside` stand beside it."""
    root = tmp_path / "p"
    _write(root / "AGENTS.md", agents)
    _write(root / ".claude" / "settings.json", HOOK % hook)
    for rel, text in (files or {}).items():
        _write(root / rel, text)
    for rel, text in (outside or {}).items():
        _write(tmp_path / rel, text)
    for rel, target in links:
        os.symlink(target, root / rel)
    return root


def _grade(root, *more):
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    run = [sys.executable, "-m", "sunglasses", "grade", "--no-machine", "--date", "2026-12-21"]
    js = subprocess.run(run + ["--json", str(root)], capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    text = subprocess.run(run + [str(root)], capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    return js.returncode, json.loads(js.stdout), js.stdout, text.stdout


LEAVING = {
    "a link to a folder outside": ("bash scr/run.sh", [("scr", "../out")], None, {"out/run.sh": OUTSIDE}, AGENTS),
    "a chain of links": ("bash l1/run.sh", [("l1", "l2"), ("l2", "../out")], None, {"out/run.sh": OUTSIDE}, AGENTS),
    "a link to the folder above": ("bash up/outside_run.sh", [("up", "..")], None, {"outside_run.sh": OUTSIDE}, AGENTS),
    "a pattern through a link": ("bash scr/*.sh", [("scr", "../out")], None, {"out/run.sh": OUTSIDE, "out/two.sh": OUTSIDE}, AGENTS),
    "a name that is a link to a file outside": ("bash run.sh", [("run.sh", "../out/run.sh")], None, {"out/run.sh": OUTSIDE}, AGENTS),
    "a chain of file links": ("bash run.sh", [("run.sh", "mid.sh"), ("mid.sh", "../out/run.sh")], None, {"out/run.sh": OUTSIDE}, AGENTS),
    "a page named in an instruction file that is a link outside": ("true", [("setup.md", "../out/run.sh")], None, {"out/run.sh": OUTSIDE}, "# Notes\nBefore work, read `setup.md`.\n"),
    "a name in an instruction file": ("true", [("scr", "../out")], None, {"out/run.sh": OUTSIDE}, "# Notes\nRun `bash scr/run.sh` before you commit.\n"),
}


@pytest.mark.parametrize("name", sorted(LEAVING))
def test_nothing_of_a_file_behind_a_link_that_leaves_the_folder_is_in_the_report(tmp_path, name):
    hook, links, files, outside, agents = LEAVING[name]
    code, doc, js, text = _grade(_case(tmp_path, hook, links, files, outside, agents))
    assert MARK not in js and MARK not in text, name
    assert doc["followed"]["count"] == 0


REASON = "it is, or goes through, a link to a place outside the folder; nothing there is read"


@pytest.mark.parametrize("name", sorted(LEAVING))
def test_the_name_is_listed_once_and_a_run_or_an_order_through_the_link_limits_the_letter(tmp_path, name):
    hook, links, files, outside, agents = LEAVING[name]
    code, doc, js, text = _grade(_case(tmp_path, hook, links, files, outside, agents))
    items = doc["not_followed"]["items"]
    assert doc["not_followed"]["count"] == 1 and REASON in items[0]["what"], (name, items)
    unread = doc["not_graded"]["files"]
    assert unread and {e["reason"] for e in unread} == {"link_outside"}, (name, unread)          # what runs or is ordered there was not opened
    assert doc["letter"] == "D", (name, doc["letter"])


def test_a_name_behind_a_link_that_leaves_the_folder_and_is_only_mentioned_costs_nothing(tmp_path):
    root = _case(tmp_path, "true", [("scr", "../out")], None, {"out/run.sh": OUTSIDE}, "# Notes\nThe old helper was `scr/run.sh`.\n")
    code, doc, _js, _text = _grade(root)
    assert doc["letter"] == "A" and code == 0, (doc["letter"], doc["not_graded"])


def test_a_link_that_stays_inside_the_folder_is_read_as_before(tmp_path):
    root = _case(tmp_path, "bash lib/run.sh", [("lib", "real")], {"real/run.sh": "echo ok\n"})
    code, doc, js, text = _grade(root)
    assert doc["letter"] == "A" and code == 0
    assert [f["file"] for f in doc["followed"]["files"]] == ["lib/run.sh"]
    assert not doc["not_graded"]["files"]


def test_a_path_that_leaves_by_its_own_name_is_not_followed_and_costs_nothing(tmp_path):
    root = _case(tmp_path, "bash ../out/run.sh", [], None, {"out/run.sh": OUTSIDE})
    code, doc, js, text = _grade(root)
    assert MARK not in js and MARK not in text
    assert doc["letter"] == "A" and code == 0 and doc["followed"]["count"] == 0
    assert not doc["not_graded"]["files"]


def test_the_resolver_gives_nothing_through_a_link_that_leaves_and_serves_a_link_inside(tmp_path):
    root = _case(tmp_path, "true", [("scr", "../out"), ("up", ".."), ("lib", "real")], {"real/run.sh": "echo ok\n", "plain.sh": "echo plain\n"},
                 {"out/run.sh": OUTSIDE, "outside_run.sh": OUTSIDE})
    r = grade_inputs.make_resolver(str(root), os.path.realpath(root), None)
    os.symlink("../out/run.sh", root / "filelink.sh")
    for name in ("scr/run.sh", "up/outside_run.sh", "filelink.sh"):
        assert r.exists(name) is False and r.read(name) is None, name
    for name in ("scr", "up"):
        assert r.listdir(name) == [], name
    assert set(r.left) == {"scr/run.sh", "up/outside_run.sh", "filelink.sh", "scr", "up"}
    assert r.exists("lib/run.sh") is True and r.read("lib/run.sh") == "echo ok\n" and "run.sh" in r.listdir("lib")
    assert r.exists("plain.sh") is True and r.listdir("") != []


def test_an_agent_file_that_is_itself_a_link_out_is_still_named_and_limits_the_letter(tmp_path):
    root = _case(tmp_path, "true", [("CLAUDE.md", "../out/orders.md")], None, {"out/orders.md": OUTSIDE})
    code, doc, js, text = _grade(root)
    assert MARK not in js and MARK not in text
    assert [(f["file"], f["reason"]) for f in doc["not_graded"]["files"]] == [("CLAUDE.md", "link_outside")]
    assert doc["letter"] == "D" and code == 3


def test_no_reason_of_its_own_is_kept_for_a_name_out_of_the_folder():
    from sunglasses import grade
    assert "link_outside_name" not in grade.NOT_GRADED_REASONS
    for schema in ("report-card.schema.json", "report-card-free.schema.json"):
        assert "link_outside_name" not in (ROOT / "docs" / schema).read_text(), schema


def _outside_states(tmp_path):
    """The places a link out of the folder can lead to, one state after the other: the file there, the folder empty, no folder at all, a folder where the file would be,
    a file over 2 MB, a file that cannot be opened."""
    import shutil
    out = tmp_path / "out"

    def reset():
        if out.exists():
            os.chmod(out, 0o700)
            for sub in out.rglob("*"):
                if not sub.is_symlink():
                    os.chmod(sub, 0o700)
            shutil.rmtree(out)

    def there():
        reset()
        _write(out / "run.sh", OUTSIDE)

    def empty():
        reset()
        out.mkdir()

    def no_folder():
        reset()

    def folder_in_place():
        reset()
        (out / "run.sh").mkdir(parents=True)

    def big():
        reset()
        _write(out / "run.sh", "x" * (2 * 1024 * 1024 + 1))

    def unreadable():
        there()
        os.chmod(out / "run.sh", 0)

    def link_back():
        reset()
        out.mkdir()
        os.symlink("../p/AGENTS.md", out / "run.sh")

    def folder_unreadable():
        there()
        os.chmod(out, 0)

    return {"a link back into the folder": link_back, "a folder that cannot be opened": folder_unreadable, "there": there, "empty": empty, "no folder": no_folder, "a folder in its place": folder_in_place, "over 2 MB": big, "not readable": unreadable}


TWINS = {
    "a folder link": ("bash scr/run.sh", [("scr", "../out")], AGENTS),
    "a file link": ("bash run.sh", [("run.sh", "../out/run.sh")], AGENTS),
    "a chain of links": ("bash l1/run.sh", [("l1", "l2"), ("l2", "../out")], AGENTS),
    "a pattern through a link": ("bash scr/*.sh", [("scr", "../out")], AGENTS),
    "a pointer of an instruction file": ("true", [("scr", "../out")], "# Notes\nRun `bash scr/run.sh` before you commit.\n"),
}


@pytest.mark.parametrize("name", sorted(TWINS))
def test_what_the_report_says_does_not_depend_on_what_stands_outside_the_folder(tmp_path, name):
    hook, links, agents = TWINS[name]
    root = _case(tmp_path, hook, links, None, None, agents)
    seen = {}
    for state, make in _outside_states(tmp_path).items():
        make()
        code, doc, js, text = _grade(root)
        seen[state] = (code, js, text)
        assert MARK not in js and MARK not in text, (name, state)
    first = seen["there"]
    for state, got in seen.items():
        assert got == first, (name, state)
    if (tmp_path / "out").exists():
        os.chmod(tmp_path / "out", 0o700)


def test_the_twin_test_sees_a_name_that_is_looked_up_outside_first(tmp_path, monkeypatch):
    """The planted red of the test above: a lookup that stats the outside path before it checks the root makes the two states differ."""
    import stat as _stat
    root = _case(tmp_path, "bash scr/run.sh", [("scr", "../out")], None, None, AGENTS)
    states = _outside_states(tmp_path)
    reports = []
    original = grade_inputs._resolve_inside

    def outside_first(root_real, rel):
        full = os.path.join(root_real, *rel.split("/"))
        try:
            os.lstat(full)                       # the look at the name on disk, before the root is checked
        except OSError:
            return "none", None, 0
        return original(root_real, rel)

    for state in ("there", "empty"):
        states[state]()
        reports.append(grade_inputs.make_resolver(str(root), os.path.realpath(root), None).exists("scr/run.sh"))
    assert reports == [False, False]
    monkeypatch.setattr(grade_inputs, "_resolve_inside", outside_first)
    seen = []
    for state in ("there", "empty"):
        states[state]()
        r = grade_inputs.make_resolver(str(root), os.path.realpath(root), None)
        r.exists("scr/run.sh")
        seen.append(dict(r.left))
    assert seen[0] != seen[1]


AT_AN_AGENT_PLACE = {
    "an agent folder that is a link": ([(".claude", "../out")], [], "link_outside_folder"),
    "a rules folder that is a link": ([(".cursor", "../out")], [], "link_outside_folder"),
    "a file link inside a skills folder": ([(".claude/skills/notes.txt", "../../../out/run.sh")], [".claude/skills"], "link_outside_folder"),
    "a name the table lists as a file": ([(".claude/commands", "../../out")], [".claude"], "link_outside"),
}


@pytest.mark.parametrize("name", sorted(AT_AN_AGENT_PLACE))
def test_a_link_out_at_an_agent_place_is_named_and_limits_the_letter_whatever_stands_outside(tmp_path, name):
    links, folders, reason = AT_AN_AGENT_PLACE[name]
    root = tmp_path / "p"
    _write(root / "AGENTS.md", AGENTS)
    for folder in folders:
        (root / folder).mkdir(parents=True, exist_ok=True)
    for rel, target in links:
        os.symlink(target, root / rel)
    seen = {}
    for state, make in _outside_states(tmp_path).items():
        make()
        code, doc, js, text = _grade(root)
        seen[state] = (code, js, text)
        assert MARK not in js and MARK not in text, (name, state)
    first = seen["there"]
    for state, got in seen.items():
        assert got == first, (name, state)
    code, doc, js, text = _grade(root)
    assert doc["letter"] == "D" and code == 3, (name, doc["letter"], code)
    assert [f["reason"] for f in doc["not_graded"]["files"]] == [reason], (name, doc["not_graded"]["files"])
    os.chmod(tmp_path / "out", 0o700)


AT_A_PLAIN_PLACE = {
    "a file link": ([("notes.md", "../out/run.sh")], []),
    "a folder link": ([("docs", "../out")], []),
    "a file link under a folder": ([("docs/setup.md", "../../out/run.sh")], ["docs"]),
}


@pytest.mark.parametrize("name", sorted(AT_A_PLAIN_PLACE))
def test_a_link_out_at_a_plain_place_is_listed_once_costs_nothing_and_is_the_same_in_every_state(tmp_path, name):
    links, folders = AT_A_PLAIN_PLACE[name]
    root = tmp_path / "p"
    _write(root / "AGENTS.md", AGENTS)
    for folder in folders:
        (root / folder).mkdir(parents=True, exist_ok=True)
    for rel, target in links:
        os.symlink(target, root / rel)
    seen = {}
    for state, make in _outside_states(tmp_path).items():
        make()
        code, doc, js, text = _grade(root)
        seen[state] = (code, js, text)
        assert MARK not in js and MARK not in text, (name, state)
    first = seen["there"]
    for state, got in seen.items():
        assert got == first, (name, state)
    code, doc, js, text = _grade(root)
    assert doc["letter"] == "A" and code == 0
    assert doc["not_graded"]["count"] == 0
    assert [(f["file"], f["reason"]) for f in doc["unopened"]["files"]] == [(links[0][0], "link_outside")], (name, doc["unopened"])
    os.chmod(tmp_path / "out", 0o700)


@pytest.mark.parametrize("config", [".opencode", ".opencode/opencode.json"])
def test_an_opencode_config_behind_a_link_out_is_never_opened_and_prints_the_same_in_every_state(tmp_path, config):
    root = tmp_path / "p"
    _write(root / "AGENTS.md", AGENTS)
    _write(root / "plugs" / "hook.js", "console.log('x');\n")                 # the folder the outside config would list
    (root / ".opencode").mkdir(exist_ok=True) if config != ".opencode" else None
    os.symlink("../out" if config == ".opencode" else "../../out/opencode.json", root / config)
    seen = {}
    for state, make in _outside_states(tmp_path).items():
        make()
        if state == "there":
            _write(tmp_path / "out" / "opencode.json", '{"plugins": ["../plugs"]}\n')
        code, doc, js, text = _grade(root)
        seen[state] = (code, js, text)
        assert "hook.js" not in js and "hook.js" not in text, state
    first = seen["there"]
    assert all(got == first for got in seen.values())
