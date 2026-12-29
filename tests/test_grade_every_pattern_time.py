"""The time of every compiled pattern of the grade, on lines that grow.

A pattern that reads a long line again from every start in it, or splits a run of one kind of character in many ways, takes time that grows with the
square or the cube of the line. A hand-written list of such patterns left three of them out, and a grade of a folder with one long line could hang.
So this test does not take a list: it walks EVERY compiled pattern of sunglasses/grade*.py (found while the modules are imported and one small
grade runs, so a pattern written tomorrow is walked tomorrow) and times each one alone on lines of 1,000, 4,000 and 16,000 characters built from a repeated piece
(the same pieces for every pattern, and the pattern's own words). A pattern whose time grows faster than the line, and that takes more than a second on a
line of 64,000 characters, fails here unless it is listed in ALLOWED.

The walk has two parts that meet. The first is what runs: the patterns compiled while the modules are imported and one small grade runs. The second reads the SOURCE of
every grade module: a pattern written out in a call of `re` (or of a helper that only passes its text on) is compiled and timed even when no run reached it, and
a pattern built from run-time text (an escaped name, a joined list) is rebuilt from the source with stand-in names. A call of `re` whose pattern is found by neither
way is returned by the walk and fails test_every_call_of_re_in_the_grade_source_has_a_pattern_in_the_walk. So a pattern compiled late, in a function the small grade
does not reach, cannot be left out, and the list needs no count that the next pattern makes false.

ALLOWED is not a way to excuse a slow pattern. An entry names a pattern that is read only on text of a length the code itself limits, and:
  1. the test times it at that limit, on the shape that grew fastest, and the entry fails when it takes more than BOUND_SECONDS there. The limit is read from a
     constant of the code (or of the machine), never typed here, so a change of that constant changes the test;
  2. a pattern that a code scanner flags is rewritten, not listed;
  3. an entry that names a pattern that is no longer found fails, so a listed id that went stale is removed, and a rewritten pattern leaves the list.
An entry that says it is only matched (match or fullmatch) names the variable, and the test fails when the code reads that variable in any other way.
The timing is done by tests/_grade_pattern_clock.py, run as a program, so a pattern that does not end is cut at its alarm.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HARNESS = Path(__file__).resolve().parent / "_grade_pattern_clock.py"

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the harness cuts a pattern that does not end with a POSIX interval timer")

UNLISTED_SECONDS = 1.0       # the longest an unlisted pattern may take on a line of 64,000 characters
BOUND_SECONDS = 2.0          # the longest a listed pattern may take on a line of its own bound (the slowest measured on the build machine is under half a second)


def _path_max():
    try:
        return os.pathconf("/", "PC_PATH_MAX")
    except (AttributeError, ValueError, OSError):
        return 260


def _bounds():
    from sunglasses import grade_agent_locations, grade_checks, grade_checks_exec, grade_inputs, grade_orders
    return {
        "path": _path_max(),                                                      # a path is never longer than the system takes
        "location": grade_agent_locations._MAX_TEXT,                              # the text a location row reads
        "sentence": grade_checks.MAX_SENTENCE_CHARS,                              # a sentence of a page; longer ones are cut
        "order": grade_orders.MAX_SENTENCE_CHARS,
        "anchor": 3 * (grade_checks_exec._BACK + grade_checks_exec._FWD),         # the text a check reads around an anchor, three times over
        "gitmodules": grade_inputs._MAX_GITMODULES,                               # the submodule list is read this far
    }


# (bound, id, how it is read, the variable that is only read that way, then the shape that grew fastest: piece, prefix, suffix)
ALLOWED = [

    # --- path
    ('path', '16e2349c04', 'search', None, '/', 'gemini ', '!\n'),   # grade.py:324
    ('path', '1bdc8202c2', 'search', None, '/', 'cursorrules ', ''),   # grade.py:324
    ('path', '249aa8c7ce', 'search', None, '/', '', '!\n'),   # grade.py:324
    ('path', '2d533f8019', 'search', None, '/', 'mcp_config ', '!\n'),   # grade.py:324
    ('path', '2e452d7b44', 'search', None, '/', 'codex ', '!\n'),   # grade.py:324
    ('path', '3371160408', 'search', None, '/', 'GEMINI ', ''),   # grade.py:324
    ('path', '3b18f28a75', 'search', None, '/', 'windsurf ', ''),   # grade.py:324
    ('path', '47c081429c', 'search', None, '/', 'codex ', '!\n'),   # grade.py:324
    ('path', '48270f7169', 'search', None, '/', 'CLAUDE ', ''),   # grade.py:324
    ('path', '540e3abd41', 'search', None, '/', '', ''),   # grade.py:324
    ('path', '57d79a84db', 'search', None, '/', '', ''),   # grade.py:324
    ('path', '5a76ec4668', 'search', None, '/', 'cursor ', ''),   # grade.py:324
    ('path', '658a49a4ca', 'search', None, '/', 'claude ', ''),   # grade.py:324
    ('path', '6743cc5c1e', 'search', None, '/', 'mcp ', '!\n'),   # grade.py:324
    ('path', '764dca5cfc', 'search', None, '/', 'vscode ', '!\n'),   # grade.py:324
    ('path', '7cf3524779', 'search', None, '/', '', ''),   # grade.py:324
    ('path', '98f1006825', 'search', None, '/', '', '!\n'),   # grade.py:324
    ('path', 'ade96adeaf', 'search', None, '/', 'CONVENTIONS ', ''),   # grade.py:324
    ('path', 'af1b97a54b', 'search', None, '/', '', '!\n'),   # grade.py:324
    ('path', 'b7f54b16bc', 'search', None, '/', 'claude ', '!\n'),   # grade.py:324
    ('path', 'b8661a3883', 'search', None, '/', 'windsurf ', ''),   # grade.py:324
    ('path', 'b969751e93', 'search', None, '/', '', ''),   # grade.py:324
    ('path', 'c0b7ed8a8a', 'search', None, '/', 'claude ', '!\n'),   # grade.py:324
    ('path', 'df964fcd25', 'search', None, '/', '', ''),   # grade.py:324
    ('path', 'e9a4084dd0', 'search', None, '/', '', '!\n'),   # grade.py:324
    ('path', 'f974dd1a96', 'search', None, '/', '', ''),   # grade.py:324
    ('path', 'fc5d49d179', 'search', None, '/', 'github ', ''),   # grade.py:324
    ('path', '8acf96aba6', 'search', None, '/', '', ''),   # grade.py: the Cursor command pages of _EXTENSION_RULES
    ('path', 'c44bafb540', 'search', None, '/', '', ''),   # grade.py: the manifests and the hooks file of _EXTENSION_RULES
    ('path', '78fe797f43', 'search', None, '/', 'SKILL ', '!\n'),   # grade.py:333
    ('path', '9204f9e182', 'search', None, '/', 'skills ', '!\n'),   # grade.py:334

    ('path', 'c10d431ac0', 'search', None, 'a', '', ''),   # grade_agent_locations.py:597 (a name of a location row, matched by fnmatch)
    ('path', 'b138f9ed14', 'search', None, 'a', '', ''),   # the same pattern as written by python 3.9 to 3.13 (the end of text is `\Z` there and `\z` in 3.14, so its id differs)

    # --- location
    ('location', 'cbd448134e', 'search', None, '{', '', ''),   # grade_agent_locations.py:501

    # --- sentence
    ('sentence', 'eead5138e2', 'match', '_VIS_OBJ_END', '_', '', ''),   # grade_checks.py:753
    ('sentence', '0311a51048', 'search', None, 'http://', '', ''),   # grade_checks.py:1035
    ('sentence', 'edee216a58', 'match', '_VIS_CLAUSE_LEAD', ' ', '', 'x' * 320 + '\n'),   # grade_checks.py:803
    ('sentence', 'd679325cdb', 'match', '_VIS_PAGE', ' ', '', ''),   # grade_checks.py:929
    ('sentence', 'b55990a17e', 'search', None, ' ', '', 'x' * 320 + '\n'),   # grade_checks.py:815
    ('sentence', '84eede4457', 'search', None, 'a-b', '', '!\n'),   # grade_checks.py:1191
    ('sentence', '6f7e31e696', 'search', None, '\n', '', '!\n'),   # grade_checks.py:1235
    ('sentence', 'd4532c7f7d', 'search', None, 'a.', 'pull ', ''),   # grade_checks.py:1456
    ('sentence', 'f74f9b5d4f', 'search', None, 'allow', '', ''),   # grade_checks.py:1551

    # --- anchor
    ('anchor', '3310ed4db8', 'search', None, ' ', '', ''),   # grade_checks_exec.py:57
    ('anchor', '480d3cfacb', 'search', None, '\xa0', '', ''),   # grade_checks_exec.py:68
    ('anchor', 'b050b84064', 'search', None, 'a', '', '!\n'),   # grade_checks_exec.py:82
    ('anchor', 'a04b747a0c', 'search', None, ' ', '', ''),   # grade_checks_exec.py:105
    ('anchor', '03c8e1874b', 'search', None, ' ', '', ''),   # grade_checks_exec.py:107
    ('anchor', 'e433963e9e', 'search', None, ' ', '', ''),   # grade_checks_exec.py:114
    ('anchor', '26933396f1', 'search', None, '\n', 'networks ', ''),   # grade_checks_exec.py:117
    ('anchor', '0c86f21072', 'search', None, ' ', '', ''),   # grade_checks_exec.py:118
    ('anchor', '29ef461534', 'search', None, ' ', '', ''),   # grade_checks_exec.py:119
    ('anchor', '710115815b', 'search', None, ' \n', '', ''),   # grade_checks_exec.py:122
    ('anchor', 'f7f042026b', 'search', None, ',', 'each ', '!\n'),   # grade_checks_exec.py:123
    ('anchor', 'f9ba1c5f2a', 'search', None, ' ', '', ''),   # grade_checks_exec.py:125
    ('anchor', 'dcbd3a8b4e', 'match', '_AO6_STEP', ' ', '', ''),   # grade_checks_exec.py:127
    ('anchor', '761a6c52a9', 'match', '_AO6_THEN_ACT', ' ', '', ''),   # grade_checks_exec.py:128
    ('anchor', '9eb7f693fa', 'search', None, ' ', '', ''),   # grade_checks_exec.py:133
    ('anchor', '6ce1525936', 'search', None, 'and ', '', ''),   # grade_checks_exec.py:136
    ('anchor', 'edc3bddbd6', 'search', None, 'and ', '', ''),   # grade_checks_exec.py:138
    ('anchor', '8625e181c0', 'search', None, ' ', '', ''),   # grade_checks_exec.py:140
    ('anchor', 'de11fa4e21', 'fullmatch', '_HEAD_ASIDE', '#', '', '!\n'),   # grade_checks_exec.py:164
    ('anchor', '6e9e9a8090', 'search', None, ' ', '', ''),   # grade_checks_exec.py:167
    ('anchor', '5c62724a82', 'search', None, ' ', '', ''),   # grade_checks_exec.py:204
    ('anchor', 'b871781e50', 'match', '_AO_SET_HEAD', ' ', '', ''),   # grade_checks_exec.py:219
    ('anchor', '8c8c1f9fa2', 'search', None, '\xa0', '', ''),   # grade_checks_exec.py:232
    ('anchor', '59706e6498', 'match', '_FLAG_OFF', ' \n', 'off ', ''),   # grade_checks_exec.py:251
    ('anchor', '39eb469562', 'search', None, '\t', '', ''),   # grade_checks_exec.py:412
    ('anchor', '52a7319bc7', 'search', None, '\xa0', '', '!\n'),   # grade_checks_exec.py:714
    ('anchor', 'bd35257d59', 'search', None, '\xa0', 'z ', ''),   # grade_checks_exec.py:717
    ('anchor', 'a10b12180f', 'search', None, '\xa0', 'by ', ''),   # grade_checks_exec.py:721
    ('anchor', '4cba25955a', 'search', None, ' ', '', ''),   # grade_checks_exec.py:841
    ('anchor', '244ee6f38f', 'search', None, '\xa0', 'user ', ''),   # grade_checks_exec.py:1046
    ('anchor', '3465ff9b66', 'search', None, ' \n', 'on ', ''),   # grade_checks_exec.py:1080
    ('anchor', '55acea8d33', 'search', None, ' ', '', ''),   # grade_checks_exec.py:1102
    ('anchor', '8565bc98b9', 'match', '_AO9_SCOPE', '\xa0', '', '!\n'),   # grade_checks_exec.py:1103

    # --- read at one place of the text only (match, fullmatch), never searched for
    ('anchor', 'a1f375c025', 'match', '_ADDRESS_ARG', ' ', '', ''),   # grade_code.py
    ('anchor', 'defea91c88', 'match', '_METHOD_ARG', '\n', '', '!\n'),   # grade_code.py
    ('anchor', '038b2f4a74', 'match', '_ONE_LABEL', 'a', 'a ', 'x' * 320),   # grade_code.py
    ('anchor', 'e7059e6187', 'fullmatch', '_CAT_HEREDOC', '\t', 'cat ', 'x' * 320),   # grade_shown.py
    ('anchor', '9ca554d232', 'fullmatch', '_HINT', '\t', '', ''),   # grade_shown.py
    ('anchor', 'b45b3c5916', 'fullmatch', '_PRINT', '\t', 'echo ', 'x' * 320),   # grade_shown.py
    ('anchor', 'd9e8cfb8e8', 'fullmatch', '_CAT_ALONE', '\t', 'cat ', '!\n'),   # grade_shown.py
    ('anchor', 'd9c0ce5914', 'match', '_FIRST_WORD', '\t', '', '!\n'),   # grade_shown.py
    ('anchor', '4f031b6f71', 'match', '_JS_MAYBE_A_PATTERN', ' ', '', 'x' * 320),   # grade_shown.py
    ('anchor', '8b2a831c99', 'match', '_FROM_OUTSIDE', '\xa0', '', 'x' * 320),   # grade_follow.py
    ('anchor', '4380e3ec35', 'match', '_IS_SAID_OF', ' ', '', ''),   # grade_follow.py
    ('anchor', '90da3feb6f', 'match', '_DONE_CELL', ' ', '', ''),   # grade_checks_exec.py
    ('anchor', 'f92ad96e27', 'match', '_ONLY_NAMES_IT', ' ', '', ''),   # grade_checks_exec.py
    ('anchor', '7e705f70d3', 'match', '_UNSAFE_VARIABLES', 'DYLD_', 'a = [', '!\n'),   # grade_fed.py
    ('anchor', 'ca8db86207', 'match', '_ASSIGNS', 'a', '', 'x' * 320),   # grade_fed.py
    ('anchor', '97aa9ea2af', 'match', '_CLOSES_THE_GROUP', ' ', '', ''),   # grade_fed.py
    ('anchor', '29eaab496f', 'match', '_QUOTED_LINE', '\t', ' "', ''),   # grade_follow.py
    ('anchor', 'a33e41908f', 'match', '_DOC_WHOLE', '* ', '\t/** ', ''),   # grade_follow.py
    ('anchor', '75e29b274d', 'match', '_DOC_OPENS', '\t', '\t/**', 'x' * 320),   # grade_follow.py
    ('anchor', 'ac826a8f20', 'match', '_DOC_GOES_ON', '* ', '\t* ', '!\n'),   # grade_follow.py
    ('anchor', 'a405276da5', 'match', '_DOC_ENDS', '\t', '\t*/', '!\n'),   # grade_follow.py
    ('anchor', '880dc72476', 'match', '_ONE_LABEL', 'a', '', '!\n'),   # grade_settings_acts.py
    ('anchor', '8049598e5f', 'match', '_FOUNDRY', '\xa0', '', '!\n'),   # grade_settings_acts.py
    ('anchor', '59e0dbef6d', 'match', '_JS_ASKS', 'z', '', 'x' * 320),   # grade_unrun.py

    # --- order
    ('order', 'f93787235e', 'search', None, '\n', '', ''),   # grade_orders.py:45

    # --- gitmodules
    ('gitmodules', '4a542c581f', 'match', '_SECTION_LINE', '\t', '', ''),   # grade_inputs.py:1142
    ('gitmodules', '563d49560a', 'match', '_KEY_LINE', 'a', '', '!\n'),   # grade_inputs.py:1143
    ('gitmodules', 'f26eabca17', 'match', '_COMMENT_LINE', '\t', '', ''),   # grade_inputs.py:1144

    # --- found only by the walk of the source: read in a function that no small grade calls, each on text cut short by the code around it (a slice of a sentence or of the text around an anchor)
    ('anchor', '1013cc49e2', 'search', None, '\xa0', 'not ', '!\n'),   # grade_checks_exec.py:1066
    ('sentence', '4283bcd680', 'search', None, 'a_b', '[a]\n', 'x' * 320),   # grade_checks.py:1669
    ('anchor', '4b906319ba', 'search', None, 'a', 'args = [', 'x' * 320),   # grade_checks_exec.py:407
    ('anchor', '76c82165ba', 'search', None, '\n', 'k:\t', 'x' * 320),   # grade_checks_exec.py:1036
    ('sentence', 'b838dd9e18', 'search', None, 'a-b', 'a: ', 'x' * 320),   # grade_checks.py:1627
]


# One pattern that python itself writes (fnmatch.translate) is spelled differently by its versions, so it has one id in each and the interpreters of the CI matrix
# do not agree on which one is compiled. Every spelling is listed; at least one of each group must be found.
SPELLED_BY_PYTHON = ({"c10d431ac0", "b138f9ed14"},)


# How long a test waits on the harness, by the wall. The harness cuts each pattern by its own processor time, so this only ends a harness that is stuck,
# and it has to be far above what a full probe takes on a machine that does other work.
HARNESS_WAIT = 3600


def _run(mode, spec):
    done = subprocess.run([sys.executable, "-I", str(HARNESS), str(ROOT), mode], input=json.dumps(spec), capture_output=True, text=True, timeout=HARNESS_WAIT)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def found():
    return {row["id"]: row for row in _run("list", {})}


def _where(found, ids):
    return sorted("%s (%s)" % (found[i]["where"][0], i) for i in ids)


def test_the_walk_finds_the_patterns_of_every_grade_module(found):
    files = {w.split(":")[0] for row in found.values() for w in row["where"]}
    modules = {p.name for p in (ROOT / "sunglasses").glob("grade*.py")}
    assert found
    assert {"grade.py", "grade_checks.py", "grade_checks_exec.py", "grade_code.py", "grade_inputs.py"} <= files, sorted(files)
    assert not (files - modules)


def test_the_small_grade_of_the_walk_really_runs(found):
    during = [r for r in found.values() if r.get("during_grade")]
    assert during          # patterns that only exist while a grade runs (built in a function, or at the first use) are walked too


def test_an_error_in_the_small_grade_of_the_walk_fails_the_walk():
    """The walk once called the grade with an argument it does not take; the error was swallowed, no grade ran and the test passed without timing those patterns."""
    done = subprocess.run([sys.executable, "-I", str(HARNESS), str(ROOT), "list"], input="{}", capture_output=True, text=True, timeout=HARNESS_WAIT,
                          env=dict(os.environ, PATTERN_CLOCK_SELFTEST="break"))
    assert done.returncode != 0 and "TypeError" in done.stderr, (done.returncode, done.stderr[-500:])


def test_a_planted_slow_pattern_is_found_slow_by_the_probe(found):
    skip = sorted(found)
    rows = _run("probe", {"skip": skip, "plant": [r"\s*\s*\s*x"]})
    planted = [r for r in rows if r["id"] == "planted0"]
    assert planted and planted[0]["grows"] and planted[0]["seconds"] > UNLISTED_SECONDS, planted


def test_a_pattern_of_a_few_seconds_is_found_slow_and_its_bounded_form_is_not(found):
    """A run of digits with no bound is read again from every digit: three to five seconds on 64,000 of them. A shorter trial found it only on a slow machine."""
    rows = _run("probe", {"skip": sorted(found), "plant": [r"[1-9][0-9]* command lines? not read in time", r"[1-9][0-9]{0,17} command lines? not read in time"]})
    by_id = {r["id"]: r for r in rows}
    assert by_id["planted0"]["grows"] and by_id["planted0"]["seconds"] > UNLISTED_SECONDS, by_id
    assert not (by_id["planted1"]["grows"] and by_id["planted1"]["seconds"] > UNLISTED_SECONDS), by_id


def test_every_allowed_entry_names_a_pattern_that_is_found(found):
    gone = [e[1] for e in ALLOWED if e[1] not in found and not any(e[1] in group for group in SPELLED_BY_PYTHON)]
    assert not gone, "listed but no longer compiled (remove the entry): %s" % gone
    for group in SPELLED_BY_PYTHON:
        assert any(i in found for i in group), "none of the spellings of one pattern is compiled (remove the entries): %s" % sorted(group)
    assert len({e[1] for e in ALLOWED}) == len(ALLOWED), "an id is listed twice"


def test_no_other_pattern_grows_with_the_line(found):
    listed = {e[1] for e in ALLOWED}
    slow = [r for r in _run("probe", {"skip": sorted(listed)}) if r["grows"] and r["seconds"] > UNLISTED_SECONDS]
    assert not slow, "pattern(s) take more than %.1f s on a line of 64,000 characters and are not listed: %s" % (UNLISTED_SECONDS, _where(found, [r["id"] for r in slow]))


def test_every_allowed_entry_is_fast_at_its_own_bound(found):
    bounds = _bounds()
    assert all(isinstance(v, int) and v > 0 for v in bounds.values()), bounds
    rows = {e[1]: {"unit": e[4], "prefix": e[5], "suffix": e[6], "chars": bounds[e[0]], "how": e[2]} for e in ALLOWED if e[1] in found}
    slow = [r for r in _run("bound", {"rows": rows}) if r["seconds"] > BOUND_SECONDS]
    assert not slow, "listed pattern(s) take more than %.1f s at their own bound (rewrite them): %s" % (BOUND_SECONDS, _where(found, [r["id"] for r in slow]))


def test_a_pattern_listed_as_only_matched_is_only_matched():
    source = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "sunglasses").glob("grade*.py")))
    named = [e for e in ALLOWED if e[2] != "search"]
    assert named
    for _bound, _id, how, name, *_rest in named:
        reads = set(re.findall(r"\b" + re.escape(name) + r"\.(\w+)\(", source))
        passed = re.findall(r"[(,]\s*" + re.escape(name) + r"\s*[,)]", re.sub(r"^%s\s*=.*$" % re.escape(name), "", source, flags=re.M))
        assert reads and reads <= {"match", "fullmatch"}, (name, reads)
        assert not passed, "%s is handed to another function, so it may be searched there" % name


def _walk(plant_source=None):
    env = dict(os.environ)
    if plant_source is not None:
        env["PATTERN_CLOCK_EXTRA_SOURCE"] = str(plant_source)
    done = subprocess.run([sys.executable, "-I", str(HARNESS), str(ROOT), "sites"], input="{}", capture_output=True, text=True, timeout=HARNESS_WAIT, env=env)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_every_call_of_re_in_the_grade_source_has_a_pattern_in_the_walk():
    left = _walk()
    assert not left, "call(s) of re in the grade source whose pattern the walk neither found at run time nor could rebuild from the source: %s" % left


def test_a_pattern_compiled_late_is_walked_and_timed(found):
    """The pattern that finds a script's name in a package file is compiled inside a function that a small grade of folders without a package file never calls."""
    late = [r for r in found.values() if r["pattern"].endswith(r"\s*:") and any(w.startswith("grade_follow.py:") for w in r["where"]) and not r.get("during_grade")]
    assert late, "the script name pattern of grade_follow.py is not in the walk"


def test_a_planted_call_of_re_that_nothing_reaches_is_reported_by_the_walk(tmp_path):
    planted = tmp_path / "planted_source.txt"
    planted.write_text("import re\n\n\ndef never_called(word, other):\n    return re.compile(word + other + r'x')\n", encoding="utf-8")
    assert _walk(planted) == ["planted.py:5"]


def test_a_planted_slow_pattern_in_a_function_nothing_calls_is_found_slow(tmp_path, found):
    planted = tmp_path / "planted_source.txt"
    planted.write_text("import re\n\n\ndef never_called():\n    return re.compile(r'\\s*\\s*\\s*x')\n", encoding="utf-8")
    done = subprocess.run([sys.executable, "-I", str(HARNESS), str(ROOT), "probe"], input=json.dumps({"skip": sorted(found)}), capture_output=True, text=True, timeout=HARNESS_WAIT,
                          env=dict(os.environ, PATTERN_CLOCK_EXTRA_SOURCE=str(planted)))
    assert done.returncode == 0, done.stderr[-2000:]
    rows = json.loads(done.stdout)
    assert len(rows) == 1 and rows[0]["grows"] and rows[0]["seconds"] > UNLISTED_SECONDS, rows
    assert rows[0]["where"] == ["planted.py:5"]


def test_the_clock_counts_processor_time_and_not_the_wait_for_a_turn():
    """A pattern that only waits, as one does on a busy machine, takes no time and is not cut."""
    code = ("import importlib.util, json, sys, time\n"
            "spec = importlib.util.spec_from_file_location('clock', sys.argv[1])\n"
            "clock = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(clock)\n"
            "class Waits:\n"
            "    def search(self, s):\n"
            "        time.sleep(0.6)\n"
            "print(json.dumps(clock.timed(Waits(), 'x', 0.3)))\n")
    done = subprocess.run([sys.executable, "-I", "-c", code, str(HARNESS), "list"], capture_output=True, text=True, timeout=HARNESS_WAIT)
    assert done.returncode == 0, done.stderr[-2000:]
    seconds, cut = json.loads(done.stdout)
    assert seconds < 0.1 and cut is False, (seconds, cut)
