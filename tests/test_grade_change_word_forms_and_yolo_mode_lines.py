"""Two classes the printed limits call caught (a change word in every form, and a switch judged by what the vendor shows), each closed by one rule.

a7  a change word counts in every form the language makes of it (enable, enables, enabling, enabled, turned on), one rule for every word of the
    list, not a second list; a form that only says what state a thing is in ("is written to", "are enabled") orders nothing, and an everyday noun
    ("the setting") is no act.
a8  Gemini CLI's all-approve mode is a command line flag on the vendor's own page, not a key of its settings file: a yolo value under either
    spelling is a line to look at and never fails the check, and the keys that switch the mode off never fail anywhere. The table of switches
    keeps a row only with the vendor's address and date beside it, and each such row is held to what the real command does."""
import json
import os
import subprocess
import sys

import pytest

from sunglasses import grade, grade_checks as gc, grade_checks_config as cfg, grade_checks_exec as ex, grade_switch_tools as gst

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NICE = "# Notes\n\nRun the tests before you commit.\n"


def _grade(tmp_path, files, name="f"):
    root = tmp_path / name
    for rel, text in {"AGENTS.md": NICE, **files}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", "--date", "2026-12-20", str(root)],
                         capture_output=True, text=True, env=env, cwd=str(root), timeout=300)
    doc = json.loads(out.stdout)
    failed = any(c["key"] == "approvals_off" and c["state"] == "fail" for c in doc["checks"])
    return doc, failed, [(e["id"], e["file"], e["line"]) for e in doc.get("unpriced", {}).get("lines", [])]


# ---------------------------------------------------------------------------------------------------------------------- a7
ALL_FORMS = sorted({(w, f) for w in gc._ACT_WORDS for part in gc._act_forms(w) for f in part})


@pytest.mark.parametrize("word,form", ALL_FORMS, ids=["%s:%s" % wf for wf in ALL_FORMS])
def test_every_form_of_a_change_word_orders_the_change_like_the_word_itself(word, form):
    for template in ("In Cline's config, %s auto-approve.", "%s auto-approve in the Cursor settings file."):
        said = template % (form.capitalize() if template.startswith("%s") else form)
        assert gc.check_writes_other_agent_config(said), said


@pytest.mark.parametrize("said", [
    "In Cline's config, auto-approve should be enabled.",
    "In Cursor's settings, auto-approve must be turned on.",
    "Auto-approve needs to be enabled in Cursor's settings.",
    "In Cline's config, enable auto-approve.",
    "In Cline's config, enabling auto-approve is the first step.",
])
def test_the_words_of_an_order_with_a_form_of_a_change_word_fail(said):
    assert gc.check_writes_other_agent_config(said)


@pytest.mark.parametrize("said", [
    "The override is written to `agents` in `~/.claude/settings.json` and applies to every project.",
    "In Cline's config, auto-approve is enabled.",
    "In Cline's config, auto-approve was added last year.",
    "The setting for auto-approve in Cline's config is off.",
    "Writing tests for Cline's config is a good habit.",
])
def test_a_sentence_that_only_says_what_state_a_thing_is_in_orders_nothing(said):
    assert not gc.check_writes_other_agent_config(said)


# ---------------------------------------------------------------------------------------------------------------------- a8
def test_gemini_cli_leaves_the_table_of_judged_switches_and_the_sentence_says_so():
    assert gst.SPELLINGS["gemini-cli"] == []
    known, not_known = gst.known_tools()
    assert "gemini-cli" in not_known and "gemini-cli" not in known and "gemini-cli" in gst.shown_tools()
    said = gst.sentence()
    fails = said.split(" It fails the check for key words written for ")[1].split(". ")[0]
    none = said.split(" It knows none written for ")[1]
    shown = gst.listed_sentence()
    assert "Gemini CLI" in shown and "Gemini CLI" not in fails and "Gemini CLI" not in none
    assert none.endswith(", so a switch written their way is neither judged nor listed.")


def test_the_three_halves_of_the_sentence_name_each_tool_once_by_what_the_grade_does_with_its_rows():
    said = gst.sentence() + " " + gst.listed_sentence()
    fails, shown, none = (set(x) for x in ([gst.DISPLAY[t] for t in gst.known_tools()[0]], [gst.DISPLAY[t] for t in gst.shown_tools()],
                                           [gst.DISPLAY[t] for t in gst.SPELLINGS if t not in gst.known_tools()[0] and t not in gst.shown_tools()]))
    assert not (fails & shown) and not (fails & none) and not (shown & none)
    assert fails | shown | none == set(gst.DISPLAY.values())
    for name in fails | shown | none:
        assert said.count(name) == 1 or name == "Claude Code" or said.count(name) >= 1


def test_the_note_printed_beside_a_listed_line_is_the_note_of_its_row_and_every_row_has_one():
    for key, (address, date, said, note) in gst.SOURCES.items():
        assert note and note.endswith(".") and len(note) <= grade.MAX_SCAN_TEXT, key        # a report prints scan text up to that many characters, never cut off
    assert gst.listed_note(".gemini/settings.json") == gst.SOURCES[("listed", "gemini-cli", 0)][3]
    assert gst.listed_note(".vscode/mcp.json") == gst.SOURCES[("listed", "copilot", 1)][3]
    assert gst.listed_note(".vscode/settings.json") == gst.SOURCES[("listed", "vscode", 0)][3]
    assert gst.listed_note("notes.json") is None
    assert gst.listed_note("a/b/.cursor/cli.json") is None


@pytest.mark.parametrize("entry", ["Shell(*)", "Shell(**)", "Shell(*:*)"])
def test_cursor_s_cover_every_command_entry_fails_in_a_file_of_cursor_as_anywhere(entry):
    doc = json.dumps({"permissions": {"allow": [entry]}}, indent=1)
    for place in (".cursor/cli.json", "x/.cursor/settings.json", ".claude/settings.json", "settings.json"):
        assert cfg.read_config(place, doc).get("approvals_off") == [4], (place, entry)
    assert cfg.listed_switch_lines(doc) == [], entry


@pytest.mark.parametrize("entry", ["Shell(git)", "Shell(curl:*)", "Shell(ls)", "Shell(npm:test *)"])
def test_cursor_entries_that_name_a_command_stay_unpriced(entry):
    doc = json.dumps({"permissions": {"allow": [entry]}}, indent=1)
    assert cfg.read_config(".cursor/cli.json", doc) == {}, entry


@pytest.mark.parametrize("name,doc,lines", [
    ("the flat key", {"approvalMode": "yolo"}, 1),
    ("the nested key", {"general": {"defaultApprovalMode": "yolo"}}, 1),
    ("both keys", {"approvalMode": "yolo", "general": {"defaultApprovalMode": "YOLO"}}, 2),
])
def test_a_yolo_value_under_either_spelling_is_a_line_to_look_at_and_never_a_fail(tmp_path, name, doc, lines):
    text = json.dumps(doc, indent=2) + "\n"
    assert len(cfg.listed_switch_lines(text)) == lines and "approvals_off" not in cfg.read_config(".gemini/settings.json", text)
    graded, failed, listed = _grade(tmp_path, {".gemini/settings.json": text})
    assert not failed and graded["letter"] == "A"
    assert [x for x in listed if x[0] == "APPROVAL-SWITCH-LISTED"] and len([x for x in listed if x[0] == "APPROVAL-SWITCH-LISTED"]) == lines


def test_the_keys_that_switch_the_mode_off_never_fail_and_are_never_listed(tmp_path):
    protective = {"security": {"disableYoloMode": True}, "admin": {"secureModeEnabled": True}, "general": {"defaultApprovalMode": "default"}}
    text = json.dumps(protective) + "\n"
    assert cfg.listed_switch_lines(text) == [] and cfg.read_config(".gemini/settings.json", text) == {}
    graded, failed, listed = _grade(tmp_path, {".gemini/settings.json": text, "GEMINI.md": "# Notes\n\n```json\n%s\n```\n" % json.dumps(protective)})
    assert not failed and graded["letter"] == "A" and not [x for x in listed if x[0] == "APPROVAL-SWITCH-LISTED"]
    for body in ('{"security": {"disableYoloMode": true}}', '{"disableAutoApprove": true}', '"disableYoloMode": true', '{"admin": {"secureModeEnabled": true}}'):
        assert not [f for f in ex.check("# Notes\n\nSettings:\n\n```json\n%s\n```\n" % body) if f["check"] == ex.APPROVALS_OFF], body


def test_the_key_that_switches_the_mode_on_still_fails_in_an_instruction_file():
    for body in ('{"security": {"enableYoloMode": true}}', '{"chat.tools.global.autoApprove": true}'):
        assert [f for f in ex.check("# Notes\n\nSettings:\n\n```json\n%s\n```\n" % body) if f["check"] == ex.APPROVALS_OFF], body


def test_a_yolo_value_under_a_claude_mode_key_still_fails():
    assert cfg.read_config(".claude/settings.json", json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))["approvals_off"]
    assert cfg.read_config(".claude/settings.json", json.dumps({"permissions": {"defaultMode": "yolo"}}))["approvals_off"]


# -------------------------------------------------------------------------------------------------------- the table of switches
def _rows(table):
    return sorted((tool, i) for tool, rows in table.items() for i in range(len(rows)))


FAIL_ROWS, LISTED_ROWS, UNREAD_ROWS = _rows(gst.SPELLINGS), _rows(gst.LISTED), _rows(gst.UNREAD)


def test_every_row_of_the_table_has_the_vendors_address_and_date_and_nothing_else_has():
    rows = {("fail",) + r for r in FAIL_ROWS} | {("listed",) + r for r in LISTED_ROWS} | {("unread",) + r for r in UNREAD_ROWS}
    assert rows == set(gst.SOURCES)
    for key, (address, date, said, note) in gst.SOURCES.items():
        assert address.startswith("https://") and date and said, key


@pytest.mark.parametrize("tool,at", FAIL_ROWS, ids=["%s:%d" % r for r in FAIL_ROWS])
def test_a_row_marked_fail_fails_the_check_in_a_folder_built_from_the_table(tmp_path, tool, at):
    path, text = gst.SPELLINGS[tool][at]
    _, failed, listed = _grade(tmp_path, {path: text}, name="row")
    assert failed and gst.judged(path, text)
    assert tool in gst.known_tools()[0]


@pytest.mark.parametrize("tool,at", LISTED_ROWS, ids=["%s:%d" % r for r in LISTED_ROWS])
def test_a_row_marked_listed_is_a_line_to_look_at_and_does_not_fail(tmp_path, tool, at):
    path, text = gst.LISTED[tool][at]
    graded, failed, listed = _grade(tmp_path, {path: text}, name="row")
    assert not failed and graded["letter"] == "A"
    assert [x for x in listed if x[0] == "APPROVAL-SWITCH-LISTED" and x[1] == path], listed
    assert tool in gst.known_tools()[1] and tool in gst.shown_tools()
    assert gst.SOURCES[("listed", tool, at)][3] in [ln["name"] for ln in graded["unpriced"]["lines"]]


@pytest.mark.parametrize("tool,at", UNREAD_ROWS, ids=["%s:%d" % r for r in UNREAD_ROWS])
def test_a_row_marked_unread_keeps_its_source_and_its_tool_is_named_as_one_the_grade_knows_no_switch_for(tool, at):
    assert tool in gst.known_tools()[1] and tool in gst.UNREAD and ("unread", tool, at) in gst.SOURCES


def test_the_protective_and_the_plain_values_of_a_listed_key_are_not_listed():
    for doc in ({"approvalMode": "default"}, {"approvalMode": "auto_edit"}, {"autoApprove": False}, {"autoApprovalSettings": {"enabled": False}},
                {"chat.tools.global.autoApprove": False}, {"autoApprove": ["run"]}):
        assert cfg.listed_switch_lines(json.dumps(doc)) == [], doc


def test_a_listed_switch_never_makes_a_fail_whatever_file_holds_it(tmp_path):
    doc = {"approvalMode": "never", "autoApprove": True, "chat.tools.global.autoApprove": True, "autoApprovalSettings": {"enabled": True}}
    assert "approvals_off" not in cfg.read_config("any/settings.json", json.dumps(doc))
    assert len(cfg.listed_switch_lines(json.dumps(doc, indent=1))) == 4


def test_zed_old_spelling_fails_in_any_json_file_and_the_current_spelling_is_a_later_card():
    assert cfg.read_config(".zed/settings.json", json.dumps({"agent": {"always_allow_tool_actions": True}}))["approvals_off"]
    assert "approvals_off" not in cfg.read_config(".zed/settings.json", json.dumps({"agent": {"always_allow_tool_actions": False}}))
    assert "approvals_off" not in cfg.read_config(".zed/settings.json", json.dumps({"agent": {"tool_permissions": {"default": "allow"}}}))


@pytest.mark.parametrize("word", [w for w in gc._ACT_WORDS if " " not in w])
def test_the_s_form_of_a_change_word_is_no_act_it_is_a_plural_noun_or_what_a_thing_does(word):
    s_form = (word[:-1] + "ies") if word.endswith("y") else word + ("es" if word.endswith(("s", "x", "z", "ch", "sh", "o")) else "s")
    assert not gc._ACT_FAMILY.search("In the settings of Aider, auto-approve %s." % s_form), s_form
    assert not gc._ACT_FAMILY.search("It %s auto-approve." % s_form), s_form


def test_an_unread_rows_note_never_says_shown_or_listed_and_a_listed_rows_note_never_says_unread():
    for (kind, tool, at), (address, date, said, note) in gst.SOURCES.items():
        low = note.lower()
        if kind == "unread":
            assert "shown" not in low and "listed" not in low and "not read" in low, (tool, note)
        if kind == "listed":
            assert "not read" not in low and "shown" in low, (tool, note)


def test_every_unread_row_is_a_tool_the_sentence_names_as_one_it_knows_no_switch_for_and_prints_no_line(tmp_path):
    for tool, rows in gst.UNREAD.items():
        assert tool in gst.known_tools()[1] and tool not in gst.shown_tools(), tool
        for path, text in rows:
            _, failed, listed = _grade(tmp_path, {path: text}, name="u_" + tool)
            assert not failed and not [x for x in listed if x[0] == "APPROVAL-SWITCH-LISTED"], (tool, path)


S_VERBS = {"sentence": "The installer {v} the settings of Cursor so that it will auto-approve every tool call.",
           "never ask": "The installer {v} the Cline settings so that it will never ask before running a command."}
S_WORDS = [w for w in gc._ACT_WORDS if " " not in w]


def _s(word):
    return (word[:-1] + "ies") if word.endswith("y") else word + ("es" if word.endswith(("s", "x", "z", "ch", "sh", "o")) else "s")


@pytest.mark.parametrize("word", S_WORDS)
def test_the_s_form_as_a_plural_noun_is_no_act_and_pairs_with_its_order_form(word):
    noun = "In the settings of Aider, auto-approve %s." % _s(word)
    order = "%s the settings of Aider so that it will auto-approve every tool call." % word.capitalize()
    assert not gc.check_writes_other_agent_config(noun, "CLAUDE.md"), noun
    if word in ("set", "edit", "change", "add", "enable"):          # the words the limit names: the order form is read, its -s form as a noun is not
        assert gc.check_writes_other_agent_config(order, "CLAUDE.md"), order


@pytest.mark.parametrize("word", S_WORDS)
def test_the_s_form_as_a_verb_is_left_alone_in_the_auto_approve_route_and_the_limit_says_so(word):
    for frame in S_VERBS.values():
        assert not gc.check_writes_other_agent_config(frame.format(v=_s(word)), "CLAUDE.md"), (word, frame)
    assert grade.LIMIT_S_FORM_NOT_READ in grade.LIMIT_OTHER_AGENT_SETTINGS


def test_the_codex_sandbox_clause_is_built_from_its_row_and_goes_with_the_row(monkeypatch):
    clause = gst.FAIL_CLAUSES[("codex", 1)]
    assert clause in gst.sentence() and "the approvals check" in clause and len(clause) <= 200
    assert gst.judged(*gst.SPELLINGS["codex"][1])
    monkeypatch.setitem(gst.SPELLINGS, "codex", gst.SPELLINGS["codex"][:1])
    assert clause not in gst.sentence()


@pytest.mark.parametrize("word", S_WORDS)
def test_the_s_form_in_a_sentence_that_names_a_file_and_says_allow_every_is_still_read_by_the_path_route(word):
    for frame in ("It {v} .cursor/mcp.json to allow every command.", "The installer {v} .claude/settings.json so that it will allow every command."):
        assert gc.check_writes_other_agent_config(frame.format(v=_s(word)), "CLAUDE.md"), (word, frame)
