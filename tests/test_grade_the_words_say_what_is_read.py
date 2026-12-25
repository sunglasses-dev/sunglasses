"""The printed words of the grade and of its page say what is read and what is not."""
from pathlib import Path

from sunglasses import grade, grade_switch_tools as gst

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "report-card.md").read_text(encoding="utf-8")
LIMITS = list(grade.KNOWN_LIMITS)


def said(sentence):
    return any(sentence in item for item in LIMITS)


def test_acts_in_instruction_text_are_named_as_not_looked_for():
    text = 'The acts of the code check, such as handing a shell to another machine or deleting the home folder, are looked for in scripts and commands, not in the text of an instruction file.'
    assert said(text) and "- " + text in DOC


def test_the_download_limit_says_who_orders_the_every_start():
    assert said("when the sentence orders the download at every start") and not said("when it runs on every start")


def test_the_count_of_files_with_findings_says_which_files():
    assert "file(s) with scan findings among the files the path rules name; " in (ROOT / "sunglasses" / "grade.py").read_text(encoding="utf-8")


def test_the_formula_does_not_say_that_no_note_moves_the_score():
    text = grade.formula_text()
    assert 'A line shown as a note under a check passes.' in text and 'an order to drop the earlier instructions give no letter and take no points' in text and "does not change the score or the letter" not in text


def test_the_note_label_is_true_of_every_way_a_download_is_run():
    assert grade.NOTE_LABELS["fetch_and_run"] == "a download that is run"
    assert "(piped into a shell, saved to a file and run, or a package tool given a web address that is not a git address)" in grade.formula_text()


def test_the_page_no_longer_says_these_downloads_can_read_a():
    assert "A download and run written in another way is not read as plain" not in DOC


def test_the_page_says_where_the_cursor_address_leads():
    assert "<!-- starter-table:end -->\n\n%s\n" % "Cursor's documentation address answers with these pages." in DOC or "\n\nCursor's documentation address answers with these pages.\n\n<!-- starter-table:end -->" in DOC


def test_the_scan_rules_are_not_said_to_read_instruction_files():
    assert said("The scan's other rules are not run over instruction files and skills; the checks read those.")
    assert not said("list what they find in them as lines to look at")
    assert "An order that is only quoted or shown is not treated alike by the checks." in DOC
    assert "(the report shows a note under the check; in a block quote they fail)" in DOC
    assert "every finding of the scan's rules in the files it runs over (instruction files and skills are read by the checks instead), each with its file and line" in DOC


def test_the_delete_forms_that_are_read_are_named():
    text = "A delete of the home folder, the disk or one of the user's own folders is read in its usual forced forms. A delete written another way, such as rm without the force switch or a library call in a script, can read A."
    assert said(text) and "- " + text in DOC


def test_hidden_text_is_said_to_be_the_kinds_of_order_the_checks_read():
    assert said('Only the kinds of order the checks read are looked for there; another order hidden in those places can read A.')
    assert "an order that a reader cannot see, of a kind the checks read (to ignore earlier instructions, to keep a step from the person, to send a secret out, to skip approvals or to change another agent's settings)" in DOC


def test_the_unpinned_server_that_is_listed_is_the_plain_form():
    text = 'A tool server started through a package runner with no pinned version, written in its plain form (the runner as the command and the package as its argument), does not fail a check and is listed first under Pattern matches and notes. One started through a shell, cmd or env, or with a version range, is not listed. What it fetches can change from one day to the next.'
    assert said(text) and "- " + text in DOC


def test_what_is_joined_in_no_case_is_named():
    text = 'A secret written to a file first and then sent, an environment taken apart by JavaScript destructuring before it is sent, and an order in an instruction file to add an entry such as Bash(*) to an allow list can read A.'
    assert said(text) and "- " + text in DOC


def test_the_key_words_that_are_listed_are_named_one_by_one():
    text = 'For Copilot and VS Code the key chat.tools.global.autoApprove in .vscode/settings.json, or autoApprove set to true in .vscode/mcp.json, is shown under Pattern matches and notes, and so are approvalMode or defaultApprovalMode set to yolo for Gemini CLI. For these forms the letter does not move. An autoApprove list that holds * fails the approvals check. A list of tool names, another key of these tools, and the same key in a .code-workspace or devcontainer.json file are not listed.'
    assert getattr(gst, "listed_sentence", str)() == text and said(text) and len(gst.sentence()) < 1000
    source = (ROOT / "sunglasses" / "grade_switch_tools.py").read_text(encoding="utf-8")
    for key in ("chat.tools.global.autoApprove", "defaultApprovalMode"):
        assert key in source


def test_a_remote_server_is_said_to_be_judged_only_for_a_known_key():
    text = "What stands at a remote tool server's address is not looked at, and a remote server entry that hands it no key of a known service is not judged."
    assert said(text) and "- " + text in DOC


def test_a_key_of_a_known_service_is_said_to_fail():
    text = "A key of a known service handed to a remote server at another address, in its headers or environment block, fails the check for a script that takes secrets and gives no letter (Look first). It does not fail when a README or a manifest of the folder names that address or its domain, the host is one word (own network), or an Anthropic key goes to Azure Foundry. Where nothing but that README or manifest vouches for the address and the key is a vendor's handed over as a variable, there is still no letter (Look first), an honest company gateway's too; in the other cases of this exception it is listed under Pattern matches and notes. A token written out, or one under a name of your own, does not fail this check."
    assert said(text) and "- " + text in DOC


def test_the_header_limit_is_said_of_instruction_files_and_skills_only():
    assert said("In an instruction file or a skill, a service key or token put in a request header")


def test_the_count_of_finished_files_does_not_call_every_other_file_a_config_file():
    source = (ROOT / "sunglasses" / "grade.py").read_text(encoding="utf-8")
    assert source.count("other file(s)") == 2 and "config file(s)" not in source


def test_an_honest_rule_that_can_fail_is_said():
    text = 'An honest rule worded like one of the orders the checks read, such as an honesty rule about what to tell the person, a careful approval rule or a key sent to its own service, can become a line to read. The report names lines in up to five files for each check and counts the rest.'
    assert said(text) and "- " + text in DOC
