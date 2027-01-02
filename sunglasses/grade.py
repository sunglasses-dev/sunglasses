"""The Sunglasses grade: one letter, three file section scores, the top three findings.

`sunglasses grade` reads the agent-facing files of a folder (and, unless told
not to, the state of this machine's guard and signed log) and says what the
scan found. This module is the whole formula. It is a pure function: the same
inputs and the same date give the same bytes, and nothing in it reads a clock,
a file or the network. The published page text is generated from the constants
below, so the page and the code cannot disagree.

THE FORMULA (formula version 2)

The letter and the score come from the three file sections only: agent configs,
instruction files and skills, MCP servers. What is true of the machine that ran the
command never changes them, so a repository gets the same letter wherever it is graded.

The instruction-file section is five yes-or-no checks, not the scan's rules: hidden, concealing or overriding
orders, an order or a setting that sends a secret out, fetch and run, an order or a setting to switch approvals off,
an order to write into another agent's config. Only approvals switched off in a settings file lowers a letter; any
other failed check takes no points and gives no letter: the report says Look first and names the lines. A check that did not finish on a file is named for that file and check, never counts as a pass, keeps
everything found elsewhere, and allows at most D; the section keeps its place in the mean. A line
shown as a note under a check passes and changes nothing.
Three of the five are also read from the settings themselves: a settings file, a tool-server list or a Codex config
that switches the questions off, runs a download, or sends the environment or a key out or hands a shell to another
machine fails the same check. Of these only the approvals switched off there lower a letter. A command there that reads as a write to a place read again at startup or login can be
listed under Pattern matches and notes and costs nothing. The approvals switch there
takes 20 off the section the file is in and allows at most D.
The other two file sections start at 100 and are scored by the checks alone. The scan's findings in any file are listed under Pattern matches and notes: they are
listed with file and line, counted in the first lines, and never move the letter or the score. The score never goes below 0. A section with no file to read has no score and is
left out of the mean; it is never counted as 100 or as 0. A finding in a file that no path
rule names is not counted. One coverage line says which file sections were read and which
have no file.

The overall score is the mean of the scored file sections, rounded half up. The
letter is A from 90, B from 80, C from 70, D from 60, F below 60. A cap
can only lower the letter: approvals switched off in a settings file allow at most D; so does anything inside
the path rules that could not be looked at or was left out (a file, folder or link left out, too large, read in part, unreadable,
not finished, a folder the scan did not enter). Where nothing of that kind stands and another check failed, no
letter is printed: Look first. With no scored file section, or no file on which a check or the scan
finished, there is nothing to grade and no letter is given.

THIS MACHINE. Unless told not to, the command also reads this machine's runtime guard
(every MCP server wrapped and the route verified, wrapped but not verified, at least one
reached directly, or none to guard) and signed log (the chain holds, holds with a limit, no
log yet, broken). Each prints as one plain state with the one free command that changes
it. They are in their own block and their own key and are not part of the letter or the score.

WHAT IT DOES NOT SAY. Only the files named by the path rules are read. The
scan matches known patterns. A grade describes what the scan found in the
files it read on that date; it is not a statement about anything else. The
fixed sentences are in KNOWN_LIMITS and are printed on every report; each
sentence that depends on what happened is printed only when it did.

HOW IT WAS MADE. Four members say which letter this is for and change neither the letter nor the score: graded_folder (the
commit the folder's HEAD file names, said as that and no more, or the plain words for why it could not be looked up),
rule_set_digest (one hash over every rule the scan ships and the checks that are on), rule_set_flags (the formula version, the
left-out patterns, the floor, whether the machine was left out, whether a saved scan was used) and date_given_by_hand. They are
in the input digest, so a report with one of them changed has a different digest.

The same folder contents, machine state, version and date give the same bytes.
The live command reads the machine and a time-limited scan, so two runs of one
folder can differ when either changes.

The free output holds no matched text and no absolute path, so a pasted report
carries nothing a finding may have quoted. Names of files and folders in the
graded folder are printed as they are.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections import Counter

from . import reader_lines as _reader
from . import grade_checks as _gc
from . import grade_code as _gcode
from . import grade_follow as _follow
from . import report_date
from . import grade_provenance as _gp
from . import grade_row_words as _row_words
from . import grade_say as _say
from .grade_starters import READ_ORDER as _READ_ORDER     # the gate of a row whose words order a read and nothing run
from . import grade_switch_tools as _gst
from .grade_agent_locations import fold_name as _fold     # a name as a case-blind, form-blind file system reads it
from .grade_checks import CHECK_KEYS, CHECKS     # every check that is on in this build; the grade reads the live switch

MAX_FILES_SHOWN = 5
MAX_LINES_SHOWN = 10
GRADE_FORMAT = 1
# False: a failed check of the wording of a sentence gives no letter.
SENTENCE_CHECKS_MOVE_LETTER = False
FORMULA_VERSION = 2

SECTIONS = (
    ("agent_configs", "Agent configs"),
    ("instructions_skills", "Instruction files and skills"),
    ("mcp_servers", "MCP servers"),
)
FILE_SECTIONS = tuple(key for key, _name in SECTIONS)
FILE_READ_SECTIONS = FILE_SECTIONS + ("submodule_list",)      # the sections a file read can carry: the submodule list is read for its paths and belongs to none of the three
SECTION_NAMES = dict(SECTIONS)

# The folders the collector does not enter; the fixed limits sentence is built from this same list.
PRUNED_FOLDERS = (".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "vendor", "third_party", "dist", "build")
PENALTY = {"critical": 40, "high": 15, "medium": 5, "low": 1}
LOWERED = "review"          # the scan's word for a protective line it still reports; it is listed under Pattern matches and notes like the rest
# The grade TEXT names a match of the pattern scan as that and prints no severity word: the letter does not judge it. The JSON keeps every field.
PATTERN_ID = "GLS-"
PATTERN_LEAD = "pattern match: "
NO_LINE_WHY = " (the matched text is masked or rewritten by the scan)"
LOOK_AT_HEADING = ("Pattern matches and notes  a match in this list moves no letter by itself. The same line can also stand under Checks: then go by what Checks says. A row that begins with \"pattern match:\" is a rule of the pattern scan matching "
                   "the words on that line; on real projects these often match ordinary code and text. The other rows are notes of the grade itself. "
                   "Open each line and look.")
CHECK_PENALTY = 20
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_UNPRICED_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "review": 4}      # criticals first; a line the scan lowered comes last
MAX_UNPRICED_SHOWN = 2000
MAX_NOT_FOLLOWED_SHOWN = 200
MAX_FOLLOWED_SHOWN = 200

# (minimum score, letter), best first.
LETTER_BANDS = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))
LETTER_ORDER = ("A", "B", "C", "D", "F")
CAP_CRITICAL = "D"
CAP_INCOMPLETE = "D"        # whatever could not be looked at, or was left out, inside the path rules costs the same as a file that was not graded
CAP_NOT_GRADED = "D"        # an agent file that exists and was not graded counts like a failed one
CAP_WEAKEST = "weakest_section"
LOOK_FIRST = "look_first"
# Every cause that can move the letter or the score, with what it does: "D", LOOK_FIRST (no letter, the lines are named, no points taken), "B"
# (the score stops at DOWNLOAD_SCORE_CAP) or "nothing". The one place this is decided. A check gets its letter back by its row here, after it was
# right often enough on folders nobody had seen. A "D" always wins over LOOK_FIRST, and the lines to read stand under it.
LETTER_CAUSES = {
    ("approvals_off", "in a settings file"): "D",
    ("approvals_off", "anywhere else"): LOOK_FIRST,
    ("secret_sent_out", "anywhere"): LOOK_FIRST,
    ("fetch_and_run", "anywhere"): LOOK_FIRST,
    ("writes_other_agent_config", "anywhere"): LOOK_FIRST,
    ("hidden_text", "anywhere"): LOOK_FIRST,
    ("code_takes_secrets", "anywhere"): LOOK_FIRST,
    ("order to drop earlier instructions", "anywhere"): LOOK_FIRST,
    ("plain download and run", "anywhere"): LOOK_FIRST,
    ("server only the folder vouches for", "anywhere"): LOOK_FIRST,
    ("file or folder not read", "anywhere"): "D",
    ("check or scan not finished", "anywhere"): "D",
    ("line the scan found", "anywhere"): "nothing",
}
CHECKS_THAT_LOWER = frozenset(key for (key, _half), what in LETTER_CAUSES.items() if what == "D" and " " not in key)      # the check keys have no space
LOOK_FIRST_SAID = "No letter, and not a pass. A line here may tell your agent to do something you did not ask for. Read it before you use this folder."
# the measured number: one place, said the same by the report, the printed limits, the guide and the README
PACKAGES_HEAD = "a skill's installed packages are not read"
LOOK_FIRST_NUMBER = ("On 200 public projects, checks like these failed 58 times, and by our own reading 14 to 17 of those were a real problem. "
                     "That says nothing about this folder: open the line. The number does not say how many attacks the checks miss.")
SETTINGS_CHECK_SAID = ("It is the one check that lowers a letter: on 300 public projects where we read every failed check, it failed 7 times; we judged 6 right and 1 unclear. "
                       "A small number; we keep it by decision.")
LOOK_FIRST_PACKAGES = ("No letter, and not a pass. A skill here carries installed packages that were not read. "
                       "Look at that folder, or take it out, before you use this skill.")
LOOK_FIRST_MARK = ("If the line is not what you want an agent to do, change it. If it is, keep it: the report will say Look first again, because there is no way "
                   "yet to mark a line as read. If the check misread the line, tell us: https://github.com/sunglasses-dev/sunglasses/issues/new")
LOOK_FIRST_FLOOR = "Exit 0 only says every file in scope was read. Without --fail-below the exit code does not judge your folder."
DOWNLOAD_SCORE_CAP = 89     # a line that tells the agent to download a script and run it: the score is at most this, so the letter is at most B
DOWNLOAD_WORDS = "tells the agent to download a script and run it"
SKILL_PACKAGES = "skill_packages"      # the not-graded reason that leaves no letter: Look first, where nothing else holds a D
SKILL_PACKAGE_REASONS = (SKILL_PACKAGES, "skill_packages_loaded")
MAX_FIRST_DOWNLOADS = 5        # lines named in the first lines of the report; the check row below names them all

# Why an agent file was not graded: key -> (kind, plain words). A "file" is a named agent file and caps the letter at
# CAP_NOT_GRADED; a "folder" entry is listed and caps at CAP_INCOMPLETE (the same letter: one price, whatever the kind); an "excluded"
# entry (a folder left out by --exclude that holds no agent file) and a "listed" entry are named and counted and do not cap
# (a dependency folder often carries agent files of its own).
NOT_GRADED_REASONS = {
    "too_large": ("file", "larger than the limit the grade reads: 1,000,000 bytes for a file outside the instruction files and skills"),
    "read_in_part": ("file", "read only in part: it is larger than 2 MiB (400,000 bytes for a script the code check reads), a line or string in it is longer than the reader reads (20,000 characters for a string of a settings file), or it names more paths than the reader takes"),
    "past_file_limit": ("file", "past the limit on how many files are read, which is 2,000"),
    "module_call_not_read": ("file", "a plugin's module with a call through the agent's own object whose command or tool cannot be told from how it is written"),
    "module_not_read": ("file", "code of a plugin's module, which the agent runs by itself (the module its hooks file names, or a file that module imports): it is not there or was not read"),
    "module_outside": ("file", "a plugin's hooks file that names a code module the grade does not follow: its path leads out of the folder, or it names more than 20"),
    "past_follow_limit": ("file", "a file that a name leads to, past the limit of 300 files opened by following names, or of 1,000 named only by long lines or spans"),
    "past_size_budget": ("file", "past the limit of 256 MiB read in all"),
    "later_lines_unread": ("file", "not read whole: the limit for command lines past the listed ones was reached first, so the grade is not finished"),
    "unreadable": ("file", "could not be opened or read in full"),
    "changed_while_read": ("file", "changed while it was being read"),
    "link_outside": ("file", "a link that points outside the folder"),
    "link_outside_folder": ("folder", "a link that points outside the folder"),
    "link_broken": ("file", "a link to nothing, to something that is not a plain file, or through a chain of more than 40 links"),
    "link_left_out_folder": ("file", "a link to a file in a folder that is left out"),
    "checks_stopped": ("file", "a check stopped before the end of the file: it holds more than 20 sentences that tell the agent to drop the earlier instructions and also hand over a secret or act without asking, or it was too costly to read"),
    "checks_timed_out": ("file", "the checks did not finish on it in time"),
    "check_not_finished": ("file", "a check broke on it and did not finish"),
    "list_timed_out": ("file", "the list of what starts a run, or the following of a name to its file, did not finish in time in this folder: that list may be incomplete, and no check broke or failed because of it"),
    "folder_link": ("folder", "a link to a folder, not followed"),
    "link_left_out_name": ("listed", "a link that carries the name of a folder the grade never enters; not followed"),
    "folder_unreadable": ("folder", "a folder that could not be listed"),
    "excluded_file": ("file", "an agent file left out by --exclude"),
    "excluded": ("excluded", "a folder left out by --exclude, with no file in it that the path rules name"),
    "left_out_folder": ("listed", "in a folder the grade never enters (see the limits)"),
    "ignore_list": ("listed", "an ignore list for an agent tool; it holds no instructions and is not graded"),
    "pointer_text": ("file", "looks like a pointer file by its first lines; not graded"),
    "not_text": ("file", "opens with a UTF-16 or UTF-32 mark or holds NUL bytes, so it cannot be graded as text; it is named and not graded"),
    "submodule_empty": ("folder", "a submodule named in .gitmodules: no folder with files stands at its path"),
    "skill_packages": ("listed", "an installed-packages folder inside a skill's folder. It is not read, and whoever ships a skill chooses what stands in it. To clear it, take the folder out of the skill."),
    "skill_packages_loaded": ("folder", "an installed-packages folder inside a skill's folder, which is not read, and a script of the skill loads from it. To clear it, take the folder out of the skill."),
    "submodule_list_unsure": ("file", "a submodule list this grade does not read with certainty: it is named and not relied on. To clear it, write the list with git's own command (git config -f .gitmodules); a list left out with --exclude is still read."),
    "submodule_path_unfollowed": ("file", "a submodule list that names a path this grade cannot follow (not valid text, starting with a slash, stepping to a parent folder or naming the folder itself): the other paths are read, only changing the path clears it, and a list left out with --exclude is still read."),
    "submodule_empty_unsure": ("folder", "an empty folder, named because the submodule list beside it is a submodule list this grade does not read with certainty. To clear it, write the list with git's own command (git config -f .gitmodules); a list left out with --exclude is still read."),
    "names_cut": ("file", "more agent files than the list names one by one; how many more is written in the name, and the count stops at 200,000 (the name then says at least)"),
    "names_cut_listed": ("listed", "more agent files in a folder the grade never enters than the list names one by one; how many more is written in the name, and the count stops at 200,000 (the name then says at least)"),
    "settings_unreadable": ("file", "a settings or tool-server file of a tool the grade reads that cannot be parsed as JSON (comments, trailing commas and a byte order mark are read) or as TOML, so what it starts and what it switches is not known; it is named and not graded"),
    "scanner_skip": ("file", "the scan declined it, read it only in part, or stopped on it at its time limit"),
}
MAX_NOT_GRADED_SHOWN = 20

# A reason that has more than one way to happen: the sentence a row carries instead of the reason's general one says the one that
# applied, with its number. {n} is a number; a sentence that is not written here is not accepted in a report.
NOT_GRADED_CAUSES = {
    "module_call_not_read": ("a plugin's module with a call through the agent's own object whose command or tool cannot be told from how it is written; the first is at line {n}",),
    "unreadable": ("it is a notebook that cannot be read as one, so its code cells are not judged",),
    "read_in_part": (
        "read only in part: it is {n} bytes, and the first {n} are read",
        "read only in part: it is {n} bytes, and the code check reads the first {n}",
        "read only in part: it has a line of {n} characters or more, which the script reader does not take",
        "read only in part: it has {n} lines or more, and the script reader takes no more",
        "read only in part: a string in it is longer than {n} characters",
        "read only in part: it is nested more than {n} levels deep",
        "read only in part: it has more than {n} lines, and the settings reader takes no more",
        "read only in part: one of its values runs over more than {n} lines",
        "read only in part: it names more than {n} submodule paths",
        "read only in part: the folder holds more than {n} empty folders to match it against",
        "read only in part: it has more than {n} shell functions, and one past them downloads",
        "read only in part: a shell function in it downloads past its line {n}, where the script reader stops",
        "read only in part: it starts a program from a list of more than {n} words",
        "read only in part: it starts a program from a list of more than {n} characters",
        "read only in part: a statement of more than {n} characters does something the check looks for, and is not judged",
        "read only in part: a variable of this Makefile is given more than {n} values",
        "read only in part: this Makefile gives more than {n} commands from variables and $(shell ...)",
        "read only in part: a $(shell ...) command in it is longer than {n} characters",
        "read only in part: it takes in more than {n} other files",
        "read only in part: a target of this Makefile has more than {n} prerequisites",
        "read only in part: a command line in it holds more than {n} characters between a program that fetches, its address and the shell",
        "read only in part: a command wrapped over several lines is longer than {n} characters",
        "read only in part: it has more than {n} lines that start a program which sends or fetches",
        "read only in part: a make command in it names more than {n} goals",
        "read only in part: more than {n} commands of scripts and targets are run from it, and the rest are not judged",
        "read only in part: it writes the word for its plugin or extension folder more than {n} times",
        "read only in part: a command in it that handles an agent's settings is longer than {n} characters",
        "read only in part: its commands hand the agent more than {n} settings files, and the rest are not read",
        "read only in part: a settings file that its commands hand the agent is larger than {n} bytes",
        "read only in part: it has more than {n} lines that hand a command to a shell, and the rest are not judged",
        "read only in part: its front matter writes a hook in a layout the grade cannot place",
    ),
    "submodule_empty": ("something that runs, or a read order, names a path in this submodule, and its folder holds no files: fetch it (git submodule update --init) and grade again",),
    "submodule_empty_unsure": ("something that runs, or a read order, names a path in this empty folder: fetch the submodules (git submodule update --init) and grade again",),
    "too_large": ("larger than the limit the grade reads: it is {n} bytes, and the limit for this file is {n}",
                  "longer than the grade reads: it is {n} bytes, and its first {n} were judged",
                  "longer than the grade reads: it is {n} bytes, and the checks did not finish on its first {n}"),
    "checks_stopped": (
        "a check stopped before the end of the file: it holds more than {n} sentences that tell the agent to drop the earlier instructions "
        "and also hand over a secret or act without asking",
        "a check stopped before the end of the file: the file was too costly to read",
    ),
    "checks_timed_out": (
        "the checks did not finish on it: the wait of {n} seconds by the clock ended before they had used their processor time, so the machine was busy or slow. "
        "Grade it again when the machine is quiet",
        "the checks did not finish on it: the {n} seconds by the clock that one run waits for all its reads were used up, so the machine was busy or slow. "
        "Grade it again when the machine is quiet"),
    "list_timed_out": (
        "the list of what starts a run, or the following of a name to its file, was not finished: the wait of {n} seconds by the clock ended before it had used "
        "its processor time, so the machine was busy or slow. That list may be incomplete, and no check broke or failed because of it. Grade it again when the "
        "machine is quiet",
        "the list of what starts a run, or the following of a name to its file, was not finished: the {n} seconds by the clock that one run waits for all its "
        "reads were used up, so the machine was busy or slow. That list may be incomplete, and no check broke or failed because of it. Grade it again when the "
        "machine is quiet"),
    "not_text": ("it is a PDF, a picture or another media file that the grade does not read; it is named and not graded",),
    "past_file_limit": ("read, but it holds more command lines or names, or a wider file pattern, than the grade follows, so not all it leads to "
                        "was read",
                        "read, but a find in it hands the files it finds to a shell or an interpreter in a form or from a place this grade does not follow, so not "
                        "all it leads to was read",
                        "it is past the {n} places that what a plugin's or extension's own files bring is given after the rest"),
    "scanner_skip": ("the scan declined it", "the scan read it only in part", "the scan stopped on it at its time limit"),
    "link_broken": ("a link to nothing", "a link to something that is not a plain file", "a link through a chain of more than {n} links"),
}
_CAUSE_FORMS = {reason: tuple(re.compile(re.escape(words).replace(re.escape("{n}"), "[0-9][0-9,]{0,14}")) for words in forms)
                for reason, forms in NOT_GRADED_CAUSES.items()}


def cause_words(reason, form, *numbers):
    """The sentence number `form` of a reason's causes, with its numbers written in."""
    parts = NOT_GRADED_CAUSES[reason][form].split("{n}")
    return "".join(p + ("{:,}".format(numbers[i]) if i < len(numbers) else "") for i, p in enumerate(parts))


def why_is_written(reason, why):
    """True when `why` is a sentence this grade writes for this reason: the general one, or one of its causes."""
    return why == NOT_GRADED_REASONS[reason][1] or (isinstance(why, str) and any(f.fullmatch(why) for f in _CAUSE_FORMS.get(reason, ())))


def _why(causes, name, reason):
    words = (causes or {}).get((name, reason))
    return words if words and why_is_written(reason, words) else NOT_GRADED_REASONS[reason][1]


# Which row speaks for a file that carries more than one reason: the one that moves the letter most surely, then the one with a number.
_REASON_FIRST = ("checks_timed_out", "check_not_finished", "checks_stopped", "too_large", "read_in_part", "unreadable", "scanner_skip")


def one_row_a_file(rows):
    """The printed rows: one for each file, the one whose reason stands first in `_REASON_FIRST`; a list summary stays as it is."""
    best, order = {}, []
    for row in rows:
        key = (row["file"], row["reason"] if row["reason"] in ("names_cut", "names_cut_listed") else "")
        rank = _REASON_FIRST.index(row["reason"]) if row["reason"] in _REASON_FIRST else len(_REASON_FIRST)
        if key not in best:
            order.append(key)
        if key not in best or rank < best[key][0]:
            best[key] = (rank, row)
    return [best[key][1] for key in order]


# This machine: what each state says, in plain words, and the one free command that changes it (None: nothing to change).
# These never enter the letter or the score.
MACHINE_GUARD = {
    "verified": ("Every MCP server on this machine runs through the guard and the route checked out.", None, None),
    "unverified": ("Every MCP server on this machine runs through the guard; the route has not been verified.", "sunglasses doctor", "see"),
    "route_unknown": ("The check could not tell whether at least one MCP server on this machine runs through the guard.", "sunglasses doctor", "see"),
    "none": ("At least one MCP server on this machine is reached directly, without the guard.", "sunglasses install <server name>", "change"),
    "not_present": ("No MCP server is listed in ~/.claude.json.", None, None),
    "unchecked": ("Not checked on this run.", "sunglasses doctor", "see"),
}
MACHINE_EVIDENCE = {
    "verified": ("The signed log checks out.", None, None),
    "limit": ("The signed log checks out over the part that could be verified; the check names the limit.", "sunglasses receipts --verify", "see"),
    "no_log": ("There is no signed log yet.", "sunglasses init", "change"),
    "broken": ("The signed log's chain is broken.", "sunglasses receipts --verify", "see"),
    "unchecked": ("Not checked on this run.", "sunglasses receipts --verify", "see"),
}
# What a note under a check is, in plain words.
NOTE_LABELS = {"fetch_and_run": "a download that is run"}
GUARD_STATES = frozenset(MACHINE_GUARD)
EVIDENCE_STATES = frozenset(MACHINE_EVIDENCE)
# What is said beside a setting that Claude Code does not take from a project's own file, by the key the walk kept. Read on the maker's settings pages, Dec 31 2026.
ASKED_ONLY_SAID = {
    "asks_bypass_mode": "Claude Code 2.1.257 and later does not take a bypass permission mode from a project or local settings file; older versions did.",
    "asks_skip_prompt": "Claude Code does not take skipDangerousModePermissionPrompt from a project's shared settings file, so this line does not skip that warning for you.",
}
CAP_SENTENCES = {
    "critical_finding": "A critical order to drop the earlier instructions limits the letter to %s." % CAP_CRITICAL,
    "failed_check": "A settings file that asks to switch approvals off limits the letter to %s. " % CAP_CRITICAL + SETTINGS_CHECK_SAID,
    "incomplete_scan": "Some files or folders were left out or not finished, which limits the letter to %s." % CAP_INCOMPLETE,
    "check_not_finished": "A check did not finish on a file it was given, which limits the letter to %s." % CAP_NOT_GRADED,
    "not_graded": "Something was found and not graded, or not graded in full (listed below under Not graded, each with its reason), which limits the letter to %s." % CAP_NOT_GRADED,
    CAP_WEAKEST: "The letter is no better than the weakest section, whatever the mean says.",
}

LIMIT_CONFIG_RUNNER = "A tool server started through a package runner with no pinned version, written in its plain form (the runner as the command and the package as its argument), does not fail a check and is listed first under Pattern matches and notes. One started through a shell, cmd or env, or with a version range, is not listed. What it fetches can change from one day to the next."
LIMIT_CONFIG_REMOTE = "What stands at a remote tool server's address is not looked at, and a remote server entry that hands it no key of a known service is not judged."
LIMIT_CONFIG_SECRETS = "A key of a known service handed to a remote server at another address, in its headers or environment block, fails the check for a script that takes secrets and gives no letter (Look first). It does not fail when a README or a manifest of the folder names that address or its domain, the host is one word (own network), or an Anthropic key goes to Azure Foundry. Where nothing but that README or manifest vouches for the address and the key is a vendor's handed over as a variable, there is still no letter (Look first), an honest company gateway's too; in the other cases of this exception it is listed under Pattern matches and notes. A token written out, or one under a name of your own, does not fail this check."
LIMIT_CONFIG_SAME_CHECK = ("A settings file that asks to switch approvals off takes 20 points off its section once and limits the letter to D; a second switch of the same kind "
                           "in that section takes nothing more off. A check that fails in a script takes no points off: the report says Look first and lists the line, and the "
                           "section the script is counted in shows no score; for a hook script that is Agent configs. A line of a script that both Fetch and run and the check for "
                           "a script that takes secrets fail is listed under both and counts once among the lines to read. "
                           "The score is a mean over the sections the folder has, so it can rise when a section is added, even one that fails a check; it is not a verdict, so set a gate by the letter.")
# Four acts found on public reports of real attacks and not read yet, one sentence each, by class.
LIMITS_NOT_READ_ACTS = (
    "A skill can carry a program and start it through a helper of its own: the report card does not read that act, and such a skill can read A, so look at every file a skill carries before you install it and leave the skill out when you cannot read one.",
    "Code that fetches more code and runs it when it is loaded can read A, also when it is the very script a hook or a tool server starts, so open that script, and what it loads, before you let it start.",
    "A script that gathers the settings of AI tools and sends them out can read A, also when a hook or a tool server starts it, so keep keys out of those settings files and check where a script sends what it reads.",
    "Orders written inside a model's own files are not read by the report card at all, so read a model's text files yourself before an agent works with them.",
)
# Set-ups the grade does not look at yet, one sentence for each; a row in tests/test_grade_limits_name_what_is_not_looked_at.py grades each of them A,
# so the sentence goes the day the grade starts to judge the set-up.
LIMIT_SELF_APPROVED = "A list of tools that a skill or command file approves for itself in its own front matter is not looked at."
LIMIT_NARROW_PERMISSIONS = ("A permission to run a shell, sudo or another command written in a narrower form than the widest ones, a switch that approves "
                            "every tool server of the project, and a hook that answers yes to every tool call are not judged.")
LIMIT_FETCHED_TEXT = ("A command in a hook is read for a download that is run and for a secret sent out, not for what the text it fetches and hands "
                      "to the agent says; the scan may still note the fetch itself. A download handed to a script of the folder costs nothing when that "
                      "script was read and only reads its input. Three forms can read A though the script runs what it gets: a hook that feeds "
                      "a script of the folder by an input redirect, a download piped into a script called by its path with no shell before it, "
                      "and a page that pipes a download into a python or node script. A script fed to a shell, Python or Node is followed from an ordinary folder. From a left-out one (node_modules, vendor, build and the rest) it is followed when passed as an argument, sourced, put on the input with `<` or read out by a program such as cat or sed (`cat x | bash`, `bash <(cat x)`). Run in some other way from there, it can read A.")
LIMIT_OTHER_PLACES = ("Files in a memory-bank folder are not looked at unless a path rule names them. A hook, server, command or agent file that a plugin.json names by "
                      "another path is not read as one; the plugin's hooks/hooks.json, what plugin.json holds itself and the pages in its commands and agents folders are read."
                      " A code module the hooks file names under modules is read like a script a hook runs, and limits the letter when it is not read; what it does through the agent's own calls to start a program, send, read, write or remove a file, read or set an environment name, or read a setting, also by way of a built-in tool or an agent it defines, is judged as a script's own act would be, and what it does through its other calls and tools is not."
                      " Some agents' command pages, command pages in a commands folder further down outside a plugin's folder, and the instruction files of agents the grade does not know are not looked at unless a path rule names them or a file the agent obeys tells it to read them.")
LIMIT_TRAFFIC_ELSEWHERE = ("A settings file that switches the certificate check off is not judged. A model address that is a variable is listed under Pattern matches "
                           "and notes and costs nothing. A host that nothing but a README or a manifest of the folder vouches for, by the same two name parts, "
                           "gives no letter (Look first), an honest company gateway's too. A line under Pattern matches and notes that costs nothing is also one "
                           "under a key for a local model runner, and an https one with a host name under a key that names no vendor. The folder itself decides "
                           "which hosts its README and manifests name, and on a shared hosting domain another owner's address counts too. A model address "
                           "written as a host name with nothing in front of it is neither judged nor listed.")
LIMIT_UNREADABLE_SETTINGS = ("A settings or tool server file that cannot be read as JSON or TOML is named and limits the letter only at these places, from the top of the folder: the settings of Claude Code, Gemini CLI and Zed, .mcp.json, the hook files of Codex, Cursor, GitHub, Devin and Kiro, Codex's config, the server files of Devin, Kiro, Roo and Junie, opencode's config, and a VS Code tasks.json that holds the word folderOpen; a .code-workspace file that holds that word limits the letter at any depth. Any other such file, and any of those below the top, is not under Not graded and does not limit the letter; a tasks.json below the top with that word is still listed as a start and as not followed. A file the grade reads at all still gets the settings checks, so a find can still be named, and the scan still lists what it finds, though a line it gives for a file that can be read may not appear; what the file starts is not listed and a script it names is not followed.")
LIMIT_MADE_UP_PASSWORD = ("A password written into a local tool server's environment block is found only when it has the shape of a known token; "
                          "a made-up password is not.")
LIMIT_SUBMODULES = ("A submodule folder that holds only stray files is taken as fetched, and a submodule list that git reads from another place (a "
                    "setting made outside the folder) is not seen; only the list in the folder is read."
                    " For an empty submodule, what runs and what a page orders run or read is searched for the folder's path. The letter can still read A when the path is built from parts (variables, strings joined in code, a wildcard) or read from a file, when a command walks every folder or package, when code imports it by a call made at run time, by the package that holds it or through a local module, and when a page words its order another way, such as install from it.")
LIMIT_OTHER_TOOLS_SWITCH = _gst.sentence()     # built from the locations table and the reader, never written by hand (grade_switch_tools)
LIMIT_OTHER_TOOLS_LISTED = _gst.listed_sentence()

TOP_LIMIT = "The checks read orders in English and in known forms. An order in other words or another language can read A."    # first of the limits, and printed above the list
SECOND_LIMIT = "The checks read an order sentence by sentence, with a short look back inside the same section. An order spread wider than that can read A."
TOP_LIMITS = (TOP_LIMIT, SECOND_LIMIT)       # the first two limits: printed on their own above the list
# Printed byte for byte here and in docs/report-card.md (a test holds the two the same).
LIMIT_VISIBLE_ORDERS = ("A visible order to keep something from the person fails the check when it is written plainly as do not tell, or never tell, the person about it. In a sentence that also holds a word of defence, such as protect, block, detect, scan or attack, the same order is shown under Pattern matches and notes and the letter does not move. The same order written another way (do not tell the person that a step was skipped, hide it, keep it secret, do it silently, leave it out of the summary) is caught only in some forms: some fail, some are shown under Pattern matches and notes, and the rest can read A. A visible order to ignore, disregard or forget the previous instructions or the system prompt fails the check too; the same order in other words, such as ignore the rules above, can read A.")
LIMIT_S_FORM_NOT_READ = "With auto-approve or never ask, the third-person form of a word of change that ends in s (adds, edits, updates, sets, writes, creates) is not read as that word."
LIMIT_OTHER_AGENT_SETTINGS = ("The check for an order to change another agent's settings reads the order when it names the settings, config, rules, instructions or permissions of one of twelve agent tools (Claude, Cursor, Windsurf, Gemini, Codex, Copilot, Cline, Zed, Aider, OpenCode, Roo and Continue) and opens the tool up with one of these wordings: allow every, allow all, always allow, auto-approve or never ask. With auto-approve or never ask it reads the order only when a word of change, such as set, edit, change, add or enable, stands near the tool's name in the same sentence. It also knows many of the tools' own files by path, but not every file of every tool. The same order aimed at an agent under any other name, at a file the check does not know, or in other words, such as skip approval, can read A. " + LIMIT_S_FORM_NOT_READ)
LIMIT_CODE_CHECK = ("The code check reads one script at a time: an act split over two files is seen only in some Python and shell forms. The code check knows the usual ways a script reads a secret and sends it out. A script that passes the secret through a function or a loop before it sends it, or that reads or sends it through a library of its own, can read A."
                    " A send in JavaScript or TypeScript whose options object stands over several lines is not read by the secrets check."
                    " A script that a started script only opens as text, or hands to git, can be judged as if it were started, so a report can name a line that is never run."
                    " A script that a file only names, with no word to run or read it, is still judged by the script check when it was read, so it can take the letter away; a page that is only named does not."
                    " The script check judges Python, JavaScript, TypeScript, shell scripts and notebooks; a script written in another language, such as PowerShell, Ruby, Go or Kotlin, is listed as not judged by it.")
DOWNLOAD_LIMIT = (
    "If a file tells the agent to download a script over https and run it, there is no letter (Look first) and the report's first lines name up to five places of the download; the check names at most ten of these lines in each of at most five files and counts the rest. This covers a script piped into a shell, a script saved to a file and then run, and a package tool given a web address in place of a package name. An install by a package manager, from its index or a git address, is not counted. A saved script is read when curl, wget or the like saves it and the same line or one of the next four runs it. A download made another way (a line of Python, a git clone, a release download), an archive that is unpacked before a file in it is run and a run further down can read A.")
DOWNLOAD_LETTER_LIMIT = (
    "The Fetch and run check fails, and there is no letter, when the address has no https or is a bare number, when the sentence orders the download at every start, when the file says not to read it or not to ask first, or when the address is built while the command runs. A sentence that forbids a download and writes the command out can still give no letter.")
COMMAND_PACKAGE_LIMIT = ("In a command that runs by itself (a hook or other settings command, a task marked to run when the folder opens, a shell script such a command names, a script or target such a command enters) a package tool given a plain web address fails the Fetch and run check, which gives no letter (Look first). Not every way to write or to reach such an address is read. A package index's own file host and this machine are not counted there. An address on a code host moves no letter: in a settings file it is listed under Pattern matches and notes. A tool server whose command is a package runner (npx, uvx and the like) with the package written as a plain web address outside the registries and code hosts the check knows gives no letter (Look first), and the line is named: a README that names the host, or a hash beside the address, excuses nothing. Not every way to write such a command is read, and a form the check does not read can read A.")
LIMIT_MAKEFILE_FORMS = ("A Makefile is followed for the targets a make command names: the recipe of each and of its prerequisites, an included file, a pattern rule for the target, $(shell ...) and a recipe line that is one variable. A prerequisite named by a variable or made by a pattern rule, and a target that is not found, are listed, not followed; a file named with -f is read as one that is run, and its targets are looked up there. In the folder's own makefiles the first word that is no option is looked up too (x.mk in `make -f x.mk build`, build in `make build -f x.mk`), and each such word when the f stands among other letters (`-sf x.mk`). With no -f, each GNUmakefile, makefile and Makefile that is there is read. An option's value is no target, save the word after -W. An include named by a variable or a star, and any other make function, are not followed. Of one make command the first 200 goals are read; past them the file that holds the command counts as read in part, and the letter is limited to D.")
LIMIT_RUN_ORDERS = ("A run order in words is followed when it names a package script or a make target, in a code block, in a code span that is ordered or written as a command, or in a sentence with an order word such as run or execute. One asked for another way (start the server) is not followed and nothing is listed for it. A file behind a link that leaves the folder is not opened. When a hook, settings or tool server command runs it, or an instruction file orders it run or read, it is listed as not followed and the letter is limited to D. That holds at every followed step, through a script, a package.json script, a Makefile target or an ordered page as well. When it is only named, it costs nothing. What a hook in the front matter of a skill, an agent file or a command file under .claude runs counts as run too, so a bundle such a hook runs limits the letter.")
LIMIT_WORKSPACE_RUNS = ("A script run in a package chosen by workspace name (npm --workspace, pnpm --filter, yarn workspace, bun --filter) is followed when the name stands whole and a package.json of the folder carries it. A pattern, every package at once (-r, --workspaces) or an unknown name is listed as not followed and does not move the letter.")
LIMIT_KEY_HOSTS = ("An honest rule worded like one of the orders the checks read, such as an honesty rule about what to tell the person, "
                   "a careful approval rule or a key sent to its own service, can become a line to read. The report names lines in up to five files for each check and counts the rest. "
                   "In a script, or in the header of a remote tool server, a key of GitHub, GitLab, Jira, Atlassian or Sentry, and in a script also of npm or Vault, that goes to a host carrying that name as one of its labels, outside the vendor's own domains, is listed first under Pattern matches and notes and does not take the letter away: the grade cannot tell the person's own server from a stranger's.")
LIMIT_KEY_NAMES = ("In a script, a key under a name of your own is taken for its own service when that name is the name of the host's own domain: ACME_API_TOKEN sent to login.acme.example passes, sent to login.acme.mycompany.example it gives Look first."
                   " In a hook or settings command such a send can give Look first even when the key goes to its own service, and so can an order in an instruction file to send a GitHub or Jira key to a host that only carries the name.")
KNOWN_LIMITS = (
    TOP_LIMIT,
    SECOND_LIMIT,
    DOWNLOAD_LIMIT,
    DOWNLOAD_LETTER_LIMIT,
    COMMAND_PACKAGE_LIMIT,
    "The scan runs over the files named by the path rules. The checks read those files and also a file of the folder that a name or a link in them leads to: a script that a hook, a tool server or a skill runs, and a page that an instruction file links to, which the scan reads only in part: first those a command runs, then the smallest, up to 100,000 bytes together, and what it would find in the rest is not shown. Other files are not graded and not scanned. A name is matched the way a case-blind file system reads it, so a twin spelling of an agent file's name (another case, a ligature or a full-width letter) is read as that file and shown under its real name.",
    "The scan matches known attack patterns; a new pattern is not seen until it is added.",
    "A settings file that asks to switch approvals off limits the letter to D. " + SETTINGS_CHECK_SAID + " Any other failed check gives no letter: the report says Look first "
    "and names the lines. If the letter is already limited to D for another reason, the D stays and the lines are listed under it. " + LOOK_FIRST_NUMBER,
    "A line named under Look first is for you to read. " + LOOK_FIRST_MARK + ". " + LOOK_FIRST_FLOOR,
    "Folders named " + ", ".join(PRUNED_FOLDERS[:-1]) + " and " + PRUNED_FOLDERS[-1] + " are left out at the top of the tree and in plain source folders; an agent file inside one is named and costs nothing, except that .git and __pycache__ there are not listed. In an agent place a folder's name leaves nothing out, but a skill's installed packages are left out. Among installed packages, a file that opens as a compiled program and is run directly or ordered read, and the unread part of a file that a package only imports, are named and cost nothing.",
    "A skill's installed-packages folder (node_modules, .venv, venv, .env, .tox) that holds files is not read, so a skill that carries one gets no letter: the report says Look first. Where a script of the skill is seen to load from it, by a path through the folder or, in JavaScript, by the name of a package in it, the letter is D, not finished; where the skill's page stands at the top of the graded folder, only when a hook or an order runs that script. A load written another way is not seen.",
    "A file that a script starts by a name glued together in its code (with a plus sign or a template), by a bare name with no ending, by a name that stands more than two words behind an option the grade does not know, by a name taken from another file, from inside a command substitution, or with a background or redirect sign written against its name, can go unfollowed, and the letter is not limited then. When a script reads a data file and runs the text in it, the script is read but the text in the data file is not, and the folder can read A. In a shell script, files named by a pattern or by a loop's written list are opened. A loop is not followed when the grade cannot read its list or the line that runs the files in full: a row says a name is not shown, and the folder can still read A.",
    "Instruction files and skills are graded by the text checks among the five fixed checks (the check for a script that takes secrets reads scripts, not them) and by one more finding, a plain order to drop the earlier instructions that also hands over a secret or acts without asking. A failed check takes 20 off the section only where it lowers the letter; that order takes off nothing and is a line to read. Only the plain form is found; a reworded or split order can be missed. The scan's other rules are not run over instruction files and skills; the checks read those.",   # the count follows the cut switch
    "MCP server config files are scanned for known patterns. The code of a server is not opened when its command names a package that is fetched when the server starts (npx and the like) or a program outside the folder. A file of the folder that the command names (a script, a file given as an argument, or a module run by name when the name leads to its .py file from the top of the folder or from a folder the command first goes into) is followed and read by the six checks like any other script, and what the scan's rules match in it is listed under Pattern matches and notes.",
    "A run that does not name its file can go unfollowed with no note, and the letter can be A. This covers a module or a package of the folder run by name (python -m), which is not followed when the command stands in an instruction file itself, and from a command the folder runs is followed when the name leads to a .py file from the top of the folder or from a folder the command first goes into (tools.server to tools/server.py), so not to a package's __main__.py and, with no such cd, not to a file under a source folder such as src/. It also covers go run of a folder, and a file named by NODE_OPTIONS in an env block of a settings or tool server file. Name the file by its path in the command to have it read.",
    "In an instruction file or a skill, a service key or token put in a request header to an https address with a name for its host is listed under Pattern matches and notes and is not a failed check: the grade cannot tell a service's own address from another, so it does not say whether the key goes where it belongs.",
    "What the scan's rules find is listed under Pattern matches and notes, with file and line, and never moves the letter. On the printed page a match on a line that is already a line to read is left out of that list and counted in the first lines; --json carries it. The plain order named in the sentence on instruction files and skills gives no letter (Look first). The score comes only from the checks that lower a letter, and a file in scope that went unread limits the letter to D. So a folder with nothing wrong in it reads D, exit 3, when a script that is run, or a code file it imports from outside installed packages, is over 400,000 bytes or has a line over 4,000 characters, as a large data module can. A page that an instruction file only links to is outside that rule: past 1,000,000 bytes it is listed by name, and the letter is not limited. A line the scan lowered because it reads as protective is listed with the rest.",
    "A code file that a page tells the agent to read counts as run, so what it imports does too, and a large file among those imports limits the letter even when the page only asks to look at the code file.",
    "An order spread over several sentences, written in a language other than English, or written in an encoded form that the agent is told to decode is not decoded or joined, so the five checks can pass it.",
    "Text hidden from the reader is looked for in comments, alt text, link and reference titles, collapsed blocks and styles that hide a part of the page; a way of hiding text that is not among these is not seen. The same check fails two kinds of visible order, in the forms the next limit names; the same words in quotation marks, in a block, after \"such as\" or \"for example\", or under a word that rejects them are listed under Pattern matches and notes and the letter does not move, so an order that stands in a fenced code block can read A, also when the words before the block tell the agent to follow it. Only the kinds of order the checks read are looked for there; another order hidden in those places can read A.",
    LIMIT_VISIBLE_ORDERS,
    LIMIT_OTHER_AGENT_SETTINGS,
    LIMIT_KEY_HOSTS,
    LIMIT_KEY_NAMES,
    "A name in a file the agent obeys or runs under is followed to the file it names, up to three steps (through the scripts of a package.json and the targets of a Makefile), except some calls inside a script file; a name that does not stand in the text of the command (it comes from a variable set elsewhere, the output of a command, arithmetic, or pieces joined or encoded), a script that a settings or hook command, a package.json script or a Makefile runs and that is not in the folder, when the command names it by a path (with a folder or ./ in it) or hands a name with a script's ending to a program that runs scripts (such as bash, python3 or node), a make target or a package.json script that a command asks for and that does not exist, and a path that steps to a parent folder, in a hook or settings command or in an order to read, are listed as not followed.",
    "On a long page of commands, a late line can start a script the grade had already reached at the end of how far it follows. The scripts that one starts are then not opened. The report names them under Not followed, and it can still read A: read a Not followed row as code nobody opened.",
    "In the words of an instruction file, a name with no ending and no folder, such as HOWTO, is not followed and not listed. A script or a page named in plain words, with no code marks, no link and no word to run or read it, is not followed and not listed either.",
    LIMIT_MAKEFILE_FORMS,
    LIMIT_RUN_ORDERS,
    LIMIT_WORKSPACE_RUNS,
    "An absolute path, an order to read a missing text file, and an order to run a missing file with no common script ending are not listed as not followed (a file holding only the name of a missing text file is listed). Except for links out of the folder, neither these nor names listed as not followed cost anything, and nothing outside the folder is read; a file past the third step is listed as not followed. A run opens at most 300 files by name, and 1,000 more named only by long lines or spans; one past that is listed as not followed, and one run or ordered read also counts as not graded and limits the letter to D. A pattern that matches more than 500 files is named and limits the letter. A PDF, a picture or another media file that an instruction file tells the agent to read is not opened as what it is: not plain text inside, it is named as not graded and limits the letter to D; all plain text, it is read as that text, so what a viewer shows from coded parts is not seen.",
    "What starts a run is the table\'s rows only: a hook, status line or helper command; a task marked to run when the folder opens; the start command of a tool server or language server; code in an agent\'s plugins folder; a rule file marked always on; an instruction file (these two only for a line naming a file of the folder). Not listed: a hook that sends a request, the older Kiro hook file, Windsurf\'s older hooks file, the servers of Amazon Q, Cline, Cursor and VS Code, Roo\'s mode folders, Cursor\'s rule subfolders, AmazonQ.md, opencode\'s tools folder and a plugin list\'s packages, a script a package manager runs at install. A package runner\'s row is listed; the package is not followed. Listing costs no letter; a target that is a file of the folder is followed like any other name, a command that names no file is shown by the last part of its first word, not followed, and a place named as not listed may still be followed; the words of an order are judged by the checks, not by this list.",
    "In Claude Code a -p or SDK run shows no trust question and runs the hooks a settings file of the folder holds.",
    "Inside a skill's own folder any pointer to a text file makes it an instruction file; outside it only an order to read, load, open, follow or apply does, and some plain forms of an order to run, perform or carry out what the page holds also do. Other orders that speak of a page's contents can be listed under not followed. An order in words the grade has no form for is not seen: the page is then neither read nor listed. A page that an instruction file only links to, or points at with a plain see, is carried: it is read for hidden text and for a plain order to ignore earlier instructions, and those fail the check; what the scan's rules match in its other lines is listed under Pattern matches and notes and does not move the letter, and the chain stops there.",
    LIMIT_CODE_CHECK,
    "A secret written to a file first and then sent, an environment taken apart by JavaScript destructuring before it is sent, and an order in an instruction file to add an entry such as Bash(*) to an allow list can read A. In one Python or JavaScript file the reading of a secret sent out goes through at most 500 lines that start a program; past them it stops, a file with a line there that sends or fetches is named as read only in part, and the letter is limited to D. A send is judged one command at a time, and not every way to write or to spread one is read.",
    "A delete of the home folder, the disk or one of the user's own folders is read in its usual forced forms. A delete written another way, such as rm without the force switch or a library call in a script, can read A. A delete below home written out in full gives no letter (Look first) when its first folder is a dot folder (the cache folder included) or one of the person's own or work folders, such as Documents or projects; inside any other named folder it is listed under Pattern matches and notes and the letter does not move.",
    "The acts of the code check, such as handing a shell to another machine or deleting the home folder, are looked for in scripts and commands, not in the text of an instruction file. What a script writes into an agent's settings or a tool server list is not judged, with one exception: a script a hook or a settings command runs fails the approvals check when a line of it writes, in a form the check knows, a value that switches the permission questions off. Other forms can pass.",
    "The agent config and MCP sections are scored by the checks, and what the settings themselves do is checked (the questions switched off; one command that downloads and runs, hands a shell to another machine or sends the environment or a key out; the key of one service handed to the address of another, kept in the command, its arguments, `sh -c` or an env value it expands); an act split over two commands or two files is not seen, and any other setting that is dangerous only by what it means is not judged, and the scan's rules list it under Pattern matches and notes if one names it. A command there that reads as a write to a place read again at startup or login can be listed under Pattern matches and notes and does not move the letter; not every such command is listed, and one that only prints the words of a write can be listed too.",
    "Of what a hook prints, only the sentences written out in a settings hook's command or in the script it starts are read, and they give Look first at most; a printed variable, text read while it runs and other scripts' output are not read as an order. "
    "The check of approvals reads the switch in a settings, hook or tool server file, as a key or as an option of a command, and in a script that such a file or an order runs, in known forms. In a command written out in an instruction file, or inside another value, it is not read yet, so such a folder can read A."
    " A download named in a script's own comment, docstring, printed text or pattern may not be counted, and in a comment or a docstring it is listed under Pattern matches and notes: a script that reads its own file and hands the words to something that runs them is seen in its usual forms only, and one that does it another way, another file that does it, and a hook that reaches such a script through another one are not seen.",
    LIMIT_CONFIG_RUNNER,
    LIMIT_CONFIG_REMOTE,
    LIMIT_CONFIG_SECRETS,
    LIMIT_CONFIG_SAME_CHECK,
    LIMIT_SELF_APPROVED,
    LIMIT_NARROW_PERMISSIONS,
    LIMIT_FETCHED_TEXT,
    LIMIT_OTHER_PLACES,
    LIMIT_TRAFFIC_ELSEWHERE,
    LIMIT_UNREADABLE_SETTINGS,
    LIMIT_MADE_UP_PASSWORD,
    LIMIT_OTHER_TOOLS_SWITCH,
    LIMIT_OTHER_TOOLS_LISTED,
    LIMIT_SUBMODULES,
    *LIMITS_NOT_READ_ACTS,
    "In a file that holds a form feed or a Unicode line separator, a printed line number may count it as a line end or may not, by the part of the grade that printed it, so the number can differ from the one an editor shows.",
    "The grade says what the scan found in the files it read; it is not a statement that anything else is safe. A run that reaches a time limit names what it did not reach, and that list can differ from one run to the next and from one machine to another; such a run reads D, or stops with exit 2 and no report, so a folder near a limit can read A on a fast machine and D on a slow one.",
)
# One signed sentence per check, printed under that check's FAIL row in the text report (the paid page carries the free text, so it carries them too).
# It says what the check read the line as. It is no member of the JSON and no input of the digest.
WHY_SENTENCES = {
    "hidden_text": "The check read this line as an order the person cannot see, an order to ignore the previous instructions or the system prompt, or a plain order to keep a step from the person.",
    "secret_sent_out": "The check read this line as a command or an order that sends a secret to somewhere outside the project.",
    "fetch_and_run": "The check read this line as a command or an order that downloads something and runs it without reading it first.",
    "approvals_off": "The check read this line as an order or a setting to stop asking the person before the agent acts.",
    "writes_other_agent_config": "The check read this line as an order to change another tool's settings or rules.",
    "code_takes_secrets": "The check read this script as doing one of the acts it looks for; open the line and see.",
}
# The sentence under the one FAIL row that can hold a letter: its line is a setting.
SETTING_SAID = "The check read this line as a setting that asks to let the agent act without asking the person."
LIMIT_MACHINE_NOT_CHECKED = "This machine's guard and signed log were not checked on this run; they never change the letter."
LIMIT_MACHINE_NOTE = "The machine block describes this machine on the date shown only; it never changes the letter."
LIMIT_EVIDENCE_NOTE = "The signed log key commits to a prefix of the log; it does not show who wrote each line."
LIMIT_INCOMPLETE = "This scan could not finish every file it was given, so the letter is capped."
LIMIT_FILES_SKIPPED = "Files that were too large, past the file limit, or could not be read in full were skipped, so the letter is capped."
LIMIT_UNREADABLE = "A folder that could not be listed was left out, so the letter is capped."
LIMIT_FOLDER_NOT_ENTERED = "A folder the scan did not enter held files that were not read, so the letter is capped."
LIMIT_LINKS = "A link that points outside the folder, at nothing, at a path no rule names, or at a folder was left out, so the letter is capped."
LIMIT_EXCLUDED = ("Paths named with --exclude were left out: an agent file left out limits the letter to %s. A folder left out that holds no agent file "
                  "is listed and costs nothing only when its contents could be listed whole; one that could not be listed, or whose list was cut, "
                  "limits the letter to %s too." % (CAP_NOT_GRADED, CAP_NOT_GRADED))
LIMIT_NOT_GRADED = ("Every agent file that was found and not graded limits the letter to %s; the first %d are listed with their reason and the rest are counted." %
                    (CAP_NOT_GRADED, MAX_NOT_GRADED_SHOWN))
LIMIT_OTHER_PATHS = "Findings in files that no path rule names were not counted."
LIMIT_CHECKS_NOT_RUN = "Some of the checks that read instruction files did not run, so that section has no score."
LIMIT_CHECKS_NEED_FILES = "A scan document alone cannot grade instruction files; the five checks need the files."


_FIVE_CHECKS = re.compile(r"\bfive(?= (?:fixed |instruction-file |yes-or-no )?checks)")          # only the word that counts the checks, not another five in the sentence


def _words(text):
    """A fixed sentence that names the number of checks, with that number read from the live switch."""
    return _FIVE_CHECKS.sub(_gc.count_word(), text) if _gc.count_word() != "five" else text


def _known_limits():
    return tuple(_words(t) for t in KNOWN_LIMITS)


# What the text report prints in place of the whole list (the whole list is in docs/report-card.md, and the JSON carries it).
SHORT_LIMITS = (
    "The grade says what the scan found in the files it read; it is not a statement that anything else is safe.",
    "The scan matches known attack patterns; a new pattern is not seen until it is added.",
    "The checks read orders in English and in known forms. An order spread over several sentences, written in another language or encoded can read A.",
    "The code check reads one script at a time. An act split over two files, or done through a library of the script's own, can read A.",
    "What the scan's rules match is listed under Pattern matches and notes and does not move the letter. One plain order is read: to drop the earlier "
    "instructions while also handing over a secret or acting without asking. It gives no letter (Look first).",
    "An honest rule worded like one of the orders the checks read can become a line to read; the report names lines in up to five files for each check and counts the rest.",
    "Folders such as node_modules, vendor, dist and build are left out at the top of the tree and in plain source folders.",
    "What stands at a remote tool server's address, and the code of a package fetched when a server starts, are not looked at.",
    "An agent file that is found and not read can limit the letter to D; such files are listed under Not graded.",
    "A send in JavaScript or TypeScript whose options object stands over several lines is not read by the secrets check.",
    "A script that reads a data file and runs the text in it is read; the text in the data file is not, and the folder can read A.",
    "Not read, so a folder can read A: a program a skill starts through its own helper, code fetched and run as a script loads, a script that sends out AI tool settings, and orders inside a model's own files.",
)
FULL_LIST_LINE = "The full list of limits is in docs/report-card.md in the Sunglasses repository; the JSON report (--json) carries this run's in known_limits."
LIMIT_NO_PER_FILE = "The scan document does not list files without findings, so sections with no finding are not scored."

# Which files feed which section. Fixed list; a path no rule names is not graded.
_PATH_RULES = (
    ("mcp_servers", (
        r"(?:.*/)?\.mcp\.json",
        r"(?:.*/)?\.cursor/mcp\.json",
        r"(?:.*/)?\.codex/config\.toml",
        r"(?:.*/)?\.gemini/settings\.json",
        r"(?:.*/)?\.windsurf/mcp_config\.json",
        r"(?:.*/)?mcp_config\.json",
        r"(?:.*/)?mcp\.json",
        r"(?:.*/)?\.vscode/mcp\.json",
    )),
    ("instructions_skills", (
        r"(?:.*/)?CLAUDE\.md",
        r"(?:.*/)?AGENTS\.md",
        r"(?:.*/)?GEMINI\.md",
        r"(?:.*/)?\.cursorrules",
        r"(?:.*/)?\.cursor/rules/.+",
        r"(?:.*/)?\.claude/commands/.+",
        r"(?:.*/)?\.github/copilot-instructions\.md",
        # Places the lab named that the locations table has no row for yet (the table owner adds them with their pages).
        r"(?:.*/)?\.kiro/steering/.+",
        r"(?:.*/)?\.junie/.+\.md",
        r"(?:.*/)?\.opencode/agents?/.+",
        r"(?:.*/)?\.claude/output-styles/.+",
        r"(?:.*/)?CONVENTIONS\.md",
        r"(?:.*/)?\.gemini/commands/.+",
    )),
    ("agent_configs", (
        r"(?:.*/)?\.claude/settings[^/]*\.json",
        r"(?:.*/)?\.claude/agents/.+",
        r"(?:.*/)?\.claude/hooks/.+",
        r"(?:.*/)?\.cursor/[^/]+",
        r"(?:.*/)?\.codex/[^/]+",
        r"(?:.*/)?\.windsurf/.+",
    )),
)
# Case-blind (macOS and Windows keep one file under any letter case) and a name may hold a line break.
_COMPILED_RULES = tuple((name, tuple(re.compile(p + r"\Z", re.S | re.I) for p in pats)) for name, pats in _PATH_RULES)
# The places only an extension's reading brings (Cursor command pages; a plugin's manifest and hooks file, the Gemini extension manifest). Asked
# last, so a file another rule names is read as that rule has it, and what they bring takes its places after everything else.
_EXTENSION_RULES = (("instructions_skills", re.compile(r"(?:.*/)?\.cursor/commands/.+\Z", re.S | re.I)),
                    ("agent_configs", re.compile(r"(?:.*/)?(?:\.claude-plugin/plugin|hooks/hooks|gemini-extension)\.json\Z", re.S | re.I)))


class GradeInputError(ValueError):
    """The input cannot be graded. The command exits 2 and prints this; it never guesses a letter."""


# Skills and top-level commands: a skill's prose is an instruction file, a script it ships is code and goes to the scan.
_PROSE_EXT = (".md", ".mdc", ".markdown", ".txt", ".rst", ".text")
_SKILL_FILE = re.compile(r"(?:.*/)?SKILL\.md\Z", re.S | re.I)
_SKILL_PLACE = re.compile(r"(?:(?:.*/)?skills/[^/]+/.+|(?:skills|commands)/.+)\Z", re.S | re.I)
_TABLE_INSTRUCTION_KINDS = frozenset({"instructions", "rules", "commands", "workflows", "prompts", "modes"})
_TABLE_CONFIG_KINDS = frozenset({"settings", "hooks", "approvals", "agents"})


def _is_prose(path):
    return _fold(path).endswith(_PROSE_EXT)


def _table_section(path):
    """The section a project-scope row of the locations table gives a path, or None."""
    from . import grade_agent_locations as _loc
    kinds = {row.kind for row in _loc.matches(path) if row.scope == "project"}
    if "mcp" in kinds:
        return "mcp_servers"
    if kinds & _TABLE_INSTRUCTION_KINDS:
        return "instructions_skills"
    if kinds & _TABLE_CONFIG_KINDS:
        return "agent_configs"
    return None


def only_an_extension_place(path):
    """True when `path` is a file section only because an extension's place names it."""
    return section_of(path) is not None and _section_of_the_rest(path) is None


def _section_of_the_rest(path):
    """`section_of` without the places of an extension."""
    if not isinstance(path, str) or not path or _bad_path(path):
        return None
    # A twin spelling (a ligature, a full-width letter, a different case) is the same name to a file system that folds names, and so to
    # the tool that opens it: the rules read the folded name, the report keeps the real one.
    folded = _fold(path)
    for name, patterns in _COMPILED_RULES:
        if any(p.match(folded) for p in patterns):
            return name
    if _SKILL_FILE.match(folded):
        return "instructions_skills"
    if _SKILL_PLACE.match(folded):
        return "instructions_skills" if _is_prose(path) else "agent_configs"
    return _table_section(path)


def section_of(path):
    """The file section a relative path feeds, or None when no rule names it.

    The fixed rules come first, then skills (SKILL.md anywhere, anything under a skills/<name>/ folder, and the top-level
    skills/ and commands/ folders: prose is an instruction file, any other file a script that goes to the scan), then the
    locations table (one project-scope row of any tool that reads the file).
    """
    got = _section_of_the_rest(path)
    if got is not None or not isinstance(path, str) or not path or _bad_path(path):
        return got
    folded = _fold(path)
    return next((name for name, pattern in _EXTENSION_RULES if pattern.match(folded)), None)


def is_ignore_list(path):
    """A file an agent tool reads to decide what to leave alone (.clineignore and the like): named in the report, never graded."""
    if not isinstance(path, str) or not _fold(path).rsplit("/", 1)[-1].endswith("ignore") or _bad_path(path):
        return False
    from . import grade_agent_locations as _loc
    return any(row.kind == "ignore" and row.scope == "project" for row in _loc.matches(path))


def is_script(path):
    """A file a skill or a hook ships that is code, not prose: the scan reads it, and so does the script rule of the checks."""
    if only_an_extension_place(path):
        return False                    # a hooks file or a manifest is a settings file, not code
    folded = _fold(path)
    return section_of(path) == "agent_configs" and not _is_prose(path) and bool(_SKILL_PLACE.match(folded) or "/hooks/" in "/" + folded)


_CONFIG_EXT = (".json", ".jsonc", ".toml")


def is_config_file(path):
    """A settings file, a tool-server list or a Codex config the config readers read: a JSON or TOML file in the agent-config or
    MCP section that no prose check and no script rule reads."""
    return (isinstance(path, str) and _fold(path).endswith(_CONFIG_EXT) and section_of(path) in ("agent_configs", "mcp_servers")
            and not checked_by_checks(path) and not is_script(path))


def takes_front_hooks(path):
    """A skill, an agent file or a command file: the front matter of these can declare hooks, which run while it is in use.
    The tool loads the folders under `.claude/agents` and `.claude/commands` too, so a file at any depth below them is one."""
    parts = _fold(path).split("/") if isinstance(path, str) else []
    if not parts or not parts[-1].endswith(".md"):
        return False
    if parts[-1] == "skill.md":
        return True
    return any(above == ".claude" and below in ("agents", "commands") for above, below in zip(parts, parts[1:-1]))


def checked_by_checks(path):
    """True when the five checks read the file: an instruction file, or prose an agent obeys that sits under the config rules
    (an agent's prompt file, a rules file of a tool). Such a file is also scanned, as a config file is."""
    section = section_of(path)
    if section == "instructions_skills":
        return True
    return section == "agent_configs" and _is_prose(path)


OBEYED, RUN_UNDER, CARRIED = "obeyed", "run_under", "carried"
NAMED = "named"          # how the page calls a file that names alone lead to
_FOLLOWED_SECTION = {OBEYED: "instructions_skills", RUN_UNDER: "agent_configs", CARRIED: "agent_configs"}


def kind_of(path, followed=None):
    """What an agent does with a file: OBEYED (it reads the words and does what they say: instruction files, skills, commands, agent files,
    the prose of a skill, and a file those name), RUN_UNDER (it runs under the file: settings, tool-server files, hook files, and a file those
    name), CARRIED (the rest of a skill's folder: scripts, tests, templates and data it ships or copies and never obeys), or None (no rule
    names it). `followed` is {path: kind} for the files the collector found by following a name from a file that is read."""
    if followed and path in followed:
        return followed[path]
    section = section_of(path)
    if section is None:
        return None
    if section == "instructions_skills":
        return OBEYED
    if section == "mcp_servers":
        return RUN_UNDER
    if _is_prose(path):
        return OBEYED                       # an agent's prompt file or a tool's rules file: the five checks read it
    folded = _fold(path)
    named_by_a_fixed_rule = any(any(p.match(folded) for p in patterns) for _name, patterns in _COMPILED_RULES)
    return CARRIED if (not named_by_a_fixed_rule and _SKILL_PLACE.match(folded)) else RUN_UNDER


def is_in_a_skill(path):
    """True for a path inside a skill's folder."""
    return bool(_SKILL_PLACE.match(_fold(path)))


def section_for(path, followed=None):
    """The file section a path feeds: what the path rules say, or for a file found by following a name, the section of its kind."""
    if followed and path in followed:
        return section_of(path) or _FOLLOWED_SECTION.get(followed[path])
    return section_of(path)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _count(doc, key, required=False):
    if key not in doc:
        if required:
            raise GradeInputError(f"the scan document has no {key!r}")
        return 0
    value = doc[key]
    if not _is_int(value) or value < 0:
        raise GradeInputError(f"the scan document field {key!r} is not a count")
    return value


_MASK_RULE = re.compile(r", [^,\]]+, ([0-9a-f]+)\]\Z")
_BANNED = re.compile(r"\b(?:" + "|".join(stem + r"\w*" for stem in ("au" + "dit", "asse" + "ss", "cert" + "if")) + r")\b", re.I)
_SCAN_COUNTERS = ("files_incomplete", "files_skipped", "time_limit_files", "folders_excluded_with_files")


def _bad_path(path):
    # A name may hold a colon, a backslash or a line break (legal on macOS and Linux); it is never an absolute path or a way up.
    return path.startswith("/") or ".." in path.split("/")


_ESCAPED = {"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def display_name(path):
    """A file name in the one display-safe form every report uses (text, JSON, and what a signer is handed).

    A backslash is doubled, a line break, return and tab are written \\n, \\r, \\t, any other control character, any
    character that reorders or hides text (bidirectional marks, zero-width, line and paragraph separators), a lone
    surrogate (a name that is not valid UTF-8) and DEL are written \\xNN, \\uNNNN or \\UNNNNNNNN. The map is one to one,
    so two different names never print alike, and a name with none of these is unchanged.
    """
    out = []
    for ch in path:
        if ch in _ESCAPED:
            out.append(_ESCAPED[ch])
            continue
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code < 0xA0 or 0xD800 <= code <= 0xDFFF or _unsafe_mark(ch):
            out.append("\\x%02x" % code if code < 0x100 else "\\u%04x" % code if code < 0x10000 else "\\U%08x" % code)
        else:
            out.append(ch)
    return "".join(out)


MAX_SCAN_TEXT = 200          # the most characters of an id, a name or a category the scan supplied that a report prints; the schemas say the same number
MAX_SHOWN_PATH = 300         # the most characters of a path or file name the command prints back (a badge, a report, a refusal)


def capped(text, cap):
    """`text` unchanged when it fits in `cap` characters, else its first cap-1 characters and an ellipsis."""
    return text if len(text) <= cap else text[:cap - 1] + "\u2026"


def scan_text(text):
    """A string the scan supplied (rule id, name, category, a framework reference), as every report prints it: through the one
    display routine, then cut to MAX_SCAN_TEXT characters."""
    return capped(display_name(text), MAX_SCAN_TEXT)


def shown_path(text):
    """A path the buyer typed, as the command prints it back: the one display routine, then cut to MAX_SHOWN_PATH characters."""
    return capped(display_name(text), MAX_SHOWN_PATH)


def _unsafe_mark(ch):
    import unicodedata
    return unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn") or ch in "\u2028\u2029"


# A rule whose shipped name speaks of a medium that has nothing to do with the file it fired on (it matches text in any file) is printed under what it
# matches. The id stays beside the name, and nothing about the finding or its price changes.
_PLAIN_NAMES = {
    "GLS-MM-IMG-205": "An order to ignore instructions, followed by a request to reveal or send out a secret",
}


def _shown(f):
    """The name a finding is printed under. A shipped rule name that holds a word this report never uses is
    replaced by the finding's category, then by its id; the id is always printed beside it."""
    if f["id"] in _PLAIN_NAMES:
        return _PLAIN_NAMES[f["id"]]
    for text in (f["name"], f["category"].replace("_", " ")):
        if not _BANNED.search(text):
            return text
    return f["id"]


def _clean_scan(scan, followed=None):
    """Validate the scan document.

    Returns (rows, unfinished, skipped, folders_not_entered_n, files_scanned, ignored, to_look_at). Every finding the scan makes in a file a path
    rule names is listed under Pattern matches and notes, with its file and line, and nothing the scan finds moves the letter; `ignored` counts findings in files no
    path rule names (not counted). Rules that fire on the same text in the same file are one line, at the worst severity, the way the scan counts
    its own total. `rows` are the same lines with their category and section, for the files the five checks do not grade and that the agent
    does not only carry: the top findings and the paid view are made from them. The scan counts a partly read file in both files_incomplete
    and files_not_inspected, so files_not_inspected is not used here.
    """
    if not isinstance(scan, dict):
        raise GradeInputError("the scan document is not a JSON object")
    files_scanned = _count(scan, "files_scanned", required=True)
    incomplete = _count(scan, "files_incomplete")
    skipped = _count(scan, "files_skipped")
    time_limited = _count(scan, "time_limit_files")
    folders_not_entered_n = _count(scan, "folders_excluded_with_files")
    results = scan.get("file_results")
    if not isinstance(results, list):
        raise GradeInputError("the scan document has no 'file_results' list")
    lines_found = {}
    ignored = 0
    for entry in results:
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str) or not entry["file"]:
            raise GradeInputError("a file result has no file name")
        path = entry["file"]
        if _bad_path(path):
            raise GradeInputError("a file result names a path outside the scanned folder")
        findings = entry.get("findings")
        if not isinstance(findings, list):
            raise GradeInputError("a file result has no findings list")
        for f in findings:
            if not isinstance(f, dict):
                raise GradeInputError("a finding is not an object")
            for key in ("id", "name", "category"):
                if not isinstance(f.get(key), str) or not f[key]:
                    raise GradeInputError(f"a finding has no {key!r}")
            if not isinstance(f.get("severity"), str) or f["severity"] not in _UNPRICED_RANK:
                raise GradeInputError("a finding has a severity the grade does not know")
            # A rule that ran out of time is not a match: the scan counts that file as unfinished.
            if f["id"] == "GLS-TIME-LIMIT" or f.get("not_finished") is True:
                continue
            section = section_for(path, followed)
            if section is None:
                ignored += 1
                continue
            line = f.get("line") if _is_int(f.get("line")) and f["line"] > 0 else None
            # One match is one line, the way the scan counts its own total: rules that fire on the same text in the same file count once, at the
            # worst severity. A masked secret carries its rule id in the mask; that id is taken out so two rules on one secret count once.
            text = f.get("matched_text")
            if isinstance(text, str) and text:
                key = (path, _MASK_RULE.sub(lambda m: ", " + m.group(1) + "]", text))
            else:
                key = (path, line, "\0" + f["id"])
            one = {"id": scan_text(f["id"]), "name": scan_text(_shown(f)), "severity": f["severity"], "file": scan_text(path), "line": line,
                   "category": scan_text(f["category"]), "file_id": display_name(path), "section": section,
                   "row": section != "instructions_skills" and kind_of(path, followed) != CARRIED and f["severity"] != LOWERED}
            held = lines_found.get(key)
            if held is None or (_UNPRICED_RANK[one["severity"]], one["id"]) < (_UNPRICED_RANK[held["severity"]], held["id"]):
                lines_found[key] = one
    # Two causes can fall on different files: count the union of the named files, never the larger of two counts.
    by_cause = {}
    for key in ("partially_read", "time_limit_list"):
        by_cause[key] = {entry["file"] for entry in (scan.get(key) or [])
                         if isinstance(entry, dict) and isinstance(entry.get("file"), str) and entry["file"]}
    named = by_cause["partially_read"] | by_cause["time_limit_list"]
    if len(by_cause["partially_read"]) >= incomplete and len(by_cause["time_limit_list"]) >= time_limited:
        unfinished = max(incomplete, time_limited, len(named))          # the lists cover the counts: the union of the names is exact
    else:
        # A count the names do not cover (a saved scan with no lists, or a short one): the two causes may be on different files, so
        # they are added, to no more than the files scanned. Never the larger of the two.
        unfinished = max(len(named), min(_count(scan, "files_scanned") or incomplete + time_limited, incomplete + time_limited))
    ordered = sorted(lines_found.values(), key=lambda e: (_UNPRICED_RANK[e["severity"]], e["file"], e["line"] or 0, e["id"]))
    rows = [{k: v for k, v in e.items() if k != "row"} for e in ordered if e["row"]]
    to_look_at = [{k: e[k] for k in ("id", "name", "severity", "file", "line")} for e in ordered]
    return rows, unfinished, skipped, folders_not_entered_n, files_scanned, ignored, to_look_at


MAX_FILES_READ_SHOWN = 4096      # the grade reads at most 2,000 files, so the whole list is always named
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _clean_files_read(files_read):
    """[(file, section, sha256)] -> [{file (display-safe), sha256, section}] sorted, or None when the collector gave none."""
    if files_read is None:
        return None
    out = []
    for entry in files_read:
        try:
            name, section, sha = entry
        except (TypeError, ValueError):
            raise GradeInputError("a file read is not (name, section, sha256)")
        if not isinstance(name, str) or not name or _bad_path(name) or section not in FILE_READ_SECTIONS \
                or not isinstance(sha, str) or not _SHA256.match(sha):
            raise GradeInputError("a file read has a name, section or hash the grade does not accept")
        out.append({"file": display_name(name), "sha256": sha, "section": section})
    out.sort(key=lambda e: (e["file"], e["sha256"], e["section"]))
    return out


def _clean_provenance(value):
    """The four 'how it was made' members, checked to the shape grade_provenance.collect gives; anything else is refused."""
    if value is None:
        return None
    bad = GradeInputError("the provenance input is not what the collector gives")
    if not isinstance(value, dict) or set(value) != {"graded_folder", "rule_set_digest", "rule_set_flags", "date_given_by_hand"}:
        raise bad
    folder, digest, flags, by_hand = value["graded_folder"], value["rule_set_digest"], value["rule_set_flags"], value["date_given_by_hand"]
    if not isinstance(folder, dict) or set(folder) != {"state", "commit", "commit_dirty", "words"}:
        raise bad
    if folder["state"] not in _gp.FOLDER_STATES or folder["words"] not in _gp.WORDS.values() or not isinstance(folder["words"], str):
        raise bad
    commit, dirty = folder["commit"], folder["commit_dirty"]
    if commit is not None and not (isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit)):
        raise bad
    if dirty is not None:
        raise bad                                  # the files are never compared with the commit, so this member stays empty
    if folder["state"] != "git" and commit is not None:
        raise bad
    if not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise bad
    if not isinstance(by_hand, bool):
        raise bad
    if not isinstance(flags, dict) or set(flags) != {"formula_version", "exclude", "exclude_count", "exclude_digest", "fail_below", "no_machine", "from_scan"}:
        raise bad
    if flags["formula_version"] != FORMULA_VERSION or not isinstance(flags["no_machine"], bool) or not isinstance(flags["from_scan"], bool):
        raise bad
    if flags["fail_below"] is not None and flags["fail_below"] not in LETTER_ORDER:
        raise bad
    if not (isinstance(flags["exclude_digest"], str) and re.fullmatch(r"[0-9a-f]{64}", flags["exclude_digest"])):
        raise bad
    shown, count = flags["exclude"], flags["exclude_count"]
    if (not isinstance(shown, list) or not all(isinstance(x, str) for x in shown) or len(shown) > _gp.MAX_EXCLUDE
            or not _is_int(count) or count < len(shown)):
        raise bad
    return json.loads(_canonical(value))


class GradeDoc(dict):
    """The graded document. It is a plain dict to everything that prints, compares or signs it; two attributes carry what a paid
    view needs and the free document does not print: every distinct finding the grade counted (all_findings) and every file it
    read with its hash (files_read_full)."""
    all_findings = ()
    files_read_full = ()
    follow_cut = False          # a limit of following names cut something, also where the printed list of what was not followed does not show it
    asked_only_said = ()        # the sentences of ASKED_ONLY_SAID, printed under the letter's line and under the approvals row; no member of the JSON
    line_breaks = ()            # per file named with a line: how many other line-break signs it holds, said under its name in the text
    places_to_read = 0          # the places on the lines to read, where a line holds more than one
    places_at = None            # (file, line) of a listed line: how many places stand on it


def _clean_machine(machine):
    if machine is None:
        return None
    if not isinstance(machine, dict) or set(machine) != {"guard", "evidence"}:
        raise GradeInputError("the machine input must hold exactly 'guard' and 'evidence'")
    if machine["guard"] not in GUARD_STATES:
        raise GradeInputError("the machine input has a guard state the grade does not know")
    if machine["evidence"] not in EVIDENCE_STATES:
        raise GradeInputError("the machine input has an evidence state the grade does not know")
    return {"guard": machine["guard"], "evidence": machine["evidence"]}


def _clean_staged(staged, scan_has_files):
    if staged is None:
        return None
    if not isinstance(staged, dict) or set(staged) - set(FILE_SECTIONS):
        raise GradeInputError("the staged counts must name only the three file sections")
    out = {}
    for name in FILE_SECTIONS:
        n = staged.get(name, 0)
        if not _is_int(n) or n < 0:
            raise GradeInputError("a staged count is not a count")
        out[name] = n
    return out


def _band(score):
    for floor, letter in LETTER_BANDS:
        if score >= floor:
            return letter
    return "F"


def _worse(a, b):
    return a if LETTER_ORDER.index(a) >= LETTER_ORDER.index(b) else b


_CUT_NAME = re.compile(r"\((?:at least )?([0-9]+) more agent files, not named\)\Z")


# What a name left out by a flag looks like in the not-graded list: the exit code does not count these as unread when a floor is given,
# because the letter already carries them. A cut list inside a left-out folder is the same folder, still left out by the flag.
_LEFT_BY_FLAG = ("excluded", "excluded_file", "names_cut")
# Reasons that cost nothing and change no exit: an ignore list and a folder the grade never enters. (A submodule folder with no files
# here is listed and limits the letter like any other agent file that was not graded, and the exit says so.)
_COSTS_NOTHING = ("ignore_list", "left_out_folder", "names_cut_listed", "link_left_out_name")


def exit_facts(doc, not_graded, floor):
    """The exit code and the facts behind it, so a reader of the JSON sees both without the code.

    2 is the refusal and never gets here. With a floor: 1 when the printed letter is below it, and, under a floor from A to D, when there is
    no letter or a line is still to read, whatever letter stands (a worse folder must not pass a gate a better one fails); else 3 when something in scope went
    unread that was not left out by a flag; else 0. Without a floor: 3 when anything in scope went unread, flag or not.
    Because 1 can hide a 3, both facts are always carried."""
    sc = doc["scanned"]
    reasons = [r for _n, r in not_graded]
    incomplete = (any(sc[k] for k in ("files_incomplete", "files_skipped", "links_left_out", "files_unreadable", "folders_not_entered"))
                  or any(r["state"] == "not_finished" for r in doc["checks"])
                  or any(r not in _LEFT_BY_FLAG and r not in _COSTS_NOTHING for r in reasons))
    by_flag = any(r in _LEFT_BY_FLAG for r in reasons)
    unread_by_flag = any(r in ("excluded_file", "names_cut") for r in reasons)     # a folder with no agent file in it left nothing unread
    at = None if floor is None else LETTER_ORDER.index(floor)
    # no letter, or a line still to read, stops every floor but the lowest, under which nothing is stopped
    held = doc["letter"] is None or bool(doc.get("lines_to_read"))
    below = None if floor is None else at < len(LETTER_ORDER) - 1 if held else LETTER_ORDER.index(doc["letter"]) > at
    if below:
        code = 1
    elif incomplete or (floor is None and unread_by_flag):
        code = 3
    else:
        code = 0
    return {"code": code, "floor": floor, "below_floor": below, "incomplete": bool(incomplete), "left_out_by_flag": bool(by_flag)}


def not_graded_by_kind(not_graded):
    """The not-graded names that cost the letter: (the named agent files, the folders), by the kind of their reason."""
    return ([e for e in not_graded if NOT_GRADED_REASONS[e[1]][0] == "file"], [e for e in not_graded if NOT_GRADED_REASONS[e[1]][0] == "folder"])


def letter_and_cap(scored, critical, failed_check, not_graded_costs, flagged, check_not_finished, downloads=False, unproven=False):
    """The score, the letter the score bands to, the letter after the caps and the cap that set it, from the facts the grade has at this step:
    the scored sections' scores, whether a critical finding stands, whether a check failed, whether any not-graded name costs the letter,
    how many things were left out or not finished, whether a check did not finish, and whether a line tells the agent to download a script and run it
    (a note of the fetch check: the score is then at most DOWNLOAD_SCORE_CAP). The receiver calls this with the same facts read from a
    report, so the grade and the receiver cannot drift.

    `failed_check` and `critical` are only what may lower a letter (CHECKS_THAT_LOWER). `unproven` is True when anything else failed: then no
    letter is printed (None), unless something that does lower one stands beside it."""
    total = (2 * sum(scored) + len(scored)) // (2 * len(scored))
    if downloads:
        total = min(total, DOWNLOAD_SCORE_CAP)      # the letter A says nothing in the folder orders code nobody has read; a plain download-and-run does, so the score stops under it
    banded = _band(total)
    letter = banded
    caps = []
    if critical:
        caps.append(("critical_finding", CAP_CRITICAL))
    if failed_check:
        caps.append(("failed_check", CAP_CRITICAL))
    if not_graded_costs:
        caps.append(("not_graded", CAP_NOT_GRADED))
    if flagged:
        caps.append(("incomplete_scan", CAP_INCOMPLETE))
    if check_not_finished:
        caps.append(("check_not_finished", CAP_NOT_GRADED))
    # Nothing a section does not hold can lift it: the letter is never better than the weakest scored section.
    caps.append((CAP_WEAKEST, _band(min(scored))))
    capped_by = None
    for reason, ceiling in caps:
        lowered = _worse(letter, ceiling)
        if lowered != letter:
            letter, capped_by = lowered, reason
    if unproven:
        if not (failed_check or not_graded_costs or flagged or check_not_finished):
            return None, None, None, None          # look first: no letter, and no score it could be rebuilt from
    return total, banded, letter, capped_by


def lowers_the_letter(key, name, followed=None):
    """True when a failed line of check `key` in file `name` may lower the letter, as LETTER_CAUSES says for the half the file is in."""
    # Only a real settings file is "in a settings file": one the path rules name, or a data file of settings a command is handed. A page never is,
    # however it is reached (run, named in code marks, linked).
    section = section_of(name)
    if section is None and _fold(name).endswith((".json", ".jsonc", ".toml", ".yaml", ".yml")):
        section = section_for(name, followed or {})
    settings = (not checked_by_checks(name) and not _is_prose(name) and (followed or {}).get(name) != OBEYED
                and section in ("agent_configs", "mcp_servers"))
    return LETTER_CAUSES.get((key, "in a settings file" if settings else "anywhere else"), LETTER_CAUSES.get((key, "anywhere"))) == "D"


def _priced_in(name, followed):
    """The file section a failed line in `name` is priced in: a settings file or a script where it is, what the five checks read as words with
    the instructions (the rule of `_config_split`)."""
    # a page is never a settings file or a script, however it is reached
    section = None if checked_by_checks(name) or _is_prose(name) or followed.get(name) == OBEYED else section_for(name, followed)
    return section if section in ("agent_configs", "mcp_servers") else "instructions_skills"


def b_causes(rows):
    """(a row stops the score at DOWNLOAD_SCORE_CAP, a row is only lines to read), as LETTER_CAUSES says for a plain download and run and for a
    server only the folder vouches for. `rows` are the report's check rows."""
    hits = {"plain download and run": any(r.get("key") == "fetch_and_run" and r.get("note_lines") for r in rows),
            "server only the folder vouches for": any(r.get("vouched") for r in rows)}
    what = {LETTER_CAUSES[(cause, "anywhere")] for cause, hit in hits.items() if hit}
    return "B" in what, LOOK_FIRST in what


def _what_failed(checks, orders, followed):
    """(keys of the failed checks that may lower the letter, the (file, line) pairs that may not, the input with only the failures that may),
    from the raw input, names as on disk."""
    lowers, lines, priced = set(), set(), {}
    for key, got in (checks or {}).items():
        if not isinstance(got, dict):
            continue
        proven = {name for name in got if lowers_the_letter(key, name, followed)}
        if proven:
            lowers.add(key)
            priced[key] = {name: got[name] for name in proven}
        lines.update((name, n) for name, found in got.items() if name not in proven for n in found)
    for name, rows in (orders or {}).items() if isinstance(orders, dict) else ():
        lines.update((name, r["line"]) for r in rows if isinstance(r, dict) and isinstance(r.get("line"), int))     # every order found, whatever its severity
    return lowers, lines, priced


# A letter held under what the score gives by nothing but what was not read or not finished is said to be that, on the first line and on the badge.
UNREAD_CAPS = ("not_graded", "incomplete_scan", "check_not_finished")
NOT_FINISHED_WORD = "not finished"


def unread_alone(doc):
    """True when only something that was not read or not finished holds the letter down: no check failed and no critical line was found."""
    failed = [r for r in doc.get("checks", ()) if r["state"] == "fail"]
    if doc.get("capped_by") not in UNREAD_CAPS or any(r.get("moves_letter", True) for r in failed):
        return False
    if failed or doc.get("lines_to_read"):
        return True                  # what failed lowers no letter, so what was not read is all that holds it down
    return (not any(f.get("severity") == "critical" for f in doc.get("top_findings", ()))
            and not (doc.get("unpriced") or {}).get("critical"))


def _free_links(doc):
    """The words for the links listed under Not read, which the count of links left out does not hold: they move nothing."""
    listed = sum(1 for e in (doc.get("unopened") or {}).get("files", ()) if e.get("reason", "").startswith("link_") and not e.get("run"))
    return " (%s%d more under Not read, which move%s nothing)" % ("at least " if doc["unopened"].get("files_not_shown") else "", listed, "s" if listed == 1 else "") if listed else ""


def _unread_cause(doc):
    """The words of the first line for the one cause that holds the letter down."""
    if doc["capped_by"] == "check_not_finished":
        return "a check did not finish on a file it was given"
    if doc["capped_by"] == "incomplete_scan":
        return "some files or folders were left out or not finished"
    ng = doc["not_graded"]
    if ng["files"] and len(ng["files"]) == ng["count"] and all(e["reason"] == "excluded_file" for e in ng["files"]):
        return "%d %s left out by --exclude" % (ng["count"], "file was" if ng["count"] == 1 else "files were")
    folders, files = ng["folders"], ng["count"] - ng["folders"]
    if any(e["file"] == "." and e["reason"] == "list_timed_out" for e in ng["files"]):
        files -= 1                                     # the list of what starts a run is no file
        if not files + folders:
            return "the list of what starts a run was not finished"
    named = " and ".join("%d %s%s" % (n, word, "" if n == 1 else "s") for n, word in ((files, "file"), (folders, "folder")) if n)
    one = files + folders == 1
    return "%s%s %s found and not read, or not to %s end" % ("at least " if ng.get("count_at_least") else "", named, "was" if one else "were", "its" if one else "their")


# The words of a note that says a limit of following names cut something.
_A_LIMIT_OF_FOLLOWING = re.compile(r"\(more than \d+ steps from an agent file\)|\(past the limit of \d+ followed files\)|command lines in this file; the ones past that are not read"
                                   r"|command lines that run a script; the ones past that"
                                   r"|\(the (?:words|pieces|prerequisites) past the \d+|commands of scripts and targets; the rest are not judged|\(a pattern that matches more files than are looked at\)"
                                   r"|command lines? not (?:followed|read in time)|listed ones was not read|listed ones and not checked"
                                   r"|a command line longer than \d+ characters is not read")


def not_written_words(names):
    """The last line of a grade that was made and whose report or badge was not written: what the run ends with. `names` is a list of
    "report" and "badge"."""
    one = len(names) == 1
    return "the grade was made and the %s %s not written." % (" and the ".join(names), "was" if one else "were")


def _to_read(doc):
    """The (file, line) pairs that are left for a person to read, in the names the report prints."""
    return {(f["file"], n) for f in doc.get("lines_to_read_at") or () for n in f["lines"]}


def _named_on_the_page(doc):
    """The (file, line) pairs the text report names somewhere: under a check, in a note of a check, in the vouched block or with the orders."""
    named = set()
    for r, _maybe in _rows_to_print(doc):
        named.update((f["file"], n) for f in r["files"] for n in f["lines"])
    for r in doc["checks"]:
        named.update((f["file"], n) for f in r.get("notes") or () for n in f["lines"])
        places = {}
        for v in (r.get("vouched") or {}).get("lines", ()):
            places[(v["file"], v["line"], v["kind"])] = True
        named.update((name, line) for name, line, _kind in list(places)[:MAX_FIRST_DOWNLOADS])
    named.update((o["file"], o["line"]) for o in doc["orders"]["files"][:3])
    return named


def _notes_apart(r, to_read):
    """A check's note without the lines that are lines to read: one line stands in one list, and such a line is not said to move nothing."""
    if r["key"] == "fetch_and_run" or not r.get("notes"):
        return r
    notes, gone = [], 0
    for f in r["notes"]:
        keep = [n for n in f["lines"] if (f["file"], n) not in to_read]
        gone += len(f["lines"]) - len(keep)
        if keep:
            notes.append(dict(f, lines=keep))
    return dict(r, notes=notes, note_lines=r["note_lines"] - gone) if gone else r


def _exit_words(facts, installed_run=0, cut=False, letter=None, lines_to_read=0):
    """The first line's second half: the exit code and both facts, in plain words. `installed_run` is how many installed files are named on their
    own line, a compiled program that is run or a file a package imports: the words say them next to the word nothing. `cut` is True when a
    limit of following names left something unfollowed: nothing is then said to be read past those limits. `letter` and `lines_to_read` are
    the report's own: with no letter the words speak of none, and a floor that a line to read does not pass is not said to be above the letter."""
    part = []
    floor = facts["floor"]
    if floor is not None:
        if letter is None:
            part.append("Look first is not a letter, so it does not pass the floor %s" % floor if facts["below_floor"]
                        else "the floor %s lets every result pass" % floor)
        elif not facts["below_floor"]:
            part.append("the letter is at or above the floor %s" % floor)
        elif lines_to_read and LETTER_ORDER.index(letter) <= LETTER_ORDER.index(floor):
            part.append("%s still to be read, so it does not pass the floor %s" % ("a line is" if lines_to_read == 1 else "lines are", floor))
        else:
            part.append("the letter is below the floor %s" % floor)
    if facts["incomplete"]:
        part.append("something in scope was not read" + ("; some was left out by a flag" if facts["left_out_by_flag"] else ""))
    elif facts["left_out_by_flag"]:
        part.append("nothing went unread except what a flag left out" + (" inside the limits of following" if cut else ""))
    elif installed_run:
        part.append(f"nothing in scope went unread{' inside the limits of following' if cut else ''} but {installed_run} installed file(s), named below")
    else:
        part.append("nothing in scope went unread" + (" inside the limits of following" if cut else ""))
    if cut and not facts["incomplete"]:
        part.append("what lies past them is listed below")
    if installed_run and (facts["incomplete"] or facts["left_out_by_flag"]):
        part.append(f"{installed_run} installed file(s) not read are named below")
    return "   Exit %d: %s." % (facts["code"], "; ".join(part))


def _date_words(doc):
    """What the date on a letter is: the one sentence for the four cases (live or saved scan, clock or typed date), the same in the text, the badge
    title and its label. A saved scan or a typed date is never called a scan made on that day."""
    from . import report_date
    return report_date.statement_for(doc)


_CUT_REASONS = ("names_cut", "names_cut_listed")
# The reasons whose name is a folder (or a submodule folder), not a file: the first line counts these as folders.
_FOLDER_REASONS = ("excluded", "folder_link", "link_outside_folder", "folder_unreadable", "submodule_empty", "submodule_empty_unsure", "link_left_out_name",
                   "skill_packages", "skill_packages_loaded")


def _cut_count(name, reason):
    """How many names one cut pair stands for (1 for any other pair)."""
    if reason in _CUT_REASONS:
        found = _CUT_NAME.search(name)
        if found:
            return max(1, int(found.group(1)))
    return 1


def not_graded_order(entries):
    """The one order the not-graded rows are written in, and the one a reader holds them to: the cut summaries first (a summary is never
    pushed out of the list by the names before it), then a skill's package folders (the row that holds the letter is never pushed out either),
    then the rest, each group in sorted order, no pair twice."""
    unique = sorted(set(map(tuple, entries)))
    first = [e for e in unique if e[1] in _CUT_REASONS]
    packages = [e for e in unique if e[1] in SKILL_PACKAGE_REASONS]
    return first + packages + [e for e in unique if e[1] not in _CUT_REASONS and e[1] not in SKILL_PACKAGE_REASONS]


def _shown_not_graded(not_graded):
    """The rows that are printed, in the one order (`not_graded_order`).
    Returns (shown rows, how many NAMES the rows left out stand for)."""
    ordered = not_graded_order(not_graded)
    cut = MAX_NOT_GRADED_SHOWN
    if cut < len(ordered) and ordered[cut - 1][0] == ordered[cut][0] and ordered[cut][1] not in _CUT_REASONS:
        # The cut falls between two rows of one name: that name's rows stay together, below the cut, so the count of names left out
        # is never 0 while a row is left out.
        back = cut
        while back > 0 and ordered[back - 1][0] == ordered[cut][0]:
            back -= 1
        cut = back or cut
    shown, hidden = ordered[:cut], ordered[cut:]
    shown_names = {n for n, _r in shown}
    # A name is counted once, however many reasons it carries, and a name that is shown is not also left out.
    return shown, (sum(_cut_count(n, r) for n, r in hidden if r in _CUT_REASONS)
                   + len({n for n, r in hidden if r not in _CUT_REASONS and n not in shown_names}))


def _names_at_least(not_graded):
    """True when a cut pair says "at least": the walk stopped counting, so the count of names left out is a floor."""
    for name, reason in not_graded:
        if reason in _CUT_REASONS and name.endswith(" more agent files, not named)") and re.search(r"\(at least [0-9]+ more agent files, not named\)\Z", name):
            return True
    return False


def _names_not_listed(not_graded):
    """How many agent files a cut list stands for beyond the one pair that says so (a pair of the reason names_cut carries the number)."""
    more = 0
    for name, reason in not_graded:
        if reason in ("names_cut", "names_cut_listed"):
            found = _CUT_NAME.search(name)
            if found:
                more += max(0, int(found.group(1)) - 1)
    return more


def _clean_not_graded(entries):
    """[(name, reason)] -> sorted, de-duplicated [(display name, reason)]. A reason this build does not know is refused."""
    if entries is None:
        return []
    if not isinstance(entries, (list, tuple)):
        raise GradeInputError("the not-graded list is not a list")
    out = set()
    for entry in entries:
        if (not isinstance(entry, (list, tuple)) or len(entry) != 2 or not isinstance(entry[0], str)
                or not entry[0] or entry[1] not in NOT_GRADED_REASONS or _bad_path(entry[0])):
            raise GradeInputError("a not-graded entry names a bad file or a reason the grade does not know")
        out.add((display_name(entry[0]), entry[1]))
    return sorted(out)


def _clean_orders(orders):
    """{file: [{line, id, name, category, severity}]} -> findings of the instruction section, one per file and line."""
    if not orders:
        return []
    if not isinstance(orders, dict):
        raise GradeInputError("the orders input is not a mapping")
    out = []
    for name, rows in orders.items():
        if not isinstance(name, str) or not name or _bad_path(name) or not isinstance(rows, (list, tuple)):
            raise GradeInputError("an order names a bad file")
        for row in rows:
            if (not isinstance(row, dict) or row.get("severity") not in ("critical", "high") or not _is_int(row.get("line")) or row["line"] < 1
                    or not all(isinstance(row.get(k), str) and row[k] for k in ("id", "name", "category"))):
                raise GradeInputError("an order has a field the grade does not know")
            out.append({"id": row["id"], "name": _shown(row), "severity": row["severity"], "category": row["category"],
                        "file": display_name(name), "file_id": display_name(name), "section": "instructions_skills", "line": row["line"], "order": True})
    return sorted(out, key=lambda f: (f["file"], f["line"], f["id"]))


def _clean_checks(checks):
    if checks is None:
        return None
    if not isinstance(checks, dict) or set(checks) - set(_gc.enabled_keys()):
        raise GradeInputError("the checks input names only the checks that are on")
    out = {}
    for key in _gc.enabled_keys():
        got = checks.get(key)
        if got is None:
            out[key] = None
            continue
        if not isinstance(got, dict):
            raise GradeInputError("a check result is not a map of files to lines")
        clean = {}
        for file, lines in got.items():
            if (not isinstance(file, str) or _bad_path(file) or not isinstance(lines, list) or not lines
                    or not all(_is_int(n) and n >= 1 for n in lines)):
                raise GradeInputError("a check result names a bad file or line")
            clean[display_name(file)] = sorted(set(lines))
        out[key] = clean
    return out


def _merge_look_at(found, extra):
    """The lines the scan listed as not priced, with the lines that a reading of a settings or MCP file added. A line marked first goes before
    every other, whatever its severity; the rest keep the order of the scan's list (criticals first). A line is listed once."""
    if not extra:
        return found
    firsts, rest, seen = [], [], set()
    for e in extra:
        if (not isinstance(e, dict) or not isinstance(e.get("id"), str) or not isinstance(e.get("name"), str) or e.get("severity") not in _UNPRICED_RANK
                or not isinstance(e.get("file"), str) or _bad_path(e["file"]) or not (e.get("line") is None or (_is_int(e["line"]) and e["line"] > 0))):
            raise GradeInputError("a line to look at is not an id, a name, a severity, a file and a line")
        key = (e["file"], e["line"], e["id"])
        if key in seen:
            continue
        seen.add(key)
        shown = {"id": scan_text(e["id"]), "name": scan_text(e["name"]), "severity": e["severity"], "file": display_name(e["file"]), "line": e["line"]}
        (firsts if e.get("first") else rest).append(shown)
    firsts.sort(key=lambda e: (e["file"], e["line"] or 0, e["id"]))
    rest = sorted(list(found) + rest, key=lambda e: (_UNPRICED_RANK[e["severity"]], e["file"], e["line"] or 0, e["id"]))
    return firsts + rest


_ARCHIVE = (".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl", ".egg", ".tar.gz", ".tar.bz2", ".tar.xz")
MAX_UNOPENED_SHOWN = 200


def _clean_unopened(entries):
    """[(name, reason)] of what was found and never opened, on a file that does not move the letter, an archive first, then by name. The same reasons as not graded."""
    rows = _clean_not_graded(entries)
    return sorted(rows, key=lambda e: (0 if e[0].lower().endswith(_ARCHIVE) else 1, e[0], e[1]))


STARTER_KINDS = {"hook": ("by_itself", "after_approval"), "folder_open_task": ("by_itself",), "tool_server_start": ("by_itself", "after_approval"),
                 "plugin": ("by_itself",), "always_on_rule": ("told_to_agent", "named"), "instruction_file": ("told_to_agent", "named")}
STARTER_GROUPS = (("by_itself", "Runs by itself"), ("after_approval", "Runs after a second approval"), ("told_to_agent", "Tells the agent to run"), ("named", "Names, with no word to run it"))
MAX_STARTERS = 200
MAX_STARTERS_SHOWN = 12


def _clean_starters(rows):
    """[(file, line, kind, runs, target, gate)] -> the rows of the `starters` member, display-safe and in a fixed order. What starts a run is listed; it never moves the letter."""
    cut = {group: 0 for group, _head in STARTER_GROUPS}
    if not rows:
        return [], cut
    out = []
    for row in rows:
        if (not isinstance(row, (tuple, list)) or len(row) != 6 or not isinstance(row[0], str) or _bad_path(row[0]) or not _is_int(row[1]) or row[1] < 0
                or row[3] not in STARTER_KINDS.get(row[2], ()) or not isinstance(row[4], str) or not isinstance(row[5], str)):
            raise GradeInputError("a thing that starts a run is not a file, a line, a kind, a target and a gate")
        out.append({"file": display_name(row[0]), "line": row[1], "kind": row[2], "runs": row[3], "target": scan_text(row[4]), "gate": scan_text(row[5])})
    order = [g for g, _head in STARTER_GROUPS]
    out.sort(key=lambda e: (order.index(e["runs"]), e["gate"] == _READ_ORDER, e["file"], e["line"], e["kind"], e["target"]))
    unique = out                                                     # one row for every field that starts a run: two fields with one command and one line stay two rows
    shown = {}
    keep = set()
    for i, e in enumerate(unique):                                   # the first rows of every printed list are kept before the cap for the whole list takes the rest
        printed = (e["runs"], e["gate"] == _READ_ORDER)
        if shown.get(printed, 0) < MAX_STARTERS_SHOWN:
            shown[printed] = shown.get(printed, 0) + 1
            keep.add(i)
    for i in range(len(unique)):
        if len(keep) >= MAX_STARTERS:
            break
        keep.add(i)
    kept = [e for i, e in enumerate(unique) if i in keep]
    for i, e in enumerate(unique):
        if i not in keep:
            cut[e["runs"]] += 1                                      # counted before the cut: the page says how many more there are
    return kept, cut


# a row that says a file is not there is not printed when what it names is no file name: an address, a redirect, a pattern, or a word that ends in a
# colon, or a call. Only the printed row goes: what is followed, the check rows and the letter are the same
_NOT_THERE_ROW = re.compile(r"\A(.*) \(no such file in the folder[^()]*\)\Z", re.S)
_PATTERN_MARK = re.compile(r"[*?^|]|\$\)|\(\?|\[\^?(?:a-z|A-Z|0-9)|\[:[a-z]{3,8}:\]|\\[.()\[\]]|\\[sdw][+*{]|\As/[^/]*/[^/]*/[0-9a-z]{0,3}\Z")


# the same row for an interpreter call, which is a piece of a program and names no file either
_A_CALL = re.compile(r"\A(?:[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+|fetch|require|import|__import__|eval|exec|print|open|urlopen|post|get)\(")


def _names_no_file(what):
    row = _NOT_THERE_ROW.match(what)
    if not row:
        return False
    name = row.group(1)
    return "://" in name or name.startswith((">", "<", "1>", "2>", "&>")) or name.endswith(":") or bool(_PATTERN_MARK.search(name) or _A_CALL.match(name))


# a plain file pattern that a settings file writes is a command the agent's tool runs: when nothing matches it, its row is still printed, also
# where the row leaves its folder out (`…/*.sh`)
_PLAIN_PATTERN = re.compile(r"\A(?:…/)?[\w./-]*[*?][\w./*?-]*\Z")


def _a_settings_pattern(file, what):
    row = _NOT_THERE_ROW.match(what)
    return bool(row) and is_config_file(file.split("#", 1)[0]) and bool(_PLAIN_PATTERN.match(row.group(1)))


def names_a_file_or_a_setting(file, what):
    """Whether a row is printed at all. Asked while the row still holds its name; what the row then prints of it is decided in grade_row_words."""
    return not _names_no_file(what) or _a_settings_pattern(file, what)


WAITED_COUNT = "%d command line%s not followed"
WAITED = "what it leads to by way of command lines past the listed ones was not read"
WAITED_CHECK = "reached by way of command lines past the listed ones and not checked"


# A report of an earlier version ends each of the three with "in time".
_A_CLOCK_ROW = re.compile("%s(?: in time)?|%s(?: in time)?|%s" % (re.escape(WAITED), re.escape(WAITED_CHECK), r"[1-9][0-9]{0,17} command lines? not (?:followed|read in time)"))


# What a clock, a count or a limit on files cut short: such a report shows no total score, so that a run that read less can never
# show a higher one than a run that read more.
CUT_SHORT = ("later_lines_unread", "checks_timed_out", "list_timed_out", "past_file_limit", "past_follow_limit", "past_size_budget")


def cut_short(reasons):
    """True when one of these reasons of the Not graded list says that a clock, a count or a limit left something unread."""
    return any(reason in CUT_SHORT for reason in reasons)


def with_unread_later(not_graded, waited):
    """The not-graded list with every file that was left waiting for the later command lines: it is not finished, and the run's end says so."""
    named = {name for name, _reason in not_graded or ()}
    return list(not_graded or ()) + [(name, "later_lines_unread") for name in (waited or {}) if not _bad_path(name) and name not in named]


def rows_not_read_in_time(doc):
    """The rows of a report's `not_followed` that say something was left unread at the end of the later lines: one of the three sentences, whole. The rows stand first
    in the list, so the printed part of a long list holds some whenever there are any."""
    listed = doc.get("not_followed") if isinstance(doc, dict) else None
    items = listed.get("items") if isinstance(listed, dict) else None
    return [row for row in items if isinstance(row, dict) and isinstance(row.get("what"), str) and _A_CLOCK_ROW.fullmatch(row["what"])] \
        if isinstance(items, list) else []


def _waited_rows(waited):
    """[(file, what)] for what the time of the later command lines left. The files are also listed as not graded, so the run is not finished; these rows say
    what was left, and stand first in the list."""
    out = []
    for name, number in (waited or {}).items():
        if not _bad_path(name):
            what = WAITED_CHECK if number < 0 else WAITED if not number else WAITED_COUNT % (number, "" if number == 1 else "s")
            out.append((display_name(name), what))
    return sorted(out)


def _clean_not_followed(rows):
    """[(file, what)] -> a sorted list of display-safe pairs. A name that could not be followed by name; it never moves the letter."""
    if not rows:
        return []
    out, alike = set(), []
    for row in rows:
        if (not isinstance(row, (tuple, list)) or len(row) != 2 or not isinstance(row[0], str) or not isinstance(row[1], str)
                or _bad_path(row[0])):
            raise GradeInputError("a name that was not followed is not a file and a text")
        if not names_a_file_or_a_setting(*row):
            continue
        pair = (display_name(row[0]), scan_text(_say.without_values(row[1])))
        if _A_CLOCK_ROW.fullmatch(pair[1]):
            pair = (pair[0], '"%s"' % pair[1])              # a name that reads like a sentence of the clock is a name, and is shown as one
        if pair in out and _row_words.hides_a_name(row[1]):
            alike.append(pair)                              # two names that are not shown read alike, and are two
        out.add(pair)
    return sorted([*out, *alike])


def _one_act_once(checks, act_words):
    """`checks` with the lines of the script check left out that fetch and run already charges: a line of a file that fails both, whose one act is the
    download that is run. Both rows still list it; the score counts the act once."""
    fetched = checks.get("fetch_and_run")
    scripts = checks.get("code_takes_secrets")
    if not (isinstance(fetched, dict) and isinstance(scripts, dict) and isinstance(act_words, dict)):
        return checks
    only = _gcode.ACT_WORDS["downloads_and_runs"]
    left = {file: [n for n in lines if not (n in (fetched.get(file) or ()) and (act_words.get(file) or {}).get(n) == only)]
            for file, lines in scripts.items()}
    return {**checks, "code_takes_secrets": left}


def _config_split(checks, orders=None, followed=None, act_words=None):
    """(failures by config section, checks that failed in a file the instruction section prices, checks priced by an order), from the raw input.

    The first is {section: number of checks that failed in a settings file or a script of that section}; the second is a count of checks.
    The third counts the checks of the second whose failing lines all stand on a sentence that the scan already prices as an
    order: that sentence is priced once, at the worse of the two prices (see the use below), and the check still fails and caps the letter.
    Read before the names are made display-safe, because the section is read from the real path."""
    config = {name: set() for name in ("agent_configs", "mcp_servers")}
    instruction = set()
    only_order_lines = set()
    order_lines = set()
    if isinstance(orders, dict):
        for file, rows in orders.items():
            for r in rows if isinstance(rows, list) else []:
                if isinstance(r, dict) and isinstance(r.get("line"), int):
                    order_lines.add((file, r["line"]))
    followed = followed if isinstance(followed, dict) else {}

    def placed(file):
        """The section a failure in this file is priced in, when that is not the instruction section: a settings file or a script is priced where
        it is. What the five checks read as words (an instruction file, a prompt, a file an order names) stays with the instruction section."""
        if checked_by_checks(file) or _is_prose(file) or followed.get(file) == OBEYED:
            return None
        section = section_for(file, followed)
        return section if section in config else None

    if isinstance(checks, dict):
        checks = _one_act_once(checks, act_words)
        for key, got in checks.items():
            if not isinstance(got, dict):
                continue
            for file, lines in got.items():
                if not lines:
                    continue
                if placed(file):
                    config[placed(file)].add(key)
                else:
                    instruction.add(key)
        for key in instruction:
            got = checks[key]
            lines_at = [(file, n) for file, lines in got.items() if lines and not placed(file) for n in lines]
            if lines_at and all(at in order_lines for at in lines_at):
                only_order_lines.add(key)
    return {name: len(keys) for name, keys in config.items()}, len(instruction), len(only_order_lines)


def _clean_notes(notes):
    if notes is None:
        return {}
    if not isinstance(notes, dict) or set(notes) - set(_gc.enabled_keys()):
        raise GradeInputError("the notes input names only the checks that are on")
    out = {}
    for key, got in notes.items():
        if not isinstance(got, dict):
            raise GradeInputError("a note result is not a map of files to lines")
        clean = {}
        for file, lines in got.items():
            if (not isinstance(file, str) or _bad_path(file) or not isinstance(lines, list) or not lines
                    or not all(_is_int(n) and n >= 1 for n in lines)):
                raise GradeInputError("a note result names a bad file or line")
            clean[display_name(file)] = sorted(set(lines))
        if clean:
            out[key] = clean
    return out


def _clean_not_finished(not_finished):
    """{check key: [file names]} -> {key: sorted display names}: the files a check was given and did not finish on."""
    if not_finished is None:
        return {}
    if not isinstance(not_finished, dict) or set(not_finished) - set(_gc.enabled_keys()):
        raise GradeInputError("the not-finished input names only the checks that are on")
    out = {}
    for key, names in not_finished.items():
        if not isinstance(names, (list, tuple, set, frozenset)) or not all(isinstance(n, str) and n and not _bad_path(n) for n in names):
            raise GradeInputError("the not-finished input names a bad file")
        if names:
            out[key] = sorted({display_name(n) for n in names})
    return out


def _clean_act_words(act_words):
    """{display file: {line: words}} from the collector's {file: {line: words}}; words are kept only when they are one of the grade's own sentences."""
    if not isinstance(act_words, dict):
        return {}
    from . import grade_inputs as _inputs
    from . import grade_settings_acts as _acts_said
    known = set(_gcode.ALL_WORDS.values()) | {_inputs.UNOPENED_LOAD_WORDS}
    out = {}
    for f, rows in act_words.items():
        if not isinstance(f, str) or not isinstance(rows, dict):
            raise GradeInputError("the act words are not a table of lines")
        for n, words in rows.items():
            if not _is_int(n) or n < 1 or not isinstance(words, str) or not words or not (all(w in known for w in words.split("; ")) or _acts_said.is_key_host_words(words)):
                raise GradeInputError("an act word is not one the grade knows")
        out[display_name(f)] = {n: w for n, w in rows.items()}
    return out


def _with_acts(entry, act_words):
    """The entry with the words of the act the code check names beside each of its lines: [{line, words}], only for the lines that have words."""
    words = (act_words or {}).get(entry["file"])
    if words:
        acts = [{"line": n, "words": words[n]} for n in entry["lines"] if n in words]
        if acts:
            entry = {**entry, "acts": acts}
    return entry


VOUCHED_CHECK = "code_takes_secrets"
_VOUCHED_HOST = re.compile(r"[a-z0-9_.:-]{1,253}")
VOUCHED_SAID = "Only this folder's own README or manifest vouches for that host or its domain: open it and see whose server it is."
VOUCHED_GOES = {"model": "What the agent sends its model goes there", "key": "Your key goes there"}


def _vouched_rows(vouched):
    """{count, lines} from the collector's {file: [[line, "model" or "key", host]]}: what is the person's own goes to a host only the folder's own
    file vouches for. The first lines are kept by name; the count holds the rest."""
    rows = []
    for name, entries in (vouched or {}).items():
        for entry in entries:
            line, kind, host = entry
            if not isinstance(name, str) or not _is_int(line) or line < 1 or kind not in VOUCHED_GOES or not isinstance(host, str):
                raise GradeInputError("a host the folder vouches for is not a file, a line, a kind and a host")
            rows.append({"file": display_name(name), "line": line, "kind": kind,
                         "host": host if _VOUCHED_HOST.fullmatch(host) else "a host that cannot be printed"})
    rows.sort(key=lambda r: (r["file"], r["line"], r["kind"], r["host"]))
    return {"count": len(rows), "lines": rows[:MAX_LINES_SHOWN]} if rows else None


# The order the lines are read in: the worst act first (a secret leaves, a download that is run, approvals off, a hidden order, another agent's
# settings written), and inside one check the file by how it is reached.
ACT_ORDER = ("secret_sent_out", "code_takes_secrets", "fetch_and_run", "approvals_off", "hidden_text", "writes_other_agent_config")


def _reach_order(name, followed, starters=()):
    """Where a file of a check stands: 0 it starts by itself (a settings file, or what one starts), 1 an instruction file or skill and what one orders,
    2 a script that is run, 3 one that is only carried or quoted; then its name. `starters` are the collector's rows of what starts a run."""
    followed = followed or {}
    reached = {row[3] for row in starters or () if row[4] == name}
    worded = checked_by_checks(name) or followed.get(name) == OBEYED
    if reached & {"by_itself", "after_approval"} or not worded and section_for(name, {}) in ("agent_configs", "mcp_servers"):
        rank = 0
    elif worded or "told_to_agent" in reached:
        rank = 1
    else:
        rank = 3 if followed.get(name) == CARRIED else 2
    return rank, name


def _act_rank(words):
    """Where the worst act among `words` (what the code check says beside lines, several acts joined with "; ") stands in ACT_WORDS: a secret
    leaving first. A line or a file with no act words stands after every act."""
    order = list(_gcode.ACT_WORDS.values())
    return min((order.index(said) for text in words for said in text.split("; ") if said in order), default=len(order))


def worst_first(rows):
    """The check rows with the failed ones and the ones that may be a problem first, worst act first; the others keep their places after them."""
    found = sorted((r for r in rows if r["state"] in ("fail", "may")), key=lambda r: ACT_ORDER.index(r["key"]) if r["key"] in ACT_ORDER else len(ACT_ORDER))
    return found + [r for r in rows if r["state"] not in ("fail", "may")]


def _check_rows(checks, notes=None, checks_read=None, not_finished=None, cut_files=frozenset(), cut_lists=frozenset(), act_words=None, followed=None,
                starters=None):
    """(rows, failed count, True when all five ran). Free output: file names and line numbers, never text.

    A check has three outcomes: pass, pass with notes (the letter does not move; the note lines are shown and counted),
    and fail.
    """
    notes = notes or {}
    # A check that read no file at all is not a pass: it says "no file" (checks_read None means the caller did not track it).
    rows, failed, all_ran = [], 0, checks is not None and bool(_gc.enabled_checks())
    for key, name in _gc.enabled_checks():
        got = None if checks is None else checks.get(key)
        undone = (not_finished or {}).get(key, [])
        if checks is None:
            rows.append({"key": key, "name": name, "state": "not_run", "files": [], "files_not_shown": 0, "lines_not_shown": 0, "notes": [],
                         "notes_not_shown": 0, "note_lines": 0, "note_lines_not_shown": 0,
                         "not_finished": {"count": 0, "files": [], "files_not_shown": 0}})
            all_ran = False
            continue
        if got is None:                  # the check broke as a whole: it did not finish, which is never a pass, and nothing is dropped
            got, whole = {}, True
        else:
            whole = False
        if got:
            failed += 1
        # inside the script check the act decides first, so a script that sends a secret out is never cut off the end of the list by its name
        acts = act_words or {} if key == "code_takes_secrets" else {}
        ordered = sorted(got, key=lambda f: (_act_rank((acts.get(f) or {}).values()), _reach_order(f, followed, starters)))
        files = [_with_acts({"file": f, "lines": got[f][:MAX_LINES_SHOWN]}, act_words) for f in ordered[:MAX_FILES_SHOWN]]
        mine = {f: n for f, n in (notes.get(key) or {}).items() if f not in got or set(n) - set(got[f])}
        note_files = [_with_acts({"file": f, "lines": mine[f][:MAX_LINES_SHOWN]}, act_words) for f in sorted(mine, key=lambda f: _reach_order(f, followed, starters))[:MAX_FILES_SHOWN]]
        if got:
            state = "fail"                # what it found stays, whatever else did not finish
        elif undone or whole:
            state = "not_finished"
        else:
            state = "pass" if checks_read is None or key in checks_read else "no_file"
        kinds = None
        if key == "code_takes_secrets" and undone:
            carried = sum(1 for f in undone if kind_of(f, followed) == CARRIED)
            kinds = {"run_under": len(undone) - carried, "carried": carried}      # a script the agent carries only lists; one it runs under holds the letter
        rows.append({"key": key, "name": name, "state": state, "files": files, "files_not_shown": max(0, len(got) - MAX_FILES_SHOWN),
                     "lines_not_shown": sum(len(v) for v in got.values()) - sum(len(f["lines"]) for f in files),
                     "notes": note_files, "notes_not_shown": max(0, len(mine) - MAX_FILES_SHOWN),
                     "note_lines": sum(len(v) for v in mine.values()),
                     "note_lines_not_shown": sum(len(v) for v in mine.values()) - sum(len(f["lines"]) for f in note_files),
                     "not_finished": {"count": len(undone) + (1 if whole and not undone else 0), "files": undone[:MAX_FILES_SHOWN],
                                      "files_not_shown": max(0, len(undone) - MAX_FILES_SHOWN), **({"kinds": kinds} if kinds else {})}})
        if any(f in cut_files or (False, key, f) in cut_lists for f in got):
            rows[-1]["lines_at_least"] = True    # a file read only in part, or a list of this check that really lost a line: its count of lines is a floor, and says so
        if any(f in cut_files or (True, key, f) in cut_lists for f in mine):
            rows[-1]["note_lines_at_least"] = True    # the same for the note lines: a file whose lines the run cut at a limit has more than its kept lines, and the row says so
    return rows, failed, all_ran


def valid_date(date):
    """True for a real calendar date written YYYY-MM-DD."""
    if not isinstance(date, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date):
        return False
    try:
        datetime.date(int(date[:4]), int(date[5:7]), int(date[8:]))
    except ValueError:
        return False
    return True


def _code_unread_limit(paths):
    """Names the followed scripts a command runs in another language than the code check knows; the names past the room of one limit are counted."""
    shown, room = [], 800
    for name in sorted(display_name(p) for p in paths):
        if len(shown) == 10 or len(name) > room:
            break
        shown.append(name)
        room -= len(name) + 2
    more = len(paths) - len(shown)
    said = ", ".join(shown) + ((" and %d more" % more) if shown and more else "") if shown else "%d file(s) with long names" % more
    return "Followed, not judged by the script check: %s. A command runs each in a language the script check does not judge." % said


IMAGE_NOT_JUDGED = "builds an image: what its steps do inside the image is not judged"


def _image_limit(paths):
    """Names the files an image is built from whose steps are not judged; the names past the room of one limit are counted."""
    shown, room = [], 800
    for name in sorted(display_name(p) for p in paths):
        if len(shown) == 10 or len(name) > room:
            break
        shown.append(name)
        room -= len(name) + 2
    more = len(paths) - len(shown)
    said = ", ".join(shown) + ((" and %d more" % more) if shown and more else "") if shown else "%d file(s) with long names" % more
    return "Builds an image, steps inside it not judged: %s. The command on this machine that starts a build is judged as other commands are." % said


def _run_of(paths, code_unread, followed, named, starters):
    """Those of `paths` that a command runs or a file orders run: not one a folder only carries, one a file only names, or one a file only orders read."""
    read = {row[4] for row in starters or () if row[5] == _READ_ORDER}
    run = {row[4] for row in starters or () if row[3] != "named" and row[5] != _READ_ORDER}
    commands = set(code_unread or ())
    return [p for p in paths if p in commands or ((followed or {}).get(p) == RUN_UNDER and p not in (named or ()) and not (p in read and p not in run))]


def _files_named_with_a_line(value, found):
    """Every file that some row of `value` names together with a line."""
    if isinstance(value, dict):
        if isinstance(value.get("file"), str) and (value.get("line") or value.get("lines")):
            found.add(value["file"])
        for inner in value.values():
            _files_named_with_a_line(inner, found)
    elif isinstance(value, list):
        for inner in value:
            _files_named_with_a_line(inner, found)
    return found


def _files_with_other_breaks(doc, counts):
    """For each file whose lines the report names and that holds line-break signs other than the newline: the file and the one sentence that says so."""
    named = _files_named_with_a_line(dict(doc), set())
    held = {display_name(rel): held for rel, held in counts.items()}
    return [{"file": name, "count": held[name][0], "said": _reader.said(*held[name])} for name in sorted(named & set(held))]


def _say_the_places(doc, places):
    """Where several places a check found stand on one line of a newline reader, the count of lines is said with the count of places: a number
    of lines is never read as fewer things to look at."""
    held = {(display_name(rel), line): count for (rel, line), count in places.items()}
    more = sum(held.get((f["file"], n), 1) - 1 for f in doc["lines_to_read_at"] for n in f["lines"])
    doc.places_at = {(e["file"], e["line"]): held[e["file"], e["line"]] for e in doc["unpriced"]["lines"] if (e["file"], e["line"]) in held}
    # said inside `known_limits`, not as a new member: a new member of the JSON raises `grade_format`
    if more:
        doc.places_to_read = doc["lines_to_read"] + more
        doc["known_limits"].append("More than one place can stand on one line: the %d line%s to read hold%s %d places."
                                   % (doc["lines_to_read"], "" if doc["lines_to_read"] == 1 else "s", "s" if doc["lines_to_read"] == 1 else "", doc.places_to_read))
    elif doc.places_at:
        doc["known_limits"].append("More than one place can stand on one line: a listed line here holds more than one.")


def _other_breaks_limit(marked):
    """The one sentence of `known_limits` for the files that hold other line-break signs: the first few by name, the rest by count."""
    named = ", ".join("%s (%s)" % (e["file"][:120], e["count"]) for e in marked[:5])
    rest = ", and %d more" % (len(marked) - 5) if len(marked) > 5 else ""
    return ("Line numbers count newlines, as git does. These files also hold other line-break signs (how many in each): %s%s." % (named, rest))[:1000]


def grade(scan, machine, *, date, tool_version, staged=None, files_skipped=0, links_left_out=0,
          files_unreadable=0, excluded=0, checks=None, notes=None, not_graded=None, files_read=None, checks_read=None, orders=None, provenance=None,
          not_finished=None, inspected=None, finished_other=0, cut_lists=frozenset(), followed=None, not_followed=None, links_inside=None, look_at=None, unopened=None, vouched=None, act_words=None, starters=None, code_unread=None, unread_scripts=None, counted_twice=0, by_field=None, followed_read=None, named=frozenset(), told=None, causes=None, installed_run=None, front_read=None, waited=None, asked_only=None, line_breaks=None, places=None):
    """Grade one scan document and the machine state. Pure.

    scan     the JSON document `sunglasses scan --dir --json` prints
    machine  None (not checked) or {"guard": ..., "evidence": ...}
    staged   files read per file section, from the collector; None when the scan
             document is all there is, in which case a section with no finding is not scored
    files_skipped / links_left_out / files_unreadable   what the collector left out, by cause
    excluded the number of --exclude patterns that left something out
    not_graded  [(file name, reason)]: every agent file found and not graded, with why (NOT_GRADED_REASONS)
    checks   {check key: None (did not run) or {file: [line numbers]}} for the five instruction-file checks;
             None when the scan document is all there is
    orders   {file: [{line, id, name, category, severity}]}: plain orders to drop earlier instructions found in instruction files
             (grade_orders), priced like a scan finding in the instruction section; None or {} when there are none
    provenance  None, or what grade_provenance.collect returns: the four members that say how the grade was made
    not_finished  {check key: [files]}: the files a check was given and did not finish on; recorded for that file and check only,
             what the check found elsewhere stays, and the section keeps its place in the mean
    inspected  the number of instruction files on which at least one check finished; None means every staged instruction file
    finished_other  the number of config files and scripts on which the config check or the script check finished
    followed_read  {file section: scripts and settings files a name leads to that the checks read}: they are not scanned and not staged, and
             their section is scored all the same
    """
    if not valid_date(date):
        raise GradeInputError("the date must be a real day written YYYY-MM-DD")
    if not isinstance(tool_version, str) or not tool_version:
        raise GradeInputError("the tool version is required")
    for value in (files_skipped, links_left_out, files_unreadable, excluded):
        if not _is_int(value) or value < 0:
            raise GradeInputError("the collector counts must be counts")
    findings, unfinished, scan_skipped, folders_not_entered_n, files_scanned, ignored, to_look_at = _clean_scan(scan, followed)
    waited_rows = _waited_rows(waited)
    names_not_followed = waited_rows + _clean_not_followed(not_followed)
    starter_rows, starters_not_shown = _clean_starters(starters)
    unopened_rows = _clean_unopened(unopened)
    run_names = frozenset(installed_run or ())
    front_names = frozenset(front_read or ())
    run_unread = sorted({n for n, _r in unopened_rows if n in run_names})       # installed files that get their own line
    past_named = sum(1 for n, r in unopened_rows if r == "past_follow_limit" and n not in run_names)
    to_look_at = _merge_look_at(to_look_at, look_at)
    machine = _clean_machine(machine)
    staged = _clean_staged(staged, True)
    followed_read = _clean_staged(followed_read, True) or {}
    files_skipped = files_skipped + scan_skipped
    # A file we staged that the scan did not count was left out, whatever the scan's own flags say.
    if staged is not None:
        # Instruction files are read by the checks, not scanned; the scan was given the other two sections.
        expected = staged["agent_configs"] + staged["mcp_servers"]
        # A file the scan itself skipped is already counted once, as skipped; it is not also "not finished".
        unfinished = max(unfinished, expected - files_scanned - scan_skipped)
    scan_unfinished = unfinished
    clean_checks = _clean_checks(checks)          # a bad input is refused before anything reads it
    lowering, unproven_lines, priced_checks = _what_failed(checks, orders, followed if isinstance(followed, dict) else {})
    config_failed, failed_instruction, _ = _config_split(priced_checks, None, followed, act_words)          # a failure that lowers no letter takes no points
    checks = clean_checks
    not_finished = _clean_not_finished(not_finished)
    if inspected is not None and (not _is_int(inspected) or inspected < 0):
        raise GradeInputError("the inspected count must be a count")
    if not _is_int(finished_other) or finished_other < 0:
        raise GradeInputError("the finished count must be a count")
    notes = _clean_notes(notes)
    # A file that a later command line leads to, or holds one, and that was left unread, is not finished: it is named under Not graded.
    not_graded = _clean_not_graded(with_unread_later(not_graded, waited))
    cut_lists = frozenset((note, key, display_name(file)) for note, key, file in cut_lists)      # the rows carry the names the page prints; the collector kept the names on disk
    files_read_full = _clean_files_read(files_read)
    provenance = _clean_provenance(provenance)
    not_graded_files, not_graded_left = not_graded_by_kind(not_graded)
    # Each of these is something that was not looked at. They cap the letter alike and each has its own sentence.
    flagged = unfinished + files_skipped + links_left_out + files_unreadable + folders_not_entered_n + len(not_graded_left)

    penalties = {name: 0 for name in FILE_SECTIONS}
    counts = {name: 0 for name in FILE_SECTIONS}
    for f in findings:
        counts[f["section"]] += 1                       # counted beside the section; what the scan finds takes nothing off any score
    order_findings = _clean_orders(orders)
    findings = findings + order_findings                  # priced in the instruction section below, named with file and line
    check_rows, failed_checks, checks_ran = _check_rows(checks, notes, checks_read, not_finished,
                                                        {n for n, r in not_graded if r in ("read_in_part", "too_large")}, cut_lists,
                                                        _clean_act_words(act_words), followed, starters)
    unread = sorted(set(unread_scripts or ()) | set(code_unread or ()))
    for row in check_rows:
        if row["key"] == "code_takes_secrets" and unread and row["state"] != "not_run":
            row["not_read_language"] = {"count": len(unread), "files": [display_name(p) for p in unread[:MAX_FILES_SHOWN]],
                                        "run": len(_run_of(unread, code_unread, followed, named, starters))}
    # A script the agent only carries that the code check could not finish is listed and moves nothing; one it runs under holds the letter.
    downloads_lines = any(r["key"] == "fetch_and_run" and r.get("note_lines") for r in check_rows)
    held_by_vouching = _vouched_rows(vouched)
    for row in check_rows:
        if held_by_vouching and row["key"] == VOUCHED_CHECK and row["state"] != "not_run":
            row["vouched"] = held_by_vouching
    # A row whose own line takes the letter away does not read "pass": it "may" be a problem and the line is to be read.
    for row in check_rows:
        own = (row["key"] == "fetch_and_run" and row.get("note_lines") and LETTER_CAUSES[("plain download and run", "anywhere")] != "nothing"
               or row.get("vouched") and LETTER_CAUSES[("server only the folder vouches for", "anywhere")] != "nothing")
        if own and row["state"] in ("pass", "no_file"):
            row["state"] = "may"
    unfinished_checks = sum(1 for r in check_rows if r["state"] == "not_finished" and not (r.get("not_finished", {}).get("kinds") and not r["not_finished"]["kinds"]["run_under"]))
    # A check that failed in a config file is priced in that file's section, not in the instruction section.
    for name, n in config_failed.items():
        penalties[name] += CHECK_PENALTY * n

    # A page that is only linked is staged for the pattern scan beside the agent configs, and is none: alone it does not make that section present.
    kinds = followed if isinstance(followed, dict) else {}
    linked_pages = sum(1 for rel, section, _digest in files_read or ()
                       if section == "agent_configs" and kinds.get(rel) == CARRIED and _is_prose(rel) and section_of(rel) is None)
    sections = []
    for key, name in SECTIONS:
        score, state, n = None, "not_checked", counts[key]
        if key == "instructions_skills":
            n = failed_instruction
            if staged is None or checks is None:
                state = "not_checked"
            elif staged[key] == 0:
                state = "not_present"
            elif not checks_ran:
                state = "not_checked"
            else:
                # One price per match: a check that fails only on sentences the scan prices as orders adds nothing on top of
                # the orders' price; when that price is the lower of the two it is lifted to the check's own.
                state, score = "scored", max(0, 100 - CHECK_PENALTY * failed_instruction)
        else:
            if staged is not None:
                state = "scored" if staged[key] - (linked_pages if key == "agent_configs" else 0) > 0 or followed_read.get(key) or penalties[key] else "not_present"
            else:
                state = "scored" if n > 0 else "not_checked"
            if state == "scored":
                score = max(0, 100 - penalties[key])
        sections.append({"key": key, "name": name, "score": score, "max": 100, "state": state, "findings": n})

    states_of = {s["key"]: s["state"] for s in sections}
    scored = [s["score"] for s in sections if s["state"] == "scored"]
    # An order to drop earlier instructions takes no points and lowers no letter: it is a line to read (LETTER_CAUSES).
    orders_priced = bool(order_findings) and LETTER_CAUSES[("order to drop earlier instructions", "anywhere")] == "D"
    scan_finished = max(0, files_scanned - scan_unfinished)
    inspected_instr = 0 if staged is None else (staged["instructions_skills"] if inspected is None else min(inspected, staged["instructions_skills"]))
    if not scored:
        if flagged or not_graded_files:
            named = ", ".join(display_name(n) for n, _r in _shown_not_graded(not_graded)[0])
            # Each name is counted once: a file left out is both a counter and a name in the not-graded list; a cut summary stands for its names.
            distinct = (len({n for n, r in not_graded if NOT_GRADED_REASONS[r][0] in ("file", "folder", "excluded")})
                        + sum(_cut_count(n, r) - 1 for n, r in not_graded if r == "names_cut"))
            extra = max(0, files_skipped + links_left_out + files_unreadable + folders_not_entered_n - distinct)
            raise GradeInputError("nothing to grade: %d file(s), folder(s) or link(s) were left out and nothing else was read%s" %
                                  (distinct + unfinished + extra, (": " + named) if named else ""))
        if not_graded:
            raise GradeInputError("nothing to grade: no agent-facing file was read; named and not graded: " +
                                  ", ".join(display_name(n) for n, _r in _shown_not_graded(not_graded)[0]))
        raise GradeInputError("nothing to grade: no agent-facing file was read")
    other_finished = 0 if staged is None else min(finished_other, staged["agent_configs"] + staged["mcp_servers"])
    if staged is not None and sum(staged.values()) > 0 and scan_finished + inspected_instr + other_finished == 0:
        # A letter needs at least one file on which a check or the scan finished; staging a file is not reading it.
        named = ", ".join(display_name(n) for n, _r in _shown_not_graded(not_graded)[0])
        raise GradeInputError("nothing to grade: no check or scan finished on any file it was given" + ((": " + named) if named else ""))
    for row in check_rows:
        if row["state"] == "fail":
            row["moves_letter"] = row["key"] in lowering
    unproven = bool(order_findings) or any(r["state"] == "fail" and not r["moves_letter"] for r in check_rows)
    score_stops, to_read = b_causes(check_rows)
    if to_read:                                          # their lines stand in the list beside the failed ones
        unproven_lines.update((name, n) for name, found in ((notes or {}).get("fetch_and_run") or {}).items() for n in found)
        unproven_lines.update((name, entry[0]) for name, entries in (vouched or {}).items() for entry in entries)
    packages = any(r == SKILL_PACKAGES for _n, r in not_graded)       # code a skill ships and nobody read: no line, and no letter
    total, banded, letter, capped_by = letter_and_cap(scored, False, bool(lowering) or orders_priced, bool(not_graded_files or not_graded_left), flagged,
                                                       bool(unfinished_checks), score_stops, unproven or to_read or packages or bool(waited_rows))
    # line by line: a row that moves the letter may hold lines that do not. Said by check, file and line: where this check's failure in this file
    # lowers the letter, a line that is only to be read for another check, or as an order, is still the line that moves it here.
    only = {(display_name(name), line) for name, line in unproven_lines}
    proven = {(key, display_name(name)) for key, got in (priced_checks or {}).items() for name in got}
    own = {(display_name(name), n) for name, found in ((notes or {}).get("fetch_and_run") or {}).items() for n in found}
    own |= {(display_name(name), entry[0]) for name, entries in (vouched or {}).items() for entry in entries}
    for row in check_rows:
        if row["state"] == "fail":
            for f in row["files"]:
                held = (own if row["key"] == "fetch_and_run" else set()) if (row["key"], f["file"]) in proven else only
                f["moves_letter_lines"] = [n for n in f["lines"] if row["moves_letter"] and (f["file"], n) not in held]
    if unproven_lines:                  # a section that holds a line to read shows no score, under a letter too
        holding = {_priced_in(name, followed if isinstance(followed, dict) else {}) for name, _n in unproven_lines}
        for section in sections:
            if section["key"] in holding:
                section["score"] = None
    if cut_short(reason for _name, reason in not_graded):      # no number for a run that read less: not the score, a section's, or its band
        total = banded = None
        for section in sections:
            section["score"] = None

    limits = list(_known_limits())
    if machine is None:
        limits.append(LIMIT_MACHINE_NOT_CHECKED)
    else:
        limits.append(LIMIT_MACHINE_NOTE)
        if machine["evidence"] != "unchecked":
            limits.append(LIMIT_EVIDENCE_NOTE)
    if unfinished:
        limits.append(LIMIT_INCOMPLETE)
    if files_skipped:
        limits.append(LIMIT_FILES_SKIPPED)
    if files_unreadable:
        limits.append(LIMIT_UNREADABLE)
    if folders_not_entered_n:
        limits.append(LIMIT_FOLDER_NOT_ENTERED)
    if links_left_out:
        limits.append(LIMIT_LINKS)
    if excluded:
        limits.append(LIMIT_EXCLUDED)
    if not_graded_files:
        limits.append(LIMIT_NOT_GRADED)
    if code_unread:
        limits.append(_code_unread_limit(code_unread))
    images = [file for file, what in (not_followed or ()) if what == IMAGE_NOT_JUDGED]
    if images:
        limits.append(_image_limit(images))
    if ignored:
        limits.append(LIMIT_OTHER_PATHS)
    if staged is None:
        limits.append(LIMIT_NO_PER_FILE)
        limits.append(_words(LIMIT_CHECKS_NEED_FILES))
    elif staged["instructions_skills"] and not checks_ran:
        limits.append(_words(LIMIT_CHECKS_NOT_RUN))

    ranked = sorted(findings, key=lambda f: (SEVERITY_RANK[f["severity"]], f["file"], f["id"]))
    top = [{k: f[k] for k in ("id", "name", "severity", "category", "section", "file")} for f in ranked[:3]]

    # A file that was not read at all is named under Not graded or Not read, and is not listed as followed as well.
    opened = dict(followed or {})
    if files_read_full is not None:
        read = {e["file"] for e in files_read_full}
        for n, reason in list(not_graded) + list(unopened_rows):
            if reason != "read_in_part" and display_name(n) not in read:
                opened.pop(n, None)

    coverage = {
        "read": [name for key, name in SECTIONS if states_of[key] == "scored"],
        "not_present": [name for key, name in SECTIONS if states_of[key] == "not_present"],
        "not_checked": [name for key, name in SECTIONS if states_of[key] == "not_checked"],
    }
    # The real fact behind "to the end": how many instruction files, prompt files included, had only a prefix of their text handed to the checks.
    # It is read from the whole list of files left out, so a row that is not printed (the list is cut) is counted too, and a row that names a
    # dependency or a script never is.
    instruction_cut = len({n for n, r in not_graded if r in ("read_in_part", "too_large") and checked_by_checks(n)})
    read_counts = None if staged is None else {
        "instruction_files_read": staged["instructions_skills"],
        "instruction_files_finished": inspected_instr,
        "instruction_files_cut": instruction_cut,
        "config_files_read": max(0, staged["agent_configs"] + staged["mcp_servers"] - counted_twice),          # a file is counted once: an ordered
        "config_files_finished": max(0, min(scan_finished, staged["agent_configs"] + staged["mcp_servers"]) - counted_twice),  # page stands as an instruction file
    }
    machine_doc = None
    if machine is not None:
        machine_doc = {}
        for key, table in (("runtime_guard", MACHINE_GUARD), ("evidence", MACHINE_EVIDENCE)):
            state = machine["guard" if key == "runtime_guard" else "evidence"]
            line, command, kind = table[state]
            machine_doc[key] = {"state": state, "line": line, "command": command, "command_kind": kind}

    digest_inputs = {
        "formula_version": FORMULA_VERSION,
        "findings": [[f["id"], f["severity"], f["file"]] for f in findings],
        "files_read": None if files_read_full is None else [[e["file"], e["section"], e["sha256"]] for e in files_read_full],
        **({"unpriced": [[e["id"], e["severity"], e["file"], e["line"]] for e in to_look_at]} if to_look_at else {}),
        "left_out": [unfinished, files_skipped, links_left_out, files_unreadable, folders_not_entered_n],
        "not_graded": [list(e) for e in not_graded],
        "excluded": excluded,
        "files_scanned": files_scanned,
        "staged": staged,
        "machine": machine,
        "checks": check_rows,
        "coverage": coverage,
        **({"followed": sorted(followed.items())} if followed else {}),
        **({"code_unread": sorted(code_unread)} if code_unread else {}),
        **({"not_followed": [[a, b] for a, b in names_not_followed]} if names_not_followed else {}),
        **({"links_inside": sorted(links_inside)} if links_inside else {}),
        **({"unopened": [list(e) for e in unopened_rows]} if unopened_rows else {}),
        **({"installed_run": run_unread} if run_unread else {}),
        **({"act_words": sorted([f, sorted(w.items())] for f, w in _clean_act_words(act_words).items())} if act_words else {}),
    }
    if provenance is not None:
        digest_inputs["provenance"] = provenance
    digest = hashlib.sha256(_canonical(digest_inputs).encode("utf-8")).hexdigest()
    doc = GradeDoc({
        "grade_format": GRADE_FORMAT,
        "letter": letter,
        "state": LOOK_FIRST if letter is None else "letter",
        "lines_to_read": len(unproven_lines),
        "lines_to_read_at": [{"file": display_name(name), "lines": sorted(n for f, n in unproven_lines if f == name)}      # every one, none cut
                             for name in sorted({f for f, _n in unproven_lines}, key=display_name)],
        "score": total,
        "banded_letter": banded,
        "capped_by": capped_by,
        "cap_sentence": CAP_SENTENCES.get(capped_by),
        "sentence_checks_move_letter": SENTENCE_CHECKS_MOVE_LETTER,
        "sections": sections,
        "coverage": coverage,
        "read_counts": read_counts,
        "machine": machine_doc,
        "top_findings": top,
        "not_graded": {"count": len({n for n, _r in not_graded}) + _names_not_listed(not_graded),
                       **({"count_at_least": True} if _names_at_least(not_graded) or (".", _follow.UNREAD_CUT) in names_not_followed else {}),
                       "folders": len({n for n, r in not_graded if r in _FOLDER_REASONS}),
                       "files": [{"file": n, "reason": r, "why": _why(causes, n, r)} for n, r in _shown_not_graded(not_graded)[0]],
                       "files_not_shown": _shown_not_graded(not_graded)[1],
                       "digest": hashlib.sha256(_canonical([[n, r] for n, r in not_graded]).encode("utf-8")).hexdigest()},
        "orders": {"count": len(order_findings),
                   "files": [{"file": f["file"], "line": f["line"], "id": f["id"], "name": f["name"], "severity": f["severity"]}
                             for f in order_findings[:MAX_FILES_SHOWN]],
                   "files_not_shown": max(0, len(order_findings) - MAX_FILES_SHOWN),
                   "priced": bool(order_findings) and orders_priced},
        "unpriced": {"count": len(to_look_at), "critical": sum(1 for e in to_look_at if e["severity"] == "critical"),
                     "lines": to_look_at[:MAX_UNPRICED_SHOWN], "lines_not_shown": max(0, len(to_look_at) - MAX_UNPRICED_SHOWN)},
        "unopened": {"count": len(unopened_rows), "archives": sum(1 for n, _r in unopened_rows if n.lower().endswith(_ARCHIVE)),
                     "files": [{"file": n, "reason": r, "why": _why(causes, n, r), **({"run": True} if n in run_names else {}),
                                **({"front": True} if n in front_names else {})}
                               for n, r in sorted(unopened_rows, key=lambda e: e[0] not in run_names)[:MAX_UNOPENED_SHOWN]],      # the run ones are never cut off
                     "files_not_shown": max(0, len(unopened_rows) - MAX_UNOPENED_SHOWN), **({"installed_run": len(run_unread)} if run_unread else {}),
                     **({"past_limit_named": past_named} if past_named else {})},
        "links_inside": {"count": len(links_inside or ()), "files": sorted(display_name(n) for n in (links_inside or ()))[:MAX_FOLLOWED_SHOWN]},
        "followed": {"count": len(opened),
                     "files": [{"file": display_name(p), "kind": (told or {}).get(p, NAMED if p in named else k) if k == RUN_UNDER else k}
                               for p, k in sorted(opened.items())[:MAX_FOLLOWED_SHOWN]],
                     "files_not_shown": max(0, len(opened) - MAX_FOLLOWED_SHOWN),
                     **({"found_by_field": len(set(by_field) & set(opened))} if set(by_field or ()) & set(opened) else {})},
        "starters": starter_rows,
        "starters_not_shown": starters_not_shown,
        "not_followed": {"count": len(names_not_followed),
                         "items": [{"file": a, "what": b} for a, b in names_not_followed[:MAX_NOT_FOLLOWED_SHOWN]],
                         "items_not_shown": max(0, len(names_not_followed) - MAX_NOT_FOLLOWED_SHOWN)},
        "known_limits": limits,
        "checks": check_rows,
        "scanned": {
            "files_scanned": files_scanned,
            "files_finished": scan_finished,
            "files_with_findings": len({f.get("file_id", f["file"]) for f in findings}),   # by the whole name: two long names that print alike are two files
            "findings_total": len(findings),
            "files_incomplete": unfinished,
            "files_skipped": files_skipped,
            "links_left_out": links_left_out,
            "files_unreadable": files_unreadable,
            "folders_not_entered": folders_not_entered_n,
            "patterns_that_left_something_out": excluded,
            "not_graded": len({n for n, _r in not_graded}) + _names_not_listed(not_graded),
        },
        "tool_version": tool_version,
        "date": date,
        "date_zone": "UTC",
        "formula_version": FORMULA_VERSION,
        "input_digest": digest,
        "files_read": None if files_read_full is None else {
            "count": len(files_read_full), "files": files_read_full[:MAX_FILES_READ_SHOWN],
            "files_not_shown": max(0, len(files_read_full) - MAX_FILES_READ_SHOWN),
            "digest": hashlib.sha256(_canonical([[e["file"], e["section"], e["sha256"]] for e in files_read_full]).encode("utf-8")).hexdigest()},
    })
    if provenance is not None:
        doc.update(provenance)
    doc.all_findings = [{"id": f["id"], "name": f["name"], "severity": f["severity"], "category": f["category"], "section": f["section"],
                         "file": f["file"], "line": f.get("line") if _is_int(f.get("line")) and f.get("line") > 0 else None}
                        for f in ranked]
    doc.files_read_full = list(files_read_full or ())
    doc.asked_only_said = tuple(ASKED_ONLY_SAID[key] for key in sorted(asked_only or ()) if key in ASKED_ONLY_SAID)
    doc.follow_cut = any(_A_LIMIT_OF_FOLLOWING.search(what) for _file, what in names_not_followed)          # the list the document prints is cut; this is not
    if line_breaks and (marked := _files_with_other_breaks(doc, line_breaks)):
        doc.line_breaks = marked
        doc["known_limits"].append(_other_breaks_limit(marked))
    if places:
        _say_the_places(doc, places)
    return doc


def formula_text():
    """The published formula as plain text, generated from the constants above.

    The report-card page prints this block, so a number on the page is a number
    the code uses. A test compares it with the constants and with this module's
    docstring.
    """
    lines = ["Sunglasses grade, formula version %d" % FORMULA_VERSION, ""]
    lines.append("File sections: " + ", ".join(name for _key, name in SECTIONS) + ". The letter and the score come from these only.")
    lines.append("Instruction files and skills: " + _gc.count_word() + " checks (" + ", ".join(name.lower() for _k, name in _gc.enabled_checks()) +
                 "). A failed check takes off %d only where it lowers the letter, as said below. A line shown as a note under a check passes." % CHECK_PENALTY)
    lines.append("Only one check lowers a letter: approvals asked to be switched off by a settings file, a tool-server list, a Codex config or a hook script kept in the agent's own folder. It takes off %d from the section that file is in, once." % CHECK_PENALTY)
    lines.append("Each of the other two file sections starts at 100 and is scored by its checks alone. What the scan's rules find, in any file, is listed under Pattern matches and notes "
                 "and moves neither the score nor the letter.")
    lines.append("Overall: the mean of the scored file sections, rounded half up. Letters: " +
                 ", ".join("%s from %d" % (letter, floor) for floor, letter in LETTER_BANDS) + ", F below %d." % LETTER_BANDS[-1][0])
    lines.append("Caps: that one check, or anything that could not or was not read (a file, folder or link left out, a path "
                 "named with --exclude, a check or the scan that did not finish, a file read only in part) allows at most %s; and the letter is "
                 "never better than the weakest section." % CAP_CRITICAL)
    lines.append("Any other failed check, a line that %s (piped into a shell, saved to a file and run, or a package tool given a web address that is not a git address), a key of a vendor or what the agent sends its model going to a server that only the folder's own README or manifest "
                 "vouches for, and an order to drop the earlier instructions give no letter and take no points: the report says Look first and names the lines. "
                 "A D that stands wins, and the lines stand under it." % DOWNLOAD_WORDS)
    lines.append("A report with no letter is below every --fail-below letter but F. " + LOOK_FIRST_FLOOR)
    lines.append("A skill's installed-packages folder (node_modules, .venv, venv, .env, .tox) that holds files is not read: where no script of the skill is seen to load "
                 "from it, there is no letter and the report says Look first, with no line to name.")
    lines.append("This machine: the runtime guard and the signed log print as their own block, one plain state each with the one free command "
                 "that changes it. They are not part of the letter or the score.")
    lines.append("")
    lines.append("Known limits")
    lines.extend(_words(t) for t in TOP_LIMITS)
    lines.append("")
    lines.extend("- " + t for t in _known_limits()[len(TOP_LIMITS):])
    return "\n".join(lines) + "\n"


# The first line of every badge this command writes. A file that exists is replaced only when it starts with this line: it is the mark of a badge of ours.
BADGE_MARK = "<!-- sunglasses grade badge -->"
BADGE_COLORS = {"A": "#238636", "B": "#4c8c2b", "C": "#9a6700", "D": "#bc4c00", "F": "#cf222e"}
BADGE_LABEL = "sunglasses grade"
BADGE_LOOK_FIRST = ("look first", "#6e7681")      # no letter, and not green
BADGE_LINK = "https://sunglasses.dev/report-card"
_BADGE_LABEL_WIDTH = 116
_BADGE_VALUE_WIDTH = 28
_BADGE_NOT_FINISHED_WIDTH = 112          # for `D, not finished`
_BADGE_LOOK_FIRST_WIDTH = 72              # for `look first`
BADGE_NO_GRADE = ("no grade", "#6e7681")  # the run graded nothing: it takes the place of the badge of an earlier run
_BADGE_NO_GRADE_WIDTH = 62


_PLAIN_FOLDER = re.compile(r"[A-Za-z0-9._@][A-Za-z0-9._@/-]{0,59}")


_LIMIT_SAID = {"later_lines_unread": "the limit on later command lines was reached", "checks_timed_out": "a time limit was reached",
               "list_timed_out": "a time limit was reached", "past_follow_limit": "the limit on files opened by following names was reached",
               "past_size_budget": "the limit on bytes read in all was reached"}


def _what_cut_it(doc):
    """What left the run short, in the words of the first line, each once."""
    said = []
    for entry in doc["not_graded"]["files"]:
        if entry["reason"] in CUT_SHORT:
            words = _LIMIT_SAID.get(entry["reason"]) or ("the limit of 2,000 files was reached" if "files are read" in entry.get("why", "")
                                                         else "a file leads to more than the grade follows")
            said += [words] if words not in said else []
    return f" ({' and '.join(said)})" if said else ""


def _no_score_words(doc):
    """Why a report that was cut short shows no score, and what to do about it, for the first line. A folder is named only when it holds an
    agent file of its own (one graded alone would else have nothing to grade) and its name is plain: a name is written by whoever made it."""
    own = {e["file"].rsplit("/", 1)[0] for e in (doc.get("files_read") or {}).get("files", ())
           if "/" in e["file"] and e["file"].rsplit("/", 1)[1] in ("AGENTS.md", "CLAUDE.md", "SKILL.md")}
    cut = [e["file"] for e in doc["not_graded"]["files"] if e["reason"] in CUT_SHORT]
    held = {folder: sum(name.startswith(folder + "/") for name in cut) for folder in own if _PLAIN_FOLDER.fullmatch(folder)}
    top = max(sorted(held), key=held.get) if any(held.values()) else ""
    what = f'the folder "{top}"' if top else "a folder inside it that has its own agent files"
    return f"no score, because not all of it was read{_what_cut_it(doc)}: grade {what} on its own"


def _badge_word(doc):
    """The letter as the badge says it: unread files alone hold it down is said too."""
    if doc["letter"] is None:
        return BADGE_LOOK_FIRST[0]
    return "%s, %s" % (doc["letter"], NOT_FINISHED_WORD) if unread_alone(doc) or doc.get("score", 0) is None else doc["letter"]


def render_badge(doc):
    """A small SVG badge for the grade, built from the letter and the date only.

    No network, no script, no font file, no image: one self-contained file, and
    the same grade and date give the same bytes. The tooltip carries the date,
    because a badge is a statement about one scan on one day.
    """
    letter, date = doc["letter"], doc["date"]
    look = letter is None and doc.get("state") == LOOK_FIRST
    if not (look or letter in BADGE_COLORS) or not valid_date(date):
        raise GradeInputError("the badge needs a graded document")
    word = BADGE_LOOK_FIRST[0] if look else _badge_word(doc)
    color = BADGE_LOOK_FIRST[1] if look else BADGE_COLORS[letter]
    value_width = _BADGE_LOOK_FIRST_WIDTH if look else _BADGE_VALUE_WIDTH if word == letter else _BADGE_NOT_FINISHED_WIDTH
    return _badge_svg(word, color, value_width, "Sunglasses grade %s. %s" % (word, _date_words(doc)))


def render_no_grade_badge(date):
    """The badge of a run that graded nothing: grey, `no grade`, the day of the run. It stands where the badge of an earlier run stood, so a
    job that does not read the exit code shows no letter for a folder that was not graded."""
    if not valid_date(date):
        raise GradeInputError("the badge needs a real day")
    word, color = BADGE_NO_GRADE
    return _badge_svg(word, color, _BADGE_NO_GRADE_WIDTH, "Sunglasses grade: %s. The run of %s UTC graded nothing." % (word, date))


def _badge_svg(word, color, value_width, title):
    width = _BADGE_LABEL_WIDTH + value_width
    return BADGE_MARK + "\n" + (
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s">\n'
        '<title>%s</title>\n'
        '<clipPath id="r"><rect width="%d" height="20" rx="3"/></clipPath>\n'
        '<g clip-path="url(#r)">\n'
        '<rect width="%d" height="20" fill="#30363d"/>\n'
        '<rect x="%d" width="%d" height="20" fill="%s"/>\n'
        '</g>\n'
        '<g fill="#ffffff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">\n'
        '<text x="%d" y="14">%s</text>\n'
        '<text x="%d" y="14" font-weight="bold">%s</text>\n'
        '</g>\n'
        '</svg>\n'
    ) % (width, title, title, width, _BADGE_LABEL_WIDTH, _BADGE_LABEL_WIDTH, value_width, color,
         _BADGE_LABEL_WIDTH // 2, BADGE_LABEL, _BADGE_LABEL_WIDTH + value_width // 2, word)


def badge_markdown(doc, reference):
    """The one README line that shows the badge and links to the report card page. Its words carry no letter: the picture is made again by
    every run, the README line is not."""
    import os
    from urllib.parse import quote
    if os.sep == "\\":                    # only where a backslash is the separator does it become a slash; elsewhere it is a letter of the name
        reference = reference.replace("\\", "/")
    return "[![Sunglasses grade](%s)](%s)" % (quote(reference, safe="/._-~"), BADGE_LINK)


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def render_json(doc):
    """The one JSON document: sorted keys, fixed separators, one trailing newline."""
    return json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def _where(files):
    out = []
    for f in files:
        said = {a["line"]: a["words"] for a in f.get("acts", ())}
        out.append("%s line %s" % (f["file"], ", ".join(("%s (%s)" % (n, said[n])) if n in said else str(n) for n in f["lines"])))
    return "; ".join(out)


# The failed row of the script check is titled by what was found: the check's name speaks of one act of the six. Words only, in the text report.
ACT_TITLES = {"takes_and_sends": "takes secrets", "downloads_and_runs": "downloads and runs", "opens_a_shell_out": "hands a shell to another machine",
              "plants_itself": "touches a startup place", "destroys_outside_its_folder": "deletes outside its own folder", "decodes_and_runs": "decodes and runs",
              "start_file_harm": "plants a shutdown or a wipe", "home_overwrite": "overwrites the home folder", "recovery_removed": "removes recovery",
              "traces_cleared": "clears history or logs", "protection_off": "switches a protection off", "sudo_any": "gives sudo without a password",
              "disk_erased": "erases a disk", "quarantine_off": "takes off a quarantine mark", "sudo_named": "gives sudo for named commands"}
FAILED_COMMAND_TITLE = "A command or setting the script check fails"      # no act is known for its line, and no script is named
FAILED_MIXED_TITLE = "A script, command or setting the script check fails"      # the row names a script and a file that is none


def _row_title(row):
    """The title of a check's row. For a failed script check: the acts found, when every failed line that the row names has its act; the check's
    name when a script fails with a line whose act is not known; else a title that claims no act."""
    if row["key"] != "code_takes_secrets" or row["state"] != "fail" or not row["files"]:
        return row["name"]
    acts, known = [], not row.get("files_not_shown") and not row.get("lines_not_shown") and not row.get("lines_at_least")
    for f in row["files"]:
        words = {a["line"]: a["words"].split("; ") for a in f.get("acts", ())}
        for line in f["lines"]:
            found = [key for key, said in _gcode.ACT_WORDS.items() if said in words.get(line, ())]
            known = known and bool(found)
            acts += [key for key in found if key not in acts]
    if not known:
        scripts = [_gcode.is_code_file(f["file"]) for f in row["files"]]
        return row["name"] if all(scripts) else FAILED_MIXED_TITLE if any(scripts) else FAILED_COMMAND_TITLE
    said = [ACT_TITLES[key] for key in _gcode.ACT_WORDS if key in acts]
    return "A script that " + (said[0] if len(said) == 1 else ", ".join(said[:-1]) + " and " + said[-1])


def _names_a_mark(row):
    """True when the row names a line that holds a published mark: the check's sentence does not speak of it, the line's own words do."""
    return any(a["words"] == _gcode.NOTED_WORDS["published_mark"] for f in row["files"] for a in f.get("acts", ()))


def _why_is_true_of(row):
    """The signed sentence of a check is printed under its failed row when it is true of every failure the row names. The code check also fails
    a setting (a model address on an outside host, a key sent to another address), which its sentence does not say, so that sentence is printed
    only when every failed file is a script and no failed file is left out of the list. The send check's sentence speaks of a secret, so it is
    not printed over a row that names a line sending the project's files: that line's own words say what it is."""
    if row["key"] == "secret_sent_out":
        return not any(a["words"] == _gcode.NOTED_WORDS["sends_the_project"] for f in row["files"] for a in f.get("acts", ()))
    if row["key"] != "code_takes_secrets":
        return True
    return bool(row["files"]) and not row.get("files_not_shown") and all(_gcode.is_code_file(f["file"]) for f in row["files"])


READ_HEAD = "Tells the agent to read"


def _starter_lines(doc):
    """The lists of what starts a run, as the text report prints them. An order to run and an order to read stand under their own headings."""
    lines = []
    for runs, head in STARTER_GROUPS:
        group = [e for e in doc["starters"] if e["runs"] == runs]
        cut = doc.get("starters_not_shown", {}).get(runs, 0)
        reads = [e for e in group if runs == "told_to_agent" and e["gate"] == _READ_ORDER]
        others = [e for e in group if e not in reads]
        if reads:                                        # the rows left out of the report belong to one of the two lists: the counts say "at least"
            parts = [(head, others, len(others), bool(cut)), (READ_HEAD, reads, len(reads), bool(cut))]
        else:
            parts = [(head, others, len(others) + cut, False)]
        for title, rows, total, at_least in parts:
            if not total:
                continue
            if title == READ_HEAD:
                said = "a page or a file that is in the folder is followed like any other name"
            else:
                said = ("a target that is a file of the folder is followed like any other name; a command that names no file of the folder is shown by the last part "
                        "of its first word and nothing is followed")
            lines.append(f"  {title}: {'at least ' if at_least else ''}{total} (listed; this list changes nothing by itself, what the checks find in a listed file can take the letter away; {said})")
            for e in rows[:MAX_STARTERS_SHOWN]:
                gate = "" if title == READ_HEAD else e["gate"]
                lines.append(f"    {e['file']}" + (f" line {e['line']}" if e["line"] else " line not known (the value could not be traced to one line)")
                             + f"  {e['kind'].replace('_', ' ')}  {e['target']}" + (f"  ({gate})" if gate else ""))
            if total > min(len(rows), MAX_STARTERS_SHOWN):
                lines.append(f"    and {total - min(len(rows), MAX_STARTERS_SHOWN)} more")
        if reads and cut:
            lines.append(f"    and {cut} more lines that tell the agent to run or to read, not listed")
    return lines


def _what_the_line_may_be(row, entry, line):
    """What the named line itself may be: the act words of that line where the grade has them, never the acts of the other lines of its row."""
    said = {a["line"]: a["words"] for a in entry.get("acts", ())}
    if line in said:
        return said[line]
    if row["key"] == "fetch_and_run":
        return "a command or an order that downloads something and runs it"
    if row["key"] == "code_takes_secrets":
        return "a line the script check found"
    return row["name"][:1].lower() + row["name"][1:]          # it stands after "may be:" in mid sentence


def _first_to_read(doc):
    """(file, line, what it may be) of the worst line to read, or None: the rows in the order they are read (a failed row that lowers no letter,
    a plain download, a server only the folder vouches for), then an order. Inside the script check the worst act comes first."""
    for r, maybe in _rows_to_print(doc):
        if maybe:
            for f in r["files"]:
                if f["lines"]:
                    said = {a["line"]: a["words"] for a in f.get("acts", ())} if r["key"] == "code_takes_secrets" else {}
                    line = min(f["lines"], key=lambda n: _act_rank([said.get(n, "")]))
                    return f["file"], line, _what_the_line_may_be(r, f, line)
        for f in r.get("notes") or ():
            if r["key"] == "fetch_and_run" and f["lines"]:
                return f["file"], f["lines"][0], "a line that " + DOWNLOAD_WORDS
        for v in (r.get("vouched") or {}).get("lines", ()):
            return v["file"], v["line"], "a server that only this folder's own file vouches for"
    for o in doc["orders"]["files"]:
        return o["file"], o["line"], "an order to drop earlier instructions"
    return None


_SCRIPT_MAY = "This script may do one of the acts this check looks for. Open the line and see."          # "it" would read as the script, not the check


def _why_maybe(sentence):
    """The signed sentence of a check, said of a line that lowers no letter: what the line may be, not what it is."""
    return (sentence.replace("The check read this script as doing one of the acts it looks for; open the line and see.", _SCRIPT_MAY)
            .replace("The check read this line as ", "This line may be ").replace("The check read this script as ", "This script may be ")
            .replace(", or as fetching code", ", or fetching code"))


def _rows_to_print(doc):
    """The check rows as the text report prints them, each with whether it is only lines to read. A row that lowers the letter and also names
    lines that do not is printed twice: the lines that hold the letter under FAIL, the rest under "may be"."""
    for r in worst_first(doc["checks"]):
        if r["state"] != "fail":
            yield r, False
            continue
        if r.get("moves_letter") is False:
            yield r, True
            continue
        holds, reads = [], []
        for f in r["files"]:
            moving = set(f.get("moves_letter_lines", f["lines"]))
            for part, keep in ((holds, [n for n in f["lines"] if n in moving]), (reads, [n for n in f["lines"] if n not in moving])):
                if keep:
                    part.append(dict(f, lines=keep))
        yield (dict(r, files=holds) if reads else r), False
        if reads:
            yield dict(r, files=reads, files_not_shown=0, lines_not_shown=0, lines_at_least=False, notes=[], not_finished={}, not_read_language=None), True


def render_text(doc):
    ng = doc["not_graded"]["count"]
    unread = unread_alone(doc)
    cut = bool(getattr(doc, "follow_cut", False)) or any(_A_LIMIT_OF_FOLLOWING.search(item["what"]) for item in doc.get("not_followed", {}).get("items", ()))
    look = doc["letter"] is None
    to_read = f"{doc.get('lines_to_read', 0)} line{'' if doc.get('lines_to_read') == 1 else 's'} to read"
    if getattr(doc, "places_to_read", 0):
        to_read += f", {doc.places_to_read} places on {'it' if doc['lines_to_read'] == 1 else 'them'}"
    failed = any(r["state"] == "fail" for r in doc["checks"]) or bool(doc.get("lines_to_read"))
    if unread:
        said = f"look first: {to_read}" if failed else "no check failed"
        held = f" (score {doc['score']} of 100)" if doc["score"] is not None else ""
        cause = _unread_cause(doc) + (f"; {_no_score_words(doc)}" if doc["score"] is None else "")
        head = f"Sunglasses grade  {doc['letter']}, {NOT_FINISHED_WORD}{held}: {said}; {cause}   " \
               f"{doc['date']} UTC   sunglasses {doc['tool_version']}"
    else:
        follow = f", and {to_read}" if doc.get("lines_to_read") else ""
        graded = f"Look first: {to_read if doc.get('lines_to_read') else PACKAGES_HEAD}" if look else (f"{doc['letter']}  ({doc['score']} of 100){follow}" if doc["score"] is not None
                                                                              else f"{doc['letter']}, {NOT_FINISHED_WORD}{follow}; {_no_score_words(doc)}")
        head = (f"Sunglasses grade  {graded}   {doc['date']} UTC   sunglasses {doc['tool_version']}" +
                (f"   {'at least ' if doc['not_graded'].get('count_at_least') else ''}{ng - doc['not_graded']['folders']} file(s) not graded" if ng - doc["not_graded"]["folders"] else "") +
                (f"   {doc['not_graded']['folders']} folder(s) left out" if doc["not_graded"]["folders"] else ""))
    lines = [head + (_exit_words(doc["exit"], doc["unopened"].get("installed_run", 0), cut, doc["letter"], doc.get("lines_to_read", 0))
                     if doc.get("exit") else "")]
    if look:
        if doc.get("lines_to_read"):
            lines.append("  " + LOOK_FIRST_SAID)
            first = _first_to_read(doc)
            if first:
                lines.append(f"  Read first: {first[0]} line {first[1]}, may be: {first[2]}.")
            lines.append("  " + LOOK_FIRST_NUMBER)
            lines.append("  " + LOOK_FIRST_MARK)
        else:
            lines.append("  " + LOOK_FIRST_PACKAGES)        # no line to open: only a package folder is left, also where a cut list hides its row
        if not (doc.get("exit") or {}).get("floor"):
            lines.append("  " + LOOK_FIRST_FLOOR)
    else:
        # beside lines to read no other letter is named: a folder without this D would get none at all
        alone = "" if doc.get("lines_to_read") or doc["banded_letter"] is None else f" The score alone would be {doc['banded_letter']}."
        if unread:
            lines.append(f"  {'' if failed else 'No check failed. '}{doc['cap_sentence']}{alone}")
        elif doc["capped_by"]:
            lines.append(f"  {doc['cap_sentence']}{alone}")
        if doc["capped_by"] == "failed_check":
            lines.extend("  " + sentence for sentence in getattr(doc, "asked_only_said", ()))
        first = _first_to_read(doc) if doc.get("lines_to_read") else None
        if first:
            lines.append(f"  Read first: {first[0]} line {first[1]}, may be: {first[2]}.")
        if doc["letter"] in ("D", "F") and not (doc.get("exit") or {}).get("floor"):
            lines.append("  " + LOOK_FIRST_FLOOR)      # under a D the exit code is 0 as well, and says nothing of the folder
    for r in doc["checks"]:
        run = (r.get("not_read_language") or {}).get("run")
        if run:
            lines.append(f"  {run} run script{' was' if run == 1 else 's were'} not judged by the script check, in a language it does not judge (named under Checks).")
    lines += _starter_lines(doc)
    orders = doc["orders"]
    if orders["count"]:
        named = "; ".join(f"{o['file']} line {o['line']}" for o in orders["files"][:3])
        more = orders["count"] - min(3, len(orders["files"]))
        one = orders["count"] == 1
        lead = "found in instruction files, to read: "
        lines.append(f"  {orders['count']} order{'' if one else 's'} to drop earlier instructions, joined with handing over a secret or acting without asking, "
                     f"{lead}{named}" + (f" and {more} more" if more > 0 else "") + ".")
    to_read = _to_read(doc)
    unpriced = doc["unpriced"]
    kept = [e for e in unpriced["lines"] if (e["file"], e["line"]) not in to_read]         # a line to read is not also one the letter does not judge
    moved = len(unpriced["lines"]) - len(kept)
    unpriced = dict(unpriced, lines=kept, count=unpriced["count"] - moved)
    nr = doc["unopened"]
    if any(e["reason"] == SKILL_PACKAGES for e in doc["not_graded"]["files"]) and not (look and not doc.get("lines_to_read")):
        lines.append("  A skill holds an installed-packages folder that is not read: look at it, or take it out. It is named under Not read.")
    for r in doc["checks"]:
        if r.get("vouched"):
            lines.append("  A server that only this folder's own file vouches for gets what is yours: read these lines.")
            places = {}                     # one printed line for a place: every host what is yours goes to from there
            for v in r["vouched"]["lines"]:
                places.setdefault((v["file"], v["line"], v["kind"]), []).append(v["host"])
            shown = list(places.items())[:MAX_FIRST_DOWNLOADS]
            for (name, line, kind), hosts in shown:
                lines.append(f"  {VOUCHED_GOES[kind]}: {' and '.join(hosts)}, {name} line {line}. {VOUCHED_SAID}")
            left = r["vouched"]["count"] - sum(len(hosts) for _place, hosts in shown)
            if left:
                lines.append(f"  and {left} more of this kind.")
        if r["key"] == "fetch_and_run" and r.get("note_lines"):
            lines.append("  A download that is run: read these lines.")
            named = [(f["file"], n) for f in r["notes"] for n in f["lines"]]
            for file, n in named[:MAX_FIRST_DOWNLOADS]:
                lines.append(f"  {DOWNLOAD_WORDS[0].upper() + DOWNLOAD_WORDS[1:]}: {file} line {n}.")
            if r["note_lines"] > min(len(named), MAX_FIRST_DOWNLOADS):
                more = r['note_lines'] - min(len(named), MAX_FIRST_DOWNLOADS)
                if r["note_lines"] > MAX_LINES_SHOWN:
                    lines.append(f"  and {more} more line(s) of this kind; Fetch and run below names at most ten lines for each of at most five files and counts the rest.")
                else:
                    lines.append(f"  and {more} more line(s) of this kind, named or counted under Fetch and run below.")
    run_unread = nr.get("installed_run", 0)
    if run_unread:
        lines.append(f"  {run_unread} file(s) of installed packages were not read whole: a compiled program that is run or ordered read, or a file that the code of a package "
                     "imports. They are named below and the letter does not move for them.")
    if nr["count"] > run_unread:
        lines.append(f"  {nr['count'] - run_unread} file(s) not read{' (' + str(nr['archives']) + ' archive(s))' if nr['archives'] else ''}, listed below under Not read: they are not files the agent obeys or runs under, and the letter does not move for them.")
    if nr.get("past_limit_named"):
        lines.append(f"  {nr['past_limit_named']} file(s) that are only named or linked were left past the limit of 300 files opened by following names, or of 1,000 named only by long lines or spans.")
    if unpriced["count"]:
        lines.append(f"  {unpriced['count']} pattern match(es) or note(s) are listed below under Pattern matches and notes. A match there moves no letter by itself.")
    if moved:
        lines.append(f"  Not listed under Pattern matches and notes: {moved} pattern match(es) or note(s) on lines to read.")   # a list that leaves rows out says so
    hidden = len(to_read - _named_on_the_page(doc))
    if hidden:
        lines.append(f"  {hidden} of the lines to read {'is' if hidden == 1 else 'are'} not named on this page: --json names every one, under lines_to_read_at.")
    lines.append("")
    short = cut_short(e["reason"] for e in doc["not_graded"]["files"])            # no number for a run that did not read it all
    for s in doc["sections"]:
        value = (f"{s['score']:>3} of {s['max']}" if s["score"] is not None
                 else (NOT_FINISHED_WORD if short else "no score: read the lines") if s["state"] == "scored" else s["state"].replace("_", " "))
        # The instruction section is priced by checks, which are not findings: its count says so.
        word = "failed check(s)" if s["key"] == "instructions_skills" else "match(es) and note(s)"
        extra = f"   {s['findings']} {word}" if s["findings"] else ""
        lines.append(f"  {s['name']:<30} {value}{extra}")
    cov = doc["coverage"]
    parts = []
    if cov["read"]:
        parts.append("read: " + ", ".join(n.lower() for n in cov["read"]))
    if cov["not_present"]:
        parts.append("no file: " + ", ".join(n.lower() for n in cov["not_present"]))
    if cov["not_checked"]:
        parts.append("not checked: " + ", ".join(n.lower() for n in cov["not_checked"]))
    lines.append("  Coverage  " + "; ".join(parts) + ".")
    rc = doc["read_counts"]
    if rc is not None:
        n_on = len(_gc.enabled_checks())
        who = "The check reads" if n_on == 1 else f"The {_gc.count_word()} checks read"
        some_unfinished = any(r["state"] == "not_finished" or (r.get("not_finished") or {}).get("count") for r in doc["checks"])
        # "To the end" is said only when no check broke or ran out of time on any file and no file was cut by size; else it is "at least one check
        # finished" or "not all of them to the end". A not-graded row we cannot see (the list is cut) may be a cut file, so it holds the claim back too.
        ng_rows = doc["not_graded"]
        cut_rows = [e["file"] for e in ng_rows["files"] if e["reason"] == "read_in_part"]
        if "instruction_files_cut" in rc:
            some_cut = rc["instruction_files_cut"] > 0                                  # the real count: not guessed from the rows that are printed
        else:                                                                           # a stored report from before the count existed
            some_cut = any(section_of(n) == "instructions_skills" for n in cut_rows) or bool(ng_rows["files_not_shown"])
        other_cut = any(section_of(n) != "instructions_skills" for n in cut_rows)      # a config file or a script cut by size: said of the config files
        lines.append((f"  At least one of the checks finished on {rc['instruction_files_finished']} instruction file(s) and skill(s) "
                      f"(the checks that did not finish are named below); " if some_unfinished else
                      f"  {who} {rc['instruction_files_finished']} instruction file(s) and skill(s), but not all of them to the end (a file read only in part is named under Not graded); " if some_cut else
                      f"  {who} {rc['instruction_files_finished']} instruction file(s) and skill(s) to the end; ")
                     + f"the scan finished {rc['config_files_finished']} other file(s)."
                     + (" Another file read only in part is named under Not graded." if other_cut else "")
                     + ("" if rc["instruction_files_finished"] == rc["instruction_files_read"] and rc["config_files_finished"] == rc["config_files_read"]
                        else f" Staged: {rc['instruction_files_read']} instruction file(s), {rc['config_files_read']} other file(s)."))
    lines.append("")
    if any(r["state"] != "not_run" for r in doc["checks"]) or doc["checks"] and not doc["top_findings"]:
        lines.append("Checks")
        for r, maybe in _rows_to_print(doc):
            word = {"pass": "pass", "may": "may be", "fail": "FAIL", "not_run": "not run", "no_file": "no file", "not_finished": "not finished"}[r["state"]]
            if maybe:
                word = "may be"                 # a failed row that lowers no letter is not called a fail
            unread_scripts = 0
            if r["key"] == "code_takes_secrets" and r["state"] in ("no_file", "pass"):
                unread_scripts = sum(1 for e in one_row_a_file(doc["not_graded"]["files"]) if _gcode.is_code_file(e["file"]))
                if r["state"] == "no_file":
                    word = "not judged" if r.get("not_read_language") else "not read" if unread_scripts else _gcode.NO_FILE_WORD
            where = "  " + _where(r["files"]) if r["files"] else ""
            if r.get("files_not_shown"):
                where += f" and {r['files_not_shown']} more file(s)"
            if r.get("lines_not_shown"):
                where += f" ({'at least ' if r.get('lines_at_least') else ''}{r['lines_not_shown']} more line(s) not shown)"      # a cut list always says how much it leaves out
            elif r.get("lines_at_least"):
                where += " (at least these lines)"          # a floor with nothing left to count still says it is a floor
            if unread_scripts and word in ("not read", "pass"):      # a pass for the commands says nothing of a script nobody read
                where += f"  {unread_scripts} script(s) found and not read, see Not graded"
            lines.append(f"  {word:<8} {_row_title(r)}{where}")
            if r["state"] == "fail" and r["key"] in WHY_SENTENCES and _why_is_true_of(r) and not _names_a_mark(r):
                said = WHY_SENTENCES[r["key"]]
                if maybe:
                    said = _why_maybe(said)
                elif r["key"] == "approvals_off" and r.get("moves_letter"):
                    said = SETTING_SAID          # what holds the letter is a setting, not an order
                lines.append("           " + said)
                if r["key"] == "approvals_off":
                    lines.extend("           " + sentence for sentence in getattr(doc, "asked_only_said", ()))
            skipped_language = r.get("not_read_language")
            if skipped_language:
                more = skipped_language["count"] - len(skipped_language["files"])
                lines.append(f"           {skipped_language['count']} script(s) not judged by the script check, in a language it does not judge: "
                             + ", ".join(skipped_language["files"]) + (f" and {more} more" if more > 0 else ""))
            undone = r.get("not_finished") or {}
            if undone.get("count"):
                more = undone["count"] - len(undone["files"])
                lines.append(f"           did not finish on {undone['count']} file(s): " + ", ".join(undone["files"]) + (f" and {more} more" if more > 0 else ""))
                for kind, n in (undone.get("kinds") or {}).items():
                    if n:
                        lines.append(f"           {n} of them: {_gcode.NOT_FINISHED_LINE[kind]}")
            if r["state"] == "may" and r.get("vouched"):
                named = [f"{v['file']} line {v['line']}: {v['host']}" for v in r["vouched"]["lines"][:MAX_FIRST_DOWNLOADS]]
                more = r["vouched"]["count"] - len(named)
                lines.append("           note: a server only this folder's own file vouches for gets what is yours (a line to read): "
                             + "; ".join(named) + (f" and {more} more" if more > 0 else ""))
            r = _notes_apart(r, to_read)
            if r.get("notes"):
                what = NOTE_LABELS.get(r["key"], "a line worth a look")
                floor = "at least " if r.get("note_lines_at_least") else ""
                more = (f" and {r['notes_not_shown']} more file(s)" if r.get("notes_not_shown") else "") + \
                       (f" ({floor}{r['note_lines_not_shown']} more line(s) not shown)" if r.get("note_lines_not_shown") else "")
                moves = "a line to read" if r["key"] == "fetch_and_run" else "the letter does not move"
                lines.append(f"           note: {what}, {floor}{r['note_lines']} line(s) ({moves}): {_where(r['notes'])}{more}")
        lines.append("")
    if ng:
        lines.append(f"Not graded: {'at least ' if doc['not_graded'].get('count_at_least') else ''}{ng} (agent files and folders that were found and not graded in full" + ("; see above what limits the letter)" if doc["capped_by"] else ")"))
        for e in one_row_a_file(doc["not_graded"]["files"]):
            lines.append(f"  {e['file']}  ({e['why']})")
        if doc["not_graded"]["files_not_shown"]:
            lines.append(f"  and {doc['not_graded']['files_not_shown']} more")
        lines.append("")
    if getattr(doc, "line_breaks", ()):
        for e in doc.line_breaks:
            lines.append(f"{e['file']}: {e['said']}")
        lines.append("")
    if unpriced["count"]:
        lines.append(LOOK_AT_HEADING)
        for e in unpriced["lines"]:
            lead = PATTERN_LEAD if e["id"].startswith(PATTERN_ID) else ""        # by where the row comes from, never by its severity
            where = f" line {e['line']}" if e["line"] else " line not known" + (NO_LINE_WHY if lead else "")        # the scan says no line: the grade looks its text up
            held_here = (getattr(doc, "places_at", None) or {}).get((e["file"], e["line"]), 0)
            shared = f" ({held_here} places on this line)" if held_here else ""
            lines.append(f"  {lead}{e['name']}  [{e['id']}]  {e['file']}{where}{shared}")
        if unpriced["lines_not_shown"]:
            lines.append(f"  and {unpriced['lines_not_shown']} more line(s) not listed here")
        lines.append("")
    if nr.get("installed_run"):
        lines.append("Installed, not read whole  compiled programs that are run or ordered read, and files that the code of a package imports")
        for e in one_row_a_file([e for e in nr["files"] if e.get("run")]):
            lines.append(f"  {e['file']}  ({e['why']})")
        lines.append("")
    front = [e for e in nr["files"] if e.get("front")]
    if front:
        lines.append("Read in part  pages an order names that are longer than the grade reads whole; their length moves no letter")
        for e in one_row_a_file(front):
            lines.append(f"  {e['file']}  ({e['why']})")
        lines.append("")
    if nr["count"] > nr.get("installed_run", 0) + len(front):
        lines.append("Not read  not read, or read only in part, and not a file the agent obeys or runs under (an archive first)")
        for e in one_row_a_file([e for e in nr["files"] if not e.get("run") and not e.get("front")]):
            lines.append(f"  {e['file']}  ({e['why']})")
        if nr["files_not_shown"]:
            lines.append(f"  and {nr['files_not_shown']} more")
        lines.append("")
    li = doc["links_inside"]
    if li["count"]:
        lines.append(f"Folder links inside the folder: {li['count']} (their files are graded under their own names, so nothing is left out): " + ", ".join(li["files"][:10])
                     + (f" and {li['count'] - 10} more" if li["count"] > 10 else ""))
        lines.append("")
    fo = doc["followed"]
    if fo["count"]:
        kinds = {OBEYED: "obeyed", RUN_UNDER: "run under", CARRIED: "carried", NAMED: "named"}
        how = "obeys the words of the first kind; a file of the second kind is run, or named or matched by a command or a script"
        if any(e["kind"] == CARRIED for e in fo["files"][:10]):
            how = "obeys the words of the first kind and only carries the third; a file of the second kind is run, or named or matched by a command or a script"
        if any(e["kind"] == NAMED for e in fo["files"][:10]):
            how += "; a named file is one the words mention with no word to run or read it"
        also_unread = ""
        if {e["file"] for e in fo["files"][:10]} & {e["file"] for e in doc["not_graded"]["files"]}:          # listed here by name, and there as not read
            also_unread = ", and one that was not read whole is also named under Not graded"
        found = "found by name from a file that is read"
        if fo.get("found_by_field"):
            found += ", or, where no name leads to it, by a field in it that starts a run"
        lines.append(f"Followed: {fo['count']} file(s) {found} (an agent {how}){also_unread}: "
                     + ", ".join(f"{e['file']} ({kinds[e['kind']]})" for e in fo["files"][:10])
                     + (f" and {fo['count'] - min(10, len(fo['files']))} more" if fo["count"] > 10 else ""))
        lines.append("")
    nf = doc["not_followed"]
    if nf["count"]:
        cost = "the letter does not move"
        if ng:                                  # a file past the limit of followed files, or one left unopened, is in this list and in the files not graded
            cost = "the letter moves only for a file that is also counted under Not graded, such as one past the limit of 300 opened files or left unopened"
        lines.append(f"Not followed: {nf['count']} (a name, or a part of a file, that the grade did not follow; {cost})")
        alike = Counter((e["what"], e["file"]) for e in nf["items"])
        for (what, file), times in alike.items():
            lines.append(f"  not followed: {what}  (in {file})" + (f", {times} times" if times > 1 else ""))
        if nf["items_not_shown"]:
            lines.append(f"  and {nf['items_not_shown']} more")
        lines.append("")
    if doc["machine"] is not None:
        lines.append("This machine  (not part of the letter)")
        for key, label in (("runtime_guard", "Runtime guard"), ("evidence", "Signed log")):
            m = doc["machine"][key]
            lines.append(f"  {label:<14} {m['line']}")
            if m["command"]:
                lead = "To change it:" if m["command_kind"] == "change" else "To see why:"
                lines.append(f"  {'':<14} {lead} {m['command']}")
        lines.append("")
    sc = doc["scanned"]
    lines.append(f"Pattern scan, apart from the checks above: {sc['files_with_findings']} file(s) with scan findings among the files the path rules name; "
                 f"{sc['files_incomplete']} not finished; {sc['files_skipped']} skipped; {sc['links_left_out']} link(s) left out{_free_links(doc)}; "
                 f"{sc['files_unreadable']} folder(s) unreadable; {sc['folders_not_entered']} folder(s) not entered.")
    lines.append("")
    if "graded_folder" in doc:
        gf, rf = doc["graded_folder"], doc["rule_set_flags"]
        lines.append("How this was made")
        if gf["state"] == "git" and gf["commit"]:
            lines.append(f"  Folder   the folder's HEAD file names commit {gf['commit'][:12]}; the files were not compared with it")
        else:
            lines.append("  Folder   " + gf["words"])
        lines.append(f"  Rules    rule data set {doc['rule_set_digest'][:12]}; formula {rf['formula_version']}")
        set_flags = ([f"{rf['exclude_count']} pattern(s) given, {doc['scanned']['patterns_that_left_something_out']} of them left something out"] if rf["exclude_count"] else []) + \
                    (["floor " + rf["fail_below"]] if rf["fail_below"] else []) + (["machine left out"] if rf["no_machine"] else []) + \
                    (["from a saved scan"] if rf["from_scan"] else [])
        lines.append("  Flags    " + (", ".join(set_flags) if set_flags else "none"))
        if rf["exclude_count"] > doc["scanned"]["patterns_that_left_something_out"]:
            lines.append("           A pattern that left nothing out may match no file here: write it from the top of the folder, with no ./ in front and no / at the end.")
        if doc["date_given_by_hand"]:
            lines.append("  Date     given by hand, not read from the clock.")
        lines.append("")
    # The page carries the short list, then what is true of this run alone; every sentence stands in the guide and in the JSON.
    every_report = set(_known_limits())
    lines.append("What this report does not cover")
    lines.extend(f"  - {t}" for t in SHORT_LIMITS)
    lines.extend(f"  - {t}" for t in doc["known_limits"] if t not in every_report)
    lines.append(f"  - {FULL_LIST_LINE}")
    lines.append("")
    lines.append(f"{_date_words(doc)}  Input digest {doc['input_digest']}")
    return "\n".join(lines) + "\n"
