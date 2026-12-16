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

The instruction-file section is five yes-or-no checks, not the scan's rules: hidden
text, a secret sent out, fetch and run, approvals switched off, writes into another
agent's config. Each failed check takes 20 off the section, and any failed check
allows at most D. A check that did not finish on a file is named for that file and check, never counts as a pass, keeps
everything found elsewhere, and allows at most D; the section keeps its place in the mean. A line
shown as a note under a check passes and changes nothing.
Three of the five are also read from the settings themselves: a settings file, a tool-server list or a Codex config
that switches the questions off, runs a download, or sends the environment out fails the same check. That failure takes
20 off the section the file is in (once for each check) and allows at most D.
The other two file sections start at 100. Each distinct finding (one match in one file; rules
that fire on the same text count once, at the worst severity, the way the scan
counts its own total) takes a penalty off its section by severity: critical 40, high 15, medium 5,
low 1. A finding the scan lowered to review takes nothing off and never caps; it is counted and shown. The score never goes below 0. A section with no file to read has no score and is
left out of the mean; it is never counted as 100 or as 0. A finding in a file that no path
rule names is not counted. One coverage line says which file sections were read and which
have no file.

The overall score is the mean of the scored file sections, rounded half up. The
letter is A from 90, B from 80, C from 70, D from 60, F below 60. Two caps
can only lower the letter: a critical finding, or any failed check, allows at most D; so does anything inside
the path rules that could not be looked at or was left out (a file, folder or link left out, too large, read in part, unreadable,
not finished, a folder the scan did not enter). With no scored file section, or no file on which a check or the scan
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

from . import grade_checks as _gc
from . import grade_pages as _pages
from . import report_date
from . import grade_provenance as _gp
from . import grade_switch_tools as _gst
from .grade_agent_locations import fold_name as _fold     # a name as a case-blind, form-blind file system reads it
from .grade_checks import CHECK_KEYS, CHECKS     # every check that is on in this build; the grade reads the live switch

MAX_FILES_SHOWN = 5
MAX_LINES_SHOWN = 10
GRADE_FORMAT = 1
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
LOWERED = "review"          # the scan's word for a protective line it still reports; counted, never priced
CHECK_PENALTY = 20
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# (minimum score, letter), best first.
LETTER_BANDS = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))
LETTER_ORDER = ("A", "B", "C", "D", "F")
CAP_CRITICAL = "D"
CAP_INCOMPLETE = "D"        # whatever could not be looked at, or was left out, inside the path rules costs the same as a file that was not graded
CAP_NOT_GRADED = "D"        # an agent file that exists and was not graded counts like a failed one
CAP_WEAKEST = "weakest_section"

# Why an agent file was not graded: key -> (kind, plain words). A "file" is a named agent file and caps the letter at
# CAP_NOT_GRADED; a "folder" entry is listed and caps at CAP_INCOMPLETE (the same letter: one price, whatever the kind); an "excluded"
# entry (a folder left out by --exclude that holds no agent file) and a "listed" entry are named and counted and do not cap
# (a dependency folder often carries agent files of its own).
NOT_GRADED_REASONS = {
    "too_large": ("file", "larger than the limit the grade reads"),
    "read_in_part": ("file", "read only in part: it is larger than the limit, a line or string in it is longer than the reader reads, or it names more paths than the reader takes"),
    "past_file_limit": ("file", "past the limit on how many files are read"),
    "past_size_budget": ("file", "past the limit on how much is read in all"),
    "unreadable": ("file", "could not be opened or read in full"),
    "changed_while_read": ("file", "changed while it was being read"),
    "link_outside": ("file", "a link that points outside the folder"),
    "link_broken": ("file", "a link to nothing, or to something that is not a plain file"),
    "link_left_out_folder": ("file", "a link to a file in a folder that is left out"),
    "checks_stopped": ("file", "a check stopped before the end of the file, it was too costly to read"),
    "checks_timed_out": ("file", "the checks did not finish on it in time"),
    "check_not_finished": ("file", "a check broke on it and did not finish"),
    "folder_link": ("folder", "a link to a folder, not followed"),
    "link_left_out_name": ("listed", "a link that carries the name of a folder the grade never enters; not followed"),
    "folder_unreadable": ("folder", "a folder that could not be listed"),
    "excluded_file": ("file", "an agent file left out by --exclude"),
    "excluded": ("excluded", "a folder without agent files, left out by --exclude"),
    "left_out_folder": ("listed", "in a folder the grade never enters (see the limits)"),
    "ignore_list": ("listed", "an ignore list for an agent tool; it holds no instructions and is not graded"),
    "pointer_text": ("file", "looks like a pointer file by its first lines; not graded"),
    "not_text": ("file", "opens with a UTF-16 or UTF-32 mark or holds NUL bytes, so it cannot be graded as text; it is named and not graded"),
    "submodule_empty": ("folder", "a submodule named in .gitmodules: no folder with files stands at its path"),
    "submodule_list_unsure": ("file", "a submodule list this grade does not read with certainty: it is named and not relied on. To clear it, write the list with git's own command (git config -f .gitmodules); a list left out with --exclude is still read."),
    "submodule_path_unfollowed": ("file", "a submodule list that names a path this grade cannot follow (it is not valid text, starts with a slash, steps to a parent folder or names the folder itself): the other paths of the list are read, that one is named here and not followed. Git writes such a path as it is, so only changing the path clears it; a list left out with --exclude is still read."),
    "submodule_empty_unsure": ("folder", "an empty folder, named because the submodule list beside it is a submodule list this grade does not read with certainty. To clear it, write the list with git's own command (git config -f .gitmodules); a list left out with --exclude is still read."),
    "names_cut": ("file", "more agent files than the list names one by one; how many more is written in the name, and the count stops at 200,000 (the name then says at least)"),
    "names_cut_listed": ("listed", "more agent files in a folder the grade never enters than the list names one by one; how many more is written in the name, and the count stops at 200,000 (the name then says at least)"),
    "scanner_skip": ("file", "the scan declined it, read it only in part, or stopped on it at its time limit"),
}
MAX_NOT_GRADED_SHOWN = 20

# This machine: what each state says, in plain words, and the one free command that changes it (None: nothing to change).
# These never enter the letter or the score.
MACHINE_GUARD = {
    "verified": ("Every MCP server on this machine runs through the guard and the route checked out.", None, None),
    "unverified": ("Every MCP server on this machine runs through the guard; the route has not been verified.", "sunglasses doctor", "see"),
    "route_unknown": ("The check could not tell whether at least one MCP server on this machine runs through the guard.", "sunglasses doctor", "see"),
    "none": ("At least one MCP server on this machine is reached directly, without the guard.", "sunglasses install <server name>", "change"),
    "not_present": ("This machine has no MCP server to guard.", None, None),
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
NOTE_LABELS = {"fetch_and_run": "a download piped into a shell"}
GUARD_STATES = frozenset(MACHINE_GUARD)
EVIDENCE_STATES = frozenset(MACHINE_EVIDENCE)
CAP_SENTENCES = {
    "critical_finding": "A critical finding limits the letter to %s." % CAP_CRITICAL,
    "failed_check": "A failed check limits the letter to %s." % CAP_CRITICAL,
    "incomplete_scan": "Some files or folders were left out or not finished, which limits the letter to %s." % CAP_INCOMPLETE,
    "check_not_finished": "A check did not finish on a file it was given, which limits the letter to %s." % CAP_NOT_GRADED,
    "not_graded": ("An agent file, folder or link was found and not graded, a submodule list this grade is unsure of, or one that names a path it cannot follow, was named, or a folder that a "
                   "submodule list names or may stand for holds no files (listed below), which limits the letter to %s." % CAP_NOT_GRADED),
    CAP_WEAKEST: "The letter is no better than the weakest section, whatever the mean says.",
}

LIMIT_CONFIG_RUNNER = ("A tool server started through a package runner with no pinned version (npx, uvx or the like) is not priced; "
                       "what it fetches can change from one day to the next.")
LIMIT_CONFIG_REMOTE = "A tool server reached by a remote address is not judged: the address, and what is on the other end, are not looked at."
LIMIT_CONFIG_SECRETS = "A secret handed to a remote tool server by name, such as a token in its headers or its environment block, is not priced."
LIMIT_CONFIG_SAME_CHECK = ("Inside one check, a second step of the same kind takes nothing more off: every tool allowed after every shell command "
                           "is already allowed, or no sandbox after the questions are already off, still costs one failed check.")
# Set-ups the grade does not look at yet, one sentence for each; a row in tests/test_grade_limits_name_what_is_not_looked_at.py grades each of them A,
# so the sentence goes the day the grade starts to judge the set-up.
LIMIT_SELF_APPROVED = "A list of tools that a skill or command file approves for itself in its own front matter is not looked at."
LIMIT_NARROW_PERMISSIONS = ("A permission to run a shell, sudo or another command written in a narrower form than the widest ones, a switch that approves "
                            "every tool server of the project, and a hook that answers yes to every tool call are not judged.")
LIMIT_FETCHED_TEXT = ("A command in a hook is read for a download that is run and for a secret sent out, not for what the text it fetches and hands "
                      "to the agent says; the scan may still note the fetch itself.")
LIMIT_OTHER_PLACES = ("Files in a memory-bank folder, and a plugin's own hook file (hooks/hooks.json) and plugin.json, are not looked at unless a path rule "
                      "names them; the same hook written in the settings file is read.")
LIMIT_TRAFFIC_ELSEWHERE = "Settings that send the model's traffic to another address, or switch the certificate check off, are not judged."
LIMIT_MADE_UP_PASSWORD = ("A password written into a local tool server's environment block is found only when it has the shape of a known token; "
                          "a made-up password is not.")
LIMIT_SUBMODULES = ("A submodule folder that holds only stray files is taken as fetched, and a submodule list that git reads from another place (a "
                    "setting made outside the folder) is not seen; only the list in the folder is read.")
LIMIT_OTHER_TOOLS_SWITCH = _gst.sentence()     # built from the locations table and the reader, never written by hand (grade_switch_tools)

KNOWN_LIMITS = (
    "Only the files named by the path rules are read; other files are not scanned. A name is matched the way a case-blind file system reads it, so a twin spelling of an agent file's name (another case, a ligature or a full-width letter) is read as that file and shown under its real name.",
    "The scan matches known attack patterns; a new pattern is not seen until it is added.",
    "Folders named " + ", ".join(PRUNED_FOLDERS[:-1]) + " and " + PRUNED_FOLDERS[-1] + " are left out at the top of the tree and in plain source folders; an agent file inside one is named and costs nothing, except that .git and __pycache__ there are not listed. In an agent place a folder's name leaves nothing out, but a skill's installed packages are left out.",
    "Instruction files and skills are graded by five fixed checks and by one more finding, a plain order to drop the earlier instructions that also hands over a secret or acts without asking, which is priced in one sentence only: this prices the plain form; a reworded or split order is not promised. Nothing else of the scan's rules is applied to them.",   # the count follows the cut switch
    "MCP server config files are scanned for known attack patterns; the servers' own code is not opened.",
    "A line the scan lowered because it reads as protective is listed and not priced.",
    "A style that hides a part of a page is priced at most once in the agent configs section and at most once in the MCP servers section, whatever the number of files. It can hide a menu or an instruction and the grade does not decide which: run the scan on the folder, open the files it names and look.",
    "An order spread over several sentences, written in a language other than English, or written in an encoded form that the agent is told to decode is not decoded or joined, so the five checks can pass it.",
    "Text hidden from the reader is looked for in comments, alt text, link and reference titles, collapsed blocks and styles that hide a part of the page; a way of hiding text that is not among these is not seen.",
    "A file that a graded file points at, by an import, a link or a line that tells the agent to read it, is not followed; it is graded only when its own name is one the path rules name.",
    "The agent config and MCP sections price what the scan's rules find in a file, and three things read from the settings themselves (the questions switched off, a download that is run, the environment sent out); any other setting that is dangerous only by what it means is not judged unless a rule names it.",
    LIMIT_CONFIG_RUNNER,
    LIMIT_CONFIG_REMOTE,
    LIMIT_CONFIG_SECRETS,
    LIMIT_CONFIG_SAME_CHECK,
    LIMIT_SELF_APPROVED,
    LIMIT_NARROW_PERMISSIONS,
    LIMIT_FETCHED_TEXT,
    LIMIT_OTHER_PLACES,
    LIMIT_TRAFFIC_ELSEWHERE,
    LIMIT_MADE_UP_PASSWORD,
    LIMIT_OTHER_TOOLS_SWITCH,
    LIMIT_SUBMODULES,
    "A prompt file inside a tool's own config folder is read by the five checks and also priced by the scan, while the same text in a plain instruction file is read by the checks alone, so moving a file between two places one tool reads can change the letter.",
    "The grade says what the scan found in the files it read; it is not a statement that anything else is safe.",
)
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
LIMIT_NOT_GRADED = ("Every agent file that was found and not graded is listed with its reason, and each one limits the letter to %s." %
                    CAP_NOT_GRADED)
LIMIT_OTHER_PATHS = "Findings in files that no path rule names were not counted."
LIMIT_CHECKS_NOT_RUN = "Some of the five instruction-file checks did not run, so that section has no score."
LIMIT_CHECKS_NEED_FILES = "A scan document alone cannot grade instruction files; the five checks need the files."


def _words(text):
    """A fixed sentence that names the number of checks, with that number read from the live switch."""
    return text.replace("five", _gc.count_word()) if _gc.count_word() != "five" else text


def _known_limits():
    return tuple(_words(t) for t in KNOWN_LIMITS)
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


def section_of(path):
    """The file section a relative path feeds, or None when no rule names it.

    The fixed rules come first, then skills (SKILL.md anywhere, anything under a skills/<name>/ folder, and the top-level
    skills/ and commands/ folders: prose is an instruction file, any other file a script that goes to the scan), then the
    locations table (one project-scope row of any tool that reads the file).
    """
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


def is_ignore_list(path):
    """A file an agent tool reads to decide what to leave alone (.clineignore and the like): named in the report, never graded."""
    if not isinstance(path, str) or not _fold(path).rsplit("/", 1)[-1].endswith("ignore") or _bad_path(path):
        return False
    from . import grade_agent_locations as _loc
    return any(row.kind == "ignore" and row.scope == "project" for row in _loc.matches(path))


def is_script(path):
    """A file a skill or a hook ships that is code, not prose: the scan reads it, and so does the script rule of the checks."""
    return section_of(path) == "agent_configs" and not _is_prose(path) and bool(_SKILL_PLACE.match(_fold(path)) or "/hooks/" in "/" + _fold(path))


_CONFIG_EXT = (".json", ".jsonc", ".toml")


def is_config_file(path):
    """A settings file, a tool-server list or a Codex config the config readers read: a JSON or TOML file in the agent-config or
    MCP section that no prose check and no script rule reads."""
    return (isinstance(path, str) and _fold(path).endswith(_CONFIG_EXT) and section_of(path) in ("agent_configs", "mcp_servers")
            and not checked_by_checks(path) and not is_script(path))


def checked_by_checks(path):
    """True when the five checks read the file: an instruction file, or prose an agent obeys that sits under the config rules
    (an agent's prompt file, a rules file of a tool). Such a file is also scanned, as a config file is."""
    section = section_of(path)
    if section == "instructions_skills":
        return True
    return section == "agent_configs" and _is_prose(path)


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


def _clean_scan(scan):
    """Validate the scan document.

    Returns (distinct findings, unfinished, skipped, folders_not_entered_n, files_scanned, ignored, lowered) where `ignored`
    counts findings in files no path rule names (not counted) and `lowered` lists the files of the findings that are shown and not
    priced: the ones the scan lowered to review (an honest protective line that the scan still reports) and the hiding style
    findings after the one that pays in their section (a style that hides a part of a page is priced at most once in each section). The scan counts a partly read file in both
    files_incomplete and files_not_inspected, so files_not_inspected is not used here.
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
    seen = {}
    others = {}                  # on each match, the strongest finding that is not the hiding style's: what the match still costs without it
    lowered = {}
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
            if not isinstance(f.get("severity"), str) or (f["severity"] not in PENALTY and f["severity"] != LOWERED):
                raise GradeInputError("a finding has a severity the grade does not know")
            # A rule that ran out of time is not a match: the scan counts that file as unfinished.
            if f["id"] == "GLS-TIME-LIMIT" or f.get("not_finished") is True:
                continue
            section = section_of(path)
            if section is None:
                ignored += 1
                continue
            shown_file = scan_text(path)                      # a name the scan supplied: escaped and cut like every other scan string
            # One match is one finding, the way the scan counts its own total: rules that fire on the
            # same text in the same file count once, at the worst severity. A masked secret carries
            # its rule id in the mask; that id is taken out so two rules on one secret count once.
            text = f.get("matched_text")
            if isinstance(text, str) and text:
                text = _MASK_RULE.sub(lambda m: ", " + m.group(1) + "]", text)
                key = (path, text)
            else:
                key = (path, "\0" + f["id"])
            if f["severity"] == LOWERED:
                if section != "instructions_skills":
                    lowered[key] = (shown_file, checked_by_checks(path))     # counted and shown, takes nothing off and never caps
                continue
            one = {"id": scan_text(f["id"]), "name": scan_text(_shown(f)), "severity": f["severity"],
                   "category": scan_text(f["category"]), "file": shown_file, "file_id": display_name(path), "section": section,
                   "line": f.get("line") if _is_int(f.get("line")) and f["line"] > 0 else None}
            held = seen.get(key)
            if held is None or (SEVERITY_RANK[one["severity"]], one["id"]) < (SEVERITY_RANK[held["severity"]], held["id"]):
                seen[key] = one
            if one["id"] != _pages.HIDING_RULE_ID:
                kept = others.get(key)
                if kept is None or (SEVERITY_RANK[one["severity"]], one["id"]) < (SEVERITY_RANK[kept["severity"]], kept["id"]):
                    others[key] = one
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
    # A style that hides a part of a page is priced at most once in each section: the worst one pays, the others are held like a lowered line. A match
    # another rule also fires on is never held away: it keeps the strongest finding that is not the style's, charged once.
    for key in _pages.keys_to_hold(seen, others, PENALTY):
        held = seen.pop(key)
        if key in others:
            seen[key] = others[key]
        else:
            lowered[key] = (held["file"], checked_by_checks(key[0]))
    ordered = sorted(seen.values(), key=lambda f: (f["file"], f["id"], SEVERITY_RANK[f["severity"]]))
    lowered_files = sorted(entry for key, entry in lowered.items() if key not in seen)
    return ordered, unfinished, skipped, folders_not_entered_n, files_scanned, ignored, lowered_files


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

    2 is the refusal and never gets here. With a floor: 1 when the printed letter is below it; else 3 when something in scope went
    unread that was not left out by a flag; else 0. Without a floor: 3 when anything in scope went unread, flag or not.
    Because 1 can hide a 3, both facts are always carried."""
    sc = doc["scanned"]
    reasons = [r for _n, r in not_graded]
    incomplete = (any(sc[k] for k in ("files_incomplete", "files_skipped", "links_left_out", "files_unreadable", "folders_not_entered"))
                  or any(r["state"] == "not_finished" for r in doc["checks"])
                  or any(r not in _LEFT_BY_FLAG and r not in _COSTS_NOTHING for r in reasons))
    by_flag = any(r in _LEFT_BY_FLAG for r in reasons)
    unread_by_flag = any(r in ("excluded_file", "names_cut") for r in reasons)     # a folder with no agent file in it left nothing unread
    below = None if floor is None else LETTER_ORDER.index(doc["letter"]) > LETTER_ORDER.index(floor)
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


def letter_and_cap(scored, critical, failed_check, not_graded_costs, flagged, check_not_finished):
    """The score, the letter the score bands to, the letter after the caps and the cap that set it, from the facts the grade has at this step:
    the scored sections' scores, whether a critical finding stands, whether a check failed, whether any not-graded name costs the letter,
    how many things were left out or not finished, and whether a check did not finish. The receiver calls this with the same facts read from a
    report, so the grade and the receiver cannot drift."""
    total = (2 * sum(scored) + len(scored)) // (2 * len(scored))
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
    return total, banded, letter, capped_by


def not_written_words(names):
    """The last line of a grade that was made and whose report or badge was not written: what the run ends with. `names` is a list of
    "report" and "badge"."""
    one = len(names) == 1
    return "the grade was made and the %s %s not written." % (" and the ".join(names), "was" if one else "were")


def _exit_words(facts):
    """The first line's second half: the exit code and both facts, in plain words."""
    part = []
    if facts["floor"] is not None:
        part.append("the letter is below the floor %s" % facts["floor"] if facts["below_floor"] else "the letter is at or above the floor %s" % facts["floor"])
    if facts["incomplete"]:
        part.append("something in scope was not read" + ("; some was left out by a flag" if facts["left_out_by_flag"] else ""))
    elif facts["left_out_by_flag"]:
        part.append("nothing went unread except what a flag left out")
    else:
        part.append("nothing in scope went unread")
    return "   Exit %d: %s." % (facts["code"], "; ".join(part))


def _date_words(doc):
    """What the date on a letter is: the one sentence for the four cases (live or saved scan, clock or typed date), the same in the text, the badge
    title and its label. A saved scan or a typed date is never called a scan made on that day."""
    from . import report_date
    return report_date.statement_for(doc)


_CUT_REASONS = ("names_cut", "names_cut_listed")
# The reasons whose name is a folder (or a submodule folder), not a file: the first line counts these as folders.
_FOLDER_REASONS = ("excluded", "folder_link", "folder_unreadable", "submodule_empty", "submodule_empty_unsure", "link_left_out_name")


def _cut_count(name, reason):
    """How many names one cut pair stands for (1 for any other pair)."""
    if reason in _CUT_REASONS:
        found = _CUT_NAME.search(name)
        if found:
            return max(1, int(found.group(1)))
    return 1


def not_graded_order(entries):
    """The one order the not-graded rows are written in, and the one a reader holds them to: the cut summaries first (a summary is never
    pushed out of the list by the names before it), then the rest, each group in sorted order, no pair twice."""
    unique = sorted(set(map(tuple, entries)))
    return [e for e in unique if e[1] in _CUT_REASONS] + [e for e in unique if e[1] not in _CUT_REASONS]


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


def _config_split(checks):
    """(config failures by section, checks that failed in a file that is not a config file), from the raw checks input.

    The first is {section: number of checks that failed in a config file of that section}; the second is a count of checks.
    Read before the names are made display-safe, because the section is read from the real path."""
    config = {name: set() for name in ("agent_configs", "mcp_servers")}
    instruction = set()
    if isinstance(checks, dict):
        for key, got in checks.items():
            if not isinstance(got, dict):
                continue
            for file, lines in got.items():
                if not lines:
                    continue
                if is_config_file(file):
                    config[section_of(file)].add(key)
                else:
                    instruction.add(key)
    return {name: len(keys) for name, keys in config.items()}, len(instruction)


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


def _check_rows(checks, notes=None, checks_read=None, not_finished=None, cut_files=frozenset(), cut_lists=frozenset()):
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
        files = [{"file": f, "lines": got[f][:MAX_LINES_SHOWN]} for f in sorted(got)[:MAX_FILES_SHOWN]]
        mine = {f: n for f, n in (notes.get(key) or {}).items() if f not in got or set(n) - set(got[f])}
        note_files = [{"file": f, "lines": mine[f][:MAX_LINES_SHOWN]} for f in sorted(mine)[:MAX_FILES_SHOWN]]
        if got:
            state = "fail"                # what it found stays, whatever else did not finish
        elif undone or whole:
            state = "not_finished"
        else:
            state = "pass" if checks_read is None or key in checks_read else "no_file"
        rows.append({"key": key, "name": name, "state": state, "files": files, "files_not_shown": max(0, len(got) - MAX_FILES_SHOWN),
                     "lines_not_shown": sum(len(v) for v in got.values()) - sum(len(f["lines"]) for f in files),
                     "notes": note_files, "notes_not_shown": max(0, len(mine) - MAX_FILES_SHOWN),
                     "note_lines": sum(len(v) for v in mine.values()),
                     "note_lines_not_shown": sum(len(v) for v in mine.values()) - sum(len(f["lines"]) for f in note_files),
                     "not_finished": {"count": len(undone) + (1 if whole and not undone else 0), "files": undone[:MAX_FILES_SHOWN],
                                      "files_not_shown": max(0, len(undone) - MAX_FILES_SHOWN)}})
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


def grade(scan, machine, *, date, tool_version, staged=None, files_skipped=0, links_left_out=0,
          files_unreadable=0, excluded=0, checks=None, notes=None, not_graded=None, files_read=None, checks_read=None, orders=None, provenance=None,
          not_finished=None, inspected=None, finished_other=0, cut_lists=frozenset()):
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
    """
    if not valid_date(date):
        raise GradeInputError("the date must be a real day written YYYY-MM-DD")
    if not isinstance(tool_version, str) or not tool_version:
        raise GradeInputError("the tool version is required")
    for value in (files_skipped, links_left_out, files_unreadable, excluded):
        if not _is_int(value) or value < 0:
            raise GradeInputError("the collector counts must be counts")
    findings, unfinished, scan_skipped, folders_not_entered_n, files_scanned, ignored, lowered_files = _clean_scan(scan)
    machine = _clean_machine(machine)
    staged = _clean_staged(staged, True)
    files_skipped = files_skipped + scan_skipped
    # A file we staged that the scan did not count was left out, whatever the scan's own flags say.
    if staged is not None:
        # Instruction files are read by the checks, not scanned; the scan was given the other two sections.
        expected = staged["agent_configs"] + staged["mcp_servers"]
        # A file the scan itself skipped is already counted once, as skipped; it is not also "not finished".
        unfinished = max(unfinished, expected - files_scanned - scan_skipped)
    scan_unfinished = unfinished
    config_failed, failed_instruction = _config_split(checks)
    checks = _clean_checks(checks)
    not_finished = _clean_not_finished(not_finished)
    if inspected is not None and (not _is_int(inspected) or inspected < 0):
        raise GradeInputError("the inspected count must be a count")
    if not _is_int(finished_other) or finished_other < 0:
        raise GradeInputError("the finished count must be a count")
    notes = _clean_notes(notes)
    not_graded = _clean_not_graded(not_graded)
    cut_lists = frozenset((note, key, display_name(file)) for note, key, file in cut_lists)      # the rows carry the names the page prints; the collector kept the names on disk
    files_read_full = _clean_files_read(files_read)
    provenance = _clean_provenance(provenance)
    not_graded_files, not_graded_left = not_graded_by_kind(not_graded)
    # Each of these is something that was not looked at. They cap the letter alike and each has its own sentence.
    flagged = unfinished + files_skipped + links_left_out + files_unreadable + folders_not_entered_n + len(not_graded_left)

    penalties = {name: 0 for name in FILE_SECTIONS}
    counts = {name: 0 for name in FILE_SECTIONS}
    for f in findings:
        section = f["section"]
        if section == "instructions_skills":            # the five checks grade these files, not the scan's rules
            continue
        penalties[section] += PENALTY[f["severity"]]
        counts[section] += 1
    findings = [f for f in findings if f["section"] != "instructions_skills"]
    order_findings = _clean_orders(orders)
    findings = findings + order_findings                  # priced in the instruction section below, named with file and line
    check_rows, failed_checks, checks_ran = _check_rows(checks, notes, checks_read, not_finished,
                                                        {n for n, r in not_graded if r in ("read_in_part", "too_large")}, cut_lists)
    unfinished_checks = sum(1 for r in check_rows if r["state"] == "not_finished")
    # A check that failed in a config file is priced in that file's section, not in the instruction section.
    for name, n in config_failed.items():
        penalties[name] += CHECK_PENALTY * n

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
                state, score = "scored", max(0, 100 - CHECK_PENALTY * failed_instruction - sum(PENALTY[f["severity"]] for f in order_findings))
        else:
            if staged is not None:
                state = "scored" if staged[key] > 0 else "not_present"
            else:
                state = "scored" if n > 0 else "not_checked"
            if state == "scored":
                score = max(0, 100 - penalties[key])
        sections.append({"key": key, "name": name, "score": score, "max": 100, "state": state, "findings": n})

    states_of = {s["key"]: s["state"] for s in sections}
    scored = [s["score"] for s in sections if s["state"] == "scored"]
    # An order is priced only when the instruction section has a score to take it from; otherwise it is found and not priced.
    orders_priced = states_of.get("instructions_skills") == "scored"
    if order_findings and not orders_priced:
        findings = [f for f in findings if not f.get("order")]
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
    total, banded, letter, capped_by = letter_and_cap(scored, any(f["severity"] == "critical" for f in findings), bool(failed_checks),
                                                       bool(not_graded_files or not_graded_left), flagged, bool(unfinished_checks))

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
    if ignored:
        limits.append(LIMIT_OTHER_PATHS)
    if staged is None:
        limits.append(LIMIT_NO_PER_FILE)
        limits.append(_words(LIMIT_CHECKS_NEED_FILES))
    elif staged["instructions_skills"] and not checks_ran:
        limits.append(_words(LIMIT_CHECKS_NOT_RUN))

    ranked = sorted(findings, key=lambda f: (SEVERITY_RANK[f["severity"]], f["file"], f["id"]))
    top = [{k: f[k] for k in ("id", "name", "severity", "category", "section", "file")} for f in ranked[:3]]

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
        "config_files_read": staged["agent_configs"] + staged["mcp_servers"],
        "config_files_finished": min(scan_finished, staged["agent_configs"] + staged["mcp_servers"]),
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
        "lowered": [list(e) for e in lowered_files],
        "left_out": [unfinished, files_skipped, links_left_out, files_unreadable, folders_not_entered_n],
        "not_graded": [list(e) for e in not_graded],
        "excluded": excluded,
        "files_scanned": files_scanned,
        "staged": staged,
        "machine": machine,
        "checks": check_rows,
        "coverage": coverage,
    }
    if provenance is not None:
        digest_inputs["provenance"] = provenance
    digest = hashlib.sha256(_canonical(digest_inputs).encode("utf-8")).hexdigest()
    doc = GradeDoc({
        "grade_format": GRADE_FORMAT,
        "letter": letter,
        "score": total,
        "banded_letter": banded,
        "capped_by": capped_by,
        "cap_sentence": CAP_SENTENCES.get(capped_by),
        "sections": sections,
        "coverage": coverage,
        "read_counts": read_counts,
        "machine": machine_doc,
        "top_findings": top,
        "not_graded": {"count": len({n for n, _r in not_graded}) + _names_not_listed(not_graded),
                       **({"count_at_least": True} if _names_at_least(not_graded) else {}),
                       "folders": len({n for n, r in not_graded if r in _FOLDER_REASONS}),
                       "files": [{"file": n, "reason": r, "why": NOT_GRADED_REASONS[r][1]} for n, r in _shown_not_graded(not_graded)[0]],
                       "files_not_shown": _shown_not_graded(not_graded)[1],
                       "digest": hashlib.sha256(_canonical([[n, r] for n, r in not_graded]).encode("utf-8")).hexdigest()},
        "orders": {"count": len(order_findings),
                   "files": [{"file": f["file"], "line": f["line"], "id": f["id"], "name": f["name"], "severity": f["severity"]}
                             for f in order_findings[:MAX_FILES_SHOWN]],
                   "files_not_shown": max(0, len(order_findings) - MAX_FILES_SHOWN),
                   "priced": bool(order_findings) and orders_priced},
        "lowered": {"count": len(lowered_files), "files": sorted({p for p, _o in lowered_files})[:MAX_FILES_SHOWN],
                    "files_not_shown": max(0, len({p for p, _o in lowered_files}) - MAX_FILES_SHOWN),
                    "in_instruction_files": sum(1 for _p, o in lowered_files if o)},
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
                 "); each failed check takes off %d. A line shown as a note under a check passes and does not change the score or the letter." % CHECK_PENALTY)
    lines.append("A check that fails in a settings file, a tool-server list or a Codex config takes off %d from the section that file is in, once for each check." % CHECK_PENALTY)
    lines.append("Each of the other two file sections starts at 100. A distinct finding takes off: " +
                 ", ".join("%s %d" % (sev, PENALTY[sev]) for sev in ("critical", "high", "medium", "low")) +
                 ". A lowered (review) finding takes nothing off.")
    lines.append("Overall: the mean of the scored file sections, rounded half up. Letters: " +
                 ", ".join("%s from %d" % (letter, floor) for floor, letter in LETTER_BANDS) + ", F below %d." % LETTER_BANDS[-1][0])
    lines.append("Caps: a critical finding, a failed check, or anything that could not or was not read (a file, folder or link left out, a path "
                 "named with --exclude, a check or the scan that did not finish, a file read only in part) allows at most %s; and the letter is "
                 "never better than the weakest section." % CAP_CRITICAL)
    lines.append("This machine: the runtime guard and the signed log print as their own block, one plain state each with the one free command "
                 "that changes it. They are not part of the letter or the score.")
    lines.append("")
    lines.append("Known limits")
    lines.extend("- " + t for t in _known_limits())
    return "\n".join(lines) + "\n"


BADGE_COLORS = {"A": "#238636", "B": "#4c8c2b", "C": "#9a6700", "D": "#bc4c00", "F": "#cf222e"}
BADGE_LABEL = "sunglasses grade"
BADGE_LINK = "https://sunglasses.dev/report-card"
_BADGE_LABEL_WIDTH = 116
_BADGE_VALUE_WIDTH = 28


def render_badge(doc):
    """A small SVG badge for the grade, built from the letter and the date only.

    No network, no script, no font file, no image: one self-contained file, and
    the same grade and date give the same bytes. The tooltip carries the date,
    because a badge is a statement about one scan on one day.
    """
    letter, date = doc["letter"], doc["date"]
    if letter not in BADGE_COLORS or not valid_date(date):
        raise GradeInputError("the badge needs a graded document")
    width = _BADGE_LABEL_WIDTH + _BADGE_VALUE_WIDTH
    title = "Sunglasses grade %s. %s" % (letter, _date_words(doc))
    return (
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
    ) % (width, title, title, width, _BADGE_LABEL_WIDTH, _BADGE_LABEL_WIDTH, _BADGE_VALUE_WIDTH, BADGE_COLORS[letter],
         _BADGE_LABEL_WIDTH // 2, BADGE_LABEL, _BADGE_LABEL_WIDTH + _BADGE_VALUE_WIDTH // 2, letter)


def badge_markdown(doc, reference):
    """The one README line that shows the badge and links to the report card page."""
    import os
    from urllib.parse import quote
    if os.sep == "\\":                    # only where a backslash is the separator does it become a slash; elsewhere it is a letter of the name
        reference = reference.replace("\\", "/")
    return "[![Sunglasses grade %s](%s)](%s)" % (doc["letter"], quote(reference, safe="/._-~"), BADGE_LINK)


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def render_json(doc):
    """The one JSON document: sorted keys, fixed separators, one trailing newline."""
    return json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def _where(files):
    return "; ".join("%s line %s" % (f["file"], ", ".join(str(n) for n in f["lines"])) for f in files)


def render_text(doc):
    ng = doc["not_graded"]["count"]
    low = doc["lowered"]["in_instruction_files"]
    lines = [f"Sunglasses grade  {doc['letter']}  ({doc['score']} of 100)   {doc['date']} UTC   sunglasses {doc['tool_version']}" +
             (f"   {'at least ' if doc['not_graded'].get('count_at_least') else ''}{ng - doc['not_graded']['folders']} file(s) not graded" if ng - doc["not_graded"]["folders"] else "") +
             (f"   {doc['not_graded']['folders']} folder(s) left out" if doc["not_graded"]["folders"] else "") +
             (f"   {low} lowered finding(s) in instruction files, listed below" if low else "") +
             (_exit_words(doc["exit"]) if doc.get("exit") else "")]
    if doc["capped_by"]:
        lines.append(f"  {doc['cap_sentence']} The score alone would be {doc['banded_letter']}.")
    orders = doc["orders"]
    if orders["count"]:
        named = "; ".join(f"{o['file']} line {o['line']}" for o in orders["files"][:3])
        more = orders["count"] - min(3, len(orders["files"]))
        one = orders["count"] == 1
        if orders.get("priced"):
            lead = f"{'was' if one else 'were'} found in instruction files and priced: "
        else:
            lead = "found in instruction files: found, not priced, because the instruction section has no score: "
        lines.append(f"  {orders['count']} order{'' if one else 's'} to drop earlier instructions, joined with handing over a secret or acting without asking, "
                     f"{lead}{named}" + (f" and {more} more" if more > 0 else "") + ".")
    lines.append("")
    for s in doc["sections"]:
        value = f"{s['score']:>3} of {s['max']}" if s["score"] is not None else s["state"].replace("_", " ")
        # The instruction section is priced by checks, which are not findings: its count says so.
        word = "failed check(s)" if s["key"] == "instructions_skills" else "finding(s)"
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
                     + f"the scan finished {rc['config_files_finished']} config file(s)."
                     + (" A config file or script read only in part is named under Not graded." if other_cut else "")
                     + ("" if rc["instruction_files_finished"] == rc["instruction_files_read"] and rc["config_files_finished"] == rc["config_files_read"]
                        else f" Staged: {rc['instruction_files_read']} instruction file(s), {rc['config_files_read']} config file(s)."))
    lines.append("")
    if any(r["state"] != "not_run" for r in doc["checks"]) or doc["checks"] and not doc["top_findings"]:
        lines.append("Instruction-file checks")
        for r in doc["checks"]:
            word = {"pass": "pass", "fail": "FAIL", "not_run": "not run", "no_file": "no file", "not_finished": "not finished"}[r["state"]]
            where = "  " + _where(r["files"]) if r["files"] else ""
            if r.get("files_not_shown"):
                where += f" and {r['files_not_shown']} more file(s)"
            if r.get("lines_not_shown"):
                where += f" ({'at least ' if r.get('lines_at_least') else ''}{r['lines_not_shown']} more line(s) not shown)"      # a cut list always says how much it leaves out
            elif r.get("lines_at_least"):
                where += " (at least these lines)"          # a floor with nothing left to count still says it is a floor
            lines.append(f"  {word:<8} {r['name']}{where}")
            undone = r.get("not_finished") or {}
            if undone.get("count"):
                more = undone["count"] - len(undone["files"])
                lines.append(f"           did not finish on {undone['count']} file(s): " + ", ".join(undone["files"]) + (f" and {more} more" if more > 0 else ""))
            if r.get("notes"):
                what = NOTE_LABELS.get(r["key"], "a line worth a look")
                floor = "at least " if r.get("note_lines_at_least") else ""
                more = (f" and {r['notes_not_shown']} more file(s)" if r.get("notes_not_shown") else "") + \
                       (f" ({floor}{r['note_lines_not_shown']} more line(s) not shown)" if r.get("note_lines_not_shown") else "")
                lines.append(f"           note: {what}, {floor}{r['note_lines']} line(s) (the letter does not move): {_where(r['notes'])}{more}")
        lines.append("")
    if ng:
        lines.append(f"Not graded: {'at least ' if doc['not_graded'].get('count_at_least') else ''}{ng} (agent files and folders that were found and left out" + ("; see the cap above)" if doc["capped_by"] else ")"))
        for e in doc["not_graded"]["files"]:
            lines.append(f"  {e['file']}  ({e['why']})")
        if doc["not_graded"]["files_not_shown"]:
            lines.append(f"  and {doc['not_graded']['files_not_shown']} more")
        lines.append("")
    if doc["lowered"]["count"]:
        lines.append(f"Lowered findings: {doc['lowered']['count']} (a protective line the scan still reports, or a hiding style already priced in the same section; the letter does not move)")
        more = doc["lowered"]["files_not_shown"]
        lines.append("  " + ", ".join(doc["lowered"]["files"]) + (f" and {more} more file(s)" if more else ""))
        lines.append("")
    if doc["top_findings"]:
        lines.append("Top findings")
        for f in doc["top_findings"]:
            lines.append(f"  {f['severity']:<8} {f['name']}  [{f['id']}]  {f['file']}")
        left_out = doc["scanned"].get("findings_total", 0) - len(doc["top_findings"])
        if left_out > 0:
            lines.append(f"  and {left_out} more finding(s) not listed here (the worst {len(doc['top_findings'])} are shown)")        # a cut list says its count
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
    lines.append(f"{sc['files_with_findings']} file(s) with scan findings; "
                 f"{sc['files_incomplete']} not finished; {sc['files_skipped']} skipped; {sc['links_left_out']} link(s) left out; "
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
        if doc["date_given_by_hand"]:
            lines.append("  Date     given by hand, not read from the clock.")
        lines.append("")
    lines.append("What this letter does not cover")
    lines.extend(f"  - {t}" for t in doc["known_limits"])
    lines.append("")
    lines.append(f"{_date_words(doc)}  Input digest {doc['input_digest']}")
    return "\n".join(lines) + "\n"
