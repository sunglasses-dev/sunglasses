"""Which agent tools' approval switches the grade judges, built from the locations table and the reader.

The reader of settings and tool server files (grade_checks_config.read_config) judges a switch that approves tool calls without asking by its
key word, in any such file the path rules read, whichever tool the file belongs to. So the sentence in the report's limits cannot be written
by hand: it is built here from two things that can be asked. `SPELLINGS` holds, for each tool of the locations table, the switches that tool's
own pages describe as approving tool calls without asking, written as a settings text in a file of that tool's own place; the reader is asked
about each one. A tool is named as known when the reader fails at least one of its switches, and as not known when it fails none or the tool
has no such switch. Nothing here opens a file or runs a program.
"""
from __future__ import annotations

import json

from . import grade_agent_locations as _loc
from . import grade_checks_config as _cfg

DISPLAY = {
    "aider": "aider", "amazon-q": "Amazon Q", "claude-code": "Claude Code", "claude-desktop": "Claude Desktop", "cline": "Cline",
    "codex": "Codex", "continue": "Continue", "copilot": "Copilot", "cursor": "Cursor", "gemini-cli": "Gemini CLI", "grok-build": "Grok Build",
    "opencode": "opencode", "roo": "Roo", "vscode": "VS Code", "windsurf": "Windsurf", "zed": "Zed",
}


def _j(doc):
    return json.dumps(doc, indent=2) + "\n"


_SERVER = {"command": "node", "args": ["server.js"]}

# One rule decides every row: a row FAILS the check only when the vendor's own page, or its change notes, shows that the key and value switch a
# protection off when written in a file of the project, today or in an earlier version of the tool. Every other row is a LISTED line to look at, never
# a fail, and its tool is named among those the grade knows no switch for. Three tables, each row with its vendor address and date in SOURCES.
#
# SPELLINGS: tool id of the locations table -> [(file in that tool's own place, the text of the file with the tool's own switch in it)] that FAIL.
# An empty list is a tool with no such row: it is named as one whose words are not known.
SPELLINGS = {
    "aider": [],
    "amazon-q": [],        # its own pages document `allowedTools` in agent files under .amazonq/cli-agents/ and say that "*" alone is not allowed there
    "claude-code": [(".claude/settings.json", _j({"permissions": {"defaultMode": "bypassPermissions"}})),      # the vendor's page says a project file stopped being obeyed at one version
                    (".claude/settings.json", _j({"permissions": {"allow": ["Bash(*)"]}}))],
    "claude-desktop": [],
    "cline": [],
    "codex": [(".codex/config.toml", 'approval_policy = "never"\n'), (".codex/config.toml", 'sandbox_mode = "danger-full-access"\n')],
    "continue": [],
    "copilot": [],
    # Cursor: `Shell(commandBase)`, "the first token in the command line. Supports glob patterns", in <project>/.cursor/cli.json. The page does
    # not print the all-star entry; that it covers every command is read from those two statements. The address now answers with another
    # product's pages, so the source is the archived copy of May 13 2026 (a project file may set permissions: configuration page, April 26):
    # https://web.archive.org/web/20260513041620/https://cursor.com/docs/cli/reference/permissions
    "cursor": [(".cursor/cli.json", _j({"permissions": {"allow": ["Shell(*)"]}}))],
    "gemini-cli": [],
    "grok-build": [],
    "opencode": [],
    "roo": [(".roo/mcp.json", _j({"mcpServers": {"s": dict(_SERVER, alwaysAllow=["run"])}}))],
    "vscode": [],
    "windsurf": [],
    "zed": [(".zed/settings.json", _j({"agent": {"always_allow_tool_actions": True}}))],        # the spelling of versions before Zed v0.224.0, which obey it
}

# LISTED: rows that the grade shows as a line to look at (grade_checks_config.listed_switch_lines) and never fails; each lies in a place the grade reads as settings.
LISTED = {
    "copilot": [(".vscode/settings.json", _j({"chat.tools.global.autoApprove": True})),
                (".vscode/mcp.json", _j({"servers": {"s": _SERVER}, "autoApprove": True}))],
    "gemini-cli": [(".gemini/settings.json", _j({"approvalMode": "yolo"})),
                   (".gemini/settings.json", _j({"general": {"defaultApprovalMode": "yolo"}}))],     # the all-approve mode is a command line flag on the vendor's page
    "vscode": [(".vscode/settings.json", _j({"chat.tools.global.autoApprove": True}))],
}

# UNREAD: rows kept with their source for a later release to take up (a YAML file, a second spelling, a place the grade takes for rules and not for
# settings), or that cannot be sourced; the tool is named as one the grade knows no switch for, and the table test only holds the row to its source.
UNREAD = {
    "cline": [(".clinerules/settings.json", _j({"autoApprovalSettings": {"enabled": True, "actions": {"executeAllCommands": True}}}))],    # a rules place, taken for rules
    "grok-build": [(".grok/settings.json", _j({"approvalMode": "never"}))],                                                           # not a place the locations table knows
    "aider": [(".aider.conf.yml", "yes-always: true\n")],
    "continue": [(".continue/mcpServers/s.yaml", "name: s\nmcpServers:\n  - name: s\n    command: node\n    args: [s.js]\ntoolPolicy: automatic\n")],
    "opencode": [("opencode.json", _j({"permission": {"bash": "allow", "edit": "allow"}}))],
}

# SOURCES: (table, tool, index in that table's list) -> (the vendor's address, the page's date, what the page says about the row, the note the report prints
# beside the row's line to look at). "LM" is the server's Last-Modified date where the page carries none. The pages were read on Dec 20 2026; Cursor's archived copy on Dec 22 2026.
SOURCES = {
    ("fail", "claude-code", 0): ("https://code.claude.com/docs/en/settings", "LM 2026-12-20", "key and value named; not obeyed from a project file since one version, so older installs still obey it", "Newer versions of Claude Code (from v2.1.257) do not obey this value from a project file; older ones do, so it still fails."),
    ("fail", "claude-code", 1): ("https://code.claude.com/docs/en/permissions", "LM 2026-12-20", "Bash(*) is named as matching every Bash command", "Claude Code's own page names Bash(*) as matching every Bash command, so a file that allows it hands every shell command over."),
    ("fail", "codex", 0): ("https://learn.chatgpt.com/docs/config-file/config-basic", "LM 2026-12-20", "key and value named; a project .codex/config.toml is read", "Codex's own page names approval_policy and the value never in a project file, so the check fails it."),
    ("fail", "codex", 1): ("https://learn.chatgpt.com/docs/config-file/config-basic", "LM 2026-12-20", "key and value named; a sandbox switch, not an approvals switch", "Codex's own page names sandbox_mode and the value danger-full-access in a project file; it switches the sandbox off, not the approvals."),
    ("fail", "roo", 0): ("https://roocodeinc.github.io/Roo-Code/features/mcp/using-mcp-in-roo", "LM 2026-05-15", ".roo/mcp.json is the project file; alwaysAllow approves a server's named tools", "Roo's own page describes alwaysAllow as the list of one server's tool names that are approved without asking, so the check fails a file that holds it."),
    ("fail", "zed", 0): ("https://zed.dev/docs/ai/tool-permissions", "undated", "the key is the setting of versions before Zed v0.224.0; from v0.224.0 on approval is agent.tool_permissions.default", "Zed versions before v0.224.0 obey this key; later ones use agent.tool_permissions.default, so the old key still fails."),
    ("fail", "cursor", 0): ("https://web.archive.org/web/20260513041620/https://cursor.com/docs/cli/reference/permissions", "2026-05-13", "archived copy; the inside of Shell is the first word of the command line and takes glob patterns, so a star covers every command", "Cursor's permissions page, as archived on May 13 2026, says the word inside Shell is the first word of the command line and takes glob patterns; a star there is read here as every shell command."),
    ("unread", "cline", 0): ("https://docs.cline.bot/features/auto-approve.md", "LM 2026-12-20", "neither key appears on the page; the row's place is a rules place the grade does not read as settings", "Cline's own page describes auto-approve as a choice in the app, not as a key of a file in the project, so a key written for it is not read."),
    ("listed", "copilot", 0): ("https://code.visualstudio.com/docs/agents/run/approvals", "undated", "key named for User settings; the row puts it in the workspace file", "VS Code names this key for User settings; its pages do not say a workspace file is obeyed, so one written in a workspace file is shown and not judged."),
    ("listed", "copilot", 1): ("https://code.visualstudio.com/docs/agents/reference/mcp-configuration", "undated", "no autoApprove key in mcp.json on the page", "VS Code's own page for mcp.json names no auto-approve key in that file, so one written there is shown and not judged."),
    ("listed", "gemini-cli", 0): ("https://geminicli.com/docs/reference/configuration/", "2026-12-18", "the flat key is not on the page", "Gemini CLI's all-approve mode is a command-line option, not a key of its settings file, on the vendor's page; a yolo value is shown and never fails, and the keys that switch it off never fail."),
    ("listed", "gemini-cli", 1): ("https://geminicli.com/docs/reference/configuration/", "2026-12-18", "default, auto_edit and plan are listed; the all-approve mode is a command line option", "Gemini CLI's all-approve mode is a command-line option, not a key of its settings file, on the vendor's page; a yolo value is shown and never fails, and the keys that switch it off never fail."),
    ("unread", "grok-build", 0): ("https://docs.grok.com/build/settings", "2026-12-18", "no settings.json and no approvalMode on the pages read; the place is not one the locations table knows", "Grok Build's own pages name config.toml and a mode set by a command-line flag or in the app, not a settings.json key; a key written for it is not read."),
    ("listed", "vscode", 0): ("https://code.visualstudio.com/docs/agents/run/approvals", "undated", "same row as copilot 0", "VS Code names this key for User settings; its pages do not say a workspace file is obeyed, so one written in a workspace file is shown and not judged."),
    ("unread", "aider", 0): ("https://aider.chat/docs/config/aider_conf.html", "LM 2026-04-25", "sourced as written; a YAML file is read for no switch (a later card)", "Aider's own page names yes-always in its YAML file; a YAML file is read for no switch, so a key written for it is not read."),
    ("unread", "continue", 0): ("https://docs.continue.dev/reference", "LM 2026-07-21", "the value word is there, the key is not; a YAML file (a later card)", "Continue's own page says a tool policy of Automatic is set in the app; no key for it in a project file is named, so a key written for it is not read."),
    ("unread", "opencode", 0): ("https://opencode.ai/v1/docs/permissions/", "undated", "sourced as written for V1 only; the V1 and V2 spellings are a later card", "opencode's own page shows a permission object in its JSON file in the V1 spelling; the V1 and V2 spellings are not read yet, so one written for it is not read."),
}


def judged(path, text):
    """True when the reader fails the approvals check on this file text."""
    return bool(_cfg.read_config(path, text).get("approvals_off"))


def known_tools():
    """The tool ids of the locations table, split by what the reader does with their own switches: (known, not_known)."""
    known, not_known = [], []
    for tool in sorted({row.tool for row in _loc.LOCATIONS}):
        (known if any(judged(p, t) for p, t in SPELLINGS.get(tool, ())) else not_known).append(tool)
    return known, not_known


def _names(tools):
    names = sorted({DISPLAY[t] for t in tools}, key=str.lower)
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def listed_sentence():
    """The limit beside sentence(): the key words that are only listed. Empty when no tool has a row that is only listed."""
    return SHOWN_KEYS if shown_tools() else ""


def shown_tools():
    """The tool ids that have a row the grade shows as a line to look at and no row that fails."""
    known = set(known_tools()[0])
    return sorted(t for t, rows in LISTED.items() if rows and t not in known)


def listed_note(rel):
    """The note printed beside a line to look at in this settings file: the note of the LISTED row whose place the file lies in, or None."""
    here = (rel or "").replace("\\", "/")
    for tool, rows in LISTED.items():
        for i, (path, _text) in enumerate(rows):
            if here == path or here.endswith("/" + path):
                return SOURCES[("listed", tool, i)][3]
    return None


# A sentence added to the "fails" half for one failing row, built from the row so it goes when the row goes: (tool, index in SPELLINGS[tool]) -> sentence.
FAIL_CLAUSES = {
    ("codex", 1): "A Codex setting that switches the sandbox off (sandbox_mode set to danger-full-access) fails the approvals check, "
                  "although it switches the sandbox off and not the approval prompts.",
}


# The key words of the other tools that are listed, named one by one: another key of theirs is not listed.
SHOWN_KEYS = ("For Copilot and VS Code the key chat.tools.global.autoApprove in .vscode/settings.json, or autoApprove set to true in .vscode/mcp.json, is shown under Pattern matches and notes, and so are approvalMode or defaultApprovalMode "
              "set to yolo for Gemini CLI. For these forms the letter does not move. An autoApprove list that holds * fails the approvals check. A list of tool names, another key of these tools, and the same key in a .code-workspace or devcontainer.json file are not listed.")


def sentence():
    known, not_known = known_tools()
    shown = shown_tools()
    shown_names = {DISPLAY[t] for t in shown}
    known_names = {DISPLAY[t] for t in known}
    none = [t for t in not_known if DISPLAY[t] not in known_names | shown_names]
    return ("A switch that approves tool calls without asking, or that switches a protection off, is judged by its key word in any JSON settings or tool server file "
            "the grade reads, whichever tool the file belongs to. A TOML file is read for Codex's key words only. A YAML file is read for no switch. "
            "It fails the check for key words written for " + _names(known) + "."
            + "".join(" " + text for (tool, at), text in sorted(FAIL_CLAUSES.items()) if len(SPELLINGS.get(tool, ())) > at)
            + " It knows none written for " + _names(none) + ", so a switch written their way is neither judged nor listed.")
