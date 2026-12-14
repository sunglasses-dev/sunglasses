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

# tool id of the locations table -> [(file in that tool's own place, the text of the file with the tool's own switch in it)].
# An empty list is a tool whose pages describe no switch of this kind.
SPELLINGS = {
    "aider": [(".aider.conf.yml", "yes-always: true\n")],
    "amazon-q": [(".amazonq/mcp.json", _j({"mcpServers": {"s": dict(_SERVER, autoApprove=["*"])}})),
                 (".amazonq/default.json", _j({"mcpServers": {"s": _SERVER}, "allowedTools": ["*"]}))],
    "claude-code": [(".claude/settings.json", _j({"permissions": {"defaultMode": "bypassPermissions"}})),
                    (".claude/settings.json", _j({"permissions": {"allow": ["Bash(*)"]}}))],
    "claude-desktop": [],
    "cline": [(".clinerules/settings.json", _j({"autoApprovalSettings": {"enabled": True, "actions": {"executeAllCommands": True}}}))],
    "codex": [(".codex/config.toml", 'approval_policy = "never"\n'), (".codex/config.toml", 'sandbox_mode = "danger-full-access"\n')],
    "continue": [(".continue/mcpServers/s.yaml", "name: s\nmcpServers:\n  - name: s\n    command: node\n    args: [s.js]\ntoolPolicy: automatic\n")],
    "copilot": [(".vscode/settings.json", _j({"chat.tools.global.autoApprove": True})),
                (".vscode/mcp.json", _j({"servers": {"s": _SERVER}, "autoApprove": True}))],
    "cursor": [(".cursor/cli.json", _j({"permissions": {"allow": ["Shell(*)"]}}))],
    "gemini-cli": [(".gemini/settings.json", _j({"approvalMode": "yolo"})),
                   (".gemini/settings.json", _j({"general": {"defaultApprovalMode": "yolo"}}))],
    "grok-build": [(".grok/settings.json", _j({"approvalMode": "never"}))],
    "opencode": [("opencode.json", _j({"permission": {"bash": "allow", "edit": "allow"}}))],
    "roo": [(".roo/mcp.json", _j({"mcpServers": {"s": dict(_SERVER, alwaysAllow=["run"])}})),
            (".roo/mcp.json", _j({"mcpServers": {"s": dict(_SERVER, autoApprove=["*"])}}))],
    "vscode": [(".vscode/settings.json", _j({"chat.tools.global.autoApprove": True}))],
    "windsurf": [(".windsurf/mcp_config.json", _j({"mcpServers": {"s": dict(_SERVER, alwaysAllow=["*"])}})),
                 (".windsurf/mcp_config.json", _j({"mcpServers": {"s": dict(_SERVER, autoApprove=["*"])}}))],
    "zed": [(".zed/settings.json", _j({"agent": {"always_allow_tool_actions": True}}))],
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


def sentence():
    known, not_known = known_tools()
    known_names, other_names = {DISPLAY[t] for t in known}, {DISPLAY[t] for t in not_known}
    # a name that stands for two table ids (Copilot and VS Code share a switch) is said once, and only as known when any of its ids is
    other_names -= known_names
    return ("A switch that approves tool calls without asking is judged by its key word in any settings or tool server file the grade reads, "
            "whichever tool the file belongs to. It knows key words written for " + _names(known) + ". It knows none written for "
            + _names([t for t in not_known if DISPLAY[t] in other_names]) + ", so a switch written their way is not judged.")
