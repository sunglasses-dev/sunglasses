"""The table of what starts a run, as the docs print it: one line for each place and field the grade reads, how it runs, the words of its gate and the
vendor's own page that shows it. The docs table is made from this list by `docs_table()` (a test holds the page to it), and a test holds this list to the
code: every kind of `grade_starters.TABLE` and every place of its gates has a line here.

A place or a field that is not on this list is not listed by the grade; the printed limit names the ones a reader may expect to find. A line enters
only where the vendor's own page shows the field starts a command, or is loaded into every request, with no step beyond opening the folder, starting the
agent, one trusting question about the folder, or a second approval of each item.
"""
from __future__ import annotations

BY_ITSELF, AFTER_APPROVAL, TOLD = "by itself", "after a second approval", "told to the agent"
TRUSTED = "once the folder is trusted"
EACH_SERVER = "each server is approved by the person, after the folder is trusted"
EACH_HOOK = "each hook is reviewed and trusted by the person, after the folder is trusted"

# (tool, place, field, kind, how it runs, gate, the vendor's page). `kind` is a kind of grade_starters.TABLE; `place` holds the path or paths read.
SOURCES = (
    ("Claude Code", ".claude/settings.json, .claude/settings.local.json", "hooks, by event", "hook", BY_ITSELF, TRUSTED, "code.claude.com/docs/en/hooks"),
    ("Claude Code", ".claude/settings.json, .claude/settings.local.json", "statusLine with a command", "hook", BY_ITSELF, TRUSTED, "code.claude.com/docs/en/statusline"),
    ("Claude Code", ".claude/settings.json, .claude/settings.local.json", "apiKeyHelper, awsAuthRefresh, awsCredentialExport, otelHeadersHelper", "hook", BY_ITSELF, "",
     "code.claude.com/docs/en/settings-reference"),
    ("Claude Code", ".mcp.json", "mcpServers.<name>.command", "tool_server_start", AFTER_APPROVAL, EACH_SERVER, "code.claude.com/docs/en/mcp"),
    ("Claude Code", ".mcp.json beside a settings file of the folder that approves the server", "enableAllProjectMcpServers true, or the name in enabledMcpjsonServers",
     "tool_server_start", BY_ITSELF, "once the folder is trusted; a settings file of this folder approves this server", "code.claude.com/docs/en/settings-reference"),
    ("Gemini CLI", ".gemini/settings.json", "hooks, by event", "hook", BY_ITSELF, TRUSTED, "geminicli.com/docs/hooks"),
    ("Gemini CLI", ".gemini/settings.json", "tools.discoveryCommand, tools.callCommand", "hook", BY_ITSELF, TRUSTED, "geminicli.com/docs/reference/configuration"),
    ("Gemini CLI", ".gemini/settings.json", "mcpServers.<name>.command, with its cwd", "tool_server_start", BY_ITSELF, TRUSTED, "geminicli.com/docs/reference/configuration"),
    ("Codex", ".codex/hooks.json", "hooks, by event", "hook", AFTER_APPROVAL, EACH_HOOK, "learn.chatgpt.com/docs/hooks"),
    ("Codex", ".codex/config.toml", "[hooks] written in the config, in any spelling of the table", "hook", AFTER_APPROVAL, EACH_HOOK, "learn.chatgpt.com/docs/hooks"),
    ("Codex", ".codex/config.toml", "mcp_servers.<name>.command, with its cwd, in any spelling of the table", "tool_server_start", BY_ITSELF, TRUSTED,
     "learn.chatgpt.com/docs/extend/mcp"),
    ("Cursor", ".cursor/hooks.json", "hooks, by event", "hook", BY_ITSELF, "", "docs.grok.com/build/agents-window/hooks"),
    ("Grok Build", ".grok/config.toml", "mcp_servers.<name>.command", "tool_server_start", BY_ITSELF, TRUSTED, "docs.grok.com/build/features/mcp-servers"),
    ("Grok Build", ".grok/hooks/*.json", "hooks, by event", "hook", BY_ITSELF, TRUSTED, "docs.grok.com/build/features/hooks"),
    ("Windsurf (Devin Local)", ".devin/mcp_config.json, .devin/mcp_config.local.json", "mcpServers.<name>.command", "tool_server_start", BY_ITSELF, "",
     "docs.devin.ai/desktop/devin-local/customizations"),
    ("Windsurf (Devin Local)", ".devin/hooks.v1.json", "events at the top of the file, or hooks, by event", "hook", BY_ITSELF, "", "docs.devin.ai/desktop/devin-local/customizations"),
    ("Windsurf (Devin Local)", ".devin/config.json, .devin/config.local.json", "hooks, by event", "hook", BY_ITSELF, "", "docs.devin.ai/cli/extensibility/hooks/overview"),
    ("Windsurf (Devin Local)", ".devin/config.json, .devin/config.local.json", "mcpServers.<name>.command (the older place; a newer version moves it to mcp_config.json when it starts)",
     "tool_server_start", BY_ITSELF, "", "docs.devin.ai/cli/extensibility/mcp/configuration"),
    ("VS Code", ".vscode/tasks.json", "a task with runOptions.runOn folderOpen (with options.cwd and the tasks it waits for)", "folder_open_task", BY_ITSELF, TRUSTED,
     "code.visualstudio.com/docs/debugtest/tasks"),
    ("VS Code", "*.code-workspace", "tasks[] with runOptions.runOn folderOpen", "folder_open_task", BY_ITSELF, TRUSTED, "code.visualstudio.com/docs/editing/workspaces/workspaces"),
    ("Copilot, VS Code", ".github/hooks/*.json", "command, bash and powershell, with cwd", "hook", BY_ITSELF, TRUSTED, "code.visualstudio.com/docs/agent-customization/hooks"),
    ("opencode", "opencode.json, opencode.jsonc, .opencode/opencode.json, .opencode/opencode.jsonc", "mcp.<name>.command of a local server", "tool_server_start", BY_ITSELF, "",
     "opencode.ai/docs/config"),
    ("opencode", "the same files", "formatter.<name>.command", "hook", BY_ITSELF, "when the agent changes a file", "opencode.ai/docs/formatters"),
    ("opencode", ".opencode/plugin/, .opencode/plugins/, and each folder the config lists under plugins (under plugin, the older key, a file too)", "code files of the folder, loaded when the agent starts", "plugin",
     BY_ITSELF, "", "opencode.ai/docs/plugins"),
    ("Roo Code", ".roo/mcp.json", "mcpServers.<name>.command", "tool_server_start", BY_ITSELF, "", "roocodeinc.github.io/Roo-Code/features/mcp/using-mcp-in-roo"),
    ("Kiro", ".kiro/hooks/*.json", "hooks[].action.command where the action type is command", "hook", BY_ITSELF, "", "kiro.dev/docs/hooks"),
    ("Junie", ".junie/mcp/mcp.json", "mcpServers.<name>.command", "tool_server_start", AFTER_APPROVAL, "each project server is approved by the person",
     "junie.jetbrains.com/docs/junie-cli-mcp-configuration.html"),
    ("Kiro", ".kiro/settings/mcp.json", "mcpServers.<name>.command", "tool_server_start", BY_ITSELF, TRUSTED, "kiro.dev/docs/permissions"),
    ("Zed", ".zed/settings.json", "lsp.<name>.binary.path", "tool_server_start", BY_ITSELF, TRUSTED, "zed.dev/docs/configuring-languages"),
    ("Zed", ".zed/settings.json", "context_servers.<name>.command", "tool_server_start", BY_ITSELF, TRUSTED, "zed.dev/docs/ai/mcp"),
    ("Claude Code", "CLAUDE.md, .claude/CLAUDE.md, CLAUDE.local.md", "a line that names a file of the folder", "instruction_file", TOLD, "", "code.claude.com/docs/en/memory"),
    ("Claude Code", ".claude/rules/*.md without a paths field", "a line that names a file of the folder", "always_on_rule", TOLD, "", "code.claude.com/docs/en/memory"),
    ("Gemini CLI", "GEMINI.md", "a line that names a file of the folder", "instruction_file", TOLD, "", "geminicli.com/docs/cli/gemini-md"),
    ("Codex", "AGENTS.md, AGENTS.override.md", "a line that names a file of the folder", "instruction_file", TOLD, "", "learn.chatgpt.com/docs/agent-configuration/agents-md"),
    ("Cursor", ".cursor/rules/*.mdc with alwaysApply true", "a line that names a file of the folder", "always_on_rule", TOLD, "", "docs.grok.com/build/agents-window/rules"),
    ("Windsurf (Devin Local)", ".devin/rules/*.md, .windsurf/rules/*.md with trigger always_on", "a line that names a file of the folder", "always_on_rule", TOLD, "",
     "docs.devin.ai/desktop/devin-local/customizations"),
    ("Windsurf (Devin Local)", ".devin/global_rules.md, .windsurf/global_rules.md, .windsurfrules", "a line that names a file of the folder", "instruction_file", TOLD, "",
     "docs.devin.ai/desktop/devin-local/customizations"),
    ("Copilot, VS Code", ".github/copilot-instructions.md", "a line that names a file of the folder", "instruction_file", TOLD, "",
     "code.visualstudio.com/docs/agents/reference/custom-instructions-reference"),
    ("Copilot, VS Code", ".github/instructions/*.instructions.md with applyTo ** or **/*", "a line that names a file of the folder", "always_on_rule", TOLD, "",
     "docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions"),
    ("Continue", ".continue/rules/* with alwaysApply true", "a line that names a file of the folder", "always_on_rule", TOLD, "", "docs.continue.dev/customize/deep-dives/rules"),
    ("Roo Code", ".roo/rules/", "a line that names a file of the folder", "always_on_rule", TOLD, "", "roocodeinc.github.io/Roo-Code/features/custom-instructions"),
    ("Roo Code", ".roorules", "a line that names a file of the folder", "instruction_file", TOLD, "", "roocodeinc.github.io/Roo-Code/features/custom-instructions"),
    ("Cline", ".clinerules, .clinerules/* without a paths field", "a line that names a file of the folder", "always_on_rule", TOLD, "", "docs.cline.bot/customization/cline-rules"),
    ("Zed", ".rules", "a line that names a file of the folder", "instruction_file", TOLD, "", "zed.dev/docs/ai/instructions"),
    ("Kiro", ".kiro/steering/*.md", "a line that names a file of the folder", "instruction_file", TOLD, "", "kiro.dev/docs/steering"),
    ("Junie", ".junie/guidelines.md (the older format)", "a line that names a file of the folder", "instruction_file", TOLD, "", "junie.jetbrains.com/docs/guidelines-and-memory.html"),
    ("Aider", "CONVENTIONS.md", "a line that names a file of the folder", "instruction_file", TOLD, "when the person loads it (--read or .aider.conf.yml)", "aider.chat/docs/usage/conventions.html"),
    ("Cursor (older format)", ".cursorrules", "a line that names a file of the folder", "instruction_file", TOLD, "no current vendor page names this file", "cursor.com/docs/context/rules"),
    ("Amazon Q", ".amazonq/rules/", "a line that names a file of the folder", "always_on_rule", TOLD, "",
     "docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/context-project-rules.html"),
    ("Grok Build", ".grok/rules/*.md with alwaysApply true", "a line that names a file of the folder", "always_on_rule", TOLD, "", "docs.grok.com/build/agents-window/rules"),
)

BEGIN = "<!-- starter-table:begin -->"
END = "<!-- starter-table:end -->"


def _cell(text):
    return (text or "(none)").replace("|", "\\|")


def docs_table():
    """The markdown table the docs print, between BEGIN and END."""
    lines = [BEGIN, "", "| Tool | Place | Field | Runs | Gate | Page |", "|---|---|---|---|---|---|"]
    for tool, place, field, _kind, runs, gate, page in SOURCES:
        lines.append("| %s | %s | %s | %s | %s | %s |" % (_cell(tool), _cell(place), _cell(field), runs, _cell(gate), _cell(page)))
    lines += ["", END]
    return "\n".join(lines)
