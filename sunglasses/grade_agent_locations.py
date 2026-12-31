"""Where each coding agent keeps its settings, rules, instructions and tool lists.

A table and one lookup. Nothing here opens a file, runs a program or uses the network: the
lookup takes the text of a path as someone wrote it and says which tool's file that is.

Every row names the documentation page it was read from, and the date it was read. Where the
page's own words were on hand, a short quote from the page is kept beside the row; a row marked
`exact=False` rests on a fetch tool's summary of a long page and holds no quote. A location a
vendor's pages do not name is not here, and neither is one that a page marks as no longer read.

How a path is read
  Spelling differences are folded before matching: `~`, `$HOME`, `${HOME}`, `%USERPROFILE%`, a
  home folder written out (`/Users/name`, `/home/name`, `C:\\Users\\name`), `%APPDATA%`,
  `$XDG_CONFIG_HOME`, quotes and backticks, a trailing full stop or comma, backslashes, `./`,
  doubled slashes, `..`, and capital letters. A row that names a folder matches the folder and
  anything under it. A row that is a bare file name (`AGENTS.md`) matches that name anywhere in
  a project; a row with folders in it (`.cursor/mcp.json`) matches wherever that run of folders
  sits. A row that starts at the home folder, the app-data folder or the system root matches only there.

Owner and reader
  `owners(path)` lists the tools whose own pages name the file as theirs. `readers(path)` also
  lists the tools that say they read another tool's file as a courtesy (a row with `compat=True`).
  `lookup(path)` answers `(tool, kind)`: the tool when exactly one owns the file, the word
  `shared` when several do (`AGENTS.md`, `.mcp.json`), and `None` for any text that is not one
  of these locations.

Where the table is thin
  Cursor's own address now sends its documentation to pages about another product (Grok Build);
  those pages name `.cursor/rules` and `.cursor/mcp.json`, so those rows cite them and say so.
  Registry keys and managed-preference domains are not file paths and are left out. Some pages
  gave a folder for one operating system only; the other forms are not guessed.
"""
from __future__ import annotations

import dataclasses
import fnmatch
import re
import unicodedata

READ_ON = "2026-12-12"
READ_AGAIN = "2026-12-31"        # the rows of Grok Build's terminal program and of Devin's main config files

KINDS = frozenset({
    "settings", "rules", "instructions", "mcp", "approvals", "hooks", "agents", "commands",
    "modes", "workflows", "prompts", "ignore", "extensions",
})

SOURCES = {
    # Anthropic
    "cc_settings": "https://code.claude.com/docs/en/settings",
    "cc_memory": "https://code.claude.com/docs/en/memory",
    "cc_mcp": "https://code.claude.com/docs/en/mcp",
    "cc_managed": "https://code.claude.com/docs/en/managed-settings.md",
    "cc_managed_mcp": "https://code.claude.com/docs/en/managed-mcp.md",
    "cc_hooks": "https://code.claude.com/docs/en/hooks",
    "cc_agents": "https://code.claude.com/docs/en/sub-agents",
    "cc_skills": "https://code.claude.com/docs/en/skills",
    "mcp_quickstart": "https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers",
    # Amazon Web Services
    "q_rules": "https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/context-project-rules.html",
    "q_mcp": "https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/qdev-mcp.html",
    "q_mcp_ide": "https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/mcp-ide.html",
    "q_agent_files": "https://raw.githubusercontent.com/aws/amazon-q-developer-cli/main/docs/agent-file-locations.md",
    "q_default": "https://github.com/aws/amazon-q-developer-cli/blob/main/docs/default-agent-behavior.md",
    "q_legacy": "https://github.com/aws/amazon-q-developer-cli/blob/main/docs/legacy-profile-to-agent-migration.md",
    # Windsurf, now served as Devin Desktop
    "devin_rules": "https://docs.devin.ai/desktop/devin-local/customizations",
    "devin_mcp": "https://docs.devin.ai/desktop/devin-local/customizations",
    "devin_cli_hooks": "https://docs.devin.ai/cli/extensibility/hooks/overview.md",
    "devin_workflows": "https://docs.devin.ai/desktop/cascade",
    "devin_ignore": "https://docs.devin.ai/desktop/context-awareness/devin-ignore.md",
    "devin_cli_rules": "https://docs.devin.ai/cli/extensibility/rules.md",
    # Continue, Zed
    "continue_config": "https://docs.continue.dev/guides/understanding-configs",
    "continue_rules": "https://docs.continue.dev/customize/deep-dives/rules",
    "continue_mcp": "https://docs.continue.dev/customize/deep-dives/mcp",
    "zed_instructions": "https://zed.dev/docs/ai/instructions.md",
    "zed_project": "https://zed.dev/docs/migrate/vs-code.md",
    # GitHub Copilot and VS Code
    "gh_instructions": "https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/add-custom-instructions/add-repository-instructions",
    "vsc_instructions": "https://code.visualstudio.com/docs/agents/reference/custom-instructions-reference",
    "vsc_settings": "https://code.visualstudio.com/docs/configure/settings",
    "vsc_mcp": "https://code.visualstudio.com/docs/agents/reference/mcp-configuration",
    "vsc_mcp_guide": "https://code.visualstudio.com/docs/agent-customization/mcp-servers",
    "vsc_agents": "https://code.visualstudio.com/docs/agents/reference/custom-agent-file-reference",
    # OpenAI Codex
    "codex_config": "https://learn.chatgpt.com/docs/config-file/config-basic",
    "codex_agents": "https://learn.chatgpt.com/docs/agent-configuration/agents-md",
    "codex_rules": "https://learn.chatgpt.com/docs/agent-configuration/rules",
    # Google Gemini CLI
    "gem_config": "https://geminicli.com/docs/reference/configuration/",
    "gem_md": "https://geminicli.com/docs/cli/gemini-md/",
    "gem_ignore": "https://geminicli.com/docs/cli/gemini-ignore/",
    "gem_ext": "https://geminicli.com/docs/extensions/reference/",
    # Aider, opencode, Cline, Roo Code
    "aider_conf": "https://aider.chat/docs/config/aider_conf.html",
    "aider_opts": "https://aider.chat/docs/config/options.html",
    "oc_config": "https://opencode.ai/docs/config/",
    "oc_rules": "https://opencode.ai/docs/instructions/",
    "oc_agents": "https://opencode.ai/docs/agents/",
    "cline_config": "https://docs.cline.bot/getting-started/config.md",
    "cline_rules": "https://docs.cline.bot/customization/cline-rules.md",
    "cline_ignore": "https://docs.cline.bot/customization/clineignore.md",
    "roo_instructions": "https://roocodeinc.github.io/Roo-Code/features/custom-instructions",
    "roo_modes": "https://roocodeinc.github.io/Roo-Code/features/custom-modes",
    "roo_mcp": "https://roocodeinc.github.io/Roo-Code/features/mcp/using-mcp-in-roo",
    "roo_ignore": "https://roocodeinc.github.io/Roo-Code/features/rooignore",
    "roo_commands": "https://roocodeinc.github.io/Roo-Code/features/slash-commands",
    # Cursor's own address sends its documentation here
    "grok_rules": "https://docs.grok.com/build/agents-window/rules",
    "grok_mcp": "https://docs.grok.com/build/agents-window/mcp",
    "grok_tui_mcp": "https://docs.grok.com/build/features/mcp-servers",
    "grok_tui_hooks": "https://docs.grok.com/build/features/hooks",
}


@dataclasses.dataclass(frozen=True)
class Location:
    tool: str
    kind: str
    scope: str
    path: str
    source: str
    quote: str | None = None
    exact: bool = True
    legacy: bool = False
    compat: bool = False
    read: str = READ_ON

    @property
    def is_dir(self) -> bool:
        return self.path.endswith("/")


def _r(tool, kind, scope, path, source, quote=None, *, summary=False, legacy=False, compat=False, read=READ_ON):
    return Location(tool, kind, scope, path, source, quote, not summary, legacy, compat, read)


# Paths are written in one canonical form: `~/` home, `<appdata>/` the Windows app-data folder,
# `<drive>/` any Windows drive, `/` the system root, anything else relative to a project. A
# trailing `/` marks a folder. `*`, `<name>` and `{name}` stand for any one folder or file name.
LOCATIONS: tuple[Location, ...] = (
    # ---------------------------------------------------------------- Claude Code
    _r("claude-code", "settings", "user", "~/.claude/settings.json", "cc_hooks",
       "| `~/.claude/settings.json` | All your projects | No, local to your machine |"),
    _r("claude-code", "settings", "project", ".claude/settings.json", "cc_settings",
       "create it at `.claude/settings.json` in the project folder."),
    _r("claude-code", "settings", "project", ".claude/settings.local.json", "cc_settings",
       "save it in `.claude/settings.local.json` inside the project."),
    _r("claude-code", "settings", "user", "~/.claude.json", "cc_settings",
       "Claude Code also keeps a fifth file, `~/.claude.json`"),
    _r("claude-code", "settings", "managed", "/Library/Application Support/ClaudeCode/managed-settings.json",
       "cc_managed", "**macOS**: `/Library/Application Support/ClaudeCode/managed-settings.json`"),
    _r("claude-code", "settings", "managed", "/etc/claude-code/managed-settings.json", "cc_managed",
       "**Linux and WSL**: `/etc/claude-code/managed-settings.json`"),
    _r("claude-code", "settings", "managed", "<drive>/program files/claudecode/managed-settings.json",
       "cc_managed", r"**Windows**: `C:\Program Files\ClaudeCode\managed-settings.json`"),
    _r("claude-code", "settings", "managed", "/etc/claude-code/managed-settings.d/", "cc_managed",
       "`managed-settings.json`, an optional `managed-settings.d/` directory, and `managed-mcp.json` in the system directory"),
    _r("claude-code", "settings", "managed", "/Library/Application Support/ClaudeCode/managed-settings.d/", "cc_managed",
       "`managed-settings.json`, an optional `managed-settings.d/` directory, and `managed-mcp.json` in the system directory"),
    _r("claude-code", "settings", "managed", "<drive>/program files/claudecode/managed-settings.d/", "cc_managed",
       "`managed-settings.json`, an optional `managed-settings.d/` directory, and `managed-mcp.json` in the system directory"),
    _r("claude-code", "instructions", "managed", "/Library/Application Support/ClaudeCode/CLAUDE.md", "cc_memory",
       "macOS: `/Library/Application Support/ClaudeCode/CLAUDE.md`"),
    _r("claude-code", "instructions", "managed", "/etc/claude-code/CLAUDE.md", "cc_memory",
       "Linux and WSL: `/etc/claude-code/CLAUDE.md`"),
    _r("claude-code", "instructions", "managed", "<drive>/program files/claudecode/CLAUDE.md", "cc_memory",
       r"Windows: `C:\Program Files\ClaudeCode\CLAUDE.md`"),
    _r("claude-code", "instructions", "user", "~/.claude/CLAUDE.md", "cc_memory",
       "| **User instructions** | `~/.claude/CLAUDE.md` | Personal preferences for all projects"),
    _r("claude-code", "instructions", "project", "CLAUDE.md", "cc_memory",
       "A project CLAUDE.md can be stored in either `./CLAUDE.md` or `./.claude/CLAUDE.md`."),
    _r("claude-code", "instructions", "project", ".claude/CLAUDE.md", "cc_memory",
       "A project CLAUDE.md can be stored in either `./CLAUDE.md` or `./.claude/CLAUDE.md`."),
    _r("claude-code", "instructions", "project", "CLAUDE.local.md", "cc_memory",
       "| **Local instructions** | `./CLAUDE.local.md` | Personal project-specific preferences"),
    _r("claude-code", "instructions", "project", "AGENTS.md", "cc_memory",
       "every `AGENTS.md` and `.claude/AGENTS.md` in your working directory and the directories above it"),
    _r("claude-code", "instructions", "project", ".claude/AGENTS.md", "cc_memory",
       "every `AGENTS.md` and `.claude/AGENTS.md` in your working directory and the directories above it"),
    _r("claude-code", "instructions", "user", "~/.claude/projects/*/memory/", "cc_memory",
       "Each project gets its own memory directory at `~/.claude/projects/<project>/memory/`."),
    _r("claude-code", "rules", "project", ".claude/rules/", "cc_memory",
       "Place markdown files in your project's `.claude/rules/` directory."),
    _r("claude-code", "rules", "user", "~/.claude/rules/", "cc_memory",
       "Personal rules in `~/.claude/rules/` apply to every project on your machine."),
    _r("claude-code", "mcp", "project", ".mcp.json", "cc_mcp",
       "add the entry under `mcpServers` in `.mcp.json` at your project root and commit it."),
    _r("claude-code", "mcp", "managed", "/Library/Application Support/ClaudeCode/managed-mcp.json", "cc_managed_mcp",
       "| macOS | `/Library/Application Support/ClaudeCode/managed-mcp.json` |"),
    _r("claude-code", "mcp", "managed", "/etc/claude-code/managed-mcp.json", "cc_managed_mcp",
       "| Linux and WSL | `/etc/claude-code/managed-mcp.json` |"),
    _r("claude-code", "mcp", "managed", "<drive>/program files/claudecode/managed-mcp.json", "cc_managed_mcp",
       r"| Windows | `C:\Program Files\ClaudeCode\managed-mcp.json` |"),
    _r("claude-code", "agents", "project", ".claude/agents/", "cc_agents",
       "| `.claude/agents/` | Current project | 3 |"),
    _r("claude-code", "agents", "user", "~/.claude/agents/", "cc_agents",
       "| `~/.claude/agents/` | All your projects | 4 |"),
    _r("claude-code", "commands", "project", ".claude/commands/", "cc_skills",
       "a Markdown file in `.claude/commands/` is the older format and still works.", legacy=True),
    _r("claude-code", "commands", "user", "~/.claude/skills/*/SKILL.md", "cc_skills",
       "| Personal | `~/.claude/skills/<skill-name>/SKILL.md` |"),
    _r("claude-code", "commands", "project", ".claude/skills/*/SKILL.md", "cc_skills",
       "| Project | `.claude/skills/<skill-name>/SKILL.md` |"),

    # ---------------------------------------------------------------- Claude Desktop
    _r("claude-desktop", "mcp", "user", "~/Library/Application Support/Claude/claude_desktop_config.json",
       "mcp_quickstart", "**macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`"),
    _r("claude-desktop", "mcp", "user", "<appdata>/claude/claude_desktop_config.json", "mcp_quickstart",
       r"**Windows**: `%APPDATA%\Claude\claude_desktop_config.json`"),
    _r("claude-desktop", "mcp", "user", "~/.config/claude/claude_desktop_config.json", "mcp_quickstart",
       "**Linux**: `~/.config/Claude/claude_desktop_config.json`"),

    # ---------------------------------------------------------------- Amazon Q Developer
    _r("amazon-q", "rules", "project", ".amazonq/rules/", "q_rules",
       "Project rules are defined in Markdown files in the project's `{{project-root}}/.amazonq/rules` folder."),
    _r("amazon-q", "agents", "user", "~/.aws/amazonq/cli-agents/", "q_agent_files",
       "Global agents are stored in your home directory under: ~/.aws/amazonq/cli-agents/"),
    _r("amazon-q", "agents", "project", ".amazonq/cli-agents/", "q_agent_files",
       "Local agents are stored in the current working directory under: .amazonq/cli-agents/"),
    _r("amazon-q", "mcp", "user", "~/.aws/amazonq/agents/default.json", "q_mcp",
       "The globally defined MCP configuration for Amazon Q in the IDE is handled at: ~/.aws/amazonq/agents/default.json"),
    _r("amazon-q", "mcp", "user", "~/.aws/amazonq/default.json", "q_mcp_ide",
       r"At the global scope: \~/.aws/amazonq/default.json"),
    _r("amazon-q", "mcp", "project", ".amazonq/default.json", "q_mcp_ide",
       "If you select local scope, the configuration is stored in .amazonq/default.json within your current project."),
    _r("amazon-q", "mcp", "user", "~/.aws/amazonq/mcp.json", "q_mcp_ide",
       r"At the global scope: \~/.aws/amazonq/mcp.json", legacy=True),
    _r("amazon-q", "mcp", "project", ".amazonq/mcp.json", "q_mcp_ide",
       "At the local scope: .amazonq/mcp.json", legacy=True),
    _r("amazon-q", "instructions", "project", "AmazonQ.md", "q_default",
       "`AmazonQ.md` - Amazon Q documentation or notes"),
    _r("amazon-q", "agents", "user", "~/.aws/amazonq/profiles/", "q_legacy",
       "All global profiles (created under `~/.aws/amazonq/profiles/`) support automatic migration to the global agents directory",
       legacy=True),

    # ---------------------------------------------------------------- Windsurf (Devin Desktop)
    _r("windsurf", "rules", "project", "AGENTS.md", "devin_rules",
       "`AGENTS.md`, `AGENTS.local.md` (for personal rules you keep out of version control)"),
    _r("windsurf", "rules", "project", "AGENTS.local.md", "devin_rules",
       "`AGENTS.md`, `AGENTS.local.md` (for personal rules you keep out of version control)"),
    _r("windsurf", "rules", "project", "AGENT.md", "devin_rules",
       "and `AGENT.md` are all read as always-on rules"),
    _r("windsurf", "rules", "project", ".devin/rules/", "devin_rules", "put one rule per file in `.devin/rules/*.md`"),
    _r("windsurf", "rules", "project", ".devin/global_rules.md", "devin_rules",
       "`.devin/global_rules.md` is a single always-on file."),
    _r("windsurf", "rules", "user", "~/.devin/rules/", "devin_rules",
       "Place the same files in your home directory (`~/.devin/rules/*.md`, `~/.devin/global_rules.md`)"),
    _r("windsurf", "rules", "user", "~/.devin/global_rules.md", "devin_rules",
       "Place the same files in your home directory (`~/.devin/rules/*.md`, `~/.devin/global_rules.md`)"),
    _r("windsurf", "rules", "project", ".windsurf/rules/", "devin_rules",
       "The legacy `.windsurf/rules/*.md`, `.windsurf/global_rules.md`, and `.windsurfrules` files are imported by default.",
       legacy=True),
    _r("windsurf", "rules", "project", ".windsurf/global_rules.md", "devin_rules",
       "The legacy `.windsurf/rules/*.md`, `.windsurf/global_rules.md`, and `.windsurfrules` files are imported by default.",
       legacy=True),
    _r("windsurf", "rules", "project", ".windsurfrules", "devin_rules",
       "The legacy `.windsurf/rules/*.md`, `.windsurf/global_rules.md`, and `.windsurfrules` files are imported by default.",
       legacy=True),
    _r("windsurf", "mcp", "project", ".devin/mcp_config.json", "devin_mcp",
       "Project | `.devin/mcp_config.json` | Yes (checked into version control)"),
    _r("windsurf", "mcp", "project", ".devin/mcp_config.local.json", "devin_mcp", "Local override .devin/mcp_config.local.json No (gitignored)"),
    _r("windsurf", "settings", "project", ".devin/config.json", "devin_cli_hooks", '| `.devin/config.json` | `"hooks"` key in the config file |', read=READ_AGAIN),
    _r("windsurf", "settings", "project", ".devin/config.local.json", "devin_cli_hooks", '| `.devin/config.local.json` | `"hooks"` key (local override, gitignored) |', read=READ_AGAIN),
    _r("windsurf", "settings", "user", "~/.config/devin/config.json", "devin_cli_hooks",
       '| `~/.config/devin/config.json` (`%APPDATA%\\devin\\config.json` on Windows) | `"hooks"` key in user config |', read=READ_AGAIN),
    _r("windsurf", "mcp", "user", "~/.config/devin/mcp_config.json", "devin_mcp",
       "User | `~/.config/devin/mcp_config.json` | No"),
    _r("windsurf", "workflows", "project", ".devin/workflows/", "devin_workflows",
       "`.devin/workflows/*.md` (preferred) or `.windsurf/workflows/*.md` (fallback)"),
    _r("windsurf", "workflows", "project", ".windsurf/workflows/", "devin_workflows",
       "`.devin/workflows/*.md` (preferred) or `.windsurf/workflows/*.md` (fallback)", legacy=True),
    _r("windsurf", "workflows", "user", "~/.codeium/windsurf/global_workflows/", "devin_workflows",
       "Global | `~/.codeium/windsurf/global_workflows/*.md`"),
    _r("windsurf", "workflows", "managed", "/etc/devin/workflows/", "devin_workflows",
       "OS-specific (e.g. `/etc/devin/workflows/`, legacy `/etc/windsurf/workflows/`)"),
    _r("windsurf", "workflows", "managed", "/etc/windsurf/workflows/", "devin_workflows",
       "OS-specific (e.g. `/etc/devin/workflows/`, legacy `/etc/windsurf/workflows/`)", legacy=True),
    _r("windsurf", "workflows", "managed", "/Library/Application Support/Devin/workflows/", "devin_workflows", "macOS: /Library/Application Support/Devin/workflows/"),
    _r("windsurf", "workflows", "managed", "<drive>/programdata/devin/workflows/", "devin_workflows", "Windows: C:\\ProgramData\\Devin\\workflows"),
    _r("windsurf", "instructions", "user", "~/.config/devin/AGENTS.md", "devin_cli_rules",
       "by placing an `AGENTS.md` file in your user config directory"),
    _r("windsurf", "instructions", "user", "<appdata>/devin/AGENTS.md", "devin_cli_rules",
       "by placing an `AGENTS.md` file in your user config directory"),
    _r("windsurf", "instructions", "user", "~/.claude/CLAUDE.md", "devin_cli_rules",
       "Devin CLI also reads `~/.claude/CLAUDE.md` as a global rule.", compat=True),
    _r("windsurf", "ignore", "project", ".devinignore", "devin_ignore", "Use a .devinignore file to control which files"),
    _r("windsurf", "ignore", "project", ".codeiumignore", "devin_ignore", "Devin Desktop still reads the legacy .codeiumignore filename", legacy=True),
    _r("windsurf", "ignore", "user", "~/.codeium/.codeiumignore", "devin_workflows",
       "placing a global `.codeiumignore` file in the `~/.codeium/` folder"),

    # ---------------------------------------------------------------- Continue
    _r("continue", "settings", "user", "~/.continue/config.yaml", "continue_config",
       r"Windows: `%USERPROFILE%\.continue\config.yaml`"),
    _r("continue", "rules", "project", ".continue/rules/", "continue_rules",
       "Create a folder called `.continue/rules` at the top level of your workspace"),
    _r("continue", "mcp", "project", ".continue/mcpServers/", "continue_mcp",
       "place your JSON MCP config file at `.continue/mcpServers/mcp.json` in your workspace"),

    # ---------------------------------------------------------------- Zed
    _r("zed", "settings", "user", "~/.config/zed/settings.json", "zed_project", summary=True),
    _r("zed", "settings", "project", ".zed/settings.json", "zed_project",
       "You can add a `.zed/settings.json` file inside a project to override global settings."),
    _r("zed", "instructions", "user", "~/.config/zed/AGENTS.md", "zed_instructions",
       "| `~/.config/zed/AGENTS.md` | Loaded as personal instructions |"),
    _r("zed", "instructions", "user", "<appdata>/zed/AGENTS.md", "zed_instructions",
       r"On Windows, the equivalent file is under `%APPDATA%\Zed\AGENTS.md`."),
    _r("zed", "rules", "project", ".rules", "zed_instructions",
       "project `.rules` files remain supported as compatibility project instruction files"),
    _r("zed", "rules", "project", ".cursorrules", "zed_instructions", "- .rules - .cursorrules - .windsurfrules - .clinerules - .github/copilot-instructions.md - AGENT.md", compat=True),
    _r("zed", "rules", "project", ".windsurfrules", "zed_instructions", "- .rules - .cursorrules - .windsurfrules - .clinerules - .github/copilot-instructions.md - AGENT.md", compat=True),
    _r("zed", "rules", "project", ".clinerules", "zed_instructions", "- .rules - .cursorrules - .windsurfrules - .clinerules - .github/copilot-instructions.md - AGENT.md", compat=True),
    _r("zed", "instructions", "project", ".github/copilot-instructions.md", "zed_instructions", "- .rules - .cursorrules - .windsurfrules - .clinerules - .github/copilot-instructions.md - AGENT.md", compat=True),
    _r("zed", "instructions", "project", "AGENT.md", "zed_instructions", "- .rules - .cursorrules - .windsurfrules - .clinerules - .github/copilot-instructions.md - AGENT.md", compat=True),
    _r("zed", "instructions", "project", "AGENTS.md", "zed_instructions", "Zed supports AGENTS.md as the primary instruction file", compat=True),
    _r("zed", "instructions", "project", "CLAUDE.md", "zed_instructions", "- AGENT.md - AGENTS.md - CLAUDE.md - GEMINI.md", compat=True),
    _r("zed", "instructions", "project", "GEMINI.md", "zed_instructions", "- AGENT.md - AGENTS.md - CLAUDE.md - GEMINI.md", compat=True),

    # ---------------------------------------------------------------- GitHub Copilot and VS Code
    _r("copilot", "instructions", "project", ".github/copilot-instructions.md", "gh_instructions",
       "In the root of your repository, create a file named `.github/copilot-instructions.md`."),
    _r("copilot", "instructions", "project", ".github/instructions/", "gh_instructions",
       "one or more `NAME.instructions.md` files within or below the `.github/instructions` directory"),
    _r("copilot", "instructions", "project", "AGENTS.md", "gh_instructions",
       "You can create one or more `AGENTS.md` files, stored anywhere within the repository."),
    _r("copilot", "instructions", "project", "CLAUDE.md", "gh_instructions",
       "you can use a single `CLAUDE.md` or `GEMINI.md` file stored in the root of the repository", compat=True),
    _r("copilot", "instructions", "project", "GEMINI.md", "gh_instructions",
       "you can use a single `CLAUDE.md` or `GEMINI.md` file stored in the root of the repository", compat=True),
    _r("copilot", "instructions", "user", "~/.copilot/copilot-instructions.md", "vsc_instructions",
       "`~/.copilot/copilot-instructions.md` for general guidance"),
    _r("copilot", "instructions", "user", "~/.copilot/instructions/", "vsc_instructions",
       "`~/.copilot/instructions/**/*.instructions.md`"),
    _r("copilot", "mcp", "user", "~/.copilot/mcp-config.json", "vsc_mcp",
       "`$COPILOT_HOME/mcp-config.json`, or `~/.copilot/mcp-config.json` when `COPILOT_HOME` is unset"),
    _r("copilot", "mcp", "project", ".mcp.json", "vsc_mcp_guide",
       "Workspace-root `.mcp.json`, when offered in the guided flow."),
    _r("copilot", "mcp", "project", ".vscode/mcp.json", "vsc_mcp",
       "use these native destinations, not `.vscode/mcp.json` or profile `mcp.json`", legacy=True),
    _r("copilot", "modes", "project", ".github/agents/", "vsc_agents",
       "| Workspace | `.github/agents` folder | `.agent.md` or `.md` files |"),
    _r("copilot", "modes", "user", "~/.copilot/agents/", "vsc_agents",
       "| User (Copilot) | `~/.copilot/agents` folder | `.agent.md` or `.md` files |"),
    _r("copilot", "modes", "project", "*.chatmode.md", "vsc_agents",
       "If you have `.chatmode.md` files, rename them to `.agent.md` and place them in a supported custom agent location.",
       legacy=True),
    _r("copilot", "prompts", "project", ".github/prompts/", "vsc_instructions", summary=True, legacy=True),
    _r("vscode", "settings", "user", "~/Library/Application Support/Code/User/settings.json", "vsc_settings", "macOS $HOME/Library/Application Support/Code/User/settings.json"),
    _r("vscode", "settings", "user", "<appdata>/code/user/settings.json", "vsc_settings", "Windows %APPDATA%\\Code\\User\\settings.json"),
    _r("vscode", "settings", "user", "~/.config/code/user/settings.json", "vsc_settings", "Linux $HOME/.config/Code/User/settings.json"),
    _r("vscode", "settings", "project", ".vscode/settings.json", "vsc_settings", "Workspace settings.json location The workspace settings file is located under the .vscode folder"),

    # ---------------------------------------------------------------- OpenAI Codex
    _r("codex", "settings", "user", "~/.codex/config.toml", "codex_config",
       "Your personal defaults live in `~/.codex/config.toml`, and you can add project overrides with `.codex/config.toml` files."),
    _r("codex", "settings", "project", ".codex/config.toml", "codex_config",
       "Your personal defaults live in `~/.codex/config.toml`, and you can add project overrides with `.codex/config.toml` files."),
    _r("codex", "settings", "system", "/etc/codex/config.toml", "codex_config", summary=True),
    _r("codex", "instructions", "user", "~/.codex/AGENTS.md", "codex_agents",
       "Create `~/.codex/AGENTS.md` with reusable preferences"),
    _r("codex", "instructions", "project", "AGENTS.md", "codex_agents",
       "Codex reads `AGENTS.md` files before doing any work."),
    _r("codex", "instructions", "project", "AGENTS.override.md", "codex_agents", summary=True),
    _r("codex", "rules", "user", "~/.codex/rules/", "codex_rules",
       "Codex writes to the user layer at `~/.codex/rules/default.rules`"),
    _r("codex", "rules", "project", ".codex/rules/", "codex_rules",
       "Project-local rules under `<repo>/.codex/rules/` load only when the project `.codex/` layer is trusted."),

    # ---------------------------------------------------------------- Google Gemini CLI
    _r("gemini-cli", "settings", "user", "~/.gemini/settings.json", "gem_config",
       "**Location:** `~/.gemini/settings.json` (where `~` is your home directory)."),
    _r("gemini-cli", "settings", "project", ".gemini/settings.json", "gem_config",
       "**Location:** `.gemini/settings.json` within your project's root directory."),
    _r("gemini-cli", "settings", "system", "/etc/gemini-cli/settings.json", "gem_config",
       r"`/etc/gemini-cli/settings.json` (Linux), `C:\ProgramData\gemini-cli\settings.json` (Windows)"),
    _r("gemini-cli", "settings", "system", "<drive>/programdata/gemini-cli/settings.json", "gem_config",
       r"`/etc/gemini-cli/settings.json` (Linux), `C:\ProgramData\gemini-cli\settings.json` (Windows)"),
    _r("gemini-cli", "settings", "system", "/Library/Application Support/GeminiCli/settings.json", "gem_config",
       "or `/Library/Application Support/GeminiCli/settings.json` (macOS)"),
    _r("gemini-cli", "settings", "system", "/etc/gemini-cli/system-defaults.json", "gem_config",
       r"`/etc/gemini-cli/system-defaults.json` (Linux), `C:\ProgramData\gemini-cli\system-defaults.json` (Windows)"),
    _r("gemini-cli", "settings", "system", "<drive>/programdata/gemini-cli/system-defaults.json", "gem_config",
       r"`/etc/gemini-cli/system-defaults.json` (Linux), `C:\ProgramData\gemini-cli\system-defaults.json` (Windows)"),
    _r("gemini-cli", "settings", "system", "/Library/Application Support/GeminiCli/system-defaults.json", "gem_config", "or /Library/Application Support/GeminiCli/system-defaults.json (macOS)"),
    _r("gemini-cli", "approvals", "user", "~/.gemini/trustedFolders.json", "gem_config", summary=True),
    _r("gemini-cli", "instructions", "user", "~/.gemini/GEMINI.md", "gem_md",
       "**Location:** `~/.gemini/GEMINI.md` (in your user home directory)."),
    _r("gemini-cli", "instructions", "project", "GEMINI.md", "gem_md",
       "The CLI searches for `GEMINI.md` files in your configured workspace directories and their parent directories."),
    _r("gemini-cli", "ignore", "project", ".geminiignore", "gem_ignore",
       "Create a file named `.geminiignore` in the root of your project directory."),
    _r("gemini-cli", "extensions", "user", "~/.gemini/extensions/", "gem_ext",
       "Gemini CLI loads extensions from `<home>/.gemini/extensions`."),

    # ---------------------------------------------------------------- Aider
    _r("aider", "settings", "project", ".aider.conf.yml", "aider_opts",
       "Specify the config file (default: search for .aider.conf.yml in git root, cwd or home directory)"),
    _r("aider", "settings", "project", ".aider.model.settings.yml", "aider_conf",
       "#model-settings-file: .aider.model.settings.yml"),
    _r("aider", "settings", "project", ".aider.model.metadata.json", "aider_conf",
       "#model-metadata-file: .aider.model.metadata.json"),
    _r("aider", "ignore", "project", ".aiderignore", "aider_opts",
       "Specify the aider ignore file (default: .aiderignore in git root)"),

    # ---------------------------------------------------------------- opencode
    _r("opencode", "settings", "user", "~/.config/opencode/opencode.json", "oc_config",
       "~/.config/opencode/opencode.json(c)"),
    _r("opencode", "settings", "user", "~/.config/opencode/opencode.jsonc", "oc_config", "Put user settings for every project in the global configuration: text ~/.config/opencode/opencode.json(c)"),
    _r("opencode", "settings", "project", "opencode.json", "oc_config",
       "/home/user/projects/my-app/.opencode/opencode.json(c)"),
    _r("opencode", "settings", "project", "opencode.jsonc", "oc_config", "Create opencode.jsonc in your project to configure OpenCode"),
    _r("opencode", "settings", "managed", "/Library/Application Support/opencode/", "oc_config", "macOS /Library/Application Support/opencode Linux /etc/opencode Windows %ProgramData%\\opencode"),
    _r("opencode", "settings", "managed", "/etc/opencode/", "oc_config", "macOS /Library/Application Support/opencode Linux /etc/opencode Windows %ProgramData%\\opencode"),
    _r("opencode", "settings", "managed", "<drive>/programdata/opencode/", "oc_config", "macOS /Library/Application Support/opencode Linux /etc/opencode Windows %ProgramData%\\opencode"),
    _r("opencode", "instructions", "user", "~/.config/opencode/AGENTS.md", "oc_rules",
       "~/.config/opencode/AGENTS.md"),
    _r("opencode", "instructions", "project", "AGENTS.md", "oc_rules",
       "Place `AGENTS.md` in the directory where its guidance should apply."),
    _r("opencode", "instructions", "user", "~/.claude/CLAUDE.md", "oc_rules",
       "Without a global `~/.config/opencode/AGENTS.md`, it reads `~/.claude/CLAUDE.md`.", compat=True),
    _r("opencode", "instructions", "project", "CLAUDE.md", "oc_rules", "In any directory without an AGENTS.md, OpenCode reads CLAUDE.md instead.", compat=True),
    _r("opencode", "modes", "user", "~/.config/opencode/agents/", "oc_agents", "~/.config/opencode/agents/<name>.md"),
    _r("opencode", "modes", "project", ".opencode/agents/", "oc_agents", ".opencode/agents/<name>.md"),

    # ---------------------------------------------------------------- Cline
    _r("cline", "settings", "user", "~/.cline/data/settings/", "cline_config",
       "Global provider settings, global settings, and MCP settings are stored under `~/.cline/data/settings/`."),
    _r("cline", "rules", "user", "~/.cline/rules/", "cline_rules",
       "Cline also searches `~/.cline/rules` and `~/Cline/Rules` for global rules."),
    _r("cline", "rules", "user", "~/Cline/Rules/", "cline_rules",
       "Cline also searches `~/.cline/rules` and `~/Cline/Rules` for global rules."),
    _r("cline", "rules", "user", "~/Documents/Cline/Rules/", "cline_rules", "| macOS | `~/Documents/Cline/Rules` |"),
    _r("cline", "rules", "project", ".clinerules/", "cline_rules",
       "**Workspace rules** go in `.clinerules/` or `.cline/rules/` at your project root."),
    _r("cline", "rules", "project", ".cline/rules/", "cline_rules",
       "**Workspace rules** go in `.clinerules/` or `.cline/rules/` at your project root."),
    _r("cline", "rules", "project", ".cursorrules", "cline_rules",
       "| Cursor Rules | `.cursorrules` | Automatically detected |", compat=True),
    _r("cline", "rules", "project", ".windsurfrules", "cline_rules", "Windsurf Rules .windsurfrules Automatically detected", compat=True),
    _r("cline", "instructions", "user", "~/.agents/AGENTS.md", "cline_rules",
       "| AGENTS.md | `AGENTS.md`, `~/.agents/AGENTS.md` |"),
    _r("cline", "instructions", "project", "AGENTS.md", "cline_rules",
       "| AGENTS.md | `AGENTS.md`, `~/.agents/AGENTS.md` |"),
    _r("cline", "workflows", "user", "~/.cline/workflows/", "cline_config",
       "Rules, hooks, plugins, and workflows may also be discovered from `~/Documents/Cline/` for compatibility."),
    _r("cline", "workflows", "user", "~/Documents/Cline/Workflows/", "cline_config",
       "Rules, hooks, plugins, and workflows may also be discovered from `~/Documents/Cline/` for compatibility."),
    _r("cline", "workflows", "project", ".cline/workflows/", "cline_config", ".cline/ rules/ # Project rules workflows/ # Project workflows"),
    _r("cline", "ignore", "project", ".clineignore", "cline_ignore",
       "create a file named `.clineignore` in your project root"),

    # ---------------------------------------------------------------- Roo Code
    _r("roo", "rules", "user", "~/.roo/rules/", "roo_instructions",
       "**Linux/macOS:** `~/.roo/rules/` and `~/.roo/rules-{modeSlug}/`"),
    _r("roo", "rules", "user", "~/.roo/rules-*/", "roo_instructions",
       "**Linux/macOS:** `~/.roo/rules/` and `~/.roo/rules-{modeSlug}/`"),
    _r("roo", "rules", "project", ".roo/rules/", "roo_instructions",
       "**Preferred Method: Directory (`.roo/rules/`)**"),
    _r("roo", "rules", "project", ".roo/rules-*/", "roo_instructions", summary=True),
    _r("roo", "rules", "project", ".roorules", "roo_instructions", "**Fallback Method: Single File (`.roorules`)**"),
    _r("roo", "rules", "project", ".roorules-*", "roo_instructions", summary=True),
    _r("roo", "rules", "project", ".clinerules", "roo_instructions",
       "**Legacy Files** (workspace root `.roorules`, `.clinerules`)", legacy=True, compat=True),
    _r("roo", "instructions", "project", "AGENTS.md", "roo_instructions",
       "loading rules from an `AGENTS.md` (or `AGENT.md` as fallback) file in your workspace root"),
    _r("roo", "instructions", "project", "AGENT.md", "roo_instructions",
       "loading rules from an `AGENTS.md` (or `AGENT.md` as fallback) file in your workspace root"),
    _r("roo", "modes", "project", ".roomodes", "roo_modes",
       "**Project Modes:** Edit the `.roomodes` file (which can be YAML or JSON) in your project root."),
    _r("roo", "mcp", "project", ".roo/mcp.json", "roo_mcp",
       "Defined in a `.roo/mcp.json` file within your project's root directory."),
    _r("roo", "commands", "project", ".roo/commands/", "roo_commands",
       "You can still store commands in `.roo/commands/` (project) or `~/.roo/commands/` (global)."),
    _r("roo", "commands", "user", "~/.roo/commands/", "roo_commands",
       "You can still store commands in `.roo/commands/` (project) or `~/.roo/commands/` (global)."),
    _r("roo", "ignore", "project", ".rooignore", "roo_ignore",
       "Create a file named `.rooignore` in the root directory of your VS Code workspace."),

    # ---------------------------------------------------------------- Cursor and Grok Build
    # Cursor's own documentation address sends readers to the Grok Build pages below. They name
    # the Cursor locations; the `.cursorrules` row cites the Cline page that lists it.
    _r("cursor", "rules", "project", ".cursor/rules/", "grok_rules",
       "Project Rules — Stored in .cursor/rules, version-controlled and scoped to your codebase."),
    _r("cursor", "rules", "project", ".cursorrules", "cline_rules",
       "| Cursor Rules | `.cursorrules` | Automatically detected |"),
    _r("cursor", "mcp", "project", ".cursor/mcp.json", "grok_mcp", "Create .cursor/mcp.json in your project"),
    _r("cursor", "mcp", "user", "~/.cursor/mcp.json", "grok_mcp", "Create ~/.cursor/mcp.json in your home directory"),
    _r("grok-build", "mcp", "project", ".grok/config.toml", "grok_tui_mcp", "it writes `.grok/config.toml` in the current directory", read=READ_AGAIN),
    _r("grok-build", "mcp", "user", "~/.grok/config.toml", "grok_tui_mcp", "Servers can also be declared directly in `~/.grok/config.toml`:", read=READ_AGAIN),
    _r("grok-build", "hooks", "project", ".grok/hooks/", "grok_tui_hooks", "project hooks live in `<project>/.grok/hooks/*.json`", read=READ_AGAIN),
    _r("grok-build", "hooks", "user", "~/.grok/hooks/", "grok_tui_hooks", "Personal hooks live in `~/.grok/hooks/*.json`", read=READ_AGAIN),
    _r("grok-build", "rules", "project", ".grok/rules/", "grok_rules", "it reads every .md file in .grok/rules/, and reads the .md files in .cursor/rules/ and .claude/rules/"),
)


# ------------------------------------------------------------------ reading a path

_ROOT_HOME, _ROOT_APPDATA, _ROOT_DRIVE, _ROOT_SYSTEM, _ROOT_REL = "~", "<appdata>", "<drive>", "/", ""
_LEADING_VARIABLES = (
    (re.compile(r"^(?:\$\{HOME\}|\$HOME|%USERPROFILE%|%HOME%|\$USERPROFILE)(?=/|\\|$)", re.I), "~"),
    (re.compile(r"^(?:%APPDATA%|\$APPDATA)(?=/|\\|$)", re.I), "<appdata>"),
    (re.compile(r"^(?:\$\{XDG_CONFIG_HOME\}|\$XDG_CONFIG_HOME)(?=/|\\|$)"), "~/.config"),
    (re.compile(r"^(?:\$\{CODEX_HOME\}|\$CODEX_HOME)(?=/|\\|$)"), "~/.codex"),
    (re.compile(r"^(?:\$\{COPILOT_HOME\}|\$COPILOT_HOME)(?=/|\\|$)"), "~/.copilot"),
    (re.compile(r"^%PROGRAMDATA%(?=/|\\|$)", re.I), "C:/programdata"),
    (re.compile(r"^%PROGRAMFILES%(?=/|\\|$)", re.I), "C:/program files"),
)
_WRAP_LEFT = "'\"`([{"
_WRAP_RIGHT = "'\"`)]},;:!?."
_MAX_TEXT = 1024
_DRIVE = re.compile(r"^[a-z]:$", re.I)
_PLACEHOLDER = re.compile(r"<[^>/]*>|\{[^}/]*\}")


def _split_root(parts):
    """The root kind and the folder names after it, or None when nothing is left."""
    root, segs = _ROOT_REL, parts
    if parts and parts[0] == "~":
        root, segs = _ROOT_HOME, parts[1:]
    elif parts and parts[0] == "<appdata>":
        root, segs = _ROOT_APPDATA, parts[1:]
    elif parts and parts[0] == "<drive>":
        root, segs = _ROOT_DRIVE, parts[1:]
    return root, segs


def _canonical(text):
    """(root, segments, trailing_slash) for text written as a path, or None."""
    if not isinstance(text, str):
        return None
    s = text.strip()
    if not s or len(s) > _MAX_TEXT or any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return None
    previous = None
    while previous != s:
        previous = s
        s = s.lstrip(_WRAP_LEFT).rstrip(_WRAP_RIGHT).strip()
    if s.lower().startswith("file://"):
        s = s[7:]
    s = s.replace("\\ ", " ").replace("\\", "/")
    for pattern, replacement in _LEADING_VARIABLES:
        s = pattern.sub(replacement, s, count=1)
    if not s:
        return None
    trailing = s.endswith("/")
    parts = [p for p in s.split("/") if p not in ("", ".")]
    absolute = s.startswith("/")
    first = parts[0] if parts else ""
    if first == "~" or first == "<appdata>":
        pass
    elif _DRIVE.match(first):
        rest = [p.lower() for p in parts[1:]]
        if rest[:1] == ["users"] and len(rest) >= 2:
            after = parts[3:]
            if [p.lower() for p in after[:2]] == ["appdata", "roaming"]:
                parts = ["<appdata>"] + after[2:]
            else:
                parts = ["~"] + after
        else:
            parts = ["<drive>"] + parts[1:]
    elif absolute and first.lower() in ("users", "home") and len(parts) >= 2:
        parts = ["~"] + parts[2:]
    elif absolute and first.lower() == "root":
        parts = ["~"] + parts[1:]
    elif absolute:
        parts = ["/"] + parts
    root, segs = _split_root(parts)
    if root == _ROOT_REL and parts and parts[0] == "/":
        root, segs = _ROOT_SYSTEM, parts[1:]
    out = []
    for seg in segs:
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(fold_name(seg))
    if not out:
        return None
    return root, tuple(out), trailing


def fold_name(text):
    """A name as a case-blind, form-blind file system reads it: compatibility forms plain (a ligature or a full-width letter becomes its
    letters), then full case folding, then plain again. A twin spelling of a name a tool asks for folds to that name."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())


def _compile(row):
    parts = [p for p in row.path.split("/") if p != ""]
    if row.path.startswith("/"):
        root, segs = _ROOT_SYSTEM, parts
    else:
        root, segs = _split_root(parts)
    segs = tuple(_PLACEHOLDER.sub("*", fold_name(seg)) for seg in segs)
    return root, segs


def _bare(row, root, segs):
    """A row that is only a name, such as `AGENTS.md` or `.clinerules`: it matches that name anywhere."""
    return root == _ROOT_REL and len(segs) == 1


_COMPILED = tuple((row, root, segs, _bare(row, root, segs)) for row in LOCATIONS
                  for root, segs in (_compile(row),))


def _seg_match(pattern, name):
    return pattern == name or ("*" in pattern and fnmatch.fnmatchcase(name, pattern))


def _row_matches(row, root, segs, cand_root, cand):
    size = len(segs)
    if size == 0 or len(cand) < size:
        return False
    if root == _ROOT_REL:
        if size == 1 and not row.is_dir:
            return _seg_match(segs[0], cand[-1])
        for start in range(len(cand) - size + 1):
            if all(_seg_match(p, c) for p, c in zip(segs, cand[start:start + size])):
                if row.is_dir or start + size == len(cand):
                    return True
        return False
    if root != cand_root:
        return False
    if not row.is_dir and len(cand) != size:
        return False
    return all(_seg_match(p, c) for p, c in zip(segs, cand[:size]))


def matches(path_text) -> tuple[Location, ...]:
    """Every row whose location the text names, in table order."""
    read = _canonical(path_text)
    if read is None:
        return ()
    cand_root, cand, _ = read
    found = [(row, bare) for row, root, segs, bare in _COMPILED if _row_matches(row, root, segs, cand_root, cand)]
    # A row that names folders or a root is more exact than a bare file name: when both match,
    # `~/.codex/AGENTS.md` is Codex's file, not every tool's `AGENTS.md`.
    if any(not bare for _, bare in found):
        found = [(row, bare) for row, bare in found if not bare]
    return tuple(row for row, _ in found)


def _unique(tools):
    seen = []
    for tool in tools:
        if tool not in seen:
            seen.append(tool)
    return tuple(seen)


def owners(path_text) -> tuple[str, ...]:
    """The tools whose own pages name this file as theirs."""
    return _unique(row.tool for row in matches(path_text) if not row.compat)


def readers(path_text) -> tuple[str, ...]:
    """The owners, then the tools that say they also read the file as a courtesy."""
    found = matches(path_text)
    return _unique([row.tool for row in found if not row.compat] + [row.tool for row in found if row.compat])


def lookup(path_text):
    """`(tool, kind)` for a location in the table, `("shared", kind)` when several tools own it, else None."""
    found = matches(path_text)
    if not found:
        return None
    own = [row for row in found if not row.compat] or list(found)
    tools = _unique(row.tool for row in own)
    return (tools[0] if len(tools) == 1 else "shared", own[0].kind)
