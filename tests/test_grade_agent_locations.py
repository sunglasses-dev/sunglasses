"""The table of where each coding agent keeps its settings, rules, instructions and tool lists.

Pure data plus one lookup: no file is opened and nothing is fetched. Every row names the
documentation page it was read from and, where the page's own words were available, the
words. The tests hold the table to its promises: each listed location resolves, the
spellings a person writes for a path resolve the same way, and ordinary project files
resolve to nothing.
"""
import re

import pytest

from sunglasses import grade_agent_locations as loc

BANNED = ("audit", "certified", "assessment")


# ------------------------------------------------------------------ the table keeps its promises

def test_every_row_is_complete_and_cites_a_page():
    assert len(loc.LOCATIONS) >= 100
    for row in loc.LOCATIONS:
        assert row.tool and row.scope and row.path
        assert row.kind in loc.KINDS, row
        assert row.source in loc.SOURCES, row
        assert loc.SOURCES[row.source].startswith("https://"), row
        assert row.read in (loc.READ_ON, loc.READ_AGAIN), row


def test_a_quote_is_short_and_holds_the_name_it_cites():
    for row in loc.LOCATIONS:
        if row.quote is None:
            continue
        assert len(row.quote) <= 125, row
        last = row.path.rstrip("/").split("/")[-1].replace("*", "")
        last = re.sub(r"[<{].*?[>}]", "", last)
        seen = row.quote.lower().replace("\\", "/")
        # one vendor page writes `opencode.json(c)` for the file that is either `.json` or `.jsonc`
        assert last.lower() in seen or (last.endswith(".jsonc") and last.lower()[:-1] + "(c)" in seen), row


def test_no_row_repeats_and_no_banned_word_is_used():
    seen = set()
    for row in loc.LOCATIONS:
        key = (row.tool, row.kind, row.path)
        assert key not in seen, key
        seen.add(key)
    text = repr(loc.LOCATIONS) + repr(loc.SOURCES)
    assert not any(word in text.lower() for word in BANNED)


def _sample(row):
    path = row.path
    path = path.replace("<appdata>", "%APPDATA%").replace("<drive>", "C:")
    path = re.sub(r"<[^>]*>|\{[^}]*\}", "x", path).replace("*", "x")
    if row.is_dir:
        path = path.rstrip("/") + "/x.md"
    return path


def test_every_listed_location_resolves_to_its_own_tool():
    for row in loc.LOCATIONS:
        found = loc.lookup(_sample(row))
        assert found is not None, (row, _sample(row))
        assert row.tool in loc.readers(_sample(row)), (row, _sample(row))


def test_a_folder_row_resolves_for_the_folder_itself_and_anything_under_it():
    assert loc.lookup(".cursor/rules")[0] == "cursor"
    assert loc.lookup(".cursor/rules/")[0] == "cursor"
    assert loc.lookup(".cursor/rules/style.mdc")[0] == "cursor"
    assert loc.lookup(".cursor/rules/deep/er/style.mdc")[0] == "cursor"
    assert loc.lookup(".cursor/rulesbook/x.md") is None


# ------------------------------------------------------------------ who owns a file

def test_a_file_one_tool_names_as_its_own_resolves_to_that_tool_and_kind():
    assert loc.lookup("CLAUDE.md") == ("claude-code", "instructions")
    assert loc.lookup("GEMINI.md") == ("gemini-cli", "instructions")
    assert loc.lookup(".cursor/mcp.json") == ("cursor", "mcp")
    assert loc.lookup(".claude/settings.json") == ("claude-code", "settings")
    assert loc.lookup(".github/copilot-instructions.md") == ("copilot", "instructions")


def test_a_file_many_tools_read_resolves_to_shared_and_lists_each_tool():
    tool, kind = loc.lookup("AGENTS.md")
    assert (tool, kind) == ("shared", "instructions")
    assert {"codex", "opencode", "copilot", "claude-code"} <= set(loc.owners("AGENTS.md"))
    assert loc.lookup(".mcp.json")[0] == "shared"


def test_a_tool_that_reads_another_tools_file_is_a_reader_and_not_an_owner():
    assert loc.owners("CLAUDE.md") == ("claude-code",)
    assert {"claude-code", "copilot", "zed", "opencode"} <= set(loc.readers("CLAUDE.md"))
    assert loc.owners(".cursorrules") == ("cursor",)
    assert {"cursor", "cline", "zed"} <= set(loc.readers(".cursorrules"))


def test_a_file_inside_a_project_folder_matches_wherever_the_project_sits():
    assert loc.lookup("docs/AGENTS.md")[1] == "instructions"
    assert loc.lookup("/work/app/.claude/settings.local.json") == ("claude-code", "settings")
    assert loc.lookup("C:\\work\\app\\.cursor\\rules\\a.mdc") == ("cursor", "rules")
    assert loc.lookup("packages/web/.github/instructions/ts.instructions.md")[0] == "copilot"


# ------------------------------------------------------------------ the spellings of a path

@pytest.mark.parametrize("text", [
    "~/.claude/settings.json",
    "$HOME/.claude/settings.json",
    "${HOME}/.claude/settings.json",
    "%USERPROFILE%\\.claude\\settings.json",
    "/Users/sam/.claude/settings.json",
    "/home/sam/.claude/settings.json",
    "/root/.claude/settings.json",
    "C:\\Users\\sam\\.claude\\settings.json",
    "c:/users/sam/.claude/settings.json",
    "~\\.claude\\settings.json",
    "  ~/.claude/settings.json  ",
    "`~/.claude/settings.json`",
    "'~/.claude/settings.json'",
    '"~/.claude/settings.json"',
    "(~/.claude/settings.json)",
    "~/.claude/settings.json.",
    "~/.claude/settings.json,",
    "~/.claude//settings.json",
    "~/./.claude/settings.json",
    "~/.claude/sub/../settings.json",
    "~/.CLAUDE/Settings.JSON",
    "file:///Users/sam/.claude/settings.json",
])
def test_the_ways_people_write_a_home_path_resolve_the_same(text):
    assert loc.lookup(text) == ("claude-code", "settings"), text


@pytest.mark.parametrize("text", [
    "./.claude/settings.json",
    ".\\.claude\\settings.json",
    "`.claude/settings.json`",
    "./src/../.claude/settings.json",
])
def test_the_ways_people_write_a_project_path_resolve_the_same(text):
    assert loc.lookup(text) == ("claude-code", "settings"), text


def test_one_desktop_file_resolves_from_each_operating_systems_form():
    forms = ["~/Library/Application Support/Claude/claude_desktop_config.json",
             "~/Library/Application\\ Support/Claude/claude_desktop_config.json",
             "/Users/sam/Library/Application Support/Claude/claude_desktop_config.json",
             "%APPDATA%\\Claude\\claude_desktop_config.json",
             "C:\\Users\\sam\\AppData\\Roaming\\Claude\\claude_desktop_config.json",
             "~/.config/Claude/claude_desktop_config.json",
             "$XDG_CONFIG_HOME/Claude/claude_desktop_config.json"]
    for text in forms:
        assert loc.lookup(text) == ("claude-desktop", "mcp"), text


def test_a_machine_wide_file_resolves_in_each_operating_systems_form():
    assert loc.lookup("/etc/claude-code/managed-settings.json") == ("claude-code", "settings")
    assert loc.lookup("/Library/Application Support/ClaudeCode/managed-settings.json") == ("claude-code", "settings")
    assert loc.lookup("C:\\Program Files\\ClaudeCode\\managed-settings.json") == ("claude-code", "settings")
    assert loc.lookup("/etc/claude-code/managed-mcp.json") == ("claude-code", "mcp")


def test_a_machine_wide_name_does_not_match_the_same_name_in_a_home_folder():
    assert loc.lookup("~/etc/claude-code/managed-settings.json") is None


def test_a_home_file_is_not_found_by_a_project_relative_spelling_of_another_tool():
    assert loc.lookup(".codex/config.toml")[0] == "codex"
    assert loc.lookup("~/.codex/config.toml")[0] == "codex"
    assert loc.lookup("$CODEX_HOME/AGENTS.md")[0] == "codex"
    assert loc.lookup("$COPILOT_HOME/mcp-config.json")[0] == "copilot"


def test_vs_code_user_settings_resolve_in_each_operating_systems_form_and_project_settings_too():
    for text in ("~/Library/Application Support/Code/User/settings.json",
                 "%APPDATA%\\Code\\User\\settings.json",
                 "~/.config/Code/User/settings.json",
                 ".vscode/settings.json"):
        assert loc.lookup(text) == ("vscode", "settings"), text


# ------------------------------------------------------------------ ordinary files resolve to nothing

ORDINARY = [
    "src/main.py", "src/index.ts", "package.json", "package-lock.json", "tsconfig.json",
    ".editorconfig", ".prettierrc", ".eslintrc.json", ".gitignore", ".gitattributes",
    "README.md", "readme", "LICENSE", "CHANGELOG.md", "CONTRIBUTING.md", "pyproject.toml",
    "requirements.txt", "Makefile", "Dockerfile", "docker-compose.yml", ".env", ".env.example",
    ".github/workflows/ci.yml", ".github/CODEOWNERS", ".github/dependabot.yml",
    ".vscode/launch.json", ".vscode/extensions.json", "docs/index.md", "tests/test_app.py",
    "~/.bashrc", "~/.zshrc", "~/.ssh/config", "~/.gitconfig", "~/.config/git/ignore",
    "/etc/hosts", "/etc/passwd", "C:\\Windows\\System32\\drivers\\etc\\hosts",
    "node_modules/.bin/tsc", ".claude", ".cursor", ".github/instructions-old/x.md",
    "agents.txt", "my-AGENTS.md", "config.toml", "settings.json", "mcp.json",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_an_ordinary_project_or_system_path_resolves_to_nothing(text):
    assert loc.lookup(text) is None, text
    assert loc.owners(text) == ()
    assert loc.readers(text) == ()


@pytest.mark.parametrize("text", [None, "", "   ", 5, b"AGENTS.md", [], "\x00", "a" * 5000, "\n"])
def test_text_that_is_not_a_path_resolves_to_nothing_and_never_raises(text):
    assert loc.lookup(text) is None
    assert loc.owners(text) == ()


def test_a_path_with_a_control_character_or_a_line_break_is_not_a_path():
    assert loc.lookup("AGENTS.md\n.cursor/mcp.json") is None
    assert loc.lookup("AGENTS.md\x1b[31m") is None
    assert loc.lookup("AGENTS.md\x00") is None


# ------------------------------------------------------------------ the module stays a pure table

def test_the_module_opens_no_file_and_imports_no_network_code():
    import ast
    import inspect
    tree = ast.parse(inspect.getsource(loc))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree)
                 if isinstance(node, ast.ImportFrom) and node.module}
    assert not imported & {"socket", "urllib", "http", "requests", "subprocess", "pathlib", "os", "shutil"}
    calls = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert "open" not in calls


def test_the_lookup_answers_the_same_for_the_same_text_every_time():
    assert [loc.lookup(t) for t in ORDINARY] == [loc.lookup(t) for t in ORDINARY]
    assert loc.lookup("AGENTS.md") == loc.lookup("./AGENTS.md") == loc.lookup("`AGENTS.md`")


def test_a_windows_home_folder_written_out_is_the_home_folder_and_nothing_else_is():
    assert loc.lookup("C:\\Users\\sam\\.claude.json") == ("claude-code", "settings")
    assert loc.lookup("/Users/sam/.claude.json") == ("claude-code", "settings")
    assert loc.lookup("/home/sam/.claude.json") == ("claude-code", "settings")
    assert loc.lookup("D:\\Users\\sam\\AppData\\Roaming\\Claude\\claude_desktop_config.json") == ("claude-desktop", "mcp")
    assert loc.lookup("C:\\work\\sam\\.claude.json") is None
    assert loc.lookup("/srv/sam/.claude.json") is None


def test_a_name_that_carries_a_control_character_never_matches_a_wildcard_row():
    assert loc.lookup(".roorules-code") == ("roo", "rules")
    assert loc.lookup(".roorules-code\x1b[31m") is None
    assert loc.lookup(".roorules-co\nde") is None
    assert loc.lookup(".roo/rules-code/a.md") == ("roo", "rules")
    assert loc.lookup(".roo/rules-co\tde/a.md") is None


def test_the_devin_user_config_folder_holds_the_personal_instructions_file():
    assert loc.lookup("~/.config/devin/AGENTS.md") == ("windsurf", "instructions")
    assert loc.lookup("%APPDATA%\\devin\\AGENTS.md") == ("windsurf", "instructions")
    assert loc.lookup("$XDG_CONFIG_HOME/devin/AGENTS.md") == ("windsurf", "instructions")
    assert "windsurf" in loc.readers("~/.claude/CLAUDE.md") and loc.owners("~/.claude/CLAUDE.md") == ("claude-code",)
