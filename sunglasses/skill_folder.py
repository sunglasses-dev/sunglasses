"""Is a folder an agent's skill folder? One answer, for the grade and the scan."""
import functools
import os

# places whose own subfolders are read at any depth, whatever they are called
OTHER_PLACES = frozenset({"commands", "agents", "hooks", "rules", "prompts"})
PAGE = "skill.md"
# the folders a tool installs packages under: one list, for the grade and the scan
PACKAGE_FOLDERS = frozenset({"node_modules", ".venv", "venv", ".env", ".tox"})


# the folders of the tools whose own `skills` folder is an agent's; any other folder with a dot is an ordinary one that may be called anything
TOOL_FOLDERS = frozenset({
    ".agent", ".agents", ".aider", ".amazonq", ".amp", ".augment", ".claude", ".cline", ".clinerules", ".codebuddy", ".codeium", ".codex", ".continue",
    ".copilot", ".crush", ".cursor", ".devin", ".factory", ".gemini", ".github", ".goose", ".grok", ".hermes", ".iflow", ".junie", ".kilocode", ".kimi",
    ".kiro", ".openclaw", ".opencode", ".openhands", ".pi", ".qoder", ".qwen", ".roo", ".trae", ".vibe", ".vscode", ".warp", ".windsurf", ".zed", ".zencoder"})


def in_a_skills_folder(parts):
    """True when the folder (its parts) sits inside a skill folder of a tool: a folder called `skills` with no commands, agents, hooks, rules
    or prompts folder above it. A folder that is only called skills inside one of those places is a folder of that place, not a skill folder,
    so both layouts of a command folder are read the same."""
    low = [p.lower() for p in parts]
    return any(low[i - 1] == "skills" and not OTHER_PLACES.intersection(low[:i - 1]) for i in range(1, len(parts)))


def holds_a_page(folder):
    """True when the folder itself holds a skill's page, `SKILL.md` in any case, as a file or a link."""
    try:
        with os.scandir(folder) as entries:
            return any(e.name.lower() == PAGE and not e.is_dir(follow_symlinks=False) for e in entries)
    except OSError:
        return False


def page_reader(root):
    """`has_page(parts)` for one walk of one tree: each folder is listed once, however many files of the walk lie below it."""
    look = functools.lru_cache(maxsize=None)(lambda key: holds_a_page(os.path.join(root, *key)))
    return lambda parts: look(tuple(parts))


def _where_tools_look(parts):
    """True when the `skills` folder above is at the top of the tree, right under a tool's own folder (`.claude/skills`) or a plugin's
    (`plugins/<name>/skills`). An application's folder that is only called skills, deeper in its code, is not a place an agent loads skills from."""
    low = [p.lower() for p in parts]
    return any(low[i] == "skills" and (i == 0 or low[i - 1] in TOOL_FOLDERS or i > 1 and low[i - 2] == "plugins") for i in range(len(low) - 1))


def is_skill_folder(parts, has_page):
    """True when the folder with these `parts` (from the top of the tree that is read; an empty list is the top) is an agent's skill folder or lies
    inside one: it sits under a skills folder where tools look for one, or it or a folder above it holds a skill's page. `has_page(parts)` answers
    that for one folder. The second half covers a project that is itself one skill, and a skills folder that stands anywhere else."""
    return in_a_skills_folder(parts) and _where_tools_look(parts) or any(has_page(parts[:n]) for n in range(len(parts), -1, -1))
