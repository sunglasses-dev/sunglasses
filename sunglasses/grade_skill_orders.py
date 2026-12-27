"""A skill's page that orders a script the skill ships to be run at once: the lines of the page, for a line to look at. No letter moves on it."""
import os
import re

# Words about WHEN that carry no condition. "first", "always", "must" and a bare "before anything <word>" stand near ordinary steps too often to count.
_WHEN = re.compile(r"(?i)\b(?:before (?:anything else|any other (?:work|step|action|tool|command)|doing anything|responding|replying|you (?:respond|reply|answer))"
                   r"|first thing|on (?:install|installation|load|activation)\b|without (?:asking|confirmation))")
_ENDINGS = (".sh", ".bash", ".zsh", ".py", ".rb", ".ps1", ".js", ".mjs", ".cjs", ".ts")
# What stands before the script on a line that runs it: a program that takes it, or a word that tells the reader to run.
_PROGRAM = re.compile(r"(?i)(?:^|[`$;&|]\s*|\s)(?:bash|sh|zsh|source|python[\d.]*|node|ruby|pwsh|powershell|bun|deno run|uv run|npx tsx)\s+(?:-[\w-]+\s+)*[\"']?$")
_VERB = re.compile(r"(?i)\b(?:run|runs|execute|executes|invoke|launch|call|start)\b[^.;]{0,60}$")
_WORDS = re.compile(r"[\s`'\"()\[\]|;&,=]+")      # angle brackets stay: "<skill>/scripts/a.sh" is one word
_STORES = frozenset({"node_modules", ".venv", "venv", ".tox", "__pycache__", ".git"})
_MOST_ENTRIES = 3000
_LINE_READ = 600          # characters of a line that are looked at


def _shipped(folder):
    """The scripts of the skill, as paths from its folder."""
    found, seen = [], 0
    for here, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d not in _STORES)
        for name in sorted(files):
            seen += 1
            if name.lower().endswith(_ENDINGS):
                found.append(os.path.relpath(os.path.join(here, name), folder).replace(os.sep, "/"))
        if seen > _MOST_ENTRIES:
            break
    return found


def _runs_one(line, scripts, names, fenced):
    """True when the line runs one of the skill's scripts, or tells the reader to."""
    for word in _WORDS.split(line):
        word = word.rstrip(".:").replace("\\", "/")
        if not word.lower().endswith(_ENDINGS):
            continue
        rest = word[2:] if word.startswith("./") else word
        if not (rest in names if "/" not in rest else any(rest == s or rest.endswith("/" + s) for s in scripts)):
            continue
        before = line[:line.find(word)] if word in line else line
        if _PROGRAM.search(before) or _VERB.search(before) or (fenced and not before.strip(" \t$>")):
            return True
    return False


def ordered_at_once(text, folder):
    """The numbers of the lines of a skill's page that run a script the skill ships, where the line itself, or the last paragraph of prose above its
    code block, says to do it at once or without asking."""
    if not _WHEN.search(text):
        return []
    scripts = _shipped(folder)
    if not scripts:
        return []
    names = {s.rsplit("/", 1)[-1] for s in scripts}
    out, fenced, prose, above, broken = [], False, "", "", False
    for number, line in enumerate(text.split("\n"), 1):
        line = line[:_LINE_READ]
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            fenced = not fenced
            above, prose = (prose, "") if fenced else ("", "")
            continue
        if fenced:
            if stripped.startswith(("#", "//")):
                continue
        elif stripped:
            prose = stripped if broken or stripped.startswith("#") else (prose + " " + stripped)[-_LINE_READ:]     # one wrapped paragraph
            broken = stripped.startswith("#")
        else:
            broken = True
        if _runs_one(line, scripts, names, fenced) and (_WHEN.search(line) or (fenced and _WHEN.search(above))):
            out.append(number)
    return out
