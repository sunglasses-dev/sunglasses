# What `sunglasses grade` reads

The grade reads the files an AI agent reads, and nothing else in the folder you give it. It does not scan your source code. Unless you pass `--no-machine`, it also asks `sunglasses doctor` and `sunglasses receipts --verify` about this machine; that answer prints in its own block and never changes the letter.

## Which files

A path rule decides, by name, whether a file is an agent file and which of three sections it belongs to:

| Section | What is in it (examples) | How it is graded |
|---|---|---|
| Instruction files and skills | `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.cursor/rules/*`, `.claude/skills/*/SKILL.md` | Five fixed checks, plus one more finding: a plain order to drop the earlier instructions that also hands over a secret or acts without asking. |
| Agent configs | `.claude/settings.json`, hook scripts under `.claude/hooks/` | The scan, plus a few things read from the settings themselves. |
| MCP servers | `.mcp.json`, `.cursor/mcp.json`, `.codex/config.toml` | The scan; the servers' own code is not opened. |

A name is matched the way a case-blind file system reads it, so a twin spelling of an agent file's name (another case, a ligature or a full-width letter) counts as that file. A file whose name no rule names (a `README.md`, for example) is not graded.

## Which folders are left out

Folders named `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `vendor`, `third_party`, `dist` and `build` are not entered. An agent file inside one is named in the report and not graded, and it costs nothing.

A folder you leave out with `--exclude`:

- If it holds an agent file, the file is named and the letter is capped at D.
- If it holds none and could be listed in full, it is named and costs nothing.
- If it could not be listed, or its list was cut, the letter is capped at D.

## What is not followed

- A link to a folder is named and not followed. A link to a file outside the folder is named and left unopened.
- A file that a graded file points at (an import, a link, a line that says "read this too") is not followed. It is graded only when its own name is one the path rules name.
- A file that looks like a pointer file by its first lines is named and not graded.
- A submodule whose folder holds no files here is named, because its agent files were never in this folder.

## Limits on size and time

| Limit | Value |
|---|---|
| Files read in one run | 2,000 |
| One instruction file | read in part up to 2 MiB; past that it is named and capped |
| All files together | 256 MiB |
| A file longer than 64,000 characters | read by a separate process that is stopped after 10 seconds |
| The order check, over all files | 60 seconds |

A check that does not finish on a file is named for that file and that check, the findings it already made stay in the letter, and the letter is capped at D. A letter is never printed without at least one file on which a check or the scan finished.

## What the letter does not cover

The report ends with a list of limits. The main ones: the scan matches known attack patterns, so a new pattern is not seen until it is added; an order spread over several sentences, written in another language, or encoded is not decoded or joined, so the checks can pass it; and the grade says what the scan found in the files it read, not that anything else is safe.

## Where the exit code comes from

See [the exit codes page](grade-exit-codes.md).
