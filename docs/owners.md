# sunglasses owners

A pull request can change what your agent obeys. This shows who is asked first.

Who approves the files your agent obeys or runs? `sunglasses owners` lists them, says which of them `CODEOWNERS` gives an owner, and prints the lines that are missing. It runs nothing from the folder, writes nothing in it and makes no network call.

CODEOWNERS is GitHub's file that names who is asked to review a change.

## What it cannot see

- Not looked for, among other things, in an agent file, a hook or a tool server list: a script named only in words or by bare name, a folder, a name with a space in plain words, a variable path given to a program other than bash, sh, zsh, node, python, npm or make, what a program takes in from inside its own code, what a build or test tool that only a page names would run, and a tool this does not know by name. A line only asks for a review, on a pull request; a push straight to the branch asks nobody.
- A file that no agent file leads to, most source code for example, is not listed. An agent can still open or run it.
- It does not ask GitHub. It cannot tell whether an owner exists, may write, or whether your branch rules require their review.
- Your home folder's settings, a package fetched at start and a remote tool server are outside what it lists.
- It follows 3 steps from an agent file and may not read a very large file whole; it says so when either happens.
- It never says the repository is safe. It counts the files it listed and says who is asked.

## Run it

```
pip install -U sunglasses
sunglasses owners .
```

The `.` is the top folder of the repository; without it, the current folder. Paste each printed block where the output says, at the top or the end of CODEOWNERS, and put a real name where @OWNER stands; a line left as @OWNER owns nothing.

It starts one child process, our own Python, for part of the reading. Exit 2 means no verdict: for one, the folder lies inside a repository and is not its top, matching CODEOWNERS took too long, or the system's temporary folder is inside the folder.

| Option | What it does |
|---|---|
| `--all` | Show every row, and the lines for the places of every agent, not only of those this repository uses |
| `--check` | Exit 1 when a file an agent obeys or runs, or CODEOWNERS itself, has no owner |
| `--places` | Exit 1 when a place where a new agent file can appear has no owner |
| `--strict` | As --check, and also exit 1 when a command or name was not followed, a file was not read whole, or git's index could not be read |

Exit 0: printed. Exit 1: --check, --strict or --places found what that option fails on. Exit 2: no verdict. `--check` also fails when a new CODEOWNERS in an earlier place would replace yours unasked.

## A whole answer

A made-up project: a start hook runs a script that runs another, `CLAUDE.md` names a page and a script, and a tool server starts from a local file. `CODEOWNERS` owns three names.

```
8 files in this repository tell an AI agent what to do, or are run by it. 5 of them have no owner. CODEOWNERS itself has none.

No owner (6):
  .github/CODEOWNERS      says who approves the others
  docs/agent-rules.md     told to read by CLAUDE.md
  scripts/fetch-tools.sh  run by scripts/setup.sh
  scripts/setup.sh        run by .claude/settings.json
  tools/check.sh          run by CLAUDE.md
  tools/orders-server.js  run by .mcp.json

Owned only by a wide line (`*`, `*.json`, a folder) (1):
  .claude/settings.json   starts a hook  -> @maria (line 2: .claude/)

Owned by their own line (2):
  .mcp.json               starts a tool server  -> @maria (line 3: /.mcp.json)
  CLAUDE.md               instructions  -> @maria (line 1: CLAUDE.md)

CODEOWNERS: .github/CODEOWNERS.
  GitHub reads this file in other capitals too (.GitHub/, codeowners), and such a new one can come before yours.
  A line with the name spelled out does not cover those spellings.

What to do: paste the lines below into .github/CODEOWNERS, and put a GitHub name (@maria) or a team where it says @OWNER.

At the TOP of the file, so that your own lines still win:
---------------------------------------------------------------
# new agent files, wherever they appear (keep this part at the top: lower down it takes files from their owners)
.claude-plugin @OWNER
skills @OWNER
/commands @OWNER
CLAUDE.local.md @OWNER
AGENTS.md @OWNER
SKILL.md @OWNER
.mcp.json @OWNER
**/hooks/hooks.json @OWNER
---------------------------------------------------------------

At the END of the file (the last line that matches wins):
---------------------------------------------------------------
/.github/CODEOWNERS @OWNER
/docs/agent-rules.md @OWNER
/scripts/fetch-tools.sh @OWNER
/scripts/setup.sh @OWNER
/tools/check.sh @OWNER
/tools/orders-server.js @OWNER
---------------------------------------------------------------
(45 more places are for agents this repository does not use yet: sunglasses owners --all)

A line only asks, it does not stop anything: a push straight to the branch asks nobody, and a draft is not asked about.
GitHub's documentation says the branch rule 'Require review from Code Owners' holds a merge until an owner approves (apply it to admins too).
Not checked here: that rule, and whether each owner exists and can write.
You work alone? GitHub's documentation says an author cannot approve their own pull request, so these lines are for changes
that come from other people and from bots. Your own are not held by them.

What it does not look for: sunglasses owners --help
Next: paste the lines, then run `sunglasses owners --check`.
5 of 8 files have no owner; 2 owned by their own line, 1 only by a wide line; CODEOWNERS itself has none; 0 commands not followed; 53 places for a new agent file with no owner.
```

## If you work alone

With the code owner review required and no other approval asked for, GitHub did not hold a pull request whose author was the only owner, so `CODEOWNERS` alone does not stop you. The list still helps: it names the files your agent obeys or runs, and what leads to each one.

## What GitHub does with CODEOWNERS

From our runs on a private test repository on December 31, 2026, with one admin account, and the repository's own bot as author. Not shown: whether a pull request by another author is held until an owner approves, a push by an account that is not an admin, and team owners.

| | What GitHub did |
|---|---|
| No branch rule | an admin's push straight to the branch was accepted |
| The branch rule, as documented | GitHub's documentation says 'Require review from Code Owners' holds a merge until an owner approves; our runs did not show a merge held until an approval |
| Code owner review required | an admin's straight push still went through until admins were held too |
| Which copy | the `CODEOWNERS` on the branch the pull request goes into decided, also when the pull request changed that file |
| A draft | asked nobody; it asked when marked ready |
| The author is the only owner, code owner review required, admins held, no other approval asked for | the pull request was not held |
| Two lines match | the last one won, and a later line with no owner took the owner away |
