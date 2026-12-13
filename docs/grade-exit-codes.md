# What the exit code of `sunglasses grade` means

`sunglasses grade` prints a letter and ends with one of four exit codes: 0, 1, 2 or 3. A script or a CI job can act on that number.

The first line of the report says which code applies and why. With `--json` the same facts are in the `exit` member, so a reader of the JSON sees them without the number:

```
"exit": {"code": 3, "floor": null, "below_floor": null, "incomplete": false, "left_out_by_flag": true}
```

- `below_floor` is true or false when you gave `--fail-below`, and null when you did not.
- `incomplete` is true when something in scope went unread and you did not leave it out yourself.
- `left_out_by_flag` is true when `--exclude` left something out.

A 1 can hide a 3 (the letter is below your floor and something went unread too), which is why both facts are always carried.

## The table

| Exit | When |
|---|---|
| 2 | The grade was refused before it started: nothing to grade, a bad option, a path that is not a folder. |
| 1 | You gave `--fail-below LETTER` and the printed letter is below it. |
| 0 | With `--fail-below`: the letter is at or above it, and nothing in scope went unread except what you left out with `--exclude`. Without it: everything in scope was read. |
| 3 | With `--fail-below`: the letter is at or above it, and something in scope went unread that you did not leave out. Without it: anything in scope went unread, whether you left it out or not. The grade is still printed, and the letter is capped. |

A folder the grade never enters (`node_modules` and the like) and an ignore list are named in the report and cost nothing; they do not change the code.

## Each row with a real command

These were run on a small folder with a `CLAUDE.md` and an empty `.mcp.json`. The first line shown is the real first line of the report, with the score, the date, the version and the count of files not graded in the middle of it cut out (shown as `...`).

**2, refused.**

```
sunglasses grade . --fail-below Z
sunglasses grade: --fail-below takes a letter from A to F
```

**1, below the floor.** `extras/` holds an agent file and is left out with `--exclude`, so the letter is capped at D, under the floor of A.

```
sunglasses grade . --exclude extras --fail-below A
Sunglasses grade  D  ...   Exit 1: the letter is below the floor A; nothing went unread except what a flag left out.
```

**0, at or above the floor, only what you left out.** The same folder against a floor of F.

```
sunglasses grade . --exclude extras --fail-below F
Sunglasses grade  D  ...   Exit 0: the letter is at or above the floor F; nothing went unread except what a flag left out.
```

**3, something unread that you did not leave out.** `AGENTS.md` is a link that points at nothing.

```
sunglasses grade . --fail-below F
Sunglasses grade  D  ...   Exit 3: the letter is at or above the floor F; something in scope ... (the line goes on to say it went unread)
```

**3, no floor, something left out by a flag.** Without `--fail-below`, a left-out agent file ends the run with 3 even though you chose it.

```
sunglasses grade . --exclude extras
Sunglasses grade  D  ...   Exit 3: nothing went unread except what a flag left out.
```

**0, no floor, everything read.**

```
sunglasses grade .
Sunglasses grade  A  ...   Exit 0: nothing in scope went unread.
```

## Using it in CI

```
sunglasses grade . --fail-below C
```

- Exit 0: the letter is C or better and nothing was left unread that you did not choose.
- Exit 1: the letter is below C.
- Exit 3: the letter is fine, but part of the folder could not be read; open the report and read the "Not graded" list.
- Exit 2: the grade did not start; the message says why.
