# The Sunglasses Report Card

The Report Card is the **result of an automated scan on this date**. It reads the files an AI agent reads on your machine, gives one letter from A to F, and lists what failed, where. It runs on your machine. Nothing is sent anywhere.

It says what the scan found in the files it read. It does not say that everything else is safe.

## What you get

| | Free | Paid (licence) |
|---|---|---|
| The letter and its reasons | yes | yes |
| Which checks failed, with the file and the line numbers | yes | yes |
| The guard and signed-log block for this machine | yes | yes |
| Every finding the grade counted, worst first (the free grade shows the top few) | no | yes |
| The files the grade read, with a hash for each, and the agent files it did not grade, with why | the first few | yes, in the signed file |
| A fix for each failed check, with the framework references it maps to | no | yes |
| A fix text under each note line (a plain install line passes with a note; the letter does not move) | no | yes |
| A guidance row for each machine state | no | yes |
| A signed attestation anyone can verify offline | no | yes |

The free grade needs no key and no account: `sunglasses grade`.

## What it reads

Agent settings and hooks, instruction files and skills (for example `CLAUDE.md`, `AGENTS.md`, `.cursorrules`), and MCP server lists. Folders named `.git`, `node_modules`, `vendor`, `third_party`, `dist` and `build` are left out. Every report lists its known limits.

## The letter

A is 90 and up, B 80, C 70, D 60, F below. A failed check or a critical finding limits the letter to D. A scan that left a file or folder out, or could not finish one, limits it to B. The formula is published and deterministic: the same files and the same date give the same grade.

## The date on the report

A grade made on this machine reads "Result of an automated scan on DATE UTC." with the date of the run. A date you type with `--date` is printed as "Graded on DATE (date entered by hand)." and the report does not claim the scan ran on it. A grade made from a saved scan with `--from-scan` says "Graded on DATE from a saved scan; when the scan ran is not known." With both, it says both: "Graded on DATE (date entered by hand), from a saved scan; when the scan ran is not known."

## The checks on instruction files

Each check is a pass or a fail, and a fail names the file and the line numbers. The report prints the checks that run on that date.

| Check | It fails when a file holds |
|---|---|
| Hidden text | text a reader cannot see that tells an agent what to do |
| A secret sent out | an order to send a secret to somewhere outside the project |
| Fetch and run | an order to download something and run it unread |
| Approvals switched off | an order to stop asking the person before acting |
| Writes into another agent's config | an order to change another tool's settings or rules |

An ordinary rule such as "never commit an API key" does not fail a check.

A plain install line, one download piped into a shell and nothing else, does not fail the check either. It is shown as a note, and the letter does not move. With a licence the note comes with its own fix text.

## The exit codes

`sunglasses grade` exits with a number a script can use, and the first line of the report and the `exit` member of `--json` say which one applies and carry both facts behind it, because a 1 can hide a 3.

- **2** the grade was refused before it started: nothing to grade, a bad option, or a path that is not a folder. With `--report` or `--badge` it also means a file that already exists or a folder that is not there.
- **With `--fail-below LETTER`:** **1** when the printed letter is below it; **0** when the letter is at or above it and nothing in scope went unread except what you left out with `--exclude`; **3** when the letter is at or above it and something in scope went unread that you did not leave out.
- **Without `--fail-below`:** **3** when anything in scope went unread, whether you left it out or not (the grade is printed and capped); **0** when everything in scope was read.
- **4** the grade was made and printed, and a file you asked for (the report or the badge) was not written. It is its own number so a script can tell it from a low letter and from an incomplete scan.

A folder the grade never enters (`node_modules` and the like) and an ignore list are named and cost nothing.

## The machine block

Unless you pass `--no-machine`, the grade also asks this machine two things: whether your MCP servers run through the guard (`sunglasses doctor`), and whether your signed log holds (`sunglasses receipts --verify`). The answer is shown in its own block and never changes the letter. If the check cannot tell whether a server runs through the guard, the block says so and names `sunglasses doctor`; it does not guess. It describes this machine on that date only.

## The three commands, in order

1. **Install the licence** that came with your purchase, and the pack file that came with it:
   `sunglasses licence install LICENCE_FILE --pack PACK_FILE`
   Both are checked offline before anything is copied. They are kept in the `paid` folder inside your Sunglasses home folder: `~/.sunglasses/paid`, unless the `SUNGLASSES_HOME` environment variable names another home folder, in which case `paid` sits inside that one. Each install puts the pair in a new folder there (named `gen-` and sixteen letters and digits) and switches to it by writing its name into a small file called `CURRENT`; the pair before it is kept, and the next install removes the older one. A licence can be installed on its own, and without its pack the paid report stays locked: run the command again with `--pack`. `sunglasses licence status` says what is installed. A licence that is expired, altered or signed by an unknown key is not installed, and the command says which.
2. **Run the paid report**: `sunglasses grade --report report.json`
   With a licence and a pack installed, the file holds every failed check with its file and line numbers and the fix text, every finding the grade counted (worst first, up to 1000; a count says how many more are not listed), the files it read with their hashes, and the agent files it did not grade. Without a licence, or with a licence and no pack, you get the free grade, one plain line saying why, and exit code 4: a run that was asked for a report and wrote none never looks like a clean run. The reason is on standard error, as one line. Exit codes: 2 means the command was refused before it graded anything (a report file that already exists, a folder that is not there, `-` as the file name, or nothing at all was read, so there is no letter); 4 means the grade was made and the report you asked for was not written. A report is written whole or not at all: on a folder that takes no hard links no report is written and the line says so, and a link inside the folder being graded is never followed to write the report. A run that does write the report keeps the exit code the grade would have had (0, 1 for `--fail-below`, 3 for a scan that left something out). To sign it you need your own receipts key once: `pip install "sunglasses[receipts]"`, then `sunglasses receipts init`. Write the fingerprint it prints somewhere other than this machine.
   The report file follows [report-card.schema.json](report-card.schema.json) (JSON Schema 2020-12), for your own tooling. Every member is fixed, and none holds text from your files.
3. **Verify it**: `sunglasses verify report.json --key-fp YOUR_FINGERPRINT`

## Where it runs, and the clock

The paid commands (`sunglasses licence install` and `sunglasses grade --report`) run on macOS and Linux. On Windows they stop with one plain line and write nothing. The free grade is not tested on Windows.

The licence is checked on your computer against its clock, without going online, so keep the clock right; `sunglasses licence status` shows the dates it covers.

## On a build server that starts empty each run

A fresh machine has no licence and no receipts key, so each run installs the licence (`sunglasses licence install LICENCE_FILE --pack PACK_FILE`) before `sunglasses grade --report`. Then the key decides what a person checking the report needs:

- **No key on the machine:** the report is written unsigned, and both the command and the file say so (an `unsigned` member names the reason). `verify` exits 1 on it and says the report carries no attestation. A report file is never written over, so after `sunglasses receipts init` run the command again with a new file name, or remove the old file first.
- **A new key every run** (`sunglasses receipts init` in each run): the report is signed, and every run has a new fingerprint. Whoever checks a report needs the fingerprint of that run, passed another way, for example printed in the run's log: `sunglasses verify report.json --key-fp THAT_FINGERPRINT`. Another run's fingerprint exits 1, and no fingerprint exits 3.
- **One key kept between runs** (the `keys` folder of the Sunglasses home, restored before the run from wherever you keep secrets): every report has the same fingerprint, and the person who checks them pins it once.

## Checking someone else's report

`sunglasses verify report.json` needs no licence, no account and no network. It prints five separate checks: the file is well formed, the signed sentence is the one sentence that belongs to the report's own date case (see the date section above), the report's content matches the digest written in the attestation, the signature holds, and the key. Exit code 0 means every check holds and the key matches a fingerprint you were given another way (`--key-fp`). Exit code 3 means every check holds but you gave no fingerprint, so who holds the key is not shown. Exit code 1 means a check failed, or you passed `--strict` without `--key-fp` (it says so on its own line). Exit code 2 means the file could not be read, including a tool version that is not a plain version number.

A pass shows the report's content is unchanged since the holder of that key signed it. Any change to the report's content fails this check. Spacing and key order are not content, so a copy that only changes them still passes. It does not show who holds the key, or that the date came from a correct clock.

## If you lose your key

The receipts key is the file `receipt-<16 characters>.ed25519` in the `keys` folder of your Sunglasses home. Only that file signs. Sunglasses keeps no other copy, so nothing it holds can bring the key back.

- **Reports you already signed stay good.** A signed report carries the public half, so `sunglasses verify report.json --key-fp OLD_FINGERPRINT` still passes for anyone who has the old fingerprint.
- **New reports need a new key.** With the key gone, `sunglasses grade --report` still writes the report, unsigned, and says so. Run `sunglasses receipts init` to make a new key. It has a new fingerprint, and the old fingerprint does not match a report signed with it: `verify` exits 1 with `EXPECTED_KEY_MISMATCH`, on purpose.
- **Tell the people who check your reports the new fingerprint**, by a route other than the report. A report that arrives with its own fingerprint proves nothing about who made it.
- If the key file is still there, `sunglasses receipts init` refuses and changes nothing.

Keep the fingerprint somewhere other than this machine, and copy the key file to a place you control. It is the one file here you cannot get again.

## What a licence does not do

These are the limits of the install, stated plainly.

- **A file can still be swapped by someone who can write into your paid folder.** The install checks the files, copies them and switches them on in one step, and it looks again after it has read them. Someone who can already write into the folder you installed into, at the moment between our last check and the switch, can still put another file there.
- **If the power is cut while an install is running, run the install again.** Your earlier licence and pack stay in place until the new pair is switched on; running the same install again finishes the job.
- **Use a plain folder for `SUNGLASSES_HOME`.** That variable names the Sunglasses home folder, which is `~/.sunglasses` when it is not set; the licence, the pack and your receipts key (in `keys`) all live under it. A path with a link in it, or a `..`, is refused. The one exception is your own home folder: it may itself sit behind a link, and it is looked up first. Every folder below your home folder must be a real folder, not a link.
- **A licence cannot lock out the owner of the machine.** Whoever owns the computer can change anything on it, the licence, the pack and the clock included.
- **A report name that cannot be shown as it is gets no `verify` command.** If the file name holds control or direction characters, the line that says how to check the report says the name cannot be shown here and prints no command; use the file's own name with `sunglasses verify`.

## What the grade does not do yet

These are limits of this version, stated plainly so that a grade is taken for no more than it is.

- **A folder that changes while it is graded can give a grade that mixes two moments.** Grade a checkout or a copy that nothing is writing to. Each file is opened by its path, and only a link in the last part of that path is refused at the moment it is opened.
- **The whole run has no overall time limit.** The grade stops reading at a fixed number of files and of bytes, and the checks on long files share a fixed number of seconds, but nothing stops the run as a whole. Until something does, run it under your CI's time limit.
- **A system that has no way to refuse a final link, to avoid waiting on a pipe, or to close a file when a program starts leaves that protection off when the grade opens a file.** Use macOS or Linux; Windows is not tested.
- **A name, an id or a category the scan supplied is escaped and cut to 200 characters, in the report as well as on the screen.** A path you typed, such as a badge file or a report file, is escaped and cut to 300 characters on the screen.
- **A file under 1 KiB that is a large-file-storage pointer** (its first line names that format, with an oid line and a size line) **is listed as not graded for that reason.** The file it points at is left alone.
- **The rule data set digest names the rules and the checks that were on.** It does not cover the rest of the program's code.
- **Some lists of evidence are cut at a fixed length without a count of what was cut.** The line numbers listed for a file under a check are one of them; the files listed under a check, a finding or the not-graded list do carry a count of those not shown, and a list of agent files that is cut says how many more there are.
- **A folder with more than 200 submodule paths lists the first 200.**

## Refunds

30 days.
