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

## The machine block

Unless you pass `--no-machine`, the grade also asks this machine two things: whether your MCP servers run through the guard (`sunglasses doctor`), and whether your signed log holds (`sunglasses receipts --verify`). The answer is shown in its own block and never changes the letter. It describes this machine on that date only.

## The three commands, in order

1. **Install the licence** that came with your purchase, and the pack file that came with it:
   `sunglasses licence install LICENCE_FILE --pack PACK_FILE`
   Both are checked offline before anything is copied. `sunglasses licence status` says what is installed. A licence that is expired, altered or signed by an unknown key is not installed, and the command says which.
2. **Run the paid report**: `sunglasses grade --report report.json`
   With a licence and a pack installed, the file holds every failed check with its file and line numbers and the fix text, every finding the grade counted (worst first, up to 1000; a count says how many more are not listed), the files it read with their hashes, and the agent files it did not grade. Without a licence and a pack you get the free grade, one plain line saying why, and exit code 4: a run that was asked for a report and wrote none never looks like a clean run. The reason is on standard error. A run that does write the report keeps the exit code the grade would have had (0, 1 for `--fail-below`, 3 for a scan that left something out). To sign it you need your own receipts key once: `pip install "sunglasses[receipts]"`, then `sunglasses receipts init`. Write the fingerprint it prints somewhere other than this machine.
   The report file follows [report-card.schema.json](report-card.schema.json) (JSON Schema 2020-12), for your own tooling. Every member is fixed, and none holds text from your files.
3. **Verify it**: `sunglasses verify report.json --key-fp YOUR_FINGERPRINT`

## Where it runs, and the clock

The paid commands (`sunglasses licence install` and `sunglasses grade --report`) run on macOS and Linux. On Windows they stop with one plain line and write nothing. The free grade is not tested on Windows.

The licence is checked on your computer against its clock, without going online, so keep the clock right; `sunglasses licence status` shows the dates it covers.

## On a build server that starts empty each run

A fresh machine has no licence and no receipts key, so each run installs the licence (`sunglasses licence install LICENCE_FILE --pack PACK_FILE`) before `sunglasses grade --report`. Then the key decides what a person checking the report needs:

- **No key on the machine:** the report is written unsigned, and both the command and the file say so (an `unsigned` member names the reason). `verify` exits 1 on it. A report file is never written over, so after `sunglasses receipts init` run the command again with a new file name, or remove the old file first.
- **A new key every run** (`sunglasses receipts init` in each run): the report is signed, and every run has a new fingerprint. Whoever checks a report needs the fingerprint of that run, passed another way, for example printed in the run's log: `sunglasses verify report.json --key-fp THAT_FINGERPRINT`. Another run's fingerprint exits 1, and no fingerprint exits 3.
- **One key kept between runs** (the `keys` folder of the Sunglasses home, restored before the run from wherever you keep secrets): every report has the same fingerprint, and the person who checks them pins it once.

## Checking someone else's report

`sunglasses verify report.json` needs no licence, no account and no network. It prints five separate checks: the file is well formed, the sentence is the fixed one, the report's content matches the digest written in the attestation, the signature holds, and the key. Exit code 0 means every check holds and the key matches a fingerprint you were given another way (`--key-fp`). Exit code 3 means every check holds but you gave no fingerprint, so who holds the key is not shown. Exit code 1 means a check failed, or you passed `--strict` without `--key-fp` (it says so on its own line). Exit code 2 means the file could not be read, including a tool version that is not a plain version number.

A pass shows the report's content is unchanged since the holder of that key signed it. Any change to the report's content fails this check. Spacing and key order are not content, so a copy that only changes them still passes. It does not show who holds the key, or that the date came from a correct clock.

## If you lose your key

The receipts key is the file `receipt-<16 characters>.ed25519` in the `keys` folder of your Sunglasses home. Only that file signs. Sunglasses keeps no other copy, so nothing it holds can bring the key back.

- **Reports you already signed stay good.** A signed report carries the public half, so `sunglasses verify report.json --key-fp OLD_FINGERPRINT` still passes for anyone who has the old fingerprint.
- **New reports need a new key.** With the key gone, `sunglasses grade --report` still writes the report, unsigned, and says so. Run `sunglasses receipts init` to make a new key. It has a new fingerprint, and the old fingerprint does not match a report signed with it: `verify` exits 1 with `EXPECTED_KEY_MISMATCH`, on purpose.
- **Tell the people who check your reports the new fingerprint**, by a route other than the report. A report that arrives with its own fingerprint proves nothing about who made it.
- If the key file is still there, `sunglasses receipts init` refuses and changes nothing.

Keep the fingerprint somewhere other than this machine, and copy the key file to a place you control. It is the one file here you cannot get again.

## What a licence does not do

- If someone can write into your own paid folder between our last check and the moment the new files are switched on, they can still swap a file.
- If the power is cut while an install is running, run the install again.
- `SUNGLASSES_HOME` must be a plain folder: a path with a link in it, or a `..`, is refused. Use a plain folder.

A licence is not a lock against the owner of the machine; whoever owns the computer can change anything on it.

## Refunds

30 days.
