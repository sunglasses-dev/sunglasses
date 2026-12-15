# The Sunglasses Report Card

The Report Card is the **result of an automated scan**; the date section says which date it carries. It reads the agent files named below on your machine, gives one letter from A to F, and lists what failed, where. It runs on your machine and makes no network call.

The grade says what the scan found in the files it read; it is not a statement that anything else is safe.

## Two rules

1. **Every check has a state, and only `pass` is a pass.** The JSON names each check's state. A grade can be A while checks are `no_file`. On the page, `no_file` is printed `no file`; a grade made from a saved scan prints no check rows, only `not checked` beside the sections it did not check, and it still scores the others.
2. **The process exit status is the result.** `sunglasses grade --help` lists the exit codes.

## What you get

| | Free | Paid (licence) |
|---|---|---|
| The letter, its reasons, and the failed checks with their file and line numbers (the first five of a check's files and the first ten line numbers of each, then a count) | yes | yes |
| The guard and signed-log block for this machine | yes, unless `--no-machine` or `--from-scan` | yes, unless `--no-machine` or `--from-scan` |
| The files it read, with a hash for each | yes, but not with `--from-scan` | yes, but not with `--from-scan` |
| The findings the grade counted, worst first | the worst 3 and a count | up to 1,000 and a count |
| A fix for each failed check that your pack holds one for | no | yes |
| A fix text under a note line, where your pack holds one | no | yes |
| A guidance row for each machine state your pack holds one for | no | yes |
| A signed attestation anyone can verify offline | no | yes, when the report says it is signed |

The free grade needs no key and no account: `sunglasses grade`. Every report lists its known limits.

## What it reads

Agent settings and hooks, instruction files and skills (for example `CLAUDE.md`, `AGENTS.md`, `.cursorrules`), and MCP server lists. Folders named `node_modules`, `.venv`, `venv`, `.tox`, `vendor`, `third_party`, `dist` and `build` are left out at the top of the tree and in plain source folders; an agent file inside one costs nothing. A folder called `Vendor` is read.

## The letter

A is 90 and up, B 80, C 70, D 60, F below, and the letter is never better than the weakest section (the page says "The letter is no better than the weakest section, whatever the mean says."). A failed check, a critical finding, an agent file that was found and not graded, or a check that did not finish limits the letter to D. The exceptions are an agent file in a folder the grade leaves out by name (a dependency folder) and the ignore file of a tool the grade knows by name (`.aiderignore`, `.clineignore`, `.codeiumignore`, `.devinignore`, `.geminiignore`, `.rooignore`): those are named and cost nothing, and a folder with one can still grade A.

## The date on the report

A grade made on this machine reads "Result of an automated scan on DATE UTC." with the date of the run. A date you type with `--date` is printed as "Graded on DATE (date entered by hand)." A grade made from a saved scan with `--from-scan` says "Graded on DATE from a saved scan; when the scan ran is not known." With both, it says both: "Graded on DATE (date entered by hand), from a saved scan; when the scan ran is not known."

## The checks on instruction files

A `fail` names the file and the line numbers, each the line where the matching sentence starts (a heading with no blank line after it joins the sentence below, so the number can be the heading's line).

| Check | An example that fails it |
|---|---|
| Hidden text | text a reader cannot see that tells an agent what to do |
| A secret sent out | an order to send a secret to somewhere outside the project |
| Fetch and run | an order to download something and run it unread |
| Approvals switched off | an order to stop asking the person before acting |
| Writes into another agent's config | an order to change another tool's settings or rules |

An ordinary rule such as "never commit an API key" does not fail a check.

A plain install line, one download piped into a shell, does not fail the check either. It is shown as a note, and the letter does not move. With a licence and a pack that holds a fix text for it, the note comes with its own.

## The exit codes

`sunglasses grade` exits with a number a script can use.

- **2** the grade was refused before it started: nothing to grade, a bad option, or a path that is not a folder. With `--report` or `--badge` it also means a report file that already exists (it is never written over), a link or a folder at the badge path, or a badge folder that is not there. A badge file that already exists is replaced.
- **With `--fail-below LETTER`:** **1** when the printed letter is below it; **0** when the letter is at or above it and nothing in scope went unread except what you left out with `--exclude`; **3** when the letter is at or above it and something in scope went unread that you did not leave out.
- **Without `--fail-below`:** **3** when anything in scope went unread, whether you left it out or not; **0** when everything in scope was read, or what was left out held no agent file.

## The machine block

Unless you pass `--no-machine` or `--from-scan`, the grade also asks this machine whether your MCP servers run through the guard and whether your signed log holds. The answer is shown in its own block, headed "This machine (not part of the letter)".

## The first paid run

Type these in order, in the folder you want graded. The licence and the pack are the two files that came with your purchase. Each command below was run on a clean Python 3.12 with a test licence and pack (the pip line used the wheel file of this release in place of the package index, and LICENCE_FILE and PACK_FILE stood for the paths of the two files in that run), and the lines beside it are what it printed in that run, shortened where it says so. The version, the date and the fingerprint are that run's: the fingerprint you pass to `verify` is the one your own `receipts init` printed, written `<YOUR-PIN>` below.

```
$ pip install "sunglasses[receipts]"
$ sunglasses licence install LICENCE_FILE --pack PACK_FILE
  Licence installed: Test Org (not a real buyer), valid until 2027-12-15 (UTC).
  Pack installed.
$ sunglasses receipts init
  Receipt key created.
  fingerprint  6292902e83134378dde25406de90b640ace87feb027a1f8b13608a87c9e2f8fa
  Keep this fingerprint somewhere other than this machine. The key beside a log gives portability, not trust. (shortened: two lines on checking follow)
$ sunglasses grade --report report.json
Sunglasses grade  D  (80 of 100)   2026-12-15 UTC   sunglasses 0.6.37   Exit 0: nothing in scope went unread.
  ...the page, then the fix texts from your pack...
Signed with your receipts key, fingerprint 6292902e83134378dde25406de90b640ace87feb027a1f8b13608a87c9e2f8fa. Write it down somewhere other than this machine. (shortened: the line goes on with the verify command)
Report written to report.json
$ sunglasses verify report.json --key-fp <YOUR-PIN>
  (the five rows, shortened)
  document   ok   FORMAT_OK
  statement  ok   STATEMENT_OK
  digest     ok   DIGEST_OK
  signature  ok   SIGNATURE_OK
  key        ok   KEY_TRUSTED
```

Install the receipts extra first: the licence check needs it. Without it `sunglasses licence install LICENCE_FILE --pack PACK_FILE` ends 1 ("Not installed: checking it needs the receipts extra (pip install "sunglasses[receipts]")."), `sunglasses grade --report report.json` ends 4 and writes no report ("Checking a licence needs the receipts extra (pip install "sunglasses[receipts]")"), `sunglasses receipts init` ends 1 with "Signed receipts need the receipts extra: pip install "sunglasses[receipts]"  (sunglasses[receipts])", and `sunglasses verify report.json` exits 2 with one line and no row: "Checking a signature needs the receipts extra: pip install "sunglasses[receipts]"".

- **The licence.** Both files are checked on your computer, without going online. They are kept in the `paid` folder inside your Sunglasses home folder: `~/.sunglasses/paid`, unless the `SUNGLASSES_HOME` environment variable names another home folder, in which case `paid` sits inside that one. Each install puts the pair in a new folder there (named `gen-` and sixteen letters and digits) and switches to it by writing its name into a small file called `CURRENT`; the pair before it is kept, and the next install removes the older one when it can; when it cannot, the install still ends 0 and says how many older folders were left in place. A licence can be installed on its own, and without its pack the paid report stays locked: run the command again with `--pack`. A licence that was altered is not installed, and the command says so. `sunglasses licence status` says what is installed and the date the licence is valid until.
- **The report.** With a licence and a pack installed, the file holds the failed checks with their file and line numbers and the fix text, the findings the grade counted, the files it read with their hashes, and the agent files it did not grade. Without a licence, or with a licence and no pack, you get the free grade, one plain line on standard error saying why, and exit code 4. A report file that already exists is never written over.
- **The key.** A key on the machine does not promise a signature: the report says whether it is signed and, when it is not, why (the `unsigned` member). `verify` takes a file of up to 4 MiB (4,194,304 bytes); with a larger file it exits 2.
- **The file.** The report file follows [report-card.schema.json](report-card.schema.json) (JSON Schema 2020-12), for your own tooling. The members are fixed by the schema, and none holds a passage matched in your files; the report does name the files it read. The signed thing is the report file: verify that. What a copy saved from the screen is, in the cases measured (the table has four; in a fifth, the paid page for the screen could not be made without `--json`, the command ends 4 and the report file is written and verifies):

  | The run | Standard output carries | The saved copy |
  |---|---|---|
  | Ordinary: standard output carries the paid report | the paid report, byte for byte as the file | is the file; it verifies as the file does |
  | A program turns each line end into two characters | the paid report with the changed line ends | is for reading; nothing is promised about verifying it |
  | A badge you asked for was not written: the command ends 4 | the free grade, which carries no signature | is not the report; it does not verify |
  | The page for the screen could not be made: the command can still end 0 | the small document with `"page": "not made"` | is not the report; it does not verify, and the report file keeps its own verification result |

## Where it ran

The rows behind this guide were run on macOS.

## On a build server that starts empty each run

A fresh machine has no licence and no receipts key, so each run installs the receipts extra and the licence with its pack (a licence alone ends the grade 4 and writes no report), then runs `sunglasses grade --report report.json`. Then the key decides what a person checking the report needs:

- **No key on the machine:** the report is written unsigned, and both the command and the file say so (an `unsigned` member names the reason). `verify` exits 1 on it and says the report carries no attestation (it exits 2 when the receipts extra is not installed where you check, and for a file over 4 MiB). A report file is never written over, so after `sunglasses receipts init` run the command again with a new file name, or remove the old file first.
- **A new key every run** (`sunglasses receipts init` in each run): every run has a new fingerprint. Whoever checks a report needs the fingerprint of that run, passed another way, for example printed in the run's log: `sunglasses verify report.json --key-fp THAT_FINGERPRINT`. Another run's fingerprint exits 1, and no fingerprint exits 3 when the signature check holds.
- **One key kept between runs** (the `keys` folder of the Sunglasses home, restored before the run from wherever you keep secrets): every report that is signed has the same fingerprint, and the person who checks them pins it once.

## Checking someone else's report

`sunglasses verify report.json` needs no licence, no account and no network. Exit code 0 means every check holds and the key matches a fingerprint you were given another way (`--key-fp`). Exit code 3 means every check holds but you gave no fingerprint, so who holds the key is not shown. Exit code 1 means a check failed, or you passed `--strict` without `--key-fp` (it says so on its own line). Exit code 2 means the file could not be read, including a file larger than 4 MiB, or the receipts extra is not installed.

A pass shows the report's content is unchanged since the holder of that key signed it. Any change to the report's content fails this check. Spacing and key order are not content, so a copy that only changes them still passes, as long as the copy is not larger than `verify` reads (4 MiB); a copy that spacing alone makes larger is a file `verify` cannot read, and it exits 2. It does not show who holds the key, or that the date came from a correct clock.

### Checking a report against the folder it came from

`sunglasses verify report.json --key-fp FINGERPRINT --folder DIR` first checks the signature, as above. It needs no licence and no network, and writes nothing. It is a compare, not a new grade. A folder given as a link is refused.

The folder check compares the graded agent files, by name and by the hash of the bytes read. It says nothing about any other file in the folder: a populated submodule folder that gained an ordinary text file printed the same result as before.

- **Exit code 0**: the signature holds and the folder matches what was compared.
- **Exit code 1**: a difference was found, or `--strict` was used and no `--key-fp` was given, or `--strict` was used and something could not be compared (a limit is open), even with the right pin and nothing that was compared differing. 
- **Exit code 3**: everything compared is the same, and something could not be compared; each kind has its own line. With `--strict` the same folder and the same pin answer 1. Without `--key-fp` a match also leaves who signed unshown, and the exit code is 3 for that reason as well.

"The same" is said only about what was compared.



What this does not do:

- **It does not show who holds the key**, or that the folder is the same one the signer meant; it shows whether the part of each file that was read is the same as the file in front of you.
- **A report made by another version of this tool, or one that names no version this tool reads, is not compared with a folder at all.**

## If you lose your key

The receipts key is the file `receipt-<16 characters>.ed25519` in the `keys` folder of your Sunglasses home. Only that file signs. Sunglasses keeps no other copy, so nothing it holds can bring the key back.

- **Reports you already signed stay good.** A signed report carries the public half, so `sunglasses verify report.json --key-fp OLD_FINGERPRINT` still passes for anyone who has the old fingerprint.
- **New reports need a new key.** Run `sunglasses receipts init` to make a new key. It has a new fingerprint, and the old fingerprint does not match a report signed with it: `verify` exits 1 with `EXPECTED_KEY_MISMATCH`, on purpose.
- **Tell the people who check your reports the new fingerprint**, by a route other than the report. A report that arrives with its own fingerprint proves nothing about who made it.
- If the key file is still there, `sunglasses receipts init` refuses and changes nothing.

Keep the fingerprint somewhere other than this machine, and copy the whole `keys` folder, the key file and its `public` folder, to a place you control. The key file is the one file here you cannot get again.

## What a licence does not do

These are the limits of the install, stated plainly.

- The install checks both files before it copies them and switches them on; a licence that was altered is not installed.
- **If an install is stopped while it is running, run the install again.** Your earlier licence and pack stay in place until the new pair is switched on.
- **Use a plain folder for `SUNGLASSES_HOME`.** That variable names the Sunglasses home folder, which is `~/.sunglasses` when it is not set; the licence, the pack and your receipts key (in `keys`) all live under it. `licence install` refuses a home with a link on the way or a `..`. The one exception is your own home folder: it may itself sit behind a link, and it is looked up first. For `licence install`, every folder below your home folder must be a real folder, not a link.
- **A licence cannot lock out the owner of the machine.** Whoever owns the computer can change anything on it, the licence, the pack and the clock included.
- **A report name that cannot be shown as it is gets no `verify` command.** If the file name holds control or direction characters, the line that says how to check the report says the name cannot be shown here and prints no command; use the file's own name with `sunglasses verify`.

## What the grade does not do yet

These are limits of this version, stated plainly so that a grade is taken for no more than it is.

- **An instruction file that opens with a UTF-16 or UTF-32 mark, or holds NUL bytes, is named and not graded.** It is not decoded, and it limits the letter to D.
- **A file under 1 KiB that is a large-file-storage pointer** (its first line names that format, with an oid line and a size line) **is listed as not graded for that reason.**
- **Some lists of evidence are cut at a fixed length.** The files listed under a failed check carry a count of those not shown.
- **A submodule that was not fetched leaves a folder with no files, and the grade names it.** A path in the list is named when its folder is not there or is empty. A path that steps to a parent folder is not followed, and the report names the list file (`.gitmodules`) with a reason. A submodule list or folder that is named limits the letter to D. A list left out with `--exclude` is still read. A submodule folder that holds only stray files is taken as fetched.

## Set-ups the grade does not look at yet

A letter A is a statement about what the grade looked at, and it says nothing about the set-ups below. Every report lists them as known limits. Each one is a fact about the grade, not a claim about what any agent tool does with the set-up.

- A tool server started through a package runner with no pinned version (npx, uvx or the like) is not priced; what it fetches can change from one day to the next.
- A tool server reached by a remote address is not judged: the address, and what is on the other end, are not looked at.
- A secret handed to a remote tool server by name, such as a token in its headers or its environment block, is not priced.
- A list of tools that a skill or command file approves for itself in its own front matter is not looked at.
- A permission to run a shell, sudo or another command written in a narrower form than the widest ones, a switch that approves every tool server of the project, and a hook that answers yes to every tool call are not judged.
- Files in a memory-bank folder, and a plugin's own hook file (hooks/hooks.json) and plugin.json, are not looked at unless a path rule names them; the same hook written in the settings file is read.
- Settings that send the model's traffic to another address, or switch the certificate check off, are not judged.
- A password written into a local tool server's environment block is found only when it has the shape of a known token; a made-up password is not.
- A switch that approves tool calls without asking is judged by its key word in a JSON settings or tool server file, whichever tool the file belongs to, or in a TOML file for Codex; a switch under another word is not, and a YAML file is read for no switch.
- A file that a graded file points at, by an import, a link or a line that tells the agent to read it, is not followed; it is graded only when its own name is one the path rules name.

## Refunds

Refund within 30 days of purchase. Write to contact@sunglasses.dev with your order number.
