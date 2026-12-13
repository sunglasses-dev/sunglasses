# Check a report someone sent you

Someone sent you a Sunglasses Report Card as a file, and perhaps the folder it was made from. This page shows how to check both, what each answer means, and what no answer can tell you. You need no licence, no account and no network. You need the Sunglasses install with the receipts extra (`pip install "sunglasses[receipts]"`), the report file, and the signer's fingerprint, which the signer has to give you another way (by message, in the build log, on paper). The examples below were run with a throwaway test key, so your fingerprints and dates will differ.

## 1. Is this the report the signer signed?

```
sunglasses verify report.json --key-fp FINGERPRINT
```

Five checks print one by one: the file is well formed, the signed sentence is the one sentence that belongs to the report's own date case, the report's content matches the digest written in the signature block, the signature holds, and the key is the one you were told.

```
$ sunglasses verify report.json --key-fp FINGERPRINT
  document   ok   FORMAT_OK  the attestation is well formed
  statement  ok   STATEMENT_OK  the sentence is the one for this report's own date case
  digest     ok   DIGEST_OK  the report's content matches the digest written in the attestation
  signature  ok   SIGNATURE_OK  the signature holds under the key in the file
  key        ok   KEY_TRUSTED  the key matches the fingerprint you supplied
  signer     57252a22de87ede1  date 2026-12-15  tool 0.6.36
  This shows the report's content is unchanged since the holder of that key signed it. Any change to the report's content fails this check; spacing and key order are not content. It does not show who holds the key or that the date came from a true clock.
  graded     not a git folder: no commit is named
  counts     3 file(s) read; 0 agent file(s) not graded; 0 finding(s); 0 check(s) failed
  rules      rule data set d9cb0b5f8af0; date given by hand

[exit 0]
```

Exit code 0 means every check holds and the key is the one you pinned. It shows the report's content is unchanged since the holder of that key signed it. Any change to a value fails it; spacing and key order are not content.

Without a fingerprint everything can hold and the answer is still not complete:

```
$ sunglasses verify report.json
  document   ok   FORMAT_OK  the attestation is well formed
  statement  ok   STATEMENT_OK  the sentence is the one for this report's own date case
  digest     ok   DIGEST_OK  the report's content matches the digest written in the attestation
  signature  ok   SIGNATURE_OK  the signature holds under the key in the file
  key        ok   KEY_UNTRUSTED  the signature is by the key in the file; you gave no fingerprint, so who holds that key is not shown
  signer     57252a22de87ede1  date 2026-12-15  tool 0.6.36
  This shows the report's content is unchanged since the holder of that key signed it. Any change to the report's content fails this check; spacing and key order are not content. It does not show who holds the key or that the date came from a true clock.
  graded     not a git folder: no commit is named
  counts     3 file(s) read; 0 agent file(s) not graded; 0 finding(s); 0 check(s) failed
  rules      rule data set d9cb0b5f8af0; date given by hand
  No --key-fp was given, so who holds this key is not shown. Pin the fingerprint you were handed another way: --key-fp <64 hex>.

[exit 3]
```

Exit code 3: the signature holds, and who holds the key is not shown. Anyone can make a key and sign a report with it. Only the fingerprint you were given another way ties the file to a person or a build. If you want a run without a fingerprint to count as a failure, add `--strict`: exit code 1.

```
$ sunglasses verify report.json --strict
  document   ok   FORMAT_OK  the attestation is well formed
  statement  ok   STATEMENT_OK  the sentence is the one for this report's own date case
  digest     ok   DIGEST_OK  the report's content matches the digest written in the attestation
  signature  ok   SIGNATURE_OK  the signature holds under the key in the file
  key        ok   KEY_UNTRUSTED  the signature is by the key in the file; you gave no fingerprint, so who holds that key is not shown
  signer     57252a22de87ede1  date 2026-12-15  tool 0.6.36
  This shows the report's content is unchanged since the holder of that key signed it. Any change to the report's content fails this check; spacing and key order are not content. It does not show who holds the key or that the date came from a true clock.
  graded     not a git folder: no commit is named
  counts     3 file(s) read; 0 agent file(s) not graded; 0 finding(s); 0 check(s) failed
  rules      rule data set d9cb0b5f8af0; date given by hand
  Exit 1: no pinned key was given; --strict needs one. Pin the fingerprint you were handed another way: --key-fp <64 hex>.

[exit 1]
```

A fingerprint that is not the file's:

```
$ sunglasses verify report.json --key-fp 0000000000000000000000000000000000000000000000000000000000000000
  document   ok   FORMAT_OK  the attestation is well formed
  statement  ok   STATEMENT_OK  the sentence is the one for this report's own date case
  digest     ok   DIGEST_OK  the report's content matches the digest written in the attestation
  signature  ok   SIGNATURE_OK  the signature holds under the key in the file
  key        FAIL EXPECTED_KEY_MISMATCH  the key does not match the fingerprint you supplied
  key found  57252a22de87ede1  (the fingerprint in the file, not the one you gave)

[exit 1]
```

Exit code 1. The file's own fingerprint is printed so you can see which key signed it, and the signer details are not shown as trusted.

A report with any value changed stops at the digest:

```
$ sunglasses verify edited.json --key-fp FINGERPRINT --folder project
  document   ok   FORMAT_OK  the attestation is well formed
  statement  ok   STATEMENT_OK  the sentence is the one for this report's own date case
  digest     FAIL DIGEST_MISMATCH  the report's content does not match the digest written in the attestation
  signature  ok   SIGNATURE_OK  the signature holds under the key in the file
  key        ok   KEY_TRUSTED  the key matches the fingerprint you supplied
  The folder was not compared: the report did not pass its own checks.

[exit 1]
```

The folder is not compared when the report did not pass its own checks.

## 2. Is this the folder the report is about?

```
sunglasses verify report.json --key-fp FINGERPRINT --folder project
```

When the signature holds, `--folder` also compares the folder you were handed with the files the report lists. The report names every file the grade read (its name, which section it was in, and a hash of the bytes it read) and one digest over all of them. The command reads your folder the way the grade does, with the same file selection and the same hashing. It is a comparison, not a new grade: it runs none of the grade's checks, gives no letter, writes nothing, and needs no licence.

```
$ sunglasses verify report.json --key-fp FINGERPRINT --folder project
  document   ok   FORMAT_OK  the attestation is well formed
  statement  ok   STATEMENT_OK  the sentence is the one for this report's own date case
  digest     ok   DIGEST_OK  the report's content matches the digest written in the attestation
  signature  ok   SIGNATURE_OK  the signature holds under the key in the file
  key        ok   KEY_TRUSTED  the key matches the fingerprint you supplied
  signer     57252a22de87ede1  date 2026-12-15  tool 0.6.36
  This shows the report's content is unchanged since the holder of that key signed it. Any change to the report's content fails this check; spacing and key order are not content. It does not show who holds the key or that the date came from a true clock.
  graded     not a git folder: no commit is named
  counts     3 file(s) read; 0 agent file(s) not graded; 0 finding(s); 0 check(s) failed
  rules      rule data set d9cb0b5f8af0; date given by hand
  The folder matches the report.
  ok     files: all 3 listed file(s) are here with the same content
  ok     new: no agent file here is missing from the report
  ok     all files: the digest over every file read here is the report's
  ok     not graded: the 0 agent file(s) or folder(s) left out are the same here, for the same reasons
  This check graded nothing: it does not show that the letter is right, only which files the report is about.
  an instruction file is compared by its first 2 MiB; a change after that is not seen
  a configuration or script file is compared by the part the grade read, at most 1,000,000 bytes; a file past that was left out and is named as not read

[exit 0]
```

"The folder matches the report" says the files the report names are the files in front of you, byte for byte as far as they were read. The line under it says what that does not tell you: it does not show that the letter is right.

When something differs, the file is named and the answer is exit code 1:

One file changed:

```
$ sunglasses verify report.json --key-fp FINGERPRINT --folder project
  (the same ten lines as in the first example: the five checks, signer, the reminder, graded, counts, rules)
  The folder does not match the report.
  FAIL   files: 1 of 3 listed file(s) differ, are gone, or cannot be read here
    differs              AGENTS.md
  ok     new: no agent file here is missing from the report
  FAIL   all files: the digest over every file read here is not the report's
  ok     not graded: the 0 agent file(s) or folder(s) left out are the same here, for the same reasons
  This is not the folder the report describes, or it has changed since the report was made.

[exit 1]
```

A new agent file the report does not list:

```
$ sunglasses verify report.json --key-fp FINGERPRINT --folder project
  (the same ten lines as in the first example: the five checks, signer, the reminder, graded, counts, rules)
  The folder does not match the report.
  ok     files: all 3 listed file(s) are here with the same content
  FAIL   new: 1 agent file(s) here are not in the report
    new                  .claude/CLAUDE.md
  FAIL   all files: the digest over every file read here is not the report's
  ok     not graded: the 0 agent file(s) or folder(s) left out are the same here, for the same reasons
  This is not the folder the report describes, or it has changed since the report was made.

[exit 1]
```

A file that is gone:

```
$ sunglasses verify report.json --key-fp FINGERPRINT --folder project
  (the same ten lines as in the first example: the five checks, signer, the reminder, graded, counts, rules)
  The folder does not match the report.
  FAIL   files: 1 of 3 listed file(s) differ, are gone, or cannot be read here
    missing              CLAUDE.md
  ok     new: no agent file here is missing from the report
  FAIL   all files: the digest over every file read here is not the report's
  ok     not graded: the 0 agent file(s) or folder(s) left out are the same here, for the same reasons
  This is not the folder the report describes, or it has changed since the report was made.

[exit 1]
```

A path that is a link, or a file, is not compared at all:

```
$ sunglasses verify report.json --key-fp FINGERPRINT --folder projectlink
  (the same ten lines as in the first example: the five checks, signer, the reminder, graded, counts, rules)
  The folder was not compared: the path is not a plain folder

[exit 2]
```

Exit code 2: nothing is called a match. The same exit code is given when a folder inside could not be listed, or the report holds a list the grade could not have written.

### When part of the folder was left out on purpose

Whoever made the report may have left a folder out (`--exclude`). The report then names those agent files as not graded, and the check says so:

```
$ sunglasses verify report2.json --key-fp FINGERPRINT --folder project2
  (the same ten lines as in the first example: the five checks, signer, the reminder, graded, counts, rules)
  Nothing that was compared differs; what could not be compared is named below.
  ok     files: all 3 listed file(s) are here with the same content
  ok     new: no agent file here is missing from the report
  ok     all files: the digest over every file read here is the report's
  ok     not graded: the 1 agent file(s) or folder(s) left out are the same here, for the same reasons
  limit  not read: agent files here are named and were not read; their content is in no report and was not compared
    1 agent file(s) or folder(s) here
    not read             legacy/CLAUDE.md
      an agent file left out by --exclude
  This check graded nothing: it does not show that the letter is right, only which files the report is about.
  an instruction file is compared by its first 2 MiB; a change after that is not seen
  a configuration or script file is compared by the part the grade read, at most 1,000,000 bytes; a file past that was left out and is named as not read

[exit 3]
```

Exit code 3: everything that was compared is the same, and something could not be compared. Each such thing has its own line. Read "same" as being said only about what was compared.

## 3. Would this tool give the same letter?

```
sunglasses verify report.json --key-fp FINGERPRINT --folder project --regrade
```

`--regrade` adds one step: it runs this tool's own grade on the folder, with the left-out patterns the report names, and compares the letter, the score and every member the grade writes with the report. It runs the grade's checks and its scan on a folder somebody else controls, so it takes longer, and it starts nothing from that folder (the scan and the checks run in child processes started outside that folder).

```
$ sunglasses verify report.json --key-fp FINGERPRINT --folder project --regrade
  (the same ten lines as in the first example: the five checks, signer, the reminder, graded, counts, rules)
  The folder matches the report.
  ok     files: all 3 listed file(s) are here with the same content
  ok     new: no agent file here is missing from the report
  ok     all files: the digest over every file read here is the report's
  ok     not graded: the 0 agent file(s) or folder(s) left out are the same here, for the same reasons
  ok     re-grade: this tool's own grade of this folder gives the same letter, score and every member the grade writes
    report: A; here: A
  The letter was repeated here by this tool from this folder. What the report says about the maker's machine, commit, flags and date is the signer's word and was not repeated.
  an instruction file is compared by its first 2 MiB; a change after that is not seen
  a configuration or script file is compared by the part the grade read, at most 1,000,000 bytes; a file past that was left out and is named as not read

[exit 0]
```

This is the one answer that says the letter is what this tool also gets. What the report says about the maker's machine, commit, flags and date is the signer's word and is not repeated. A report made by another version of the tool or another rule set cannot be repeated, and the command says that instead of calling it a match.

## The exit codes

| Code | Meaning |
|---|---|
| 0 | The signature holds, the key is the one you pinned, and (with `--folder`) the folder matches. |
| 1 | A check failed, or the folder differs from the report, or `--strict` was used without `--key-fp`. The files that differ are named. |
| 2 | The report or the folder could not be compared (not a plain folder, a link, a folder inside that could not be listed, a list the grade could not have written). Nothing is called a match. |
| 3 | Everything compared is the same and something could not be compared, or no fingerprint was given so who signed is not shown. Each such thing has its own line. |

## What none of this tells you

- It does not show who holds the key. The fingerprint you pin does that, and only if you got it another way.
- It does not show that the date came from a correct clock. A date typed by hand, or a saved scan, is said so in the report's own sentence.
- A match with `--folder` compares the files the grade read. A file over 2 MiB is compared by its first 2 MiB; a script or configuration file over 1,000,000 bytes was left out by the grade and is named. A change after the compared part is not seen.
- A list that is cut is compared whole by its digest, but only the first names are listed in the report. When a difference is in the part that is not listed, the command says that some are not named.
- Files the scan itself declined are known only to a run of the scan. Without `--regrade` they are named as a limit.
- A report made from a saved scan lists no files, so there is no folder to compare it with.
- The grade says what the scan found in the files it read. It does not say that anything else is safe.
