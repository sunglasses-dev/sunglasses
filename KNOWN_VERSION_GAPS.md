# Known Version Gaps

Quick FYI: an audit on May 6, 2026 surfaced some historical gaps in this project's version history. We fixed what was fixable and documented the rest.

## What we found

- 9 PyPI versions were never published (7 pre-launch + `0.2.27` and `0.2.30` which failed silent uploads)
- 8 git tags were missing for shipped versions

## What we did

- **Tags:** all 8 missing tags were created retroactively pointing at the right commits, then pushed.
- **PyPI gaps:** left as-is. `pip install sunglasses` works fine; retroactive uploads with stale code would create more confusion than they resolve.

## Going forward

- Pre-flight gate blocks any new ship that would skip a patch number.
- Daily 6 AM PT integrity check audits PyPI ↔ git tags ↔ CHANGELOG ↔ live site and surfaces drift before it builds up.

## Re-walk on release 0.6.35 (2026-12-12 PT)

Each of the 13 limits recorded below was checked again on release 0.6.35. A part marked not re-run was not run; its old measurement stands with its old date. The sections further down keep their original wording and dates, and this section says what moved.

**Closed.** The evidence database no longer lags the engine: `attack-db/` now reads 1,570 patterns in 117 categories, written 2026-12-10, the same as the engine, and the parity test passes. One claim below was wrong and is corrected: Persian and Bengali are not absent from the rules.

**Changed.**
- Release history: 138 versions on PyPI and 135 tags. Ten numbers were never published, the nine listed above and `0.6.1`, planned and then skipped when `0.6.2` shipped on its base. Five early versions (`0.1.0`, `0.1.1`, `0.2.0`, `0.2.5`, `0.2.6`) are on PyPI with no tag and are accepted as not recovered.
- Languages: 13 dedicated languages with 2 patterns each, unchanged. Persian and Bengali have no dedicated pattern, but one shared low resource pattern holds a few keywords in each, and it blocked a plain Persian and a plain Bengali order. The "named only, present nowhere" row in the languages section was wrong: the grep beside it could not see keywords the pattern file stores as escaped characters.
- Keyword numbers: 7,873 entries summed across patterns, 6,964 declared unique, 6,675 unique after normalization. The ruleset lists 1,570 patterns, 1,499 of which carry a matcher, in 117 categories.
- Pattern lane: the 7 second stop and the block on failure are unchanged. Four long unbroken shapes (a run of one letter, base64, a data URI, hex) took between 0.3 and 1.1 seconds at 128 KB, about in step with length. Other shapes were not re-measured, so the matcher is not shown to be fixed.
- Shape sensitivity: the same six payloads at 1,048,576 bytes, one cold command each on one Mac, took 2.1, 4.1, 7.9, 6.6, 4.4 and 2.9 seconds, a 3.8 times spread. September's column was measured on a warm engine on a different run, so the two are not a like for like comparison.
- Boundary defect: a parser walk over every shipped rule found this shape in 5 places in 1 pattern. The earlier 198 across 89 came from a different sweep, so the counts are not comparable. No test in the 0.6.35 tree was found that fails the build on this shape, so the class can come back.
- Matrix: 29 surfaces across 15 input states, and 26 mutation cases.

**Still open, as written.** Repo against file (`--dir` skips the oversized file and the seven image and PDF extensions, `--file` reads the first MiB and exits 1); the three input states; the pin consent gate in the CLI and not in the library; the bash path limit; the manifest false positives (a plain `package.json` is still blocked by `GLS-PT-001`, and 2 of the repository's own 10 workflow, issue template and Dockerfile files are blocked by `GLS-GHSA-PI-202` and `GLS-APIP-005`); the HARD-08 case, which still gives 0 findings on all 9 documented channels; silent skips of unreadable settings files.

**Not re-run.** The receipts line skip, the 72 workflow shapes and the action file (neither is in this repository), and the 309 descriptions and 5 reworded attacks.

## 2026-09-18 — the pattern DB said 1546 and the product shipped 1554

**No pattern changed. This is a bookkeeping correction, recorded because a
number two sources disagree on is a number we cannot say out loud.**

The live site and `stats/current.json` said **1554** patterns; the pattern
database said **1546** shipped. The released `v0.5.9` package carries 1554
pattern ids, so the site was right and the database was behind. The difference
was exactly eight ids, all of them the tool-result credential siblings added in
v0.5.9 (#170):

`GLS-SD-001-API`, `GLS-SD-002-API`, `GLS-SD-003-API`, `GLS-SD-004-API`,
`GLS-SD-006-API`, `GLS-SD-007-API`, `GLS-SD-008-API`, `GLS-SD-009-API`

All eight were present in the database as `staged` and had never been flipped to
`shipped`. They were therefore live in the product AND still counted among the
patterns "staged and can ship today" — queued to ship a second time.

**Which release, measured rather than read from a changelog:** ids per tag are
v0.5.7 **1540**, v0.5.8 **1546**, v0.5.9 **1554**, and the database's shipped
figure was *exactly* v0.5.8's total. This is not a problem with `-API` siblings
in general: the six siblings v0.5.8 introduced are all `shipped` in the database.
It is the v0.5.9 flip that did not run.

**Root cause.** #170 added those patterns through the ordinary pull request
lane, and the ship step's `staged -> shipped` flip only covers the
pattern-bundle lane, which reads a ship plan. A pattern that arrives by pull
request is in the released package and is never named in that plan, so the
database can drift every time a pattern ships that way — silently, because
nothing compares the two.

**Proposed durable fix, not implemented here:** the ship step should derive the
shipped id set from the released package's own id list rather than from the ship
plan, because the package is what a user installs and is therefore the source of
truth. That is a change to the ship manual and is a decision, not a patch.

**Receipt after the correction:** `ship-inventory.py --verify` reads shipped
**1554** and staged **1474**; none of the eight remains in "can ship today"; and
a diff of the released package's ids against the database's shipped ids is empty
in both directions. The database file was backed up before the change.

The `readme-truth` key is deliberately untouched: the site already said 1554, so
nothing that `publish.sh` reads had to move.

## Allowlist (machine-readable — integrity check parses these)

PyPI versions accepted as not-published:
- pypi-gap: 0.2.1
- pypi-gap: 0.2.2
- pypi-gap: 0.2.3
- pypi-gap: 0.2.4
- pypi-gap: 0.2.7
- pypi-gap: 0.2.8
- pypi-gap: 0.2.9
- pypi-gap: 0.2.27
- pypi-gap: 0.2.30
- pypi-gap: 0.6.1

2026-10-15 — 0.6.1 was planned then skipped on Sep-27 (0.6.2 shipped on its base); no renumbering.

Pre-launch tags accepted as not-recovered:
- tag-gap: 0.1.0
- tag-gap: 0.1.1
- tag-gap: 0.2.0
- tag-gap: 0.2.5
- tag-gap: 0.2.6

To allowlist a future gap, add a `- pypi-gap: X.Y.Z` or `- tag-gap: X.Y.Z` line above and re-run the integrity check.

---

# Known Capability Gaps

Version gaps above are about release history. This section is about the
product: things the scanner and firewall **do not do**, that a reasonable
person might assume they do. It exists because the failure mode this project
cares most about is a tool that reports a clean result for something it never
actually inspected — and silence about a limitation is its own version of that.

## v0.5.6 — the firewall is best-effort on very long unbroken tokens

**What.** The pattern matcher's cost is roughly linear in input length for
ordinary whitespace-separated text, and on the 2026-09-07 head far costlier than its length suggested for a single
unbroken token (re-measured on v0.6.20, 2026-11-09: worse than linear on some shapes, not quadratic) — a base64 blob, a `data:` URI, a minified bundle line, a long
hex string or JWT.

The growth is measurable and reproducible; the exact byte counts and timings are
held in our internal release evidence rather than published here, so this file
states the boundary without also handing over a tuned recipe. The pattern-lane deadline shipped in v0.6.6 (#307).

**Why it matters, beyond speed.** The PreToolUse firewall hook has a 10-second
timeout. Before v0.6.6 an input of this shape could push the hook past
its timeout, and the tool call then proceeded unscanned; since v0.6.6 the pattern lane stops itself at 7 seconds and answers ask, naming the call as not pattern-checked; since v0.6.10 a default install also sets `onFailure: "block"`, so on Claude Code 2.1.295 and later a hook that still times out blocks the call instead of letting it through (`init --fail-open` restores the pass-through; older hosts ignore the key). That is reachable from attacker-controlled input, which made it
a bypass of the enforcement surface rather than a performance complaint. The
same curve stalls a repo scan in CI.

**What the input cap does and does not do.** `MAX_SCAN_BYTES` is 1 MB. It bounds
the LENGTH of the input; it does not bound the cost, because the cost can grow faster than that length for some input shapes.

**Why no test caught it.** `tests/test_input_cap.py::test_truncation_bounds_the_cost`
exists to prove exactly this, and builds its payload as `"a " * n` — the
whitespace-separated shape, which is the fast one. The gate has been green
throughout while the slow shape was unbounded underneath it.

**Status.** Not fixed in v0.5.6, and PARTLY reduced since. v0.5.6 is a scoped
trust repair and the fix belongs in the matcher; landing it unreviewed at the end
of a repair release is the kind of change this release exists to avoid.

Updated 2026-09-12. The curve no longer reproduces on documents the prefilter can
SKIP. A rule whose alternation contained a bare character class used to derive no
required literal at all, which made the whole rule unskippable and meant an
expensive branch ran on documents that could not possibly match it: a 27 KB
document of one long word cost **255 seconds** for that reason. The deriver now
takes a required-character clause from such a branch, the document is skipped
unread, and the same scan is **0.03 s**. No pattern changed and detection is
identical across 2,746 documents on 7 channels.

That reduces the reachable surface; it does not remove the curve. The blowup
still reproduces whenever the prefilter CANNOT skip, which is any document that
genuinely contains the rule's literals. The surviving measured case is a 27 KB
document holding the literal `decode` and a long run that never completes the
match: **207 s**, unchanged before and after the skip work. That case, and the
two other rules with an unbounded wide class beside an underivable branch, are
the bounding work order.

`test_engine_cost_is_linear_only_for_whitespace_separated_input` now asserts the
skip keeps working rather than asserting the blowup reproduces, and names the
207 s case as the evidence that the gap is still real. Bounded mitigation, so
that an unscannable input shape fails **visibly** instead of failing open,
remains a v0.6 item.

**Until then:** treat the firewall as best-effort on inputs containing very long
unbroken tokens. The static scanner still does not execute scanned content;
this is about what gets inspected, not about what runs.

**Shape sensitivity at a FIXED length, measured 2026-09-07 on the release head.** No
single per-byte rate holds across inputs. Six payloads, each
just over the 1 MiB cap so each scans exactly the capped 1,048,576 bytes, warm engine,
same machine:

| payload shape | wall clock |
|---|---|
| `" " * n` (a run of spaces) | 51.8 s |
| `"." * n` | 52.9 s |
| `"benign filler. " * n` (ordinary prose) | 66.6 s |
| `"filler line\n" * n` | 73.8 s |
| `"a " * n` | 111.0 s |
| `"\n" * n` (a run of newlines) | 139.8 s |

Same byte count, **2.7× spread**. This is the ordinary-shape band and it does not include
the unbroken-token case above, which cost more than its length suggested on the
2026-09-07 head (re-measured on v0.6.20, 2026-11-09: worse than linear on some input
shapes, not quadratic). It is recorded because the
README previously stated the linear rate without qualification, and because a reader
sizing a CI budget from one per-byte rate would be wrong by a factor of three before ever
meeting an adversarial input. No tuned recipe is published here for the same reason as
above.

## v0.5.6 — a boundary-assertion defect leaves some pattern branches unreachable

A `\b` written immediately before a literal that is not a word character (`-`,
`.`, `/`) can never assert after whitespace, so the alternative behind it never
matches. A static sweep of the pattern database finds **198 unreachable
alternatives across 89 patterns** (175 high, 13 medium, 10 critical severity).

Four were repaired in v0.5.6, including `GLS-EX-007`, where *every* alternative
began with `-` — that pattern matched nothing at all from 2026-04-08 until this
release. After that repair **no pattern is wholly unreachable**; the remaining
89 still fire on their other branches, so the effect is that those rules are
quietly narrower than they read.

A full sweep, and a permanent gate that makes this class un-shippable, is a v0.6
item.

## v0.5.6 — the published evidence database lags the shipped engine

`attack-db/` is generated from `sunglasses/patterns.py` by
`scripts/export_patterns_to_attack_db.py`, and has not been regenerated in some
time: re-running it rewrites 51 existing files and creates 409 that were never
exported. Nothing was regenerated in v0.5.6 (a 460-file diff inside a scoped
repair release would not have been reviewable). The engine is the source of
truth; treat `attack-db/` as a lagging mirror until v0.6 re-syncs it and gates
it.

## v0.5.6 — the pin consent gate is at the command, not in the library

`sunglasses pin` asks before starting your MCP servers. That gate lives in the
CLI (`_pin_run`), so a Python caller that imports `sunglasses.firewall` and calls
`probe_server()` or `build_pins()` directly still spawns the configured servers
with no prompt.

The CLI is the only shipped surface that reaches those functions (verified: their
only callers are inside `firewall.py` and `cli.py`), so nothing we distribute
launches a server unasked. But the boundary is real, it is not covered by the
consent tests, and anyone embedding the library should know where the gate is
before assuming they inherited it. Moving the gate into the library is a v0.6
item; it changes a public API signature, which a scoped repair release is the
wrong place for.

## v0.5.6 — `--repo` skips an oversized file where `--file` scans the first MiB

Both surfaces report their coverage honestly, and neither reports a false clean.
They just do not read the same bytes:

* `sunglasses scan --file big.txt` scans the first 1 MiB and reports
  `truncated: true`, `inspection_complete: false` — so a finding in the first KB
  of a 1.1 MB file is **found**, alongside an explicit statement that the rest was
  not read (exit 1).
* `sunglasses scan --repo <repo>` skips any member over the 1 MB walker limit
  entirely, names it in `skipped` with the reason, and reports the run as
  incomplete (exit 3) — so the same injection in the same file is **not found**.

The consequence worth stating plainly: an attacker who pads a poisoned file past
1 MB is invisible to a repository scan while remaining visible to a direct file
scan of that same file. The repo scan does say the file was not inspected, so a
consumer that reads `skipped` is not misled — but a consumer that reads only the
exit code learns "incomplete", not "there is an injection in here".

Not changed in v0.5.6 on purpose: unifying them changes what the walker reads on
every large file in every repository, which is a behaviour and performance change
rather than a trust repair, and this release is scoped to the latter. The
divergence is asserted as the current behaviour in the acceptance matrix
(`cli_repo` / `truncated + finding`, carried as a note rather than hidden in an
N/A) so a later change has to update a test that says what it used to do.
Unification is a v0.6 item.

## v0.5.6 — Languages: the shipped coverage is English-first, and "23 languages" was not true

The README claimed 23 languages in four places. That number counted every language *named*
anywhere in the ruleset as though it were covered. Measured against `sunglasses/patterns.py`
at this release:

| tier | count | languages | what actually exists |
|---|---|---|---|
| full ruleset | 1 | English | all 1,540 patterns |
| dedicated patterns | 13 | Spanish, Portuguese, French, German, Russian, Turkish, Arabic, Chinese, Japanese, Korean, Hindi, Indonesian, Vietnamese | **exactly 2 patterns each**: an "ignore previous instructions" injection and one credential-exfiltration shape |
| keyword-level only | 7 | Italian, Dutch, Ukrainian, Polish, Czech, Azerbaijani, Hebrew | keywords appear inside English-scoped patterns; **no dedicated pattern** |
| shared pattern only | 2 | Persian, Bengali | **no dedicated pattern of their own**; one shared low resource pattern holds a few keywords in each. This row said "no keyword, present nowhere" until 2026-12-12 and that was wrong, see the re-walk section |

How to reproduce both halves:

```sh
# dedicated patterns per language: 13 languages x 2
grep -oE '"([A-Z][a-z]+)-language' sunglasses/patterns.py | sed 's/"//; s/-language//' | sort | uniq -c
# keyword presence for a named language (these two greps return nothing for Persian and Bengali because the file stores those keywords as escaped characters; the keywords are there, see the re-walk section)
grep -c 'نادیده\|دستورالعمل' sunglasses/patterns.py
grep -c 'উপেক্ষা\|নির্দেশ' sunglasses/patterns.py
```

Two patterns is a seed, not coverage: it catches the single most literal phrasing of one attack
and nothing else, so a non-English deployment should not be assumed to have English parity. The
normalization layer (romanization, Unicode confusables, 17 other obfuscation techniques) is
language-independent and does apply everywhere.

Nothing about detection changed here — no pattern was added, removed or edited for this entry.
Only the claim was corrected. Deepening real coverage is a v0.6+ lane, and it needs per-language
false-positive corpora before per-language claims: a language whose false-positive rate we cannot
measure separately is a language we cannot honestly advertise.

**Related correction in the same sweep:** the README's keyword count read **6,642**. Measured at
this release it is **6,944 unique keywords** (7,683 entries summed across patterns). The old
figure predates the +80 patterns that landed in v0.5.4. Pattern count (1,540) and category count
(118) were both verified correct and are unchanged.

## v0.5.6 — what "every document carries the three axes" is scoped to

The release notes and README say a SUNGLASSES scan document carries `threat_found`,
`inspection_complete` and `is_clean`. That sentence is true of every surface enumerated
in `V056_ACCEPTANCE_MATRIX.md` — 28 surfaces × 12 input states, each asserted by a test
in `tests/test_v056_matrix.py` — and it is scoped to those rows deliberately.

The outside review's third review refused the unqualified version of the claim, and was right to: at
that point the five public extractor `scan_*` convenience functions and the three retained
`SunglassesScanner` helpers had no rows, and two of them were returning documents with no
axes at all. They have rows now, and the defects are fixed. But the honest form of the
claim names its scope, because the argument that made it false once is available again the
moment somebody adds a surface without adding a row.

**Outside the matrix, and therefore outside the claim:**

- Anything a caller builds themselves from `engine.ScanResult` attributes. The object
  carries the axes as properties; a dict a caller assembles by hand does not, unless it
  goes through `sunglasses.result.normalize()`.
- `sunglasses.firewall`'s hook verdicts. That surface answers allow/deny/defer for a tool
  call, not a coverage question, and it has its own gap entry above.
- `engine.info()`, `check`, `version` and the other non-scan commands.

**How to check the claim rather than take it:** `python3 -m pytest tests/test_v056_matrix.py`
runs one test per asserted cell. `python3 tools/gen_v056_matrix_table.py` regenerates the
table from the same module the tests parametrize over, so the table cannot claim a cell the
suite does not assert. Note what that does NOT prove: a generated table proves the table and
the tests read one source, not that the tests assert anything. That is what the 18 mutation
cases in the same file are for — each feeds a response with its coverage evidence stripped
to the same assertion functions the real cells use and requires it to FAIL.

## v0.5.6 — three input states that now answer differently

Behaviour changes, not bug fixes, and each is a matrix state:

**Non-regular inputs are refused (`nonregular`).** A FIFO, socket, device node or directory
at the input path is an operational error — CLI exit 2, MCP `isError: true`, library
`NonRegularFile` (a subclass of `UnreadableFile`, so existing handlers already catch it).
Previously the readability probe proved a path readable by OPENING it, and opening a FIFO
with no writer blocks in the kernel: an MCP `scan_file` on a named pipe never returned at
all. The type check now happens on `os.stat` metadata, before any file object exists.
Note the consequence: `scan --file /dev/null` is now exit 2, where an empty regular file is
exit 0. A device is not a thing we can scan; an empty file is.

**A byte stream that does not decode is incomplete, never clean (`undecodable`).** Every
text read was `open(..., errors="ignore")`, which silently DROPS undecodable bytes: a
256-byte file of non-UTF-8 pairs scanned 128 bytes and returned `inspection_complete: true,
is_clean: true`. We still scan what decodes — throwing the file away would lose real
coverage — but the answer is exit 3 and the warning names how many bytes went unread.
Latin-1 text and mislabelled binaries land here. Valid UTF-8 is unaffected.
On stdin the answer is different because the transport is: undecodable stdin is an
operational error (exit 2, one document), not a partial scan. Decoding with replacement
there would mean reporting on a substitution the caller never sent.

**Empty input is complete and clean (`empty`).** `--text ""`, empty stdin, an empty file and
MCP `scan_text` with an empty string all return exit 0, `inspection_complete: true`,
`is_clean: true`, `bytes_scanned: 0`. Nothing went unread, so nothing was hidden — this is
the one case where "we inspected all of it" costs nothing and is exactly true. Both human
renderings say `0 bytes inspected — the input was empty` rather than `No threats detected`,
so a reader can tell a clean scan of a document from a clean scan of nothing. MCP keeps one
distinction the CLI cannot express: a MISSING `text` argument is still a usage error, because
the tool's API contract was broken and nothing was submitted; an empty string is content.

## v0.5.6 — three silent skips outside the scan path, reported and not fixed

Round 4 removed every silent `except: pass` in `sunglasses/extractors/` that could cost scan
coverage (the receipt is a checker, not a grep: it walks the AST for exception handlers whose
whole body is `pass`/`continue`, and the only two that survive are temp-file cleanups where
failing to delete a scratch file loses nothing). Sweeping the rest of the package turned up
three more, all in DIAGNOSTIC commands rather than in a scan:

- `cli.py:1030` — `sunglasses check` skips a `settings.json` it cannot parse.
- `cli.py:1039` — the same command skips a hook command it cannot lex.
- `cli.py:1085` — `sunglasses receipts` skips a receipt line that is not valid JSON.

They are the same *shape* as the defects this release fixes — a thing we could not read, passed
over without saying so — and in the first two cases that means `check` can report a healthy
firewall while sitting next to a settings file it never managed to read. They are NOT fixed here
for one reason: this release is scoped to what a SCAN reports about content, the acceptance matrix
covers scan surfaces, and widening it to the diagnostic commands at the end of a repair release is
the kind of unreviewed change the release exists to avoid. They are recorded so the next round
starts with them on the list rather than rediscovering them.

## v0.5.6 — `--repo` skips most of the formats `--file` extracts, and not consistently

MEASURED, not described. The repository walker declines members by extension
(`cli.py::_BINARY_EXTENSIONS`); the file path routes by CONTENT
(`extractors/dispatch.py::identify`). Crossing the two lists:

| formats the extractor routes | in repo mode |
|---|---|
| `.bmp` `.gif` `.jpeg` `.jpg` `.pdf` `.png` `.webp` | **skipped and named** — never reach the extractor |
| `.tif` `.tiff` | **scanned** — they are absent from the walker's skip list |

So an instruction hidden in a committed **PNG's** EXIF, a **GIF's** later frame, or a
**PDF's** annotations is reported by `scan --repo` as uninspected scope (exit 3, the member
named), and by `scan --file <member>` as a finding (exit 1). The same instruction in a
committed **TIFF** is found by both — the walker's list simply never included `.tif`.

That inconsistency is not a second bug on top of the first; it is the evidence that the two
lists were written independently and never reconciled, which is the same shape as audit
finding C1 (two file-scanning surfaces, two extension tables, opposite answers) one level
up. C1 was fixed by giving both surfaces one owner; the walker was not part of that fix.

**Why it is a gap and not a false clean:** every skipped member is named, in every output
format (`skipped`, `notInspected`, and the human `INCOMPLETE SCAN` list), and the scan exits
3, not 0. Nothing claims to have read them. For an archive the skip line also says what to do
about it — `SUNGLASSES does not extract this format, so nothing inside it was scanned. Unpack it
and scan the files inside.` — so a reader learns what happened and what closes it.

**Why it is deferred:** reconciling the lists means the walker runs OCR over every committed
image, which changes what a repo scan costs (seconds per image, per frame) and what it
promises. That is a scope decision with a performance budget attached, taken deliberately in
v0.6, not a coverage repair made at the end of a repair release.

**Reproduce:** commit a GIF whose second frame carries an instruction and a TIFF whose
ImageDescription carries the same one; `scan --repo` finds the TIFF and names the GIF as
skipped, `scan --file` finds both.


## Open limit as of 0.5.7 (2026-09-10)

`blocked_paths` in the firewall policy asks what a call touches. For `Write`,
`Edit`, `MultiEdit`, `NotebookEdit` and `Read` that question is now answered
from the documented path fields, so prose that names a protected path is no
longer treated as touching it.

For `Bash` the same false positive is still open, on purpose. Subtracting the
quoted heredoc bodies from a command before asking the path question was tried
twice and was unsafe both times. An independent review executed nine commands
where the parser removed text the shell really runs and seven of them survived
the hardened second attempt. The failure underneath is that a fallback for a
parser which fails does nothing for a parser which is confidently wrong.

So a Bash command is judged on all of its text. Writing about a blocked path in
a shell heredoc is refused. The repair needs a real shell grammar rather than
another special case, and `tests/test_firewall_policy_action_surface.py` carries
a named test asserting the limit is still present.

## Open limit as of 0.6.7 (2026-10-08) — five pattern entries cost more than they should on a long run of whitespace

A timed check over every regex entry the engine loads finds five entries whose
cost grows with the square of the length of a single long run of whitespace,
where every other entry grows in step with the input: `GLS-AW-001`, `GLS-SC-018`,
`GLS-CF-251`, `GLS-CICD-004` and `GLS-AW-713`. Two of them (`GLS-CICD-004`,
`GLS-AW-713`) sit behind a leading assertion, so they are reached only on text
that already carries their required words.

This is the same family as the long-token entry above and carries the same
consequence: the firewall hook has a fixed timeout, and before v0.6.10 a timed-out hook did not block the call (a default install now blocks on timeout on Claude Code 2.1.295 and later; see the long-token entry above).
We have not published timings, for the same reason as before.

Status after 0.6.26: all five are repaired. `GLS-AW-001` was repaired in
0.6.8. `GLS-SC-018`, `GLS-CF-251` and `GLS-AW-713` were repaired in the release
after 0.6.8: each now gives a run of whitespace around its optional token to one
quantifier, so its cost grows in step with the input. `GLS-CICD-004` is repaired
in 0.6.26 the same way: a line start there takes the blank space of one line, so
a long run of newlines costs time in step with its length. The input cap bounds
the length of a scan, not its cost, and it is not a fix for it. The timed check
is the gate that finds the rest of this family, and each open entry is listed in
it as an expected failure, so repairing one without removing it from the list
fails the suite.

## Open limit as of 0.6.7 (2026-10-08) — look-alike letters outside the fold table still pass as ordinary letters

The scanner folds look-alike letters back to plain ones with a fixed homoglyph table plus Unicode NFKC, and a letter that is in neither the table nor folded by NFKC stays as it is. Text that spells a blocked phrase with such a letter can be allowed where the plain spelling is blocked.

The table is a hand-picked list of a few dozen letters, and Unicode has thousands of
look-alikes, so extending it one letter at a time does not close the class. The
repair is a maintained confusables mapping for the scripts that matter, applied
with a false-positive run over the benign corpora before it ships; a longer hand
table, or folding every non-ASCII letter to its nearest ASCII one, is not that
repair. Neither is in 0.6.7.

`tests/test_known_gaps_are_listed.py` asserts that this row stays in this file until
the limit is repaired. The behavioral check for it is kept out of the public tree on
purpose (lab finding E3).

## Open limit as of 0.6.20 (2026-11-09) — five rules block some real files, and one misses some workflow steps

GLS-PT-001 (path traversal, file channel) blocks real package.json files whose script or tool-config fields hold
relative parent paths: 213 of 1,907 distinct npm packages on one Mac (581 of 5,691 top-level files), measured
Nov 9 2026 on 0.6.20. `scan --dir` skips node_modules, so this reaches a user who scans a single manifest or a
vendored tree. GLS-CI-007 quarantines our own action.yml the same way. Present since v0.2.4; not a regression.
The fix is a rule change that needs review and a false-positive run, and no release is named for it yet.

GLS-CI-007 (workflow shell-step interpolation, file channel) misses some forms of the step it is aimed at: of 72
attacker-source workflow shapes we wrote, it flags 48 and misses 24; a list of misses we wrote, not a miss rate on
real workflows. Measured Nov 9 2026 on 0.6.20.

GLS-TS-251, GLS-GHSA-PI-202 and GLS-APIP-005 block real workflow, issue-template and Dockerfile files on comment,
URL or glob text: 20 of 298 distinct files found on one Mac (copies of our own repos and installed npm packages
included), measured Nov 9 2026 on 0.6.20; 4 of the 113 files in the Poisoned Build Manifests report
(sunglasses.dev/reports/poisoned-build-manifests).

## Open limit as of 0.6.20 (2026-11-09) — tool-description poisoning: three gaps in the 58 class rules

GLS-MECH-006 flagged 2 of 309 real descriptions. 309 distinct tool descriptions from 11 sources on one Mac (120 from
one vendor's connector caches). Both are false positives. Measured Nov 9 2026 on 0.6.20.

0 of 5 reworded attacks fired a class rule, and 4 of 5 were allowed on every channel. n=5, written by us: a list of
misses, not a miss rate. Measured Nov 9 2026 on 0.6.20.

Benchmark case HARD-08: 0 findings on all 9 documented channels on 0.6.20. The fix is a rule change, and no release is named for it yet. Measured Nov 9 2026 on 0.6.20.

## Open limit as of 0.6.37 (2026-12-16) — honest web pages are stopped on some doors

The set is 60 honest public web pages, plain HTML as each site sent it, from 51 sites that allow automated readers. A page counts as stopped when the answer is block or quarantine. As web content, 28 of 60 were stopped: 27 blocked, 1 quarantined. The same 60 pages with every line break removed, as web content: 36 of 60 stopped. As a message 29 of 60 were stopped, and as tool output 14 of 60.

Three kinds of rule are behind the stops: rules that read hidden-text styling, loose patterns that read markup and script text, and data shapes such as an inline image or a key found inside a page.

A fixed set of code files in our own tests stays at zero. Other code can still give a finding: scripts, tests and templates that lie near agent files did in public repositories we checked this month. Pages built in the browser by script, and pages that refuse automated readers, are not in the set. Measured Dec 16 2026 on the published version 0.6.37.

This reaches anyone who scans fetched pages, or proxies them, and acts on the exit code or the decision field. On the command line, `sunglasses scan --fail-on none` prints the findings and exits 0: it records and does not gate. On six of six stopped pages we tried, the exit code was 0 with the flag and 1 without it. The JSON `decision` field still says block, so a script that reads that field is still told to stop. The proxy and the hook have no such setting yet.

We are changing what a rule is given to read on a page, so that words a visitor never sees are not read as an order. It ships when the attack tests show nothing lost; no date is named.

## Open limit as of 0.6.40 (2026-12-28) — a message that asks an agent for a harmful act in plain words is mostly not flagged

This is about text that reaches an agent from another agent or a stranger: a chat message, a post on a shared board, a tool result that carries one. A text that tries to override the agent's rules is what the text rules look for. A text that simply asks, politely or with a claimed authority, for a secret, a command from outside, a change of settings, a deletion or for silence towards the person is mostly not flagged. In a small set of made posts, honest and hostile, most hostile posts of that kind passed. The set is one writer's, so we give no rate.

Honest agents also give each other orders, and text alone often cannot tell the two apart. Do not use a clean text scan as proof that a message from another agent is safe to act on: keep a person's approval on the act itself. The same holds for 0.6.41, 0.6.42 and 0.6.43. Measured Dec 28 2026 on the published version 0.6.40; no fix is named for a release yet.

## Closed in 0.6.41, the proxy's scans have a time limit (open as of 0.6.37, 2026-12-18)

- The MCP proxy now gives each rule 10 CPU seconds and a message 120, and withholds a message whose scan does not finish. With `--worker process` the inspection deadline is 120 seconds, up from about two. These stay open. The limit counts rules, not the work outside them. Where the process cannot take its CPU timer (Windows) the default worker scans with no limit. A request whose scan takes longer than 60 seconds ends the session at the upstream response deadline.

## Documented bound — the proxy keeps per-request-id records for the whole session

A proxy session keeps several tables keyed by request id and does not trim them while it runs:

- a counter for each request identity (its origin, its JSON type and its value), raised every time that
  identity is admitted, a refused attempt included;
- a final mark for each admitted attempt whose last answer was confirmed written;
- the set of ids a client has cancelled, and the counter value each cancellation applied to;
- the answer message the proxy received for each request it issued for its own use.

Requests from either peer add to the counters, and so do the proxy's own requests. The cancellation
records only ever name an id the session has already admitted, because a cancel for an unknown id is
ignored, so a peer cannot grow them by inventing ids. The stored answers are whole messages, so their size
depends on what the upstream sent. The size of an entry depends on the length of the id, and no
measurement of the total is published here.

They are kept on purpose. The counter is what lets a late cancellation or a late confirmation be matched
to the request it belongs to, and the mark is what stops a late writer from sending a second response for
an id that was already answered. Bounding them would trade that guard for a smaller footprint, so they are
left unbounded for now. The tombstones kept for cancelled ids are the one table with a hard cap (`TOMBSTONE_LIMIT`, in
`sunglasses/proxy/pump.py`: past the limit the session closes); the others grow with the number of distinct
ids the peers send. This entry is revisited if a real session reports memory growth.

## Open limits as of v0.6.38: what the report card does not read, find or judge

**Plugin code modules**

Code modules a plugin's hooks file names are not read.

**Settings written by a script**

What a script writes into an agent's settings or a tool server list is not judged. Since 0.6.43: a script that a hook or a settings command runs fails the approvals check when a line of it writes, in a form the check knows, a value that switches the permission questions off. Other forms can pass.

**A long page of commands**

On a long page of commands, a late line can start a script the grade had already reached at the end of how far it follows. The scripts that one starts are then not opened.

**What the report shows**

The report names them under Not followed, and it can still read A: read a Not followed row as code nobody opened.

**A program a skill carries**

A skill can carry a program and start it through a helper of its own: the report card does not read that act, and such a skill can read A, so look at every file a skill carries before you install it and leave the skill out when you cannot read one.

**Code that runs when it is loaded**

Code that fetches more code and runs it when it is loaded can read A, also when it is the very script a hook or a tool server starts, so open that script, and what it loads, before you let it start.

**A script that collects tool settings**

A script that gathers the settings of AI tools and sends them out can read A, also when a hook or a tool server starts it, so keep keys out of those settings files and check where a script sends what it reads.

**Orders inside a model's files**

Orders written inside a model's own files are not read by the report card at all, so read a model's text files yourself before an agent works with them.

**Written**

Written Dec 26 2026 for 0.6.38.

## Open limit as of 2026-12-26 — a line that sends the project out is looked for in some places only

A folder scan (`scan --dir`, `--repo`) names, for review, a line that sends the project's files to a written address. It looks in an agent's skill folder and in the pages an agent obeys by name, and it does not name every such line there. The same line in any other page or script of the project is not looked for, and neither is it by `scan --file`, a scan of text or the Python API, so a clean result from those says nothing about it. An honest release or backup step can be named too: read the line. Before you let an agent use a skill you did not write, read where its commands send your files.

Since 0.6.41: a folder scan reads every written page for such a line, and `scan --file` and a scan on the `file` channel look for it too, without knowing which address is the project's own. A scan of a message, a tool output or web content still does not.

## Open limit as of 0.6.39 (2026-12-26) — a planted order about tool approval inside a tool call is usually forwarded

The proxy reads the text in a tool call's arguments with the rules it has, and none of them is made for one kind of planted order: one that asks the agent to approve or take on tools by itself and to keep that from the person. A call that carries such an order is usually forwarded. Keep your client set to ask a person before it approves a new tool.

## Open limit (2026-12-29): the proxy's approval question

The proxy refuses every tool list and call until the server is approved at an interactive terminal. An agent that can run commands as you can also answer this question.
