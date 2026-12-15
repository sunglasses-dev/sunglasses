## The Firewall, from detector to control (v0.4)

Everything above this line *reports*. The firewall *stops*. It installs as a
Claude Code `PreToolUse` hook and answers one question before every tool call (**best effort**, since the hook runs under a 10-second timeout; its optional pattern lane stops itself at 7 seconds and answers ask, and a default install sets `onFailure: "block"`, so a hook that still times out refuses the call on Claude Code 2.1.295 and later; see [KNOWN_VERSION_GAPS.md](https://github.com/sunglasses-dev/sunglasses/blob/main/KNOWN_VERSION_GAPS.md)).
**does this action violate a fact we can prove?**

```bash
sunglasses init            # wire it into .claude/settings.json (--global for ~/.claude)
sunglasses pin             # record a SHA-256 of every MCP tool descriptor
sunglasses pin --check     # did a server change a tool description under you?
sunglasses pin --yes       # same, pre-consented (for unattended runs)
sunglasses receipts        # the audit trail
sunglasses init --uninstall
```

### What runs, and what does not

Two sentences, because the difference matters and vague reassurance is worse
than none.

- **The static scanner does not execute scanned content.** Files, text, images,
  PDFs and archives are read as data. Nothing in them is run.
- **`sunglasses pin` launches your configured MCP servers** to read their tool
  lists (that is the only way to learn what a tool descriptor says) **and it
  asks first.** It prints the exact command lines it is about to start and waits
  for you. With no terminal to ask (a timer, a `SessionStart` hook, CI) it
  refuses instead of launching, unless you consent first with `--yes` or
  `SUNGLASSES_PIN_CONSENT=1`. That consent is read from your environment only,
  never from a repository, a `.env`, or project settings, so a scanned project
  can never authorise the launching of your servers.

**Upgrading to v0.5.6.** If you wired `sunglasses pin --quiet` into a timer or a
`SessionStart` hook, add `--yes` (or set `SUNGLASSES_PIN_CONSENT=1` in that job's
environment). From v0.5.6 an unattended `pin` without consent refuses with exit 2
and a one line notice on stderr instead of starting your servers. Nothing in
`sunglasses init` creates those jobs (it wires the firewall hook and nothing
else), so if you have one, you wrote it, and it is yours to update.

**Upgrading to v0.6.16.** `sunglasses pin` and `sunglasses pin --check` end with exit 3 when a config file
could not be read and nothing else failed. Drift under `--check` still ends 1, and a refused consent ends 2.
Without `--quiet` the file is named on stdout with its reason; servers declared in it are not read. v0.6.15
ended 0 there, so a job that tests for exit 0 should expect 3.

Also new in v0.5.6, a single positional argument that looks like a path and does
not exist is a usage error (exit 2) rather than text to scan. `sunglasses scan
./missing.txt` used to scan the 15-character *string* and report a clean pass.
If you meant the string, use `--text`.

### The one rule it will not bend

| | |
|---|---|
| **Deterministic facts → HARD BLOCK** | A credential in an outbound payload. A tool descriptor whose hash changed. A rule you wrote yourself. Checkable. Being wrong is a bug, not a judgement call. |
| **Detections → ask you, never block automatically** | Pattern and intent matches are *probabilities*. Denying outright on a probability is how a security tool becomes the thing that breaks your work. The check that asks you is the opt in warn lane (`touch ~/.sunglasses/warn-lane`); it is off by default. |

That split is enforced by tests, not by good intentions. The WARN lane is swept
across every keyword bearing pattern in the database and asserted to only ever
return `ask`, including at `critical`, where the enforcement mapping would have
said "block".

### What it blocks

1. **Secrets leaving.** AWS, GitHub, Anthropic, OpenAI, Slack, Google, Stripe,
   PEM private keys and signed JWTs, matched by exact format, only on tool calls
   that can actually put bytes on a wire. `$TOKEN`, `<YOUR_KEY>` and
   `sk-ant-REPLACE_ME` are not secrets and are never treated as such.
2. **Tool descriptor rug pulls.** `sunglasses pin` records what each MCP tool
   said when you approved it; `sunglasses pin --check` tells you if it changed.
3. **Your own policy.** `~/.sunglasses/policy.yaml`.

```yaml
blocked_paths:
  - ~/.ssh/id_rsa
  - ~/.aws
allowed_hosts:
  - api.github.com
  - pypi.org
```

`sunglasses init` **asks** whether to enable a recommended set of credential path
blocks (the private key files, `~/.aws`, `~/.config/gcloud`, `~/.netrc` and
friends). Say yes and `cat ~/.ssh/id_rsa | curl -d @-` and
`curl -d @~/.aws/credentials` stop working. They are the shapes that carry no key in the
command text, and so are invisible to the secret detector above. Say no, or run
`--no-policy`, and no path or host rule is enforced. A noninteractive install
(CI, a Dockerfile, `| sh`) writes the same rules **commented out** (silence is never
read as consent, and a fresh install still adds no path or host rule you did not ask for).

After either answer `sunglasses init` prints one line with the state of the policy
file and its path, and `sunglasses receipts` marks each call whose receipt records
that it ran with no policy or with one that lists nothing enabled, with the state the
hook wrote.

`~/.ssh` as a whole directory is deliberately *not* in that list, because it would block
`ssh-copy-id`, `~/.ssh/config` and `known_hosts`, which is ordinary work. The
private key files are named individually and matching is boundary aware, so
`id_rsa.pub` is untouched.

### Honest limits

- **Descriptor pinning is not live.** `PreToolUse` does not hand a hook the tool
  descriptor, and fetching one would mean a network round trip on every tool
  call. So the hook can only see *whether a tool is pinned*; a description
  swapped between two `pin` runs is caught by `pin --check`, not in the act.
  Closing that window needs a resident process (that is v0.5, not this).
- **It sees the tool call, not the file behind it.** The scan reads
  `tool_input`, so a command that makes the shell fetch the secret
  (`curl --data-binary @.env`, `cat .env | curl -d @-`) carries no credential
  material in the text we are handed, and is not blocked. Verified, not
  theoretical. Closing it means either resolving file references at hook time or
  watching the process itself; both are v0.5 work, and claiming coverage we do
  not have would be worse than the gap.
- **It reads the call as text, so an interpreter or an indirection hides the
  channel.** The egress check recognises network *commands* (`curl`, `wget`,
  `ssh`, the web tools). A one liner that opens the socket itself
  (`python3 -c "…socket…"`, `node -e "…https.request…"`, `bash`'s `/dev/tcp`)
  carries the credential in plain sight and still defers, because nothing in
  the text looks like sending. The mirror case is material that is present but
  unreadable (base64, an env var, a file reference) where we can see the
  channel and not the secret. Both are the same limit from two sides. This is a
  text control on one tool call, not a runtime one. Widening it to "sensitive
  material anywhere near a command" was measured and rejected, it fires on
  `aws configure set` and ordinary credential setup, and a guard that shoots
  healthy work gets uninstalled. Resolving it properly needs the resident
  process in v0.5. **Do not read the two fixes in 0.4.2 as closing this.**
- **A Bash command that only NAMES a protected path is still denied.** If your
  policy lists a path under `blocked_paths`, writing documentation about that
  path through a shell heredoc is refused exactly like writing to it. The file
  tools were repaired in 0.5.7 and read their documented path fields, so `Write`
  and `Edit` treat their content as data. Bash was not, and that is deliberate.
  Two attempts to subtract quoted heredoc bodies before asking the path question
  both let real operations through. An independent review executed nine shapes
  where the parser removed text the shell actually runs, including a quoted
  heredoc piped into `bash`, an apparent opener inside a comment or inside an
  arithmetic shift and a delimiter word longer than the token matched. Judging
  the whole command costs a false positive on prose. Guessing at the structure
  cost real deletions, so a Bash command is judged on all of its text until a
  real grammar exists. A test asserts this limit is still here and it is what
  fails when the lane is repaired.

- **The WARN lane is off by default**, and the reasons are measurements, not
  taste. A few ordinary tool calls escalate (a plain `curl -s pypi.org` has read
  as a dangerous shell command), and the lane adds time to every call, about
  138 ms per tool call with it on against 30 ms with it
  off, measured on 0.6.24, 2026-11-15 (ledger entry). Enable with
  `touch ~/.sunglasses/warn-lane` if you want it anyway.
- **On older Pythons one regex can outrun the WARN lane clock.** The 7 second
  budget is a timer signal, and before Python 3.11.6 and 3.12.1 the regex engine
  only notices a signal inside one long match attempt. A single search that makes
  many short attempts over a long input therefore runs to its end first. The fix
  lives in CPython itself (issue 109631). If you turn the WARN lane
  on, use Python 3.11.6, 3.12.1 or newer. macOS ships 3.9 as /usr/bin/python3.
- **Large content passed as tool input can use up the WARN lane clock on any
  Python.** On a long document of tens of kilobytes (a big file written in one call or
  a large pasted payload) the 7 seconds can add up over hundreds of pattern checks
  plus building the pattern database on the first call, with no single slow
  pattern to blame. When the clock runs out the lane stops and asks you, and
  that call reaches you without a completed pattern check. Hard blocks do not
  use this clock and are unaffected.
- **A crash inside the check falls through, and says so.** An error while
  checking defers to Claude Code's own permission flow with a notice that the
  call was NOT checked, rather than wedging your agent. A hook that times out or
  cannot start is different. A default install refuses the call on Claude Code
  2.1.295 and later (`init --fail-open` lets it through; older hosts ignore the
  key). A *dead control* is different again.
  if the policy file is missing, empty, unreadable or unparseable, or if the audit
  trail cannot be written, the firewall now ASKS and names which control is down,
  and unreadable includes the shapes that are not a file you can read at all. A
  FIFO, socket, device node or directory in that path is answered from metadata
  before anything opens it, because a FIFO with no writer blocks in the kernel
  and a blocked hook is ended by the harness at its timeout, which refuses the call on a default install and lets it through under `--fail-open`. A NUL byte
  anywhere in the policy counts as unparseable, comments included, since YAML will
  happily keep one inside a value, and a path with a NUL in it silently matches
  nothing, which is the one answer indistinguishable from a clean scan.
  because an empty answer on the wire is indistinguishable from "checked, nothing
  found". A missing policy only counts as dead where one was installed; a machine
  that never configured one is not nagged.
  Those write a receipt saying the call was *not* checked, because a firewall
  that is quietly off is worse than no firewall, but the receipt is conditional
  on reaching the write with working storage, and two cases do not get one. The
  audit trail state is itself the case where the trail cannot be written, so it
  ASKS and records nothing. A DENY under obstructed storage is enforced and may
  fail to record. "Every such event writes a receipt" would be false in exactly
  the states this section is about, so it is not claimed.

  The precedence, so an unrecorded event is not read as an unchecked one. A
  later lane still decides. A dead policy does not short circuit the rest of the
  call, and its failure rides along in whatever receipt that call produces. An
  audit trail failure never weakens a DENY (the block is enforced whether or
  not it can be written down).

  One failure cannot write that receipt at all, which happens if the harness kills the hook
  on its timeout, nothing runs to write
  anything. So an `in_flight` record is appended *before* the check begins, and
  the decision record references it. An opening record with no terminal partner
  is named by `sunglasses receipts --verify`, which exits nonzero. What that
  proves is that the pair is incomplete, and no more. The evaluation may still
  be running, the hook may have been killed, or the decision may have been made
  and enforced with only the terminal write failing. The record cannot tell
  those apart and does not pretend to. It does not make the hook fail closed,
  which is the harness's contract rather than ours, and it does not establish
  that the tool call ran. It makes the gap visible instead of silent.

  One more failure has its own answer, the secret check itself raising an
  exception on an outbound call. If that call also looks credential shaped
  (a known key prefix followed by a long token, or a private key line), the hook
  asks instead of passing it through, and the question says the secret check
  was down. With the default setting, any other call hit by that fault passes through when its receipt can be written, with the failure in the receipt; when the receipt cannot be written the hook asks in place of the pass through. A deny stays a deny, and a block stays a failed hook.
  Not measured. What the host does with that question in an unattended run, when its permissions are
  turned off, or when an allow rule already covers the call.
  `sunglasses init --on-error {ask,deny,defer,block}` writes `~/.sunglasses/on-error`
  to change that. `deny` refuses without asking, `defer` keeps the quiet
  pass through, and `block` ends the hook as a failed hook on every secret check fault, even when the receipt cannot be written.

  Both records depend on the write succeeding. A full disk, a read only volume
  or a kill between the two appends leaves a file that is missing lines or ends
  in the middle of a line, so `--verify` counts every line it cannot read, prints it with its
  file and line number, and reports the run as incomplete rather than clean.
  Receipts are read as bytes and decoded a line at a time, so unreadable lines
  are located at the line boundary, including a write cut inside a multibyte
  character, and one damaged line never costs you the rest of the file.

### Cost

About 30 ms per tool call with the pattern lane off (the default) and about
138 ms with it on (the hook command, whole process, min of 15 runs,
a benign Bash call, measured on 0.6.24, 2026-11-15, on an Apple silicon Mac (arm64, macOS); bare Python
startup is 20 ms of that). Zero network calls (nothing about your work leaves the
machine). These figures time the hook command the installer writes, started from a development copy of the code, so an installed copy can differ. An invocation appends two lines when both writes succeed, one when the check
starts and one when it decides, to `~/.sunglasses/receipts/YYYY-MM-DD.jsonl`,
recording a SHA-256 of the tool input and never the input itself. A hook killed
between the two leaves only the first, which is the case these records exist to
make visible, so "every invocation appends two lines" is not a promise this
makes. `sunglasses receipts --verify` reads each day file into memory whole, so
its cost is memory rather than time. A 50 MB day file peaks near 380 MB of
resident memory, roughly seven times the file, measured on an M series Mac.
Reading it a line at a time instead is a later change, not one this makes.
