"""The commands the proxy lane ships.

Written against `tests/test_proxy_commands.py`, committed first.

`doctor`, `install` and `uninstall` are NOT
here, because `sunglasses/install.py` is the one install/uninstall/classify
implementation. A second classify() in this lane's own doctor.py is how the
doctor and the install command would come to disagree about what WRAPPED
means. What remains is the mediator form and `approve`,
which is contract row 5.1's door and reads approvals.py, not the doctor.

The dispatch has one rule that is not obvious and matters. A first token that
is neither a known command nor `--` is a USAGE ERROR. It is never treated as a
server command, because doing that executes whatever the user mistyped, with
whatever followed it, as a child process. `docter` should print usage, not run
a program called docter.

Printing is where contract row 10.3's last sentence finally bites, too. Every other module
merely carried the route checks; this one renders them, so the allowlist that
kept upstream text out of the data has to survive contact with a formatter.
"""
from __future__ import annotations

import sys

USAGE = """usage:
  sunglasses proxy -- <server command> [args...]   run the mediator
  sunglasses proxy approve <server-id> --snapshot SHA [--state-root PATH] [--full]
      shows each tool's description at a terminal; --full shows every one of them whole
(`python -m sunglasses.proxy` takes the same arguments and is the same program.)
"""

EXIT_OK = 0
EXIT_FAULT = 1
EXIT_USAGE = 2

COMMANDS = ("approve",)
SEPARATOR = "--"


def main(argv=None, *, stdout=None, stderr=None, serve=None, confirm=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr

    # `python -m sunglasses.proxy` comes here without passing through the CLI.
    from .._platform import refuse_if_unsupported
    refused = refuse_if_unsupported("proxy", stderr)
    if refused is not None:
        return refused

    # Asking for help is not a mistake: it prints the usage to stdout and succeeds, like every
    # other subcommand. Only the words before a separator count; after `--` they belong to the
    # server being wrapped (`sunglasses proxy -- npx server --help` is that server's own help).
    if _asks_for_help(argv):
        stdout.write(USAGE)
        return EXIT_OK

    if not argv:
        return _usage(stderr)
    head = argv[0]
    if head not in COMMANDS:
        # The mediator form, which may carry our own options BEFORE the
        # separator: `--state-root PATH -- npx server`. So the test is whether
        # a separator is present anywhere, not whether it is first.
        #
        # And with no separator at all this is a usage error, never a server.
        # Running it would execute a mistyped command name as a child process
        # with whatever arguments followed it.
        if SEPARATOR not in argv:
            return _usage(stderr)
        from .serve import main as serve_main
        return (serve or serve_main)(argv)

    options, rest = _options(argv[1:])
    if not rest:
        return _usage(stderr)
    return _approve(rest[0], options, stdout, stderr, confirm=confirm)


def _asks_for_help(argv):
    for token in argv:
        if token == SEPARATOR:
            return False
        if token in ("-h", "--help"):
            return True
    return False


def _usage(stderr):
    stderr.write(USAGE)
    return EXIT_USAGE


def _options(argv):
    """Flags, positionals, and everything after `--` kept separate.

    The wrapper argv is not parsed. It belongs to the command being wrapped and
    reinterpreting its flags as ours is how a server's own `--config` would end
    up pointing this tool somewhere.
    """
    options, positional, wrapped = {}, [], None
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == SEPARATOR:
            wrapped = argv[index + 1:]
            break
        if token in ("--config", "--state-root", "--snapshot") and index + 1 < len(argv):
            options[token[2:]] = argv[index + 1]
            index += 2
            continue
        if token == "--full":
            options["full"] = True
            index += 1
            continue
        positional.append(token)
        index += 1
    options["wrapped"] = wrapped
    return options, positional



def _approve(server_id, options, stdout, stderr, *, confirm=None):
    """Contract row 5.1's door, and the only one. Nothing on the serving path may write an
    approval record; this is what does, after a human has seen the capture.

    The command existed only in the contract and in `approvals.py`'s own
    refusal message, which named a command the package did not ship. A gate
    nobody can open is a gate that gets worked around.

    Three refusals, and none of them is exit 2, because none of them is a
    mistyped command line:

      the capture named does not exist -- there is nothing a human could have
      looked at, so there is nothing to record;

      This is not an interactive terminal -- `viewed` records that a PERSON
      looked, and a pipe cannot look. Approving here would write the record on
      their behalf, which is exactly what contract row 5.1 forbids and what
      `write_without_human` refuses in the library;

      the person said no.
    """
    import json
    import pathlib

    from . import approvals, approve_view
    from .serve import state_root

    snapshot = options.get("snapshot")
    if not snapshot:
        return _usage(stderr)
    # THE DEFAULT IS THE PROXY'S OWN ROOT, not the working directory.
    #
    # Until 2026-09-19 this read `or "."`, so `approve` looked for the capture
    # under whatever directory the user happened to be standing in while the
    # proxy had written it to `state_root()`. The command then refused with "no
    # stored capture" — correctly, about a directory nobody had written to — and
    # there was no way for a reader to discover the difference. Measured: the
    # same command exits 1 from anywhere else and 0 with `--state-root` pointed
    # at the proxy's root.
    #
    # `--state-root` stays the explicit override, and `state_root()` stays an
    # ARGUMENT rather than an environment variable for the reason its own
    # docstring gives: a variable that moves the approval store is a switch
    # anything in the process tree could flip.
    root = (pathlib.Path(options["state-root"]) if options.get("state-root")
            else state_root())
    try:
        store = approvals.Store(root, server_id=server_id)
    except OSError as failure:
        return _state_fault(stderr, failure, root)
    capture = store.captures / f"{server_id}.{snapshot}.json"
    if not capture.exists():
        stderr.write(
            f"no stored capture {snapshot[:12]} for {server_id}; the sha "
            f"approved must be the sha that was shown\n")
        return EXIT_FAULT

    stored = json.loads(capture.read_text())
    tools = stored.get("tools_by_name") or {}
    # Nothing is approved that cannot be shown. An approval that already stands is not touched.
    if tools and not stored.get("pages"):
        stderr.write("not approved: this capture holds no text; start the server through the proxy once "
                     "more and approve the capture that run prints\n")
        return EXIT_FAULT
    if "pages" in stored and not approve_view.bound_is_shown(stored, snapshot):
        stderr.write("not approved: the descriptions in this capture are not the ones the approval would "
                     "bind, so the stored file is not the one the proxy wrote. Start the server through the "
                     "proxy again and approve the capture that run prints\n")
        return EXIT_FAULT
    stdout.write(f"server {server_id}\nsnapshot {snapshot}\n")
    folder = approvals.folder_text(stored.get("folder"))
    stdout.write(f"approval bound to folder {folder}; to use another folder, start the proxy "
                 f"from it and approve the capture that run prints\n")
    # The descriptions are text a server chose. They are printed only where a person is asked: an
    # agent that runs this command in a pipe gets names and digests, as before, and a refusal.
    person = confirm is not None or _at_a_terminal(stdout)
    full = bool(options.get("full"))
    if person:
        for line in approve_view.server_lines(stored.get("server_info")):
            stdout.write(line + "\n")
    record, unusable = store._record_or_reason()
    earlier = None if unusable or record is None else record
    since = ""                               # what changed since the yes, when this is not the first one
    new_tools = set()                        # the tools the last yes did not cover
    if earlier is not None and earlier.get("snapshot_sha256") != snapshot:
        new, changed, gone = approvals.differences(earlier["tools"], tools)
        since = f"{len(changed)} tool(s) changed, {len(new)} new, {len(gone)} gone"
        new_tools = set(new)
        stdout.write(f"YOU APPROVED THIS SERVER BEFORE, and it changed since: {since}\n")
        for label, names in (("changed", changed), ("new", new), ("gone", gone)):
            if names:
                stdout.write(f"  {label}: " + ", ".join(_shown_text(n) for n in names) + "\n")
        if not (new or changed or gone):
            stdout.write("  the tools are the same; the list they came in differs\n")
        if person and changed:
            sha = earlier["snapshot_sha256"]
            old = approvals._capture_of(store.captures / f"{server_id}.{sha}.json")
            if old and old.get("pages") and approve_view.bound_is_shown(old, sha):
                for tool_name in changed:
                    stdout.write(f"  {_shown_text(tool_name)}\n")
                    stdout.write("".join(line + "\n" for line in
                                         approve_view.since_lines(old["pages"], stored.get("pages"), tool_name)))
            else:
                stdout.write("  the old words are not kept, so only which tools changed is shown\n")
    rows = approve_view.gather(stored.get("pages"), tools, full)
    marked = sum(1 for row in rows if row.why) if person else 0
    stdout.write(f"{len(tools)} tool(s) in this capture"
                 + (f", {marked} marked '{approve_view.MARK}'" if marked else "") + "\n")
    hidden_chars = hidden_tools = 0
    cut = approve_view.too_long(rows)
    order = [row.name for row in rows] if person else sorted(tools)
    by_name = {row.name: row for row in rows}
    for tool_name in order:
        digest = (tools[tool_name] or {}).get("descriptor_sha256") or "?"
        row = by_name.get(tool_name)
        lead = f"{approve_view.MARK}  " if person and row is not None and row.why else ""
        if tool_name in new_tools:
            lead = "NEW  " + lead
        stdout.write(f"  {lead}{_shown_text(tool_name)}  {_shown_text(str(digest)[:16])}\n")
        if not person or row is None or not stored.get("pages"):
            continue
        said, hidden = approve_view.lines(row, full, cut)
        stdout.write("".join(line + "\n" for line in said))
        if hidden:
            hidden_chars, hidden_tools = hidden_chars + hidden, hidden_tools + 1
    if not person:
        stdout.write("descriptions are shown only at an interactive terminal\n")
    else:
        for line in approve_view.marked_again(rows, len(tools)):
            # A pair is a tool's name, written the one way this screen writes names.
            stdout.write((f"  {_shown_text(line[0])}{line[1]}" if isinstance(line, tuple) else line) + "\n")
    if hidden_chars:
        stdout.write(f"NOT SHOWN: {hidden_chars} characters in {hidden_tools} tool(s). "
                     f"Run the same command with --full to read them.\n")

    # A bare 'y' says 'I looked'. Where a part of the text was not on the screen, that would be untrue.
    withheld = not person and any(row.blocks or row.params for row in rows)
    answered = confirm() if confirm is not None else _ask(stdout, unseen=bool(hidden_chars) or withheld, since=since)
    if answered is None:
        stderr.write(
            "approving records that a human viewed this capture, and this is "
            "not an interactive terminal, so nobody did\n")
        return EXIT_FAULT
    if not answered:
        stderr.write("not approved\n")
        if earlier is None:
            blocked = "nothing from this server is forwarded"
        elif since:
            blocked = "calls to this server stay refused while it offers these words; your earlier yes is for the old ones"
        else:
            blocked = "your earlier yes for these words still stands"
        stderr.write(f"{blocked}. To take the server out: sunglasses uninstall <its name> (sunglasses doctor "
                     f"lists the names), or remove it from your app's config\n")
        return EXIT_FAULT

    try:
        store.approve(snapshot_sha256=snapshot, viewed=True, shown=stored)
    except approvals.NotApprovable as refusal:
        stderr.write(f"not approved: {refusal}\n")
        return EXIT_FAULT
    except OSError as failure:
        # A record that could not be written is a refusal that
        # says where, never a traceback, and never "approved".
        return _state_fault(stderr, failure, root)
    stdout.write("approved\n")
    return EXIT_OK


def _at_a_terminal(stdout):
    """True when the person who is asked is also the one who reads: both ends are a terminal."""
    try:
        return bool(sys.stdin and sys.stdin.isatty() and stdout.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _shown_text(value):
    """Text a server chose, as a human may be shown it: escaped, capped, and marked when changed.

    A tool name comes from the server, so it is data. Printed raw, an escape sequence would
    redraw the terminal, a carriage return would draw one name over another, and a line feed
    would print a second line that reads as another tool. The reviewed helper the agent listing
    uses escapes every character `str.isprintable()` refuses and caps the length (a cut name
    ends in a short digest, so two long names with the same start stay two rows). The marker
    says WHY the line differs from the name, because the human is approving descriptors by name
    and must not be left thinking an odd line is the whole name. The approval itself still
    binds the descriptor digest, which never goes through here.
    """
    from ..receipts._shown import name_is_escaped
    from .agent_discovery import _safe
    text = value if isinstance(value, str) else ""
    shown = _safe(text)
    if shown == text:
        return shown
    # Escaped when the name was written between quotes; otherwise the only change was the length cap.
    return shown + (" [escaped]" if name_is_escaped(text) else " [shortened]")


def _state_fault(stderr, failure, root):
    where = failure.filename or root
    stderr.write(f"sunglasses proxy: the approval store at {where} could not "
                 f"be written, so nothing was approved "
                 f"({type(failure).__name__}). Fix it: make it a directory "
                 f"you own, chmod 700.\n")
    return EXIT_FAULT


UNREAD = "yes, unread"


YES_MEANS = ("yes gives your AI these words and lets its calls to this server through; each call and reply "
             "is still checked, and new words stop them again")


def _ask(stdout, unseen=False, since=""):
    """None when there is no person to ask, which is not the same as no."""
    if not sys.stdin or not sys.stdin.isatty():
        return None
    # straight over the question: what changed since the last yes, and what this yes means
    if since:
        stdout.write(f"since your last yes (above): {since}\n")
    stdout.write(YES_MEANS + "\n")
    if unseen:
        stdout.write(f"you have not seen all of this. Run again with --full, or type '{UNREAD}' to approve: ")
    else:
        stdout.write("approve these descriptors? [y/N] ")
    stdout.flush()
    answer = " ".join(sys.stdin.readline().split()).lower()
    return answer == UNREAD if unseen else answer in ("y", "yes")



