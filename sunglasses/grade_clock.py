"""A clock for every file of a grade.

Python cannot stop a regular expression from inside its own process, so a time budget checked between checks only notices a slow pattern after it
has run. The grade therefore reads every file in a child process that it can stop: one child for the whole run, asked about one file at a time, with
a limit for each question. A file that goes past its limit is named, the child is stopped and a new one answers the next file. When the time of
the whole run is spent the files not yet read are named and the letter is capped (the caller does that; the clock only says how much is left).

The limit counts the processor time the child itself used, so other work on the machine does not use it up and does not move a letter. The child sets the
system's own processor-time alarm (ITIMER_PROF) before each question, and the system ends the child when it rings, also in the middle of one pattern.
Behind it stands a backstop by the clock, for a child that is given hardly any processor time or waits for a disk: BACKSTOP_SECONDS for one question and
RUN_BACKSTOP_SECONDS for all the questions of a run. A stop by the backstop is told apart (`Reply.by_clock`), because the row then says so. A system
without that alarm (Windows) keeps the limit by the clock.
The list of what starts a run, with the follow of the names it holds, is one question about the whole folder with a limit of its own (FOLLOW_SECONDS): when it
is not answered in time, every file it was reading is named and the letter is capped.

The child is the isolated interpreter the grade already used for a long file (-I, -S, -B, an empty folder to run in), so a module planted in the graded
folder is never loaded. Requests and answers are one JSON document per line. An answer is a list of parts (one per check, sent as that check ends, so a
check that ran out of time costs only itself) and then a result.
"""
import json
import os
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time

from . import reader_lines

SCAN_TIMEOUT_S = 900        # the scan's own limit; kept here so the command help can name it without loading the grade
RUN_SECONDS = 180.0         # all the time one run may spend in the child for its files together (grade_inputs.CHECK_SECONDS_TOTAL reads it)
FILE_SECONDS = 30.0         # the most one file may take for one question: a backstop well past the slowest honest file, not the bound (the size limit is)
FOLLOW_SECONDS = 60.0       # the most the list of what starts a run may take, with the following of its names: a question about the whole folder, not about one file
BACKSTOP_SECONDS = 120.0    # by the clock: the longest the run waits for the answer to one question, however little processor time the child was given
RUN_BACKSTOP_SECONDS = 720.0      # by the clock: the longest the run waits for all of them together (four times RUN_SECONDS, as one question has four times its own)

# True where the system can stop the child by the processor time it used (every POSIX system Python runs on); False on Windows, where the limits count clock time.
PROCESSOR_TIME = (hasattr(signal, "setitimer") and hasattr(signal, "ITIMER_PROF") and hasattr(signal, "SIGPROF")
                  and hasattr(signal, "pthread_sigmask") and hasattr(signal, "SIG_UNBLOCK"))

_CHILD_CODE = (
    "import sys\n"
    "sys.path.append(sys.argv[1])\n"
    "from sunglasses import grade_clock\n"
    "grade_clock.serve()\n")


def seconds_used():
    """A count of seconds that grows the way the limits count: this process's own processor time, or the clock where the limits are kept by the clock."""
    return time.process_time() if PROCESSOR_TIME else time.monotonic()


class Reply:
    """What came back for one question: status "ok", "timeout" (the limit passed and the child was stopped) or "broke" (no child, or it ended);
    `parts` are the (key, value) pairs that arrived before the end; `result` is the answer when status is "ok"; `seconds` is what the question used of
    the time of the run. `by_clock` is None, or, when the backstop ended the wait and not the limit, ("question" or "run", its seconds)."""
    __slots__ = ("status", "parts", "result", "seconds", "by_clock")

    def __init__(self, status, parts, result, seconds, by_clock=None):
        self.status, self.parts, self.result, self.seconds, self.by_clock = status, parts, result, seconds, by_clock


class Worker:
    """The one child of a run. Use as a context manager; `call` asks a question that may use at most `seconds`."""

    def __init__(self):
        self._proc = None
        self._lines = None
        self._neutral = None
        self._next = 0
        self.waited = 0.0           # seconds by the clock this run has waited on the child
        self.starts = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._stop()
        if self._neutral is not None:
            try:
                self._neutral.cleanup()
            except OSError:
                pass
            self._neutral = None

    # -- the child --------------------------------------------------------------------------------------------------------------------------
    def _start(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        from . import _launch
        refused = _launch.refusal()
        if refused is not None:
            raise _launch.LaunchRefused(refused)
        if self._neutral is None:
            self._neutral = tempfile.TemporaryDirectory(prefix="sunglasses-child-")
        self._proc = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", _CHILD_CODE, here], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, cwd=self._neutral.name)
        self.starts += 1
        lines = queue.Queue()
        self._lines = lines

        def read(proc=self._proc):
            try:
                for raw in proc.stdout:
                    lines.put(raw)
            except (OSError, ValueError):
                pass
            lines.put(None)

        threading.Thread(target=read, daemon=True).start()

    def _stop(self):
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            proc.kill()
        except OSError:
            pass
        for pipe in (proc.stdin, proc.stdout):
            try:
                pipe.close()
            except (OSError, ValueError):
                pass
        try:
            proc.wait(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass

    def _ended_by_the_alarm(self):
        """Whether the child, whose answers ended, was ended by its own processor-time alarm: the limit passed, and nothing broke."""
        try:
            return PROCESSOR_TIME and self._proc.wait(timeout=5) == -signal.SIGPROF
        except (subprocess.TimeoutExpired, OSError):
            return False

    # -- a question -------------------------------------------------------------------------------------------------------------------------
    def call(self, op, args, seconds):
        """Ask `op` with `args` (JSON-able), which may use at most `seconds`: of the child's processor time, with the backstops by the clock behind it,
        or by the clock where the system has no such alarm. A limit that has passed stops the child."""
        wait, by_clock = seconds, None
        if PROCESSOR_TIME:
            left = RUN_BACKSTOP_SECONDS - self.waited
            wait, by_clock = (BACKSTOP_SECONDS, ("question", BACKSTOP_SECONDS)) if left >= BACKSTOP_SECONDS else (left, ("run", RUN_BACKSTOP_SECONDS))
            if wait <= 0:
                return Reply("timeout", [], None, 0.0, by_clock)
        began = time.monotonic()
        reply = self._ask(op, args, seconds, began + wait, by_clock)
        waited = time.monotonic() - began
        self.waited += waited
        if not PROCESSOR_TIME:
            reply.seconds = waited
        elif reply.seconds is None:                # the child ended without telling what it used: never more than it was given
            reply.seconds = min(waited, seconds)
        return reply

    def _ask(self, op, args, seconds, deadline, by_clock):
        self._next += 1
        ident = self._next
        request = (json.dumps({"id": ident, "op": op, "args": args, "seconds": seconds if PROCESSOR_TIME else None,
                               **({"language": True} if reader_lines.READING["language"] else {})}) + "\n").encode("utf-8")
        for attempt in (0, 1):
            try:
                if self._proc is None or self._proc.poll() is not None:
                    self._stop()
                    self._start()
                self._proc.stdin.write(request)
                self._proc.stdin.flush()
                break
            except (BrokenPipeError, OSError, ValueError):
                self._stop()
                if attempt:
                    return Reply("broke", [], None, None)
        parts = []
        while True:
            wait = deadline - time.monotonic()
            try:
                raw = self._lines.get(timeout=max(wait, 0.0)) if wait > 0 else self._lines.get_nowait()
            except queue.Empty:
                self._stop()            # the wait is over: the child is stopped and the next file gets a new one
                return Reply("timeout", parts, None, 0.0, by_clock)
            if raw is None:
                rang = self._ended_by_the_alarm()
                self._stop()
                return Reply("timeout", parts, None, seconds) if rang else Reply("broke", parts, None, None)
            try:
                got = json.loads(raw)
            except ValueError:
                continue
            if got.get("id") != ident:
                continue
            if "part" in got:
                parts.append(tuple(got["part"]))
            elif "result" in got:
                if got.get("cuts"):
                    from . import grade_cuts
                    grade_cuts.hold(got["cuts"], args.get("path"))
                return Reply("ok", parts, got["result"], got.get("seconds"))


# ---- what the child does -------------------------------------------------------------------------------------------------------------------
def _checks(args, emit):
    from . import grade_checks as g
    only = tuple(args["only"]) if args.get("only") else None
    g._run_checks_here(args["text"], args.get("path", ""), lambda key, value: emit((key, value)), only)
    return None


def _notes(args, emit):
    from . import grade_checks as g
    return {"notes": g.run_notes(args["text"], args["fails"], args.get("path", ""))}


def _orders(args, emit):
    from . import grade_checks as g
    from . import grade_orders as go
    try:
        return {"found": go.find_orders(args["text"], g.fold_text(args["text"]), seconds=args["seconds"], on_found=lambda hit: emit(("order", hit)))}
    except go.OrderBudget as stop:
        return {"error": "OrderBudget", "found": list(stop.found)}
    except (TimeoutError, MemoryError, RecursionError) as exc:
        return {"error": type(exc).__name__, "found": list(getattr(exc, "found", ()))}


def _script(args, emit):
    from . import grade_checks as g
    lines, said = g.script_fetch_and_run_said(args["text"], args.get("path", ""), args.get("printed", True))
    if args.get("by_itself"):
        lines = sorted(set(lines) | set(g.script_package_address_lines(args["text"], args.get("path", ""))))
    return {"lines": lines, "said": said, "partial": bool(g.script_read_in_part(args["text"]))}


def _switch(args, emit):
    from . import grade_switch_runs as runs
    sure, look = runs.switch_lines(args["text"], args["path"])
    return {"sure": sure, "look": look}


def _config(args, emit):
    from . import grade_checks_config as cc
    found, cut = cc.read_config(args["path"], args["text"]), cc.cut_cause(args["text"], args["path"])
    return {"found": found, "partial": cut is not None, "cut": cut}


def _code(args, emit):
    from . import grade_code as gc
    text, path, hosts = args["text"], args["path"], tuple(args["hosts"])
    printed, image = args.get("printed"), args.get("image", False)
    fails, notes = gc.code_takes_secrets_result(text, path, hosts, printed, image)
    broke = gc.code_value_reading_broke(text, path, hosts, printed, image)
    named = gc.code_act_names(text, path, hosts, printed, image)
    self_run, login = gc.code_hosts_to_look_at(text, path, hosts, printed)
    return {"fails": list(fails), "broke": broke, "notes": list(notes), "named": [[line, list(acts)] for line, acts in named.items()],
            "self_run": list(self_run), "login": [list(x) for x in login],
            "below_home": [list(x) for x in gc.code_deletes_below_home(text, path)]}


def _linked(args, emit):
    from . import grade_code as gc
    broke = []
    found = gc.code_linked(args["files"], tuple(args["hosts"]), broke)
    return {"files": [[rel, list(fails), list(notes), [list(x) for x in named]] for rel, (fails, notes, named) in found.items()], "broke": broke}


def _follow(args, emit):
    """The list of what starts a run and the follow of the names it holds, for one folder: the same work the grade did in its own process before."""
    from . import grade_inputs as gi
    roots = [tuple(r) for r in args["roots"]]
    tasks = [tuple(t) for t in args["tasks"]]
    aside = [tuple(r) for r in args.get("aside", ())]
    def answer(listed):
        rows, notes, result = listed
        told = {"rows": [list(r) for r in rows], "notes": [list(n) for n in notes], "kinds": dict(result.kinds), "steps": dict(result.steps),
                "obeyed": sorted(result.obeyed), "carried": sorted(result.carried), "run_by": dict(result.run_by), "handed": sorted(result.handed),
                "hook_run": sorted(result.hook_run), "judged": result.judged, "acts": [list(a) for a in result.acts], "reached": sorted(result.reached), "named_only": sorted(result.named_only), "told": dict(result.told),
                "long_pages": sorted(result.long_pages), "waited": dict(result.waited), "extra": sorted(result.extra), "aside": sorted(result.aside), "base_run_by": result.base_run_by, "base_media": sorted(result.base_media),
                "base_obeyed": sorted(result.base_obeyed), "cut_seconds": result.cut_seconds,
                "media_run": sorted(result.media_run), "imports": sorted(result.imports, key=repr), "ran": sorted(result.ran), "sought": sorted(result.sought),
                "not_followed": [list(n) for n in result.not_followed], "unread": [list(u) for u in result.unread]}
        if args.get("chain"):          # asked for by `owners`: who led to whom, and the files whose scripts or targets were entered
            told["edges"] = sorted(([source, target, runs] for source, target, runs in result.edges if source), key=repr)
            told["entered"] = sorted({command[0] for command in result.commands})
        return told

    def hand_over(listed, waiting, seconds):          # sent before the later command lines, so a step stopped in them keeps the rest
        emit(("before_later_lines", {"answer": answer(listed), "waiting": waiting, "seconds": seconds}))

    return answer(gi.list_and_follow_here(roots, tasks, args["walked"], args["root"], args["root_real"], tuple(args["exclude"]) or None, hand_over, aside, bool(args.get("by_time"))))

def act_readings():
    """{name: reading} of the settings-file readings the grade asks about one file, by the name the parent sends."""
    from . import grade_settings_acts as acts
    return {"check_model_address": acts.check_model_address, "check_key_to_other_address": acts.check_key_to_other_address,
            "self_run_key_hosts": acts.self_run_key_hosts, "key_host_words": acts.key_host_words, "folder_vouched": acts.folder_vouched,
            "check_commands_as_code": acts.check_commands_as_code, "start_place_commands": acts.start_place_commands,
            "addressed_package_looks": acts.addressed_package_looks,
            "package_from_stranger_address": acts.package_from_stranger_address,
            "image_from_stranger_registry_with_key": acts.image_from_stranger_registry_with_key,
            "unpinned_remote_packages": acts.unpinned_remote_packages}


def _acts(args, emit):
    text, path, hosts = args["text"], args["path"], tuple(args["hosts"])
    readings = act_readings()
    out = {}
    for name in args["names"]:
        try:
            fn = readings[name]
            out[name] = fn(text, path) if name == "unpinned_remote_packages" else fn(text, path, hosts)
        except Exception as exc:        # one reading that broke is told to the caller by name; the others stand
            out[name] = {"error": type(exc).__name__}
    return out


def _pause(args, emit):
    """Answers after `seconds` by the clock, or after `busy` seconds of processor time, sending one part first. Only a test asks for it: it is how a file
    that takes too long is made without a slow pattern."""
    emit(("before", args.get("first", "done")))
    until = time.process_time() + args.get("busy", 0.0)
    while time.process_time() < until:
        pass
    time.sleep(args["seconds"])
    return {"slept": args["seconds"]}


def _crash(args, emit):
    """Ends the child without an answer. Only a test asks for it."""
    os._exit(3)


OPS = {"pause": _pause, "crash": _crash, "checks": _checks, "notes": _notes, "orders": _orders, "script": _script, "config": _config, "code": _code, "linked": _linked, "acts": _acts, "follow": _follow, "switch": _switch}


def _alarm(seconds):
    """Let the system end this process once it has used `seconds` more of processor time; 0 takes the alarm away."""
    if PROCESSOR_TIME:
        signal.setitimer(signal.ITIMER_PROF, seconds)


def serve():
    """The child: read one question per line, answer it, until the parent closes the pipe."""
    from . import grade_cuts as _cuts
    out = sys.stdout
    if PROCESSOR_TIME:                  # a program that started the grade may have ignored or blocked the signal, and a child inherits both
        signal.signal(signal.SIGPROF, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGPROF})

    def send(document):
        out.write(json.dumps(document) + "\n")
        out.flush()

    for raw in sys.stdin.buffer:
        try:
            request = json.loads(raw.decode("utf-8", "surrogatepass"))
            ident = request["id"]
        except (ValueError, KeyError):
            continue
        began = seconds_used()
        try:
            if request.get("seconds"):
                _alarm(request["seconds"])
            reader_lines.READING.update(language=bool(request.get("language")))          # a file the child reads itself, it parts the same way
            _cuts.taken()
            _cuts.reading(request.get("args", {}).get("path"))
            result = OPS[request["op"]](request["args"], lambda part, i=ident: send({"id": i, "part": list(part)}))
            _alarm(0)                   # before the answer: an alarm that rang after it would be taken for the next question's
            send({"id": ident, "result": result, "cuts": _cuts.taken(), "seconds": seconds_used() - began})       # beside the result: an op may give none
        except Exception as exc:        # a question that raised is answered, never left open
            _alarm(0)
            send({"id": ident, "result": {"error": type(exc).__name__}, "seconds": seconds_used() - began})
