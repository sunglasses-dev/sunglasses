"""A clock for every file of a grade.

Python cannot stop a regular expression from inside its own process, so a time budget checked between checks only notices a slow pattern after it
has run. The grade therefore reads every file in a child process that it can stop: one child for the whole run, asked about one file at a time, with
a deadline for each question. A file that goes past its deadline is named, the child is stopped and a new one answers the next file. When the time of
the whole run is spent the files not yet read are named and the letter is capped (the caller does that; the clock only says how much is left).
The list of what starts a run, with the follow of the names it holds, is one question about the whole folder under the same deadline: when it is not answered in
time, every file it was reading is named and the letter is capped.

The child is the isolated interpreter the grade already used for a long file (-I, -S, -B, an empty folder to run in), so a module planted in the graded
folder is never loaded. Requests and answers are one JSON document per line. An answer is a list of parts (one per check, sent as that check ends, so a
check that ran out of time costs only itself) and then a result.
"""
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

SCAN_TIMEOUT_S = 900        # the scan's own limit; kept here so the command help can name it without loading the grade
RUN_SECONDS = 180.0         # all the time one run may spend in the child for its files together (grade_inputs.CHECK_SECONDS_TOTAL reads it)
FILE_SECONDS = 30.0         # the most one file may take for one question: a backstop well past the slowest honest file, not the bound (the size limit is)

_CHILD_CODE = (
    "import sys\n"
    "sys.path.append(sys.argv[1])\n"
    "from sunglasses import grade_clock\n"
    "grade_clock.serve()\n")


class Reply:
    """What came back for one question: status "ok", "timeout" (the deadline passed and the child was stopped) or "broke" (no child, or it ended);
    `parts` are the (key, value) pairs that arrived before the end; `result` is the answer when status is "ok"."""
    __slots__ = ("status", "parts", "result", "seconds")

    def __init__(self, status, parts, result, seconds):
        self.status, self.parts, self.result, self.seconds = status, parts, result, seconds


class Worker:
    """The one child of a run. Use as a context manager; `call` asks a question and waits for its answer for at most `seconds`."""

    def __init__(self):
        self._proc = None
        self._lines = None
        self._neutral = None
        self._next = 0
        self.spent = 0.0            # seconds this run has spent waiting on the child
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

    # -- a question -------------------------------------------------------------------------------------------------------------------------
    def call(self, op, args, seconds):
        """Ask `op` with `args` (JSON-able) and wait at most `seconds`. A deadline that has passed stops the child."""
        began = time.monotonic()
        reply = self._ask(op, args, seconds, began)
        reply.seconds = time.monotonic() - began
        self.spent += reply.seconds
        return reply

    def _ask(self, op, args, seconds, began):
        self._next += 1
        ident = self._next
        request = (json.dumps({"id": ident, "op": op, "args": args}) + "\n").encode("utf-8")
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
                    return Reply("broke", [], None, 0.0)
        parts = []
        deadline = began + seconds
        while True:
            wait = deadline - time.monotonic()
            try:
                raw = self._lines.get(timeout=max(wait, 0.0)) if wait > 0 else self._lines.get_nowait()
            except queue.Empty:
                self._stop()            # the deadline passed: the child is stopped and the next file gets a new one
                return Reply("timeout", parts, None, 0.0)
            if raw is None:
                self._stop()
                return Reply("broke", parts, None, 0.0)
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
                return Reply("ok", parts, got["result"], 0.0)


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


def _config(args, emit):
    from . import grade_checks_config as cc
    found, cut = cc.read_config(args["path"], args["text"]), cc.cut_cause(args["text"], args["path"])
    return {"found": found, "partial": cut is not None, "cut": cut}


def _code(args, emit):
    from . import grade_code as gc
    text, path, hosts = args["text"], args["path"], tuple(args["hosts"])
    printed, image = args.get("printed"), args.get("image", False)
    fails, notes = gc.code_takes_secrets_result(text, path, hosts, printed, image)
    named = gc.code_act_names(text, path, hosts, printed, image)
    self_run, login = gc.code_hosts_to_look_at(text, path, hosts, printed)
    return {"fails": list(fails), "notes": list(notes), "named": [[line, list(acts)] for line, acts in named.items()],
            "self_run": list(self_run), "login": [list(x) for x in login],
            "below_home": [list(x) for x in gc.code_deletes_below_home(text, path)]}


def _follow(args, emit):
    """The list of what starts a run and the follow of the names it holds, for one folder: the same work the grade did in its own process before."""
    from . import grade_inputs as gi
    roots = [tuple(r) for r in args["roots"]]
    tasks = [tuple(t) for t in args["tasks"]]
    aside = [tuple(r) for r in args.get("aside", ())]
    def answer(listed):
        rows, notes, result = listed
        return {"rows": [list(r) for r in rows], "notes": [list(n) for n in notes], "kinds": dict(result.kinds), "steps": dict(result.steps),
                "obeyed": sorted(result.obeyed), "carried": sorted(result.carried), "run_by": dict(result.run_by), "handed": sorted(result.handed),
                "judged": result.judged, "acts": [list(a) for a in result.acts], "reached": sorted(result.reached), "named_only": sorted(result.named_only), "told": dict(result.told),
                "long_pages": sorted(result.long_pages), "waited": dict(result.waited), "extra": sorted(result.extra), "aside": sorted(result.aside), "base_run_by": result.base_run_by, "base_media": sorted(result.base_media),
                "base_obeyed": sorted(result.base_obeyed), "cut_seconds": result.cut_seconds,
                "media_run": sorted(result.media_run), "imports": sorted(result.imports, key=repr), "ran": sorted(result.ran), "sought": sorted(result.sought),
                "not_followed": [list(n) for n in result.not_followed], "unread": [list(u) for u in result.unread]}

    def hand_over(listed, waiting, seconds):          # sent before the later command lines, so a step stopped in them keeps the rest
        emit(("before_later_lines", {"answer": answer(listed), "waiting": waiting, "seconds": seconds}))

    return answer(gi.list_and_follow_here(roots, tasks, args["walked"], args["root"], args["root_real"], tuple(args["exclude"]) or None, hand_over, aside))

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
    """Answers after `seconds`, sending one part first. Only a test asks for it: it is how a file that takes too long is made without a slow pattern."""
    emit(("before", args.get("first", "done")))
    time.sleep(args["seconds"])
    return {"slept": args["seconds"]}


def _crash(args, emit):
    """Ends the child without an answer. Only a test asks for it."""
    os._exit(3)


OPS = {"pause": _pause, "crash": _crash, "checks": _checks, "notes": _notes, "orders": _orders, "script": _script, "config": _config, "code": _code, "acts": _acts, "follow": _follow}


def serve():
    """The child: read one question per line, answer it, until the parent closes the pipe."""
    from . import grade_cuts as _cuts
    out = sys.stdout

    def send(document):
        out.write(json.dumps(document) + "\n")
        out.flush()

    for raw in sys.stdin.buffer:
        try:
            request = json.loads(raw.decode("utf-8", "surrogatepass"))
            ident = request["id"]
        except (ValueError, KeyError):
            continue
        try:
            _cuts.taken()
            _cuts.reading(request.get("args", {}).get("path"))
            result = OPS[request["op"]](request["args"], lambda part, i=ident: send({"id": i, "part": list(part)}))
            send({"id": ident, "result": result, "cuts": _cuts.taken()})       # beside the result: an op may give none
        except Exception as exc:        # a question that raised is answered, never left open
            send({"id": ident, "result": {"error": type(exc).__name__}})
