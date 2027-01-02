"""How sunglasses starts its own Python, so the folder it runs in never decides what it imports.

`python -m module` and `python -c code` put the CURRENT DIRECTORY first on `sys.path`, ahead
of the standard library and site-packages. Every place we start Python (the scan worker, the
proxy worker, the PreToolUse hook line `init` writes, the proxy wrapper `install` writes) was
therefore reading the folder being scanned, or the project folder of the agent, as if it
were part of Python: a `json.py` or `_json.py` there ran instead of the standard library.

THE FIX IS ONE RULE, written two ways that behave the same: drop the first path entry when
that entry is the implicit one, and nothing else.
  * Python 3.11 and newer: the `-P` flag does exactly that.
  * Python 3.9 and 3.10 have no `-P`: a short start-up line does the same thing (`sys.path[0]`
    is '' under `-c`; it is dropped only when it is ''), then runs the module with `runpy`.
`-I` is NOT used for the lines WRITTEN into a config file (the hook and the proxy wrapper): it also drops the user
site and every PYTHON* variable, so a copy of sunglasses installed with `pip install --user` would stop importing, and a
hook that cannot import blocks every tool call. Entries a person put on the path on purpose (PYTHONPATH, an editable
install, a source checkout reached through a .pth file) are left alone there.

A child we start ourselves (the scan, `doctor`, `receipts --verify`, the checks) IS started isolated, with `-I`: no PYTHON*
variable and no user site decides what it imports, so a start-up file of the user's cannot run inside a command that reads
an untrusted folder. It finds `sunglasses` through the package root below.

THE PACKAGE ROOT, for a child we start ourselves. A child must still find `sunglasses` when
its parent got the package from the current folder (an uninstalled checkout, our own test
suite). So the parent hands the child its own package root in the start-up line, and the
child appends it to the END of the path when no copy of `sunglasses` is found, and puts it just ahead of
the other copy's entry when one is found (an older one installed beside the interpreter never wins). It
is never put at position 0, so it never goes ahead of the standard library. It is the folder that holds the package the
parent itself imported, not a folder chosen by what is being scanned; it can be the scanned
folder only when the checkout that holds the package is the thing being scanned.
"""

import os
import shlex
import sys

HOOK_FLAGS_MIN_VERSION = (3, 11)

# On macOS the interpreter takes the name it reports for itself (`sys.executable`, the program every child is started as) from this
# variable when it is set, so a child started "as this Python" would be the program the variable names. We refuse to start a child then.
EXECUTABLE_VARIABLE = "PYTHONEXECUTABLE"
EXIT_REFUSED = 2                                    # the CLI's usage-error code: the invocation cannot be run as it stands
LAUNCHER_COMMANDS = ("grade", "scan", "verify", "owners")      # the commands that start a child through the launcher from their own start (verify: only with --regrade)


class LaunchRefused(OSError):
    """A child was not started because the environment names the program it would be. An OSError: every caller that already
    treats "no child could start" as a failure to grade treats this the same way, and none passes it quietly."""


def refusal(platform=None, env=None):
    """One sentence when this environment would make a child of ours a program we did not choose, else None."""
    if (platform or sys.platform) != "darwin":
        return None
    if not ((EXECUTABLE_VARIABLE in os.environ) if env is None else (EXECUTABLE_VARIABLE in env)):
        return None
    return (f"the {EXECUTABLE_VARIABLE} variable is set, and on macOS it decides which program starts as this Python, so the checks "
            f"could not be run as ours; unset {EXECUTABLE_VARIABLE} and run the command again.")


def scan_starts_a_child(args):
    """True when this `scan` reads a file, a folder or a repository, which it does through a child of ours; a scan of a text or of standard input
    starts none, so the variable cannot change what it does."""
    return bool(getattr(args, "directory", None) is not None or getattr(args, "repo", None) or getattr(args, "file", None) is not None)


def verify_starts_a_child(args):
    """True when this `verify` repeats the grade (`--regrade`), which starts the scan and the checks as children of ours; a plain check of a
    report, or a comparison of its file lists, starts none."""
    return bool(getattr(args, "regrade", False))


def refuse_if_overridden(command, stderr=None, platform=None, env=None, args=None):
    """None when `command` may start children here, else EXIT_REFUSED after printing the one sentence. Given the parsed arguments, a `scan`
    that starts no child is not refused: it answers as it did before the guard."""
    if command not in LAUNCHER_COMMANDS:
        return None
    if command == "scan" and args is not None and not scan_starts_a_child(args):
        return None
    if command == "verify" and (args is None or not verify_starts_a_child(args)):
        return None
    sentence = refusal(platform, env)
    if sentence is None:
        return None
    (stderr if stderr is not None else sys.stderr).write(f"sunglasses {command}: {sentence}\n")
    return EXIT_REFUSED


def has_safe_path_flag(version_info=None):
    """True when the running Python has `-P` (3.11 and newer)."""
    return tuple((version_info or sys.version_info)[:2]) >= HOOK_FLAGS_MIN_VERSION


def package_root():
    """The folder that holds the `sunglasses` package this process imported."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def bootstrap(module, root=None):
    """One line of Python that drops the implicit first path entry, then runs `module` as `__main__`.

    With `root`, the line also makes the package under it the one the child imports: appended to the
    END of `sys.path` when no copy can be found, put just ahead of the other copy's entry when one is
    found, and never at position 0 (see the module note). `module` and `root` are embedded as literals,
    so the child's own argv is left exactly as the caller built it.
    """
    parts = [
        "import sys",
        "sys.path[:1] = [] if sys.path[:1] == [''] else sys.path[:1]",
        "import importlib.util, runpy",
    ]
    if root is not None:
        # Our own package root wins over any other copy of `sunglasses` on the path (an older one installed beside this interpreter).
        # Never position 0: no other copy found, the root is appended; another copy found, the root goes in just ahead of that copy's entry.
        parts.append("import os")
        parts.append("_r = %r" % (root,))
        parts.append("_s = importlib.util.find_spec('sunglasses')")
        parts.append("_e = os.path.realpath(os.path.dirname(os.path.dirname(_s.origin))) if _s is not None and _s.origin else None")
        parts.append("sys.path.append(_r) if _e is None else None if _e == os.path.realpath(_r) else "
                     "sys.path.insert(next((i for i, p in enumerate(sys.path) if isinstance(p, str) and os.path.realpath(p or '.') == _e), "
                     "len(sys.path)), _r)")
    parts.append("runpy.run_module(%r, run_name='__main__', alter_sys=True)" % (module,))
    return "; ".join(parts)


def child_argv(module, flags=("-B", "-I")):
    """argv for a child we start with the running interpreter: `module` as `__main__`, with the guard."""
    sentence = refusal()
    if sentence is not None:
        raise LaunchRefused(sentence)
    argv = [sys.executable, *flags]
    if has_safe_path_flag():
        argv.append("-P")
    return [*argv, "-c", bootstrap(module, root=package_root())]


def module_args(module, running=True):
    """The arguments after the interpreter for a line WRITTEN into a config file (hook, wrapper).

    `running` says the interpreter being written is the one running this code, so its version is
    known and `-P` can be chosen on it. For any other interpreter the version is not known here,
    so the start-up line is written: it behaves the same on every version from 3.9.
    """
    if running and has_safe_path_flag():
        return ["-P", "-m", module]
    return ["-c", bootstrap(module)]


def command_line(interpreter, module, running=True):
    """A shell command line (the hook form): the interpreter, then `module_args`, every word quoted."""
    return " ".join(shlex.quote(w) for w in [interpreter, *module_args(module, running)])
