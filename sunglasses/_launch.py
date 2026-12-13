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
child puts it first only when the `sunglasses` it would import is not the one under that root (no
other copy of the package, an older one installed beside the interpreter, ever wins). It is the folder that holds the package the
parent itself imported, not a folder chosen by what is being scanned; it can be the scanned
folder only when the checkout that holds the package is the thing being scanned.
"""

import shlex
import sys

HOOK_FLAGS_MIN_VERSION = (3, 11)


def has_safe_path_flag(version_info=None):
    """True when the running Python has `-P` (3.11 and newer)."""
    return tuple((version_info or sys.version_info)[:2]) >= HOOK_FLAGS_MIN_VERSION


def package_root():
    """The folder that holds the `sunglasses` package this process imported."""
    import os
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def bootstrap(module, root=None):
    """One line of Python that drops the implicit first path entry, then runs `module` as `__main__`.

    With `root`, the line also puts it FIRST on `sys.path` when the `sunglasses` the child would
    import is not the one under `root` (or none can be imported): another copy installed beside
    the interpreter never wins over the package the parent itself imported (see the module note). `module` and `root` are embedded as literals,
    so the child's own argv is left exactly as the caller built it.
    """
    parts = [
        "import sys",
        "sys.path[:1] = [] if sys.path[:1] == [''] else sys.path[:1]",
        "import importlib.util, runpy",
    ]
    if root is not None:
        # Our own package root wins over any other copy of `sunglasses` on the path (an older one installed beside this interpreter):
        # when the copy found is not the one under `root`, `root` goes first. It is the root of the package the parent itself imported.
        parts.append("import os; _s = importlib.util.find_spec('sunglasses'); "
                     "(_s is not None and _s.origin and os.path.realpath(os.path.dirname(os.path.dirname(_s.origin))) == os.path.realpath(%r)) "
                     "or sys.path.insert(0, %r)" % (root, root))
    parts.append("runpy.run_module(%r, run_name='__main__', alter_sys=True)" % (module,))
    return "; ".join(parts)


def child_argv(module, flags=("-B", "-I")):
    """argv for a child we start with the running interpreter: `module` as `__main__`, with the guard."""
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
