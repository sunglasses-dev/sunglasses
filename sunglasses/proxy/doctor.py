"""The doctor, and the difference between doubt and a finding.

Written against `tests/test_proxy_doctor.py` and
`tests/test_proxy_doctor_reader.py`, both committed first from the rows.

This module answers one question, "is my traffic actually going through the
proxy", and the hard part is not the checking, it is what it is allowed to say
when it does not know. Contract row 10.3 makes that asymmetric on purpose. ROUTE_VERIFIED
requires every known source readable, every entry WRAPPED, and every wrapped
route PASSED. Everything else is ROUTE_UNVERIFIED, an unreadable file and an
empty config included, because a config we could not parse is not a config with
nothing in it and an unknown source is not an absent one. A doctor that reports
"verified" on the strength of a file it never opened has told an operator their
traffic is mediated when it may not be, which is the most expensive sentence
this tool can say.

Three codes, and they are three different statements. 0 says verified. 3 says
doubt, some part of the picture is unknown. 1 says a thing we ran failed in
front of us, which is not doubt, and contract row 10.3 gives it precedence over both.
An instrument that never ran is doubt, not a failure: a self-test that was not
run is 3, and only a self-test that ran and did not pass is 1.

WHAT IS NOT BUILT YET, stated here rather than stubbed quietly: contract row
10.2's per-route launch. `default_self_test` now spawns `sys.executable -m
sunglasses.proxy` against the bundled echo server (`live_selftest`), but
`default_launcher` still reports that nothing was launched, so every wrapped route
is NOT_RUN and `run()` exits 3 (not verifiable), never 0: a doctor that cannot
demonstrate mediation of a route must never imply it. Where the self-test cannot
come up (no process groups, the system refuses its folder or a process, it runs out
of time, or the proxy never answers `initialize`) it reports
that nothing ran, with failure_class SELF_TEST_UNAVAILABLE and the five checks
rendered NOT_RUN. Both are injectable so the decision logic above them is
exercised without a spawn.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import time
from dataclasses import dataclass, field
import pathlib
from pathlib import Path

from .. import install as _install

# ── classification states ────────────────────────────────────────────────
WRAPPED = "WRAPPED"
DIRECT = "DIRECT"
UNVERIFIED = "UNVERIFIED"

# ── aggregate labels and exit codes ──────────────────────────────────────
ROUTE_VERIFIED = "ROUTE_VERIFIED"
ROUTE_UNVERIFIED = "ROUTE_UNVERIFIED"

EXIT_VERIFIED = 0
EXIT_FAILED = 1
EXIT_DOUBT = 3
EXIT_OPERATIONAL = 2   # we could not open it. Not doubt, not clean.

# ── the self-test ───────────────────────────────────────────────────────
SELF_TEST_CHECKS = ("initialized", "s1_forward_byte_equal", "s2_block_schema",
                    "deadline", "disconnect")
REQUIRED_CONTROLS = ("constant_allow", "constant_deny")
SKIPPED_INVOCATION_CONTROL = "skipped_invocation"
# All three are REQUIRED. skipped_invocation is the product-level form of the
# defect that let nine of eighteen CLI tests pass against a process which never
# started: a route self-test that cannot tell "inspected and allowed" from
# "never asked" is that bug with stakes.
REQUIRED_CONTROLS = ("constant_allow", "constant_deny", SKIPPED_INVOCATION_CONTROL)

# The contract's figure. Not an argument, not an environment
# variable: a bound a caller can move is not a bound. A miss is a FAIL like any
# other check, and the honesty lives in the printed figure rather than in a
# softer number or a retry.
DEADLINE_BOUND_MS = 2250
DEADLINE = "DEADLINE"
SCHEMA = "SCHEMA"
CONTROL_MUST_BE = "FAIL"
CHECK_RESULTS = ("PASS", "FAIL", "SKIPPED")
SELF_TEST_UNAVAILABLE = "SELF_TEST_UNAVAILABLE"
# The live self-test started the proxy and it never answered `initialize`
# (no answer in time, or it exited first). The instrument did not come up:
# nothing was checked, so nothing failed. Doubt, with the reason printed.
SELF_TEST_NO_INITIALIZE = "SELF_TEST_NO_INITIALIZE"
# The self-test could not make its private folder or start a process (the
# operating system refused), or it spent its whole allowance with nothing yet
# red. Neither is a completed check, so neither is a failure: doubt, with the
# reason printed.
SELF_TEST_COULD_NOT_START = "SELF_TEST_COULD_NOT_START"
SELF_TEST_OUT_OF_TIME = "SELF_TEST_OUT_OF_TIME"
# OUR word about OUR build, and deliberately NOT in
# CHECK_RESULTS: `_safe_checks` allowlists what an upstream process is allowed
# to say about itself, and a spawned proxy that can report its own checks as
# NOT_RUN can describe away a failure it just produced. This value is only ever
# synthesised in `render`, from a class this module decided.
NOT_RUN = "NOT_RUN"
# A route's verdict is ONE field with three values, written once (`_route_result`)
# and read by every renderer. PASS and FAIL are what a launcher reported; NOT_RUN
# is "nothing launched it", which is not a failure and must never be spelled as one.
ROUTE_RESULTS = ("PASS", "FAIL", NOT_RUN)

# The only details this report will ever print. An allowlist rather than a
# string, because `detail` is the field a future caller reaches for when it has
# an exception to explain, and the doctor's report is read in a terminal by the
# operator who must never be shown upstream stderr.
DETAILS = ("", SELF_TEST_UNAVAILABLE, SELF_TEST_NO_INITIALIZE,
           SELF_TEST_COULD_NOT_START, SELF_TEST_OUT_OF_TIME)

# The module a wrapped command has to be invoking for the entry to be ours.
PROXY_MODULE = "sunglasses.proxy"
ARGV_SEPARATOR = "--"

REASON_CONFIG_CONFLICT = "CONFIG_CONFLICT"
REASON_RESTORED = "RESTORED"
REASON_RESTORED_ENTRY = "RESTORED_ENTRY"


# ONE exception family, install's. Re-exported rather than redefined: two
# `ConfigConflict` types means an `except` in one module silently misses the
# other's, which turns a refusal into a crash.
ConfigIOError = _install.ConfigIOError
ConfigConflict = _install.ConfigConflict


# ── what a settings entry says about the version it starts ───────────────
#
# Said ONLY from the entry's own text. Nothing is run, fetched or resolved, so a word here
# is "the file names this", never "this is what ran" and never "this is safe". Nothing of the
# arguments is ever shown: only one of these five words.
PIN_NAMED = "version named"          # the command names an exact version (name@1.2.3, name==1.2.3)
PIN_NOT_NAMED = "no version named"   # a package, with no version or with a range or a tag
PIN_REMOTE = "remote"                # a URL and no command: the file holds no version, the host decides
PIN_LOCAL = "local program"          # a program or script on this machine: no package to pin
PIN_UNCLEAR = "cannot tell"          # a shape this reader does not judge

# An exact version is checked against the whole grammar of its ecosystem, never by its first characters:
# SemVer 2.0 for npm (a leading `v` is accepted) and the PEP 440 pattern for Python (epoch, release,
# pre, post, dev, local). A text that looks exact but breaks the grammar (`1.2.3-alpha..1`, `1rc1rc2`)
# is `cannot tell`; a range, a wildcard, a partial version or a tag is `no version named`.
_SEMVER_ID = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_EXACT_NPM = re.compile(r"v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
                        r"(?:-" + _SEMVER_ID + r"(?:\." + _SEMVER_ID + r")*)?"
                        r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z", re.ASCII)
_EXACT_PY = re.compile(
    r"v?(?:(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*"
    r"(?:[-_.]?(?:alpha|a|beta|b|preview|pre|c|rc)[-_.]?[0-9]*)?"
    r"(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?"
    r"(?:[-_.]?dev[-_.]?[0-9]*)?)"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\Z", re.IGNORECASE | re.ASCII)
_NPM_PARTIAL = re.compile(r"[v=]?[0-9]+(?:\.(?:[0-9]+|[xX*])){0,2}\Z", re.ASCII)
_NPM_LOOKS_EXACT = re.compile(r"v?[0-9]+\.[0-9]+\.[0-9]+", re.ASCII)
_NPM_LAUNCHERS = {"npx", "bunx", "pnpx"}
_PY_LAUNCHERS = {"uvx"}
_DOCKERS = {"docker", "podman"}


def _program(command):
    name = re.split(r"[\\/]", command.strip())[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[:-len(suffix)]
    return name


# Each launcher's options, so that the package is the word the launcher takes as the package and not
# the value of an option in front of it (`--cache cache@1.2.3 demo@latest`). An option not listed here,
# and a lone short-option cluster, leave the package unknown: the word is `cannot tell`.
_NPM_PACKAGE_FLAGS = {"-p", "--package"}
_NPM_VALUE_FLAGS = {"--cache", "--userconfig", "--globalconfig", "--registry", "--prefix", "--loglevel",
                    "--workspace", "-w", "--node-options", "--script-shell", "--otp", "--before", "--omit",
                    "--include", "--cafile", "--proxy", "--https-proxy", "--noproxy", "--fetch-timeout",
                    "--fetch-retries", "--shell", "--tag", "--install-strategy"}
_NPM_BOOL_FLAGS = {"-y", "--yes", "-n", "--no", "--no-install", "--ignore-existing", "--offline",
                   "--prefer-offline", "--prefer-online", "-q", "--quiet", "--silent", "--verbose", "--no-audit",
                   "--no-fund", "--no-update-notifier", "-ws", "--workspaces", "--include-workspace-root",
                   "--no-workspaces", "--legacy-peer-deps", "-f", "--force", "--"}
_PY_PACKAGE_FLAGS = {"--from", "--spec"}
_PY_VALUE_FLAGS = {"--with", "--with-requirements", "--with-editable", "--python", "-p", "--index", "--default-index",
                   "--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--constraint", "-c",
                   "--override", "--env-file", "--directory", "--project", "--config-file", "--cache-dir",
                   "--exclude-newer", "--refresh-package", "--reinstall-package", "--index-strategy",
                   "--resolution", "--prerelease", "--link-mode", "--keyring-provider", "--pip-args",
                   "--venv-args", "--color", "--python-preference", "--python-fetch"}
_PY_BOOL_FLAGS = {"--isolated", "--no-cache", "-n", "--offline", "--refresh", "-q", "--quiet", "-v", "--verbose",
                  "--no-progress", "--native-tls", "--no-config", "--no-managed-python", "--managed-python",
                  "--system-site-packages", "--pypackages", "--reinstall", "--upgrade", "-U", "--no-python-downloads",
                  "--"}


_RUNS_A_STRING = object()                # what _first_package answers for `npx -c "cmd"` / `--call`
_NPM_STRING_FLAGS = {"-c", "--call"}


def _first_package(args, package_flags, value_flags, bool_flags, string_flags=frozenset()):
    """The package a launcher is asked to run; None when the options in front of it cannot be read;
    _RUNS_A_STRING when one of them hands the launcher a string to run instead. One walk over the
    options answers all three, and a value that follows an option that takes one is skipped with it."""
    i, found = 0, None
    while i < len(args):
        a = args[i]
        if a in string_flags:
            return _RUNS_A_STRING
        if a in package_flags:
            if i + 1 >= len(args):
                return None
            found = args[i + 1]                         # the walk goes on: a string option may still follow
            i += 2
            continue
        if a.startswith("--") and "=" in a:
            name, value = a.split("=", 1)
            if name in string_flags:
                return _RUNS_A_STRING
            if name in package_flags:
                found = value
                i += 1
                continue
            if name in value_flags:
                i += 1
                continue
            return None
        if a in value_flags:
            i += 2
            continue
        if a in bool_flags:
            i += 1
            continue
        if a.startswith("-"):
            return None
        return found if found is not None else a
    return found


# Options of `docker run` / `podman run` that take a value, and the ones that do not. The image is the
# first word that is neither an option nor an option's value; a digest anywhere else (an `-e` value, a
# server argument after the image) says nothing about the image. An option not listed here ends the
# search: the image cannot be found, so the word is `cannot tell`.
_DOCKER_VALUE_FLAGS = {"-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name",
                       "--network", "--net", "-w", "--workdir", "-u", "--user", "--entrypoint", "-l", "--label",
                       "--platform", "--pull", "--add-host", "--cap-add", "--cap-drop", "--memory", "-m",
                       "--cpus", "--hostname", "-h", "--restart", "--tmpfs", "--security-opt", "--userns"}
_DOCKER_BOOL_FLAGS = {"-i", "-t", "-it", "-ti", "--interactive", "--tty", "--rm", "-d", "--detach", "--init",
                      "--privileged", "--read-only", "--sig-proxy=false", "--quiet", "-q"}
_IMG_HOST = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::[0-9]+)?"
_IMG_PART = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
# [host[:port]/]path[:tag]@sha256:<64 hex>, by the reference grammar of the image specification.
_IMAGE_DIGEST = re.compile(r"(?:" + _IMG_HOST + r"/)?(?:" + _IMG_PART + r"/)*" + _IMG_PART
                           + r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}\Z")


def _image_pin(args):
    if args[:1] not in (["run"], ["create"]):
        return PIN_UNCLEAR
    i = 1
    while i < len(args):
        a = args[i]
        if a in _DOCKER_VALUE_FLAGS:
            i += 2
            continue
        if a in _DOCKER_BOOL_FLAGS or (a.startswith("--") and "=" in a and a.split("=", 1)[0] in _DOCKER_VALUE_FLAGS):
            i += 1
            continue
        if a.startswith("-"):
            return PIN_UNCLEAR
        return PIN_NAMED if len(a) <= 400 and _IMAGE_DIGEST.match(a) else PIN_UNCLEAR
    return PIN_UNCLEAR


def _npm_spec_pin(spec):
    if not spec.isascii() or "://" in spec or ":" in spec or spec.startswith((".", "/", "~")) or "\\" in spec \
            or spec.count("/") > (1 if spec.startswith("@") else 0):
        return PIN_UNCLEAR
    at = spec.rfind("@")
    if at <= 0:
        return PIN_NOT_NAMED
    version = spec[at + 1:]
    if _EXACT_NPM.match(version):
        return PIN_NAMED
    if re.search(r"\s|\|\|", version):
        return PIN_NOT_NAMED                                # a range
    if _NPM_PARTIAL.match(version) and (len(version.split(".")) < 3 or re.search(r"[xX*]", version)):
        return PIN_NOT_NAMED                                # a wildcard or a partial version
    return PIN_UNCLEAR if _NPM_LOOKS_EXACT.match(version) else PIN_NOT_NAMED


_PY_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9._,-]*\])?")


def _py_spec_pin(spec):
    if not spec.isascii() or "://" in spec or "/" in spec or "\\" in spec or spec.startswith((".", "~")) or " " in spec or ";" in spec:
        return PIN_UNCLEAR
    m = _PY_NAME.match(spec)
    if not m:
        return PIN_UNCLEAR
    rest = spec[m.end():]
    if not rest:
        return PIN_NOT_NAMED
    if "," in rest or rest.startswith((">", "<", "~=", "!=")):
        return PIN_NOT_NAMED
    for op in ("===", "==", "@"):
        if rest.startswith(op):
            version = rest[len(op):]
            if op == "@" and version in ("latest",):
                return PIN_NOT_NAMED
            if op == "==" and version.endswith(".*"):
                return PIN_NOT_NAMED
            return PIN_NAMED if _EXACT_PY.match(version) else PIN_UNCLEAR
    return PIN_UNCLEAR


# Programs that start another program: `local program` would say the wrong thing about them, so the
# list form is peeled (the words after the wrapper's own options are the program that runs) and an
# inline string is `cannot tell`. A shell or an interpreter handed code on the command line, and a
# program that fetches what it runs, are `cannot tell` unless a launcher row above judges them.
_PLAIN_COMMAND = re.compile(r"[^\s\"'=;&|<>$`*?()]+\Z")
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh"}
_POWERSHELLS = {"powershell", "pwsh"}
_PLAIN_WRAPPERS = {"nohup", "exec", "command", "time", "setsid", "caffeinate", "doas"}
_OPTION_WRAPPERS = {"nice", "ionice", "timeout", "arch", "stdbuf"}
# Programs that dispatch to a child command given in their own arguments (`xargs echo`, `find -exec`): the
# child is not modelled, so the word is `cannot tell`.
_DISPATCHERS = {"xargs", "find", "parallel", "watch", "entr", "tmux", "screen", "systemd-run", "flock", "chroot",
                "su", "runuser", "ssh", "busybox", "strace", "ltrace", "gdb", "lldb", "valgrind", "unshare",
                "nsenter", "firejail", "bwrap", "proot", "script", "rlwrap", "winpty", "start", "runas", "sg",
                "pkexec", "setpriv", "taskset", "chrt", "numactl", "kubectl", "nsjail", "cgexec", "at", "batch",
                "fakeroot", "dumb-init", "tini", "cpulimit", "sshpass", "proxychains", "torsocks", "chronic",
                "eatmydata", "unbuffer", "ts", "time-sensitive", "launchctl", "open", "osascript", "wine"}
_FETCHERS = {"go", "nix", "nix-shell", "nix-env", "dotnet", "dnx", "docker-compose", "podman-compose", "cargo",
             "gem", "bundle", "pip", "pip3", "poetry", "pdm", "hatch", "rye", "conda", "mamba", "brew",
             "composer", "npm", "pnpm", "yarn", "bun", "deno", "uv", "pipx", "uvx"}
_INLINE_OPTION = {
    "node": re.compile(r"(-e|-p|-pe|--eval|--print)(=.*)?\Z"), "nodejs": re.compile(r"(-e|-p|-pe|--eval|--print)(=.*)?\Z"),
    "python": re.compile(r"-[A-Za-z]*c\Z"), "py": re.compile(r"-[A-Za-z]*c\Z"), "pypy": re.compile(r"-[A-Za-z]*c\Z"),
    "ruby": re.compile(r"-e\Z"), "perl": re.compile(r"-[eE]\Z"), "php": re.compile(r"-r\Z"),
}
_PY_LAUNCHER_MODULES = {"pipx", "uv", "pip", "ensurepip", "runpy", "venv", "virtualenv"}


_ARCH_NAMES = {"-arm64", "-arm64e", "-x86_64", "-x86_64h", "-i386", "-ppc"}


def _skip_wrapper_options(prog, args):
    """Index of the first word after a wrapper's own switches, or None at a switch not listed here."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "--":
        a = args[i]
        if prog == "nice" and (a == "-n" or a == "--adjustment") and i + 1 < len(args):
            i += 2
        elif prog == "nice" and (re.match(r"-n-?[0-9]+\Z|--adjustment=-?[0-9]+\Z|-[0-9]+\Z", a)):
            i += 1
        elif prog == "ionice" and a in ("-c", "-n", "--class", "--classdata") and i + 1 < len(args):
            i += 2
        elif prog == "ionice" and a in ("-t", "--ignore"):
            i += 1
        elif prog == "timeout" and a in ("-s", "-k", "--signal", "--kill-after") and i + 1 < len(args):
            i += 2
        elif prog == "timeout" and (a in ("--preserve-status", "--foreground", "-v", "--verbose")
                                   or re.match(r"--(signal|kill-after)=", a)):
            i += 1
        elif prog == "arch" and a in _ARCH_NAMES:
            i += 1
        elif prog == "stdbuf" and a in ("-i", "-o", "-e") and i + 1 < len(args):
            i += 2
        elif prog == "stdbuf" and re.match(r"-[ioe](L|0|[0-9]+[KMGkmg]?B?)\Z|--(input|output|error)=\S+\Z", a):
            i += 1
        else:
            return None
    if i < len(args) and args[i] == "--":
        i += 1
    if prog == "timeout":
        i += 1                                            # the duration, which is not an option
    return i


def _peel(prog, args):
    """(program, args) of what a wrapper starts, or None when the words after it are not a plain list."""
    if prog == "sudo":
        i = 0
        while i < len(args) and args[i] in ("-E", "-n", "-H", "-S", "-b", "--"):
            i += 1
    elif prog in _PLAIN_WRAPPERS:
        i = 0
    elif prog in _OPTION_WRAPPERS:
        i = _skip_wrapper_options(prog, args)
        if i is None:
            return None                                   # a switch this reader does not know
    elif prog == "env":
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-i", "--ignore-environment", "-0"):
                i += 1
            elif a in ("-u", "--unset") and i + 1 < len(args):
                i += 2
            elif "=" in a and not a.startswith("-"):
                i += 1
            else:
                break
    elif prog == "cmd":
        i = 0
        while i < len(args) and args[i].lower() in ("/d", "/s", "/q", "/a", "/u", "/v:on", "/v:off"):
            i += 1
        if i >= len(args) or args[i].lower() not in ("/c", "/k"):
            return None
        rest = args[i + 1:]
        if not rest or (len(rest) == 1 and re.search(r"\s", rest[0])):
            return None                                   # one string: an inline command line
        return rest[0], rest[1:]
    elif prog == "wsl":
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-d", "--distribution", "-u", "--user", "--cd") and i + 1 < len(args):
                i += 2
            elif a in ("-e", "--exec", "--"):
                i += 1
            else:
                break
    else:
        return None
    if i < len(args) and not args[i].startswith("-"):
        return args[i], args[i + 1:]
    return None


_WRAPPERS = {"sudo", "env", "cmd", "wsl"} | _PLAIN_WRAPPERS | _OPTION_WRAPPERS


def _powershell_pin(args):
    i = 0
    while i < len(args):
        a = args[i].lower()
        if a in ("-nologo", "-noprofile", "-noninteractive", "-nol", "-nop", "-noni"):
            i += 1
        elif a in ("-executionpolicy", "-ep") and i + 1 < len(args):
            i += 2
        elif a == "-file" and i + 1 < len(args):
            return PIN_LOCAL
        elif not a.startswith(("-", "/")):
            return PIN_LOCAL                              # a script path given first
        else:
            return PIN_UNCLEAR                            # -Command, -EncodedCommand, anything else
    return PIN_UNCLEAR


_INTERPRETER_VALUE_OPTIONS = {
    "python": {"-W", "-X", "-Q", "--check-hash-based-pycs"}, "py": {"-W", "-X", "-Q"}, "pypy": {"-W", "-X", "-Q"},
    "node": {"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
             "--input-type", "--title", "--env-file", "--stack-size"},
    "nodejs": {"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
               "--input-type", "--title", "--env-file", "--stack-size"},
    "ruby": {"-I", "-r", "-C", "-x", "-E", "-W"}, "perl": {"-I", "-M", "-m", "-C", "-x"}, "php": {"-c", "-d", "-z"},
}
_BOOLEAN_LONG = re.compile(r"--(no-|enable-|trace-|inspect|expose-gc\Z|experimental-(?!loader\Z))")
_PY_SHORT_FLAGS = re.compile(r"-[BEIOPRSbdiqsuvxV3]+\Z|-3(\.[0-9]+)?\Z|-V:\S+\Z")


def _inline_or_fetching_interpreter(prog, args):
    """True when the interpreter was handed code, a module that starts another launcher, or options that
    cannot be told apart from a script. Options that take a value are skipped with their value, so a
    mode flag after them is still found; an unknown option followed by a word is ambiguous."""
    pattern = _INLINE_OPTION.get(prog)
    if pattern is None:
        return False
    value_options = _INTERPRETER_VALUE_OPTIONS.get(prog, set())
    is_python = prog in ("python", "py", "pypy")
    i, maybe_value = 0, False
    while i < len(args):
        a = args[i]
        if not a.startswith("-") or a == "-":
            return maybe_value                            # the script: ambiguous only after an unknown option
        if pattern.match(a):
            return True
        if is_python and a == "-m":
            return i + 1 < len(args) and args[i + 1].split(".")[0] in _PY_LAUNCHER_MODULES
        if a in value_options:
            i += 2
            maybe_value = False
            continue
        known = (is_python and _PY_SHORT_FLAGS.match(a)) or "=" in a or a == "--" or _BOOLEAN_LONG.match(a)
        maybe_value = not known
        i += 1
    return False


def _names_a_launcher(args):
    """True when any word of any argument is the name of a launcher, wrapper, shell or fetching program."""
    known = (_NPM_LAUNCHERS | _PY_LAUNCHERS | _DOCKERS | _WRAPPERS | _SHELLS | _POWERSHELLS | _FETCHERS
             | {"npm", "pnpm", "yarn", "bun", "pipx", "uv", "deno", "docker", "podman"})
    for a in args:
        for word in a.split():
            if _program(word) in known:
                return True
    return False


def _judge(command, args, depth):
    # The command is judged as written: a command with a space around it is not a plain name.
    if depth > 4 or not isinstance(command, str) or not _PLAIN_COMMAND.match(command):
        return PIN_UNCLEAR
    prog = _program(command)
    base = prog.rstrip("0123456789.") or prog               # python3.14 -> python, bash5 -> bash
    if prog in _NPM_LAUNCHERS:
        pkg = _first_package(args, _NPM_PACKAGE_FLAGS, _NPM_VALUE_FLAGS, _NPM_BOOL_FLAGS, _NPM_STRING_FLAGS)
        return _npm_spec_pin(pkg) if isinstance(pkg, str) and pkg else PIN_UNCLEAR
    if (prog == "npm" and args[:1] == ["exec"]) or (prog in ("pnpm", "yarn") and args[:1] == ["dlx"]) \
            or (prog == "bun" and args[:1] == ["x"]):
        pkg = _first_package(args[1:], _NPM_PACKAGE_FLAGS, _NPM_VALUE_FLAGS, _NPM_BOOL_FLAGS, _NPM_STRING_FLAGS)
        return _npm_spec_pin(pkg) if isinstance(pkg, str) and pkg else PIN_UNCLEAR
    if prog in _PY_LAUNCHERS or (prog == "uv" and args[:2] == ["tool", "run"]) \
            or (prog == "pipx" and args[:1] == ["run"]):
        rest = args[2:] if prog == "uv" else args[1:] if prog == "pipx" else args
        pkg = _first_package(rest, _PY_PACKAGE_FLAGS, _PY_VALUE_FLAGS, _PY_BOOL_FLAGS)
        return _py_spec_pin(pkg) if pkg else PIN_UNCLEAR
    if prog in _DOCKERS:
        return _image_pin(args)
    if prog in _WRAPPERS:
        inner = _peel(prog, args)
        return _judge(inner[0], inner[1], depth + 1) if inner else PIN_UNCLEAR
    if base in _SHELLS:
        return PIN_LOCAL if args and not args[0].startswith("-") else PIN_UNCLEAR
    if base in _POWERSHELLS:
        return _powershell_pin(args)
    if prog in _FETCHERS or prog in _DISPATCHERS or _inline_or_fetching_interpreter(base, args):
        return PIN_UNCLEAR
    if _names_a_launcher(args):
        return PIN_UNCLEAR                                # a program we do not know, handed a launcher's name
    return PIN_LOCAL


def version_pin(spec, *, wrapped=None, name=None):
    """One of the five words above, read from one settings entry and nothing else.

    A wrapped entry (it carries our marker and the installer's own start, `-m sunglasses.proxy --`) is judged by the server it wraps, because
    that is the server the user chose. A URL says `remote`. The package launchers (npx, bunx, pnpx,
    npm exec, pnpm dlx, yarn dlx, bun x, uvx, pipx run, uv tool run) say whether the package argument
    names an exact version. A wrapper in front of a launcher (sudo, env, cmd /c, wsl and the like) is
    peeled when the words after it are a plain list; a shell or an interpreter handed code, a program
    that fetches what it runs, and a command written as one string are `cannot tell`. `local program`
    is a path or plain program name that starts a program on this machine, and says nothing about what
    that program fetches, and is not said of a program handed the name of a launcher. An entry with a
    nonblank command is judged by its command even if it also holds a URL (the proxy and the agent list
    read it the same way); a URL string that is blank says nothing. Never raises.

    `wrapped` is the answer of `install.classify` for this entry (True for WRAPPED) when the caller already has it; left out, it is asked here.
    """
    try:
        if not isinstance(spec, dict):
            return PIN_UNCLEAR
        command, args = spec.get("command"), spec.get("args")
        if not isinstance(command, str) or not command.strip():
            for field_name in ("url", "httpUrl", "serverUrl"):
                if isinstance(spec.get(field_name), str) and spec[field_name].strip():
                    return PIN_REMOTE
            return PIN_UNCLEAR
        if args is None:
            args = []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return PIN_UNCLEAR                              # arguments that are not a list of words
        if wrapped is None:
            wrapped = _install.classify(spec, artifact=artifact_path()[0], home=_install.records_home(), name=name) == WRAPPED
        if wrapped:
            # Our own wrapper: the marker AND the exact start the installer writes (`-m sunglasses.proxy --`
            # in one of the three accepted forms). A marker beside any other command is only a key.
            for form in _install._accepted_launches():
                if args[:len(form) + 1] == [*form, "--"]:
                    inner = args[len(form) + 1:]
                    if not inner:
                        return PIN_UNCLEAR
                    command, args = inner[0], inner[1:]
                    break
        return _judge(command, args, 0)
    except Exception:
        return PIN_UNCLEAR


@dataclass
class Entry:
    """One server in one source. `passed` defaults to False because nothing has
    been launched yet, and an entry is not proven by having been read."""
    name: str
    source: str
    state: str
    passed: bool = False
    detail: str = ""
    # `passed` alone cannot say "never launched": False meant both that
    # and "launched and failed", and the JSON rendered the first as FAIL.
    result: str = NOT_RUN
    # "OLD" for a WRAPPED entry that still starts the proxy with the bare `-m` form.
    launch: str = ""
    # What the entry's own text says about its version (one of the PIN_ words), the file it
    # is in, and the key that holds it. Read from the file; nothing was started to learn them.
    pin: str = ""
    path: str = ""
    key: str = ""


@dataclass
class Outcome:
    """Contract row 10.3's three lines, kept as three fields. Collapsing them loses which of
    the three a reader is looking at, and an operator needs the inventory most
    precisely when the aggregate is a failure."""
    aggregate: str
    exit_code: int
    per_wrapper: list = field(default_factory=list)
    inventory: list = field(default_factory=list)


@dataclass
class UninstallOutcome:
    reason: str
    byte_exact: bool
    detail: str
    mutated: bool


@dataclass
class Report:
    outcome: Outcome
    exit_code: int
    self_test_ok: bool
    self_test_controls: dict = field(default_factory=dict)
    self_test_checks: dict = field(default_factory=dict)
    self_test_detail: str = ""
    route_checks: dict = field(default_factory=dict)
    self_test_failure_class: str = ""
    self_test_failed_checks: list = field(default_factory=list)
    # Required controls whose process could not be started: absent from
    # `self_test_controls` because they neither failed nor passed.
    self_test_not_run_controls: list = field(default_factory=list)
    # The self-test's own wall duration, measured in `run`. A field rather than
    # a formatted string so the number can be compared as well as read.
    self_test_measured_ms: int = 0
    # R21 (b): OFF, ON, or KEY_UNUSABLE with the cause `receipts --verify`
    # prints. Our own sentence, never anything an upstream process said.
    receipts_key: str = "OFF"
    receipts_key_cause: str = ""
    # Each stored approval with the folder it is bound to. A server started from another
    # folder has another identity and finds none of these.
    approvals: list = field(default_factory=list)


# ── an instrument that cannot fail proves nothing ───────────────────────

@dataclass
class SelfTestVerdict:
    """Kept as fields rather than a bool so a reader can tell WHICH check failed.
    An operator repairs a slow box and a malformed block differently."""
    ok: bool
    failed_checks: list = field(default_factory=list)
    failure_class: str = ""
    controls_valid: bool = True


def deadline_line(measured_ms) -> str:
    """The measured figure beside the bound. An operator who sees
    `3100 ms measured against a 2250 ms bound` learns something true and
    actionable; one who sees "the machine may have been busy" learns to ignore
    the doctor."""
    return f"deadline {measured_ms} ms measured against a {DEADLINE_BOUND_MS} ms bound"


def judge_self_test(checks, controls) -> SelfTestVerdict:
    """The whole contract row 10.1 decision, in one place.

    Controls first: if the instrument agreed with something that always says the
    same thing, nothing the checks report means anything, so the run is void
    rather than the control being noted and ignored.
    """
    controls = dict(controls or {})
    checks = dict(checks or {})
    valid = self_test_valid(controls)
    failed = [name for name in SELF_TEST_CHECKS if checks.get(name) != "PASS"]

    # Nothing reported at all -- no checks AND no controls -- is an instrument that
    # never ran, and it is a different fact from an instrument that ran and
    # disagreed with us. `default_self_test`'s `(False, {})` must not fall through
    # to SCHEMA with all five names in `failed_checks`: a build without a live
    # self-test would tell its operator that five checks had failed when not one of
    # them had been performed. A name in `failed_checks` is an assertion that the
    # check RAN and did not pass.
    #
    # The boundary is the controls, not the checks. A control is rigged to
    # trip, so a run that produced controls is a run that happened, and a check
    # missing from it is a real miss that stays SCHEMA. Absence is only ever
    # the whole instrument.
    #
    # `ok` is untouched, so the self-test still does not count as passed and
    # `process_exit_code` returns 3 here (doubt, never 0): a doctor that cannot
    # demonstrate mediation must never imply it. The exit code is honest; the
    # words must be too.
    if not checks and not controls:
        return SelfTestVerdict(ok=False,
                               failed_checks=[],
                               failure_class=SELF_TEST_UNAVAILABLE,
                               controls_valid=False)

    cls = ""
    if failed:
        cls = DEADLINE if failed == ["deadline"] else SCHEMA
    return SelfTestVerdict(ok=bool(valid and not failed),
                           failed_checks=failed,
                           failure_class=cls,
                           controls_valid=valid)


def self_test_valid(controls) -> bool:
    """True only when both named controls ran and every control that ran FAILED.

    A control is a detector rigged to trip. One reporting PASS means the checks
    agreed with something that always says the same thing, which is exactly as
    much evidence as running nothing, so the whole run is void rather than the
    one control being noted and ignored.
    """
    controls = dict(controls or {})
    if any(name not in controls for name in REQUIRED_CONTROLS):
        return False
    return all(value == CONTROL_MUST_BE for value in controls.values())


def default_self_test():
    """The seam contract row 10.1's live self-test lands in.

    Spawns the installed proxy in front of the bundled echo server
    (`live_selftest`). Where processes cannot be grouped (Windows) it reports
    `(False, {})`, which is "never ran", never an empty pass.
    """
    from . import live_selftest
    return live_selftest.run()


def default_launcher(entry):
    """The seam contract row 10.2's per-route launch lands in. Same reason, same direction.

    `None`, not `False`: `False` is what every reader takes to mean "launched
    and failed", so a build with no launcher would report every wrapped route as
    FAIL in `--json` while the text said nothing was marked failed. Nothing was
    launched, and the verdict says so.
    """
    return None, {}


def _route_result(passed) -> str:
    """The one place a launcher's answer becomes a verdict: True is PASS, False
    is FAIL, and `None` (no launch happened) is NOT_RUN."""
    if passed is None:
        return NOT_RUN
    return "PASS" if passed else "FAIL"


# ── classification, path AND hash ───────────────────────────────────────

# ONE classifier, install's. Re-exported rather than
# redefined. The original lived here with a different signature, unreachable
# from inside this module and perfectly reachable as `doctor.classify(...)`
# from outside, which is exactly the disagreement a single classifier prevents.
classify = _install.classify


def _sha256_of_file(path):
    """`install`'s digest, so a hash the doctor prints and a hash `install`
    recorded can never be computed two different ways."""
    return _install._digest_file(path)


def artifact_path():
    """The proxy entry point, or the path it WOULD have, when this build has
    none.

    A build without `proxy/__main__.py` cannot verify any route, and that is a
    fact about the build rather than an error to raise at a reader. Returning
    the absent path lets `install.classify` do what it already does with an
    artifact it cannot digest: report UNVERIFIED. Nothing is WRAPPED against an
    artifact that is not there, which is the honest answer and the safe one.
    """
    try:
        return _install.resolve_artifact(), True
    except _install.ArtifactUnresolved:
        return pathlib.Path(_install.__file__).resolve().parent / "proxy" / "__main__.py", False


def artifact_identity(artifact=None):
    """This artifact, by path and by hash of that path's bytes.

    The artifact is the proxy ENTRY POINT that `install` wires, not the
    interpreter. The starting version returned `sys.executable`, and since every
    wrapper on the machine runs under some python, hashing the interpreter makes
    the hash half of "path AND hash" agree with anything sharing a python. A
    build with no entry point raises, which is the same refusal `install` makes.
    """
    path = pathlib.Path(artifact) if artifact is not None else artifact_path()[0]
    return str(path), _sha256_of_file(path)


def default_sources():
    return [("project", Path.cwd() / ".mcp.json"),
            ("user", Path.home() / ".claude.json")]


MAX_CONFIG_BYTES = 32 * 1024 * 1024        # a config file larger than this is left out (named as one that could not be opened)


def _read_config_bytes(path):
    """The bytes of one user config file: a regular file only, read to a bound, never waiting on a pipe or a device.

    A link IS followed here: this is the user's own home config and people link their dotfiles. The file is opened without blocking
    and checked after it is open, so what is read is what was checked; a pipe, a device or a folder is an OSError (it is named as
    one that could not be opened), and so is a file past the bound. A file that is absent is FileNotFoundError, as before.
    """
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    except AttributeError:                       # a platform without these flags opens the plain way, and the regular-file check still holds
        flags = os.O_RDONLY
    fd = os.open(str(path), flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CONFIG_BYTES:
                raise OSError("config file is over the size bound")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_sources(sources=None, artifact=None, artifact_sha=None, hash_of=None):
    """Read every known source, classify every entry, and name what we could
    not read. Returns (entries, unreadable).

    An unparseable file goes into `unreadable`, never silently into "no entries
    here", because those two produce very different aggregates and only one of
    them is true.
    """
    sources = list(default_sources() if sources is None else sources)
    # `install.classify` digests the artifact itself, so there is no second
    # hash to pass around and no way for the two to disagree.
    artifact = artifact if artifact is not None else artifact_path()[0]

    entries, unreadable = [], []
    for label, path in sources:
        path = Path(path)
        # ABSENCE IS ENOENT AND NOTHING ELSE. This used to be
        # `if not path.exists(): continue`, and `Path.exists()` answers False
        # for EACCES and ENOTDIR as well as for a file that is not there. So a
        # real config inside a directory with search permission removed was
        # reported as ABSENT: never named, never counted unreadable, and the
        # run exited 0 while the other source read WRAPPED. "I could not look"
        # collapsed into "there was nothing to see", which is the single
        # collapse this rule exists to prevent, and it collapsed the safe way round.
        #
        # We probe by READING. An error on a real path is operational, is
        # named, and drives exit 2.
        try:
            raw = _read_config_bytes(path)
        except FileNotFoundError:
            continue
        except OSError:
            unreadable.append(str(path))
            continue
        # The SAME parser `install` uses, so a document install REFUSES is
        # never read here as if it were fine. A duplicate-key config resolves
        # silently under bare `json.loads`, and reporting on a document we
        # quietly resolved on the user's behalf is a different file than theirs.
        try:
            doc = _install._parse(raw, path)
            servers = _install._servers(doc, path)
        except (OSError, _install.ConfigIOError):
            unreadable.append(str(path))
            continue
        for name, spec in servers.items():
            state = _install.classify(spec, artifact=artifact, home=_install.records_home(), name=name)
            entries.append(Entry(
                name=name, source=label, state=state,
                launch=_install.launch_form(spec) if state == WRAPPED and _install.launch_form(spec) == "OLD" else "",
                pin=version_pin(spec, wrapped=state == WRAPPED), path=str(path), key="mcpServers"))
    return entries, unreadable


# ── the aggregate, and what doubt does to it ────────────────────────────

def aggregate(sources_readable, entries, unreadable=()) -> Outcome:
    entries = list(entries)
    unreadable = list(unreadable or [])

    per_wrapper = [{"name": e.name, "source": e.source,
                    "result": e.result}
                   for e in entries if e.state == WRAPPED]
    inventory = [{"name": e.name, "source": e.source, "state": e.state,
                  **({"launch": e.launch} if e.launch else {}),
                  **({"version": e.pin, "file": e.path, "key": e.key} if e.pin else {})}
                 for e in entries]
    # An unreadable source is NAMED, never omitted. Omitting it is how a file
    # we could not open becomes, in a reader's head, a file with nothing in it.
    inventory += [{"name": None, "source": path, "state": UNVERIFIED,
                   "detail": "source could not be read"} for path in unreadable]

    verified = (bool(sources_readable)
                and not unreadable
                and bool(entries)
                and all(e.state == WRAPPED and e.passed for e in entries))
    return Outcome(
        aggregate=ROUTE_VERIFIED if verified else ROUTE_UNVERIFIED,
        exit_code=EXIT_VERIFIED if verified else EXIT_DOUBT,
        per_wrapper=per_wrapper,
        inventory=inventory)


def receipts_key_status(home=None):
    """(OFF | ON | KEY_UNUSABLE, cause). Signing on with a key that cannot
    sign stops every wrapped route's proxy before it starts, so the
    doctor names it rather than leaving the user a route that will not start
    and no reason. No key imports none of the signing code."""
    import pathlib
    if home is None:
        from ..firewall import sunglasses_home
        home = sunglasses_home()
    home = pathlib.Path(home)
    from ..receipts import optin
    try:
        # R56: a directory that cannot be listed is never OFF. The route's
        # proxy would refuse to start on it, so the doctor says why.
        if not optin.opted_in(home):
            return "OFF", ""
        optin.signer(home)
    except (optin.KeyUnusable, OSError) as cause:
        return "KEY_UNUSABLE", str(cause)
    return "ON", ""


def process_exit_code(outcome, self_test_ok, unreadable=(), key_unusable=False,
                      self_test_unavailable=False) -> int:
    """Contract row 10.3's precedence as this function applies it: a failure
    we know about is 1, an operational error is 2, doubt about a route is 3, and
    a clean run is 0.

    A self-test that ran and did not pass is 1 regardless of how clean the
    inventory reads, because an instrument that failed has no standing to report
    on anything else, and a launched route that failed is 1 because we watched it
    fail. A self-test that never ran (`self_test_unavailable`) is not a failure
    we watched: it is doubt, 3, and it is never 0 whatever the routes say. A file
    we could not open is 2: an operational error about our own access, not doubt
    about a route, and it must never read as 3 and never as 0. Only what is
    genuinely unknown about a route gets the doubt code.
    """
    if not self_test_ok and not self_test_unavailable:
        return EXIT_FAILED
    if any(w["result"] == "FAIL" for w in outcome.per_wrapper):
        return EXIT_FAILED
    if key_unusable:
        # R21 (b): every wrapped route refuses to start and every hook call
        # asks. That is a failure we know, not doubt, whatever a launch said.
        return EXIT_FAILED
    if unreadable:
        return EXIT_OPERATIONAL
    if self_test_unavailable:
        return EXIT_DOUBT
    return outcome.exit_code


def run(sources=None, artifact=None, artifact_sha=None, hash_of=None,
        self_test=None, launcher=None, home=None, approvals_root=None) -> Report:
    """Read, classify, self-test, launch every wrapped route, then aggregate.

    Every part above is called from here. On 2026-09-13 a review of this lane
    found five components built and a reader that invoked none of them, so the
    order below is the product and the helpers are not.
    """
    entries, unreadable = read_sources(sources=sources, artifact=artifact,
                                       artifact_sha=artifact_sha,
                                       hash_of=hash_of)

    # MEASURED HERE, so the figure in the report is one we
    # took rather than one we were handed. `deadline_line` existed, was called
    # by nothing, and my own control exercised the formatter alone -- so it
    # passed while the product emitted neither the measurement nor the bound.
    # A helper with a test and no caller is not a feature.
    started = time.monotonic_ns()
    result = (self_test or default_self_test)()
    measured_ms = (time.monotonic_ns() - started) // 1_000_000
    # 2-tuple is the seam's original shape; 3-tuple adds the named checks so a
    # deadline miss is distinguishable from a schema miss in the report; the
    # 4th is the live self-test's own timing and reason, which are ours to
    # take from it: a whole-call figure would charge the spawns to the bound.
    info = {}
    if len(result) == 4:
        ok, controls, checks, info = result
        info = dict(info or {})
        if "deadline_ms" in info:
            measured_ms = int(info["deadline_ms"])
    elif len(result) == 3:
        ok, controls, checks = result
    else:
        ok, controls = result
        checks = {}
    controls = dict(controls or {})
    verdict = judge_self_test(checks, controls)
    # Never ran, as against ran and did not pass: the seam said "not ok" and
    # reported neither checks nor controls. An instrument that claims ok with
    # nothing to show for it is contradicting itself, and stays a failure.
    # A control whose process could not be started was not run, which is neither
    # a catch nor a miss: the checks beside it ran against an instrument nobody
    # could vouch for. The whole self-test is then unavailable, and every check
    # keeps the state it really had.
    not_run_controls = [name for name in (info.get("not_run_controls") or ())
                        if name in REQUIRED_CONTROLS]
    failure_class = verdict.failure_class
    failed_checks = list(verdict.failed_checks)
    if not_run_controls:
        ok = False
        failure_class = SELF_TEST_UNAVAILABLE
        failed_checks = []
    self_test_ok = bool(ok) and verdict.ok and not not_run_controls
    self_test_unavailable = (not ok) and failure_class == SELF_TEST_UNAVAILABLE
    detail = info.get("detail") or ("" if controls else SELF_TEST_UNAVAILABLE)

    launch = launcher or default_launcher
    route_checks = {}
    for entry in entries:
        if entry.state != WRAPPED:
            continue
        # `route_result` and not `checks`. This loop used to
        # assign the launcher's checks to the SAME local that held the
        # self-test's, so `self_test_checks` below stored the LAST route's
        # checks: the rendered self-test said its deadline check PASSED while
        # the failure class said DEADLINE. The exit code survived and the
        # evidence named the wrong thing, which is worse than a wrong exit
        # because it is the part an operator reads.
        passed, route_result = launch(entry)
        entry.result = _route_result(passed)
        entry.passed = entry.result == "PASS"
        route_checks[f"{entry.source}:{entry.name}"] = _safe_checks(route_result)

    outcome = aggregate(sources_readable=not unreadable, entries=entries,
                        unreadable=unreadable)
    key_status, key_cause = receipts_key_status(home)
    from . import approvals as _approvals
    if approvals_root is None:
        # The proxy's own tree (`state_root()`), unless this report was given a home of its
        # own, in which case that home's `proxy` folder: a throwaway home reads itself.
        from .serve import state_root
        approvals_root = (pathlib.Path(home) / "proxy") if home is not None else state_root()
    approval_list = _approvals.approval_rows(approvals_root)
    return Report(outcome=outcome,
                  approvals=approval_list,
                  exit_code=process_exit_code(
                      outcome, self_test_ok, unreadable=unreadable,
                      key_unusable=key_status == "KEY_UNUSABLE",
                      self_test_unavailable=self_test_unavailable),
                  receipts_key=key_status,
                  receipts_key_cause=key_cause,
                  self_test_ok=self_test_ok,
                  self_test_controls={k: v for k, v in controls.items()
                                      if v in CHECK_RESULTS},
                  self_test_checks=_safe_checks(checks),
                  self_test_failure_class=failure_class,
                  self_test_failed_checks=failed_checks,
                  self_test_not_run_controls=not_run_controls,
                  self_test_detail=detail,
                  self_test_measured_ms=measured_ms,
                  route_checks=route_checks)


def _safe_checks(checks) -> dict:
    """Named checks with allowlisted verdicts, nothing else.

    Contract row 10.3's last sentence is that the doctor never prints upstream stderr, and the
    way that promise gets broken is a dict passed through whole. Both the key
    and the value are allowlisted, because a check name we recognise carrying an
    exception string is the same leak by a shorter route.
    """
    return {name: value for name, value in dict(checks or {}).items()
            if name in SELF_TEST_CHECKS and value in CHECK_RESULTS}


def render(report) -> dict:
    """The three lines plus the self-test, as data, carrying nothing that came
    from an upstream process except an allowlisted verdict."""
    rendered = {
        "self_test": {"valid": report.self_test_ok,
                      "controls": report.self_test_controls,
                      # An empty dict renders as no information,
                      # and a reader fills that in with whatever they already
                      # believed. The five names carrying NOT_RUN say the true
                      # thing out loud instead.
                      "checks": ({name: NOT_RUN for name in SELF_TEST_CHECKS}
                                 if report.self_test_failure_class
                                 == SELF_TEST_UNAVAILABLE
                                 and not report.self_test_checks
                                 else report.self_test_checks),
                      "failed": report.self_test_failed_checks,
                      "failure_class": report.self_test_failure_class,
                      "detail": (report.self_test_detail
                                 if report.self_test_detail in DETAILS else ""),
                      # Measured beside the bound, both as the number and as
                      # the line an operator reads. The contract asks for the
                      # figure, and a figure the product never prints is not a
                      # figure anybody gets.
                      "measured_ms": report.self_test_measured_ms,
                      "bound_ms": DEADLINE_BOUND_MS,
                      "deadline": deadline_line(report.self_test_measured_ms)},
        "per_wrapper": report.outcome.per_wrapper,
        "inventory": report.outcome.inventory,
        "aggregate": report.outcome.aggregate,
        "route_checks": report.route_checks,
        "receipts_key": {"status": report.receipts_key,
                         "cause": report.receipts_key_cause},
        "exit_code": report.exit_code,
    }
    if report.self_test_not_run_controls:
        rendered["self_test"]["not_run_controls"] = list(report.self_test_not_run_controls)
    # Only when there are approvals to show: a machine with none prints the document it always
    # printed, byte for byte.
    if report.approvals:
        rendered["approvals"] = report.approvals
    return rendered


# ── install and uninstall ───────────────────────────────────────────────
#
# Not here. `sunglasses/install.py` is the one implementation of install,
# uninstall and classify, so there is one implementation to test and to trust.
# The doctor imports it and never redefines it,
# so the classifier and the already-wrapped check are the same function by
# construction rather than by two authors agreeing.
