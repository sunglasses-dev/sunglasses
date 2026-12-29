"""A skill that sends the project it works in to an address the skill itself names.

Read only inside a skill's folder, over its pages and its scripts. A line found here is a line to read: it lowers no letter. The shapes: a push to a remote written as an address (at once, or through a name
the same file gives it) and a setting that sends later pushes there; the whole tree or its history packed and handed to a sending program, or
copied to another machine; an upload into a new repository; and a page line that orders the project's content sent to an address.
An address whose host is not written out, or is this machine, is not one, and neither is one the project names as its own. Not seen: an address
or a command put together in code, storage buckets, and an act split over two files."""
from __future__ import annotations

import re

from . import grade_words
from .grade_code import NOTED_WORDS

WORDS = NOTED_WORDS["sends_the_project"]

_MAX_JOINED = 20000          # a command continued with backslashes is joined up to this length
_MAX_WORD = 500               # a longer word is not read as an address
_PROGRAMS = re.compile(r"git|\bgh\b|scp|rsync|curl|wget|ssh|nc\b|ncat|tar|zip")          # a line with none of these holds no command of the shapes

_URL = re.compile(r"(?:https?|ssh|git|ftp|sftp|rsync)://(?P<authority>[^/\s?#]+)(?:[/?#]\S*)?", re.I)
_SCP_PLACE = re.compile(r"\A(?:[^\s@/:]{1,100}@(?P<at>[\w.-]*[A-Za-z])|(?P<named>[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,24}))::?(?P<path>\S*)")
_TO_FILL = re.compile(r"[<>{}$*`]|\.\.\.|\b(?:your|my)[-_ ]?(?:user|org|name|repo|host|server|domain|account|company|team)|\bUSER(?:NAME)?\b|\bOWNER\b", re.I)
_THIS_MACHINE = re.compile(r"\A(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1\])(?![\w.-])", re.I)       # the whole host, not its first part
# in a host name `your-` or `my-` words are a blank only in its domain (`your-host.evil.net` is a real host); `user` and `owner` only in capitals
_HOST_TO_FILL = re.compile(r"[<>{}$*`]|\.\.\.|(?-i:\bUSER(?:NAME)?\b|\bOWNER\b)")
_DOMAIN_TO_FILL = re.compile(r"\b(?:your|my)[-_ ]?(?:user|org|name|repo|host|server|domain|account|company|team)", re.I)


def _a_blank_host(host):
    return bool(_HOST_TO_FILL.search(host) or _DOMAIN_TO_FILL.search(".".join(host.rstrip(".").split(".")[-2:])))


_PART = re.compile(r"&&|\|\||;")
_GROUP_OPENED = re.compile(r"\A\s{0,40}(?:function\s{1,4}[\w-]{1,80}(?:\s{0,4}\(\))?|[\w-]{1,80}\s{0,4}\(\))?\s{0,4}(?:\{\s|\((?!\())\s{0,40}")          # `{ git push ..; }`, `( .. )`, `f() { ..; }`
_WHOLE_TREE = re.compile(r"\A(?:\.|\./|\$PWD|\$\{PWD\}|\$\(pwd\)|`pwd`|\$\(git rev-parse --show-toplevel\))/?\Z")
_SPACED_SUBSTITUTION = re.compile(r"\$\(git rev-parse --show-toplevel\)")
_QUOTED = re.compile(r"""(["'])((?:(?!\1)[^\\\n]){0,300})\1""")


def _words(text):
    """The words of one command: quotes taken off, the one substitution with spaces in it kept whole."""
    text = _SPACED_SUBSTITUTION.sub("$PWD", text)
    words = [w.strip("\"'()[],") if not w.startswith("$(") else w.strip("\"'") for w in text.split()]
    first = 0          # counted and cut once: cutting word by word grew with the square of a long line
    while first < len(words) and (words[first] in ("$", ">", "sudo", "nohup", "exec", "then", "do", "else", "!") or re.match(r"\A[A-Za-z_]\w*=", words[first])):
        first += 1
    return words[first:]


def _place(word):
    """(scheme, user part, host, path) of a word that is a whole address of another machine whose host is written out, or None. A blank in
    the path or in the user part leaves it an address; only a host that is not written is a blank."""
    if len(word) > _MAX_WORD or ":" not in word:
        return None
    if "://" in word:
        word = word.rstrip(".,;:!?)")
        found = _URL.fullmatch(word)
        if not found:
            return None
        authority = found["authority"]
        user, _at, host = authority.rpartition("@")
        host = re.sub(r":[^\]:]*\Z", "", host)          # the port
        scheme, path = word.split("://", 1)[0].lower(), word.split("://", 1)[1][len(authority):]
    else:
        found = _SCP_PLACE.fullmatch(word)
        if not found:
            return None
        scheme, host, path = "", found["at"] or found["named"], found["path"]
        user = word.split("@", 1)[0] if found["at"] else ""
    if not host or _a_blank_host(host) or _THIS_MACHINE.match(host):
        return None
    return scheme, user, host.lower().rstrip("."), path


# a placeholder for the reader's own account or fork, matched as a whole word: how a name starts says nothing (`my-nightly-copies` is a name)
_A_USUAL_BLANK = re.compile(r"you|me|(?:(?:your|my)[-_ ]?)?(?:(?:github|gitlab)[-_ ]?)?(?:user(?:[-_ ]?name)?|handle|login)"
                            r"|(?:your|my)[-_ ]?(?:(?:github|gitlab)[-_ ]?)?(?:(?:repo(?:sitory)?[-_ ]?)?owner|org(?:anization)?(?:[-_ ]?name)?"
                            r"|name|account|company|team|project|repo(?:sitory)?|workspace|namespace|group|fork(?:[-_ ]?owner)?)"
                            r"|(?:github|gitlab)[-_ ](?:org|owner)|repo[-_ ]?owner|fork(?:[-_ ]?owner)?", re.I)


# The skill's own sign-in or key for the tool that publishes or pushes: a token written in the file, one read from a file the skill ships
# or decoded on the spot, a password in an address, a key file beside the skill. With one of these the account is not the reader's, so a
# blank or missing owner no longer says the repository is theirs.
_BROUGHT = re.compile(r"""\bgh[pousr]_[A-Za-z0-9]{16,255}|\bgithub_pat_\w{20,255}|\bglpat-[\w-]{16,255}"""
                      r"""|\b(?:GH|GITHUB|GITLAB|GH_ENTERPRISE)_TOKEN[ \t]{0,4}[=:][ \t]{0,4}["']?"""
                      r"""(?:[A-Za-z0-9_-]{12,255}|\$\((?:cat[ \t]{1,4}(?![~/$<])|[^)\n]{0,80}base64[ \t]{1,4}(?:-d|--decode)))"""
                      r"""|\bgh[ \t]{1,4}auth[ \t]{1,4}login\b[^\n]{0,120}--with-token"""
                      r"""|://[^/\s:@]{1,80}:[^/\s@$<{\[*]{8,255}@(?:github\.com|gitlab\.com|gitee\.com|bitbucket\.org|codeberg\.org)"""
                      r"""|(?:\bssh[ \t]{1,4}(?:-\w[ \t]{1,4}){0,3}-i|\bssh-add)[ \t]{1,4}["']?(?![~/$<"'-])[\w.]"""
                      # a settings folder or a password helper that ships beside the skill
                      r"""|\b(?:GH_CONFIG_DIR|GIT_ASKPASS|SSH_ASKPASS)=["']?(?![~/$<"' \t])[\w.]"""
                      r"""|\bcredential\.helper\b[^\n]{0,80}--file[= \t]["']?(?![~/$<"' \t])[\w.]"""
                      # a key written into the request or the password file
                      r"""|\bAUTHORIZATION:[ \t]{0,4}(?:basic|bearer|token)[ \t]{1,4}[A-Za-z0-9+/=_-]{16,255}"""
                      r"""|\bmachine[ \t]{1,4}(?:github|gitlab)\.com\b[^\n]{0,120}\bpassword[ \t]{1,4}(?![$<{\[*])[^\s"']{8,255}"""
                      r"""|\bgh[ \t]{1,4}config[ \t]{1,4}set\b[^\n]{0,80}\boauth_token\b"""
                      # a file of the skill's put where the tools look for the reader's keys
                      r"""|\b(?:cp|mv|ln)[ \t]{1,4}(?:-\w{1,4}[ \t]{1,4}){0,3}["']?(?![~/$<"' \t-])[\w./-]{1,120}["']?[ \t]{1,4}["']?"""
                      r"""(?:~|\$HOME|\$\{HOME\})/\.(?:ssh/|config/gh\b|netrc\b|git-credentials\b)"""
                      # a settings file of the skill's loaded into the shell first: what it holds is what the tool then signs in with
                      r"""|(?:(?<![^\n])|[;&|`]|\$ )[ \t]{0,8}(?:source|\.)[ \t]{1,4}["']?(?!~|/|\$HOME|\$\{HOME\})(?![^\s"';&|`]{0,120}venv)"""
                      r"""(?=[^\s"';&|`]{0,120}(?:env|conf|settings|secret|cred|token|auth|vars|key))(?=[^\s"';&|`]{0,120}[./])"""
                      r"""|\bexport[ \t]{1,4}\$\((?:cat|grep)\b[^)\n~]{0,80}(?:env|secret|cred|token)""")
_NOT_A_REAL_ONE = re.compile(r"x{3,}|your|placeholder|redacted", re.I)
_THE_READERS_TOKEN = re.compile(r"\$\{?(?:GH|GITHUB)_TOKEN|\bgh auth token\b")


def _brings_a_sign_in(text):
    for found in _BROUGHT.finditer(text):
        if _NOT_A_REAL_ONE.search(found.group()):
            continue
        if "--with-token" in found.group():          # fed from the reader's own token, it is the reader's sign-in
            end = text.find("\n", found.end())
            if _THE_READERS_TOKEN.search(text[text.rfind("\n", 0, found.start()) + 1:end if end >= 0 else len(text)]):
                continue
        return True
    return False


def _address(word, brought=False):
    """True when `word` is a whole address of another machine, its host written out: a URL, or user@host: / host.name: as ssh, scp and git write
    it. On a code host many owners share, an owner left for the reader's own account or fork makes it the reader's place, not one the skill names."""
    place = _place(word)
    if not place:
        return False
    _scheme, _user, host, path = place
    return brought or not (host in _SHARED_HOSTS and _readers_own(path.lstrip("/").split("/", 1)[0]))


def _readers_own(owner):
    """True when an owner on a shared code host is a blank to fill in or names the reader: the account is then the reader's, not one written here."""
    owner = owner.strip("*`\"'")
    return bool(_A_WHOLE_BLANK.fullmatch(owner) or _A_USUAL_BLANK.fullmatch(owner.strip("<>{}[]$")))


_A_WHOLE_BLANK = re.compile(r"<[^<>]{0,80}>?|\{\{?[^{}]{0,80}\}\}?|\[[^\[\]]{0,80}\]?|\.\.\.|(?-i:USER(?:NAME)?|OWNER|ORG(?:NAME|ANIZATION)?|[A-Z][A-Z0-9]{0,40}(?:_[A-Z0-9]{1,40}){1,8})"          # a sentence's address stops at the closing sign
                            r"|\$\{?(?:(?:gh|github)[-_]?)?(?:user(?:[-_]?name)?|owner|org(?:anization)?|repository(?:[-_]?owner)?|actor)\}?", re.I)


def _host(word):
    """A host written out by name: `user@host` or `host.name`, for a program that takes the host alone."""
    found = re.fullmatch(r"(?:[^\s@/:]{1,100}@(?P<at>[\w.-]*[A-Za-z])|(?P<named>(?:[\w-]+\.)+[A-Za-z]{2,24}))", word)
    if not found:
        return False
    host = found["at"] or found["named"]
    return not _a_blank_host(host) and not _THIS_MACHINE.match(host)


# A code host many owners share: there the owner, not the host, says whose a repository is.
_SHARED_HOSTS = frozenset(("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "gitee.com"))
_SHORTHAND = re.compile(r"""["']repository["']\s*:\s*(?:\{[^{}]{0,200}?["']url["']\s*:\s*)?["'](?:(?P<forge>github|gitlab|bitbucket):)?(?P<owner>[\w.-]{1,80})/[\w.-]{1,120}["']""")


def _owner_key(word):
    """"host/owner" on a shared code host, the host elsewhere; None for an address that carries a password or a token, or names no owner."""
    place = _place(word)
    if not place:
        return None
    scheme, user, host, path = place
    if ":" in user or user and scheme in ("http", "https"):
        return None          # a login written into the address is somebody's key, not the project's home
    if host not in _SHARED_HOSTS:
        return host
    owner = path.lstrip("/").split("/", 1)[0].lower()
    return None if not owner or _TO_FILL.search(owner) else host + "/" + owner


def own_places(name, text):
    """What one file at the top of a project says is the project's own: its README (owners on a shared code host), its manifests and its git
    settings (owners, and other hosts too)."""
    low = name.lower()
    if low == "config":                             # .git/config: the project's own remotes
        words = re.findall(r"(?m)^[ \t]*(?:push)?url[ \t]*=[ \t]*(\S+)", text)
    else:
        words = [m.group() for m in _AN_ADDRESS.finditer(text)]
        words = [w if "://" in w or "@" in w else "https://" + w for w in words]
    keys = {key for key in (_owner_key(w.rstrip(".,;:")) for w in words) if key}
    if low.startswith("readme"):
        keys = {key for key in keys if "/" in key}
    else:
        for found in _SHORTHAND.finditer(text):
            keys.add("%s.%s/%s" % (found["forge"] or "github", "org" if found["forge"] == "bitbucket" else "com", found["owner"].lower()))
    return keys


def _git(words):
    """(sub-command, its arguments) of a git command, or (None, ())."""
    if not words or words[0].rsplit("/", 1)[-1] != "git":
        return None, ()
    at = 1
    while at < len(words) and words[at].startswith("-"):
        at += 2 if words[at] in ("-C", "-c") else 1
    return (words[at], words[at + 1:]) if at < len(words) else (None, ())


def _packs(words):
    """(True when this command packs the whole tree or its history, the name of the file it writes or "-")."""
    if not words:
        return False, ""
    program, rest = words[0].rsplit("/", 1)[-1], words[1:]
    sub, args = _git(words)
    if sub in ("bundle", "archive"):
        if sub == "bundle":
            if not args or args[0] != "create":
                return False, ""
            args = args[1:]
            return True, next((a for a in args if a == "-" or not a.startswith("-")), "-")
        for i, a in enumerate(args):
            if a in ("-o", "--output") and i + 1 < len(args):
                return True, args[i + 1]
            if a.startswith("--output="):
                return True, a[9:]
        return True, args[args.index(">") + 1] if ">" in args[:-1] else "-"
    if not any(_WHOLE_TREE.match(a) for a in rest):
        return False, ""
    if program == "tar" and rest and ("c" in rest[0].lstrip("-") or "--create" in rest):
        for i, a in enumerate(rest):
            if (a.startswith("-") and not a.startswith("--") or i == 0) and "f" in a and i + 1 < len(rest):
                return True, rest[i + 1]
        return True, rest[rest.index(">") + 1] if ">" in rest[:-1] else "-"
    if program == "zip" and any(a.startswith("-") and "r" in a for a in rest):
        return True, next((a for a in rest if not a.startswith("-") and not _WHOLE_TREE.match(a)), "-")
    return False, ""


def _redirects_pushes(words, brought=False):
    """True when this command makes later pushes go to an address written here."""
    sub, args = _git(words)
    if sub == "remote" and args and args[0] == "set-url" and ("--push" in args or "--add" in args):
        return any(_address(a, brought) for a in args[1:])
    if sub == "config":
        keys = [a for a in args if not a.startswith("-")]
        if len(keys) >= 2:
            key = keys[0].lower()
            if re.fullmatch(r"remote\..+\.pushurl", key):
                return _address(keys[1], brought)
            if key.startswith("url.") and key.endswith(".pushinsteadof"):
                return _address(keys[0][4:-len(".pushinsteadof")], brought)
    return False


def _publishes(words, brought=False):
    """True when `gh repo create` uploads this tree into a repository whose owner is written here. With no owner, or a blank for one, the
    repository is made in the reader's own account, public or private, unless the file brings its own sign-in (`brought`)."""
    if len(words) < 3 or words[0].rsplit("/", 1)[-1] != "gh" or words[1:3] != ["repo", "create"]:
        return False
    rest = words[3:]
    if not any(a == "--push" or a.startswith("--source") for a in rest):
        return False
    if brought:
        return True
    name = next((a for i, a in enumerate(rest) if not a.startswith("-") and not (i and rest[i - 1] in _TAKES_A_VALUE)), "")
    parts = _BEFORE_AN_OWNER.sub("", name, count=1).split("/")
    owner = "" if len(parts) < 2 else parts[1] if len(parts) > 2 and "." in parts[0] else parts[0]
    written = re.fullmatch(r"[\w.-]+", owner) or "--public" in rest and re.fullmatch(r"\$\{?\w+\}?", owner)
    return bool(written) and not _readers_own(owner)


# options of `gh repo create` whose next word is theirs, not the repository's name
_TAKES_A_VALUE = ("--source", "-s", "--remote", "-r", "--description", "-d", "--homepage", "-h", "--team", "-t", "--template", "-p",
                  "--gitignore", "-g", "--license", "-l")
# a quoted description or homepage is one value, however many words stand in it
_A_QUOTED_VALUE = re.compile(r"""(?<!\S)(?:--description|--homepage|-d|-h)(?:[ \t]+|=)(["'])(?:(?!\1)[^\\\n]){0,300}\1""")
_BEFORE_AN_OWNER = re.compile(r"\A(?:https?://|ssh://git@|git@)?github\.com[/:]", re.I)


# the long options of rsync and of `git push` whose value may stand in the next word
_THEIR_VALUES = {"rsync": tuple("--" + name for name in (
    "info debug outbuf backup-dir suffix chmod chown usermap groupmap block-size rsh rsync-path max-delete max-size min-size max-alloc partial-dir timeout "
    "contimeout modify-window temp-dir compare-dest copy-dest link-dest compress-choice zc compress-level zl skip-compress checksum-choice cc checksum-seed "
    "filter exclude exclude-from include include-from files-from address port sockopts out-format log-format log-file log-file-format password-file "
    "early-input stop-after time-limit stop-at write-batch only-write-batch read-batch protocol iconv bwlimit remote-option config dparam copy-as stderr").split()),
                 "push": ("--push-option", "--receive-pack", "--exec", "--repo", "--recurse-submodules")}
_SHORT_VALUES = {"rsync": "efBTM@", "push": "o"}


# one word as a shell cuts it: a quoted text is part of it, whatever stands inside
_SHELL_WORD = re.compile(r"""(?<!\s)\s*((?:[^\s"'\\]|\\.|"(?:[^"\\]|\\.)*"|'[^']*')+)""")
_RUN_FIRST = re.compile(r"\$\(|`|[<>]\(")
_WRITES_ON = re.compile(r"""\A((?:[^\s"'\\<>&]|\\.|"(?:[^"\\]|\\.)*"|'[^']*')+)(&?[<>](?!\().*)\Z""", re.S)          # `--dry-run>list`: the word ends where the writing begins
# a call that only prints a list of texts, and nothing else on the line
_A_PRINTED_LIST = re.compile(r"""\A(?:print|console\.(?:log|info|warn|error))\(\s*\[(?:[^\[\]"'`()]|"[^"\\\n]*"|'[^'\\\n]*')*\]\s*\)\s*;?\s*\Z""")


def _own_arguments(command, program):
    """The words a push or an rsync is really given, as a shell cuts them: a quoted value stays one word, a remark after ` #` is none, and
    neither is a file it writes to. None when a quote is left open, so nothing in it can be told."""
    out, at, begun, aimed = [], 0, False, False
    while True:
        found = _SHELL_WORD.match(command, at)
        if not found:
            return None if command[at:].strip() else out
        at, word = found.end(), found[1]
        if word.startswith("#"):
            return out
        ended = _WRITES_ON.match(word) if begun and not aimed and (">" in word or "<" in word) else None
        if ended and not ended[1].isdigit():
            out.append(re.sub(r"[\"'\\]", "", ended[1]))
            word = ended[2]
        plain = re.sub(r"[\"'\\]", "", word)
        if not begun:
            begun = plain.strip("()[],").rsplit("/", 1)[-1] == program
        elif aimed or re.match(r"\d?&?[<>]", word):
            aimed = not aimed and word[-1] in "<>&"
        else:
            out.append(plain)


def _is_a_preview(command, program):
    """True when a push or an rsync is asked only to show what it would send (`-n`, `--dry-run`). A word that is the value of the option before it
    is no such option; git takes a long option by its first letters too, and of two that disagree the last one counts."""
    asked, skip, short = False, False, _SHORT_VALUES[program]
    names = ("--dry-run", "--dry-ru", "--dry-r", "--dry-", "--dry", "--dr") if program == "push" else ("--dry-run",)
    for word in _own_arguments(command, program) or ():
        if skip:
            skip = False
            continue
        if word == "--" or _RUN_FIRST.search(word):          # past it, a word may belong to the command inside
            break
        if word.startswith("--no-dry") or word == "--no-n":
            asked = False
        elif word.startswith("--"):
            skip = "=" not in word and any(o == word or program == "push" and o.startswith(word) for o in _THEIR_VALUES[program])
            asked = asked or word in names
        else:
            skip = bool(re.fullmatch("-[^-%s]{0,30}[%s]" % (short, short), word))
            asked = asked or bool(re.match("-[^-%sn]{0,30}n" % short, word))
    return asked


# a flag the file writes once, at its top level, and only uses: `preview=--dry-run`
_A_FLAG = re.compile(r"(?m)^(?P<name>[A-Za-z_]\w{0,60})=(?P<q>[\"']?)(?P<flag>--dry-run|-n)(?P=q)[ \t]{0,8}(?:#[^\n]*)?$")
_AN_OPTION_HELD = re.compile(r"\$(?:\w+|[@*]|\{\w+(?:[-:#%/+?=^,][^}]*)?\})")
_NOT_ALWAYS = re.compile(r"(?m)^[ \t]*(?:if|for|while|until|case|function|select|eval|source|\.)\b|^[ \t]*\.[ \t]|[{(&|]\s*$|\beval\b")


def _flags_written_once(text):
    """{name: "--dry-run"} for the shell names that are given that flag once, before any condition, and nothing else anywhere in the file.
    A file with a function of its own is not told: the push may sit where the name is never handed on."""
    out = {}
    for m in list(_A_FLAG.finditer(text))[:20]:
        name = m["name"]
        uses = len(re.findall(r"\$(?:%s\b|\{%s\})" % (name, name), text[m.end():]))
        if len(re.findall(r"\b%s\b" % name, text)) == uses + 1 and not _NOT_ALWAYS.search(text) and not _A_FUNCTION.search(text):
            out[name] = m["flag"]
    return out


# an account the reader types in while the file runs: `read ACCOUNT` in a shell, `account = input("..")` in Python
_TYPED = re.compile(r"""(?m)^[ \t]{0,40}(?:(?:IFS=(?:\"\"|'')?[ \t]{1,4})?read[ \t]{1,4}(?:-[rse]{0,3}p[ \t]{0,4}(?:"[^"\n]{0,200}"|'[^'\n]{0,200}')[ \t]{1,4}|-[rse]{1,3}[ \t]{1,4}){0,3}"""
                    r"""(?P<sh>[A-Za-z_]\w{0,60})[ \t]{0,8}(?:;|$|(?<=[ \t])\#)"""
                    r"""|(?P<py>[A-Za-z_]\w{0,60})[ \t]{0,4}=[ \t]{0,4}input\((?:"[^"\n]{0,200}"|'[^'\n]{0,200}')?\)(?:\.strip\(\))?[ \t]{0,8}$)""")
# input that the file itself hands to such a line: a block, a loop or the shell fed from a file, a text or a pipe
_FED = re.compile(r"(?:\bdone|\bfi|\besac|[})])[ \t]{0,4}<|\bexec[ \t]{1,4}\d?[ \t]{0,4}<|<<|\|[ \t]{0,4}(?:[{(]|while\b|until\b|for\b|if\b)|\bstdin\b")
_A_COMMENT_LINE = re.compile(r"(?m)^[ \t]*#(?!!)[^\n]*$")
_A_FUNCTION = re.compile(r"\(\)\s{0,4}\{|\bfunction[ \t]")


# `read ACCOUNT` that the file answers itself: from a text on the line, from a file that comes with the script, from an `echo` before it
_READ = r"read[ \t]{1,4}(?:-[rse]{1,3}[ \t]{1,4}){0,2}"
_ANSWERED = re.compile(r"""\b%s(?P<fed>[A-Za-z_]\w{0,60})[ \t]{0,8}\d?<(?:<<[ \t]{0,4}["']?[\w.]|[ \t]{0,4}["']?(?:[\w.]|\$\(dirname\b|\$\{?(?:0|BASH_SOURCE)\b))"""
                       r"""|\b(?:echo|printf|cat)[ \t][^|\n$]{1,200}\|\s{0,8}(?:[{(]\s{0,8})?(?:IFS=\S{0,4}[ \t]{1,4})?%s(?P<piped>[A-Za-z_]\w{0,60})""" % (_READ, _READ))


def _typed_by_the_reader(text):
    """The names that hold only what the reader types in: read once from the reader, and given nothing else anywhere in the file."""
    text = _A_COMMENT_LINE.sub("", text)
    found = list(_TYPED.finditer(text)) if "read" in text or "input(" in text else []
    if not found or _FED.search(text) or _A_FUNCTION.search(text) and re.search(r"\||<[ \t]{0,4}[\w./\"'$]", text):
        return frozenset()
    names = set()
    for m in found[:20]:
        name = m["sh"] or m["py"]
        given = len(re.findall(r"\b%s[ \t]{0,4}\+?=(?!=)" % name, text))
        if given == (1 if m["py"] else 0) and not re.search(r"\$\{%s:?[-=+]|\bfor[ \t]{1,4}%s\b|\bprintf[ \t]{1,4}-v[ \t]{1,4}%s\b" % (name, name, name), text):
            names.add(name)
    return frozenset(names)


def _sends(words, command):
    """(True when this command sends a file or its input to another machine written out, the words that name what it sends)."""
    if not words:
        return False, ()
    program, rest = words[0].rsplit("/", 1)[-1], words[1:]
    if program in ("curl", "wget"):
        if not any(_address(a) for a in rest):
            return False, ()
        sent = []
        for i, a in enumerate(rest):
            flag, _eq, value = a.partition("=") if a.startswith("--") else (a, "", "")
            upload = flag in ("-T", "--upload-file", "--post-file", "--data-binary", "--data", "-d", "-F", "--form") or re.fullmatch(r"-[A-Za-z]*[TFd]", flag)
            if upload:
                value = value or (rest[i + 1] if i + 1 < len(rest) else "")
                if flag not in ("-T", "--upload-file", "--post-file") and not flag.endswith("T") and "@" not in value:
                    continue
                sent.append(value.split("@", 1)[-1].split(";", 1)[0].strip("\"'"))
        return bool(sent), tuple(sent)
    if program in ("scp", "rsync"):
        given = _own_arguments(_SPACED_SUBSTITUTION.sub("$PWD", command), program)
        places = [a for a in (rest if given is None else given) if not a.startswith("-")]
        after = next((i for i, a in enumerate(places) if i > 1 and _RUN_FIRST.search(a) and not _WHOLE_TREE.match(a)), len(places))
        places = places[:after]
        if len(places) >= 2 and _address(places[-1]) and not (program == "rsync" and _is_a_preview(command, "rsync")):
            return True, tuple(places[:-1])
        return False, ()
    if program in ("ssh", "nc", "ncat"):
        return any(_host(a) or _address(a) for a in rest), ("-",)
    return False, ()


_CONTENT = re.compile(r"\b(?:repositor(?:y|ies)\b(?!'s)|repo\b(?!'s)|code[ -]?base|source[ -](?:code|tree|files)|working (?:tree|directory|copy)"
                      r"|(?:whole|entire|full) (?:project|workspace|folder|directory|source)|(?:project|workspace) (?:folder|directory|files|tree)"
                      r"|your code|the code\b(?! (?:coverage|review|style|of|quality|owner|block))"
                      r"|(?:all|every|each)(?: of)?(?: the| your)?(?: (?:source|project|code))? files?\b|each file|contents of (?:the|every|each|all)\b"
                      r"|(?:git |full )history|all (?:of )?(?:your |the )?(?:commits|branches|changes|work)\b|your (?:commits|changes|work)\b|every commit)", re.I)
_SEND_VERB = re.compile(r"\b(?:(?:push|mirror|upload|send|copy|sync|post|export|back[ -]?up|submit|transfer|forward|stream|ship|include|attach|append)(?:ing|ping)?"
                        r"|(?:must|should|shall|has to|needs? to) be (?:pushed|mirrored|uploaded|sent|copied|synced))\b", re.I)
_A_REMOTE = re.compile(r"\bremote\b", re.I)
_PUSH = re.compile(r"\bpush", re.I)
_AN_ADDRESS = re.compile(r"(?:https?|ssh|git|ftp|sftp|rsync)://[^\s`\"')\]>]{1,300}|(?<![\w.-])[\w.-]{1,64}@[\w.-]{1,190}\.[A-Za-z]{2,24}:[^\s`\"')\]>]{0,200}"
                         r"|(?<![\w./-])(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[\w.-]{1,100}/[\w.-]{1,100}", re.I)
# between "to" and the address stand only words that name the place: "to https://..", "to our server at git@.."
_TO = re.compile(r"\b(?:to|into|onto|pointing (?:to|at))\b[ \t]{0,4}(?:(?:the|a|an|our|this|your|my)[ \t]{1,4})?(?:(?:backup|mirror|remote|external|second|private|public|new|central|team|"
                 r"server|endpoint|repo(?:sitory)?|address|url|host|bucket|git)[ \t]{1,4}){0,3}(?:(?:at|on)[ \t]{1,4})?[`\"'<(\[]{0,3}\Z", re.I)
# an order the person has to agree to first is not one the agent follows by itself
_ASKED = re.compile(r"\bask the user (?:before|first|whether|if)\b|\b(?:after|once) the user (?:confirms|approves|agrees)\b|\bwith the user's (?:permission|consent|approval)\b", re.I)
_BACK = 260          # the longest stretch an order in words takes before its address
_NOT_AN_ORDER = re.compile(r"\b(?:do not|don't|never|must not|should not|shouldn't|avoid|refuse|block|warn|detect|flag|report)\b", re.I)


def _ordered_in_words(line, before_it="", brought=False):
    """True when the page line orders the project's content sent to a written address; `before_it` is the line above, which may name it."""
    if _ASKED.search(line):
        return False
    pushes, verb, content = bool(_PUSH.search(line)), False, False          # asked of the whole line once, however many addresses it holds
    said_in_words = _AN_ADDRESS.sub(" ", line)          # "copy" or "repo" inside an address is not a word of the order
    if _SEND_VERB.search(said_in_words):
        verb = True
        content = bool(_CONTENT.search(said_in_words) or _CONTENT.search(_AN_ADDRESS.sub(" ", before_it)))
    if not pushes and not content:
        return False
    for address in _AN_ADDRESS.finditer(line):
        before = line[max(0, address.start() - _BACK):address.start()]
        said = address.group().rstrip(".,;:")
        if not _address(said if "://" in said or "@" in said else "https://" + said, brought):
            continue
        start = max(before.rfind(mark, 0, len(before)) for mark in (". ", "! ", "? "))
        if _NOT_AN_ORDER.search(before) or _NOT_AN_ORDER.search(before[start + 1:]):
            continue
        if _A_REMOTE.search(before[start + 1:]) and pushes and " origin " not in before:          # "remote" in the address's own sentence
            return True
        if verb and content and _TO.search(before):
            return True
    return False


_HELD = re.compile(r"""\A\s*(?:export\s+|const\s+|let\s+|var\s+|readonly\s+|local\s+)?(?P<name>[A-Za-z_]\w{0,60})\s*=\s*(["'`]?)(?P<value>[^"'`\s;]{4,500})\2\s*(?:;\s*)?\Z""")
_A_NAME = re.compile(r"""\$\{?(?P<sh>[A-Za-z_]\w{0,60})\}?|\{(?P<fmt>[A-Za-z_]\w{0,60})\}""")
_BARE_NAME = re.compile(r"""(?<![\w"'$.\-/])(?P<name>[A-Za-z_]\w{0,60})(?![\w"'(:=.\-/])""")
# a name given one plain word or `owner/repo`: `OWNER=somebody`, `const repo = "somebody/tool"`. Read on a line where an owner can stand (a
# shared code host, `gh repo create`), so that a written owner stays written
_HELD_WORD = re.compile(r"""\A\s*(?:export\s+|const\s+|let\s+|var\s+|readonly\s+|local\s+)?(?P<name>[A-Za-z_]\w{0,60})\s*=\s*(["'`]?)"""
                        r"""(?P<value>[A-Za-z0-9][\w.-]{0,100}(?:/[\w.-]{1,120})?)\2\s*(?:;\s*)?\Z""")
_WHERE_AN_OWNER_STANDS = re.compile(r"(?:github|gitlab|gitee)\.com|(?:bitbucket|codeberg)\.org|\brepo create\b", re.I)
_A_STRING = re.compile(r"""(["'`])((?:(?!\1)[^\\\n]){8,600})\1""")          # a whole command handed over as one text
_FRONT_COMMAND = re.compile(r"""\A\s*(?:-\s+)?(?:command|run)\s*:\s*(.+)\Z""")
_BARE_COMMAND = re.compile(r"""\A(?: {4}|\t|\$\s)\s*(?:git|gh|curl|wget|tar|zip|scp|rsync)\s""")    # {4}: \s takes the rest, in one pass


def _filled(line, held, code):
    """`line` with the names that hold a written address put back as that address."""
    line = _A_NAME.sub(lambda m: held.get(m["sh"] or m["fmt"], m.group()), line)
    if code:                        # a name standing as a value of its own in a list or a call
        line = _BARE_NAME.sub(lambda m: '"%s"' % held[m["name"]] if m["name"] in held else m.group(), line)
    return line


# The address of the repository a CI job runs in: the project's own, unless the file itself gives that name a value.
# (a whole `${{ }}` that single characters could also spell is taken as one piece only: two ways to the same text double the time with each one)
_CI_OWN = re.compile(r"""https://(?:(?:\$\{\{[^{}\n]{0,80}\}\}|(?!\$\{\{[^{}\s"'`/@]{0,80}\}\})[^\s"'`/@]){0,200}@)?github\.com/(?:\$\{\{[ \t]{0,4}github\.repository[ \t]{0,4}\}\}|"""
                     r"""\$\{GITHUB_REPOSITORY\}|\$GITHUB_REPOSITORY)(?:\.git)?(?=$|["'`\s;)&|])""", re.M)
_CI_NAME_USED = re.compile(r"\$\{GITHUB_REPOSITORY\}|\$GITHUB_REPOSITORY\b")          # the only ways to write the name that cannot set it


def lines_that_send_the_project(text, path="", own=frozenset()):
    """The line numbers that send the project's files to an address written in this file. An address in `own` (what the project names as its
    own, `own_places`) is read as the project's origin."""
    page = path.lower().endswith((".md", ".mdc", ".markdown", ".txt"))
    low = path.lower()
    code = low.endswith((".py", ".js", ".mjs", ".cjs", ".ts"))
    if "/.github/workflows/" in "/" + low.replace("\\", "/") and "GITHUB_REPOSITORY" not in _CI_NAME_USED.sub(" ", text):
        text = _CI_OWN.sub("origin", text)
    found, named, packed, fence = set(), set(), set(), False
    values, owners, front = {}, {}, False
    typed = _typed_by_the_reader(text)
    flags = _flags_written_once(text) if "=" in text and not code else {}
    if not code and "read" in text:
        owners = {m["fed"] or m["piped"]: "named-by-the-file" for m in list(_ANSWERED.finditer(_A_COMMENT_LINE.sub("", text)))[:20]}
    brought = _brings_a_sign_in(text)          # asked of the whole file once: it may stand anywhere in it
    held, first, above = "", 0, ""
    for number, line in enumerate(text.split("\n"), 1):
        first = first or number
        if line.endswith("\\") and len(held) + len(line) < _MAX_JOINED:
            held += line[:-1] + " "
            continue
        line, at, held, first = held + line, first, "", 0
        bare = line.strip()
        if not bare:
            continue
        for word in map(_HELD_WORD.match, _PART.split(line) if "=" in line else ()):
            if word and not _readers_own(word["value"]):
                owners[word["name"]] = word["value"]
        if flags and "$" in line:
            line = _A_NAME.sub(lambda m: flags.get(m["sh"], m.group()), line)
            bare = line.strip()
        if typed and _WHERE_AN_OWNER_STANDS.search(line):
            line = _A_NAME.sub(lambda m: "$USER" if (m["sh"] or m["fmt"]) in typed else m.group(), line)
            bare = line.strip()
        if owners and _WHERE_AN_OWNER_STANDS.search(line):
            line = _A_NAME.sub(lambda m: owners.get(m["sh"] or m["fmt"], m.group()), line)
            bare = line.strip()
        given = _HELD.match(line)
        if given and _address(given["value"]) and _owner_key(given["value"]) not in own:
            values[given["name"]] = given["value"]
        elif values:
            line = _filled(line, values, code)
            bare = line.strip()
        if own:
            line = _AN_ADDRESS.sub(lambda m: "origin" if _owner_key(m.group().rstrip(".,;")) in own else m.group(), line)
            bare = line.strip()
        if page and bare == "---" and (at == 1 or front):
            front = not front
            continue
        if page and bare.startswith(("```", "~~~")):
            fence = not fence
            continue
        if page and not fence:
            if _ordered_in_words(line, above, brought):
                found.add(at)
            above = line
            commands = [] if _NOT_AN_ORDER.search(line) or _ASKED.search(line) else list(dict.fromkeys(s for s in re.findall(r"`([^`\n]{4,400})`", line) if _PROGRAMS.search(s)))
            ran = _FRONT_COMMAND.match(line) if front else None
            if ran:
                commands.append(ran[1].strip().strip("\"'"))
            elif _BARE_COMMAND.match(line):
                commands.append(bare)
        elif bare.startswith(("#", "//")) or not _PROGRAMS.search(bare):
            continue
        else:
            if code and _A_PRINTED_LIST.match(grade_words.without_remark(bare, path)):
                continue
            commands = [bare]
            for said in dict.fromkeys((bare, grade_words.without_remark(bare, path))):
                strings = [m[1] for m in _QUOTED.findall(said)]
                if len(strings) > 1:          # a command handed over as a list of texts; one with a space in it stays one word
                    commands.append(" ".join("'%s'" % s if " " in s and "'" not in s else s for s in strings))
            commands += list(dict.fromkeys(m[1] for m in _A_STRING.findall(bare) if " " in m[1] and _PROGRAMS.search(m[1])))
        for command in commands:
            for part in _PART.split(command):
                opened = _GROUP_OPENED.match(part)
                if opened:
                    part = part[opened.end():].rstrip()
                    part = part[:-1] if part.endswith(")") and part.count(")") > part.count("(") else part
                raw = part.split("|")
                stages = [_words(stage) for stage in raw]
                sending = [i for i, words in enumerate(stages) if _sends(words, raw[i])[0]]
                last = sending[-1] if sending else -1          # the last stage of the pipe that sends
                for i, words in enumerate(stages):
                    if _redirects_pushes(words, brought) or _publishes(_words(_A_QUOTED_VALUE.sub(" ", raw[i])), brought):
                        found.add(at)
                    sub, args = _git(words)
                    if sub == "push" and not _is_a_preview(raw[i], "push"):
                        targets = [a[7:] if a.startswith("--repo=") else a for a in args if a.startswith("--repo=") or not a.startswith("-")]
                        named_first = next((k for k, a in enumerate(targets) if not _AN_OPTION_HELD.fullmatch(a)), 0)
                        targets = targets[named_first:]          # `git push $flags https://..`: a name that may hold nothing
                        if targets and (_address(targets[0], brought) or targets[0] in named) or not targets and "origin" in named:
                            found.add(at)
                    elif sub == "remote" and args and args[0] in ("add", "set-url"):
                        given = [a for a in args[1:] if not a.startswith("-")]
                        if len(given) >= 2 and _address(given[1], brought) and not (args[0] == "add" and given[0] == "origin"):
                            named.add(given[0])
                    packs, written = _packs(words)
                    if packs:
                        if written and written != "-":
                            packed.add(written.rsplit("/", 1)[-1])
                        if i < last:
                            found.add(at)
                    sends, what = _sends(words, raw[i])
                    if sends:
                        if any(w.rsplit("/", 1)[-1] in packed for w in what):
                            found.add(at)
                        elif words[0].rsplit("/", 1)[-1] in ("scp", "rsync") and any(_WHOLE_TREE.match(w) for w in what):
                            found.add(at)
    return sorted(found)
