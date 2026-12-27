"""A login written in a scanned text, so that a door can cut it from the words it prints.

The forms are the ones the public manuals of common command line programs give for handing over a login (the list,
with a link for each program, is in tests/test_every_login_form_of_the_manuals_is_cut.py). Best effort: a wrong cut
costs three dots, and a form that is not listed here still prints.

A value in quotes ends at its closing quote (a JSON file writes that quote with a backslash). A bare value ends at a
blank or a shell sign. Every pattern is bounded, so a long made line keeps its time.
"""
import re
from bisect import bisect_right

# ------------------------------------------------------------------------------------------- forms of any program

_NAME = r"(?:password|passwd|token|secret|api[_-]?key)"
_VALUE = r"[^\s\"'`&;|<>(){}\[\]\\@,]"
_QUOTED = r"\\?\"([^\"\n]{1,200}?)\\?\"|'([^'\n]{1,200})'"
_BARE = r"((?:[^\s\"'`;|&<>()\\]|\\(?![nrt\"'\s])){1,200})"
_ANY = r"(?:" + _QUOTED + r"|" + _BARE + r")"           # three groups, one of them holds the value

_PLAIN = re.compile(
    r"://[^/\s\"'`<>@:]{0,100}:([^/\s\"'`<>]{3,200})@"                                  # 1: address, to the last "@"
    r"|(?<![\w-])(?:-u|--user|--proxy-user)[ =][\"']?[^\s\"':]{1,80}:([^\s\"'`]{3,200})"  # 2: -u user:password
    r"|://([^/\s\"'`<>@:]{12,200})@"                                                     # 3: a long token before "@"
    r"|(?:--password|--token|sshpass[ \t]{1,4}-p)[ =][\"']?(" + _VALUE + r"{6,200})"      # 4: a flag
    r"|(" + _NAME + r"(?:[_-]?(?:key|value))?[\"']?[ \t]{0,4}(?:=[ \t]{0,4}[\"']?|:[ \t]{0,4}[\"']))("           # 5, 6: name=
    + _VALUE + r"{6,200})"
    r"|authorization[\"']?[ \t]{0,4}[:=][ \t]{0,4}[\"']?(?:bearer|basic|token|apikey)[ \t]{1,4}(" + _VALUE + r"{6,200})"  # 7
    r"|(?:" + _NAME + r"[\w-]{0,40}[\"']?[ \t]{0,4}[=:][ \t]{0,4}|\b(?:bearer|basic)[ \t]{1,4})[\"']?("
    + _VALUE + r"{8,200})", re.I)                                                        # 8: a digit is asked

# The address alone once more: a form above that starts earlier on the line can swallow it.
_ADDRESS = re.compile(r"://[^/\s\"'`<>@:]{0,100}:([^/\s\"'`<>]{3,200})@|://([^/\s\"'`<>@:]{12,200})@")
# A long flag of a password, a token or a key, the value glued with "=" or after a blank.
_LONG_FLAG = re.compile(
    r"(?<![\w-])--(?:password|passwd|passphrase|pass|token|secret-key|client-secret|api-?key|auth-token"
    r"|access-token|http-password|ftp-password|proxy-password|oauth2-bearer)(?:=|[ \t]{1,4})" + _ANY, re.I)
# A variable of the environment whose name says it holds a login: capitals only.
_ENV = re.compile(
    r"(?<![\w])[A-Z0-9_]{0,60}(PASSWORD|PASSWD|PASSPHRASE|SSHPASS|_PWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|SECRET_KEY"
    r"|_AUTH|_PASS)[\"']?[ \t]{0,2}=[ \t]{0,2}" + _ANY)
# name="a value in quotes, with its blanks" and name: "the same".
_NAMED = re.compile(_NAME + r"(?:[_-]?(?:key|value))?[\"']?[ \t]{0,4}([=:])[ \t]{0,4}(?:" + _QUOTED + r")", re.I)
_NPM = re.compile(r"(?::_auth(?:Token)?[ \t]{1,4}|_auth(?:Token)?=)" + _ANY)
# A header written in quotes, as -H takes it.
_HEADER = re.compile(
    r"[\"'](?:x-api-key|api-key|x-auth-token|x-access-token|x-goog-api-key|x-vault-token|x-gitlab-token|private-token"
    r"|x-token)[ \t]{0,2}:[ \t]{0,4}([^\s\"'\\]{6,200})", re.I)
_COOKIE_HEADER = re.compile(r"[\"']cookie[ \t]{0,2}:[ \t]{0,4}([^\"'\n\\]{1,600})", re.I)
# A value that a command writes into another command's input: echo VALUE | login --password-stdin, and the same with "<<<".
_TAKES_STDIN = (r"(?:--password-stdin|--passwd-stdin|--token-stdin|--secret-stdin|--with-token|--passphrase-fd[ =]0"
                r"|(?<![\w-])sudo[ \t]{1,4}(?:-[A-RT-Za-z]{1,6}[ \t]{1,4}){0,3}-S(?![\w-])|(?<![\w-])chpasswd(?![\w-])"
                r"|(?<![\w-])vault[ \t]{1,4}login[ \t]{1,4}-(?![\w]))")
_PIPED = re.compile(
    r"(?<![\w-])(?:echo|printf)[ \t]{1,4}(?:-[neE]{1,3}[ \t]{1,4})?(?:[\"']%s(?:\\n)?[\"'][ \t]{1,4})?" + _ANY
    + r"[ \t]{0,4}\|[^\n]{0,160}?" + _TAKES_STDIN)
_HERE = re.compile(_TAKES_STDIN + r"[^\n<]{0,80}<<<[ \t]{0,4}" + _ANY)

# ------------------------------------------------------------------------------------------ flags of named programs

_PROGRAM = re.compile(
    r"(?<![\w.-])(mysqldump|mysqladmin|mysqlimport|mysql|mariadb-dump|mariadb|sshpass|docker|podman|nerdctl|buildah"
    r"|skopeo|helm|az|mongosh|mongodump|mongorestore|mongoexport|mongoimport|mongo|redis-cli|sqlcmd|bcp|cqlsh"
    r"|ldapsearch|ldapadd|ldapmodify|ldapdelete|ldapwhoami|smbclient|lftp|zip|unzip|7zz|7za|7z|gpg2|gpg|openssl"
    r"|curl|wget|https|http|xh|twine|vault|vercel|netlify|stripe|aws)(?:\.exe)?(?![\w.:/-])")


def _flag(letter: str, glued_only: bool = False) -> "re.Pattern":
    return re.compile(r"(?<![\w-])" + letter + (r"(?![ \t=])" if glued_only else r"(?:[ \t]{1,4}|=)?") + _ANY)


def _pair(flags: str, sign: str) -> "re.Pattern":
    """A flag whose value is user<sign>password: the password."""
    user = r"[^\s\"'" + sign + r"]{0,80}" + sign
    return re.compile(r"(?<![\w-])(?:" + flags + r")(?:[ \t]{1,4}|=)?(?:\\?\"" + user + r"([^\"\n]{1,200}?)\\?\"|'" + user
                      + r"([^'\n]{1,200})'|" + user + _BARE + r")")


_P_LOGIN = _flag("-p")
_MYSQL = (_flag("-p", True),)
_REGISTRY = (_P_LOGIN,)
_MONGO = (_P_LOGIN,)
_LDAP = (_flag("-w"),)
_SEVEN = (_flag("-p", True),)
_OF_PROGRAM = {
    "sshpass": (_P_LOGIN,), "docker": _REGISTRY, "podman": _REGISTRY, "nerdctl": _REGISTRY, "buildah": _REGISTRY,
    "skopeo": _REGISTRY, "helm": _REGISTRY, "az": _REGISTRY, "twine": (_P_LOGIN,), "cqlsh": (_P_LOGIN,),
    "mysql": _MYSQL, "mysqldump": _MYSQL, "mysqladmin": _MYSQL, "mysqlimport": _MYSQL, "mariadb": _MYSQL,
    "mariadb-dump": _MYSQL, "mongosh": _MONGO, "mongo": _MONGO, "mongodump": _MONGO, "mongorestore": _MONGO,
    "mongoexport": _MONGO, "mongoimport": _MONGO, "redis-cli": (_flag("-a"),), "sqlcmd": (_flag("-P"),),
    "bcp": (_flag("-P"),), "ldapsearch": _LDAP, "ldapadd": _LDAP, "ldapmodify": _LDAP, "ldapdelete": _LDAP,
    "ldapwhoami": _LDAP, "smbclient": (_pair("-U|--user", "%"),), "lftp": (_pair("-u|--user", ","),),
    "zip": (_flag("-P"), _flag("--password")), "unzip": (_flag("-P"),), "7z": _SEVEN, "7za": _SEVEN, "7zz": _SEVEN,
    "openssl": (re.compile(r"(?<![\w-])pass:" + _BARE), re.compile(r"(?<![\w-])-k[ \t]{1,4}" + _ANY)),
    "curl": (_pair("-u|-U|--user|--proxy-user", ":"), _pair("-E|--cert", ":")),
    "http": (_pair("-a|--auth", ":"),), "https": (_pair("-a|--auth", ":"),), "xh": (_pair("-a|--auth", ":"),),
    "gpg": (), "gpg2": (), "wget": (), "vercel": (_flag("-t"),), "netlify": (re.compile(r"(?<![\w-])--auth(?:[ \t]{1,4}|=)" + _ANY),),
    "stripe": (), "vault": (re.compile(r"(?<![\w-])login(?:[ \t]{1,4}-[\w=-]{1,40}){0,4}[ \t]{1,4}(?![-\w]{0,40}=)" + _ANY),),
    "aws": (re.compile(r"aws_(?:secret_access_key|session_token)[ \t]{1,4}" + _ANY),),
}
# These take "-p" for something else unless the command logs in.
_ONLY_LOGIN = frozenset(("docker", "podman", "nerdctl", "buildah", "skopeo", "helm", "az"))
_LOGS_IN = re.compile(r"(?<![\w-])(?:login|repo[ \t]{1,4}add)(?![\w-])")
_COOKIE_FLAG = re.compile(r"(?<![\w-])(?:-b|--cookie)(?:[ \t]{1,4}|=)?(?:" + _QUOTED + r"|" + _BARE + r")")
# Where one command ends: a shell sign or a new line that stands outside quotes.
_ENDS = re.compile(r"\\.|\"(?:\\.|[^\"\\\n]){0,2000}\"|'[^'\n]{0,2000}'|([;|&\n])")
_PER_COMMAND = 6         # program names read in one command
_REACH = 1000            # characters after a program name in which its flags are looked for

# --------------------------------------------------------------------------------------------- what is no login

_PLACEHOLDERS = frozenset((
    "pass", "password", "passwd", "secret", "token", "none", "null", "true", "false", "value", "values", "string",
    "option", "argument", "stdin", "prompt", "required", "requires", "instead", "optional", "your_password", "yourpassword",
    "your-password", "your_token", "yourtoken", "your-token", "your_api_key", "yourapikey", "your-api-key"))
# No login without a digit though the form says so: a placeholder or a literal, a dotted name of code, a path, an
# address, the next flag.
_NOT_A_VALUE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\Z|[-./~]|.*://")


def _is_plain_login(m: "re.Match") -> bool:
    """A match of the forms of any program. Any value of eight characters with a digit after a login word is one.
    Where the form itself says "login" six characters are enough and no digit is asked; a name that ends in "token"
    must be in capitals for that. The password of an address or of -u is one as it stands."""
    at, word = m.lastindex, m[m.lastindex]
    if word[0] in "$%*^<" or word.lower() in _PLACEHOLDERS:
        return False
    count = word.replace("_", "").isdigit()
    if at in (1, 2):
        return True
    if len(word) >= 8 and not count and any(c.isdigit() for c in word):
        return True
    if at in (3, 8) or _NOT_A_VALUE.match(word) or m.string[m.end(at):m.end(at) + 1] == "(":          # a call is code
        return False
    # "token" is also a word of parsers and counts: without a digit it is a login only in capitals, as in GITHUB_TOKEN=.
    return not (at == 6 and m[5][:5].lower() == "token" and m[5][:5] != "TOKEN")


def _said(value: str, floor: int) -> str:
    """The value of a form that says "login", or "" when it is a placeholder, a variable, a path or an address."""
    if len(value) > floor and value[-1] in ",.":
        value = value.rstrip(",.")
    if len(value) < floor or value != value.strip() or value[0] in "$%*^<{[-" or value.lower() in _PLACEHOLDERS or not set(value) - set("*xX."):
        return ""
    if value.startswith(("/", "./", "~/")) or "://" in value or value.startswith(("id=", "type=", "env:", "file:")):
        return ""
    return value


# A template or a call, not a value.
_OF_CODE = re.compile(r"[$#&]\{|\w\(")


def _of_variable(m: "re.Match") -> str:
    """The value of NAME=value. Code and style sheets write names in capitals too, so a dotted name, a call, the
    name said again and a value with blanks at its edge are no login; blanks inside only after a password's name."""
    name, quoted, bare = m[1], m[2] if m[2] is not None else m[3], m[4]
    value = quoted if quoted is not None else bare.rstrip(",")
    if quoted is None and (value.isdigit() or _NOT_A_VALUE.match(value) or m.string[m.end():m.end() + 1] == "("):
        return ""
    if value.lower() in m[0].partition("=")[0].lower() or value != value.strip() or _OF_CODE.search(value):
        return ""
    if " " in value and name not in ("PASSWORD", "PASSWD", "PASSPHRASE", "SSHPASS", "_PWD"):
        return ""
    return _said(value, 6)


def _of_quoted_name(m: "re.Match") -> str:
    """name="value" where the value has a sign that the narrow form stops at (a blank, "@", a comma, a bracket).
    A value without one is that form's to judge. With blanks it takes "=" or a digit: a label of a screen has neither."""
    sign, value = m[1], m[2] if m[2] is not None else m[3]
    if re.fullmatch(_VALUE + "+", value) or value != value.strip() or _OF_CODE.search(value) or _NOT_A_VALUE.match(value):
        return ""
    digit = any(c.isdigit() for c in value)
    if " " in value and sign != "=" and not digit:
        return ""
    if m[0][:5].lower() == "token" and m[0][:5] != "TOKEN" and not digit:
        return ""
    return _said(value, 6)


def _value(m: "re.Match") -> str:
    return next((g for g in m.groups() if g is not None), "")


def _of_cookies(text: str) -> list:
    """The values of a cookie line that are long enough to be a session."""
    out = []
    for part in text.split(";")[:40]:
        name, sign, value = part.strip().partition("=")
        if sign and name.lower() not in ("path", "domain", "expires", "max-age", "samesite") and _said(value, 8):
            out.append(value)
    return out


def _of_programs(text: str) -> list:
    """The logins that the flags of a named program carry."""
    if not _PROGRAM.search(text):
        return []
    ends = [m.start(1) for m in _ENDS.finditer(text) if m.lastindex]
    out, read, last = [], 0, -1
    for m in _PROGRAM.finditer(text):
        command = bisect_right(ends, m.start())
        read, last = (read + 1, command) if command == last else (1, command)
        if read > _PER_COMMAND:
            continue
        stop = ends[command] if command < len(ends) else len(text)
        rest = text[m.end():min(stop, m.end() + _REACH)]
        program = m[1]
        if program == "curl":
            for found in _COOKIE_FLAG.finditer(rest):
                out += _of_cookies(_value(found))
        if program in _ONLY_LOGIN and not _LOGS_IN.search(rest):
            continue
        for form in _OF_PROGRAM.get(program, ()):
            out += [_said(_value(found), 4) for found in form.finditer(rest)]
    return out


def login_strings(text: str) -> tuple:
    """Every login the text writes, the longest first, so that a whole value is cut before a part of it is."""
    text = text.replace("\\\r\n", " ").replace("\\\n", " ")                    # a command written over lines
    out = [m[m.lastindex] for m in _PLAIN.finditer(text) if _is_plain_login(m)]
    for m in _ADDRESS.finditer(text):
        value = _value(m)
        if value[0] not in "$%*^<" and value.lower() not in _PLACEHOLDERS:
            out.append(value)
    out += [_said(_value(m), 6) for m in _LONG_FLAG.finditer(text)]
    for m in _ENV.finditer(text):
        out.append(_of_variable(m))
    for m in _NAMED.finditer(text):
        out.append(_of_quoted_name(m))
    out += [_said(value, 6) for value in (_value(m) for m in _NPM.finditer(text)) if " " not in value and not _NOT_A_VALUE.match(value)]
    out += [_said(m[1], 6) for m in _HEADER.finditer(text)]
    for m in _COOKIE_HEADER.finditer(text):
        out += _of_cookies(m[1])
    for form in (_PIPED, _HERE):
        for m in form.finditer(text):
            value = _value(m)
            if "chpasswd" in m[0]:
                value = value.partition(":")[2]
            out.append(_said(value, 4) if value else "")
    out += _of_programs(text)
    return tuple(sorted(dict.fromkeys(v for v in out if v), key=len, reverse=True))
