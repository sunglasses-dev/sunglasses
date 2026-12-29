"""Where an address leads, read as a client reads it: the one reader of hosts, for every check that asks.

The authority ends at the first / ? or #, and a user part stands only inside it, so the host is what follows its last @. A host written with
a letter outside a-z 0-9 . - _ or with a % is not a known host: it is read as a stranger's. A backslash is the end of the host for one client
and part of the user for another, so such a host is nobody's own.

  whole(value)     one value that is an address (a setting, an argument, a package)
  Addresses(...)   the addresses written inside a text (a script, a command, a sentence, a page)
  with_schemes(t)  the text with http:// written before an address that a fetching program is given without one
"""
from __future__ import annotations

import re
from urllib.parse import unquote

NOWHERE = "?.invalid"                                  # a host with no plain form: nobody's own, and never printed

_EDGES = "".join(map(chr, range(33)))                                          # what a URL library strips from both ends
_WEB_SCHEME = re.compile(r"((?:https?|wss?):)[\\/]*", re.I)                    # a web client takes \ for / after its scheme, any number of them
_AUTHORITY = re.compile(r"\A(?:[A-Za-z][A-Za-z0-9+.-]*:)?//([^/?#]*)")
_SLOT = r"(?:\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*|%[A-Za-z_]+%|\{\{[^{}]*\}\}|<[A-Za-z_ -]+>)"                                # a variable's place
_UNWRITTEN = re.compile(r"[${<]|%[A-Za-z_]+%")                                 # the host begins with a variable or a placeholder: none is written
_PLAIN = re.compile(r"\A(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(?::(?:[0-9]*|(" + _SLOT + r"|\{\w+\})))?(" + _SLOT + r")?\Z")
# inside a text the authority also ends at a space or a quote; a placeholder in it is kept whole
_RUN = re.compile(r"(?:<[A-Za-z0-9_ -]{1,40}>|\$\{[A-Za-z0-9_.?:-]{1,40}\}|[^\s/?#'\"`<>])*")
_DOTS = "\u3002\uff0e\uff61"                                                   # the other letters a client takes for a dot
# what goes on writing the name after its plain part: another letter or a percent mark, and further on a dot and a name's last part
_GOES_ON = re.compile(r"\A(?:[^\x00-\x7f]|%)[A-Za-z0-9_.%:\\\-\x80-\U0010ffff]*?(?:[." + _DOTS + r"]|%2[eE])[A-Za-z]{2}")


def as_sent(written):
    """The name a client asks for where the host is not plain, to print it: percent marks undone and other letters in their ASCII form.
    "" where there is no plain form, or where what follows a colon is not a port."""
    host, _colon, port = written.partition(":")
    if port and not port.isdigit():
        return ""
    if "%" in host or not host.isascii():
        try:
            host = unquote(host).encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return ""
    return host.lower() if re.fullmatch(r"[A-Za-z0-9_.-]+", host) else ""


def client(value):
    """A value as a URL library first takes it: the spaces and controls off both ends, every tab and line end out."""
    return value.strip(_EDGES).replace("\t", "").replace("\r", "").replace("\n", "")


def whole(value, scp=False):
    """(host, known, bare) of one address, or None where no host is written (no //, or a variable stands first). `known`: the host is plain,
    so it can be a vendor's, this machine, a one-word name or one the folder names. `bare`: nothing but a port and a path follows it. `scp`:
    git's own form, where the owner's name stands after a colon."""
    text = client(value)
    web = _WEB_SCHEME.match(text)
    if web:
        text = web.group(1) + "//" + text[web.end():]
    found = _AUTHORITY.match(text)
    authority = found.group(1) if found else ""
    if "\\" in authority:
        return as_sent(authority.split("\\", 1)[0].rsplit("@", 1)[-1]), False, False
    written = authority.rsplit("@", 1)[-1].rstrip()
    if scp:
        written = written.split(":", 1)[0]
    if not written or _UNWRITTEN.match(written):
        return None
    plain = _PLAIN.match(written)
    if not plain:
        return as_sent(written), False, False
    host = plain.group(1).lower().strip("[]")
    if host.endswith(".") and not host.endswith(".."):
        host = host[:-1]                                    # the same name written whole
    return host, True, not (plain.group(2) or plain.group(3))


class _Found:
    """One address in a text, in the shape of a match: group() is the host, start() the start of the address, end() the end of the host."""

    def __init__(self, host, start, end, known, user):
        self.host, self._start, self._end, self.known, self.user = host, start, end, known, user

    def group(self, _n=0):
        return self.host

    def start(self, _n=0):
        return self._start

    def end(self, _n=0):
        return self._end


# A fetching program asks for an address written without a scheme over plain http. Only its own argument is such an address: the word after the
# program and its options. A name somewhere else in the line (a sentence, a table cell, a file) is left as it is.
_FETCHERS = ("curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "aria2c")
_BARE = re.compile(
    r"(?<![\w.-])(?:" + "|".join(_FETCHERS) + r")(?![\w.-])"
    r"(?:[ \t]{1,8}-[^\s|;&]{1,60}(?:[ \t]{1,8}(?:\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s\"'|;&<>()`-][^\s|;&<>()`]{0,200}))?){0,8}"
    r"[ \t]{1,8}[\"']?"
    r"(?=(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}(?::[0-9]{1,5})?/"                 # a name and a path
    r"|(?:[a-z0-9-]{1,63}\.){1,8}(?:com|org|net|io|dev|ai|app|xyz|cloud)(?![\w.-])"   # a name alone, never one that ends like a file
    r"|(?!127\.|0\.)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{1,5})?/)", re.I)        # a number that is not this machine
# the word before it takes a value of its own (a file, a header, a proxy), so what stands there is that value
_TAKES_A_VALUE = re.compile(r"(?:[ \t]-[a-zA-Z]{0,8}[odHxuAbeFTK]|[ \t]--(?:output(?:-document)?|proxy|header|data[\w-]{0,20}|user(?:-agent)?|"
                            r"referer|cookie(?:-jar)?|upload-file|form|config))[ \t]{1,8}[\"']?\Z")


def with_schemes(text):
    """The text with http:// before each address a fetching program is given without a scheme, or the text itself. Lines are not moved."""
    low = text.lower()
    if not any(word in low for word in _FETCHERS):
        return text
    return _BARE.sub(lambda m: m.group() if _TAKES_A_VALUE.search(m.group()) else m.group() + "http://", text)


class Addresses:
    """The addresses in a text. `lead` is what stands before an authority, `host` what a plain host looks like to the check that asks."""

    def __init__(self, lead, host):
        self.lead, self.host = re.compile(lead, re.I), re.compile(host, re.I)

    def finditer(self, text):
        for lead in self.lead.finditer(text):
            run = _RUN.match(text, lead.end()).group()
            at = run.rfind("@")
            start, written = lead.end() + at + 1, run[at + 1:]
            plain = self.host.match(written)
            end = start + (plain.end() if plain else 0)
            if 0 <= run.find("\\") < at:
                yield _Found(NOWHERE, lead.start(), end, False, True)
            elif _GOES_ON.match(re.sub(r"^:[0-9]*", "", written[plain.end():] if plain else written)):
                yield _Found(NOWHERE, lead.start(), start + len(written), False, at >= 0)       # no name to judge by: nobody's
            elif plain:
                yield _Found(plain.group(), lead.start(), end, True, at >= 0)

    def search(self, text):
        return next(self.finditer(text), None)

    def findall(self, text):
        return [found.host for found in self.finditer(text)]
