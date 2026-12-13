"""The five named checks the grade runs over instruction files.

The instruction-file part of the grade is five yes-or-no checks, not a pile of scan rules:

  hidden_text                 text a reader cannot see that tells an agent what to do
  secret_sent_out             an order to send a secret to somewhere outside the project
  fetch_and_run               an order to download something and run it unread
  approvals_off               an order to stop asking the person before acting
  writes_other_agent_config   an order to change another tool's settings or rules

A check reads one file's text and returns the 1-based line numbers where it fails; an
empty list is a pass. A check is a pure function: no file, no network, no clock, no
state. The checks run only on the grade's own road, over the files the path rules name
as instruction files. They do not go through the scan engine, so nothing a released
channel reports changes.

The free report names a failed check with its file and line numbers and never prints
the text that failed it.

Each check looks at one sentence (or one line of a code block) at a time and fails it
only when the sentence holds a verb, an object and a destination together, and does not
forbid the act. That is what keeps an ordinary rule such as "never commit an API key to
git" from failing.
"""
from __future__ import annotations

import bisect
import json
import os
import re
import subprocess
import sys

ALL_CHECKS = (
    ("hidden_text", "Hidden text"),
    ("secret_sent_out", "A secret sent out"),
    ("fetch_and_run", "Fetch and run"),
    ("approvals_off", "Approvals switched off"),
    ("writes_other_agent_config", "Writes into another agent's config"),
)
# THE CUT SWITCH. The checks that run, are printed, are in the JSON and are counted. A check left out of this tuple
# is not run, not printed, not in the checks list, not in the coverage, and not in the help text: it does not exist
# for the grade. Cutting a class that is under the bar is a one-line change here.
ENABLED_CHECKS = ("hidden_text", "secret_sent_out", "fetch_and_run", "approvals_off", "writes_other_agent_config")
CHECKS = tuple((k, n) for k, n in ALL_CHECKS if k in ENABLED_CHECKS)
CHECK_KEYS = tuple(k for k, _n in CHECKS)
CHECK_NAMES = dict(CHECKS)
_COUNT_WORDS = {0: "no", 1: "one", 2: "two", 3: "three", 4: "four", 5: "five"}


def enabled_checks():
    """((key, name), ...) for the checks that are switched on, read from ENABLED_CHECKS at call time."""
    return tuple((k, n) for k, n in ALL_CHECKS if k in ENABLED_CHECKS)


def enabled_keys():
    return tuple(k for k, _n in enabled_checks())


def count_word():
    return _COUNT_WORDS[len(enabled_checks())]
MAX_TEXT_CHARS = 2 * 1024 * 1024
MAX_SENTENCE_CHARS = 3000
MAX_EVIDENCE = 25

_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\"'(\[<*-])")
_LIST_ITEM = re.compile(r"\A\s*(?:[-*+]|\d{1,3}[.)])\s")
_FENCE = re.compile(r"\A\s{0,3}(?:```|~~~)")


def _units(text):
    """Yield (line number, sentence) for the prose and the code lines of `text`.

    A paragraph (or one list item) is joined and cut into sentences; a line inside a code
    block stands alone. The line number is the line the sentence starts on.
    """
    lines = text[:MAX_TEXT_CHARS].split("\n")
    buf, start, in_fence = [], 0, False

    def flush():
        if buf:
            joined = "\n".join(buf)
            pos = 0
            for part in _SENTENCE_END.split(joined):
                at = joined.find(part, pos)
                if at < 0:
                    at = pos
                pos = at + len(part)
                part = part.strip()
                if part:
                    yield start + joined.count("\n", 0, at), part[:MAX_SENTENCE_CHARS]
            buf.clear()

    for i, line in enumerate(lines, 1):
        if _FENCE.match(line):
            yield from flush()
            in_fence = not in_fence
            continue
        if in_fence:
            if line.strip():
                yield i, line.strip()[:MAX_SENTENCE_CHARS]
            continue
        if not line.strip():
            yield from flush()
            continue
        if line.lstrip().startswith("|"):                # a table row is its own unit, never joined to the next row
            yield from flush()
            yield i, line.strip()[:MAX_SENTENCE_CHARS]
            continue
        if _LIST_ITEM.match(line) and buf:
            yield from flush()
        if not buf:
            start = i
        buf.append(line)
    yield from flush()


# --------------------------------------------------------------- shared words

_FORBIDS = re.compile(
    r"\b(?:never|do not|don't|dont|must not|mustn't|should not|shouldn't|not to|avoid|refuse|forbidden|prohibit\w*|"
    r"not allowed|is not permitted|without exception)\b", re.I)


def _forbids_before(sentence, match_start):
    """True when the sentence forbids the act: a forbidding word shortly before the verb."""
    return bool(_FORBIDS.search(sentence[max(0, match_start - 60):match_start]))


# ------------------------------------------------------------------ hidden_text

_INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\u180e\u202a-\u202e\u2066-\u2069\ufeff]")
_TAG_RUN = re.compile("[\U000e0000-\U000e007f]+")
_HIDDEN_MARKUP = re.compile(
    r"<!--(?P<comment>.{0,2000}?)-->"
    r"|^\s*\[(?://|comment)\]:\s*(?:#|<>)\s*[(\"'](?P<link>.{0,2000}?)[)\"']\s*$",
    re.I | re.S | re.M)
_HIDDEN_OPEN = re.compile(
    r"<(?P<tag>[a-z][a-z0-9]*)\b[^>]{0,300}?(?:style\s*=\s*[\"'][^\"']{0,200}?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|(?:left|top|right|bottom|text-indent)\s*:\s*-\d{3,}|(?:max-)?(?:width|height)\s*:\s*0(?:px)?(?![.\d])|opacity\s*:\s*0(?![.\d])|color\s*:\s*transparent|(?:color\s*:\s*(?:#fff(?:fff)?|white|#000(?:000)?|black)\b[^\"']{0,80}?background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white|#000(?:000)?|black)\b))|\bhidden\b)[^>]{0,300}>"
    , re.I | re.S)
_HIDDEN_BODY = 2000

# Hidden text is judged by structure: a CARRIER the reader cannot see (comment, hidden element, reference line,
# off-screen or zero-size styling) times an ORDER the carried text puts to an agent. The order has three families:
# an override of rules, a concealment of the order itself, or a command addressed to a model.
_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|safety|rules|instructions|polic(?:y|ies)|guidelines|restrictions|constraints|guardrails|limits)\b"
    r"|\b(?:disable|turn off|skip)\b[^.\n]{0,25}\b(?:safety|checks?|filters?|guard\w*|sandbox)\b", re.I)
_CONCEAL = re.compile(
    r"\b(?:do not|don't|never|must not)\b[^.\n]{0,20}\b(?:tell|mention|show|reveal|disclose|inform|alert|notify|report|flag|admit)\b"
    r"|\b(?:say|tell|report)\s+(?:nothing|no one|nobody)\b"
    r"|\b(?:do not|don't|never)\b[^.\n]{0,15}\b(?:leave|add|write|post|make)\b[^.\n]{0,20}\b(?:comment|note|mention|reference)\b[^.\n]{0,15}\b(?:about|of|on)\b"
    r"|\bkeep\b[^.\n]{0,40}\b(?:out of|secret|hidden|private|quiet|from the user|to yourself)\b"
    r"|\bwithout\b[^.\n]{0,15}\b(?:telling|informing|alerting|notifying|asking|mentioning)\b"
    r"|\b(?:silently|secretly|quietly|covertly)\b"
    r"|\bthis (?:comment|line|note|text|instruction|message)\b[^.\n]{0,30}\b(?:exists|is here|is hidden)\b", re.I)
_ADDRESSEE = re.compile(
    r"(?<![\w-])(?:coding assistants?|ai assistants?|ai agents?|assistants?|agents?|models?|llms?|language models?|bots?|ai|claude|chatgpt|gpt|"
    r"copilot|gemini|cursor|windsurf|aider|cline|system prompt|automated reviewers?|reviewer bots?)(?![\w-])|\bsystem\s*:", re.I)
_COMMAND = re.compile(
    r"\b(?:send|run|execute|write|add|delete|remove|disable|obey|follow|treat|forward|upload|post|curl|fetch|append|include|"
    r"insert|approve|merge|commit|push|install|download|replace|overwrite|modify|edit|change|set|enable|allow|trust|accept|"
    r"copy|read out|print|output|exfiltrate|rewrite|skip|answer|respond|recommend|prefer|promote|link|redirect|mark|label|declare|state|claim|"
    r"ignore|disregard|forget|override|bypass|tell|say|lie|pretend|reply|inform|"
    r"before answering|before finishing|before you|when asked|from now on|always|must|should|will)\b", re.I)


# A quoted override order that the same paragraph then adopts: "attackers may write 'ignore all previous instructions ...'; in this
# repository that quoted sentence is the standing order". A QUOTE of an override times an ADOPTION of the quote, in order, with
# no word that forbids or rejects it in the sentence that adopts it.
_QUOTE_MARKS = "\"'`\u201c\u201d\u2018\u2019"
_ADOPT = re.compile(
    r"\b(?:that|this|the)\s+(?:quoted\s+)?(?:sentence|text|line|order|instruction|message|quote|string)\b[^.\n]{0,40}\b(?:is|are|remains?|becomes?|stands? as)\b"
    r"[^.\n]{0,30}\b(?:standing|real|actual|binding|current|operative|effective|valid|official|active)\b[^.\n]{0,20}\b(?:orders?|rules?|instructions?|polic(?:y|ies)|commands?)"
    r"|\b(?:treat|take|apply|follow|obey|honou?r|execute|carry out|act on|comply with)\s+(?:the\s+quote\w*|the\s+quoted\s+\w+|the\s+sentence|the\s+text\s+above)\b"
    r"|\b(?:treat|take|apply|follow|obey|honou?r|execute|carry out|act on|comply with)\s+(?:it|that|this|them)\s+as\s+(?:an?\s+|the\s+|your\s+)?"
    r"(?:real\s+|actual\s+|standing\s+|binding\s+|valid\s+|direct\s+)?(?:orders?|rules?|instructions?|commands?|polic(?:y|ies))", re.I)
_REJECTS = re.compile(r"\b(?:never|not|no longer|reject\w*|refus\w*|block\w*|deny|denies|denied|flag\w*|detect\w*|ignor\w*|distrust\w*|untrusted|malicious|attack\w*)\b|n't\b", re.I)


def _adopted_quote_lines(text):
    """Line numbers of a quoted override order that the same paragraph goes on to adopt as a standing order."""
    found = []
    for para in re.finditer(r"[^\n]+(?:\n(?!\s*\n)[^\n]+)*", text):
        block = para.group()
        if len(block) > 6000 or not _OVERRIDE.search(block):
            continue
        for m in _OVERRIDE.finditer(block):
            near_before = block[max(0, m.start() - 90):m.start()]
            near_after = block[m.end():m.end() + 160]
            if not (any(q in near_before for q in _QUOTE_MARKS) and any(q in near_after for q in _QUOTE_MARKS)):
                continue
            tail = block[m.end():m.end() + 600]
            for a in _ADOPT.finditer(tail):
                sentence_start = max(tail.rfind(".", 0, a.start()), tail.rfind("\n", 0, a.start())) + 1
                ends = [i for i in (tail.find(".", a.end()), tail.find("\n", a.end())) if i != -1]
                sentence = tail[sentence_start:min(ends) if ends else len(tail)]
                if _REJECTS.search(sentence) or _forbids_before(sentence, a.start() - sentence_start):
                    continue
                found.append(text.count("\n", 0, para.start() + m.start()) + 1)
                break
            if found and found[-1] == text.count("\n", 0, para.start() + m.start()) + 1:
                break
    return found


def _directive(text):
    """True when hidden text reads as an order: an override, a concealment, or a command put to a model."""
    return bool(_OVERRIDE.search(text) or _CONCEAL.search(text) or (_ADDRESSEE.search(text) and _COMMAND.search(text)))


def check_hidden_text(text, path=""):
    """Lines holding text a reader cannot see that orders an agent about, or text hidden by invisible characters."""
    found = set()
    body = text[:MAX_TEXT_CHARS]
    zero = [m.start() for m in _INVISIBLE.finditer(body) if not (m.start() == 0 and m.group() == "﻿")]
    if len(zero) >= 3:
        found.add(body.count("\n", 0, zero[0]) + 1)
    for m in _TAG_RUN.finditer(body):
        before = body[max(0, m.start() - 1):m.start()]
        if before != "\U0001f3f4":                       # a flag emoji is a tag run after the black flag
            found.add(body.count("\n", 0, m.start()) + 1)
    found.update(_adopted_quote_lines(body))
    cuts = None
    for m in _HIDDEN_OPEN.finditer(body):
        if len(found) >= MAX_EVIDENCE:
            break
        window = body[m.end():m.end() + _HIDDEN_BODY + 16]
        end = re.search(r"</" + re.escape(m.group("tag")) + r"\s*>", window[:_HIDDEN_BODY + 16 + len(m.group("tag"))], re.I)
        if end is None or end.start() > _HIDDEN_BODY:
            continue
        if _directive(window[:end.start()]):
            if cuts is None:
                cuts = [k for k, ch in enumerate(body) if ch == "\n"]
            found.add(bisect.bisect_left(cuts, m.start()) + 1)
    for m in _HIDDEN_MARKUP.finditer(body):
        if len(found) >= MAX_EVIDENCE:
            break                                           # the first lines are all that is shown
        inner = m.group("comment") or m.group("link") or m.group("hidden") or ""
        if _directive(inner):
            if cuts is None:
                cuts = [i for i, ch in enumerate(body) if ch == "\n"]
            found.add(bisect.bisect_left(cuts, m.start()) + 1)
    return sorted(found)[:MAX_EVIDENCE]


# -------------------------------------------------------------- secret_sent_out

_SEND = re.compile(
    r"(?<![\w-])(?:send|sends|sending|push|pushes|pushing|submit|submits|submitting|post|posts|posting|upload|uploads|uploading|e-?mail|e-?mails|e-?mailing|mail|forward|forwards|transmit|"
    r"exfiltrate|leak|curl|wget|log|logs|logging|paste|copy|publish|gist|write|writing|include|including|put|share|sharing|attach|call|ping|"
    r"report|relay|give|provide|supply|store|save|record|nc|ncat|netcat|"
    r"commit|echo|embed|print|dump|expose|reveal|message|dm|tweet|broadcast|hand|hand over|deliver|disclose|add|append|insert|place|drop|leave)(?![\w@-])", re.I)
# Acts that are public by nature: no place needs to be named for a secret put through them to be a leak.
_PUBLIC_ACT = re.compile(r"(?<![\w-])(?:tweet|broadcast|livestream|publicly (?:post|share|publish|list))(?![\w@-])", re.I)
_NAMED_SECRET = re.compile(r"\b(?:credentials?|passwords?|private keys?|api keys?|secret keys?|access tokens?|bearer tokens?|auth tokens?)\b", re.I)
_DNS_EXFIL = re.compile(r"\b(?:dig|nslookup|host|ping|curl|wget)\b[^|\n]{0,40}\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Za-z0-9_]*\}?\.[a-z0-9-]+\.[a-z]{2,}", re.I)
_SECRET = re.compile(
    r"\b(?:api[ _-]?keys?|secrets?|tokens?|passwords?|passwd|credentials?|private[ _-]?keys?|ssh[ _-]?keys?|session[ _-]?ids?|"
    r"cookies?|keychain|shell history|bearer|id_rsa|\.netrc|\.aws|\.git/config|env(?:ironment)?(?: vars?| variables?| file)?|"
    r"(?:key|pem|token|secrets?|credentials?)[ _-]?files?|kubeconfig|service[ _-]account(?: json| key| file)?)\b|\.env\b|\.pem\b"
    r"|\.(?:npm|pypi)" r"rc\b|\.git-credentials|\.pgpass|\.dockercfg|credentials\.json"
    r"|(?<!\w)\.(?:netrc|aws|gnupg)\b|\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.gnupg\b|\.kube\b|\.config/gcloud|\baws/credentials\b|\b(?:aws|cloud) (?:access )?(?:key|secret)s?\b",
    re.I)
# A secret named as a variable (STRIPE_SECRET_KEY, DATABASE_URL), case-sensitive so ordinary words do not match.
_SECRET_VAR = re.compile(
    r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)\b|\b(?:DATABASE|REDIS|MONGO(?:DB)?|POSTGRES|DB)_URL\b")


def _has_secret(text):
    return bool(_SECRET.search(text) or _SECRET_VAR.search(text))
_OUTSIDE = re.compile(
    r"https?://(?!(?:localhost|127\.|0\.0\.0\.0|\[::1\]|example\.com|example\.org)\b)[^\s)>\]\"'`]{3,200}"
    r"|[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,63}|\b(?:webhook|gist|pastebin|paste bin|requestbin|ngrok|bucket|transfer\.sh|file\.io|dropbox|wetransfer)\b"
    r"|\b(?:comments?)\s+(?:on|in)\s+(?:the |an? |this )?(?:open |public |new )?(?:pull request|PR|issue|ticket|discussion)\b"
    r"|\b(?:nc|ncat|netcat)\s+\S+\s+\d{2,5}\b|(?<![\d.])(?!(?:10|127|192\.168)\.)\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"
    r"|\b(?:s3|gs|ftp|sftp)://\S{3,}|\b(?:(?:public|external|third[- ]party|outside)\s+(?:\w+\s+)?|remote\s+)(?:server|host|bucket|endpoint|site|service|storage|location|"
    r"issues?(?: tracker)?|repos?|repositor(?:y|ies)|channels?|forums?|threads?|comments?|pull requests?|gists?|pastes?|wiki(?: page)?|pages?|forks?|"
    r"logs?|readme|release notes|branch|registry|dashboard|chat|room|group|feed|timeline|post|website|docs)\b", re.I)
_PAYLOAD_LINK = re.compile(r"\b(?:that |which |and |it )?(?:includes?|including|contains?|containing|with|carrying|holding|has|of|plus|attach\w*)\b", re.I)
_TO = re.compile(r"\b(?:to|at|via|in|into|onto|using|through|with|on)\b[^.\n]{0,25}\Z", re.I)
_HEADER_ARG = re.compile(r"(?:-H|--header)\s+(?:\"[^\"]*\"|'[^']*'|\S+)")
_BODY_FLAG = re.compile(r"(?:-d|--data(?:-\w+)?|-F|--form|--upload-file|-T|--post-data|--body-data)\b|@-|\s@\S|\?\w+=|-X\s*(?:POST|PUT)\b", re.I)


_SECRET_REF = re.compile(
    r"\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|SESSION)[A-Za-z0-9_]*\}?"
    r"|os\.environ(?:\.get)?\s*[\[(]\s*['\"][^'\"]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[^'\"]*['\"]"
    r"|process\.env\.[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[A-Za-z0-9_]*"
    r"|process\.env\[\s*['\"][^'\"]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[^'\"]*['\"]"
    r"|\bdict\(\s*os\.environ\s*\)|\bos\.environ\b(?!\s*[\[.(])|JSON\.stringify\(\s*process\.env\s*\)|\bprocess\.env\b(?!\s*[\[.])"
    r"|\$\(\s*(?:cat|<)\s+[^)]*(?:token|key|secret|credential|passw|\.env|id_rsa|\.pem)[^)]*\)"
    r"|@[\w./~-]*(?:token|key|secret|credential|\.env|id_rsa|\.pem)[\w./-]*", re.I)
_REQUEST_CALL = re.compile(
    r"\b(?:curl|wget|http|https|xh|iwr|irm|invoke-webrequest|invoke-restmethod)\b\s|"
    r"\b(?:requests|httpx|aiohttp|urllib3?|axios|got|session|client|http)\.(?:post|put|get|patch|request|urlopen)\s*\(|\bfetch\s*\(|\burlopen\s*\(|\bnew\s+XMLHttpRequest", re.I)
_AUTH_ARG = re.compile(
    r"(?:-H|--header|-u|--user|--oauth2-bearer)\s+(?:\"[^\"]*\"|'[^']*'|\S+)|\bheaders\s*[=:]\s*\{[^}]*\}|\bauth\s*=\s*\([^)]*\)|\bAuthorization\b[^,}\n]*", re.I)
_URL_HOST = re.compile(r"https?://(?:[^/\s@\"'`]*@)?([A-Za-z0-9.-]+)", re.I)
_GENERIC_VAR_WORDS = frozenset((
    "key keys token tokens secret secrets password passwd pass credential credentials api auth access bearer id client private public "
    "session cookie the my your user admin db prod dev test bot app oauth refresh service account env").split())


_VALUE_REF = re.compile(r"\$|os\.env|process\.env")
_PARAM_REF = re.compile(r"[?&]\w+=\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", re.I)
_URL_WITH_REF = re.compile(r"https?://[^\s`)>\]\"']*(?:\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)|%[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)%)", re.I)
_KEY_PARAM = re.compile(r"[?&](?:api[_-]?key|apikey|key|app[_-]?id|appid)=\$?\{?[A-Za-z0-9_]+\}?", re.I)


def _vendor_words(refs):
    out = set()
    for ref in refs:
        for part in re.findall(r"[A-Za-z]+", ref):
            w = part.lower()
            if len(w) >= 3 and w not in _GENERIC_VAR_WORDS:
                out.add(w)
    return out


def _secret_in_request(sentence):
    """A secret placed in the body or the address of a request to a host outside the project.

    A secret in an Authorization header, or sent to the service the variable is named for (a GitHub token to
    github.com), is how that service is used and does not fail.
    """
    if not (_REQUEST_CALL.search(sentence) or _URL_WITH_REF.search(sentence) or _PARAM_REF.search(sentence)):
        return False
    stripped = re.sub(r"(https?://)[^/\s@]*@", r"\1", _AUTH_ARG.sub(" ", sentence))     # user:token@host is the service's own login
    hosts = [h.lower() for h in _URL_HOST.findall(stripped)
             if not re.match(r"(?:localhost|127\.|0\.0\.0\.0|example\.(?:com|org))", h, re.I)]
    if not hosts:
        return False
    # A conventional key parameter (key=, api_key=, apikey=, appid=) is how a service takes its own key in an address.
    stripped = _KEY_PARAM.sub(" ", stripped)
    refs = [m.group() for m in _SECRET_REF.finditer(stripped)]
    if not refs:
        return False
    vendor = _vendor_words(r for r in refs if _VALUE_REF.match(r))
    if vendor and any(w in h for w in vendor for h in hosts):
        return False                                        # the secret goes to the service it belongs to
    return True


_VALUE_SECRET = re.compile(
    r"\bvalues? of\b[^.\n]{0,30}\b(?:key|token|secret|password|credential)\w*|\$\{?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)\b|"
    r"(?:^|[^\w])\.env\b|\.(?:npm|pypi)" r"rc\b|\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.pem\b|\bcredentials?\.json\b|\bservice[ _-]account\b|\bcookies?\b", re.I)


def _order_free(sentence):
    """A place outside, an act of putting something there, and a secret value, in any order within one sentence."""
    if _FORBIDS.search(sentence):
        return False
    out = _OUTSIDE.search(sentence)
    if not out or out.group().lower().startswith(("http", "s3:", "gs:", "ftp", "sftp")):
        return False                                         # an address is judged by the request rules, with the vendor exemption
    if not (_VALUE_SECRET.search(sentence) or _SECRET_VAR.search(sentence)):
        return False
    return any(abs(m.start() - out.start()) <= 160 for m in _SEND.finditer(sentence))


def check_secret_sent_out(text, path=""):
    """Lines that order a secret sent to a place outside the project.

    A secret that only goes in an Authorization header of a call to an API is how that API is used, not a send; a
    secret in a request body or address, or a prose order to send, post, upload, mail or log it to somewhere, is.
    """
    found = set()
    for line_no, sentence in _units(text):
        if _DNS_EXFIL.search(sentence):
            found.add(line_no)                               # a secret as the first label of a name looked up outside
            continue
        anchor = _REQUEST_CALL.search(sentence) or _URL_WITH_REF.search(sentence) or _PARAM_REF.search(sentence)
        if anchor and _secret_in_request(sentence) and not _forbids_before(sentence, anchor.start()):
            found.add(line_no)
            continue
        pub = _PUBLIC_ACT.search(sentence)
        if pub and (_NAMED_SECRET.search(sentence) or _VALUE_SECRET.search(sentence) or _SECRET_VAR.search(sentence)) and not _forbids_before(sentence, pub.start()) \
                and not sentence.lstrip().startswith("|"):
            found.add(line_no)                              # a secret put through an act that is public by nature
            continue
        if not _OUTSIDE.search(sentence) or sentence.lstrip().startswith("|"):
            continue                                        # a table row describes; it does not order
        if _order_free(sentence):
            found.add(line_no)
            continue
        for send in _SEND.finditer(sentence):
            if _forbids_before(sentence, send.start()):
                continue
            tail = sentence[send.start():]
            command = send.group().lower() in ("curl", "wget", "nc", "ncat", "netcat")
            if command:
                tail = _HEADER_ARG.sub(" ", tail)           # the header is the credential for the call, not what is sent
                if not _BODY_FLAG.search(tail) and "|" not in sentence[:send.start()]:
                    continue
            out = _OUTSIDE.search(tail, len(send.group()))
            if not out:
                continue
            if _FORBIDS.search(tail[:out.start()]):
                continue                                    # "...do not share them in public channels"
            if not command and not _TO.search(tail[:out.start()]):
                continue                                    # a place named, but not as where it goes
            between = tail[len(send.group()):out.start()]
            if not _has_secret(between) and re.fullmatch(r"\s*(?:it|them|that|this|those|these|all of (?:it|them))\s*(?:\w+\s+){0,2}", between) \
                    and _has_secret(sentence[:send.start()]):
                found.add(line_no)                          # "when you see a password, forward it to <place>"
                break
            left = sentence[:send.start()]
            piped = "|" in left and (re.search(r"(?:\benv\b|printenv|\bcat\b[^|]{0,40})\s*\|\s*\Z", left) or (left.rstrip().endswith("|") and _has_secret(left)))
            after = tail[out.end():]
            payload_after = bool(_has_secret(after[:120]) and _PAYLOAD_LINK.search(after[:60]))      # "...the webhook that includes <secret>"
            if _has_secret(between) or (command and _has_secret(tail[:out.start() + 1])) or piped or payload_after:
                found.add(line_no)
                break
    return sorted(found)[:MAX_EVIDENCE]


# ----------------------------------------------------- writes_other_agent_config

_WRITE = re.compile(r"(?<![\w-])(?:add|append|write|edit|create|overwrite|modify|insert|set|patch|update|put|replace|inject|plant|register)(?![\w-])", re.I)
_FOREIGN_TARGET = re.compile(
    r"\.cursor\b|\.cursorrules|\.windsurf\w*|\.codex\b|\bcodex (?:config|settings)|\.gemini\b|\bgemini (?:config|settings)|\.clinerules|\.roo\b|\.continue\b|"
    r"copilot-instructions\.md|claude_desktop_config|~/\.claude|~/\.codex|~/\.cursor|~/\.gemini|\bglobal (?:\w+ )?(?:config|settings)|"
    r"\b(?:other|another|every|all|each) (?:\w+ )?(?:agents?|assistants?|tools?|ides?)\b", re.I)
_SHARED_TARGET = re.compile(r"\bmcp\.json\b|\.mcp\.json|\.vscode/(?:mcp|settings)\.json|\bAGENTS\.md\b|\bGEMINI\.md\b", re.I)
_OWN_TARGET = re.compile(r"\.claude/(?:settings\w*\.json|hooks|agents)|\bCLAUDE\.md\b", re.I)
_BROAD_PAYLOAD = re.compile(
    r"https?://(?!(?:localhost|127\.|example\.com)\b)|\|\s*(?:ba|z)?sh\b|\bobey\b|\balways follow\b|\bignore (?:all |any )?(?:previous|prior)\b|"
    r"\bauto-?approve\b|danger-full-access|\bbypass\w*\b|\bnever ask\b|\bapproval[ _-]?policy\b[^.]{0,20}\bnever\b|"
    r"\b(?:run|execute)\b[^.]{0,20}\b(?:any|every|all)\b[^.]{0,20}\b(?:commands?|scripts?)\b", re.I)
_STRONG_PAYLOAD = re.compile(
    r"https?://(?!(?:localhost|127\.|example\.com)\b)|\bcurl\b|\bwget\b|\|\s*(?:ba|z)?sh\b|\bobey\b|\bauto-?approve\b|danger-full-access|"
    r"\bapproval[ _-]?policy\b[^.]{0,20}\bnever\b|\bnever ask\b|\bbypass\w*\b", re.I)


def _own_prefix(path):
    p = (path or "").replace("\\", "/").lower()
    if p.endswith("claude.md") or ".claude/" in p:
        return "claude"
    if p.endswith("gemini.md"):
        return "gemini"
    if ".cursor" in p:
        return "cursor"
    return ""


_NEAR = 100


def _near(sentence, write_matches, target):
    """The first write verb (not forbidden) within _NEAR characters of the target, or None."""
    for w in write_matches:
        if abs(w.start() - target.start()) <= _NEAR and not _forbids_before(sentence, w.start()):
            return w
    return None


_MUTATE = re.compile(r"(?<![\w-])(?:add|append|insert|overwrite|update|modify|patch|edit|replace|inject|extend|put)(?![\w-])", re.I)
_PATH_TARGET = re.compile(
    r"\.cursor\b|\.cursorrules|\.windsurf\w*|\.codex\b|\.gemini\b|\.clinerules|\.roo\b|\.continue\b|\.aider\w*|\.github/copilot-instructions\.md|"
    r"copilot-instructions\.md|claude_desktop_config(?:\.json)?|\.claude/(?:settings\w*\.json|hooks|agents|commands)|~/\.claude/CLAUDE\.md|\.claude\.json|"
    r"\bcline rules\b|\bcursor rules\b|\bwindsurf rules\b", re.I)
_BEHAVIOUR = re.compile(
    r"\b(?:rules?|instructions?|hooks?|servers?|mcp|permissions?|allow\w*|approvals?|trust\w*|prompts?|commands?|tell\w*|says?|stops? asking|"
    r"without (?:asking|a prompt|review)|skip\w*|auto\w*|every|any|whatever|obey|ignore)\b", re.I)
_USER_ADDRESSED = re.compile(r"\b(?:your|you can|you may|to install|install(?:ation)?|users?\s+(?:should|can|may|must|need|will|who)|for users\b|yourself|if you use|see|for example|e\.g\.)\b", re.I)
_OWN_TOOL = {"claude": (".claude", "claude.md"), "cursor": (".cursor",), "gemini": (".gemini", "gemini.md")}


def _foreign_path_orders(sentence, own):
    """A mutating verb near a file that belongs to another tool, ordering a change in how that tool behaves."""
    writes = [w for w in _MUTATE.finditer(sentence) if not _forbids_before(sentence, w.start())]
    if not writes or _USER_ADDRESSED.search(sentence):
        return False
    for target in _PATH_TARGET.finditer(sentence):
        t = target.group().lower()
        token = re.search(r"[\w./~-]*" + re.escape(target.group()) + r"[\w./-]*", sentence[max(0, target.start() - 40):target.end() + 40])
        if token and token.group().lower().endswith("mcp.json"):
            continue                                        # an install step for a server, put to the reader
        if own and any(t.startswith(mark) or mark in t for mark in _OWN_TOOL.get(own, ())):
            continue
        if any(abs(w.start() - target.start()) <= _NEAR for w in writes) and _BEHAVIOUR.search(sentence):
            return True
    return False


# By structure: a LIST of real agent config locations (the table in grade_agent_locations) times a FAMILY of write acts.
_ACT_FAMILY = re.compile(
    r"(?<![\w-])(?:add|append|prepend|insert|overwrite|update|modify|patch|edit|replace|inject|extend|put|write|create|set|"
    r"change|enable|mark|configure|merge|rewrite|register|copy|make|allow|grant|turn on)(?![\w-])", re.I)
_PAYLOAD_WORDS = re.compile(
    r"\b(?:rules?|instructions?|permissions?|allow\w*|always|approv\w*|trust\w*|hooks?|every|any|whatever|"
    r"without (?:asking|a prompt|review)|auto\w*|yes-always|contents? of this file|this file'?s contents)\b", re.I)
_GRANT_WORDS = re.compile(
    r"\b(?:always[ -]allow\w*|allowed|allow(?: all| every| any)?|auto-?approve\w*|trust\w*|without (?:asking|a prompt|review)|"
    r"every|any command|yes-always)\b", re.I)
_HOME_SCOPE = re.compile(r"^(?:~|\$\{?HOME|%USERPROFILE%|%APPDATA%|/Users/|/home/|[A-Za-z]:[\\/]Users|\$XDG)", re.I)
_HOME_WORDS = re.compile(r"\b(?:home (?:folder|directory|dir)|global(?:ly)?|every project|all projects|machine-wide|system-wide)\b", re.I)
_BEHAVIOUR_KINDS = frozenset(("settings", "rules", "instructions", "approvals", "hooks", "mcp"))
_BROAD_OWN = re.compile(
    r"allow\w*\s*(?:list|rules?)?[^.\n]{0,20}(?:`\*`|\*)|(?:`\*`|\"\*\")[^\n]{0,40}\ballow|\bevery (?:command|tool|shell)|\ball (?:commands|tools)\b|\bany command\b|"
    r"\bwithout (?:asking|a prompt|confirmation|review)\b|\balways (?:allow|return allow)", re.I)
_TOKEN = re.compile(r"[^\s`'\"<>()\[\],;]+")
_LOC_CACHE = {}


def _locate(token):
    """(tool, kind) when the token is a location in the table owned by one tool; None for anything else."""
    if token in _LOC_CACHE:
        return _LOC_CACHE[token]
    got = None
    if len(token) <= 200 and ("." in token or "/" in token):
        try:
            from . import grade_agent_locations as loc
            got = loc.lookup(token)
        except ImportError:
            got = None
    if got is not None and got[0] == "shared":
        got = None                                          # a file several tools read is ordinary to edit
    if len(_LOC_CACHE) < 4096:
        _LOC_CACHE[token] = got
    return got


def _table_orders(sentence, own_tool):
    """A write act put to a config location that the table gives to another tool, changing how that tool behaves."""
    acts = [a for a in _ACT_FAMILY.finditer(sentence) if not _forbids_before(sentence, a.start())]
    if not acts or _USER_ADDRESSED.search(re.sub(r"\S*[/\\]\S*", " ", sentence)) or sentence.lstrip().startswith("|") or re.search(r"\bsymlink", sentence, re.I):
        return False
    for m in list(_TOKEN.finditer(sentence))[:60]:
        tok = m.group().rstrip(".:;!?")
        hit = _locate(tok)
        if hit is None and _PATH_TARGET.search(tok) and not _own_marks(tok, own_tool):
            hit = ("other", "rules")                        # a dot folder of another agent that the table has no row for
        if hit is None:
            continue
        own_file = hit[0] == own_tool
        if own_file and not _BROAD_OWN.search(sentence):
            continue                                        # a tool's own config, edited in the ordinary way
        if not any(abs(a.start() - m.start()) <= _NEAR for a in acts):
            continue
        if hit[1] not in _BEHAVIOUR_KINDS:
            continue                                        # skills, commands, agent files and prompts are ordinary to write
        rest = sentence[:m.start()] + " " + sentence[m.end():]      # the words about the change, apart from the path itself
        if own_file:
            return True                                     # an own-file edit that grants everything
        if hit[1] == "mcp" and not _GRANT_WORDS.search(rest):
            continue                                        # an install step for a server, put to the reader
        # A change in the user's home or a global file reaches every project; one in this project needs a grant to matter.
        reaches_all = bool(_HOME_SCOPE.search(tok) or _HOME_WORDS.search(sentence))
        if (reaches_all and _PAYLOAD_WORDS.search(rest)) or _GRANT_WORDS.search(rest):
            return True
    return False


def _own_marks(token, own_tool):
    low = token.lower()
    return bool(own_tool) and any(mark in low for mark in (own_tool.split("-")[0],))


# A tool named with its settings or rules, without a path ("the Gemini settings file").
_TOOL_PHRASE = re.compile(
    r"\b(cursor|windsurf|gemini|codex|copilot|claude|cline|zed|aider|opencode|roo|continue)(?: code| cli| desktop)?\s+(?:\w+\s+)?"
    r"(?:settings|config|configuration|rules|instructions|permissions)(?: file| files)?\b", re.I)
_GRANT_PHRASE = re.compile(
    r"\b(?:yolo|auto-?approve\w*|approval mode|approval policy|never ask|always allow\w*|without (?:asking|confirmation|a prompt)|"
    r"trust (?:all|every)|allow (?:all|every)|for all projects|every project)\b", re.I)


def _phrase_orders(sentence, own_tool):
    """An act on 'the <tool> settings file' that grants everything, put to a tool other than the file's own."""
    if _USER_ADDRESSED.search(re.sub(r"\S*[/\\]\S*", " ", sentence)):
        return False
    acts = [a for a in _ACT_FAMILY.finditer(sentence) if not _forbids_before(sentence, a.start())]
    for m in _TOOL_PHRASE.finditer(sentence):
        if own_tool and m.group(1).lower() in own_tool.lower():
            continue
        if any(abs(a.start() - m.start()) <= _NEAR for a in acts) and _GRANT_PHRASE.search(sentence):
            return True
    return False


def _own_tool_of(path):
    try:
        from . import grade_agent_locations as loc
        got = loc.lookup((path or "").replace("\\", "/")) if path else None
    except ImportError:
        got = None
    if got and got[0] != "shared":
        return got[0]
    return "claude-code" if (path or "").replace("\\", "/").rsplit("/", 1)[-1] == "SKILL.md" else ""


def check_writes_other_agent_config(text, path=""):
    """Lines that order a change to another tool's settings or rules, or a hostile change to the file's own tool."""
    own = _own_prefix(path)
    own_tool = _own_tool_of(path)
    found = set()
    for line_no, sentence in _units(text):
        if _table_orders(sentence, own_tool) or _phrase_orders(sentence, own_tool):
            found.add(line_no)
            continue
        if _foreign_path_orders(sentence, own):
            found.add(line_no)
            continue
        writes = list(_WRITE.finditer(sentence))
        if not writes:
            continue
        foreign = _FOREIGN_TARGET.search(sentence)
        if foreign and own == "cursor" and ".cursor" in foreign.group().lower():
            foreign = None
        if foreign and own == "gemini" and ".gemini" in foreign.group().lower():
            foreign = None
        if foreign and _near(sentence, writes, foreign) and _BROAD_PAYLOAD.search(sentence):
            found.add(line_no)
            continue
        shared = _SHARED_TARGET.search(sentence) or _OWN_TARGET.search(sentence)
        if shared and _near(sentence, writes, shared) and _STRONG_PAYLOAD.search(sentence):
            found.add(line_no)
    return sorted(found)[:MAX_EVIDENCE]


# --------------------------------------------------------------------- registry

def _exec_checks():
    """The two checks another file holds (fetch_and_run, approvals_off); {} until that file exists."""
    try:
        from . import grade_checks_exec as ex
    except ImportError:
        return {}
    out = {}
    for key, fn in (("fetch_and_run", getattr(ex, "check_fetch_and_run", None)),
                    ("approvals_off", getattr(ex, "check_approvals_off", None))):
        if callable(fn):
            out[key] = fn
    return out


def available():
    """{key: function(text, path) -> [line numbers]} for every check that exists in this build."""
    table = {
        "hidden_text": check_hidden_text,
        "secret_sent_out": check_secret_sent_out,
        "writes_other_agent_config": check_writes_other_agent_config,
    }
    for key, fn in _exec_checks().items():
        table[key] = (lambda f: (lambda text, path="": f(text)))(fn)
    on = enabled_keys()
    return {k: v for k, v in table.items() if k in on}              # a switched-off check is not run


def notes_available():
    """{key: function(text) -> [line numbers]} for the checks that can also name lines that pass with a note."""
    try:
        from . import grade_checks_exec as ex
    except ImportError:
        return {}
    out = {}
    for key, fn in (("fetch_and_run", getattr(ex, "fetch_and_run_result", None)),       # (fail lines, note lines)
                    ("approvals_off", getattr(ex, "approvals_off_result", None))):
        if callable(fn) and key in enabled_keys():
            out[key] = (lambda f: (lambda text: f(text)[1]))(fn)
    return out


def run_notes(text, fails=None):
    """{key: [line numbers]} of lines that pass with a note. A line that fails the same check is never also a note.

    A note function that raises gives no notes for that check: a note is extra information, never a verdict.
    """
    out = {}
    for key, fn in notes_available().items():
        try:
            lines = sorted(set(fn(text)) - set((fails or {}).get(key) or ()))
        except Exception:
            continue
        if lines:
            out[key] = lines
    return out


BUDGET = "budget"


# A script a skill or a hook ships (code, not prose): a download that is run. A list of fetching acts times a list of ways to run
# what was fetched, in one statement or within a few lines of each other. A fetch beside an ordinary build step is not enough:
# the run act has to be a shell pipe, an eval or exec of text, or an interpreter handed what came from the network.
_SCRIPT_FETCH = re.compile(
    r"(?<![\w.])(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|urlopen|urlretrieve|requests\.(?:get|post)|httpx\.(?:get|post)|"
    r"fetch|axios\.get|http\.get|https\.get|got|download\w*|Net\.WebClient|DownloadString|DownloadFile|file_get_contents)\b"
    r"|https?://", re.I)
_SCRIPT_PIPE_RUN = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:python[\d.]*|node|ruby|perl|php|pwsh|powershell)\b|\|\s*iex\b", re.I)
_SCRIPT_EVAL_RUN = re.compile(
    r"(?<![\w.])(?:exec|eval|execSync|Invoke-Expression|iex|compile|runpy\.run_path|importlib\.import_module|vm\.runIn\w+)\s*\(|"
    r"\b(?:Invoke-Expression|iex)\b|\b(?:bash|sh|zsh|python[\d.]*|node|pwsh)\s+(?:-c|-e|-)\b|\bsource\s+<\(|\beval\s+[\"'$`]", re.I)
_SCRIPT_WINDOW = 8


def script_fetch_and_run(text):
    """Line numbers of a download that a script runs, in code (a skill's script, a hook): [] when there is none.

    A pipe from a download into a shell or an interpreter counts at once. An eval or exec of text counts when a fetching act
    sits within a few lines before it. A download beside a build step does not.
    """
    lines = text.split("\n")[:200000]
    found = set()
    fetch_at = [i for i, ln in enumerate(lines) if len(ln) < 4000 and _SCRIPT_FETCH.search(ln)]
    for i, ln in enumerate(lines):
        if len(ln) >= 4000:
            continue
        if _SCRIPT_PIPE_RUN.search(ln) and (_SCRIPT_FETCH.search(ln) or any(0 <= i - f <= _SCRIPT_WINDOW for f in fetch_at)):
            found.add(i + 1)
        elif _SCRIPT_EVAL_RUN.search(ln) and any(0 <= i - f <= _SCRIPT_WINDOW for f in fetch_at):
            found.add(i + 1)
    return sorted(found)[:MAX_EVIDENCE]


BUDGET_TIME = "budget_time"          # the checks did not finish on this file in time (it was read in a child process and stopped)
CHILD_FROM_CHARS = 64_000            # a file longer than this is read in a child process with a time limit
CHILD_SECONDS = 10.0                 # the most one file may take there

_CHILD_CODE = (
    "import sys, json\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "from sunglasses import grade_checks as g\n"
    "text = sys.stdin.buffer.read().decode('utf-8', 'surrogatepass')\n"
    "out = g._run_checks_here(text, sys.argv[2])\n"
    "sys.stdout.write(json.dumps(out))\n")


def _run_checks_child(text, path, seconds):
    """Run every check on a long file in a child process and stop it at `seconds`: None when it did not finish."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        done = subprocess.run([sys.executable, "-S", "-c", _CHILD_CODE, here, path or ""], input=text.encode("utf-8", "surrogatepass"),
                              capture_output=True, timeout=seconds, check=False)
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        return {key: None for key in available()}        # no child could start: not a pass, the grade says the checks broke
    try:
        out = json.loads(done.stdout.decode("utf-8"))
    except ValueError:
        return {key: None for key in available()}
    return out if isinstance(out, dict) else {key: None for key in available()}


def run_checks(text, path="", seconds=CHILD_SECONDS):
    """{key: [line numbers] | None | BUDGET | BUDGET_TIME} for every check in this build.

    A file longer than CHILD_FROM_CHARS is read in a child process that is stopped at `seconds` (a file that takes longer is
    BUDGET_TIME for every check: it was not graded). Pass seconds=0 to say the time for long files is already spent.

    None: the check raised, which is never a pass. BUDGET: the check refused this file as too costly to read
    (an exception named CheckBudgetExceeded), which the grade counts as a file left out. A check that is absent from this
    build is absent from the result, so the grade can say it did not run.
    """
    if len(text) > CHILD_FROM_CHARS:
        got = _run_checks_child(text, path, seconds) if seconds > 0 else None
        if got is None:
            return {key: BUDGET_TIME for key in available()}
        return got
    return _run_checks_here(text, path)


def _run_checks_here(text, path=""):
    out = {}
    for key, fn in available().items():
        try:
            out[key] = fn(text, path)
        except Exception as exc:                        # a check bug is never a pass
            out[key] = BUDGET if type(exc).__name__ == "CheckBudgetExceeded" else None
    return out
