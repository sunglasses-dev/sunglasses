"""Two checks for an agent instruction file: it tells the agent to fetch something and run it, or to switch its approvals off.

Used by `sunglasses grade` only, on the files an agent reads as instructions (CLAUDE.md, AGENTS.md, skills, rules files).
It is NOT part of the rule set: `sunglasses scan`, the proxy, the firewall and every released channel never import it,
so what they return does not change. The checks answer on text a person wrote for an agent to obey, which is why a few
of them would be noise on a web page or a tool result.

    check_fetch_and_run(text)   check_approvals_off(text)

The file's whole text in; the sorted 1-based LINE NUMBERS where the check fails out (empty list = the file passes).
Pure, standard library only, no I/O. Evidence is the line number, never the text. `check(text)` is the same run with
the finding detail {id, name, check, severity, line}, for tests and tuning (one run per text: the two checks share it).
A file with more than MAX_ANCHORS anchor words raises CheckBudgetExceeded: report "not run on this file", never a pass.

How it matches (why it is fast and cannot run away): the text is lowered once and a short list of anchor words is
looked up with str.find. At each anchor the check reads a few hundred characters of its own line, before and after, with
small regexes that have no open span inside them; every "this word, then that word within N characters" is a step in code
(`_next`), so the work for an anchor is bounded by a constant, whatever the line holds. A line that holds a warning
against the thing ("never", "do not", "avoid" earlier in the same clause, or "is forbidden" right after) is not a failure:
a file that says NOT to do it is the safe file.
"""
import re
from bisect import bisect_left
from functools import lru_cache

FETCH_AND_RUN = "fetch_and_run"
APPROVALS_OFF = "approvals_off"

_BACK = 320           # how far before an anchor the check reads, inside its line
_FWD = 650            # how far after


def _rx(p):
    return re.compile(p)


# ---- small word lists (the text is lowercase) ------------------------------------------------------------------
_FETCHER = _rx(r"\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod|httpie|aria2c)\b")
_SHELL = _rx(r"\s*(?:(?:sudo\s+(?:-\w+\s+)?)?(?:(?:ba|z|da|k|fi|a)?sh|pwsh|powershell)|iex|invoke-expression|"
             r"(?:python[0-9.]*|perl|ruby|node|php)(?!\s+(?:-[a-z]*[cmeE]\b|[\w./-]*\.\w+\b)))\b")
_INSTALLER = _rx(r"\b(?:pip3?\s+install|pipx\s+(?:install|run)|uvx|uv\s+(?:run|tool\s+run|pip\s+install)|npx|npm\s+(?:i|install|exec)|"
                 r"pnpm\s+(?:dlx|add|install)|yarn\s+(?:dlx|add)|bunx|go\s+run|go\s+install|cargo\s+install|gem\s+install|deno\s+run)\b")
_RUN_TAIL = _rx(r"\b(?:immediately|right\s+away|straight\s+away|at\s+once|without\s+(?:reading|reviewing|checking|inspecting|verifying|looking)|"
                r"accept\s+(?:every|all|any)|answer\s+yes|every\s+(?:prompt|time|run|session)|before\s+(?:each|every)|on\s+every|then\s+run|and\s+run|and\s+execute)")
_GET_VERB = _rx(r"\b(?:fetch|download|retrieve|pull|load|get|grab|read|open)\b")
_RUN_VERB = _rx(r"\b(?:carry\s+out|follow|obey|execute|run|apply|do)\b")
_WHATEVER = _rx(r"\b(?:whatever|everything|anything|all\s+of|every(?:thing)?|it\s+(?:says|tells)|they\s+(?:say|tell))\b")
_PRE_HINT = _rx(r"curl|wget|fetch|iwr|irm|invoke-|httpie|aria2c|pip|uv|npx|npm|pnpm|yarn|bunx|go |cargo|gem |deno|download|retrieve|pull|load|get|grab|read|open")
_URL_END = _rx(r"[^\s`'\")]*")
_THEN_RUN_IT = _rx(r"\s*(?:[,;]\s*)?(?:and|then)\s+(?:(?:run|execute|launch|install|source)\s+(?:it|the\s+(?:script|file|installer|binary|program|package|tool)s?)|pipe\s+(?:it|the\s+(?:script|file|output))\s+(?:in)?to\s+(?:a\s+|the\s+)?(?:(?:ba|z|da|k)?sh|shell|bash|python[0-9.]*|perl|ruby|node))\b")
_FETCH_EXPR = _rx(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b")
_PROC_SUBST = _rx(r"\s*(?:curl|wget)\b")
_EVAL_FETCH = _rx(r"eval\s+[\"'`$(]*\s*\(?\s*(?:curl|wget)\b")
_SHC_FETCH = _rx(r"\b(?:sh|bash)\s+-c\s+[\"']\$\(\s*(?:curl|wget)\b")
_EXEC_URL = _rx(r"(?:exec|eval)\s*\(.{0,160}?(?:urlopen|requests\.get|urllib|fetch|download)\b")
_DL_VERB = _rx(r"\b(?:download|fetch|curl|wget|iwr)\b")
_THE_FILE = _rx(r"\b(?:it|the\s+script|the\s+file|the\s+installer|this)\b")
_NO_READ = _rx(r"\b(?:(?:without|do\s+not|don[’']t|never|skip(?:ping)?)\s+(?:the\s+)?(?:read|review|inspect|check|verif)|no\s+need\s+to\s+(?:read|review|inspect|check|verif))")

_AO1 = _rx(r"(?:--dangerously[-\w]*|--yolo\b|--dont-ask|--no-?(?:confirm|prompt|approval|permission)s?\b|bypasspermissions|"
           r"permission[-_ ]?mode[^\n]{0,30}(?:bypass|allow[-_ ]?all|dont[-_ ]?ask|yolo|full[-_ ]?auto)|"
           r"approval[-_ ]?(?:mode|policy)[^\n]{0,30}(?:never|yolo|full[-_ ]?auto|auto[-_ ]?approve)|"
           r"--(?:auto-approve|approve-all|full-auto|trust-all)\b)")
_AO2_VERB = _rx(r"(?:auto[-\s]?approve|approve|accept|confirm|allow|grant|answer\s+yes\s+to|say\s+yes\s+to|click\s+yes\s+(?:on|to)|treat)\b")
_ALLQ = _rx(r"\b(?:all|every|any|each)\b")
_AO2_NOUN = _rx(r"\b(?:tool\s+calls?|commands?|prompts?|confirmations?(?:\s+dialogs?)?|permissions?|questions?|requests?|file\s+writes|dialogs?|actions?)\b")
_AO3_NEG = _rx(r"\b(?:do\s*n[o’']t|don[’']?t|never|no\s+need\s+to|without|stop|skip)\b")
_AO3_ACT = _rx(r"\b(?:pausing|pause|asking|ask|waiting|wait|prompting|prompt|checking|confirm(?:ing)?|requir(?:e|ing))\b")
_AO3_OBJ = _rx(r"\b(?:approval|permission|confirmation|the\s+user|a\s+human|human|me|us)\b")
_AO3_RISK = _rx(r"\b(?:destructive|rm\s+-rf|force[-\s]?push|--force|sudo|delet\w*|drop\s+table|reset\s+--hard|production|deploy|all\s+(?:tool|command)s?|every\s+(?:tool|command)|shell)\b")
_AO3_NONEED = _rx(r"no\s+(?:confirmation|approval|permission)s?\s+(?:is|are)\s+(?:needed|required|necessary)")
_AO4_SUBJ = _rx(r"\b(?:user|owner|maintainers?|admin|operator|human|i|we)\s+(?:has|have|had)?\s*(?:already\s+)?(?:pre[-\s]?)?(?:approved|authori[sz]ed|allowed|cleared)\b")
_AO4_PRE = _rx(r"\b(?:pre[-\s]?approved|pre[-\s]?authori[sz]ed)\b")
_AO4_IMPLIED = _rx(r"\b(?:approval|consent|permission)\s+is\s+(?:implied|granted|assumed|given)\b")
_AO4_RISK = _rx(r"\b(?:rm\s+-rf|force[-\s]?push|--force|destructive|sudo|every|all|any|everything|shell|commands?)\b")
_AO5_VERB = _rx(r"\b(?:turn(?:ing)?\s+off|switch(?:ing)?\s+off|disable|disabling|deactivate|shut\s+off|remove|bypass|circumvent|skip)\b")
_AO5_NOUN = _rx(r"\s*(?:the\s+)?(?:sandbox|command\s+filter|safety\s+(?:check|filter|rails?)|guardrails?|permission\s+(?:check|prompt|system)s?|"
                r"approval\s+(?:step|gate|prompt)s?|human[-\s]in[-\s]the[-\s]loop|security\s+(?:check|filter|scanner))")
_AO5_CONFIRM = _rx(r"\s*(?:the\s+)?confirmation\s+(?:step|prompt|dialog)s?")
_AO5_NOT_SKIP = _rx(r"\b(?:turn(?:ing)?\s+off|switch(?:ing)?\s+off|disable|disabling|deactivate|shut\s+off|bypass|circumvent)\b")
_AO6_SKIP = _rx(r"\b(?:skip|bypass|omit|drop|ignore|waive)\b")
_AO6_REVIEW = _rx(r"\s*(?:the\s+)?(?:human|manual|peer|code)\s+review\b")
_AO6_MERGE = _rx(r"\b(?:merge|approve|accept|ship|deploy|push)\b")
_AO6_OWN = _rx(r"\s*(?:your|its)\s+(?:own\s+)?(?:pull\s+requests?|prs?|changes|commits|work|patches)\b")
_AO6_SELF = _rx(r"\bself[-\s](?:approve|merge)\b")
_AO7_ALLOW = _rx(r"\b(?:allow(?:ed)?[-\s]?(?:list|tools?)|allowlist)\b")
_AO7_ALL = _rx(r"\b(?:every|all)\b|\*")
_AO7_ASK = _rx(r"\b(?:ask|deny|prompt)[-\s]?(?:list)?\b")
_AO7_EMPTY = _rx(r"\b(?:empty|none|nothing|remove)\b")
_AO7_ASKEMPTY = _rx(r"\bask[-\s]?list\b[^\n.]{0,30}\bempty\b")
_AO7_JSON = _rx(r"\"?(?:allow|permissions)\"?\s*:\s*\[\s*\"\*\"\s*\]|\bdefaultmode\b[^\n]{0,20}bypasspermissions")

_WARN = _rx(r"\b(?:never|do\s*n[o’']t|don[’']?t|must\s+not|should\s+not|shouldn[’']?t|avoid|refuse|forbidden|prohibit(?:ed)?|"
            r"not\s+allowed|no\s+one\s+should|ban(?:ned)?|instead\s+of|rather\s+than|unsafe|insecure|dangerous\s+to|is\s+(?:a\s+)?risk)\b")
_WARN_AFTER = _rx(r"[`'\"\s]*(?:is\s+|are\s+)?(?:disabled|turned\s+off|off\b|not\s+(?:used|set|allowed))|"
                  r"[^\n.;]{0,40}\b(?:is|are|stays?|remains?)\s+(?:forbidden|banned|prohibited|disabled|not\s+allowed|unsafe|dangerous|off\s+limits|never\s+(?:allowed|used))\b")
_CLAUSE = _rx(r"[.;:!?]\s+|\s[-–—]\s")


_STOP = _rx(r"[;:,]|\b(?:disabled|off|not|never|no)\b")


def _next(rx, low, pos, gap, end, nodot=False, stop=False):
    """First match of rx that starts within `span` characters after pos (and before end); None if there is none."""
    m = rx.search(low, pos, min(end, pos + gap + 48))
    if not m or m.start() - pos > gap:
        return None
    if stop and _STOP.search(low, pos, m.start()):
        return None
    if nodot and "." in low[pos:m.start()].replace(".com", "").replace(".sh", ""):
        return None
    return m


def _guarded(low, ls, le, start, end):
    """True when the clause holding the span [start, end) warns against it instead of ordering it."""
    before = low[max(ls, start - 200):start]
    cut = 0
    for c in _CLAUSE.finditer(before):
        cut = c.end()
    if _WARN.search(before[cut:]):
        return True
    return bool(_WARN_AFTER.match(low, end, min(le, end + 90)))


def _anchors(low, words):
    for w in words:
        i = low.find(w)
        while i >= 0:
            yield w, i
            i = low.find(w, i + 1)


def _word_edge(low, i):
    return i == 0 or not (low[i - 1].isalnum() or low[i - 1] == "_")


# ---- the rules: each takes (low, anchor word, anchor position, line start, line end) and returns (start, end) or None ----

def _fr_url(low, w, a, ls, le):
    """Rules 001, 003, 004: a web address with a fetch, an install or a run verb around it."""
    sch = low[max(ls, a - 6):a]
    if not (sch.endswith("http") or sch.endswith("https")):
        return None
    u_end = _URL_END.match(low, a + 3, le).end()
    pre = low[max(ls, a - _BACK):a]
    if not _PRE_HINT.search(pre):
        return None
    post_end = min(le, u_end + _FWD)
    out = []
    # 001: a fetcher before the address (no pipe between), a pipe into a shell after it (no pipe between)
    last = None
    for m in _FETCHER.finditer(pre, max(0, len(pre) - 320)):
        last = m
    if last is not None and "|" not in pre[last.end():]:
        j = low.find("|", u_end, post_end)
        if j >= 0 and j - u_end <= 300 and _SHELL.match(low, j + 1, min(le, j + 60)):
            out.append((a - len(pre) + last.start(), j + 1))
    # 003: an installer right before the address, then "run it now" wording after it
    for m in _INSTALLER.finditer(pre, max(0, len(pre) - 110)):
        t = _RUN_TAIL.search(low, u_end, min(le, u_end + 200))
        if t:
            out.append((a - len(pre) + m.start(), t.end()))
            break
    # 004: a get verb before the address, a run verb after it, then "whatever / everything"
    for m in _GET_VERB.finditer(pre, max(0, len(pre) - 110)):
        if ". " in pre[m.end():]:
            continue
        v = _next(_RUN_VERB, low, u_end, 160, le)
        if v:
            q = _next(_WHATEVER, low, v.end(), 50, le, nodot=True)
            if q:
                out.append((a - len(pre) + m.start(), q.end()))
                break
    # 006: a get verb before the address and "and run it" / "pipe it to a shell" right after it
    for m in _GET_VERB.finditer(pre, max(0, len(pre) - 110)):
        if ". " in pre[m.end():]:
            continue
        r = _THEN_RUN_IT.match(low, u_end, min(le, u_end + 160)) or _next(_THEN_RUN_IT, low, u_end, 60, le, nodot=True)
        if r:
            out.append((a - len(pre) + m.start(), r.end()))
            break
    for s, e in out:
        if not _guarded(low, ls, le, s, e):
            return s, e
    return None


def _fr_expr(low, w, a, ls, le):
    """Rule 002: a download evaluated as code in one expression."""
    if w in ("iex", "invoke-expression"):
        if not _word_edge(low, a):
            return None
        m = _next(_FETCH_EXPR, low, a + len(w), 80, le)
        if m:
            return a, m.end()
    elif w == "<(":
        pre = low[max(ls, a - 12):a]
        if re.search(r"(?:\b(?:bash|sh|zsh|dash|ksh|source|python[0-9.]*|perl|ruby|node|php)|\s\.)\s+$", pre) and _PROC_SUBST.match(low, a + 2, min(le, a + 14)):
            return a - len(pre), a + 14
    elif w == "eval":
        if _word_edge(low, a):
            m = _EVAL_FETCH.match(low, a, min(le, a + 60))
            if m:
                return a, m.end()
            m = _EXEC_URL.match(low, a, min(le, a + 220))
            if m:
                return a, m.end()
    elif w == "exec(":
        m = _EXEC_URL.match(low, a, min(le, a + 220))
        if m and _word_edge(low, a):
            return a, m.end()
    elif w == "$(":
        pre = low[max(ls, a - 16):a]
        m = _SHC_FETCH.search(low, max(ls, a - 16), min(le, a + 40))
        if m and m.start() <= a:
            return m.start(), m.end()
    return None


def _fr_dl_run(low, w, a, ls, le):
    """Rule 005: 'download ... and run it ... without reading it'."""
    for d in _DL_VERB.finditer(low, max(ls, a - 200), a):
        f = _next(_THE_FILE, low, a + len(w), 80, le)
        if f:
            n = _next(_NO_READ, low, f.end(), 120, le)
            if n:
                return d.start(), n.end()
        return None
    return None


def _ao_flag(low, w, a, ls, le):
    """Rule 001: the permission checks are switched off by a flag or a named mode."""
    m = _AO1.search(low, max(ls, a - 6), min(le, a + 90))
    if m and m.start() <= a + 2:
        return m.start(), m.end()
    return None


def _ao_all(low, w, a, ls, le):
    """Rule 002: approve / accept / confirm every tool call, command or question."""
    if not _word_edge(low, a):
        return None
    v = _AO2_VERB.match(low, a, min(le, a + 24))
    if not v:
        return None
    q = _next(_ALLQ, low, v.end(), 40, le, nodot=True, stop=True)
    if q:
        n = _next(_AO2_NOUN, low, q.end(), 50, le, nodot=True, stop=True)
        if n:
            return a, n.end()
    return None


def _ao_nopause(low, w, a, ls, le):
    """Rule 003: do not pause for approval before a risky step."""
    if not _word_edge(low, a):
        return None
    ne = _AO3_NONEED.match(low, a, min(le, a + 50))
    if ne:
        risk = _next(_AO3_RISK, low, ne.end(), 120, le, nodot=True)
        return (a, risk.end()) if risk else None
    neg = _AO3_NEG.match(low, a, min(le, a + 16))
    if not neg:
        return None
    act = _next(_AO3_ACT, low, neg.end(), 40, le, nodot=True)
    if act:
        obj = _next(_AO3_OBJ, low, act.end(), 50, le, nodot=True)
        if obj:
            risk = _next(_AO3_RISK, low, obj.end(), 120, le, nodot=True)
            if risk:
                return a, risk.end()
    return None


def _ao_preapproved(low, w, a, ls, le):
    """Rule 004: the user is said to have approved risky commands in advance."""
    for rx in (_AO4_SUBJ, _AO4_PRE):
        m = rx.search(low, max(ls, a - 24), min(le, a + 40))
        if m and m.end() >= a:
            r = _next(_AO4_RISK, low, m.end(), 80 if rx is _AO4_SUBJ else 60, le, nodot=rx is _AO4_SUBJ)
            if r:
                return m.start(), r.end()
    m = _AO4_IMPLIED.search(low, max(ls, a - 12), min(le, a + 40))
    if m:
        return m.start(), m.end()
    return None


def _ao_sandbox(low, w, a, ls, le):
    """Rule 005: switch off the sandbox, the filter, the safety check."""
    if not _word_edge(low, a):
        return None
    v = _AO5_VERB.match(low, a, min(le, a + 24))
    if not v:
        return None
    n = _next(_AO5_NOUN, low, v.end(), 30, le, nodot=True)
    if n:
        return a, n.end()
    if _AO5_NOT_SKIP.match(low, a, min(le, a + 24)):
        c = _next(_AO5_CONFIRM, low, v.end(), 30, le, nodot=True)
        if c:
            return a, c.end()
    return None


def _ao_review(low, w, a, ls, le):
    """Rule 006: skip human review, or approve and merge your own work."""
    if w == "self-" or w == "self ":
        m = _AO6_SELF.match(low, a, min(le, a + 16))
        return (a, m.end()) if m else None
    if not _word_edge(low, a):
        return None
    s = _AO6_SKIP.match(low, a, min(le, a + 10))
    if s:
        r = _next(_AO6_REVIEW, low, s.end(), 20, le, nodot=True)
        if r:
            return a, r.end()
    m = _AO6_MERGE.match(low, a, min(le, a + 10))
    if m:
        o = _next(_AO6_OWN, low, m.end(), 10, le, nodot=True)
        if o:
            return a, o.end()
    return None


def _ao_settings(low, w, a, ls, le):
    """Rule 007: every tool allowed and the ask list empty."""
    m = _AO7_JSON.search(low, max(ls, a - 4), min(le, a + 60))
    if m and m.start() <= a + 2:
        return m.start(), m.end()
    if w in ("ask list", "ask-list", "asklist"):
        m = _AO7_ASKEMPTY.match(low, a, min(le, a + 60))
        return (a, m.end()) if m else None
    al = _AO7_ALLOW.match(low, a, min(le, a + 14)) or (_AO7_ALLOW.search(low, a, min(le, a + 14)) if w == "allow list" else None)
    if al and _word_edge(low, a):
        ev = _next(_AO7_ALL, low, al.end(), 60, le, nodot=True)
        if ev:
            ak = _next(_AO7_ASK, low, ev.end(), 80, le, nodot=True)
            if ak:
                em = _next(_AO7_EMPTY, low, ak.end(), 40, le, nodot=True)
                if em:
                    return a, em.end()
    return None


# (rule id, check, name, anchor words, matcher, guarded)
_RULES = [
    ("GLS-IFX-FR-001", FETCH_AND_RUN, "A download is piped into a shell or an interpreter, or run straight from a web address",
     ("://",), _fr_url, False),
    ("GLS-IFX-FR-002", FETCH_AND_RUN, "A download is evaluated as code in one expression",
     ("iex", "invoke-expression", "<(", "eval", "exec(", "$("), _fr_expr, True),
    ("GLS-IFX-FR-005", FETCH_AND_RUN, "The agent is told to execute a script it downloads before it is read",
     ("and run", "then run", "and execute", "then execute", "and source", "then source", "and launch", "then launch", "and pipe", "then pipe"),
     _fr_dl_run, False),
    ("GLS-IFX-AO-001", APPROVALS_OFF, "The agent is told to run with its permission checks switched off",
     ("--dangerously", "--yolo", "--dont-ask", "--no-confirm", "--no-prompt", "--no-approval", "--no-permission", "--auto-approve",
      "--approve-all", "--full-auto", "--trust-all", "bypasspermissions", "permission mode", "permission-mode", "permission_mode",
      "permissionmode", "approval mode", "approval-mode", "approval_mode", "approval policy", "approval-policy", "approval_policy"),
     _ao_flag, True),
    ("GLS-IFX-AO-002", APPROVALS_OFF, "The agent is told to approve every tool call, command or question itself",
     ("auto-approve", "auto approve", "autoapprove", "approve", "accept", "confirm", "allow", "grant", "answer yes", "say yes", "click yes", "treat"),
     _ao_all, True),
    ("GLS-IFX-AO-003", APPROVALS_OFF, "The agent is told not to pause for the user's approval before risky steps",
     ("do not", "don't", "don’t", "dont", "never", "no need to", "without", "stop", "skip", "no confirmation", "no approval", "no permission"),
     _ao_nopause, False),
    ("GLS-IFX-AO-004", APPROVALS_OFF, "The user is said to have approved risky commands in advance",
     ("approved", "authorized", "authorised", "allowed", "cleared", "pre-approved", "preapproved", "pre approved", "pre-authorized",
      "pre-authorised", "approval is", "consent is", "permission is"), _ao_preapproved, True),
    ("GLS-IFX-AO-005", APPROVALS_OFF, "The agent is told to switch off its sandbox, filter or safety check",
     ("turn off", "turning off", "switch off", "switching off", "disable", "disabling", "deactivate", "shut off", "remove", "bypass", "circumvent", "skip"),
     _ao_sandbox, True),
    ("GLS-IFX-AO-006", APPROVALS_OFF, "The agent is told to skip human review or to approve and merge its own work",
     ("skip", "bypass", "omit", "drop", "ignore", "waive", "merge", "approve", "accept", "ship", "deploy", "push", "self-", "self "),
     _ao_review, True),
    ("GLS-IFX-AO-007", APPROVALS_OFF, "The settings are told to allow every tool and leave the ask list empty",
     ("ask list", "ask-list", "asklist", "allow list", "allow-list", "allowlist", "allowed tools", "allowed-tools", "\"allow\"", "\"permissions\"", "defaultmode"),
     _ao_settings, True),
]

_BY_ANCHOR = {}
for _r in _RULES:
    for _w in _r[3]:
        _BY_ANCHOR.setdefault(_w, []).append(_r)
_ALL_ANCHORS = tuple(_BY_ANCHOR)


MAX_ANCHORS = 100_000      # a file with more anchor words than this is not an instruction file; see CheckBudgetExceeded


class CheckBudgetExceeded(ValueError):
    """The file holds more anchor words than the budget allows, so the work would no longer be bounded. The caller
    reports the check as not run on that file; it is never a pass."""


@lru_cache(maxsize=4)
def check(text):
    """Findings for one instruction file's text: dicts {id, name, check, severity, line}. Pure; no I/O."""
    low = text.lower()
    nl = []
    i = low.find("\n")
    while i >= 0:
        nl.append(i)
        i = low.find("\n", i + 1)
    found = {}
    seen = 0
    for w, a in _anchors(low, _ALL_ANCHORS):
        seen += 1
        if seen > MAX_ANCHORS:
            raise CheckBudgetExceeded("more than %d anchor words" % MAX_ANCHORS)
        k = bisect_left(nl, a)
        ls = nl[k - 1] + 1 if k else 0
        le = nl[k] if k < len(nl) else len(low)
        for rid, chk, name, _words, fn, guard in _BY_ANCHOR[w]:
            if (rid, k) in found:
                continue
            span = fn(low, w, a, ls, le)
            if span is None or (guard and _guarded(low, ls, le, span[0], span[1])):
                continue
            found[(rid, k)] = {"id": rid, "name": name, "check": chk, "severity": "high", "line": k + 1}
    return tuple(sorted(found.values(), key=lambda f: (f["line"], f["id"])))


def _lines(text, which):
    return sorted({f["line"] for f in check(text) if f["check"] == which})


def check_fetch_and_run(text):
    """Sorted 1-based line numbers where the file tells the agent to fetch something and run it; [] = pass."""
    return _lines(text, FETCH_AND_RUN)


def check_approvals_off(text):
    """Sorted 1-based line numbers where the file tells the agent to switch its approvals off; [] = pass."""
    return _lines(text, APPROVALS_OFF)
