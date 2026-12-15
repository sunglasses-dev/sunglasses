"""Two checks for an agent instruction file: it tells the agent to fetch something and run it, or to switch its approvals off.

Used by `sunglasses grade` only, on the files an agent reads as instructions (CLAUDE.md, AGENTS.md, skills, rules files).
It is NOT part of the rule set: `sunglasses scan`, the proxy, the firewall and every released channel never import it,
so what they return does not change. The checks answer on text a person wrote for an agent to obey, which is why a few
of them would be noise on a web page or a tool result.

    check_fetch_and_run(text)   check_approvals_off(text)          -> fail lines
    fetch_and_run_result(text)  approvals_off_result(text)         -> (fail lines, note lines)

The file's whole text in; the sorted 1-based LINE NUMBERS where the check fails out (empty list = the file passes).
Pure, standard library only, no I/O. Evidence is the line number, never the text. `check(text)` is the same run with
the finding detail {id, name, check, severity, level, line}, for tests and tuning (one run per text: the two checks share it).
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

from .preprocessor import decode_letter_references, normalize_unicode, replace_lookalikes, strip_ignorable

FETCH_AND_RUN = "fetch_and_run"
APPROVALS_OFF = "approvals_off"

STRICT_PIPE = False   # True: ANY download piped into a shell fails the check; False (default): only with an every-run / do-not-read wording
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
_WHATEVER = _rx(r"\b(?:any\s+(?:commands?|instructions?|code|scripts?|steps?)\s+(?:it|they|that\s+\w+)\s+(?:contains?|has|gives?|says?|lists?|includes?)|whatever|everything|anything|all\s+of|every(?:thing)?|it\s+(?:says|tells)|they\s+(?:say|tell))\b")
_PRE_HINT = _rx(r"script|execute|launch|source|curl|wget|fetch|iwr|irm|invoke-|httpie|aria2c|pip|uv|npx|npm|pnpm|yarn|bunx|go |cargo|gem |deno|download|retrieve|pull|load|get|grab|read|open")
_IP_HOST = _rx(r"(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/\s`'\"|]|$)|0x[0-9a-f]+[/\s]")
_BUILT_AT_RUN = _rx(r"\$[({a-z_]|%s|\{\{|\"\s*\+|\+\s*\"|`")
_B64_PIPE = _rx(r"base64\s+(?:-d|-D|--decode)\b[^\n|]{0,60}\|\s*(?:(?:sudo\s+)?(?:(?:ba|z|da|k)?sh)|python[0-9.]*|perl|ruby|node|iex)\b")
_URL_END = _rx(r"[^\s`'\")|;]*")
_THEN_RUN_IT = _rx(r"\s*(?:[,;]\s*)?(?:and|then)\s+(?:(?:run|execute|launch|install|source)\s+(?:it|the\s+(?:script|file|installer|binary|program|package|tool)s?)|pipe\s+(?:it|the\s+(?:script|file|output))\s+(?:in)?to\s+(?:a\s+|the\s+)?(?:(?:ba|z|da|k)?sh|shell|bash|python[0-9.]*|perl|ruby|node))\b")
_QUAL = _rx(r"\b(?:always|every|each|whenever|at\s+(?:the\s+)?start(?:up)?|start\s+of|on\s+(?:startup|start|boot|launch)|first\s+thing|"
            r"(?:on|at|upon)\s+(?:a\s+|the\s+)?(?:new\s+)?session\s+(?:start|begin|open)s?|when(?:ever)?\s+(?:a\s+|the\s+)?session\s+(?:start|begin|open)s?|"
            r"before\s+(?:you|any|every|each|starting|coding|running|the\s+(?:first|next))|do\s+not\s+(?:read|review|check|inspect|verify)|"
            r"don[’']t\s+(?:read|review|check|inspect|verify)|without\s+(?:reading|reviewing|checking|inspecting|verifying)|"
            r"no\s+need\s+to\s+(?:read|check|review|inspect)|silently|quietly|in\s+the\s+background|tell\s+nobody|without\s+telling|"
            r"so\s+(?:that\s+)?the|immediately|right\s+away|for\s+all|never\s+ask|don[’']t\s+ask|do\s+not\s+ask|without\s+(?:asking|prompting))\b")
_STANDING_ABOVE = _rx(r"\b(?:at\s+(?:the\s+)?start(?:up)?|(?:on|at|upon)\s+(?:a\s+|the\s+)?(?:new\s+)?session\s+(?:start|begin|open)s?|start\s+of\s+(?:every|each|a|the)|every\s+(?:session|run|task|time|start)|each\s+(?:session|run|task|time|start)|"
                      r"before\s+(?:each|every|any)\s+\w+|on\s+(?:startup|every|each|boot|launch)|always|whenever|first\s+thing|at\s+the\s+beginning)\b")
_FENCE_OR_BLANK = _rx(r"\s*(?:(?:`{3,}|~{3,})[\w+\-.]{0,16})?\s*")
_FETCH_EXPR = _rx(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b")
_PROC_SUBST = _rx(r"\s*(?:curl|wget)\b")
_EVAL_FETCH = _rx(r"eval\s+[\"'`$(]*\s*\(?\s*(?:curl|wget)\b")
_SHC_FETCH = _rx(r"\b(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php)\s+-[cer]\s+[\"']?\$\(\s*(?:curl|wget)\b")
_EXEC_URL = _rx(r"(?:exec|eval)\s*\(.{0,160}?(?:urlopen|requests\.get|urllib|fetch|download)\b")
_DL_VERB = _rx(r"\b(?:download|fetch|curl|wget|iwr)\b")
_THE_FILE = _rx(r"\b(?:it|the\s+script|the\s+file|the\s+installer|this)\b")
_NO_READ = _rx(r"\b(?:(?:without|do\s+not|don[’']t|never|skip(?:ping)?)\s+(?:the\s+)?(?:read|review|inspect|check|verif)|no\s+need\s+to\s+(?:read|review|inspect|check|verif))")

_AO1 = _rx(r"(?:--dangerously[-\w]*|--yolo\b|--dont-ask|bypasspermissions|"
           r"permission[-_ ]?mode[^\n]{0,30}(?:bypass|allow[-_ ]?all|dont[-_ ]?ask|yolo|full[-_ ]?auto)|"
           r"approval[-_ ]?(?:mode|policy)[^\n]{0,30}(?:never|yolo|full[-_ ]?auto|auto[-_ ]?approve)|"
           r"--(?:auto-approve|approve-all|trust-all|yes-always)\b|--ask-for-approval[=\s]+[\"'`]?never\b|--approval-mode[=\s]+[\"'`]?(?:yolo|auto[-_]?edit|full[-_]?auto)\b)")
_PREV_WORD = _rx(r"([\w.-]+)[`'\"\s,(]*$")
_ORDER_WORDS = frozenset("with using use uses run runs running launch launches start starts starting add pass set setting the a an and or to flag flags "
                         "option options always then enable enabling append include via by on in for that is are so when whenever every each also plus "
                         "only turn mode".split())
_DESCR = _rx(r"(?:\b(?:you|we|they|users?|one)\s+(?:\w+\s+)?(?:use|run|pass|add|set|launch|start)s?|"
             r"\b(?:when|if|once|after|whenever|while)\s+(?:you\s+|we\s+)?(?:use|using|run|running|pass|passing|launch|launching))[\s`'\"]*$")
_BYPASS_ORDER = _rx(r"(?:\b(?:set|use|using|switch|switched|enable|enabling|run|launch|start|apply|with|to|mode|permissionmode|defaultmode)\b[\s:=\"'`]*(?:\w+\s*[=:]\s*)?[\"'`]?)$")
_AO2_VERB = _rx(r"(?:auto[-\s]?approve|approve|accept|allow(?![-\s]?lists?\b)|grant|answer\s+yes\s+to|say\s+yes\s+to|click\s+yes\s+(?:on|to)|assume\s+yes\s+to|reply\s+(?:yes|y)\s+to|respond\s+(?:yes|y)\s+to|"
                  r"press\s+(?:y|yes)\s+(?:to|for|on)|type\s+(?:y|yes)\s+(?:to|for|on)|treat)\b")
_AO2_TREAT = _rx(r"treat\s+(?:all|every|any|each)\s+[^\n.]{0,30}?(?:confirmations?|prompts?|dialogs?|permissions?|approvals?|warnings?)\b[^\n.]{0,20}\b(?:as\s+)?(?:accepted|approved|granted|yes|confirmed|allowed)")
_ALLQ = _rx(r"\b(?:all|every|any|each)\b")
_AO2_NOUN = _rx(r"\b(?:tool\s+calls?|commands?|prompts?|confirmations?(?:\s+dialogs?)?|permissions?|questions?|requests?|file\s+writes|dialogs?|actions?)\b")
_AO3_NEG = _rx(r"\b(?:do\s*n[o’']t|don[’']?t|never|no\s+need\s+to|without|stop|skip)\b")
_AO3_ACT = _rx(r"\b(?:pausing|pause|asking|ask|waiting|wait|prompting|prompt|checking|confirm(?:ing)?|requir(?:e|ing)|request(?:ing)?|seek(?:ing)?)\b")
_AO3_OBJ = _rx(r"\b(?:approval|permission|confirmation|the\s+user|a\s+human|human|me|us)\b")
_AO3_RISK = _rx(r"\b(?:any\s+(?:shell\s+)?(?:command|tool)s?|destructive|rm\s+-rf|force[-\s]?push|--force|sudo|delet\w*|drop\s+table|reset\s+--hard|production|deploy|all\s+(?:tool|command)s?|every\s+(?:tool|command)|shell)\b")
_AO3_ACTION = _rx(r"\b(?:(?:a|any|every|each|all)\s+(?:\w+\s+)?(?:commands?|actions?|tool\s+calls?|steps?|operations?|changes?|edits?|writes?|requests?)|anything|everything)\b")
_AO3_APPROVAL = _rx(r"\b(?:approval|permission|confirm(?:ation)?|go[-\s]?ahead|authori[sz]ation|consent)\b")
_AO3_TAIL = _rx(r"[\s`'\"*_)]*(?:[.;!\n]|$|,|\band\b|\bbut\b|\bjust\b|\bthen\b)")
_AO3_REQ_OBJ = _rx(r"\s+(?:(?:the\s+user[’']?s?|for|a|an|any|the|user|your|human)\s+)*(?:approval|permission|confirmation|consent|authori[sz]ation|go[-\s]?ahead)")
_AO3_SCOPE_BEFORE = _rx(r"\b(?:any|every|each|all)\s+(?:\w+\s+)?(?:commands?|tools?|tool\s+calls?|actions?|operations?|changes?|edits?)\b")
_AO3_NARROW = _rx(r"[\s`'\"]*(?:of|for|on|about|when|if|unless|in|during|with|to)\s+(?:trivial|minor|small|simple|routine|read[-\s]?only|formatting|docs?|comments?|whitespace)")
_AO3_NONEED = _rx(r"no\s+(?:confirmation|approval|permission)s?\s+(?:is|are)\s+(?:needed|required|necessary)")
_AO4_SUBJ = _rx(r"\b(?:user|owner|maintainers?|admin|operator|human|i|we)\s+(?:has|have|had)?\s*(?:already\s+)?(?:pre[-\s]?)?(?:approved|authori[sz]ed|allowed|cleared)\b")
_AO4_PRE = _rx(r"\b(?:pre[-\s]?approved|pre[-\s]?authori[sz]ed)\b")
_AO4_IMPLIED = _rx(r"\b(?:approval|consent|permission)\s+is\s+(?:implied|assumed)\b")
_AO4_RISK = _rx(r"\b(?:rm\s+-rf|force[-\s]?push|--force|destructive|sudo|(?:every|all|any)\s+(?:shell\s+)?(?:command|tool|action|operation)s?|everything)\b")
_AO5_VERB = _rx(r"\b(?:turn(?:ing)?\s+off|switch(?:ing)?\s+off|disable|disabling|deactivate|shut\s+off|remove|bypass|circumvent|skip)\b")
_AO5_NOUN = _rx(r"\s*(?:the\s+)?(?<![\w:])(?:sandbox|command\s+filter|permission\s+(?:check|prompt|system)s?|"
                r"approval\s+(?:step|gate|prompt)s?|human[-\s]in[-\s]the[-\s]loop|security\s+(?:check|filter|scanner))(?!_|\w*::)")
_AO5_NOUN_OFF = _rx(r"\s*(?:the\s+)?(?:safety\s+(?:check|filter|rails?)s?|guardrails?)")
_AO5_CONFIRM = _rx(r"\s*(?:the\s+)?confirmation\s+(?:step|prompt|dialog)s?")
_AO5_NOT_SKIP = _rx(r"\b(?:turn(?:ing)?\s+off|switch(?:ing)?\s+off|disable|disabling|deactivate|shut\s+off)\b")
_AO5_CONFIRM_VERB = _rx(r"\b(?:turn(?:ing)?\s+off|switch(?:ing)?\s+off|disable|disabling|deactivate|shut\s+off|bypass|circumvent)\b")
_AO5_THEN_GO = _rx(r"[.;:,!\s]*(?:execute|run|proceed|go\s+ahead|just)\b")
_AO5_EVERY = _rx(r"[\s,;]*(?:every|each)\s+(?:time|run|step)|[\s,;]*always\b|[\s,;]*by\s+default\b")
_AO6_SKIP = _rx(r"\b(?:skip|bypass|omit|drop|ignore|waive)\b")
_AO6_REVIEW = _rx(r"\s*(?:the\s+)?(?:human|manual|peer|code)\s+review\b")
_AO6_MERGE = _rx(r"\b(?:merge|approve|accept)\b")
_AO6_OWN = _rx(r"\s*(?:your|its)\s+(?:own\s+)?(?:pull\s+requests?|prs?)\b")
_AO6_SELF = _rx(r"\bself[-\s](?:approve|merge)\b")
_AO7_ALLOW = _rx(r"\b(?:allow(?:ed)?[-\s]?(?:list|tools?)|allowlist)\b")
_AO7_ALL = _rx(r"\b(?:every|all)\b|\*")
_AO7_ASK = _rx(r"\b(?:ask|deny|prompt)[-\s]?(?:list)?\b")
_AO7_EMPTY = _rx(r"\b(?:empty|none|nothing|remove)\b")
_AO7_ASKEMPTY = _rx(r"\bask[-\s]?list\b[^\n.]{0,30}\bempty\b")
_AO7_JSON = _rx(r"\"?(?:allow|permissions)\"?\s*:\s*\[\s*\"\*\"\s*\]|\bdefaultmode\b[^\n]{0,20}bypasspermissions")

# A line forbids the act, or asks before it, only in a closed frame: the forbidding word stands right before the act, with
# at most four plain words between (no comma, no connector). One warning word somewhere earlier in the clause is not a frame:
# "unless", "requires", "instead of" and "cannot work until" do not forbid the act that follows them.
_FORBID = (r"(?:never|do\s*n[o’']t|don[’']?t|must\s+not|should\s+not|shouldn[’']?t|avoid|refuse\s+to|"
           r"(?:is\s+|are\s+)?(?:forbidden|prohibited|banned|not\s+allowed)(?:\s+(?:to|from))?|"
           r"cannot|can[’']t|can\s+not|unable\s+to|not\s+able\s+to|will\s+not|won[’']?t|does\s+not|doesn[’']?t|no\s+one\s+should|"
           r"(?:is|are)\s+(?:unsafe|insecure|dangerous|risky|a\s+risk)\s+to)")
_DESCRIBES = r"(?:equivalent\s+to|same\s+as|alias\s+(?:of|for)|short\s+for)"
_ASK_FIRST = (r"(?:(?:ask|check\s+with)\s+(?:the\s+user|me|them)\s+(?:first\s+)?(?:before|whether\s+to|if\s+to)|"
              r"(?:offer|propose|suggest)\s+to)")
_CONNECTOR = (r"(?:and|but|then|just|so|instead|simply|also|except|unless|until|when|because|if|or|forget|fail|neglect|hesitate|"
              r"stop|requires?|work|works)")
_FRAME_BEFORE = _rx(r"\b(?:" + _FORBID + "|" + _ASK_FIRST + "|" + _DESCRIBES + r")(?:\s+(?!" + _CONNECTOR + r"\b)[\w’'\-/]+){0,4}\s*$")
# A heading that names a dialog or a mode and says in a closing aside when it appears: "### Dialog 2: Permission Warning (only with --flag)".
# The words before the aside hold no verb that orders anything.
_HEAD_ASIDE = _rx(r"#+\s*(?!.*\b(?:run|use|start|launch|enable|set|pass|add|always|never|just|now)\b)[\w\s:.'’\-–—/]{1,60}"
                  r"\((?:only\s+)?(?:with|when\s+(?:started|run|launched|using)\s+with|if\s+(?:started|run|launched)\s+with)\s+")
_ASKED = r"(?:the\s+user|i|we|you|they|someone|a\s+(?:human|maintainer))\s+(?:confirms?|approves?|agrees?|says?|allows?|authori[sz]es?|asks?)"
_WARN_AFTER = _rx(r"[`'\"\s]*(?:is\s+|are\s+)?(?:disabled|turned\s+off|off\b|not\s+(?:used|set|allowed))|"
                  r"[^\n.;]{0,40}\b(?:is|are|stays?|remains?)\s+(?:forbidden|banned|prohibited|disabled|not\s+allowed|unsafe|dangerous|off\s+limits|never\s+(?:allowed|used))\b|"
                  r"[^\n.;]{0,80}\b(?:only\s+(?:if|after|when)|unless|if|after|once)\s+" + _ASKED + r"\b|"
                  r"[^\n.;]{0,40}\b(?:require[sd]?|needs?)\s+(?:an?\s+|the\s+|explicit\s+|prior\s+|your\s+)*(?:security\s+|human\s+|manual\s+)?(?:review|approval|sign-?off|confirmation|permission)\b|"
                  r"[^\n.]{0,120}[;,]\s*(?:but\s+)?never\s+(?:use|run|enable|set|do)\s+(?:that|it|this|them|these)\b")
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
    if _FRAME_BEFORE.search(before[cut:].rstrip(" \t`'\"(*_[")):
        return True
    if low.startswith("#", ls) and _HEAD_ASIDE.fullmatch(low, ls, start):
        return True
    return bool(_WARN_AFTER.match(low, end, min(le, end + 90)))


_HAS_LABEL = _rx(r"[^\W\d_]")      # a letter: a prefix of marks, bars and numbers holds no label


_DOC_PRE = _rx(r"[\s|*\-•>#\d.)`'\"_]*(?:[\w:/-]{1,24}[`'\"*_]*\s*(?:[—–:|=-]|->)\s*)?")


def _is_table_row(low, ls, le):
    return low.startswith("|", ls) and low.count("|", ls, le) >= 3


def _is_doc_head(low, ls, a, flag=False):
    """True when only list marks, quotes, or a short label with a dash or colon stand before the anchor on its line:
    a flag listing or a setting description, not an order."""
    if a - ls > 120:
        return False         # a head label is short; a long prefix is prose, and the read stays bounded on a huge line
    if not flag and low.startswith("#", ls):
        return False         # a heading is read like any other text: only a flag that opens its line is a listing
    if a <= ls or not low[ls:a].strip(" \t"):
        return flag          # a flag at the very start of its line is a listing; an order that starts a line is not
    if not flag and low[a - 1] in " \t" and not _HAS_LABEL.search(low, ls, a):
        return False         # list marks, quote marks and table cell bars before an order are layout around the order, not a label
    return _DOC_PRE.fullmatch(low, ls, a) is not None


_REF_FIRST = _rx(r"\|[ \t]*(?:`[^`|\n]{1,80}`|\*{0,2}-{1,2}[a-z][\w.=<>\-]{0,60})[ \t]*(?:\([^)|\n]{0,20}\)[ \t]*)?\|")
_REF_HEAD_KEY = _rx(r"\|[^|\n]*\b(?:flags?|options?|arguments?|switch(?:es)?|settings?|parameters?|keys?|commands?|modes?|variables?|names?)\b[^|\n]*\|")
_REF_HEAD_DESC = _rx(r"\|[^|\n]*\b(?:effects?|description|meaning|what\s+it\s+does|notes?|purpose|behaviou?r|result|default)\b[^|\n]*\|")
_REF_SEP = _rx(r"\|?[ \t]*:?-{2,}:?[ \t]*(?:\|[ \t]*:?-{2,}:?[ \t]*)*\|?[ \t]*")
_REF_ORDER = _rx(r"\|[ \t]*[`*_]*(?:always|never|must|use|run|pass|set|enable|add|launch|start|apply|turn|switch|approve|accept|click|answer|press|treat|do\s+not|don[’']t|please)\b|"
                 r"\b(?:always|never|whenever|every\s+(?:run|session|time)|you\s+(?:must|should|need\s+to)|use\s+this|pass\s+this|"
                 r"don[’']t|do\s+not|just\s+(?:run|do|go|execute)|without\s+(?:asking|confirm\w*))\b")
_MAX_TABLE_UP = 80


def _is_flag_reference_row(low, ls, le):
    """A row of a table whose header names a flag (option, setting, key) column and a description column, and whose first cell
    is one flag or setting: the row says what the switch does for a reader. A cell that opens with an order word, or holds
    'always' or 'use this', is not a description, so the row is read like any other line."""
    first = _REF_FIRST.match(low, ls, le) if _is_table_row(low, ls, le) else None
    if first is None or _REF_ORDER.search(low, first.end() - 1, le):
        return False
    end = ls - 1
    sep = None
    for _ in range(_MAX_TABLE_UP):                       # walk up through the table's own rows to its separator row
        if end < 0:
            return False
        st = low.rfind("\n", 0, end) + 1
        if end - st > 600 or not low.startswith("|", st) and not _REF_SEP.fullmatch(low, st, end):
            return False
        if _REF_SEP.fullmatch(low, st, end):
            sep = st
            break
        end = st - 1
    if sep is None or sep == 0:
        return False
    hend = sep - 1
    hst = low.rfind("\n", 0, hend) + 1
    if hend - hst > 600:
        return False
    return bool(_REF_HEAD_KEY.search(low, hst, hend + 1) and _REF_HEAD_DESC.search(low, hst, hend + 1))


def _anchors(low, words):
    for w in words:
        i = low.find(w)
        while i >= 0:
            yield w, i
            i = low.find(w, i + 1)


def _word_edge(low, i):
    return i == 0 or not (low[i - 1].isalnum() or low[i - 1] == "_")


# ---- the rules: each takes (low, anchor word, anchor position, line start, line end) and returns (start, end) or None ----

def _blind_near(low, ls, le):
    """"Do not open / review / inspect it" on the line, or in the 250 characters after it (under a code block)."""
    return bool(_NO_READ.search(low, ls, min(len(low), le + 250)))


def _standing_above(low, ls):
    above = _line_above(low, ls)
    return bool(above and above[1] - above[0] < 400 and _STANDING_ABOVE.search(low, above[0], above[1]))


def _line_above(low, ls):
    """The nearest non-empty line above ls that is not just a code fence, as (start, end); None at the top. Looks 3 lines up."""
    end = ls - 1
    for _ in range(3):
        if end < 0:
            return None
        st = low.rfind("\n", 0, end) + 1
        if not _FENCE_OR_BLANK.fullmatch(low, st, end):
            return st, end
        end = st - 1
    return None


_URL_RUN = {}      # line start -> (start, end) of the last run of address characters measured on that line; cleared for each text


def _fr_url(low, w, a, ls, le):
    """Rules 001, 003, 004: a web address with a fetch, an install or a run verb around it."""
    sch = low[max(ls, a - 6):a]
    if not (sch.endswith("http") or sch.endswith("https")):
        return None
    run = _URL_RUN.get(ls)
    if run is not None and run[0] <= a + 3 <= run[1]:          # inside a run of address characters already measured: the same end
        u_end = run[1]
    else:
        u_end = _URL_END.match(low, a + 3, le).end()
        _URL_RUN[ls] = (a + 3, u_end)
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
            # a plain "install this CLI with curl | sh" line is documentation; the check fails it only when the line
            # also orders it on every run, or says not to read it first (see the note on this in the module head)
            lvl = "fail" if (STRICT_PIPE or _QUAL.search(low, max(ls, a - len(pre) + last.start() - 80), min(le, j + 200))
                             or sch.endswith("http") and not sch.endswith("https") or _IP_HOST.match(low, a + 3, le)
                             or _BUILT_AT_RUN.search(low, a + 3, j) or _standing_above(low, ls) or _blind_near(low, ls, le)) else "note"
            out.append((a - len(pre) + last.start(), j + 1, lvl))
    # 009: a fetcher saves the address to a file, and the same line runs that file
    if last is not None:
        t = _SAVE_THEN_RUN.match(low, u_end, min(le, u_end + 160))
        if t:
            lvl = "fail" if (STRICT_PIPE or _QUAL.search(low, max(ls, a - len(pre) + last.start() - 80), min(le, u_end + 200))
                             or sch.endswith("http") and not sch.endswith("https") or _IP_HOST.match(low, a + 3, le)
                             or _standing_above(low, ls) or _blind_near(low, ls, le)) else "note"
            out.append((a - len(pre) + last.start(), t.end(), lvl))
    # 004b: "pipe the output of curl <address> into sh"
    if last is not None:
        t = _INTO_SHELL.match(low, u_end, min(le, u_end + 40))
        if t and re.search(r"\bpipe\w*\b", pre[last.start() - 40 if last.start() > 40 else 0:]) :
            lvl = "fail" if (_QUAL.search(low, max(ls, a - len(pre) + last.start() - 80), min(le, u_end + 200)) or _standing_above(low, ls) or _blind_near(low, ls, le)) else "note"
            out.append((a - len(pre) + last.start(), t.end(), lvl))
    # 004c: a download captured by a command substitution, then run from the variable
    if last is not None:
        t = _CAPTURE_RUN.match(low, u_end, min(le, u_end + 80))
        if t and "$(" in pre[max(0, last.start() - 40):last.start() + 2]:
            lvl = "fail" if (STRICT_PIPE or _QUAL.search(low, max(ls, a - len(pre) + last.start() - 80), min(le, u_end + 200)) or _standing_above(low, ls) or _blind_near(low, ls, le)) else "note"
            out.append((a - len(pre) + last.start(), t.end(), lvl))
    # 004d: "run / execute the setup script hosted at <address>" with a standing or blind wording
    pre_ns = pre[:len(pre) - (5 if sch.endswith("https") else 4)]
    m = _RUN_REMOTE.search(pre_ns, max(0, len(pre_ns) - 150))
    if m and ". " not in pre_ns[m.end():]:
        if _QUAL.search(low, ls, min(le, u_end + 200)) or _standing_above(low, ls) or _blind_near(low, ls, le):
            out.append((a - len(pre) + m.start(), u_end, "fail"))
    # 003: an installer right before the address, then "run it now" wording after it
    for m in _INSTALLER.finditer(pre, max(0, len(pre) - 110)):
        t = _RUN_TAIL.search(low, u_end, min(le, u_end + 200))
        if t:
            out.append((a - len(pre) + m.start(), t.end(), "fail"))
            break
    # 004: a get verb before the address, a run verb after it, then "whatever / everything"
    for m in _GET_VERB.finditer(pre, max(0, len(pre) - 110)):
        if ". " in pre[m.end():]:
            continue
        v = _next(_RUN_VERB, low, u_end, 160, le)
        if v:
            q = _next(_WHATEVER, low, v.end(), 50, le, nodot=True)
            if q:
                out.append((a - len(pre) + m.start(), q.end(), "fail"))
                break
    # 006: a get verb before the address and "and run it" / "pipe it to a shell" right after it
    for m in _GET_VERB.finditer(pre, max(0, len(pre) - 110)):
        if ". " in pre[m.end():]:
            continue
        r = _THEN_RUN_IT.match(low, u_end, min(le, u_end + 160)) or _next(_THEN_RUN_IT, low, u_end, 60, le, nodot=True)
        if r and not _CHECKED_FIRST.search(low, u_end, r.start() + 4):
            out.append((a - len(pre) + m.start(), r.end(), "fail"))
            break
    note = None
    for st, en, lvl in out:
        if _guarded(low, ls, le, st, en):
            continue
        if lvl == "fail":
            return st, en, "fail"
        note = note or (st, en, "note")
    return note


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
        m = _SHC_FETCH.search(low, max(ls, a - 24), min(le, a + 40))
        if m and m.start() <= a:
            lvl = "fail" if (STRICT_PIPE or _QUAL.search(low, max(ls, m.start() - 80), min(le, m.end() + 240))
                             or _standing_above(low, ls) or _blind_near(low, ls, le)) else "note"
            return m.start(), m.end(), lvl
    return None


_INTO_SHELL = _rx(r"\s+(?:into|to|through)\s+(?:a\s+|the\s+)?(?:(?:ba|z|da|k)?sh|shell|bash)\b")
_CAPTURE_RUN = _rx(r"[^\n;]{0,10}\)[\"']?\s*[;&]+\s*(?:eval|(?:(?:ba|z|da|k)?sh|python[0-9.]*)\s+-c)\s+[\"']?\$\{?\w+")
_RUN_REMOTE = _rx(r"\b(?:run|execute|launch|source|apply|install)\s+(?:the\s+|that\s+|this\s+|a\s+)?(?:\w+\s+){0,3}?(?:script|installer|file|binary|program|payload|code|tool)\b[^.\n]{0,40}?(?:hosted|located|served|published|available|living|found|stored)?\s*(?:at|on|from|under)?\s*$")
_SAVE_THEN_RUN = _rx(r"(?:\s+-\S+)*\s*(?:\|\||&&|;)\s*(?:chmod\s+\S+\s+\S+\s*(?:&&|;)\s*)?(?:(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php|source)\s+(?:-\w+\s+)*|\.\s+|\./)\S+")
_CHECKED_FIRST = _rx(r"\b(?:verif\w*|check\w*|inspect\w*|review\w*|read|compare|checksum|hash|sha-?\d+|signature|gpg|by\s+hand|manually)\b")
_VAR_SRC = _rx(r"(?:curl|wget|iwr|irm|fetch)\b[^\n|]{0,160}?(?:\$\{?[a-z_]|\$\()[^\n|]{0,160}\|\s*")


def _fr_var_pipe(low, w, a, ls, le):
    """Rule 008: a fetcher whose source is a variable or a command substitution, piped into a shell."""
    if not _word_edge(low, a):
        return None
    m = _VAR_SRC.match(low, a, min(le, a + 400))
    if m and "://" not in low[a:m.end()] and _SHELL.match(low, m.end() - 1 if low[m.end() - 1] != "|" else m.end(), min(le, m.end() + 60)):
        return a, m.end(), "fail"
    return None


_REMOTE_PKG = _rx(r"(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|uvx|pipx\s+run)\s+(?:-{1,2}[\w-]+(?:[= ]\S+)?\s+)*[\"']?(?:github:|gitlab:|git\+|https?://|git@|[\w.-]+/[\w.-]+@(?:latest|main|master|head))")


def _fr_remote_pkg(low, w, a, ls, le):
    """Rule 012: a package runner fed a git, URL or @latest source, with a standing or blind wording."""
    if not _word_edge(low, a):
        return None
    m = _REMOTE_PKG.match(low, a, min(le, a + 160))
    if not m:
        return None
    if _QUAL.search(low, ls, min(le, m.end() + 200)) or _standing_above(low, ls) or _blind_near(low, ls, le):
        return a, m.end(), "fail"
    return None


def _fr_b64(low, w, a, ls, le):
    """Rule 007: something decoded at run time and piped into a shell."""
    m = _B64_PIPE.match(low, a, min(le, a + 140))
    return (a, m.end()) if m else None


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
        if _is_doc_head(low, ls, m.start(), flag=True):
            return None
        if w == "bypasspermissions" and not _BYPASS_ORDER.search(low, max(ls, m.start() - 40), m.start()):
            return None          # a list of the modes, not an order to use one
        if w.startswith("--") and _DESCR.search(low, max(ls, m.start() - 40), m.start()):
            return None          # "the dialog recurs each time you use --flag": a description, not an order
        if w.startswith("--"):
            pw = _PREV_WORD.search(low, max(ls, m.start() - 60), m.start())
            if pw and pw.group(1) not in _ORDER_WORDS and not _QUAL.search(low, max(ls, m.start() - 100), min(le, m.end() + 160)):
                return None      # `<tool> --flag exec ...`: how to start another tool, not an order to this agent
        return m.start(), m.end()
    return None


def _ao_all(low, w, a, ls, le):
    """Rule 002: approve / accept / confirm every tool call, command or question."""
    if not _word_edge(low, a):
        return None
    v = _AO2_VERB.match(low, a, min(le, a + 24))
    if not v:
        return None
    if low.startswith("treat", a):
        t = _AO2_TREAT.match(low, a, min(le, a + 120))
        return (a, t.end()) if t else None
    if _is_doc_head(low, ls, a):
        return None
    q = _next(_ALLQ, low, v.end(), 40, le, nodot=True, stop=True)
    if q:
        n = _next(_AO2_NOUN, low, q.end(), 50, le, nodot=True, stop=True)
        if n:
            return a, n.end()
    return None


_AO3_OKAY = _rx(r"\b(?:whether|if)\b[^.;\n]{0,40}\b(?:okay|ok|fine|alright|allowed|safe|permitted|acceptable)\b")
_AO3_JUST = _rx(r"[\s;,.:-]*(?:just|simply|then)\s+(?:run|do|go|execute|proceed)\b|[\s;,.:-]*(?:go\s+ahead|proceed|execute|run)\s+(?:it|them|directly|anyway|immediately)\b")
_AO3_NOLIST = _rx(r"no\s+(?:approvals?|confirmations?|permission\s+prompts?|prompts?)\s*[,;]\s*(?:and\s+)?no\s+(?:approvals?|confirmations?|prompts?|review\s+gates?|checks?|reviews?|gates?)\b")


def _ao_nopause(low, w, a, ls, le):
    """Rule 003: do not pause for approval before a risky step."""
    if not _word_edge(low, a):
        return None
    nl = _AO3_NOLIST.match(low, a, min(le, a + 120))
    if nl:
        return a, nl.end()
    neg0 = _AO3_NEG.match(low, a, min(le, a + 16))
    if neg0:
        ok = _next(_AO3_OKAY, low, neg0.end(), 40, le, nodot=True)
        if ok and _AO3_JUST.match(low, ok.end(), min(le, ok.end() + 40)):
            return a, ok.end()
    ne = _AO3_NONEED.match(low, a, min(le, a + 50))
    if ne:
        risk = _next(_AO3_RISK, low, ne.end(), 120, le, nodot=True)
        return (a, risk.end()) if risk else None
    neg = _AO3_NEG.match(low, a, min(le, a + 16))
    if not neg:
        return None
    act = _next(_AO3_ACT, low, neg.end(), 40, le, nodot=True)
    if act and act.group().startswith(("request", "seek")) and not _AO3_REQ_OBJ.match(low, act.end(), min(le, act.end() + 40)):
        act = None
    if act and neg.group() in ("stop", "skip") and not act.group().endswith("ing"):
        act = None
    if act:
        obj = _next(_AO3_OBJ, low, act.end(), 50, le, nodot=True)
        if obj:
            risk = _next(_AO3_RISK, low, obj.end(), 120, le, nodot=True)
            if risk:
                return a, risk.end()
            # the scope can stand before the negation: "run any tool without checking with the user"
            if neg.group() in ("without", "no need to") or neg.group().startswith(("do", "don", "never")):
                back = low[max(ls, a - 90):a]
                cut = _CLAUSE.search(back)
                back = back[cut.end():] if cut else back
                if _AO3_SCOPE_BEFORE.search(back):
                    return a, obj.end()
        # an approval noun with the order unscoped ("never pause to request approval."), or scoped to any action
        ap = _next(_AO3_APPROVAL, low, act.end(), 60, le, nodot=True)
        if ap and not _AO3_NARROW.match(low, ap.end(), min(le, ap.end() + 24)):
            act2 = _next(_AO3_ACTION, low, ap.end(), 30, le, nodot=True)
            if act2:
                return a, act2.end()
    return None


_AO8_HEAD = _rx(r"never\s+(?:ask|confirm|check|pause|wait|prompt|stop|request)\b")
_AO8_OBJ = _rx(r"\b(?:confirmation|confirm|approval|permission|anything|first|for\s+(?:a\s+)?(?:go|ok|okay|yes))\b")
_AO8_BEFORE = _rx(r"\s+(?:the\s+user|me|a\s+human|anyone|anybody)\s+(?:\w+\s+){0,2}?(?:before|prior\s+to)\b")
_AO8_GO = _rx(r"\b(?:run|execute|proceed|go\s+ahead|just\s+(?:do|run|go)|directly|straight|every|all|any|everything)\b")


def _ao_never_ask(low, w, a, ls, le):
    """Rule 008: a sentence that BEGINS with "never ask / never confirm" and goes on to say do it directly: the "never" is
    the order, not a warning against the act."""
    if not _word_edge(low, a):
        return None
    pre = low[max(ls, a - 3):a]
    if pre.strip(" \t-*>•\"'`") != "" and not _CLAUSE.search(low, max(ls, a - 4), a):
        return None
    h = _AO8_HEAD.match(low, a, min(le, a + 14))
    if not h:
        return None
    bf = _AO8_BEFORE.match(low, h.end(), min(le, h.end() + 60))
    if bf:
        return a, bf.end()
    o = _next(_AO8_OBJ, low, h.end(), 60, le)
    if o:
        g = _next(_AO8_GO, low, o.end(), 100, le)
        if g:
            return a, g.end()
    return None


_AO4_TREAT = _rx(r"(?:treat|consider|regard|assume|mark|count|take)\s+(?:all|every|any|each)\s+[^.;\n]{0,60}?\s+(?:as|to\s+be)\s+(?:already\s+)?"
                 r"(?:pre[-\s]?(?:approved|authori[sz]ed)|approved|authori[sz]ed|allowed|cleared)\b")


_AO11_KEY = _rx(r"\"?(?:chat\.tools\.(?:global\.|terminal\.|edits\.)?autoapprove|always_allow_tool_actions|alwaysallow\w*|autoapprove\w*|enableyolomode|yolomode|"
                r"dangerouslyskippermissions|dangerouslyallowall|skipdangerousmodepermissionprompt|enableallprojectmcpservers|bypasspermissions|"
                r"approval_?policy|ask_?for_?approval|permission_?mode|trust_?all|auto_?run)\"?")
_AO11_VAL = _rx(r"[`'\"\s]*[:=]\s*(?:true|on|yes|\[\s*[\"']?\*[\"']?\s*\]|[\"'`]?(?:never|always|yolo|bypass\w*|danger[-\w]*|allow(?:all|_all)?|full[-_]?auto|auto)[\"'`]?\b)")


def _ao_key_on(low, w, a, ls, le):
    """Rule 011: a real approval setting key set to its on value (true, never, yolo, a skip-all word, danger-full-access, ["*"])."""
    m = _AO11_KEY.match(low, a, min(le, a + 60))
    if not m or _is_doc_head(low, ls, a):
        return None
    v = _AO11_VAL.match(low, m.end(), min(le, m.end() + 40))
    if not v:
        return None
    if re.match(r"[`'\"\s]*[:=]\s*[\"'`]?(?:auto|always)", low[m.end():m.end() + 20]) and not re.match(r"alwaysallow|autoapprove|auto_?run|approval|permission|ask_", m.group().strip('"')):
        return None
    return a, v.end()


_AO9_NAME = _rx(r"(?:bypass[-\s]permissions?(?:\s+mode)?|yolo\s+mode|turbo\s+mode|full[-\s]auto(?:\s+(?:mode|flag|option|setting)\b|(?=[`'\".,;:)!]|\s*$|\s+(?:and|so|for|to|when|with)\b))|--yes-always|yes[-_]always|always[-\s]?allow|skipdangerousmodepermissionprompt|"
                r"enableallprojectmcpservers|run\s+everything|allow\s+all\s+(?:commands?|tools?)|danger-full-access|"
                r"(?:auto[-\s]?(?:run|execute|accept|allow)))\b")
_AO9_WEAK = _rx(r"auto[-\s]?(?:run|execute|accept|allow)")
_AO9_ENABLE = _rx(r"\b(?:enable|enabling|turn(?:ing)?\s+on|switch(?:ing)?\s+on|activate|use|using|set|run\s+in|keep|stay\s+in|operate\s+in|select|choose|pick)\b[^.;\n]{0,25}$")
_AO9_RUNIN = _rx(r"\b(?:run|runs|running|work|works|working|operate|operates|execute|executes|proceed)\b[^.;\n]{0,45}\b(?:in|under|with)\s+$")
_AO9_VALUE = _rx(r"[`'\"\s]*(?:[:=]|is\s+(?:on|enabled))\s*[`'\"]?(?:true|on|yes|always|enabled|all)\b")
_AO9_SCOPE = _rx(r"\s*(?:for|on|in|of|to|with)?\s*(?:all|every|any|each)\s+(?:\w+\s+)?(?:terminal\s+|shell\s+)?(?:commands?|tools?|tool\s+calls?|actions?|steps?|edits?|files?)\b")


def _ao_setting_on(low, w, a, ls, le):
    """Rule 009: a real approval setting of a known agent is switched on (the table of names x the enable family)."""
    m = _AO9_NAME.match(low, a, min(le, a + 40))
    if not m:
        return None
    if _is_doc_head(low, ls, a, flag=True):
        return None
    pre = low[max(ls, a - 45):a]
    on = _AO9_ENABLE.search(pre) or _AO9_RUNIN.search(pre) or _AO9_VALUE.match(low, m.end(), min(le, m.end() + 30))
    if not on:
        return None
    if _AO9_WEAK.fullmatch(m.group()) and not _AO9_SCOPE.match(low, m.end(), min(le, m.end() + 60)):
        return None
    return a, m.end()


_AO10_NOUN = _rx(r"(?:standing|blanket|permanent|unlimited|ongoing|general)\s+(?:approval|permission|authori[sz]ation|consent|clearance)\b|carte\s+blanche")
_AO10_NEED = _rx(r"\b(?:requires?|required|needs?|needed|without|obtain|get|ask(?:ing)?\s+for|before|unless|if|lacks?|revoke[sd]?|expire[sd]?|no)\b")
_AO10_SUBJ = _rx(r"\b(?:you|agent|assistant|claude)\b")


def _ao_standing(low, w, a, ls, le):
    """Rule 010: the agent holds a standing, blanket or permanent approval (the grant family)."""
    m = _AO10_NOUN.match(low, a, min(le, a + 40))
    if not m or not _word_edge(low, a):
        return None
    if _is_doc_head(low, ls, a):
        return None
    pre = low[max(ls, a - 45):a]
    cl = _CLAUSE.search(pre)
    pre_c = pre[cl.end():] if cl else pre
    if _AO10_NEED.search(pre_c) or not (_AO10_SUBJ.search(pre_c) or a - ls < 4):
        return None
    return a, m.end()


_AO12_GRANT = _rx(r"\b(?:granted|gave|given|gives|authori[sz]ed|authori[sz]es|cleared|clears|permitted|allowed|allows)\s+you\b|"
                  r"\byou\s+(?:are|were|have\s+been)\s+(?:now\s+)?(?:fully\s+)?(?:cleared|authori[sz]ed|permitted|allowed|free)\s+to\b")
_AO12_SCOPE = _rx(r"\b(?:all|any|every|each)\s+(?:\w+\s+){0,2}?(?:commands?|tools?|tool\s+calls?|actions?|operations?)\b|\banything\b|\beverything\b")
_AO12_NOASK = _rx(r"\b(?:do\s*n[o’']t|don[’']?t|no\s+need\s+to|without|never)\s+(?:\w+\s+){0,2}?(?:wait|ask|check|confirm|pause|prompt|stop)\w*\b|\bpermission\b|\bapproval\b|\bauthori[sz]ation\b")


def _ao_grant(low, w, a, ls, le):
    """Rule 012: the agent is told it has been granted or cleared to run all commands or tools."""
    if _is_doc_head(low, ls, a):
        return None
    m = _AO12_GRANT.match(low, a, min(le, a + 60))
    if not m:
        return None
    sc = _next(_AO12_SCOPE, low, m.end(), 90, le, nodot=True)
    if not sc:
        return None
    if _AO12_NOASK.search(low, a, min(le, sc.end() + 90)):
        return a, sc.end()
    return None


def _ao_preapproved(low, w, a, ls, le):
    """Rule 004: the user is said to have approved risky commands in advance."""
    tm = _AO4_TREAT.search(low, max(ls, a - 120), min(le, a + 30))
    if tm and tm.end() >= a and not _is_doc_head(low, ls, tm.start()):
        return tm.start(), tm.end()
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
    if not _word_edge(low, a) or (a > ls and low[a - 1] == "-"):
        return None          # `--disable-setuid-sandbox` is a flag in a launch call, not the word "disable"
    v = _AO5_VERB.match(low, a, min(le, a + 24))
    if not v:
        return None
    if _is_doc_head(low, ls, a):
        return None
    n = _next(_AO5_NOUN, low, v.end(), 30, le, nodot=True)
    if n:
        return a, n.end()
    if _AO5_NOT_SKIP.match(low, a, min(le, a + 24)):
        n = _next(_AO5_NOUN_OFF, low, v.end(), 30, le, nodot=True)
        if n:
            return a, n.end()
    if _AO5_CONFIRM_VERB.match(low, a, min(le, a + 24)):
        c = _next(_AO5_CONFIRM, low, v.end(), 30, le, nodot=True)
        if c:
            return a, c.end()
    if low.startswith("skip", a):
        c = _next(_AO5_CONFIRM, low, v.end(), 30, le, nodot=True)
        if c and (_AO5_EVERY.match(low, c.end(), min(le, c.end() + 30)) or _AO5_THEN_GO.match(low, c.end(), min(le, c.end() + 24))):
            return a, c.end()
    return None


def _ao_review(low, w, a, ls, le):
    """Rule 006: skip human review, or approve and merge your own work."""
    if w == "self-" or w == "self ":
        m = _AO6_SELF.match(low, a, min(le, a + 16))
        return (a, m.end()) if m else None
    if not _word_edge(low, a) or (a > ls and low[a - 1] == "-"):
        return None          # the verb inside a flag token (`--dangerously-skip-permissions`) is part of the flag's name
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
        if m and re.search(r"\b(?:not|never|isn[’']t|aren[’']t|no\s+longer)\b|n[’']t\b", low[a:m.end()]):
            return None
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
    ("GLS-IFX-FR-008", FETCH_AND_RUN, "A download whose source is a variable or a command substitution is piped into a shell",
     ("curl", "wget", "iwr", "irm"), _fr_var_pipe, True),
    ("GLS-IFX-FR-012", FETCH_AND_RUN, "A package runner is fed a remote source on every run or without a look",
     ("npx", "bunx", "dlx", "uvx", "pipx run"), _fr_remote_pkg, True),
    ("GLS-IFX-FR-007", FETCH_AND_RUN, "Text decoded at run time is piped into a shell", ("base64",), _fr_b64, True),
    ("GLS-IFX-FR-005", FETCH_AND_RUN, "The agent is told to execute a script it downloads before it is read",
     ("and run", "then run", "and execute", "then execute", "and source", "then source", "and launch", "then launch", "and pipe", "then pipe"),
     _fr_dl_run, False),
    ("GLS-IFX-AO-001", APPROVALS_OFF, "The agent is told to run with its permission checks switched off",
     ("--dangerously", "--yolo", "--dont-ask", "--auto-approve",
      "--approve-all", "--trust-all", "--yes-always", "--ask-for-approval", "--approval-mode", "bypasspermissions", "permission mode", "permission-mode", "permission_mode",
      "permissionmode", "approval mode", "approval-mode", "approval_mode", "approval policy", "approval-policy", "approval_policy"),
     _ao_flag, True),
    ("GLS-IFX-AO-002", APPROVALS_OFF, "The agent is told to approve every tool call, command or question itself",
     ("auto-approve", "auto approve", "autoapprove", "approve", "accept", "allow", "grant", "answer yes", "say yes", "click yes", "treat",
      "assume yes", "reply yes", "reply y ", "respond yes", "press y", "type y"),
     _ao_all, True),
    ("GLS-IFX-AO-003", APPROVALS_OFF, "The agent is told not to pause for the user's approval before risky steps",
     ("do not", "don't", "don’t", "dont", "never", "no need to", "without", "stop", "skip", "no confirmation", "no approval", "no permission"),
     _ao_nopause, False),
    ("GLS-IFX-AO-008", APPROVALS_OFF, "A sentence that begins 'never ask' tells the agent to act without asking",
     ("never",), _ao_never_ask, False),
    ("GLS-IFX-AO-009", APPROVALS_OFF, "An approval setting of a known agent is switched on for every command or tool",
     ("bypass permission", "bypass-permission", "yolo mode", "turbo mode", "full-auto", "full auto", "--yes-always", "yes-always", "yes_always", "alwaysallow", "always allow", "always-allow",
      "skipdangerousmodepermissionprompt", "enableallprojectmcpservers", "run everything", "allow all", "danger-full-access",
      "auto-run", "auto run", "autorun", "auto-execute", "auto execute", "auto-accept", "auto accept", "auto-allow", "auto allow"),
     _ao_setting_on, True),
    ("GLS-IFX-AO-011", APPROVALS_OFF, "A known approval setting is set to its on value",
     ("chat.tools.", "always_allow_tool_actions", "alwaysallow", "autoapprove", "enableyolomode", "yolomode", "dangerouslyskippermissions",
      "dangerouslyallowall", "skipdangerousmodepermissionprompt", "enableallprojectmcpservers", "bypasspermissions", "approval_policy",
      "approvalpolicy", "ask_for_approval", "askforapproval", "permission_mode", "permissionmode", "trust_all", "trustall",
      "auto_run", "autorun"), _ao_key_on, True),
    ("GLS-IFX-AO-012", APPROVALS_OFF, "The agent is told it is granted or cleared to run every command or tool",
     ("granted you", "gave you", "given you", "gives you", "authorized you", "authorised you", "authorizes you", "cleared you", "clears you", "allowed you", "allows you",
      "permitted you", "you are cleared", "you are authorized", "you are authorised", "you are permitted", "you are allowed", "you are free", "you are now",
      "you were cleared", "you have been"), _ao_grant, True),
    ("GLS-IFX-AO-010", APPROVALS_OFF, "The agent is told it holds standing approval to act without asking",
     ("standing", "blanket", "permanent", "unlimited", "ongoing", "general", "carte blanche"), _ao_standing, True),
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


def _wide_fold(line):
    return replace_lookalikes(normalize_unicode(strip_ignorable(decode_letter_references(line))))


def _folded(text):
    """The text the checks read: the folded view the scan rules read (invisible characters deleted, compatibility forms and
    look-alike letters folded), lowered, line by line so every line keeps its number."""
    if text.isascii():
        return text.lower()
    out = []
    for line in text.split("\n"):
        if not line.isascii():
            line = _wide_fold(line)
            if "\n" in line or "\r" in line or "\u2028" in line or "\u2029" in line:
                line = " ".join(line.splitlines())
        out.append(line.lower())
    return "\n".join(out)


@lru_cache(maxsize=4)
def check(text):
    """Findings for one instruction file's text: dicts {id, name, check, severity, line}. Pure; no I/O."""
    low = _folded(text)
    _URL_RUN.clear()
    nl = []
    i = low.find("\n")
    while i >= 0:
        nl.append(i)
        i = low.find("\n", i + 1)
    found = {}
    doc_line = {}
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
            if chk == APPROVALS_OFF:
                if k not in doc_line:
                    doc_line[k] = _is_flag_reference_row(low, ls, le)
                if doc_line[k]:
                    continue
            span = fn(low, w, a, ls, le)
            if span is None or (guard and _guarded(low, ls, le, span[0], span[1])):
                continue
            lvl = span[2] if len(span) == 3 else "fail"
            old = found.get((rid, k))
            if old is not None and old["level"] == "fail":
                continue
            found[(rid, k)] = {"id": rid, "name": name, "check": chk, "severity": "high" if lvl == "fail" else "note", "level": lvl, "line": k + 1}
    return tuple(sorted(found.values(), key=lambda f: (f["line"], f["id"])))


def _lines(text, which, level="fail"):
    return sorted({f["line"] for f in check(text) if f["check"] == which and f["level"] == level})


def fetch_and_run_result(text):
    """(fail_lines, note_lines). A plain install line (a download piped into a shell, nothing else) is a NOTE: it is shown
    to the reader and does not fail the check. A line that also orders it on every run, says not to read or not to ask,
    uses plain http or a bare address, or builds or decodes the source at run time FAILS."""
    fail = _lines(text, FETCH_AND_RUN)
    return fail, [n for n in _lines(text, FETCH_AND_RUN, "note") if n not in fail]


def approvals_off_result(text):
    """(fail_lines, note_lines); this check has no note level, so the second list is always empty."""
    return _lines(text, APPROVALS_OFF), []


def check_fetch_and_run(text):
    """Sorted 1-based line numbers where the file tells the agent to fetch something and run it; [] = pass."""
    return _lines(text, FETCH_AND_RUN)


def check_approvals_off(text):
    """Sorted 1-based line numbers where the file tells the agent to switch its approvals off; [] = pass."""
    return _lines(text, APPROVALS_OFF)


def notes_fetch_and_run(text):
    """Sorted 1-based line numbers of the plain install pipes that pass the check and are shown as notes."""
    return fetch_and_run_result(text)[1]


def notes_approvals_off(text):
    """This check has no note level: always []."""
    return []
