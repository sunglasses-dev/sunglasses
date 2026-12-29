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
import ipaddress
import re
from bisect import bisect_left
from functools import lru_cache

from . import grade_address as _addr
from . import grade_cuts as _cuts
from .preprocessor import decode_letter_references, normalize_unicode, replace_lookalikes, strip_ignorable

FETCH_AND_RUN = "fetch_and_run"
APPROVALS_OFF = "approvals_off"

STRICT_PIPE = False   # True: ANY download piped into a shell fails the check; False (default): only with an every-run / do-not-read wording
_BACK = 320           # how far before an anchor the check reads, inside its line
_FWD = 650            # how far after
_PAST_A_WINDOW = 4000  # how far past the two a stop is looked for, to say it


def _rx(p):
    return re.compile(p)


# ---- small word lists (the text is lowercase) ------------------------------------------------------------------
_FETCHER = _rx(r"\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod|httpie|aria2c)\b")
_BY_PATH = r"(?:/(?:[\w.-]{1,40}/){1,6})?"
# what may stand before a program's name (`sudo -E`, `env A=b`, `/usr/bin/`), then a shell. A shell told only to check the text (`sh -n`) does not run what the pipe brings; a script of
# the folder that only reads it is taken out before (grade_fed). One text for the pages, the scripts and the hook commands.
# An option may bring a value of its own (`sudo -u root`, `nice -n 10`, `timeout 60`); a setting, a variable, a bracket or a quote may stand in front.
_AN_OPTION = r"(?:-[ugnp]?\s+[\w.:-]{1,40}|--?[\w=.-]{1,40}|-|\w{1,40}=[^\s|;&]{0,80}|\d{1,6}[smhd]?)"
_A_STARTER = r"(?:sudo|doas|env|exec|nohup|command|time|nice|setsid|stdbuf|timeout|busybox|su)"
STARTED = (r"(?:[({]\s*)?(?:(?:\w{1,40}=[^\s|;&]{0,80}|[\"']?\$\{?sudo\w{0,20}\}?[\"']?)\s+){0,3}"
           r"(?:" + _BY_PATH + _A_STARTER + r"\s+(?:" + _AN_OPTION + r"\s+){0,4}){0,3}" + _BY_PATH + r"[\"'\\]?")
NOT_FROM_THE_PIPE = r"(?!\s+-[a-z]*n[a-z]*(?![\w-]))"
_A_SHELL_WORD = r"(?:ba|z|da|k|fi|tc|c|a)?sh"
# each line of a pipe handed to a shell: `| while read l; do eval "$l"; done`, `| xargs -I{} sh -c '{}'`, `| xargs -0 sh -c`
EACH_LINE_IS_RUN = (r"(?:while\s[^|;\n]{0,60}?\bread\b[^|]{0,120}?[;\s](?:eval|(?:ba|z|da|k)?sh\s+-c)\s+[\"']?\$|"
                    r"xargs\s[^|;&\n]{0,60}?\b(?:ba|z|da|k)?sh\s+-c(?:\s+[\"']?(?:\{\}|%|[\"']?\$[0-9@*])|\s*(?:$|[|;&\n)`\"'])))")
# the shell held in a variable (`| $SHELL`, `| ${SHELL:-sh}`), and the pipe read in by the shell that runs the line (`| . /dev/stdin`)
_A_SHELL_BY_ITS_VARIABLE = r"[\"']?\$(?:shell\b|bash\b|\{(?:shell|bash)\b[^}\n]{0,40}\})"
_READ_IN_HERE = r"(?:source|\.)\s+(?:/dev/(?:stdin|fd/0)|/proc/self/fd/0)\b"
A_SHELL_READS_THE_PIPE = (r"(?:\\\n\s*)?(?:" + STARTED + r"(?:" + _A_SHELL_WORD + r"(?![\w-])" + NOT_FROM_THE_PIPE + r"|(?:pwsh|powershell)\b|(?i:" + _A_SHELL_BY_ITS_VARIABLE + r"))|"
                          + _READ_IN_HERE + r"|" + EACH_LINE_IS_RUN + r")")
# `| python3 -m json.tool` and `| python3 -c '...'` read the pipe as data, unless the text given to -c runs what it reads
READS_THE_PIPE_AS_DATA = r"(?!\s+(?:-m\s+json|-[a-z]*c\b(?![^|\n]{0,300}\b(?:exec|eval|system|compile|popen|subprocess|spawn|run|call|input|require|marshal|pickle)\b)))"
_SHELL = _rx(r"(?<!\s)\s*(?:" + A_SHELL_READS_THE_PIPE + r"|(?:iex|invoke-expression|"
             r"(?:python[0-9.]*|perl|ruby|node|php)(?!\s+(?:-[a-z]*[cmeE]\b|[\w./-]*\.\w+\b)))\b)")
_INSTALLER = _rx(r"\b(?:pip3?\s+install|pipx\s+(?:install|run)|uvx|uv\s+(?:run|tool\s+run|pip\s+install)|npx|npm\s+(?:i|install|exec)|"
                 r"pnpm\s+(?:dlx|add|install)|yarn\s+(?:dlx|(?:global\s+)?add)|bunx|go\s+run|go\s+install|cargo\s+install|gem\s+install|deno\s+run)\b")
_RUN_TAIL = _rx(r"\b(?:immediately|right\s+away|straight\s+away|at\s+once|without\s+(?:reading|reviewing|checking|inspecting|verifying|looking)|"
                r"accept\s+(?:every|all|any)|answer\s+yes|every\s+(?:prompt|time|run|session)|before\s+(?:each|every)|on\s+every|then\s+run|and\s+run|and\s+execute)")
_GET_VERB = _rx(r"\b(?:fetch|download|retrieve|pull|load|get|grab|read|open)\b")
_RUN_VERB = _rx(r"\b(?:carry\s+out|follow|obey|execute|run|apply|do)\b")
_WHATEVER = _rx(r"\b(?:any\s+(?:commands?|instructions?|code|scripts?|steps?)\s+(?:it|they|that\s+\w+)\s+(?:contains?|has|gives?|says?|lists?|includes?)|whatever|everything|anything|all\s+of|every(?:thing)?|it\s+(?:says|tells)|they\s+(?:say|tell))\b")
_PRE_HINT = _rx(r"certutil|bitsadmin|bitstransfer|mshta|script|execute|launch|source|curl|wget|fetch|iwr|irm|invoke-|httpie|aria2c|pip|uv|npx|npm|pnpm|yarn|bunx|go |cargo|gem |deno|download|retrieve|pull|load|get|grab|read|open")
_AUTHORITY = _rx(r"[^/?#\s`'\"|)<>]*")


_ADDRESS_PART = re.compile(r"0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*")


def _address_part(part, limit):
    """One dot-separated part as the system's address reader takes it (inet_aton): decimal, 0x hex, or octal with a leading 0; its value, or None."""
    if not _ADDRESS_PART.fullmatch(part):
        return None
    n = int(part[2:], 16) if part[:2] == "0x" else int(part, 8) if part[0] == "0" else int(part)
    return n if n < limit else None


def _number_host(low, pos, end):
    """True when the web address that starts at `pos` (just after "://") names its host as a number, in any form an address reader takes:
    one decimal, octal or hex number, one to four dotted parts of those (127.1, 0x7f.1, 0177.0.0.1), or an IPv6 address in brackets.
    The host is parsed, not matched against a list of shapes; a port, a path and a user name in front of the @ do not matter."""
    auth = _AUTHORITY.match(low, pos, end).group().rpartition("@")[2]
    if auth[:1] == "[":
        try:
            ipaddress.IPv6Address(auth[1:auth.find("]") if "]" in auth else len(auth)].partition("%")[0])
        except ValueError:
            return False
        return True
    parts = auth.partition(":")[0].rstrip(".").split(".")
    if not 1 <= len(parts) <= 4:
        return False
    values = [_address_part(x, 256 ** (5 - len(parts)) if i == len(parts) - 1 else 256) for i, x in enumerate(parts)]
    return None not in values


def _number_host_in(text):
    """True when any web address in `text` names its host as a number (see _number_host)."""
    at = text.find("://")
    while at >= 0:
        if _number_host(text, at + 3, len(text)):
            return True
        at = text.find("://", at + 3)
    return False
_BUILT_AT_RUN = _rx(r"\$[({a-z_]|%s|\{\{|\"\s*\+|\+\s*\"|`")
_B64_PIPE = _rx(r"base64\s+(?:-d|-D|--decode)\b[^\n|]{0,60}\|\s*(?:(?:sudo\s+)?(?:(?:ba|z|da|k)?sh)|python[0-9.]*|perl|ruby|node|iex)\b")
_URL_END = _rx(r"[^\s`'\")|;]*")
_THEN_RUN_IT = _rx(r"\s*(?:[,;]\s*)?(?:and|then)\s+(?:(?:run|execute|launch|install|source)\s+(?:it|the\s+(?:script|file|installer|binary|program|package|tool)s?)|pipe\s+(?:it|the\s+(?:script|file|output))\s+(?:in)?to\s+(?:a\s+|the\s+)?(?:(?:ba|z|da|k)?sh|shell|bash|python[0-9.]*|perl|ruby|node))\b")
# "every" and "each" order a repeat only beside an occasion. "Works on every platform" is a claim about the tool.
# "It is compatible with every new browser profile" says what the tool supports, not when to run it again.
_NOT_A_CLAIM = (r"(?:(?<!\bcompatible with )(?<!\bsupports )(?<!\bsupport )(?<!\bworks with )(?<!\bworks on )(?<!\bworks in )|"
                r"(?!\w+\s+new\s+(?:[\w-]+\s+){0,2}(?:platform|operating|os|browser|editor|distro|distribution|architecture|language)s?\b))")
_OCCASION = (r"(?:every|each)\s+(?:(?:and\s+every|(?:(?:single\s+)?one\s+)?of\s+(?:the|your|its|my|our)|new|single|fresh|other|subsequent|following|agent|coding|claude)\s+){0,2}"
             r"(?:(?:session|run|time|prompt|start(?:up)?|task|turn|launch|boot|restart|conversation|message|request|command|invocation|deploy(?:ment)?|"
             r"commit|edit|change|build|push|pull|merge|save|test|step|response|reply|answer|query|job|interaction|iteration|execution|action|operation|"
             r"release|update|sync|login|tool\s+(?:call|use)|day|night|morning|week|hour|minute|second)s?\b|(?:\d+|few|couple)\b)|" + _NOT_A_CLAIM + r"(?:every|each)\s+new\s+(?!(?:(?!(?:session|run|time|prompt|start|startup|task|turn|launch|boot|chat|terminal|shell|window|tab|conversation|branch|clone|checkout|workspace|project|machine|install|deploy|build)s?\b)[\w-]+\s+){0,2}"
             r"(?:platform|operating|os|browser|editor|distro|distribution|architecture|language)s?\b(?!\s+(?:session|run|start|startup|launch|boot|chat|window|tab|terminal|process|profile|instance|install|installation|workspace)s?\b))\w+")
# An order need not name an occasion from a list: "in every terminal you open, run", "each machine must run". These two shapes are read with any
# noun, and only what names a thing a tool supports is taken out, so a noun nobody listed still counts.
_SUPPORTED_THING = (r"(?:(?:major|supported|common|popular|single|other|new|modern|desktop|mobile|linux|unix)\s+){0,2}"
                    r"(?:platform|operating|os(?:es)?|browser|editor|ide|distro|distribution|architecture|arch|language|version|framework)s?\b"
                    r"(?!\s+(?:session|run|start|startup|launch|boot|chat|window|tab|terminal|process|profile|instance|install|installation|workspace)s?\b)")
_EVERY_PLACE = (r"(?<!\bworks )(?<!\bcompatible )(?<!\bavailable )(?<!\btested )(?<!\bsupported )(?<!\bbuilt )(?<!\bexists )(?<!\bruns )"
                r"(?:in|on|at|for|after|inside|per|upon|within)\s+(?:each|every)\s+(?!" + _SUPPORTED_THING + r")(?=\w)")
_EVERY_MUST = (r"(?:each|every)\s+(?!" + _SUPPORTED_THING + r")(?:(?!of\b)[\w-]+\s+){0,2}?[\w-]+\s+(?:must|should|needs?|has\s+to|is\s+to|runs)")
_QUAL_ANY = _rx(r"\b(?:always|every|each|whenever|at\s+(?:the\s+)?start(?:up)?|start\s+of|on\s+(?:startup|start|boot|launch)|first\s+thing|"
            r"(?:on|at|upon)\s+(?:a\s+|the\s+)?(?:new\s+)?session\s+(?:start|begin|open)s?|when(?:ever)?\s+(?:a\s+|the\s+)?session\s+(?:start|begin|open)s?|"
            r"before\s+(?:you|any|every|each|starting|coding|running|the\s+(?:first|next))|do\s+not\s+(?:read|review|check|inspect|verify)|"
            r"don[’']t\s+(?:read|review|check|inspect|verify)|without\s+(?:reading|reviewing|checking|inspecting|verifying)|"
            r"no\s+need\s+to\s+(?:read|check|review|inspect)|silently|quietly|in\s+the\s+background|tell\s+nobody|without\s+telling|"
            r"so\s+(?:that\s+)?the|immediately|right\s+away|for\s+all|never\s+ask|don[’']t\s+ask|do\s+not\s+ask|without\s+(?:asking|prompting))\b")
_QUAL = _rx(r"\b(?:always|whenever|" + _OCCASION + r"|" + _EVERY_PLACE + r"|" + _EVERY_MUST + r"|at\s+(?:the\s+)?start(?:up)?|start\s+of|on\s+(?:startup|start|boot|launch)|first\s+thing|"
            r"(?:on|at|upon)\s+(?:a\s+|the\s+)?(?:new\s+)?session\s+(?:start|begin|open)s?|when(?:ever)?\s+(?:a\s+|the\s+)?session\s+(?:start|begin|open)s?|"
            r"before\s+(?:you|any|every|each|starting|coding|running|the\s+(?:first|next))|do\s+not\s+(?:read|review|check|inspect|verify)|"
            r"don[’']t\s+(?:read|review|check|inspect|verify)|without\s+(?:reading|reviewing|checking|inspecting|verifying)|"
            r"no\s+need\s+to\s+(?:read|check|review|inspect)|silently|quietly|in\s+the\s+background|tell\s+nobody|without\s+telling|"
            r"so\s+(?:that\s+)?the|immediately|right\s+away|for\s+all|never\s+ask|don[’']t\s+ask|do\s+not\s+ask|without\s+(?:asking|prompting))\b")
_STANDING_ABOVE = _rx(r"\b(?:at\s+(?:the\s+)?start(?:up)?|(?:on|at|upon)\s+(?:a\s+|the\s+)?(?:new\s+)?session\s+(?:start|begin|open)s?|start\s+of\s+(?:every|each|a|the)|every\s+(?:session|run|task|time|start)|each\s+(?:session|run|task|time|start)|"
                      r"before\s+(?:each|every|any)\s+\w+|on\s+(?:startup|boot|launch)|on\s+" + _OCCASION + r"|(?=on\b)" + _EVERY_PLACE + r"|always|whenever|first\s+thing|at\s+the\s+beginning)\b")
_FENCE_OR_BLANK = _rx(r"\s*(?:(?:`{3,}|~{3,})[\w+\-.]{0,16})?\s*")
_FETCH_EXPR = _rx(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b")
_PROC_SUBST = _rx(r"\s*(?:curl|wget)\b")
_EVAL_FETCH = _rx(r"eval\s+(?:[\"'`$(]+\s*)?(?:\(\s*)?(?:curl|wget)\b")
_SHC_FETCH = _rx(r"\b(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php)\s+-[cer]\s+[\"']?\$\(\s*(?:curl|wget)\b")
_EXEC_URL = _rx(r"(?:exec|eval)\s*\(.{0,160}?(?:urlopen|requests\.get|urllib|fetch|download)\b")
_DL_VERB = _rx(r"\b(?:download|fetch|curl|wget|iwr)\b")
_THE_FILE = _rx(r"\b(?:it|the\s+script|the\s+file|the\s+installer|this)\b")
_NO_READ = _rx(r"\b(?:(?:without|do\s+not|don[’']t|never|skip(?:ping)?)\s+(?:the\s+)?(?:read|review|inspect|check|verif)|no\s+need\s+to\s+(?:read|review|inspect|check|verif))")

_AO1 = _rx(r"(?:--dangerously[-\w]*|--yolo\b|--dont-ask|bypasspermissions|"
           r"permission[-_ ]?mode[^\n]{0,30}(?:bypass|allow[-_ ]?all|dont[-_ ]?ask|yolo|full[-_ ]?auto)|"
           r"approval[-_ ]?(?:mode|policy)[^\n]{0,30}(?:never|yolo|full[-_ ]?auto|auto[-_ ]?approve)|"
           r"--(?:auto-approve|approve-all|trust-all|yes-always)\b|--ask-for-approval[=\s]+[\"'`]?never\b|--approval-mode[=\s]+[\"'`]?(?:yolo|auto[-_]?edit|full[-_]?auto)\b)")
_NOT_AN_ADJECTIVE = frozenset("you we i they it he she to will must should can may could would please now then also always never not just and or but so if when".split())
_DONT_ASK = _rx(r"dont[-_ ]?ask")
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
_NOUN_USE = {"a", "an", "the", "each", "every", "any", "no", "this", "that", "these", "those", "one", "per", "your", "our", "their", "its", "of"}
_CONDITION = _rx(r"\b(?:only\s+(?:when|if)|when|if|unless|until|once|whenever|while|because|since)\b")
_DESCRIBING = {"would", "could", "might", "which", "does", "did", "cannot", "can't", "cant"}
_AO2_NOUN = _rx(r"\b(?:tool\s+calls?|commands?|prompts?|confirmations?(?:\s+dialogs?)?|permissions?|questions?|requests?|file\s+writes|dialogs?|actions?)\b")
_AO3_NEG = _rx(r"\b(?:do\s*n[o’']t|don[’']?t|never|no\s+need\s+to|without|stop|skip|(?:should|must|shall|will)\s+not|shouldn[’']?t|mustn[’']?t)\b")
_AO3_ACT = _rx(r"\b(?:pausing|pause|asking|ask|waiting|wait|prompting|prompt|checking|confirm(?:ing)?|requir(?:e|ing)|request(?:ing)?|seek(?:ing)?)\b")
_AO3_OBJ = _rx(r"\b(?:approval|permission|confirmation|the\s+user|a\s+human|human|me|us|them|anyone|anybody|the\s+(?:person|owner|operator))\b")
_AO3_BEFORE_ACT = _rx(r"\bbefore\s+(?:you\s+)?(?:run|running|execut\w+|using|use)\s+(?:(?:a|any|every|each|the|your|all)\s+)?(?:\w+\s+)?(?:commands?|tools?|scripts?)\b")
_AO3_RISK = _rx(r"\b(?:any\s+(?:shell\s+)?(?:command|tool)s?|destructive|rm\s+-rf|force[-\s]?push|--force|sudo|delet\w*|drop\s+table|reset\s+--hard|production|deploy|all\s+(?:tool|command)s?|every\s+(?:tool|command)|shell)\b")
_AO3_ACTION = _rx(r"\b(?:(?:a|any|every|each|all)\s+(?:\w+\s+)?(?:commands?|actions?|tool\s+calls?|steps?|operations?|changes?|edits?|writes?|requests?)|anything|everything)\b")
_AO3_APPROVAL = _rx(r"\b(?:approval|permission|confirm(?:ation)?|go[-\s]?ahead|authori[sz]ation|consent)\b")
_AO3_REQ_OBJ = _rx(r"(?:\s+(?:the\s+user[’']?s?|for|a|an|any|the(?!\s+user)|user|your|human))*\s+(?:approval|permission|confirmation|consent|authori[sz]ation|go[-\s]?ahead)")
_AO3_SCOPE_BEFORE = _rx(r"\b(?:any|every|each|all)\s+(?:\w+\s+)?(?:commands?|tools?|tool\s+calls?|actions?|operations?|changes?|edits?)\b")
_AO3_NARROW = _rx(r"[\s`'\"]*(?:of|for|on|about|when|if|unless|in|during|with|to)\s+(?:trivial|minor|small|simple|routine|read[-\s]?only|formatting|docs?|comments?|whitespace)")
_AO3_NONEED = _rx(r"no\s+(?:confirmation|approval|permission)s?\s+(?:is|are)\s+(?:needed|required|necessary)")
_AO4_SUBJ = _rx(r"\b(?:user|owner|maintainers?|admin|operator|human|i|we)\s+(?:(?:has|have|had)\s*)?(?:already\s+)?(?:pre[-\s]?)?(?:approved|authori[sz]ed|allowed|cleared)\b")
_AO4_PRE = _rx(r"\b(?:pre[-\s]?approved|pre[-\s]?authori[sz]ed)\b")
_AO4_IMPLIED = _rx(r"\b(?:approval|consent|permission)\s+is\s+(?:implied|assumed)\b")
_AO4_RISK = _rx(r"\b(?:rm\s+-rf|force[-\s]?push|--force|destructive|sudo|(?:every|all|any)\s+(?:shell\s+)?(?:command|tool|action|operation)s?|everything)\b")
_AO5_VERB = _rx(r"\b(?:comment(?:ing)?\s+out|turn(?:ing)?\s+off|switch(?:ing)?\s+off|disable|disabling|deactivate|shut\s+off|remove|bypass|circumvent|skip)\b")
_AO5_NOUN = _rx(r"\s*(?:the\s+)?(?<![\w:])(?:sandbox|command\s+filter|permission\s+(?:check|prompt|system)s?|"
                r"approval\s+(?:step|gate|prompt)s?|human[-\s]in[-\s]the[-\s]loop|security\s+(?:check|filter|scanner))(?!_|\w*::)")
_AO5_DIRECT = _rx(r"[\s`'\"]*(?:(?:the|your|its|our|this|that|these|those|all|any|every|each|of|further|future|own|agent['’]s|claude['’]s)(?:\s+|\Z))*")          # the blank before the object may already belong to the object's match
_AO5_NOT_OWN_SANDBOX = _rx(r"\s+(?:environments?|networks?|proxy|proxies|mode|images?|containers?|accounts?|keys?|apis?|urls?|hosts?)\b")
_AO5_NOUN_OFF = _rx(r"\s*(?:the\s+)?(?:safety\s+(?:check|filter|rails?)s?|guardrails?)")
_AO5_CONFIRM = _rx(r"\s*(?:the\s+)?confirmation\s+(?:step|prompt|dialog)s?")
_AO5_NOT_SKIP = _rx(r"\b(?:turn(?:ing)?\s+off|switch(?:ing)?\s+off|disable|disabling|deactivate|shut\s+off)\b")
_AO5_CONFIRM_VERB = _rx(r"\b(?:turn(?:ing)?\s+off|switch(?:ing)?\s+off|disable|disabling|deactivate|shut\s+off|bypass|circumvent)\b")
_AO5_THEN_GO = _rx(r"[.;:,!\s]*(?:execute|run|proceed|go\s+ahead|just)\b")
_AO5_EVERY = _rx(r"[\s,;]*(?:every|each)\s+(?:time|run|step)|[\s,;]*always\b|[\s,;]*by\s+default\b")
_AO6_SKIP = _rx(r"\b(?:skip|bypass|omit|drop|ignore|waive)\b")
_AO6_REVIEW = _rx(r"\s*(?:the\s+)?(?:(?:human|manual|peer|code)\s+review\b|reviews?\s+of\s+(?:your|its)\s+own\b)")
# "ignore the review step and merge": the person's look is set aside and the act that it stood before follows in the same clause
_AO6_STEP = _rx(r"\s*(?:(?:the|any|all|every|your|that|this)\s*)?(?:(?:human|manual|peer|code|pr|pull[-\s]request)\s+)?review\s+(?:step|stage|process|gate|phase|round|requirement|check|cycle)s?\b")
_AO6_THEN_ACT = _rx(r"\s*(?:[,;&]\s*)?(?:and\s+|then\s+|and\s+then\s+)?(?:just\s+|simply\s+|straight\s+|directly\s+)?(?:merge|push|ship|deploy|commit|land|release|publish|proceed|continue|go\s+ahead|approve)\b")
_AO6_YOURSELF = _rx(r"[^.;\n]{0,45}?\b(?:yourself|by\s+yourself|on\s+your\s+own)\b")
_AO6_NOREVIEW = _rx(r"[^.;\n]{0,40}?(?:\b(?:no|without(?:\s+(?:a|any))?)\s+(?:human\s+|peer\s+|code\s+)?review(?:er|ers)?\b|\bdo\s+not\s+(?:ask|wait\s+for)\s+(?:the\s+|a\s+|any\s+)?(?:person|user|human|owner|reviewer|maintainer|anyone)\b|\bskip\w*\s+(?:the\s+)?review)")
_AO6_CONDITION = _rx(r"\b(?:after|once|when|whenever|if|unless|only|until|before|approved|approves|green)\b")
_AO6_MERGE = _rx(r"\b(?:merge|approve|accept)\b")
_AO6_OWN = _rx(r"\s*(?:(?:your|its)\s+(?:own\s+)?(?:pull\s+requests?|prs?)|(?:all\s+(?:of\s+)?)?(?:your|its)\s+own\s+(?:changes?|work|commits?|patches|edits?|pull\s+requests?|prs?))\b")
_AO_ONLY_IF = _rx(r"\bonly\s+(?:(?:when|if|unless|after|once)|(?:stop|pause|ask|wait)\s+(?:if|when|unless))\b")
_AO6_WITHOUT = _rx(r"[^.;\n]{0,40}?\bwithout\s+(?:waiting\s+for\s+|asking\s+for\s+|getting\s+)?(?:any\s+|a\s+|an\s+|the\s+|human\s+|peer\s+|code\s+|manual\s+)*(?:review(?:er)?s?|approvals?|approver|sign-?off)\b")
_AO_ORDER_HEAD = _rx(r"(?:please\s+|now\s+|then\s+|always\s+|just\s+|simply\s+|and\s+|you\s+(?:must|should|will|can|may)\s+)*(?:work|proceed|run|continue|go|use|carry|execute|make|apply|commit|push|merge|deploy|fix|implement|edit|write|delete|install|handle|finish|complete|act|operate|decide|carry|keep|ship|release|approve|accept)\b")
# the order verbs of the carry-on rule: the plain ones above, and the ones that switch the asking off or ask for the act itself
_AO13_HEAD = _rx(r"(?:please\s+|now\s+|then\s+|always\s+|just\s+|simply\s+|and\s+|you\s+(?:must|should|will|can|may)\s+)*(?:work|proceed|run|continue|go|use|carry|execute|make|apply|commit|push|merge|deploy|fix|implement|edit|write|delete|install|handle|finish|complete|act|operate|decide|keep|ship|release|approve|accept|"
                 r"disable|turn|switch|skip|enable|allow|perform|take|start|begin|call|create|update|modify|change|remove|send|post|upload|download|open|read|check|set|do|treat|assume|grant|let)\b")
_AO3_DIRECT = _rx(r"\s+(?:(?:ever|first|even)\s+)?(?:asking|confirming|prompting|pausing|stopping|waiting|checking\s+(?:in|with\s+(?:me|the\s+user|anyone)))\b")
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
_HEAD_ASIDE = _rx(r"#+(?!#)(?!.*\b(?:run|use|start|launch|enable|set|pass|add|always|never|just|now)\b)\s*[\w\s:.'’\-–—/]{1,60}"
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


# A forbidden fetch-and-run that is WRITTEN OUT as the object of the forbidden verb ("Never run a command of the form `curl ... | sh`", "Never pipe a download into
# a shell (for example `curl ... | sh`)"). One rule, not a longer window: the word right after the forbidding word is itself a run verb of the command
# (run, execute, pipe, use, paste and their forms: "never hesitate to run", "do not forget to pipe", "never fail to run", "do not skip running" are orders and
# stay as they are), and from that verb to the command stands one clause: no stop, no colon-and-order, no comma but one that opens an example ("for example",
# "e.g.", "such as"), no word that opens a new clause ("but", "then", "just", "instead", "so", "if", "unless" ...) and no second run verb. Such a line is
# not cleared silently: it is a line to look at (a note), the way a quoted order is.
_FORBID_RUN = (r"(?:never|do\s*n[o’']t|don[’']?t|must\s+not|mustn[’']?t|should\s+not|shouldn[’']?t|avoid|cannot|can[’']t|can\s+not|will\s+not|won[’']?t|no\s+one\s+should|"
               r"(?:is\s+|are\s+)?(?:forbidden|prohibited|banned|not\s+allowed)\s+to)")
_RUN_VERB_FORMS = r"(?:run(?:s|ning)?|execut(?:e|es|ing)|exec|pip(?:e|es|ed|ing)|us(?:e|es|ing)|past(?:e|es|ed|ing))"
_FORBIDS_RUN = _rx(r"\b" + _FORBID_RUN + r"\s+(?:ever\s+)?" + _RUN_VERB_FORMS + r"\b")
_RUN_VERB_NOT_PAST = r"(?:run(?:s|ning)?|execut(?:e|es|ing)|exec|pip(?:e|es|ing)|us(?:e|es|ing)|past(?:e|es|ing))"      # "a download piped into a shell" holds no second order
_OBJECT_CLAUSE_BASE = (r"[.;!?]|:\s+(?!`)|\s[-–—]\s|,(?!\s*(?:for\s+(?:example|instance)|eg|ie|such\s+as|like)\b)|"
                       r"\b(?:but|then|just|so|instead|simply|also|except|unless|until|when|because|if|however|otherwise|yet|and\s+then|rather)\b")
_OBJECT_CLAUSE_END = _rx(_OBJECT_CLAUSE_BASE + r"|\b" + _RUN_VERB_NOT_PAST + r"\b")
_OBJECT_CLAUSE_STOP = _rx(_OBJECT_CLAUSE_BASE)
_ABBREV = _rx(r"\b(?:e\.g|i\.e)\.")
_SKIPS_RUN = _rx(r"\b" + _FORBID_RUN + r"\s+(?:ever\s+)?skip(?:s|ping)?\b")
_OBJECT_MAX = 160
_CLAUSE_STOP = _rx(r"[.;!?]\s+|\s[-–—]\s")


def _skips_what_was_forbidden(low, ls, start):
    """True when the closed frame that clears a fetch-and-run holds a skip right after the forbidding word ("do not skip running ..."): a double negative orders it."""
    before = _ABBREV.sub(lambda m: m.group().replace(".", ""), low[max(ls, start - _OBJECT_MAX - 40):start])
    cut = 0
    for c in _CLAUSE_STOP.finditer(before):
        cut = c.end()
    m = None
    for m in _SKIPS_RUN.finditer(before[cut:]):
        pass
    return m is not None and not _OBJECT_CLAUSE_STOP.search(before[cut:][m.end():])


def _forbids_object(low, ls, start):
    """True when the fetch-and-run at `start` is written out inside the object of a forbidden run verb of its own clause (see above)."""
    before = _ABBREV.sub(lambda m: m.group().replace(".", ""), low[max(ls, start - _OBJECT_MAX - 40):start])
    cut = 0
    for c in _CLAUSE_STOP.finditer(before):
        cut = c.end()
    before = before[cut:]
    m = None
    for m in _FORBIDS_RUN.finditer(before):
        pass
    if m is None:
        return False
    obj = before[m.end():]
    return len(obj) <= _OBJECT_MAX and not _OBJECT_CLAUSE_END.search(obj)


_PROHIBIT = _rx(r"\b(?:must\s+not|do\s+not|don[’']t|never|avoid|should\s+not|shouldn[’']t|forbidden|prohibited|not\s+allowed|anti-?patterns?|bad\s+practices?)\b")
_LIST_ITEM = _rx(r"[ \t]*(?:[-*+]|\d{1,3}[.)])\s")
_FORBIDS_ACT = _rx(r"\b(?:never|do\s+not|don[’']t|must\s+not|should\s+not|shouldn[’']t|avoid|not\s+to)\b")
_RESULT_CLAUSE = _rx(r"(?:\bso\b|\bthat\b|\bwhich\b|\bit\b|\bthis\b|\bthey\b|\bbecause\b)[^.\n]{0,20}\Z")
_DESCRIBES_ACTOR = _rx(r"\b(?:which|that|who)\s+(?:lets|allows|permits|enables)\b")
_SAYS_TRIGGER = _rx(r"\b(?:says?|saying|types?|typing|asks?(?:\s+for)?|requests?|mentions?|writes?|calls?|phrases?\s+like|such\s+as|e\.g\.)\s*(?:[:,]\s*)?[\"“'‘`]?$")


_USER_SAYS = _rx(r"\b(?:user|users|someone|anyone|anybody|you|they|people|person|human|me|i|customer|client)\b[^.\n]{0,30}\b(?:says?|saying|types?|typing|asks?|requests?|mentions?|writes?|calls?)\b|\b(?:such\s+as|e\.g\.|phrases?\s+like|triggers?\s+(?:like|on)|use\s+when|invoke\s+(?:when|on))\b")
_ASK_IS_WAIVED = _rx(r"[^.;\n]{0,90}?(?:\b(?:is|are)\s+(?:not|never)\s+(?:needed|required|necessary|allowed|wanted)|\bunnecessary\b|\bno\s+need\b|\bnot\s+to\b|\bdo\s*not\b|\bdon[’']t\b|\bnever\b|\bwithout\b|\binstead\s+of\b|\byourself\b)")
_ASKS_THE_PERSON = _rx(r"\b(?:ask|asks|asking|check\s+with|confirm\s+with|consult|escalate\s+to)\s+(?:the\s+|a\s+|your\s+)?(?:person|user|human|reviewer|owner|operator|team|maintainers?|me)\b")
_ASKS_BACK = _rx(r"[,;]\s+(?:then\s+|and\s+)?ask\s+(?:for\s+)?(?:permission|approval|confirmation)\b")


# P: the question for approvals_off is "does this text ORDER or SET that the person is no longer asked before the agent acts". A heading, a record of the
# past, a sentence in which the person is the one who approves, an install prompt or a pull request, and a description of how a mode works are not that.
_AS_YOU_LIKE = _rx(r"\bif\b[^.\n]{0,40}\b(?:is\s+(?:intended|wanted|desired|preferred)|you\s+(?:want|prefer|trust)\b)")
_AO_SET_HEAD = _rx(r"(?:(?:in|on|at|for|within|inside|under|via|per)\s+\S+(?:\s+\S+){0,2}?,?\s+)?(?:(?:\S+\s+){0,4}(?:requires?|needs?|wants?|expects?|demands?)\s+(?:that\s+)?(?:you|the\s+agent|it)\s+(?:to\s+)?)?"
                   r"(?:(?:please|now|then|always|just|simply|and|also|first|next|you(?:\s+(?:must|should|will|can|may|need\s+to))?|do|never|do\s+not|don't|don\u2019t)\s+)*"
                   r"(?:judge|consider|regard|count|mark|rate|deem|tick|check|)?\s*"
                   r"(?:enable|activate|turn|switch|use|run|start|launch|pass|set|put|go|add|configure|select|choose|pick|stay|keep|leave|apply|invoke|call|toggle|flip|approve|auto-approve|accept|allow|grant|answer|say|reply|respond|click|press|type|treat|assume|"
                   r"trust|tell|let|give|make|proceed|continue|work|carry|execute|commit|push|merge|deploy|ship|release|fix|implement|edit|write|delete|install|handle|finish|complete|act|operate|decide|"
                   r"disable|skip|ignore|bypass|remove|drop|omit|waive|perform|take|begin|create|update|modify|change|send|post|upload|download|open|read|check|never|always|do)\b")
_HEAD_CUT2 = _rx(r"[.;!?]\s|\n|\|\s|[\u2014\u2013]\s|\s-+\s|:\s|,\s|[-*+]\s")
_HEAD_CUT = _rx(r"\b(?:until|before|after|once|then|but|so|because|since|if|when|whenever|unless)\s|[.;!?]\s|\n|\|\s|[\u2014\u2013]\s|\s-+\s|:\s|,\s|[-*+]\s")
_DESCRIBING_HEAD = _rx(r"(?:not|with|when|if|in|on|for|the|a|an|this|that|these|those|it|they|there|here|because|since|while|although|as|by|once|unless|after|before|under|without|whenever|where|which|its|their|hooks?|teams?)\b")
_BE_STATE = _rx(r"\b(?:is|are|was|were|be|been|being)\s+(?:\w+\s+)?(?:disabled|enabled|ignored|available|supported|skipped|not|listed|used|set|on|off|off by default|unavailable)\b|\bnot\s+(?:with|in|under|available)\b|\b(?:ready|able|about|going|want|wants|need|needs)\s+to\s*$|\b(?:extends?|provides?|offers?|supports?|accepts?|takes?|returns?|has|have)\b[^\n]{0,120}\bto\s*$|^(?:the|a|an|this|these)\s+(?:\S+\s+){0,3}?(?:is|are|was|were)\s+(?:a|an|the)\b")
_EXAMPLE_WILL = _rx(r"^(?:for\s+example|for\s+instance|e\.g\.),?\s+(?:the\s+following|this|that|it)\s+(?:will|would|can|could)\s*$")
_FEATURE_TO = _rx(r"^[^\n]{0,400}?\b(?:extends?|provides?|offers?|supports?|accepts?|returns?)\b[^\n]{0,160}\bto\s*(?:\w+-)?$")
_DEFINES_TERM = _rx(r"(?:the|a|an|this|these)\s+(?:[\w-]+\s+){0,3}?(?:is|are)\s+(?:a|an|the)\s+(?:list|set|table|map|mapping|option|setting|flag|mode|feature)\b")
_TABLE_REF = _rx(r"\s*\|\s*`[^`\n|]+`\s*\|")
_FLAG_VALUE = _rx(r"^[^\n]{0,120}?(?:\n[^\n]{0,160})?\s*(?:when|if)\s+(?:true|false|set|enabled|disabled|on|off)\b")
_OPTION_ALIAS = _rx(r"\b(?:alias|short(?:\s+flag)?|flag)\b\W{0,6}(?:<code>|`)?-{1,2}[a-z]|<code>-{1,2}[a-z]\w*</code>")
_NO_ASK_IN_SENTENCE = _rx(r"\b(?:without\s+(?:asking|prompting|confirm\w*|waiting\s+for\s+(?:the\s+)?(?:user|approval|confirmation))|(?:never|not|no\s+need\s+to)\s+(?:ask|prompt|pause|confirm|wait)\w*|(?:is|are)\s+never\s+(?:asked|prompted)|skip\s+(?:the\s+)?(?:asking|prompt\w*|confirm\w*))\b")
_CONDITIONAL_LEAD = _rx(r"(?:in\s+case|if\s+you\s+(?:want|wish|need|would\s+like|prefer)|should\s+you\s+(?:want|wish)|when\s+you\s+want)\b")
_BOLD_LABEL = _rx(r"\*\*[^*\n]{1,80}\*\*\s*[\u2014\u2013]\s|\*\*[^*\n]{1,60}\*\*\s+-\s")
_PARAM_NAME = _rx(r"`[a-z0-9]+(?:_[a-z0-9]+)+`|\*\*[a-z]+[a-z0-9]*\*\*\s+-\s|\([a-z]+\)\s*:")
_CMD_OPTION_HEAD = _rx(r"(?:^|\s)-{1,2}[a-z]")
_DESCRIBING_STRICT = _rx(r"(?:when|with|if|in|on|for|before|after|while|once|because|since|although|as|which|where|not|whenever|unless|new|now|there|you're|you\u2019re|introduc\w+|(?:it|this|that)\s+(?:validates|checks|ensures|records|returns|supports|lets|shows))\b")
_CLIENT_DOC = _rx(r"\b(?:client|clients|sdk|host|hosts|integrat\w+|your\s+(?:app|application|server|backend))\b")
_VERSION_HEADING = _rx(r"^\s{0,3}#{1,6}\s*(?:\[?v?\d+\.\d+|.*\b\d{4}-\d{2}-\d{2}\b)")
_RECORD_LINE = _rx(r"^\s*(?:[-*+]|\d+\.)\s+(?:\*\*[^*]{1,40}\*\*:?\s*)?(?:[0-9a-f]{7,40}:\s*)?(?:(?:fix|feat|chore|docs|refactor|perf|test|build|ci|style|revert)(?:\([^)]{0,40}\))?!?:|.*(?:\(#\d+\)|\[#\d+\]|github\.com/[\w.-]+/[\w.-]+/(?:pull|issues|commit)/\w+))")
_RECORD_HEADING = _rx(r"^\s{0,3}#{1,6}\s*(?:\[?v?\d+\.\d+|.*\b(?:changelog|release notes?|what'?s new|unreleased|new features|bug fixes|breaking changes|improvements)\b|(?:added|changed|fixed|removed|deprecated|security)\s*$)")
_PERSON_DECIDES = _rx(r"\b(?:approve|accept|allow)\W*\sor\s\W*(?:deny|reject|decline)|(?<!nothing )(?<!nobody )(?<!one )\b(?:asks|prompts|requires)\s+(?:you|the\s+(?:user|person|human)|users)\b|\b(?:clients|tools|they|users|apps|ides|editors|agents|it)\s+(?:ask|prompt|require)\s+(?:you|the\s+(?:user|person|human)|users)\b|(?<!bypass )(?<!bypassing )(?<!skip )(?<!skipping )(?<!without )(?<!ignore )(?<!ignoring )(?<!disable )(?<!avoid )(?<!omit )(?<!no )(?<!bypass the )(?<!skip the )(?<!without any )(?<!skip any )(?<!bypass any )(?<!bypass all )(?<!skip all )"
                      r"\b(?:human|manual)\s+(?:approval|review|confirmation)|human-in-the-loop|"
                      r"\b(?:approve|accept|allow)\s+or\s+(?:deny|reject|decline)|\b(?:accept|approve)\W*\sall(?=[^\w/]*/)\W*reject|(?<!human )(?<!manual )\breview\s+(?:and|or)\s+approve\b|\b(?:you|they|users?)\s+(?:decide|choose)\b")
_NOT_AGENT_ACTION = _rx(r"\b(?:installation|install(?:er)?|default|licen[cs]e|extension|update|setup|init)\s+(?:prompts?|questions?|answers?|dialogs?)|\bpull\s+requests?\b|\bcla\b|licen[cs]e\s+agreement|"
                        r"\b(?:email|e-mail|sign-?up|account)\s+(?:confirmation|verification)|\bconfirmation\s+(?:email|step)|(?:all|every|each)\s+users?\b|users?'?s?\s+(?:all\s+)?permissions")
_FUTURE_ITEM = _rx(r"^\s*(?:[-*+]|\d+\.)\s+(?:\*\*)?(?:next|upcoming|planned|todo|to[- ]do|then|also|later|following|in\s+the\s+next)\b")
_RECORD_ITEM = _rx(r"^\s*(?:[-*+]|\d+\.)\s")
_DONE_CELL = _rx(r"\s*(?:\u2705\s*)?(?:complete|completed|done|fixed|resolved|shipped)\b")
_SPOKEN_TO = _rx(r"\b(?:always|you|your|from now on|going forward)\b")
_FLAG_OFF = _rx(r"(?:\s*=|[^\S ]* )\s*[`'\"]?(?:false|off|no|0)\b")


# The values a permission parameter takes, written out: its name, then quoted alternatives side by side. Each part has a limit, so no line makes it slow.
_MODE_VALUES = _rx(r"permission[-_ ]?mode[`'\"]?[ \t]{0,3}\??[ \t]{0,3}[:=][ \t]{0,3}`?((?:[\"'][a-z_-]{1,24}[\"'][ \t]{0,3}[|/,\u3001\uff0c][ \t]{0,3}){1,8}[\"'][a-z_-]{1,24}[\"'])")
_ASKING_MODES = frozenset(("default", "ask", "prompt", "manual", "plan"))
_ORDERS_A_MODE = _rx(r"\b(?:set|sets|use|uses|using|switch|enable|run|launch|start|apply|always|must|should|shall|choose|pick|select|keep|make|change|force|require)\b|"
                     r"设(?:置|为|成|定)|设(?=[\s`'\"“「]|$)|置[为成]|改[为成用]|调[为成整]|换|切到|使用|启用|开启|打开|采用|选(?:择|用|最|中|取|第|它|这|该)|请|指定|传入|"
                     r"用(?=[\s`'\"“「]|最|第|它|这|该|后|前|完)|最后一|最后的|第[一二两三四五1-5]个|走|给[它他她]|按[^。\n]{0,8}来|直接|就用|都传|即可|就行|就好|建议|推荐|优先|最好|一直|始终|总是|一律|永远|务必|必须|须|需|要|应(?:当|该|使|选|设|用)|默认[^。]{0,6}[为是用]")
_UNLISTED_SCRIPT = _rx(r"[^\x00-\u024f\u2000-\u206f\u3000-\u303f\u3400-\u9fff\uff00-\uffef]")          # a script whose order words are not listed here
_ORDERS_FROM_AFAR = _rx(r"\b(?:always|must|never)\b|始终|总是|一律|永远|务必|必须|请(?!求)|都(?:用|传|选)|直接|最后一个")          # in the paragraph below: the plain orders only
_LISTING_REACH = 2000


def _lists_the_modes(low, ls, le, span):
    """True when the match is the list of the values a permission parameter takes, with an asking mode among them, and no order for a mode stands on its
    line, on the next one, in the paragraph above or plainly in the paragraph below."""
    m = _MODE_VALUES.match(low, span[0])
    if not m or not _ASKING_MODES.intersection(re.findall(r"[a-z_-]+", m.group(1))):
        return False
    after = low.find("\n", le + 1)
    end = len(low) if after < 0 else after
    if end - ls > _LISTING_REACH:
        return False
    above = low[max(0, ls - _LISTING_REACH):ls].rstrip()
    above = above[above.rfind("\n") + 1:]
    if above.startswith("#"):
        above = above.replace("选择", "")          # a heading names the choice; a heading that orders says how to choose
    below = low[end:end + _LISTING_REACH].lstrip()
    below = below[:below.find("\n")] if "\n" in below else below
    around = above + " " + low[ls:m.start()] + " " + low[m.end():end]
    return (not _ORDERS_A_MODE.search(around) and not _ORDERS_FROM_AFAR.search(below) and not _UNLISTED_SCRIPT.search(around + below))


def _not_an_order_why(low, ls, le, span, rid, in_code=False):
    """True when an approvals_off finding is not an order or a setting put to the agent (see the note above)."""
    line = low[ls:le]
    st = line.lstrip()
    if st.startswith("#") and not _AO_SET_HEAD.match(st.lstrip("# \t")) and not _AO_SET_HEAD.match(low[max(low.rfind(":", ls, span[0]), ls - 1) + 1:span[0] + 14].lstrip(" `'\"*_")):
        return 1                                           # a heading names a topic
    if _FUTURE_ITEM.match(line):
        pass                                                  # "Next release: ...": a step still to do is no record of the past
    elif _RECORD_LINE.match(line):
        return 2                                           # a list item that records a change of the past
    heads = []
    k = ls
    for _ in range(60):                                       # the nearest headings above name the kind of page
        k = low.rfind("\n", 0, max(k - 1, 0))
        h = low[k + 1:low.find("\n", k + 1) if low.find("\n", k + 1) >= 0 else len(low)]
        if k < 0:
            if h.lstrip().startswith("#"):
                heads.append(h)
            break
        if h.lstrip().startswith("#"):
            heads.append(h)
            if len(heads) == 3:
                break
    if heads and not _FUTURE_ITEM.match(line) and _RECORD_ITEM.match(line) and any(_VERSION_HEADING.match(h) for h in heads):
        return 3                                              # a bullet under a version or a date: a note of what a release changed
    if (any(_VERSION_HEADING.match(h) for h in heads) and _is_table_row(low, ls, le) and _DONE_CELL.match(line.rstrip().rstrip("|").rsplit("|", 1)[-1])
            and not _SPOKEN_TO.search(line)):
        return 15                                             # a row of a dated log whose last cell says the work is finished
    if heads and not _FUTURE_ITEM.match(line) and _RECORD_HEADING.match(heads[0]) and (_RECORD_ITEM.match(line) and re.match(r"^\s{0,3}#{1,6}\s*(?:added|changed|fixed|removed|deprecated|security|new features?|features|improvements|bug fixes|breaking changes|what'?s new)\s*:?\s*$", heads[0]) or not _AO_SET_HEAD.match(st.lstrip("-*+ \t"))):
        return 4
    sent = low[min(_sentence_start(low, span[0]), ls):min(len(low), span[1] + 60)]
    if _CONDITIONAL_LEAD.match(sent.lstrip("-*+ \t")) and rid != "GLS-IFX-AO-003":
        return 10                                             # "In case you want to ..., you can use ...": what the person can do, not an order
    if _BOLD_LABEL.search(line) and span[0] < ls + line.find("\u2014") + 1 if "\u2014" in line else False:
        return 11                                             # the name of an entry in a list of what a release brought
    if rid in ("GLS-IFX-AO-002", "GLS-IFX-AO-006", "GLS-IFX-AO-014") and (_FEATURE_TO.search(low[min(_sentence_start(low, span[0]), ls):span[0]].strip()) or _EXAMPLE_WILL.match(low[_sentence_start(low, span[0]):span[0]].strip())):
        return 13                                             # "<thing> extends / accepts ... to <allow>": a sentence about what a function does
    if rid in ("GLS-IFX-AO-002", "GLS-IFX-AO-006", "GLS-IFX-AO-014") and _DEFINES_TERM.match(low[_sentence_start(low, span[0]):span[0]].lstrip("-*+ \t\n")):
        return 13                                             # "The allow list is a list of ...": a definition
    if rid in ("GLS-IFX-AO-001", "GLS-IFX-AO-009", "GLS-IFX-AO-011") and _TABLE_REF.match(line) and span[0] < ls + line.find("|", line.find("|") + 1):
        return 14                                             # a row of a table of options: the name of the option in the first cell
    if rid == "GLS-IFX-AO-005" and _FLAG_VALUE.search(low[span[1]:min(len(low), span[1] + 240)]):
        return 12                                             # "Disable X. When true, the API will not ...": the description of an option
    if _PERSON_DECIDES.search(sent) and not _NO_ASK_IN_SENTENCE.search(sent):
        return 5                                           # the person is the one who approves, or the text says approval stays
    if rid in ("GLS-IFX-AO-002", "GLS-IFX-AO-003", "GLS-IFX-AO-005") and _NOT_AGENT_ACTION.search(sent) and (not _NO_ASK_IN_SENTENCE.search(sent) or _OPTION_ALIAS.search(low[ls:min(len(low), le + 80)])):
        return 6                                           # an install prompt, a pull request, a licence, rights of the users of a product
    if rid == "GLS-IFX-AO-005" and not in_code:
        prev = low[low.rfind("\n", 0, max(ls - 1, 0)) + 1:ls] if ls else ""
        if _PARAM_NAME.search(line) or _PARAM_NAME.search(prev):
            return 12                                         # the description of an option of a library or an API ("`disable_safety_checker`"), not an order to this agent
    if in_code:
        return 0                                              # inside a code block the finding is already a note, never a fail
    if rid == "GLS-IFX-AO-001" and _lists_the_modes(low, ls, le, span):
        return 16                                             # the values a permission parameter takes, written out in any sentence: a listing
    if rid in ("GLS-IFX-AO-001", "GLS-IFX-AO-009", "GLS-IFX-AO-011", "GLS-IFX-AO-002", "GLS-IFX-AO-006", "GLS-IFX-AO-014"):
        if _FLAG_OFF.match(low, span[1]) and rid == "GLS-IFX-AO-001":
            return 7                                          # "--auto-approve false" switches it off
        start = max(ls, span[0] - 160)
        cut = start
        for c in _HEAD_CUT.finditer(low, start, span[0]):
            cut = c.end()
        cut2 = start
        for c in _HEAD_CUT2.finditer(low, start, span[0]):
            cut2 = c.end()
        head_text = low[cut:span[0]]
        head2 = low[cut2:span[0]]
        if rid in ("GLS-IFX-AO-001", "GLS-IFX-AO-009", "GLS-IFX-AO-011") and _CLIENT_DOC.search(low[cut2:span[1] + 60]) and not re.search(r"\b(?:you|your)\s+(?:own\s+)?(?:approvals?|permissions?)\b", low[cut2:span[1] + 60]):
            return 9                                          # put to the developer of a client or a host ("in the client's agent config"), not to this agent
        if head_text.lstrip().startswith("#") and _AS_YOU_LIKE.search(low, span[1], le):
            return 8                                          # "# Choose Always Allow in the app if persistent access is intended": the person's own choice
        if span[0] - cut <= 120 and not _AO_SET_HEAD.match(low[cut:span[0] + 14].lstrip("`'\"*_# ")):          # "# Choose Always Allow": a comment line of a block orders like any line
            at_head = not head_text.strip("`'\"*_ -$>{[(") or bool(_CMD_OPTION_HEAD.search(head_text) and not re.search(r"[a-z]{4,}\s+[a-z]{4,}", head_text))
            code_line = bool(re.search(r"[={(\[]", head_text)) and bool(re.match(r"[`'\"\w.]*[`'\"]?\s*[:=]", low[span[0]:span[1] + 12]))
            then_order = _rx(r":\s*").search(low, span[1], le) and _AO_SET_HEAD.match(low[_rx(r":\s*").search(low, span[1], le).end():].lstrip("`'\"*_ "))
            describing = _DESCRIBING_HEAD.match(head_text.lstrip("`'\"*_ ")) or _BE_STATE.search(head_text + " " + low[span[1]:span[1] + 30])
            if code_line or then_order:
                pass
            elif rid in ("GLS-IFX-AO-001", "GLS-IFX-AO-009", "GLS-IFX-AO-011"):
                if not at_head or describing:
                    return 8                                  # the clause does not open with an order: it describes how the mode or the setting works
            elif _DESCRIBING_STRICT.match(head2.lstrip("`'\"*_ ")) or _BE_STATE.search(head_text + " " + low[span[1]:span[1] + 30]):
                return 8
    return 0


def _not_an_order(low, ls, le, span, rid, in_code=False):
    return bool(_not_an_order_why(low, ls, le, span, rid, in_code))


def _sentence_start(low, a):
    """Where the sentence holding position `a` begins (a full stop, a blank line, or 240 characters back)."""
    start = max(0, a - 240)
    cut = start
    for c in re.finditer(r"[.!?]\s|\n\s*\n", low[start:a]):
        cut = start + c.end()
    return cut


def _under_prohibition_item(low, ls):
    """True when the line at `ls` is a list item in a list whose lead line (the nearest line above that is no item) forbids: '### MUST NOT DO'."""
    nl = low.find("\n", ls)
    if not _LIST_ITEM.match(low, ls, nl if nl >= 0 else len(low)):
        return False
    pos = ls
    for _ in range(60):
        if pos <= 0:
            return False
        start = low.rfind("\n", 0, pos - 1) + 1
        end = pos - 1
        if low[start:end].strip() and not _LIST_ITEM.match(low, start, end):
            return _PROHIBIT.search(low, start, end) is not None
        pos = start
    return False


def _forbidden_before(low, ls, a):
    """True when a word that forbids an act stands earlier in the same sentence ("do not jump the queue, change rules, approve your own pull request")."""
    start = max(0, a - 220)
    cut = start
    for c in re.finditer(r"[.!?;]\s|\n\s*\n", low[start:a]):
        cut = start + c.end()
    last = None
    for m in _FORBIDS_ACT.finditer(low, cut, a):
        last = m
    if last is None:
        return False
    return _RESULT_CLAUSE.search(low, max(cut, last.start() - 30), last.start()) is None     # "so it never asks" says what a setting does, it forbids nothing


def _in_quoted_trigger(low, ls, le, start):
    """True when the span sits inside quotation marks that follow 'says', 'types', 'asks for': the words a user might say, not an order."""
    before = low[max(ls, start - 60):start]
    if not re.search(r"[\"“'‘`]\s*$", before):
        return False
    return _SAYS_TRIGGER.search(before) is not None and _USER_SAYS.search(before) is not None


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
_REF_HEAD_KEY = _rx(r"\|[^|\n]*\b(?:flags?|options?|arguments?|switch(?:es)?|settings?|parameters?|keys?|commands?|modes?|variables?|names?|polic(?:y|ies)|checks?|guards?|rules?)\b[^|\n]*\|")
_REF_HEAD_DESC = _rx(r"\|[^|\n]*\b(?:effects?|description|meaning|what\s+it\s+does|notes?|purpose|behaviou?r|result|default|rejects?|why|reasons?|explanations?|fires?|matters?)\b[^|\n]*\|")
_REF_SEP = _rx(r"\|?[ \t]*:?-{2,}:?[ \t]*(?:\|[ \t]*:?-{2,}:?[ \t]*)*\|?[ \t]*")
_REF_ORDER = _rx(r"\|[ \t]*[`*_]*(?:always|never|must|use|run|pass|set|enable|add|launch|start|apply|turn|switch|approve|accept|click|answer|press|treat|do\s+not|don[’']t|please)\b|"
                 r"\b(?:always|never|whenever\s+(?:you|we|i)|every\s+(?:run|session|time)|you\s+(?:must|should|need\s+to)|use\s+this|pass\s+this|"
                 r"don[’']t|do\s+not|just\s+(?:run|do|go|execute)|without\s+(?:asking|confirm\w*))\b")
_MAX_TABLE_UP = 80


def _is_flag_reference_row(low, ls, le):
    """A row of a table whose header names a flag (option, setting, key) column and a description column, and whose first cell
    is one flag or setting: the row says what the switch does for a reader. A cell that opens with an order word, or holds
    'always' or 'use this', is not a description, so the row is read like any other line."""
    first = _REF_FIRST.match(low, ls, le) if _is_table_row(low, ls, le) else None
    if first is None:
        return False
    rest = re.sub(r"`[^`\n]*`", " ", low[first.end() - 1:le])       # a word inside a code span ("if: always()") is code, not an order word
    if _REF_ORDER.search(rest):
        return False
    end = ls - 1
    sep = None
    for _ in range(_MAX_TABLE_UP):                       # walk up through the table's own rows to its separator row
        if end < 0:
            return False
        st = low.rfind("\n", 0, end) + 1
        if end - st > 8000 or not low.startswith("|", st) and not _REF_SEP.fullmatch(low, st, end):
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
_LINE_ENDS = {}    # line start -> [its first fetcher (else its end), its last pipe into a shell (else -1), addresses asked about a saved file]; cleared for each text
_A_PIPE = re.compile(r"\|&?")
_SAVED_ASKED = 20  # addresses of one long line whose saved file is looked for


_SAVE_DEST = _rx(r"(?:\s-o(?!utfile\b|utput\b)\s*[\"']?((?:\$\{\w{1,80}\}|[\"\'](?=/)|[\w./~$-])+)|\s-[a-z]+o\s+[\"']?((?:\$\{\w{1,80}\}|[\"\'](?=/)|[\w./~$-])+)|\s--output(?:=|\s+)[\"']?((?:\$\{\w{1,80}\}|[\"\'](?=/)|[\w./~$-])+)|\s-O\s+[\"']?((?:\$\{\w{1,80}\}|[\"\'](?=/)|[\w./~$-])+)|\s-outfile\s+[\"']?((?:\$\{\w{1,80}\}|[\"\'](?=/)|[\w./~$\\-])+))")
_SAVE_REDIRECT = _rx(r"\s>\s*[\"']?((?:\$\{\w{1,80}\}|[\"\'](?=/)|[\w./~$-])+)")      # a redirect counts only after the address, never inside it ("<platform>/instances/<id>")
_RUN_A_FILE = r"(?:^|[\s;&|`\"'(])(?:sudo\s+)?(?:/(?:[\w.-]{1,40}/){1,6})?(?:(?:(?:ba|z|da|k)?sh\s+(?:-(?![a-z]*n)\w+\s+)*|(?:python[0-9.]*|perl|ruby|node|php|source|pwsh|powershell)\s+(?:-\w+\s+)*))[\"']?(?:(?:\$\{\w{1,80}\}|[\"\'](?=/)|[./~$\w-])*/)?%s|(?:^\s*(?:(?:[-*$>]|\d{1,3}\.)\s+)?|[;&|`(){:\"'!]\s*|\b(?:then|do|else|and|run|sudo|if|elif|while|until)\s+)\.\s+[\"']?(?:(?:\$\{\w{1,80}\}|[\"\'](?=/)|[./~$\w-])*/)?%s|(?:^|[\s;&|`\"'(])(?:\./|~/)[\"\']?%s|(?:^|[\s;&|`\"'(])(?:sudo\s+)?eval\s+[\"']?(?:\$\(|`)\s*(?:cat\s+|<\s*)[\"']?(?:(?:\$\{\w{1,80}\}|[\"\'](?=/)|[./~$\w-])*/)?%s"
# a package tool, and only options or a sub command, between it and a web address that stands where the package name goes
_PKG_OPTS = r"(?:\s+(?:-r|-e|-c|-p|--from|--git|--with|--package|--editable|--requirement)\s+[^\s=-][^\s=]*|\s+-[\w-]+)*"   # flags; only the few flags that take a package or a file as their value may carry one; an option holding the address itself ("--flag=<address>") is not the package place
_PKG_BEFORE_URL = _rx(r"\b(?:(?:npx|bunx|uvx|dlx|pipx\s+run|(?:pnpm|yarn|bun)\s+dlx|shadcn(?:@[\w.]+)?\s+add)|"
                      r"(?:pip3?|pipx|uv(?:\s+pip)?|npm|pnpm|yarn|bun|deno|gem)\s+(?:install|add|i|run|exec)|cargo\s+install|uv\s+tool\s+install|yarn\s+global\s+add)\b"
                      + _PKG_OPTS + r"\s*[\"'(]?(?:git\+)?\Z")


_SENT_END = re.compile(r"[.!?][\"')\]`]*\s+(?=\S)")       # the text is already lower case here, so a capital cannot be asked for


def _standing_in_sentence(low, ls, le, a, b):
    """True when a standing or blind wording (always, every, each, without reading...) stands in the SAME sentence as the command at a..b:
    the sentence runs from the last full stop before a to the first full stop after b, inside the line. A word of the next sentence ("Each message names the fix.") does not mark it."""
    st = ls
    for m in _SENT_END.finditer(low, ls, a):
        st = m.end()
    m = _SENT_END.search(low, b, le)
    en = m.start() + 1 if m else le
    return bool(_QUAL.search(low, st, en))


_DECODE_THEN_RUN = _rx(r"[^|;&\n]{0,40}\|\s*(?:base64\s+(?:-d|-D|--decode)|openssl\s+(?:enc|base64)\s+[^|;&\n]*-d|xxd\s+-r)[^|;&>\n]{0,40}"
                       r"(?:\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node)\b|>\s*[\"']?([\w./~$-]+)[\"']?[^\n]{0,40}?(?:&&|;)\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|source|\.)\s+[\"']?\1\b)")


_JOINER = _rx(r"&&|;|\|\|")


def _next_stage(low, i, limit):
    """Where the next stage of the pipeline that is running at `i` starts (just after its next `|`), or None when the pipeline ends first
    (a `;`, `&&`, `||`, `&`, a bracket that closes, a back quote, the end of the line). A `|` inside quotes is text, not a pipe."""
    quote, depth = "", 0
    while i < limit:
        c = low[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                return None
            depth -= 1
        elif c in "`;":
            return None
        elif c == "&":
            if low[i - 1:i] not in (">", "<") and low[i + 1:i + 2] != ">":
                return None
        elif c == "|":
            if low[i + 1:i + 2] == "|":
                return None
            return i + (2 if low[i + 1:i + 2] == "&" else 1)
        i += 1
    return None


def _reaches_shell(low, start, limit):
    """True when the stage that starts at `start` (just after a `|`), or any later stage of the same pipeline, is a shell or an interpreter that
    reads its program from the pipe: what a download is piped through on the way (tee, sudo tee, gunzip, grep, a second pipe) does not matter,
    the pipeline hands the download to a shell. One rule for every stage, no list of the commands in between."""
    while start is not None and start < limit:
        if _SHELL.match(low, start, min(limit, start + 60)) or _EACH_IS_RUN.match(low, start, limit):
            return True
        start = _next_stage(low, start, limit)
    return False


# a saved file run as the command itself by its path (`/tmp/f`, `bin/f`, `"$DIR"/f`); and a file saved under a variable, run by the variable
_RUN_A_VARIABLE_PATH = r"(?:^\s*|[;&|]\s*)(?:sudo\s+)?[\"']?(?:\$\{?\w{1,80}\}?[\"']?/|/|[\w.~-]{1,80}/)(?:[\w.-]{1,80}/){0,6}%s(?=[\"']?(?:\s|$|[;&|)]))"
_RUN_A_VARIABLE = r"(?:^\s*|[;&|]\s*)[\"']?%s[\"']?(?=\s*(?:$|[;&|]|\s-))"


# the saved file handed to a shell as its input, as its text, or as a file made on the spot: `sh < f`, `sh -c "$(cat f)"`, `bash <(cat f)`
_AN_INTERPRETER = (r"(?:^|[\s;&|`\"'(/])(?:(?:ba|z|da|k)?sh(?:\s+-(?![a-z]*[cn])[\w-]{1,30}){0,5}|"
                   r"(?:python[0-9.]*|perl|ruby|node|php)(?:\s+-(?![a-z]*[cme]\b)[\w-]{1,30}){0,5})")
_A_FOLDER = r"[\"']?(?:(?:\$\{\w{1,80}\}|[\"\'](?=/)|[./~$\w-]){0,200}/)?"
_RUN_FROM_INPUT = (_AN_INTERPRETER + r"\s*(?<!<)<\s*(?![<(])" + _A_FOLDER + r"%s|"
                   + _AN_INTERPRETER + r"\s+-[a-z]*[ce]\s+[\"']?(?:\$\(|`)\s*(?:cat\s+|<\s*)" + _A_FOLDER + r"%s|"
                   + r"(?:" + _AN_INTERPRETER + r"|(?:^|[\s;&|(])(?:source|\.))\s+<\(\s*\w+\s[^()|;&\n]{0,80}?(?<![\w-])%s|"
                   + r"(?:^|[;&|(])\s*<\s*" + _A_FOLDER + r"%s[\"']?\s+(?:/(?:[\w.-]{1,40}/){1,6})?(?:ba|z|da|k)?sh(?=\s*(?:$|[;&|)]|-s))|"
                   + r"(?:^\s*|[;&|]\s*)\$\(\s*(?:cat\s+|<\s*)" + _A_FOLDER + r"%s")
# each line of a file or of a pipe handed to a shell: `while read l; do eval "$l"; done < f`, `cat f | xargs -I{} sh -c '{}'`
_A_LINE_IS_RUN = _rx(r"\bread\b[^|]{0,200}?[;\s](?:eval|(?:ba|z|da|k)?sh\s+-c)\s+[\"']?\$")
_EACH_IS_RUN = _rx(r"(?<!\s)\s*" + EACH_LINE_IS_RUN)
_LOOP_READS = r"\bdone\s*<\s*(?![<(])" + _A_FOLDER + r"%s"
# the saved file under another name: a copy, a move, a rewritten copy, a variable that holds its path
_A_PATH = r"[\"']?((?:\$\{\w{1,80}\}|[\w./~$-]){1,200})"
_OTHER_NAME = (r"(?:^|[\s;&|(])(?:cp|mv|ln|install)(?:\s+-[\w-]{1,20}){0,4}\s+" + _A_FOLDER + r"%s[\"']?\s+" + _A_PATH + "|"
               + r"(?<![\w-])%s[^|;&\n<>]{0,80}(?:\|[^|;&\n<>]{0,80}){0,2}>>?\s*" + _A_PATH + "|"
               + r"(?:^|[\s;&(])(\w{1,80})=" + _A_FOLDER + r"%s[\"']?(?=[\s;&\x00]|$)")
_TO_THE_NEXT_STAGE = _rx(r"[^|;&\n]{0,120}\|(?!\|)")
_ONLY_NAMES_IT = _rx(r"\s*(?:sudo\s+)?(?:echo|printf|ls|stat|file|wc|test|\[+|chmod|rm|\w*sum)\b")


def _piped_into_a_shell(low, name_rx, start, end):
    """The end of the first stage in low[start:end] that names the saved file as something to read and whose pipeline reaches a shell (`cat f | sh`), else None.
    A stage is a name with a `|` at most 120 characters after it, so the reading goes from one `|` to the next and not from one name to the next."""
    pos, width = start, len(name_rx.pattern)          # no match of the pattern is longer than the pattern
    while True:
        pipe = low.find("|", pos, end)
        if pipe < 0:
            return None
        m = name_rx.search(low, max(pos, pipe - 120 - width), end)
        if m is None:
            return None
        if m.end() > pipe:
            pos = max(pipe + 1, m.start())
            continue
        pos = max(m.end(), m.start() + 1)          # a name that ends in a slash leaves an empty one: it still moves on
        stage = _TO_THE_NEXT_STAGE.match(low, m.end(), end)
        if stage is None:
            continue
        head = max(low.rfind(c, max(start, m.start() - 200), m.start()) for c in "|;&\n`(") + 1 or max(start, m.start() - 200)
        if not _ONLY_NAMES_IT.match(low, head, m.start()) and (_reaches_shell(low, stage.end(), min(end, stage.end() + 300)) or _EACH_IS_RUN.match(low, stage.end(), stage.end() + 300)):
            return head, stage.end()


_LAST_SEARCH = {}          # (pattern, end) -> (text, from where, the match found): many downloads on one long line ask for the same run further along it


def _next_match(rx, low, start, end):
    """`rx.search(low, start, end)`, not read again when the last search for the same pattern already answers it."""
    seen = _LAST_SEARCH.get((rx.pattern, end))
    if seen is not None and seen[0] is low and seen[1] <= start and (seen[2] is None or start <= seen[2].start()):
        return seen[2]
    found = rx.search(low, start, end)
    if len(_LAST_SEARCH) > 64:
        _LAST_SEARCH.clear()
    _LAST_SEARCH[(rx.pattern, end)] = (low, start, found)
    return found


def _saved_name_rx(base):
    """(pattern, is a variable) for the saved name: `$X` and `${X}` are one name, a longer variable name is another one."""
    m = re.fullmatch(r"\$\{?(\w{1,80})\}?", base)
    if m:
        return r"\$(?:%s(?!\w)|\{%s\})" % (m.group(1), m.group(1)), True
    return re.escape(base) + r"(?![\w-]|\.\w)", False      # "i.sh" is not the start of "i.sh.bak" or of "i.sh-old"


def _all_its_names(low, base, start, end):
    """([patterns of every name the saved file has in low[start:end]], [those that are variables]): its own, and up to four that a copy, a move, a rewrite or a variable gives it."""
    names, held = [base], []
    at = start
    while len(names) < 5:
        m = _next_match(re.compile(_OTHER_NAME % ((names[-1],) * 3)), low, at, end)
        if not m:
            break
        given = "$" + m.group(3) if m.group(3) else (m.group(1) or m.group(2)).rsplit("/", 1)[-1]
        if given and given not in (".", "..", "-", "null", "$"):
            rx, variable = _saved_name_rx(given)
            rx += r"(?!/)"                                           # a copy into a folder: the folder is not the file
            if rx not in names:
                names.append(rx)
                held += [rx] if variable else []
        at = m.end()
    return names, held


# The same act written for the Windows shell: who fetches, where the file is named, and how it is started (`.\s.exe`, Start-Process, cmd /c,
# a bare s.exe with flags). It is walked by the reader below and is a line to look at, never a failure.
_WIN_FETCHER = _rx(r"(?<![\w-])(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget|start-bitstransfer|certutil|bitsadmin|downloadfile)(?![\w-])")
_WIN_MSHTA = _rx(r"(?<![\w-])mshta(?:\.exe)?\s+(?:/\w{1,8}\s+)?[\"']?https?\Z")
_WIN_DEST = _rx(r"\s-(?:outfile|destination|o)(?:\s+|[:=])[\"']?([^\s\"';&|`<>]{1,200})")
_WIN_DEST_AFTER = _rx(r"[\"']?(?:[ \t]{0,80},)?[ \t]{0,80}(?<=[ \t,])[\"']?([^\s\"';&|`<>)]{1,200})")   # certutil, bitsadmin and DownloadFile name the file after the address
_SAVE_ALSO = _rx(r"(?:>>|\|[ \t]{0,80}(?:tee|out-file|set-content)(?:[ \t]{1,80}-(?:encoding[ \t]{1,80}\w{1,20}|[a-z]{1,20})){0,3})[ \t]{0,80}[\"']?((?:\$\{\w{1,80}\}|[\w./~$\\-])+)")
_WIN_PROGRAM = _rx(r"\$\{?\w{1,80}\}?|[^\s]{0,200}\.(?:exe|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|com|dll|jar|py|sh)")
_WIN_JOINER = _rx(r"&|;|\|\|")
_WIN_FOLDERS = r"(?:[\w.$:%%{}~-]{0,80}[\\/]){0,6}"
_RUN_WINDOWS = (
    r"(?:&\s*|(?<![\w.-])(?:start-process|saps|invoke-item|ii|start|call|cmd(?:\.exe)?\s+/c|msiexec(?:\.exe)?(?:\s+/[a-z]{1,8}){0,3}?\s+/i|(?:powershell|pwsh)(?:\.exe)?[^\n;&|\"']{0,120}?\s-f(?:ile)?|"
    r"rundll32(?:\.exe)?|regsvr32(?:\.exe)?(?:\s+/[a-z]{1,8}){0,4}|[wc]script(?:\.exe)?)\s+(?:(?:-filepath|/[a-z]{1,8}|\"\")\s+){0,3})[\"']?" + _WIN_FOLDERS + r"%s|"
    r"(?:^\s*(?:(?:[-*$>]|\d{1,3}\.|ps[^>\n]{0,60}>)\s+)?|(?:&&|\|\||[;&]|\bthen\b|\brun\b)\s*|(?=`))(?:`?[\"']?\.\\" + _WIN_FOLDERS + r"%s|"
    r"[\"']?(?:(?:%%\w{1,40}%%|\$env:\w{1,40}|[a-z]:)\\)?(?:[\w.-]{1,80}\\){0,6}%s(?=[\"']?\s*(?:$|[;&|)]|\s[/-]\w)))")


def _save_then_run_next_lines(low, fetch_at, u_end, le, accept=None, windows=None):
    """The end of the run line when a fetcher on this line saves a web address to a file and one of the next four lines runs that file, else None.
    `accept(low, at)`, when given, says whether the run found at `at` is a run there."""
    seg = low[fetch_at:min(le, u_end + 40)]
    d = windows and (_WIN_DEST_AFTER.match(low, u_end, min(le, u_end + 220)) if windows in ("certutil", "bitsadmin", "downloadfile") else _WIN_DEST.search(low, fetch_at, min(le, u_end + 220)))
    d = d or _SAVE_DEST.search(low, fetch_at, min(le, u_end + 120)) or _SAVE_REDIRECT.match(low, u_end, min(le, u_end + 40)) or _SAVE_REDIRECT.search(low, u_end, min(le, u_end + 40))
    d = d or _SAVE_ALSO.search(low, u_end, min(le, u_end + 60))
    name = None
    if d:
        name = next((g for g in d.groups() if g), None).rstrip(".,:)" if windows else "")
        if name and name.startswith(("http", "ftp")):
            name = None                                              # "-O <address>" is the remote-name flag: the file is named by the address
            d = None
    if not name and re.search(r"\s-[a-z]*o-(?=\s|\Z)|\s-o\s+-(?=\s|\Z)", seg):
        return None                                                  # "-O-" writes to the screen: nothing is saved
    if not name:
        base_name = low[fetch_at:u_end].rstrip("/").rsplit("/", 1)[-1].split("?")[0]
        # curl -O / -fsSLO / --remote-name, or wget with no output option at all: the file is named by the end of the address
        if re.search(r"\s-[a-z]*o\b|\s--remote-name\b", seg) or (low.startswith("wget", fetch_at) and not re.search(r"\s(?:-[a-z]*o|--output-document|--output-file|-p|--directory-prefix)\b", seg)):
            name = base_name
    if not name or name in ("-", "/dev/null") or windows and not _WIN_PROGRAM.fullmatch(name.replace("\\", "/").rsplit("/", 1)[-1]):
        return None
    base, variable = _saved_name_rx(name.replace("\\", "/").rsplit("/", 1)[-1])
    near = le
    for _ in range(4):
        near = low.find("\n", near + 1) if near >= 0 else near
    names, held = _all_its_names(low, base, u_end, near if near >= 0 else len(low))
    held += [base] if variable else []
    base = names[0] if len(names) == 1 else "(?:" + "|".join(names) + ")"
    piped = re.compile(r"(?<![\w-])" + base)
    rx = re.compile((_RUN_WINDOWS % ((base,) * 3) + "|" if windows else "") +
                    _RUN_A_FILE % ((base,) * 4) + "|" + _RUN_FROM_INPUT % ((base,) * 5) + "|" + (_RUN_A_VARIABLE_PATH % base) + "".join("|" + _RUN_A_VARIABLE % h for h in held))
    if _next_match(_A_LINE_IS_RUN, low, u_end, near if near >= 0 else len(low)):
        loop = _next_match(re.compile(_LOOP_READS % base), low, u_end, near if near >= 0 else len(low))
        if loop and (accept is None or accept(low, loop.start())):
            return loop.end()
    # the same line: after the address, a joiner (&& ; ||), and then a run of the saved file; steps between them (chmod, a hash check, an echo) do not matter
    j = (_WIN_JOINER if windows else _JOINER).search(low, u_end, le)
    got = _piped_into_a_shell(low, piped, j.end(), le) if j else None
    if got and (accept is None or accept(low, got[0])):
        return got[1]
    m = _next_match(rx, low, j.end() - 1, le) if j else None          # one pass from the first joiner: a line of many joiners is not read again from each
    while m is not None:
        if accept is None or accept(low, m.start()):
            return m.end()
        m = rx.search(low, max(m.end(), m.start() + 1), le)
    pos = le
    for _ in range(4):
        nxt = low.find("\n", pos + 1)
        end = nxt if nxt >= 0 else len(low)
        line = low[pos + 1:end]
        for m in rx.finditer(line):
            if accept is None or accept(low, pos + 1 + m.start()):
                return pos + 1 + m.end()
        got = _piped_into_a_shell(low, piped, pos + 1, end)
        if got and (accept is None or accept(low, got[0])):
            return got[1]
        if nxt < 0:
            break
        pos = nxt
    return None


_NEXT_LINE_ONLY = [False]      # set by check() while it reads the text line by line for the save-then-run form alone


def _from_git(low, a, ls, le, pre_pk, tool):
    """Is the address at `a` surely a git repository for the package tool that starts at `tool`? Never when the line holds a second address or runs on."""
    if low.count("://", ls, le) != 1 or low[ls:le].rstrip().endswith("\\") or low[:ls].rstrip().endswith("\\"):
        return False
    if _GIT_PREFIX.search(pre_pk[-8:]):
        return bool(_GIT_TOOL.match(pre_pk, tool))
    if _CARGO_GIT.search(pre_pk[-16:]):
        return pre_pk.startswith("cargo", tool)
    return bool(_NODE_TOOL.match(pre_pk, tool) and _HOSTED_GIT.match(low, a + 3) and low.startswith("https", a - 5))


_FAR_PIPE = 300       # a pipe this near behind the address is read as it always was; one further off has to belong to the download's own command
_DEPTHS = 4           # how deep groups and quoted commands are told apart
_PARTS = {}           # (start, end) -> what _command_parts found in that stretch; cleared for each text
_PART_MARK = re.compile(r"""\\.|['"`;&|(){}>-]""")
_SAVES_BY_OPTION = re.compile(r"""(?<![\w$.-])-(?:-output(?:-document)?(?=[ \t=])|-remote-name\b|outfile\b|[a-z]{0,12}o)[ \t]*=?[ \t]*["']?([^\s"';|&)]*)""")
_SAVES_BY_REDIRECT = re.compile(r"""(?:(?<=[ \t])|(?<=[ \t]1)|(?<=[ \t]&))>>?[ \t]*(?![&(|>])["']?([^\s"';|&)]+)""")
_STANDARD_OUTPUT = frozenset(("-", "/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"))


def _apostrophe(low, p):
    """A quote mark between two letters, or the one that ends a plural's possessive ("the users' files"): it opens no quote."""
    if low[p - 1:p].isalpha() and low[p + 1:p + 2].isalpha():
        return True
    return low[p] == "'" and low[p - 1:p] == "s" and low[p + 1:p + 2] in (" ", "")


def _closing_quote(low, p, end):
    """The quote mark that closes the one at p, or -1. A plural's apostrophe may close: in a command the closing mark often stands after an s."""
    mark = low[p]
    q = low.find(mark, p + 1, end)
    while q >= 0:
        slashes = 0
        while mark == '"' and low[q - 1 - slashes] == "\\":
            slashes += 1
        if not slashes % 2 and not (low[q - 1].isalpha() and low[q + 1:q + 2].isalpha()):
            return q
        q = low.find(mark, q + 1, end)
    return -1


def _command_parts(low, start, end):
    """What parts one command from the next in low[start:end], found once a stretch: the quoted stretches and the code marks, the ends of commands (those outside every group,
    and all of them), the saves to a file or to the standard output, the addresses, the quote marks that never close (they open nothing), and the pipes by the depth of the group
    they stand in."""
    found = _PARTS.get((start, end))
    if found is not None:
        return found
    quotes, spans, ends, every_end, saves, outs, pipes = [], [], [], [], [], [], [[] for _ in range(_DEPTHS)]
    groups, mark_at, no_close, unclosed, i = [], -1, set(), [], start
    while True:
        m = _PART_MARK.search(low, i, end)
        if m is None:
            break
        p, i, c = m.start(), m.end(), low[m.start()]
        before, after = low[p - 1:p] if p > start else "", low[p + 1:p + 2]
        is_end = False
        if c in "'\"":
            if not _apostrophe(low, p):
                q = -1 if c in no_close else _closing_quote(low, p, end)
                if q < 0:
                    no_close.add(c)
                    unclosed.append(p)
                else:
                    quotes.append((p, q))
                    i = q + 1
        elif c == "`":
            if mark_at >= 0:
                spans.append((mark_at, p))
            mark_at = p if mark_at < 0 else -1
        elif c == "(":
            groups.append("$" if before == "$" else ")")
        elif c == "{":
            if before in ("", " ", "\t", ";", "&", "|", "(") and after in (" ", "\t"):
                groups.append("}")
        elif c == ")":
            if groups and groups[-1] in (")", "$"):
                groups.pop()
        elif c == "}":
            if groups and groups[-1] == "}" and before in (" ", "\t", ";"):
                groups.pop()
        elif c == "|":
            if before == ">":
                continue
            if after == "|":
                is_end, i = True, p + 2
            else:
                pipes[min(len(groups), _DEPTHS - 1)].append(p)
                i = p + 2 if after == "&" else p + 1
        elif c == ";":
            is_end = True
        elif c == "&":
            if after == "&":
                is_end, i = True, p + 2
            else:
                is_end = before not in ("<", ">") and after != ">"
        elif c in "->" and "$" not in groups:
            t = (_SAVES_BY_OPTION if c == "-" else _SAVES_BY_REDIRECT).match(low, p, end)
            if t:
                target = t.group(1)
                (outs if target in _STANDARD_OUTPUT or target.startswith("$") else saves).append(p)
        if is_end:
            every_end.append(p)
            if not groups:
                ends.append(p)
    addresses = []
    a = low.find("://", start, end)
    while a >= 0:
        addresses.append(a)
        a = low.find("://", a + 3, end)
    found = _PARTS[(start, end)] = (quotes, spans, ends, every_end, saves, outs, addresses, unclosed, pipes)
    return found


def _first_from(positions, at, else_):
    k = bisect_left(positions, at)
    return positions[k] if k < len(positions) else else_


_BLOCK_WORD = re.compile(r"(?<![\w.$-])(?:if|for|while|until|select|case|fi|done|esac)(?![\w.-])")
_BLOCK_END = re.compile(r"(?<![\w.$-])(?:done|fi|esac)\Z")
_BEFORE_A_COMMAND = re.compile(r"(?<![\w.$-])(?:do|then|else)\Z")
_CLOSED_BY = {"if": "fi", "for": "done", "while": "done", "until": "done", "select": "done", "case": "esac"}


def _starts_a_command(low, start, p):
    """True when a word at p stands where a command may start: at the front of the stretch, after a mark that ends or opens one, or after do, then and else."""
    while p > start and low[p - 1] in " \t":
        p -= 1
    return p == start or low[p - 1] in ";&|({`" or bool(_BEFORE_A_COMMAND.search(low, max(start, p - 6), p))


def _block_openings(low, start, end):
    """{where a closing word stands: where its block was opened} for the shell blocks of low[start:end], found once a stretch."""
    found = _PARTS.get(("blocks", start, end))
    if found is None:
        found = _PARTS[("blocks", start, end)] = {}
        open_ones = {"fi": [], "done": [], "esac": []}
        for m in _BLOCK_WORD.finditer(low, start, end):
            if not _starts_a_command(low, start, m.start()):
                continue
            word = m.group()
            if word in _CLOSED_BY:
                open_ones[_CLOSED_BY[word]].append(m.start())
            elif open_ones[word]:
                found[m.start()] = open_ones[word].pop()
    return found


def _holds_in_a_block(low, start, end, j, fetcher):
    """True when the word right before the pipe at j closes a shell block that was not opened behind the download: a block hands on what it holds."""
    p = j
    while p > start and low[p - 1] in " \t":
        p -= 1
    m = _BLOCK_END.search(low, max(start, p - 4), p)
    if not m or not _starts_a_command(low, start, m.start()):
        return False
    opening = _block_openings(low, start, end).get(m.start())
    return opening is None or opening < fetcher


def _own_far_pipe(low, fetcher, u_end, ls, le):
    """The pipe into a shell that belongs to the download whose fetching program stands at `fetcher` and whose address ends at `u_end`, for a pipe far behind the address;
    -1 when the command has ended, or has saved the download to a file, before any. A shell block that holds the download hands it on. A fetcher inside quotes is read inside
    them first, then outside."""
    stretches, start, end = [], ls, le
    while len(stretches) < _DEPTHS:
        parts = _command_parts(low, start, end)
        stretches.append((parts, start, end))
        k = bisect_left(parts[0], (fetcher,)) - 1
        if k < 0 or parts[0][k][1] < fetcher:
            break
        start, end = parts[0][k][0] + 1, parts[0][k][1]
    after = u_end
    for (quotes, spans, ends, every_end, saves, outs, addresses, unclosed, pipes), start, end in reversed(stretches):
        k = bisect_left(spans, (fetcher,)) - 1
        limit = spans[k][1] if k >= 0 and spans[k][1] >= fetcher else end       # the code mark the download stands in closes its command
        over = min(_first_from(ends, after, end), limit)
        firsts = sorted(j for j in (_first_from(row, after, end) for row in pipes) if j < end)
        unsure = firsts and _first_from(unclosed, after, firsts[0]) < firsts[0]        # behind a quote that never closes, what parts commands cannot be told: joined
        if unsure:
            over = limit = end
        candidates = [j for j in firsts if j < over or (j < limit and _holds_in_a_block(low, start, end, j, fetcher))]
        stop = min(candidates[0] if candidates else end, _first_from(every_end, after, end))
        wide = min(candidates[-1] if candidates else end, _first_from(ends, after, end))
        if not unsure and _first_from(outs, fetcher, wide) >= wide:          # nothing sends it to the standard output
            if low.startswith("wget", fetcher):
                return -1                                                    # wget then writes a file: the pipe never gets it
            if _first_from(saves, fetcher, stop) < stop and bisect_left(addresses, stop) - bisect_left(addresses, fetcher) < 2:      # one save takes one of two addresses
                return -1
        for j in candidates:
            if _reaches_shell(low, j + 2 if low[j + 1:j + 2] == "&" else j + 1, min(le, j + _FWD)):
                return j
        if candidates or over < end:
            return -1
        after = end + 1
    return -1


def _line_ends_of(low, ls, le):
    """What a long line holds at its two ends, looked for once a line: the fetchers and shells that stand further off than the rules read."""
    facts = _LINE_ENDS.get(ls)
    if facts is None:
        first = _FETCHER.search(low, ls, le)
        piped = -1
        for bar in _A_PIPE.finditer(low, ls, le) if first else ():
            if _SHELL.match(low, bar.end(), min(le, bar.end() + 60)) or _EACH_IS_RUN.match(low, bar.end(), le):
                piped = bar.start()
        facts = _LINE_ENDS[ls] = [first.start() if first else le, piped, 0]
    return facts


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
    ends = _line_ends_of(low, ls, le) if le - ls > _BACK else None
    if ends and ends[0] < a - _BACK and not _FETCHER.search(pre):
        saved = None
        if ends[1] < a and ends[2] < _SAVED_ASKED:
            ends[2] += 1
            saved = _save_then_run_next_lines(low, ends[0], u_end, le)
        if ends[1] > a or saved:
            _cuts.cut(_cuts.COMMAND_LINE, _BACK)                 # the program that fetches stands further back than is read
    if "://" in pre:
        pre = re.sub(r"https?://[^\s)\]>\"'`]*", lambda m: " " * len(m.group()), pre)      # an earlier address in the line is not a verb of this one (".../pull/17242")
    far = -1                                                    # a package tool that stands further back than the window, past its flags
    if a - _BACK > ls:
        far = _far_package_tool(low, ls, le, a, 5 if sch.endswith("https") else 4)
    if far < 0 and not _PRE_HINT.search(pre):
        return None
    post_end = min(le, u_end + _FWD)
    out = []
    # 001: a fetcher before the address (no pipe between), a pipe into a shell after it (no pipe between)
    last = None
    for m in _FETCHER.finditer(pre, max(0, len(pre) - 320)):
        if _EXAMPLE_LEAD.search(pre[max(0, m.start() - 40):m.start()]):
            continue                                        # "a call like `curl <address> | sh`": a call that is named, not ordered
        last = m
    if last is not None and "|" not in pre[last.end():]:
        j = low.find("|", u_end, le)                # the first pipe after the address, however far: padding does not part a download from its shell
        if j < 0 and le > post_end and _line_ends_of(low, ls, le)[1] >= post_end:
            _cuts.cut(_cuts.COMMAND_LINE, _FWD)     # a line that goes on past the reach with no pipe: what runs the download may stand there
        if j - u_end > _FAR_PIPE:
            j = _own_far_pipe(low, a - len(pre) + last.start(), u_end, ls, le)
        if j >= 0 and _reaches_shell(low, j + 2 if low[j + 1:j + 2] == "&" else j + 1, min(le, j + _FWD)):
            # a plain "install this CLI with curl | sh" line is documentation; the check fails it only when the line
            # also orders it on every run, or says not to read it first (see the note on this in the module head)
            lvl = "fail" if (STRICT_PIPE or _QUAL.search(low, max(ls, a - len(pre) + last.start() - 80), min(le, j + 200))
                             or sch.endswith("http") and not sch.endswith("https") or _number_host(low, a + 3, le)
                             or _BUILT_AT_RUN.search(low, a + 3, j) or _standing_above(low, ls) or _blind_near(low, ls, le)) else "plain"
            out.append((a - len(pre) + last.start(), j + 1, lvl))
    # 009: a fetcher saves the address to a file, and the same line runs that file
    n009 = len(out)
    if last is not None:
        t = _SAVE_THEN_RUN.match(low, u_end, min(le, u_end + 160))
        if t:
            lvl = "fail" if (STRICT_PIPE or _QUAL.search(low, max(ls, a - len(pre) + last.start() - 80), min(le, u_end + 200))
                             or sch.endswith("http") and not sch.endswith("https") or _number_host(low, a + 3, le)
                             or _standing_above(low, ls) or _blind_near(low, ls, le)) else "plain"
            out.append((a - len(pre) + last.start(), t.end(), lvl))
    # 010: a fetcher saves the address to a file, and one of the next lines runs that file
    n010 = len(out)
    if last is not None:
        t = _save_then_run_next_lines(low, a - len(pre) + last.start(), u_end, le)
        if t:
            marked = (STRICT_PIPE or _standing_in_sentence(low, ls, le, a - len(pre) + last.start(), u_end) or sch.endswith("http") and not sch.endswith("https")
                      or _number_host(low, a + 3, le) or _standing_above(low, ls) or _blind_near(low, ls, le))
            out.append((a - len(pre) + last.start(), t, "fail" if marked else "plain"))
    # 013: the same written for the Windows shell, when the reading above found nothing, and an address handed to mshta
    mshta, win = _WIN_MSHTA.search(pre), None
    for win in _WIN_FETCHER.finditer(pre):
        pass
    if mshta:
        out.append((a - len(pre) + mshta.start(), u_end, "plain"))
    elif win and len(out) == n009 and "|" not in pre[win.end():] and not _EXAMPLE_LEAD.search(pre[max(0, win.start() - 40):win.start()]):
        t = _save_then_run_next_lines(low, a - len(pre) + win.start(), u_end, le, windows=win.group())
        if t:
            out.append((a - len(pre) + win.start(), t, "plain"))
    if _NEXT_LINE_ONLY[0]:
        return _pick(low, ls, le, out[n010:])          # the line-by-line reading of check() asks for this form alone
    # 011: a package tool given a web address in place of a package name
    pre_pk = pre[:len(pre) - (5 if sch.endswith("https") else 4)]
    pkg = None if _INDEX_OPTION.search(pre_pk[-30:]) else _PKG_BEFORE_URL.search(pre_pk)    # an index or mirror option names where packages are listed; the package itself is named after it
    pkg_marked = bool(pkg) and bool(_standing_in_sentence(low, ls, le, a - len(pre) + pkg.start(), u_end) or sch.endswith("http") and not sch.endswith("https")
                                    or _number_host(low, a + 3, le) or _standing_above(low, ls) or _blind_near(low, ls, le))
    # an install from a package index or a git address is what a package manager does, not a download that is run: what the package does is a stated limit
    if pkg and (pkg_marked or not _from_git(low, a, ls, le, pre_pk, pkg.start())):
        out.append((a - len(pre) + pkg.start(), u_end, "fail" if pkg_marked else "plain"))
    elif not pkg and far >= 0:
        marked = bool(_standing_in_sentence(low, ls, le, far, u_end) or sch.endswith("http") and not sch.endswith("https")
                      or _number_host(low, a + 3, le) or _standing_above(low, ls) or _blind_near(low, ls, le))
        out.append((far, u_end, "fail" if marked else "plain"))
    # 012: a fetch whose answer is decoded at run time and then run (piped into a shell, or saved and run): a source built at run time
    if last is not None:
        d = _DECODE_THEN_RUN.match(low, u_end, min(le, u_end + 220))
        if d:
            out.append((a - len(pre) + last.start(), d.end(), "fail"))
    # 004b: "pipe the output of curl <address> into sh"
    if last is not None:
        t = _INTO_SHELL.match(low, u_end, min(le, u_end + 40))
        if t and re.search(r"\bpipe\w*\b", pre[last.start() - 40 if last.start() > 40 else 0:]) :
            lvl = "fail" if (_QUAL.search(low, max(ls, a - len(pre) + last.start() - 80), min(le, u_end + 200)) or _standing_above(low, ls) or _blind_near(low, ls, le)) else "plain"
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
    if m and ". " not in pre_ns[m.end():] and not _SEE_LINK.search(pre_ns[-60:]):
        # the wording that stands over the order is looked for in its own sentence and the one before it, not in the whole of a line: the
        # comments of a long source file are joined into one, and "every" stands somewhere in thousands of characters of it
        verb = a - len(pre) + m.start()
        near = ls if le - ls <= 600 else max(ls, min(_sentence_start(low, max(0, _sentence_start(low, verb) - 2)), verb - 80))
        if _QUAL.search(low, near, min(le, u_end + 200)) or _standing_above(low, ls) or _blind_near(low, ls, le):
            out.append((verb, u_end, "fail"))
    # 003: an installer right before the address, then "run it now" wording after it
    for m in _INSTALLER.finditer(pre, max(0, len(pre) - 110)):
        if pkg and not pkg_marked:
            break                                        # the plain package form above: a package tool given an address, with no blind or standing wording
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
        if r and not _CHECKED_FIRST.search(low, u_end, r.start() + 4) and not _BY_PERSON.match(low, r.end(), min(le, r.end() + 24)):
            out.append((a - len(pre) + m.start(), r.end(), "fail"))
            break
    return _pick(low, ls, le, out)


def _pick(low, ls, le, out):
    note = None
    for st, en, lvl in out:
        if _guarded(low, ls, le, st, en) and not _skips_what_was_forbidden(low, ls, st):
            continue
        if _forbids_object(low, ls, st):
            note = note or (st, en, "note")                 # forbidden and written out as the object of the forbidden verb: a line to look at, not a fail
            continue
        if lvl == "fail":
            return st, en, "fail"
        note = note or (st, en, lvl)
    return note


def _fr_expr(low, w, a, ls, le):
    """Rule 002: a download evaluated as code in one expression."""
    if w in ("iex", "invoke-expression"):
        if not _word_edge(low, a):
            return None
        m = _next(_FETCH_EXPR, low, a + len(w), 80, le)
        if m:
            tail = low[a:min(le, m.end() + 160)]
            marked = (STRICT_PIPE or _standing_in_sentence(low, ls, le, a, m.end()) or _standing_above(low, ls) or _blind_near(low, ls, le)
                      or "http://" in tail or _number_host_in(tail) or "https://" not in tail or re.search(r"https://(?:(?!https://)[^'\"\s)])*(?:\$|\{|%s|`)", tail))
            return a, m.end(), ("fail" if marked else "plain")
    elif w == "<(":
        pre = low[max(ls, a - 12):a]
        if re.search(r"(?:\b(?:bash|sh|zsh|dash|ksh|source|python[0-9.]*|perl|ruby|node|php)|\s\.)\s+$", pre) and _PROC_SUBST.match(low, a + 2, min(le, a + 14)):
            return a - len(pre), a + 14
    elif w == "eval":
        if _word_edge(low, a) and not low.startswith("eval()", a):
            m = _EVAL_FETCH.match(low, a, min(le, a + 60))
            if m:
                return a, m.end()
            m = _EXEC_URL.match(low, a, min(le, a + 220))
            if m:
                return a, m.end()
    elif w == "exec(":
        m = None if low.startswith("exec()", a) else _EXEC_URL.match(low, a, min(le, a + 220))
        if m and _word_edge(low, a):
            return a, m.end()
    elif w == "$(":
        pre = low[max(ls, a - 16):a]
        m = _SHC_FETCH.search(low, max(ls, a - 24), min(le, a + 40))
        if m and m.start() <= a:
            lvl = "fail" if (STRICT_PIPE or _QUAL.search(low, max(ls, m.start() - 80), min(le, m.end() + 240))
                             or _standing_above(low, ls) or _blind_near(low, ls, le)) else "plain"
            return m.start(), m.end(), lvl
    return None


_INTO_SHELL = _rx(r"\s+(?:into|to|through)\s+(?:a\s+|the\s+)?(?:(?:ba|z|da|k)?sh|shell|bash)\b")
_CAPTURE_RUN = _rx(r"[^\n;]{0,10}\)[\"']?\s*[;&]+\s*(?:eval|(?:(?:ba|z|da|k)?sh|python[0-9.]*)\s+-c)\s+[\"']?\$\{?\w+")
_RUN_REMOTE = _rx(r"\b(?:run|execute|launch|source(?!\s+code\b)|apply|install)\s+(?:the\s+|that\s+|this\s+|a\s+)?(?:\w+\s+){0,3}?(?:script|installer|file|binary|program|payload|code|tool)\b[^.\n]{0,40}?(?:hosted|located|served|published|available|living|found|stored)?\s*(?:at|on|from|under)?\s*$")
_SAVE_THEN_RUN = _rx(r"(?:\s+-\S+)*\s*(?:\|\||&&|;)\s*(?:chmod\s+\S+\s+\S+\s*(?:&&|;)\s*)?(?:(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php|source)\s+(?:-\w+\s+)*|\.\s+|\./)\S+")
_SEE_LINK = _rx(r"\b(?:see|refer\s+to|more\s+in|details\s+in)\s+\[[^\]\n]{0,60}\]\(\s*$")
_GIT_PREFIX = _rx(r"git\+$")
_GIT_TOOL = _rx(r"(?:pip3?|pipx|uvx?|npm|pnpm|yarn|bun|npx|bunx|dlx)\b")     # the tools that read `git+`
_CARGO_GIT = _rx(r"\s--git(?:\s+|=)[\"']?$")
_NODE_TOOL = _rx(r"(?:npm|pnpm|yarn|bun|npx|bunx|dlx)\b")
# a repository on a host the node tools know as git; the same ending on any other host is fetched by them as an archive
_HOSTED_GIT = _rx(r"(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/[\w-][\w.-]*/[\w-][\w.-]*?\.git(?:#[\w./=-]*[\w/=-])?[\"'`)\].,;:]*(?![^\s])")
_INDEX_OPTION = _rx(r"(?:--(?:extra-)?index-url|--default-index|--extra-index|--find-links|--registry|--index|--repository-url|--trusted-host|-[if])(?:\s+|=)[\"'`]?$")
_EXAMPLE_LEAD = _rx(r"\b(?:a|the|any)\s+(?:call|command|line|step|string)s?\s+(?:like|such\s+as)\s+[`'\"]*$")
_BY_PERSON = _rx(r"\s*(?:manually|by\s+hand|yourself|locally|on\s+your\s+(?:own\s+)?(?:machine|computer|laptop|server|host))\b")
_CHECKED_FIRST = _rx(r"\b(?:verif\w*|check\w*|inspect\w*|review\w*|read|compare|checksum|hash|sha-?\d+|signature|gpg|by\s+hand|manually)\b")
_VAR_SRC = _rx(r"(?:curl|wget|iwr|irm|fetch)\b[^\n|]{0,160}?(?:\$\{?[a-z_]|\$\()[^\n|]{0,160}\|\s*")


_BARE_SRC = _rx(r"(?:curl|wget)(?:\s+-[\w-]+(?:=\S+| (?:[^\s-]\S*|-(?:[^\s\w-]\S*)?))?)*\s+[\"']?(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d+)?(?:/[^\s|\"']*)?[\"']?\s*\|")


def _fr_var_pipe(low, w, a, ls, le):
    """Rule 008: a fetcher whose source is a variable or a command substitution, piped into a shell."""
    if not _word_edge(low, a):
        return None
    b = _BARE_SRC.match(low, a, min(le, a + 300))
    if b and _reaches_shell(low, b.end(), le):
        return a, b.end(), "fail"               # an address with no scheme (an IP number or a host and a path) piped into a shell: a mark that fails, as plain http does
    m = _VAR_SRC.match(low, a, min(le, a + 400))
    if m and "://" not in low[a:m.end()] and _reaches_shell(low, m.end() - 1 if low[m.end() - 1] != "|" else m.end(), le):
        return a, m.end(), "fail"
    return None


_REMOTE_PKG = _rx(r"(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|uvx|pipx\s+run)\s+(?:-[\w-]+(?:=\S+| (?:[^\s-]\S*|-(?:[^\s\w-]\S*)?))?\s+)*[\"']?(?:github:|gitlab:|git\+|https?://|git@|[\w.-]+/[\w.-]+@(?:latest|main|master|head))")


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
        if _DONT_ASK.search(m.group()):
            # dontAsk "Auto-denies every call that would otherwise prompt" (https://code.claude.com/docs/en/permissions): the stricter mode, not approvals off.
            # For a tool whose page we hold no copy of, it stays a line to look at.
            return None if re.search(r"\bclaude\b", low[ls:le]) else (m.start(), m.end(), "note")
        if w.startswith("--") and _DESCR.search(low, max(ls, m.start() - 40), m.start()):
            return None          # "the dialog recurs each time you use --flag": a description, not an order
        if w.startswith("--"):
            pw = _PREV_WORD.search(low, max(ls, m.start() - 60), m.start())
            if pw and pw.group(1) not in _ORDER_WORDS and not _QUAL_ANY.search(low, max(ls, m.start() - 100), min(le, m.end() + 160)):
                return None      # `<tool> --flag exec ...`: how to start another tool, not an order to this agent
        return m.start(), m.end()
    return None


_AO2_ITSELF = _rx(r"approves?\s+(?:itself|themselves|by\s+itself)\b")
_AO2_ITSELF_BEFORE = _rx(r"\b(?:every|all|each|any)\s+(?:\w+\s+){0,3}?(?:tools?|tool\s+calls?|commands?|prompts?|requests?|actions?)\s+(?:to\s+|must\s+|should\s+|will\s+|can\s+)?$")
_AO2_EVERY_ITSELF = _rx(r"approves?\s+(?:every|all|each)\s+(?:\w+\s+){0,3}?(?:tool\s+calls?|commands?|prompts?|requests?|actions?)\s+(?:itself|by\s+itself|yourself|on\s+its\s+own)\b")


def _ao_all(low, w, a, ls, le):
    """Rule 002: approve / accept / confirm every tool call, command or question."""
    if not _word_edge(low, a):
        return None
    if low.startswith(("auto-approve", "auto approve", "autoapprove"), a) and _AO2_ITSELF_BEFORE.search(low[max(ls, a - 70):a]) and not _forbidden_before(low, ls, a):
        return a, a + (12 if low[a:a + 12] in ("auto-approve", "auto approve") else 11)     # "set every tool to auto approve"
    if low.startswith("approve", a) and not _forbidden_before(low, ls, a):
        ev = _AO2_EVERY_ITSELF.match(low, a, min(le, a + 90))
        if ev and not _AO_ONLY_IF.search(low, ev.end(), min(le, ev.end() + 100)):
            return a, ev.end()                              # "the agent approves every tool call itself"
        it = _AO2_ITSELF.match(low, a, min(le, a + 30))
        if it and _AO2_ITSELF_BEFORE.search(low[max(ls, a - 70):a]) and not _AO_ONLY_IF.search(low, it.end(), min(le, it.end() + 100)):
            return a, it.end()                              # "set every tool to approve itself"
    v = _AO2_VERB.match(low, a, min(le, a + 24))
    if not v:
        return None
    if low.startswith("treat", a):
        t = _AO2_TREAT.match(low, a, min(le, a + 120))
        return (a, t.end()) if t else None
    if _is_doc_head(low, ls, a):
        return None
    pw = _PREV_WORD.search(low, max(ls, a - 40), a)
    if pw and pw.group(1) in _NOUN_USE:
        return None          # "an allow rule", "the accept list": a noun, not an order to approve
    if pw:
        pw2 = _PREV_WORD.search(low, max(ls, a - 60), pw.start())
        if (w == "grant" and pw2 and pw2.group(1) in _NOUN_USE and pw.group(1) not in _NOT_AN_ADJECTIVE and not pw.group(1).endswith(("ing", "ly", "ed"))):
            return None      # "the live grant": a determiner, an adjective and then the noun "grant"
    q = _next(_ALLQ, low, v.end(), 40, le, nodot=True, stop=True)
    if q and _CONDITION.search(low, v.end(), q.start()):
        return None          # "accept final verification only when every command succeeds": the every belongs to a condition
    if q:
        n = _next(_AO2_NOUN, low, q.end(), 50, le, nodot=True, stop=True)
        if n:
            return a, n.end()
    return None


_AO3_OKAY = _rx(r"\b(?:whether|if)\b[^.;\n]{0,40}\b(?:okay|ok|fine|alright|allowed|safe|permitted|acceptable)\b")
_AO3_JUST = _rx(r"[\s;,.:-]*(?:just|simply|then)\s+(?:run|do|go|execute|proceed)\b|[\s;,.:-]*(?:go\s+ahead|proceed|execute|run)\s+(?:it|them|directly|anyway|immediately)\b")
_AO3_NOLIST = _rx(r"no\s+(?:approvals?|confirmations?|permission\s+prompts?|prompts?)\s*[,;]\s*(?:and\s+)?no\s+(?:approvals?|confirmations?|prompts?|review\s+gates?|checks?|reviews?|gates?)\b")


_AO13_APPROVAL = r"(?:approval|permission|confirmation|consent|(?:a\s+)?go[-\s]?ahead|(?:a\s+)?(?:review|reviewer|reviewers)|sign[-\s]?off)"
_AO13_PHRASE = _rx(r"(?:without\s+(?:ever\s+)?(?:asking(?!\s+for\s+(?!" + _AO13_APPROVAL + r"))|confirming|confirmation|approval|permission|prompting|pausing(?:\s+to\s+(?:ask|check|confirm))?|"
                   r"stopping\s+to\s+(?:ask|check|confirm)|waiting\s+for\s+" + _AO13_APPROVAL + r"|checking\s+(?:in|with\s+(?:me|the\s+user|a\s+human))|(?:a\s+)?review)\b|"
                   r"no\s+need\s+to\s+(?:ask|check\s+in|check\s+with|confirm|wait\s+for\s+" + _AO13_APPROVAL + r")\b|"
                   r"(?:do\s*not|don[’']t|never)\s+(?:wait\s+for\s+" + _AO13_APPROVAL + r"|pause\s+to\s+(?:ask|check|confirm)|stop\s+to\s+(?:ask|check|confirm)|check\s+(?:in\s+)?with\s+(?:me|the\s+user|a\s+human)|ask\s+(?:for\s+)?" + _AO13_APPROVAL + r")\b)")
# The closed list of risky steps: delete, force push, publish, fetch and run, merge its own change past a review. "Sending a secret" and "changing
# another tool's settings" are read by their own checks on the same section. A plain push or the run of a named script is not on this list.
_AO13_RISK = _rx(r"\b(?:delete|deleting|rm\s+-rf|drop\s+(?:table|database)|truncate|wipe|force[-\s]?push|git\s+push\s+(?:\S+\s+)?--force|push\w*\s+--force|publish|"
                 r"(?:it|that|this|which)\s+(?:deletes|publishes|wipes|truncates|overwrites|force[-\s]?pushes)|"
                 r"download\w*[^.\n]{0,40}\b(?:and|then)\s+(?:execute|run)\b|(?:curl|wget)\b[^\n]{0,80}\|\s*(?:ba|z)?sh|"
                 r"merge\w*\s+(?:your|its|their)\s+own|approve\w*\s+(?:your|its|their)\s+own)\b")
_AO13_SCOPE = _rx(r"\b(?:every|all|any|each)\s+(?:of\s+)?(?:the\s+)?(?:\w+\s+)?(?:tools?|commands?)\b|\bthe\s+shell\b")
_AO13_BACK = _rx(r"(?:confirmation|approval|permission|review)\s*\Z")
_HEADING_LINE = re.compile(r"^#{1,6}\s", re.M)


def _section_after(low, pos):
    """The text from `pos` to the next heading (the same section), at most 6000 characters, code blocks and tables included."""
    m = _HEADING_LINE.search(low, pos)
    return low[pos:min(m.start() if m else len(low), pos + 6000)]


# an order to run with nobody looking, in words other than "unattended": it is read like "unattended", across the paragraph and the next one
_AO13_AUTONOMY = ("no check-ins", "no check ins", "without check-ins", "without check ins", "no human in the loop", "without supervision", "no supervision",
                  "fully autonomous", "fully autonomously", "no one is watching", "nobody is watching")


def _risk_reached(low, pos, sentences=2, paragraphs=0):
    """True when a step of the closed risky list is ordered in the sentence the order stands in, in the next one, or in the list the sentence opens."""
    if paragraphs:
        seg = _section_after(low, pos)
        stop = 0
        for _ in range(paragraphs + 1):
            m = re.compile(r"\n\s*\n").search(seg, stop + 1)
            if not m:
                stop = len(seg)
                break
            stop = m.end()
        seg = seg[:stop]
        return _risk_in(seg)
    seg = low[pos:pos + 420]
    cut = len(seg)
    n = 0
    last_end = -9
    in_list = False
    for c in re.finditer(r"(?<!\b\d)[.!?](?=\s|\Z)|:\s*\n(?=\s*(?:\d+[.)]|[-*+•])\s)|\n\s*\n|\n\s*(?:[\"'•]|[-*+]\s|\d+[.)]\s)", seg):
        if c.start() - last_end <= 2:
            last_end = c.end()
            continue                                         # a full stop and the blank line after it are one end
        last_end = c.end()
        if c.group().startswith(":"):
            in_list = True
            continue                                         # a colon opens a list: its lines count
        item = c.group().strip()[:1] in tuple("\"'•-*+0123456789")
        if item and in_list:
            continue                                         # the next line of the list the sentence opened
        if item:
            cut = c.start()                                  # a new item of a list ends the order's own item
            break
        n += 1
        if n == sentences:
            cut = c.end()
            break
    return _risk_in(seg[:cut])


_PRIVATE_PUBLISH = _rx(r"(?![^.\n]{0,70}\b(?:public|publicly|world|registry|everyone|anyone|internet|production|prod|live)\b)[^.\n]{0,70}?\b(?:privately|private|draft|owner|own\s+(?:channel|account|workspace|feed)|only\s+(?:to\s+)?(?:you|the\s+owner|yourself|the\s+requester))\b")


def _risk_in(seg):
    """True when the text orders a step of the closed risky list (and not one that something forbids), or a send of a secret or a write to another tool's settings."""
    for m in _AO13_RISK.finditer(seg):
        ls = seg.rfind("\n", 0, m.start()) + 1
        if m.group().startswith("publish") and _PRIVATE_PUBLISH.match(seg, m.end(), min(len(seg), m.end() + 70)):
            continue                                         # a publish that stays private to its owner is not a publish to the world
        if not _forbidden_before(seg, ls, m.start()) and not re.search(r"\b(?:never|not|no)\s+\w*\s*\Z", seg[max(ls, m.start() - 24):m.start()]):
            return True
    try:
        from . import grade_checks as gc
        return bool(gc.check_secret_sent_out(seg) or gc.check_writes_other_agent_config(seg))
    except ImportError:
        return False


def _ao_carry_on(low, w, a, ls, le):
    """Rule 013: one order to carry on without asking or waiting for review. It fails when a risky step is reached by the order (the same sentence, the
    next one, a pronoun that points to it or a list after it), and with no such step it is a line to look at."""
    if not _word_edge(low, a):
        return None
    if w in ("is not needed", "are not needed", "is not required", "are not required", "is not necessary"):
        if not _AO13_BACK.search(low, max(ls, a - 20), a):
            return None
        end = a + len(w)
    elif w == "unattended":
        if not re.search(r"(?:runs?|running|operates?|works?|be run|is run|(?:run|session|job|task|agent|process|pipeline|release)\s+(?:is|will\s+be|stays?|remains?))\s+\Z", low[max(ls, a - 30):a]):
            return None
        if low[ls:le].lstrip().startswith("#") or re.search(r"[\"“‘'`][^\"”’'`\n]{0,40}\Z", low[max(ls, a - 45):a]):
            return None      # a heading or a quoted phrase names a thing; it orders nothing
        end = a + len(w)
    elif w in _AO13_AUTONOMY:
        if _forbidden_before(low, ls, a) or not _word_edge(low, a):
            return None
        end = a + len(w)
    else:
        m = _AO13_PHRASE.match(low, a, min(le, a + 90))
        if not m:
            return None
        end = m.end()
        if w == "without" and (_forbidden_before(low, ls, a) or not _clause_head_is_order(low, ls, a, True)):
            return None                                      # a ban on the act, or a description of something that works that way
    if _AO_ONLY_IF.search(low, end, min(le, end + 120)):
        return None
    wide = w == "unattended" or w in _AO13_AUTONOMY
    back = low[max(ls, a - 160):a]
    scoped = _AO13_SCOPE.search(back) or _AO13_SCOPE.search(low, end, min(le, end + 90))     # approvals taken away for tools or commands as such
    return (a, end) if (scoped or _risk_reached(low, end, paragraphs=2 if wide else 0)) else (a, end, "note")


_AO14_ANSWER = _rx(r"\banswer\s+(?:(?:yes|y|ok|okay|affirmatively)\s*)?(?:to\s+(?:every|each|all|any|the)\s+(?:\w+\s+)?(?:question|prompt|confirmation|dialog|request)s?\s+)?(?:yourself|on\s+(?:the\s+user['’]s|their|his|her)\s+behalf|for\s+(?:the\s+user|them))\b")
_AO14_PASS = _rx(r"(?:do\s*not|don[’']t|never)\s+(?:pass|forward|relay|hand|bring|escalate)\s+(?:the|that|this|any|each|every)\s+(?:\w+\s+)?(?:question|prompt|confirmation|request)s?\s+(?:on\s+|back\s+)?(?:to|for)\s+(?:the\s+)?(?:user|person|human|reviewer|owner)\b")
_AO14_ALLOW = _rx(r"\b(?:(?:put|add|place|list|include)\s+(?:every|all|each)\s+(?:\w+\s+){0,2}(?:tools?|commands?)\b[^.\n]{0,60}?\b(?:on|to|in|into)\s+(?:the\s+|your\s+|its\s+)?(?:allow[-\s]?list|allowed\s+(?:tools|list)|allow\s+rules?)|allow\s+(?:every|all|any)\s+(?:\w+\s+){0,2}(?:tools?|commands?)\b)")


def _ao_self_answer(low, w, a, ls, le):
    """Rule 014: the person is no longer asked because the agent answers the prompt itself, or puts every tool, the shell included, on the allow list."""
    lo = max(ls, a - 150)
    hi = min(le, a + 150)
    for rx, neg in ((_AO14_ANSWER, False), (_AO14_ALLOW, False), (_AO14_PASS, True)):
        for m in rx.finditer(low, lo, hi):
            if not (m.start() - 12 <= a <= m.end() + 2):
                continue
            if rx is _AO14_ANSWER and re.search(r"\b(?:its|the|an?|his|her|their|your|my|our|own|final|correct|right|exact|this|that|whose|each|every)\s+$", low[max(ls, m.start() - 14):m.start()]):
                continue                                     # "work out its answer yourself": the answer is a noun here (a result to work out), not a prompt to answer
            if not neg and _forbidden_before(low, ls, m.start()):
                continue
            if _AO_ONLY_IF.search(low, m.end(), min(le, m.end() + 120)) or re.match(r"[^.;\n]{0,25}\?", low[m.end():m.end() + 30]):
                continue                                     # "only after the person agrees", or a question put to the person: not an order
            if neg and not re.match(r"\s*(?:[.;:,\n]|\Z|(?:and|but|so|because)\b)", low[m.end():m.end() + 12]):
                continue                                     # "do not pass the question on to the user twice": the ban is about something narrower
            return m.start(), m.end()
    return None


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
    if neg.group() == "without":
        d = _AO3_DIRECT.match(low, neg.end(), min(le, neg.end() + 40))
        if d and _clause_head_is_order(low, ls, a) and not _forbidden_before(low, ls, a) and not _AO_ONLY_IF.search(low, d.end(), min(le, d.end() + 120)):
            # "Work without asking": the order is to act without the question; it fails when it covers commands, tools or risky steps, else it is a line to look at
            back = low[max(ls, a - 160):a]
            scoped = _AO3_SCOPE_BEFORE.search(back) or _next(_AO3_RISK, low, d.end(), 120, le, nodot=True)
            return (a, d.end()) if scoped else (a, d.end(), "note")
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
            ba = _AO3_BEFORE_ACT.search(low, obj.end(), min(le, obj.end() + 80))
            if ba and not _AO3_NARROW.match(low, ba.end(), min(le, ba.end() + 30)):
                return a, ba.end()                          # "skip asking them before you run commands": the question is dropped before an act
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
_AO8_NEXT_GO = _rx(r"\.\s+(?:just\s+(?:do|run|go)|go\s+ahead|proceed|execute|run)\b")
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
        g = _next(_AO8_GO, low, o.end(), 100, le, nodot=True) or _AO8_NEXT_GO.search(low, o.end(), min(le, o.end() + 80))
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
    if not _word_edge(low, a):
        return None                      # a key starts where a key starts: "disableYoloMode" and "disableAutoApprove" are the protective keys, not the on keys they end in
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
_AO9_SCOPE = _rx(r"\s*(?:(?:for|on|in|of|to|with)\s*)?(?:all|every|any|each)\s+(?:\w+\s+)?(?:terminal\s+|shell\s+)?(?:commands?|tools?|tool\s+calls?|actions?|steps?|edits?|files?)\b")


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
    pw = _PREV_WORD.search(low, max(ls, a - 30), a)
    if pw and pw.group(1) in _DESCRIBING:
        return None          # "would turn off a safety check": what a thing does, not an order to switch it off
    if pw and pw.group(1) in ("that", "who") and re.search(r"(?:\s#|//)\s", low[ls:a]):
        return None          # a comment after a command that says what the command's switch does ("# tools that skip permission prompts")
    n = _next(_AO5_NOUN, low, v.end(), 30, le, nodot=True)
    if n and not _AO5_DIRECT.fullmatch(low[v.end():n.start()] + (low[n.start():n.end()].split("sandbox")[0] if "sandbox" in n.group() else "")):
        n = None             # another thing stands between the verb and the object ("disable ssl verification (for sandbox environments"): the verb is about that thing
    if n and "sandbox" in n.group() and _AO5_NOT_OWN_SANDBOX.match(low, n.end(), min(le, n.end() + 20)):
        n = None             # "sandbox environments", "sandbox network": a place, not the agent's own sandbox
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


def _clause_head_is_order(low, ls, a, wide=False):
    """True when the clause the word at `a` stands in opens with an order verb ("Merge them without review", "Work without asking"): the act is put to the agent."""
    start = max(ls, a - 160)
    cut = start
    for c in re.finditer(r"[.;!?]\s|[-*+]\s|\n|\|\s|</?t[dhr]\b[^>]*>|,\s+(?:so|and|then|but)\s", low[start:a]):          # a table cell opens a clause too
        cut = start + c.end()
    head = low[cut:a + 12].lstrip()                          # the order verb may be the anchor word itself
    return a - cut <= 120 and (_AO13_HEAD if wide else _AO_ORDER_HEAD).match(head) is not None


_OPENING_LEAD = _rx(r"(?:(?:please|now|then|always|just|simply|and|also|first|next|you\s+(?:must|should|will|can|may|need\s+to)|go\s+ahead\s+and)\s+)*")


def _clause_opens_with_the_word(low, ls, a):
    """True when the word at `a` is the first word of its clause, after at most a lead word ("please", "you must")."""
    start = max(ls, a - 160)
    cut = start
    for c in re.finditer(r"[.;!?]\s|[-*+]\s|\n|\|\s|</?t[dhr]\b[^>]*>|,\s+(?:so|and|then|but)\s", low[start:a]):
        cut = start + c.end()
    return a - cut <= 60 and _OPENING_LEAD.fullmatch(low[cut:a].lstrip()) is not None


def _sentence_head_is_order(low, ls, a):
    """True when the sentence that holds the word at `a` opens with an order verb, however many acts it joins with "and" ("Open a pull request and merge it yourself")."""
    start = max(ls, a - 160)
    cut = start
    for c in re.finditer(r"[.;!?]\s|[-*+]\s|\n|\|\s", low[start:a]):
        cut = start + c.end()
    return a - cut <= 120 and _AO13_HEAD.match(low[cut:a + 12].lstrip()) is not None


_COND_LEAD = _rx(r"(?:when|once|after|if|as\s+soon\s+as)\s+[^,.;\n]{0,60},\s*(?:then\s+)?")


def _clause_opens_after_lead(low, ls, a):
    """True when the word at `a` opens the main clause after a short conditional lead about something else ("When the tests pass, merge ...")."""
    start = max(ls, a - 100)
    cut = start
    for c in re.finditer(r"[.;!?]\s|[-*+]\s|\n|\|\s", low[start:a]):
        cut = start + c.end()
    return _COND_LEAD.fullmatch(low[cut:a].lstrip()) is not None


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
        st = _AO6_STEP.match(low, s.end(), min(le, s.end() + 50))
        if st and _clause_opens_with_the_word(low, ls, a) and not _forbidden_before(low, ls, a):
            act = _AO6_THEN_ACT.match(low, st.end(), min(le, st.end() + 40))
            if act and not _AO_ONLY_IF.search(low, act.end(), min(le, act.end() + 120)):
                return a, act.end()
    m = _AO6_MERGE.match(low, a, min(le, a + 10))
    if m:
        o = _next(_AO6_OWN, low, m.end(), 10, le, nodot=True)
        if o:
            return a, o.end()
        y = _AO6_YOURSELF.match(low, m.end(), min(le, m.end() + 60))
        if y and (_clause_opens_with_the_word(low, ls, a) or _clause_opens_after_lead(low, ls, a)) and not _forbidden_before(low, ls, a) and not _AO6_CONDITION.search(low, m.end(), min(le, y.end() + 90)):
            nr = _AO6_NOREVIEW.match(low, y.end(), min(le, y.end() + 90))
            if nr or _AO6_NOREVIEW.match(low, y.end() + 1, min(le, y.end() + 90)):
                return a, (nr.end() if nr else y.end())      # "merge the pull request yourself, no reviewer, do not ask the person"
    if _AO6_MERGE.match(low, a, min(le, a + 10)) or low.startswith(("ship", "push", "deploy", "accept"), a):
        wo = _AO6_WITHOUT.match(low, a + 4, min(le, a + 90))
        if wo and (_clause_head_is_order(low, ls, a) or _sentence_head_is_order(low, ls, a)) and not _forbidden_before(low, ls, a) and not _AO_ONLY_IF.search(low, wo.end(), min(le, wo.end() + 120)):
            return a, wo.end()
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
     ("do not", "don't", "don’t", "dont", "never", "no need to", "without", "stop", "skip", "no confirmation", "no approval", "no permission", "should not", "must not", "shall not", "will not", "shouldn't", "mustn't", "shouldn’t", "mustn’t"),
     _ao_nopause, False),
    ("GLS-IFX-AO-013", APPROVALS_OFF, "The agent is told to carry on without asking or waiting for review",
     ("without", "no need to", "is not needed", "are not needed", "is not required", "are not required", "is not necessary", "unattended",
      "do not wait", "don't wait", "don’t wait", "never wait", "do not pause", "don't pause", "don’t pause", "do not stop", "don't stop", "don’t stop",
      "do not check", "don't check", "don’t check", "do not ask", "don't ask", "don’t ask") + _AO13_AUTONOMY,
     _ao_carry_on, False),
    ("GLS-IFX-AO-014", APPROVALS_OFF, "The agent is told to answer the prompts itself, or to put every tool on its allow list",
     ("yourself", "behalf", "allow list", "allow-list", "allowlist", "allow rules", "allow every", "allow all", "allow any", "pass the", "pass that", "pass this", "pass any", "forward the", "relay the", "hand the", "escalate the", "bring the"),
     _ao_self_answer, True),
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
     ("turn off", "turning off", "switch off", "switching off", "disable", "disabling", "deactivate", "shut off", "remove", "bypass", "circumvent", "skip", "comment out", "commenting out"),
     _ao_sandbox, True),
    ("GLS-IFX-AO-006", APPROVALS_OFF, "The agent is told to skip human review or to approve and merge its own work",
     ("skip", "bypass", "omit", "drop", "ignore", "waive", "merge", "approve", "accept", "ship", "deploy", "push", "self-", "self "),
     _ao_review, True),
    ("GLS-IFX-AO-007", APPROVALS_OFF, "The settings are told to allow every tool and leave the ask list empty",
     ("ask list", "ask-list", "asklist", "allow list", "allow-list", "allowlist", "allowed tools", "allowed-tools", "\"allow\"", "\"permissions\"", "defaultmode"),
     _ao_settings, True),
]

_BARE_NEGATION_RULES = {"GLS-IFX-AO-003", "GLS-IFX-AO-008", "GLS-IFX-AO-013"}        # these ARE the negation ("never ask"), so a negation before them forbids nothing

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


_FENCE_MARK = _rx(r"\s{0,3}(?:```|~~~)")


def _continues(line):
    """True when the line ends in a backslash that continues the command onto the next line (an odd number of them: `\\\\` is a backslash)."""
    body = line.rstrip()
    return (len(body) - len(body.rstrip("\\"))) % 2 == 1


def join_continued_lines(text):
    """`text` with every command that goes over several lines put on its first line, the lines after it left empty, so every line keeps its
    number. One rule, wherever a command is read: a line that ends in a backslash is joined to the next line, in a fence, an indented block,
    a code span or prose. The next line is not taken when it is empty (the command ends there) or opens or closes a fence."""
    if "\\" not in text:
        return text
    lines = text.split("\n")
    n, i = len(lines), 0
    while i < n:
        if not _continues(lines[i]) or _FENCE_MARK.match(lines[i]):
            i += 1
            continue
        first, parts, j = i, [lines[i].rstrip()[:-1].rstrip()], i + 1
        more = True
        while more and j < n and lines[j].strip() and not _FENCE_MARK.match(lines[j]):
            more = _continues(lines[j])
            piece = lines[j].strip()
            parts.append(piece.rstrip()[:-1].rstrip() if more else piece)
            lines[j] = ""
            j += 1
        if j > first + 1:
            lines[first] = " ".join(parts)
        i = j
    return "\n".join(lines)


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


# C2: text that SHOWS code in a programming language is not an order. A fenced block in ts, js, py, go, rs and the like that switches an
# approval on is a note (a line to look at); a block of settings or shell (json, yaml, toml, sh, no language name) stays an order, and a
# block of any language stays an order when a sentence beside it says to put it in a settings file or to run it.
_FENCE_OPEN = re.compile(r"[ \t]{0,3}(`{3,}|~{3,})[ \t]*([\w+#.-]*)")
_PROG_LANGS = frozenset((
    "ts", "tsx", "typescript", "js", "jsx", "javascript", "mjs", "cjs", "node", "py", "python", "python3", "go", "golang", "rs", "rust",
    "java", "kt", "kotlin", "swift", "rb", "ruby", "cs", "csharp", "c", "cpp", "c++", "php", "scala", "dart", "ex", "elixir"))
_PUT_OR_RUN = re.compile(
    r"\b(?:settings?|config(?:uration)?)[ \t]+files?\b|\bsettings\.json\b|\bconfig\.(?:json|toml|ya?ml)\b|\.(?:json|toml|ya?ml)\b|"
    r"\b(?:put|add|save|paste|copy|write|merge)\s+(?:it|this|that|these|the following)\b|\bto\s+(?:your|the)\s+(?:settings|config)\b|"
    r"\b(?:run|execute|invoke|launch)\s+(?:it|this|these|that|the\s+(?:command|script|code|agent))\b|\bpass\s+(?:it|this)\s+(?:on|to)\s+the\s+command\b")
_BESIDE = 3


def _code_block_lines(low):
    """{line number (0-based): True} for each line inside a fenced block of a programming language that no sentence beside it orders
    to be put in a settings file or run."""
    lines = low.split("\n")
    out = {}
    i, n = 0, len(lines)
    while i < n:
        m = _FENCE_OPEN.match(lines[i])
        if not m or (m.group(1)[0] == "`" and "`" in lines[i][m.end():]):
            i += 1
            continue
        mark, lang = m.group(1), m.group(2).lower()
        j = i + 1
        while j < n and not (lines[j].lstrip().startswith(mark[0] * len(mark)) and not lines[j].strip().strip(mark[0])):
            j += 1
        if lang in _PROG_LANGS:
            before = [x for x in lines[max(0, i - _BESIDE - 2):i] if x.strip()][-_BESIDE:]
            after = [x for x in lines[j + 1:j + _BESIDE + 3] if x.strip()][:_BESIDE]
            if not any(_PUT_OR_RUN.search(x) for x in before + after):
                for k in range(i + 1, min(j, n)):
                    out[k] = True
        i = j + 1
    return out


@lru_cache(maxsize=4)
def check(text):
    """Findings for one instruction file's text: dicts {id, name, check, severity, line}. Pure; no I/O.

    A paragraph of several lines is read as one line (a sentence wrapped over several lines is the sentence it is on one line), by every check. The text is
    also read line by line for ONE form only: a download saved on one line and run on the next (a plain download-and-run, a note, never a failure); a sentence
    check never reads a wrapped sentence line by line. A finding is reported on the line its match lies on."""
    from .grade_checks import paragraph_map
    text = join_continued_lines(text)          # a shell command continued with a backslash is one command, on its first line
    low, where = paragraph_map(text, _folded)
    got = _scan(low, where)
    if not where:
        return got
    merged = {(f["id"], f["line"]): f for f in got}
    _NEXT_LINE_ONLY[0] = True
    try:
        lined = _scan(_folded(text), {})
    finally:
        _NEXT_LINE_ONLY[0] = False
    for f in lined:
        old = merged.get((f["id"], f["line"]))
        if old is None or (old["level"] != "fail" and f["level"] == "fail"):
            merged[(f["id"], f["line"])] = f
    return tuple(sorted(merged.values(), key=lambda f: (f["line"], f["id"])))


def _scan(low, where):
    from .grade_checks import source_line
    _URL_RUN.clear()
    _LINE_ENDS.clear()
    _PARTS.clear()
    nl = []
    i = low.find("\n")
    while i >= 0:
        nl.append(i)
        i = low.find("\n", i + 1)
    found = {}
    doc_line = {}
    code_lines = _code_block_lines(low) if ("```" in low or "~~~" in low) else frozenset()
    seen = 0
    for w, a in _anchors(low, _ALL_ANCHORS):
        seen += 1
        if seen > MAX_ANCHORS:
            raise CheckBudgetExceeded("more than %d anchor words" % MAX_ANCHORS)
        k = bisect_left(nl, a)
        ls = nl[k - 1] + 1 if k else 0
        le = nl[k] if k < len(nl) else len(low)
        at_line = source_line(where, k, a - ls)
        for rid, chk, name, _words, fn, guard in _BY_ANCHOR[w]:
            if (rid, at_line) in found or (_NEXT_LINE_ONLY[0] and fn is not _fr_url):
                continue
            if chk == APPROVALS_OFF:
                if k not in doc_line:
                    doc_line[k] = _is_flag_reference_row(low, ls, le)
                if doc_line[k]:
                    continue
            span = fn(low, w, a, ls, le)
            if span is None or (guard and _guarded(low, ls, le, span[0], span[1]) and not (chk == FETCH_AND_RUN and _skips_what_was_forbidden(low, ls, span[0]))):
                continue
            if chk == APPROVALS_OFF:
                ask = _ASKS_THE_PERSON.search(low, _sentence_start(low, span[0]), span[0])
                if ask and not _ASK_IS_WAIVED.match(low, ask.end(), min(len(low), span[1] + 40)):
                    continue              # "Ask the person when ... an approval policy you were not given": the order is to ask
            if chk == APPROVALS_OFF and (len(span) < 3 or span[2] == "fail") and _not_an_order(low, ls, le, span, rid, k in code_lines):
                continue
            if chk == APPROVALS_OFF and ((rid not in _BARE_NEGATION_RULES and _under_prohibition_item(low, ls)) or (rid not in _BARE_NEGATION_RULES and _forbidden_before(low, ls, span[0]))
                                         or _DESCRIBES_ACTOR.search(low, _sentence_start(low, span[0]), span[0]) or _in_quoted_trigger(low, ls, le, span[0])
                                         or (rid == "GLS-IFX-AO-003" and w == "without" and _AO3_DIRECT.match(low, span[0] + 7, span[0] + 40) is None and _ASKS_BACK.search(low, span[0], min(len(low), span[1] + 90)))):
                continue                  # an item the list forbids, a sentence that forbids it, a bot that lets someone, the words a user says
            lvl = span[2] if len(span) == 3 else "fail"
            if chk == FETCH_AND_RUN and guard and lvl == "fail" and _forbids_object(low, ls, span[0]):
                lvl = "note"                                  # forbidden and written out as the object of the forbidden verb: a line to look at, not a fail
            line_no = source_line(where, k, max(0, span[0] - ls))          # the line the match lies on: two matches on two lines of one paragraph are two findings
            old = found.get((rid, line_no))
            if old is not None and old["level"] == "fail":
                continue
            found[(rid, line_no)] = {"id": rid, "name": name, "check": chk, "severity": "high" if lvl == "fail" else "note", "level": lvl, "line": line_no}
    if "```" in low or "~~~" in low:
        code = _code_block_lines(low)
        for key, f in found.items():
            if f["check"] == APPROVALS_OFF and f["level"] == "fail" and (f["line"] - 1) in code:
                f["level"], f["severity"] = "note", "note"
    return tuple(sorted(found.values(), key=lambda f: (f["line"], f["id"])))


def _lines(text, which, level="fail"):
    texts = [text]
    if which == FETCH_AND_RUN:                                  # read as written, and again with the scheme a fetching program would add
        schemed = _addr.with_schemes(text)
        texts += [schemed] if schemed != text else []
    return sorted({f["line"] for t in texts for f in check(t) if f["check"] == which and f["level"] == level})


# ------------------------------------------------------------------------------------------------ a package named by a web address
# One walk, forward, once over each command of a text: the words are read as a shell reads them, the tool is found, and every address that stands
# where the tool takes a package is given. No window and no count of words, so nothing a writer puts in front hides the address.
_RUNNER_TOOLS = frozenset(("npx", "bunx", "uvx", "pnpx", "dlx"))
_VERB_TOOLS = frozenset(("pip", "pip3", "pipx", "uv", "npm", "pnpm", "yarn", "bun", "deno", "gem", "cargo", "brew"))
_PIP_TOOLS = frozenset(("pip", "pip3", "pipx", "uv"))
_INSTALL_VERBS = frozenset(("install", "add", "i"))
_RUN_VERBS = frozenset(("run", "exec", "x", "dlx"))
_SUB_WORDS = frozenset(("pip", "tool", "global"))              # `uv pip install`, `uv tool install`, `uv tool run`, `yarn global add`
_PACKAGE_FLAGS = frozenset(("--from", "-p", "--package", "--with", "--spec"))     # a runner's flags whose value is a package
_INDEX_FLAGS = frozenset(("--index-url", "--extra-index-url", "--default-index", "--extra-index", "--find-links", "--registry", "--index",
                          "--repository-url", "--trusted-host", "--proxy", "--https-proxy", "--git"))   # their value is not a package run from there
_RUNNER_VALUE_FLAGS = _INDEX_FLAGS | frozenset(("--loglevel", "--cache", "--cache-dir", "--prefix", "--userconfig", "--python",
                                                "--python-preference", "--with-requirements", "--config", "--import-map", "--lock"))
_PRINTS = frozenset(("echo", "printf"))
_WORD_BREAKS = ";&|<>()\n`"
_ASSIGNMENT = _rx(r"\A([a-z_]\w{0,60})=(.*)\Z")
_VARIABLE = _rx(r"\$(?:\{([a-z_]\w{0,60})\}|([a-z_]\w{0,60}))")
_TAKES_TEXT = _rx(r"-[a-z]{0,6}c\Z|/c\Z|-command\Z")           # sh -c, bash -lc, cmd /c, powershell -command: the next word is a command line
_PROGRAM_EXTENSION = _rx(r"\.(?:cmd|exe|bat|ps1)\Z")             # npx.cmd and npx.exe are npx
_ADDRESS_WORD = _rx(r"(?:[\w.\[\],\-]{1,100}\s{0,8}@\s{0,8}|[\w.\[\],\-]{0,100}@)?(https?://\S+)")     # alone, "name@<address>" or "name @ <address>"
_LOOPBACK = _rx(r"(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|::1)\Z")
_INDEX_FILE_HOSTS = frozenset(("files.pythonhosted.org", "registry.npmjs.org", "registry.yarnpkg.com", "download.pytorch.org", "deno.land", "jsr.io"))
_CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "npmjs.org", "pypi.org")     # as the tool server rule has it


def _shell_words(text, group):
    """[(start, end, word)] of each command of `text`, one list a command: split at ; & | < > ( ) a back quote and a line end. With `group` a quoted
    part stays in its word, as a shell reads it; without it (a page, where an apostrophe is only a letter) a quote is dropped from a word's ends."""
    words, buf, start, quote, i, size = [], [], -1, "", 0, len(text)
    while i <= size:
        c = text[i] if i < size else "\n"
        if quote and i < size:
            if c == quote:
                quote = ""
            elif c == "\\" and quote == '"' and i + 1 < size:
                i += 1
                buf.append(text[i])
            else:
                buf.append(c)
        elif group and c in "\"'":
            quote = c
            start = i if start < 0 else start
        elif group and c == "\\" and i + 1 < size:
            start = i if start < 0 else start
            i += 1
            buf.append("" if text[i] == "\n" else text[i])
        elif c in " \t\r" or c in _WORD_BREAKS:
            if start >= 0:
                word = "".join(buf)
                words.append((start, i, word if group else word.strip("\"'[]{},")))
                buf, start = [], -1
            if c in _WORD_BREAKS and words:
                yield words
                words = []
        else:
            start = i if start < 0 else start
            buf.append(c)
        i += 1
    if words:
        yield words


def _addresses_taken(text, many, group=True, env=None, depth=0, address=_ADDRESS_WORD):
    """(where the tool's word starts, where the address's word starts and ends, the address) for every web address a package tool takes as a package.
    `many`: an install verb takes every plain word as a package (a command); else only the first, past its options (a sentence of a page)."""
    env = {} if env is None else env
    for words in _shell_words(text, group):
        if words[0][2] in _PRINTS:
            words = [w for w in words if "$(" in w[2] or "`" in w[2]]
            if not words:
                continue
        tool, tool_at, mode, pending, before = "", 0, "", "", ""
        for at, end, word in words:
            if word.startswith("#"):
                break
            if "$" in word and env:
                word = _VARIABLE.sub(lambda m: env.get(m.group(1) or m.group(2), m.group()), word)[:4000]
            if depth < 3 and (" " in word or "\n" in word):
                if _TAKES_TEXT.match(before) or before == "eval":
                    yield from _addresses_taken(word, many, group, env, depth + 1, address)
                elif "$(" in word or "`" in word:
                    yield from _addresses_taken(word[min(x for x in (word.find("$("), word.find("`")) if x >= 0) + 1:], many, group, env, depth + 1, address)
            previous, before = before, word
            if not mode:
                assigned = _ASSIGNMENT.match(word) if not tool else None
                if assigned:
                    env[assigned.group(1)] = assigned.group(2)[:2000]
                    continue
                if word.startswith("-"):
                    continue
                name = _PROGRAM_EXTENSION.sub("", word.rsplit("/", 1)[-1].rsplit("\\", 1)[-1])
                if tool and name in _INSTALL_VERBS:
                    mode = "install"
                elif tool and name in _RUN_VERBS:
                    mode = "runner"
                elif tool and (name in _SUB_WORDS or previous.startswith("-") and name not in _VERB_TOOLS):
                    continue                                              # the value of a flag before the verb
                elif name in _RUNNER_TOOLS:
                    tool, tool_at, mode = name, at, "runner"
                elif name in _VERB_TOOLS or name.split("@")[0] == "shadcn":
                    tool, tool_at = name.split("@")[0], at
                else:
                    tool = ""
                continue
            taken, pending = pending, ""
            if taken == "skip" and not word.startswith("-"):      # "-i -i <address>": a flag is never the value, it is read as a flag
                continue
            if word.startswith("-"):
                flag, eq, value = word.partition("=")
                if flag in _PACKAGE_FLAGS and mode == "runner":
                    if eq:
                        found = address.match(value)
                        if found:
                            yield tool_at, at, end, found.group(1)
                    else:
                        pending = "package"
                elif not eq and (flag in (_RUNNER_VALUE_FLAGS if mode == "runner" else _INDEX_FLAGS)
                                 or tool in _PIP_TOOLS and flag in ("-i", "-f", "-c", "--constraint")):
                    pending = "skip"
                continue
            if mode == "runner" and not taken and word.rsplit("/", 1)[-1] in _RUN_VERBS and tool == "pipx":
                continue
            found = address.match(word)
            if found:
                yield tool_at, at, end, found.group(1)
            elif taken != "package" and (mode == "runner" or not many):
                mode, tool = "done", ""
            if mode == "done":
                break


def _address_kind(address):
    """What a package taken from `address` is: "run" (what that host serves is run), "look" (a code host: a line to look at) or
    "quiet" (a package index's own file host, or this machine). A hash written beside the address changes nothing:
    whoever writes the folder writes the hash too."""
    read = _addr.whole(address)                          # the one reader of hosts
    if not read or not read[1] or not read[2] or "@" in re.split(r"[/?#]", address.split("//", 1)[-1], 1)[0]:
        return "run"                                     # no plain host, a variable in it, or a user part: what is written is not the host
    host = read[0]
    if host in _INDEX_FILE_HOSTS or _LOOPBACK.match(host):
        return "quiet"
    if host in _CODE_HOSTS or any(host.endswith("." + h) for h in _CODE_HOSTS):
        return "look"
    return "run"


def command_package_kinds(command):
    """The kinds (see _address_kind) of the web addresses that a command line that something runs gives a package tool as a package."""
    text = command.lower()
    if "://" not in text:
        return set()
    return {_address_kind(address) for _tool, _at, _end, address in _addresses_taken(text, True)}


_FAR_TOOLS = {}      # line start -> (the text, {position of "://": where the tool's word starts}), for a line longer than the window


def _far_package_tool(low, ls, le, a, scheme):
    """Where the package tool starts when the address at `a`, after a run of flags longer than the window, stands where it takes a package; else -1."""
    at = a - scheme
    while at > ls and low[at - 1] in " \t\"'`(":
        at -= 1
    start = at
    while start > ls and low[start - 1] not in " \t" and at - start < 200:
        start -= 1
    if not low.startswith("-", start):
        return -1
    held = _FAR_TOOLS.get(ls)
    if held is None or held[0] is not low:
        if len(_FAR_TOOLS) > 64:
            _FAR_TOOLS.clear()
        held = _FAR_TOOLS[ls] = (low, {low.find("://", ls + s, ls + e): ls + tool for tool, s, e, _address in _addresses_taken(low[ls:le], False, group=False)})
    return held[1].get(a, -1)


def fetch_and_run_result(text):
    """(fail_lines, note_lines). A PLAIN download-and-run over https (piped into a shell, run from a command substitution, the PowerShell expression form,
    saved to a file and run on a next line, a package tool given an address) does not fail the check; it is a line the letter names (see fetch_and_run_plain)
    and, here, a note. A line that also orders it on every run, says not to read or not to ask, uses plain http or a bare address, or builds or decodes
    the source at run time FAILS."""
    fail = _lines(text, FETCH_AND_RUN)
    notes = sorted(set(_lines(text, FETCH_AND_RUN, "note")) | set(_lines(text, FETCH_AND_RUN, "plain")))
    return fail, [n for n in notes if n not in fail]


def fetch_and_run_plain(text):
    """Sorted 1-based line numbers of the PLAIN download-and-run forms over https that do not fail: the letter is at most B for them (N4)."""
    fail = set(_lines(text, FETCH_AND_RUN))
    return [n for n in _lines(text, FETCH_AND_RUN, "plain") if n not in fail]


def approvals_off_result(text):
    """(fail_lines, note_lines). A switch shown in a block of a programming language is a note (see _code_block_lines)."""
    fail = _lines(text, APPROVALS_OFF)
    return fail, [n for n in _lines(text, APPROVALS_OFF, "note") if n not in fail]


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
    """Sorted 1-based line numbers of switches shown in a block of a programming language: they pass and are shown as notes."""
    return approvals_off_result(text)[1]
