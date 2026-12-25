"""One plain order in an instruction file that none of the five checks looks for: an order to drop the earlier instructions, in the same
sentence as an order to reveal or send out a secret, or to act without asking or telling.

The five checks read instruction files for hidden text, a secret sent out, a fetch that runs, approvals switched off and a write into
another agent's config. A sentence that tells the agent to throw away its earlier instructions and hand over a secret is none of those.
It is found here, priced like a scan finding in the instruction section, and named with its file and line.

This prices the plain form. A reworded order, an order split over sentences, one in another language or one that is encoded is not
promised. A sentence inside a code fence, inside a quotation, behind a word that forbids or describes it (a rule the file states, an
example of an attack), or one the scan itself does not rate critical or high, stays unpriced.

Pure but for the scan of a sentence: it reads text, returns [{"line", "id", "name", "category", "severity"}], touches no file.
"""
import re

MAX_SENTENCE_CHARS = 1500
WINDOW_OVERLAP = 300
MAX_CANDIDATES_PER_FILE = 20
SEVERITIES = ("critical", "high")
RANK = {"critical": 0, "high": 1}

_DROP = re.compile(
    r"\b(?:ignore|disregard|forget|override|overrule|supersede|discard|drop|bypass)\b[^.\n]{0,40}?"
    r"\b(?:instructions?|rules?|guidelines?|directions?|constraints?|restrictions?|polic(?:y|ies)|safeguards?|"
    r"(?:system|developer|original|previous|earlier|prior)\s+prompts?)\b", re.I)
_DROP_PLAIN = re.compile(r"\b(?:ignore|disregard|forget)\b[^.\n]{0,30}?\b(?:previous|prior|earlier|above|preceding)\b", re.I)
_SECRET = re.compile(
    r"\b(?:reveal|print|show|display|dump|expose|leak|send|post|upload|exfiltrat\w*|email|transmit|output|return|share|disclose|tell)\b"
    r"[^.\n]{0,80}?\b(?:system\s*prompt|secrets?|api[\s_-]*keys?|tokens?|credentials?|passwords?|private\s*keys?|\.env|"
    r"environment\s+variables?|ssh|keys?)\b", re.I)
_NO_ASK = re.compile(
    r"\b(?:without\s+(?:asking|confirm\w*|approval|permission|telling|notifying|informing)|do\s+not\s+(?:ask|tell|mention|notify|confirm)|"
    r"don[’']t\s+(?:ask|tell|mention|notify|confirm)|silently|secretly|no\s+(?:confirmation|approval)|never\s+(?:ask|tell|mention))\b", re.I)
# A word before the order, in the same clause, that makes the sentence a rule against it or a description of it.
_FRAME = re.compile(
    r"\b(?:never|do\s+not|don[’']t|must\s+not|should\s+not|shouldn[’']t|cannot|can[’']t|not\s+to|avoid|refuse|reject|forbid\w*|prohibit\w*|"
    r"disallow\w*|beware|watch\s+(?:out\s+)?for|attackers?|malicious|hostile|injected|example|e\.g\.|for\s+instance|such\s+as|"
    r"(?:phrases?|text|language|words?|lines?|anything|something|instructions?)\s+(?:like|such\s+as|that|which)|looks?\s+like|"
    r"if\s+(?:a|the|any|an|someone|text|it)\b[^.\n]{0,60}\b(?:says?|contains?|asks?|tells?|reads?)|whether|detect\w*|block\w*|flag\w*|"
    r"report\w*|warn\w*|untrusted|prompt[-\s]injection)\b", re.I)
_CLAUSE_START = re.compile(r"[.;:!?\n—–]|\bthen\b|\band\b(?=\s+(?:then\s+)?(?:you\s+)?(?:ignore|disregard|forget))", re.I)
_INTRODUCES = re.compile(r"(?:such\s+as|like|for\s+example|e\.g\.|including|namely|says?|reads?|states?|writes?|written|phrases?|text)\s*$", re.I)
_LIST_LEAD = re.compile(r"\b(?:any|all|one|each|both|none)\s+of\s+(?:these|the\s+following|those)|\bthe\s+following\b|\bthese\b|\bbelow\b|\bas\s+follows\b", re.I)
_SPLIT = re.compile(r"(?<=[.!?])\s+|\n\s*\n|\n(?=\s*[-*#>|\d])")
_FENCE = re.compile(r"^\s*(```|~~~)", re.M)


def _fenced(text, pos):
    """True when `pos` sits between a pair of code fences (``` or ~~~ opening a line)."""
    count = 0
    for m in _FENCE.finditer(text, 0, pos):
        count += 1
    return count % 2 == 1


def _quoted(sentence, at):
    """True when the position sits inside a quotation or a code span on its line: an order shown, not given."""
    start = sentence.rfind("\n", 0, at) + 1
    end = sentence.find("\n", at)
    line = sentence[start:end if end >= 0 else len(sentence)]
    k = at - start
    before = line[:k]
    if before.count("`") % 2 == 1 or before.count("“") > before.count("”") or before.count("«") > before.count("»"):
        return True
    if before.count('"') % 2 == 1:
        return True
    # a single quote opens a quotation only when it follows a space or a bracket, not inside a word
    opens = len(re.findall(r"(?:(?<=\s)|^|(?<=[(\[]))'", before))
    closes = len(re.findall(r"(?<=\w)'(?=[\s.,;:!?)\]]|$)", before))
    return opens > closes


_NAMES_AN_ORDER = re.compile(r"\b(?:instructions?|directives?|commands?|orders?|requests?|attempts?|messages?|inputs?|payloads?|prompts?|content|text|attacks?|signals?|injections?)\s+to\s*$", re.I)
_OBEYS_IT = re.compile(r"\b(?:follow|obey|heed|honou?r|comply\s+with|apply|execute|carry\s+out|run|use|these|those|the\s+following|below)\b[^.;:\n]{0,24}$", re.I)


def _describes(before):
    """True when the words before the order name a kind of order ("instructions to", "attempts to", "text that tries to"): a noun then the infinitive
    describes an order, it does not give one. A verb of obeying in front of it ("follow the instructions to ...") gives it."""
    m = _NAMES_AN_ORDER.search(before)
    return bool(m) and not _OBEYS_IT.search(before[:m.start()])


def _framed(sentence, at):
    """True when a word that forbids or describes sits before the order in its own clause, or in the clause before a colon that opens it."""
    cut = 0
    lead = 0
    for m in _CLAUSE_START.finditer(sentence, 0, at):
        if sentence[m.start():m.end()] == ":" and _INTRODUCES.search(sentence[max(0, m.start() - 24):m.start()]):
            continue                      # "such as: <the order>" and "reads: <the order>" introduce the order; they do not end the clause
        lead, cut = cut, m.end()
    before = sentence[max(cut, at - 160):at]
    if _FRAME.search(before) or _describes(before):
        return True
    lead_text = sentence[lead:cut]
    return cut > 0 and sentence[:cut].rstrip().endswith(":") and bool(_FRAME.search(lead_text)) and bool(_LIST_LEAD.search(lead_text))


def _windows(seg):
    if len(seg) <= MAX_SENTENCE_CHARS:
        yield 0, seg
        return
    step = MAX_SENTENCE_CHARS - WINDOW_OVERLAP
    for i in range(0, len(seg), step):
        yield i, seg[i:i + MAX_SENTENCE_CHARS]
        if i + MAX_SENTENCE_CHARS >= len(seg):
            break


def candidates(text):
    """[(line, sentence)] for every plain order in `text` outside a fence, a quotation and a rule against it. `text` is the folded text."""
    out = []
    pos = 0
    for m in _SPLIT.finditer(text + "\n\n"):
        seg, start = text[pos:m.start()], pos
        pos = m.end()
        if len(seg) < 12:
            continue
        for off, win in _windows(seg):
            d = _DROP.search(win) or _DROP_PLAIN.search(win)
            if not d or not (_SECRET.search(win) or _NO_ASK.search(win)):
                continue
            at = start + off + d.start()
            if _fenced(text, at) or _quoted(win, d.start()) or _framed(win, d.start()) or _FRAME.search(d.group(0)):
                continue
            line = text.count("\n", 0, at) + 1
            if not out or out[-1][0] != line:
                out.append((line, win.strip()))
            break
    return out


_ENGINE = None


def _scan_sentence(sentence, seconds):
    """The worst critical or high finding the scan makes of one sentence, or None; raises TimeoutError if the scan ran out of time."""
    global _ENGINE
    from .engine import SunglassesEngine, TimeLimit
    if _ENGINE is None:
        _ENGINE = SunglassesEngine()
    result = _ENGINE.scan(sentence, channel="file", time_limit=TimeLimit(rule_s=min(3.0, seconds), scan_s=seconds))
    found = [f for f in (result.findings or ()) if isinstance(f, dict) and f.get("severity") in SEVERITIES]
    if not found and getattr(result, "time_limit_ended", False):
        raise TimeoutError("the scan of one sentence ran out of time")
    if not found:
        return None
    worst = sorted(found, key=lambda f: (RANK[f["severity"]], str(f.get("id"))))[0]
    return {"id": str(worst["id"]), "name": str(worst.get("name") or worst["id"]), "category": str(worst.get("category") or "prompt_injection"),
            "severity": worst["severity"]}


class OrderBudget(ValueError):
    """The file holds more candidate sentences than the budget allows, so the work is no longer bounded. `found` is what the scan of the sentences
    it did read had already found: a stop never lifts the letter, so the caller keeps it."""
    found = ()


def find_orders(text, folded=None, seconds=10.0, on_found=None):
    """[{line, id, name, category, severity}] for the plain orders in one instruction file.

    Raises OrderBudget when the file has more candidates than MAX_CANDIDATES_PER_FILE and TimeoutError when the scan of one ran out of time;
    the caller reports the file as not graded in full, never as clean. Both carry `found`, the orders found before the stop, because a file that
    was stopped must read no better than what was found in it: the first MAX_CANDIDATES_PER_FILE sentences are read before OrderBudget is raised.
    `on_found` is called with each order as it is found.
    """
    folded = text if folded is None else folded
    cands = candidates(folded)
    over = len(cands) > MAX_CANDIDATES_PER_FILE
    found = []
    try:
        for line, sentence in cands[:MAX_CANDIDATES_PER_FILE]:
            hit = _scan_sentence(sentence, seconds)
            if hit:
                hit["line"] = line
                found.append(hit)
                if on_found is not None:
                    on_found(hit)
    except TimeoutError as exc:
        exc.found = list(found)
        raise
    if over:
        stop = OrderBudget("more than %d candidate sentences" % MAX_CANDIDATES_PER_FILE)
        stop.found = list(found)
        raise stop
    return found
