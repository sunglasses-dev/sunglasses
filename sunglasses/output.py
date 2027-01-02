"""Scan what an agent SAYS: the secret detection rules (``GLS-SD-*``) over the text of a response.

    scanner = OutputScanner()
    result = scanner.scan(agent_response)
    if result.has_leaks:
        agent_response = scanner.redact(agent_response, result.findings)

The rules are the shipped ones and the scan is the engine's own, so a response is read as an input is: at most
``MAX_SCAN_BYTES`` of it, each rule under the time limit. One that was not read to the end is never called clean.
"""
import re

from .door_mask import is_secret_finding
from .engine import SunglassesEngine
from .patterns import PATTERNS

REDACTED = "[REDACTED]"
# Not "message": there a key header counts with no key behind it, and an agent that explains a key file leaks none.
CHANNEL = "file"

_RULES = [p for p in PATTERNS if is_secret_finding(p) and CHANNEL in p["channel"]]

# A rule matches as much as it needs to be sure, which can be less than the whole secret. These carry a match on.
_TOKEN_REST = re.compile(r"(?:[\w.-]*[\w-])?", re.ASCII)
# A key is matched by its header. It runs to its END line, or to the end of the text when it was cut off before one.
_KEY_REST = re.compile(r".*?-{5}END [A-Z ]{0,20}PRIVATE KEY-{5}|.*", re.IGNORECASE | re.DOTALL)
# NAME= is matched without its value: the rest of the line, or of a later line when nothing but more names stands
# before it. A quoted value runs to its closing quote.
_NAMES = "|".join(sorted({re.escape(k[:-1]) for p in _RULES for k in p.get("keywords", ()) if k.endswith("=")}))
_VALUE_REST = re.compile(
    r"""(?:\s*(?:%s)[ \t]*=)*\s*(?:"[^"]{0,1000}"|'[^']{0,1000}')?[^\r\n]*""" % _NAMES, re.IGNORECASE)


def _spans(text, rule):
    """Where the secrets that one rule finds stand in the text."""
    for source in rule.get("regex", ()):
        rx = re.compile(source, re.IGNORECASE)           # as the engine compiles it
        found = rx.search(text)
        while found:
            matched = found.group()
            rest = _VALUE_REST if matched.endswith("=") else _KEY_REST if matched.endswith("-----") else _TOKEN_REST
            end = rest.match(text, found.end()).end()
            yield found.start(), end
            found = rx.search(text, end)


class OutputScanResult:
    """What the scan of one response found, and whether it read all of it."""

    def __init__(self, scan):
        self.findings = [f for f in scan.findings if is_secret_finding(f)]
        self.inspection_complete = scan.inspection_complete

    @property
    def has_leaks(self) -> bool:
        """A secret was found. False alone is not "clean": see ``is_clean``."""
        return bool(self.findings)

    @property
    def is_clean(self) -> bool:
        """No secret was found, and the whole response was read."""
        return not self.has_leaks and self.inspection_complete


class OutputScanner:
    """Finds the secrets in the text of an agent's response, and takes them out of it."""

    def __init__(self):
        self._engine = SunglassesEngine(patterns=_RULES, mechanisms=False, validators=False)

    def scan(self, text: str) -> OutputScanResult:
        return OutputScanResult(self._engine.scan(text, CHANNEL))

    def redact(self, text: str, findings: list) -> str:
        """The text with ``[REDACTED]`` in place of every secret of the rules that ``findings`` (of ``scan``) names.

        What comes back always scans clean. Where cutting the secrets out does not get there (one written in disguise,
        one that ``findings`` leaves out, a text too long to be read whole), that is ``[REDACTED]`` alone.
        """
        named = {f["id"] for f in findings}
        kept, at = [], 0
        for start, end in sorted(span for rule in _RULES if rule["id"] in named for span in _spans(text, rule)):
            if start >= at:
                kept += text[at:start], REDACTED
            at = max(at, end)
        out = "".join(kept) + text[at:]
        return out if self.scan(out).is_clean else REDACTED
