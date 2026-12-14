"""Sign a report, and check a signed report. The check needs no licence, no key
of ours and no network.

An attested report is the report's own fields plus one top-level member,
`attestation`. That member holds a fixed sentence, the date, the tool and
formula versions, the sha256 of the report without the member, and an Ed25519
signature by a key. The key is the buyer's own receipts key
(`sunglasses receipts init`); no secret of ours ever sits on a buyer machine.

THE SENTENCE. The statement is the whole claim, and it is the one sentence report_date.py gives for the report's own case: a
scan made now on the clock's date, a typed date, a saved scan, or both. `verify` recomputes it from the signed report (its date,
its typed-date flag and its saved-scan flag) and accepts that sentence only; it never accepts a free choice, and it never
accepts the old fixed sentence, which said a scan ran on a date whatever the case was.

WHAT A PASS SAYS. The report's content is what the holder of the key with the
printed fingerprint signed, and the date written inside is the one the signer
put there. Content is every value, every name and the shape of the document;
spacing and the order of keys are not content, so a copy that only changes them
still passes. It does NOT say who holds the key: a pinned
fingerprint (`--key-fp`) shows that the key in the file matches the fingerprint you
supplied, and nothing about who holds that key. It does not say that the date
came from a correct clock, or what sits in files outside the scan's path list; the
report's own known-limits lines say that part. There is no single "valid"
word: the checks print one by one, and a run with no pinned fingerprint ends
with exit code 3, not 0.

Signature bytes = ATTEST_DOMAIN + the canonical encoding of the `attestation`
member without its `signature`. A different domain from receipts and packs, so
a signature made for one is never accepted as another.
"""
from __future__ import annotations

import dataclasses
import datetime
import json
import re

from . import point_order, report_date, signed_json
from .receipts import wire

ATTESTATION_FORMAT = 1
ATTEST_DOMAIN = b"sunglasses-report-attestation/1\x00attestation\x00"
MEMBER = "attestation"
MAX_REPORT_BYTES = 4 * 1024 * 1024

# Spelled from parts so this file never carries the words it forbids.
BANNED_WORDS = ("au" + "dit", "cert" + "ified", "assess" + "ment")

_FIELDS = {"attestation_format", "statement", "date", "tool_version", "formula_version",
           "report_digest", "licence_ref", "signer_fp", "public_key", "signature"}
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_HEX128 = re.compile(r"^[0-9a-f]{128}\Z")
# A plain version: digits and dots, then the usual a / b / rc, .post and .dev
# markers with a number. No other letter fits, so no word can ride in this field.
_VERSION = re.compile(r"[0-9]{1,9}(\.[0-9]{1,9}){0,3}((a|b|rc)[0-9]{1,9})?"
                      r"(\.post[0-9]{1,9})?(\.dev[0-9]{1,9})?")
_REF = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_LIMIT = 0, 1, 2, 3

CODES = {
    "REPORT_UNREADABLE": "the file is not a document this checker will read",
    "ATTESTATION_MISSING": "the report carries no attestation",
    "ATTESTATION_SHAPE": "the attestation has a missing, extra or malformed field",
    "STATEMENT_CHANGED": "the sentence is not the one this tool signs for this report",
    "STATEMENT_DATE": "the date in the attestation is not the date the report itself carries",
    "DIGEST_MISMATCH": "the report's content does not match the digest written in the attestation",
    "SIGNATURE_INVALID": "the signature does not hold under the key in the file",
    "KEY_INCONSISTENT": "the fingerprint in the file is not the fingerprint of its key",
    "KEY_TRUSTED": "the key matches the fingerprint you supplied",
    "KEY_UNTRUSTED": "the signature is by the key in the file; you gave no fingerprint, so who holds that key is not shown",
    "EXPECTED_KEY_MISMATCH": "the key does not match the fingerprint you supplied",
    "STATEMENT_OK": "the sentence is the one for this report's own date case",
    "DIGEST_OK": "the report's content matches the digest written in the attestation",
    "SIGNATURE_OK": "the signature holds under the key in the file",
    "FORMAT_OK": "the attestation is well formed",
    "NOT_COUNTED": "not counted: an earlier check failed, so no result is shown for this row",
    "KEY_UNUSABLE": "the key in the file is not one a signer can hold, so nothing is checked against it",
}


class NoKey(Exception):
    """No receipt key exists. Signing never makes one; `receipts init` does."""


class KeyUnusable(ValueError):
    """The receipts key on this machine cannot produce a signature `verify` will take."""


class NotSignable(ValueError):
    """The report or an argument cannot be attested. The text is fixed words: nothing from the report or from the parser rides in it."""


# The ending of each message the signed form's encoder and reader give, and the fixed words that stand for it. The end of the
# message is matched, never the start, because a name from the report can stand at the start of it.
_WHY_ENDINGS = (
    (re.compile(r"nesting deeper than \d+$"), "it nests deeper than the signed form takes"),
    (re.compile(r"a float has no single canonical form; use an integer$"), "it holds a number with a fraction"),
    (re.compile(r"integer outside the signed 64 bit range$"), "it holds a whole number outside the range the signed form takes"),
    (re.compile(r"string longer than \d+$"), "it holds a text longer than the signed form takes"),
    (re.compile(r"control character U\+[0-9A-F]{4}$"), "it holds a control character in a text"),
    (re.compile(r"lone surrogate U\+[0-9A-F]{4}$"), "it holds a text that is not valid Unicode"),
    (re.compile(r"array longer than \d+$"), "it holds a list longer than the signed form takes"),
    (re.compile(r"object with more than \d+ keys$"), "it holds an object with more members than the signed form takes"),
    (re.compile(r"non string key$"), "it holds a member name that is not a text"),
    (re.compile(r"has no canonical form here$"), "it holds a value the signed form has no form for"),
    (re.compile(r"larger than \d+ bytes$"), "it is larger than verify reads"),
    (re.compile(r"nesting too deep$"), "it nests deeper than the signed form takes"),
)


def _why(exc) -> str:
    """Fixed words for a refusal of the signed form; the parser's own text is never repeated."""
    text = str(exc)
    for ending, words in _WHY_ENDINGS:
        if ending.search(text):
            return words
    return "it holds a value the signed form does not take"


@dataclasses.dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    code: str

    @property
    def text(self) -> str:
        return CODES[self.code]


@dataclasses.dataclass(frozen=True)
class Verdict:
    checks: tuple
    readable: bool
    date: str = ""
    tool_version: str = ""
    signer_fp: str = ""
    trusted: bool = False
    found_fp: str = ""      # the key that was found, set only when it is not the key you asked for

    @property
    def holds(self) -> bool:
        return self.readable and all(c.ok for c in self.checks)

    def exit_code(self, strict: bool = False) -> int:
        if not self.readable:
            return EXIT_USAGE
        if not self.holds:
            return EXIT_FAIL
        if self.trusted:
            return EXIT_OK
        return EXIT_FAIL if strict else EXIT_LIMIT


def _plain_version(text) -> bool:
    return isinstance(text, str) and bool(_VERSION.fullmatch(text))


def _valid_date(text) -> bool:
    if not isinstance(text, str) or not re.match(r"^\d{4}-\d{2}-\d{2}\Z", text):
        return False
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def statement_for_report(date: str, body: dict) -> str:
    """The sentence the signer writes and `verify` accepts for this report: its date and its own two flags, nothing else."""
    flags = body.get("rule_set_flags") if isinstance(body, dict) else None
    saved = isinstance(flags, dict) and flags.get("from_scan") is True
    by_hand = isinstance(body, dict) and body.get("date_given_by_hand") is True
    return report_date.statement(date, by_hand, saved)


def _signing_bytes(block: dict) -> bytes:
    rest = {k: v for k, v in block.items() if k != "signature"}
    return ATTEST_DOMAIN + signed_json.encode(rest)


def sign_report(body: dict, home, *, date: str, tool_version: str, formula_version: int,
                licence_ref=None) -> dict:
    """The report plus its attestation, signed by the receipts key under `home`."""
    from .receipts import keys

    if not isinstance(body, dict) or MEMBER in body:
        raise NotSignable("the report must be an object with no attestation member")
    if not _valid_date(date):
        raise NotSignable("the date must be YYYY-MM-DD")
    if "date" in body and body["date"] != date:                  # a grade's body always names its date: the two must agree
        raise NotSignable("the date to sign is not the date the report itself carries")
    if not _plain_version(tool_version):
        raise NotSignable("the tool version is not a plain version string")
    if type(formula_version) is not int:
        raise NotSignable("the formula version must be an integer")
    if licence_ref is not None and (not isinstance(licence_ref, str)
                                    or not _REF.match(licence_ref)):
        raise NotSignable("the licence reference is not a plain id")
    try:
        report_digest = signed_json.digest(body)
    except signed_json.NotEncodable as exc:
        raise NotSignable("the report cannot be signed: " + _why(exc)) from exc
    signer = keys.load(home)
    if signer is None:
        raise NoKey("no receipt key; run `sunglasses receipts init` first")
    public = keys.public_path(home, signer.fingerprint).read_bytes()
    try:
        own = wire.key_fingerprint(public) == signer.fingerprint
    except wire.NotEncodable:
        own = False
    if not own:
        # The stored public half is not the key's own: a file signed now would be one verify refuses.
        raise KeyUnusable("the public half stored beside your receipts key is not that key's")
    block = {
        "attestation_format": ATTESTATION_FORMAT,
        "statement": statement_for_report(date, body),
        "date": date,
        "tool_version": tool_version,
        "formula_version": formula_version,
        "report_digest": report_digest,
        "licence_ref": licence_ref,
        "signer_fp": signer.fingerprint,
        "public_key": public.hex(),
    }
    block["signature"] = signer.sign(_signing_bytes(block)).hex()
    signed = {**body, MEMBER: block}
    _check_readable(signed)
    return signed


def _written_text(doc: dict) -> bytes:
    """The usual way the report is written to a file: sorted keys, two-space indent."""
    return (json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _check_readable(signed: dict) -> None:
    """Refuse a report that `verify` cannot take, using the reader's own limits.

    The signer measures the finished document (the attestation member counts as a member)
    in its canonical line and in the written form, so a file is never called signed when
    its first check would be an unreadable-file answer.
    """
    try:
        for raw in (signed_json.encode(signed), _written_text(signed)):
            signed_json.parse(raw, max_bytes=MAX_REPORT_BYTES)
    except (signed_json.NotCanonical, signed_json.NotEncodable) as exc:
        raise NotSignable("the finished report is not one verify takes: " + _why(exc)) from exc


def _block_problem(block) -> bool:
    """True when the attestation member is malformed."""
    if not isinstance(block, dict) or set(block) != _FIELDS:
        return True
    ref = block["licence_ref"]
    return not (
        block["attestation_format"] == ATTESTATION_FORMAT
        and type(block["attestation_format"]) is int
        and isinstance(block["statement"], str)
        and _valid_date(block["date"])
        and _plain_version(block["tool_version"])
        and type(block["formula_version"]) is int
        and isinstance(block["report_digest"], str) and _HEX64.match(block["report_digest"])
        and (ref is None or (isinstance(ref, str) and _REF.match(ref)))
        and isinstance(block["signer_fp"], str) and _HEX64.match(block["signer_fp"])
        and isinstance(block["public_key"], str) and _HEX64.match(block["public_key"])
        and isinstance(block["signature"], str) and _HEX128.match(block["signature"])
    )


def verify_report(raw: bytes, *, key_fp=None) -> Verdict:
    """Check a report file's attestation. Never raises on a bad file."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    try:
        doc = signed_json.parse(raw, max_bytes=MAX_REPORT_BYTES)
    except signed_json.NotCanonical:
        return Verdict((Check("document", False, "REPORT_UNREADABLE"),), readable=False)
    if MEMBER not in doc:
        return Verdict((Check("document", False, "ATTESTATION_MISSING"),), readable=True)
    block = doc[MEMBER]
    if isinstance(block, dict) and "tool_version" in block \
            and not _plain_version(block["tool_version"]):
        # No word may ride in this field into our output: refuse the file as unreadable.
        return Verdict((Check("document", False, "REPORT_UNREADABLE"),), readable=False)
    if _block_problem(block):
        return Verdict((Check("document", False, "ATTESTATION_SHAPE"),), readable=True)

    body = {k: v for k, v in doc.items() if k != MEMBER}
    public = bytes.fromhex(block["public_key"])
    degenerate = not point_order.usable(public)
    signature_ok = False
    if not degenerate:
        # The signature comes first. While it does not hold, no other row says anything:
        # the comparisons are not made, and every other row reads "not counted".
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(public).verify(
                bytes.fromhex(block["signature"]), _signing_bytes(block))
            signature_ok = True
        except (InvalidSignature, ValueError):
            signature_ok = False
    if degenerate or not signature_ok:
        # A point of small order verifies a fixed signature for every message under some
        # builds of the library: nothing is checked against it.
        rows = [Check(n, False, "NOT_COUNTED") for n in ("document", "statement", "digest")]
        if degenerate:
            rows += [Check("signature", False, "NOT_COUNTED"), Check("key", False, "KEY_UNUSABLE")]
        else:
            rows += [Check("signature", False, "SIGNATURE_INVALID"), Check("key", False, "NOT_COUNTED")]
        return Verdict(tuple(rows), readable=True)

    checks = [Check("document", True, "FORMAT_OK")]
    if "date" in body and body["date"] != block["date"]:
        checks.append(Check("statement", False, "STATEMENT_DATE"))
    elif block["statement"] == statement_for_report(block["date"], body):
        checks.append(Check("statement", True, "STATEMENT_OK"))
    else:
        checks.append(Check("statement", False, "STATEMENT_CHANGED"))
    if signed_json.digest(body) == block["report_digest"]:
        checks.append(Check("digest", True, "DIGEST_OK"))
    else:
        checks.append(Check("digest", False, "DIGEST_MISMATCH"))
    checks.append(Check("signature", True, "SIGNATURE_OK"))

    consistent = wire.key_fingerprint(public) == block["signer_fp"]
    pinned = None if key_fp is None else str(key_fp).strip().lower()
    trusted = False
    found_fp = ""
    if not consistent:
        checks.append(Check("key", False, "KEY_INCONSISTENT"))
    elif pinned is not None and pinned != block["signer_fp"]:
        checks.append(Check("key", False, "EXPECTED_KEY_MISMATCH"))
        found_fp = block["signer_fp"]
    elif pinned is None:
        checks.append(Check("key", True, "KEY_UNTRUSTED"))
    else:
        checks.append(Check("key", True, "KEY_TRUSTED"))
        trusted = True
    if not all(c.ok for c in checks):
        # The file's own claims about who signed, when and with what print only
        # after every check held. A wrong pin may show the key that was found.
        return Verdict(tuple(checks), readable=True, found_fp=found_fp)
    return Verdict(tuple(checks), readable=True, date=block["date"],
                   tool_version=block["tool_version"], signer_fp=block["signer_fp"],
                   trusted=trusted)


def render(verdict: Verdict) -> str:
    """Plain lines. Names and codes only: no finding text is ever reprinted."""
    lines = []
    for check in verdict.checks:
        mark = "--  " if check.code == "NOT_COUNTED" else ("ok  " if check.ok else "FAIL")
        lines.append(f"{check.name:<10} {mark} {check.code}  {check.text}")
    if verdict.found_fp:
        lines.append(f"key found  {verdict.found_fp[:16]}  (the fingerprint in the file, not the one you gave)")
    if verdict.holds and verdict.signer_fp:
        lines.append(f"signer     {verdict.signer_fp[:16]}  date {verdict.date}  tool {verdict.tool_version}")
    if verdict.holds:
        lines.append("This shows the report's content is unchanged since the holder of that key "
                     "signed it. Any change to the report's content fails this check; spacing and "
                     "key order are not content. It does not show who holds the key or that the "
                     "date came from a true clock.")
    return "\n".join(lines)
