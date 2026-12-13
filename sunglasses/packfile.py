"""Read and check a signed fix pack. Data only; this is the whole loader contract.

A pack is one JSON file: a fix text for each kind of finding the grade names,
signed by a Sunglasses pack key. This module checks the file. It never runs,
imports or evaluates anything the file holds, it opens no network connection,
and it holds no fix text and no private key. The texts live in a private
repository and reach a buyer as the delivery that comes with the licence.

KEYS. A row is `<section>.<name>`:

  instructions_skills.<check>   one of the five named checks of the instruction
                                file part (CHECK_KEYS), never a rule id
  agent_configs.<profile>       a taxonomy profile; `agent_configs._default` answers
  mcp_servers.<profile>         the same for MCP servers
  runtime_guard.<state>         unverified, none
  evidence.<state>              limit, no_log, broken

`required_keys()` is the least a pack must hold for the grade to always have a
text to print. A pack with more rows is fine (a newer pack beside an older
tool); a pack with fewer is refused whole, so the problem shows at load time and
not as an empty line in a report.

WHAT THE SIGNATURE SAYS. The content is what the holder of a pack key signed
(spacing and key order are not part of it). It does not say the texts are right for every machine; each row
carries the date of the one real run it was checked on (`verified_on`).

Needs the `receipts` extra (the Ed25519 code lives there).
"""
from __future__ import annotations

import dataclasses
import re

from . import signed_json
from .receipts import wire

PACK_FORMAT = 1
PACK_DOMAIN = b"sunglasses-report-card-pack/1\x00pack\x00"
MAX_PACK_BYTES = 2 * 1024 * 1024
MAX_PACK_VERSION = 64        # characters of a pack version; the report schemas say the same number

# (fingerprint, raw public key as hex). Public halves only. Empty until the
# pack key is made on the maintainer's own terminal and added by a reviewed PR;
# an empty list means NO pack is accepted, never "any pack".
VENDOR_PACK_KEYS: tuple = ()

SECTIONS = ("agent_configs", "instructions_skills", "mcp_servers",
            "runtime_guard", "evidence")
CHECK_KEYS = ("hidden_text", "secret_sent_out", "fetch_and_run",
              "approvals_off", "writes_other_agent_config")
STATE_KEYS = {"runtime_guard": ("unverified", "none"),
              "evidence": ("limit", "no_log", "broken")}
DEFAULT = "_default"

_KEY = re.compile(r"^(" + "|".join(SECTIONS) + r")\.(_default|[a-z][a-z0-9_]*)$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")
# The words the product's own texts never use; a pack text that does is refused as the pack loads. Spelled from parts.
_VOCABULARY = re.compile(r"\b(?:" + "|".join(stem + r"\w*" for stem in ("au" + "dit", "asse" + "ss", "cert" + "if")) + r")\b", re.I)
_SIGNATURE_TEXT = re.compile(r"^[0-9a-f]{128}\Z")
_BODY_FIELDS = {"pack_format", "pack_version", "grade_formula_version", "issued",
                "fixes", "signed_by", "signature"}
_ROW_FIELDS = {"title", "why", "steps", "check", "verified_on", "refs"}
_REF_FIELDS = {"framework", "id", "name"}
_FRAMEWORKS = {"owasp_llm_top10", "mitre_atlas", "nist_ai"}

CODES = {
    "PACK_UNREADABLE": "the file is not a document this loader will read",
    "PACK_FORMAT_UNKNOWN": "a pack format this version does not know",
    "PACK_SHAPE": "a field is missing, extra or of the wrong kind",
    "PACK_NO_TRUSTED_KEY": "no pack key is configured, so no pack can be trusted",
    "PACK_KEY_UNKNOWN": "names a key this version does not trust",
    "PACK_SIGNATURE_INVALID": "the signature does not hold over this content",
    "PACK_FORMULA_MISMATCH": "written for a different grade formula",
    "PACK_INCOMPLETE": "a row the grade needs is missing",
    "PACK_WORDS": "a text uses a word the product does not use",
}


class PackRefused(Exception):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {CODES.get(code, '')}" + (f" ({detail})" if detail else ""))


@dataclasses.dataclass(frozen=True)
class Pack:
    version: str
    issued: str
    formula_version: int
    signed_by: str
    fixes: dict

    def fix(self, section: str, name: str):
        """The row for `<section>.<name>`, else the section's default, else None."""
        return self.fixes.get(f"{section}.{name}") or self.fixes.get(f"{section}.{DEFAULT}")


def required_keys() -> tuple:
    keys = [f"instructions_skills.{c}" for c in CHECK_KEYS]
    keys += [f"agent_configs.{DEFAULT}", f"mcp_servers.{DEFAULT}"]
    for section, states in STATE_KEYS.items():
        keys += [f"{section}.{s}" for s in states]
    return tuple(keys)


def signing_bytes(body: dict) -> bytes:
    """What the pack signature covers: the body minus its signature member,
    canonically encoded, under the pack domain (never a receipt or a report)."""
    rest = {k: v for k, v in body.items() if k != "signature"}
    return PACK_DOMAIN + signed_json.encode(rest)


def _shape(doc: dict) -> None:
    if set(doc) != _BODY_FIELDS:
        raise PackRefused("PACK_SHAPE", "top level fields")
    if type(doc["pack_format"]) is not int:
        raise PackRefused("PACK_SHAPE", "pack format")
    if doc["pack_format"] != PACK_FORMAT:
        raise PackRefused("PACK_FORMAT_UNKNOWN")
    for name in ("pack_version", "signed_by", "signature"):
        if not isinstance(doc[name], str) or not doc[name]:
            raise PackRefused("PACK_SHAPE", name)
    if not _SIGNATURE_TEXT.match(doc["signature"]):        # one spelling of a signature, as in a report
        raise PackRefused("PACK_SHAPE", "signature")
    if not isinstance(doc["issued"], str) or not _DATE.match(doc["issued"]):
        raise PackRefused("PACK_SHAPE", "issued")
    if type(doc["grade_formula_version"]) is not int:
        raise PackRefused("PACK_SHAPE", "grade_formula_version")
    fixes = doc["fixes"]
    if not isinstance(fixes, dict) or not fixes:
        raise PackRefused("PACK_SHAPE", "fixes")
    if len(doc["pack_version"]) > MAX_PACK_VERSION:
        raise PackRefused("PACK_SHAPE", "pack_version")
    if _VOCABULARY.search(doc["pack_version"]):
        raise PackRefused("PACK_WORDS", "pack_version")
    for key, row in fixes.items():
        if not _KEY.match(key):
            raise PackRefused("PACK_SHAPE", "a row key")
        if not isinstance(row, dict) or set(row) != _ROW_FIELDS:
            raise PackRefused("PACK_SHAPE", "row fields")
        for name in ("title", "why", "check"):
            if not isinstance(row[name], str) or not row[name].strip():
                raise PackRefused("PACK_SHAPE", "row text")
        steps = row["steps"]
        if (not isinstance(steps, list) or not steps
                or not all(isinstance(s, str) and s.strip() for s in steps)):
            raise PackRefused("PACK_SHAPE", "row steps")
        if not isinstance(row["verified_on"], str) or not _DATE.match(row["verified_on"]):
            raise PackRefused("PACK_SHAPE", "row verified_on")
        texts = {"title": row["title"], "why": row["why"], "check": row["check"]}
        texts.update({f"steps[{n}]": step for n, step in enumerate(steps)})
        refs = row["refs"]
        if not isinstance(refs, list):
            raise PackRefused("PACK_SHAPE", "row refs")
        for n, ref in enumerate(refs):
            if (not isinstance(ref, dict) or set(ref) != _REF_FIELDS
                    or not all(isinstance(ref[f], str) and ref[f] for f in _REF_FIELDS)
                    or ref["framework"] not in _FRAMEWORKS):
                raise PackRefused("PACK_SHAPE", "row refs entry")
            texts.update({f"refs[{n}].id": ref["id"], f"refs[{n}].name": ref["name"]})
        for where, text in texts.items():
            if _VOCABULARY.search(text):
                raise PackRefused("PACK_WORDS", "a row text")


def _trusted_map(trusted) -> dict:
    keys = VENDOR_PACK_KEYS if trusted is None else trusted
    out = {}
    for fingerprint, public_hex in keys:
        public = bytes.fromhex(public_hex)
        if wire.key_fingerprint(public) != fingerprint:
            raise PackRefused("PACK_KEY_UNKNOWN", "a configured key does not match its fingerprint")
        out[fingerprint] = public
    return out


def verify_pack(data: bytes, *, trusted=None, formula_version=None) -> Pack:
    """Return the checked pack, or raise PackRefused with one code.

    `trusted` is for tests and for a caller that pins its own key list; left
    out it is VENDOR_PACK_KEYS. `formula_version` is the grade formula this
    tool computes; a pack written for another one is refused.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    try:
        doc = signed_json.parse(data, max_bytes=MAX_PACK_BYTES)
    except signed_json.NotCanonical as exc:
        raise PackRefused("PACK_UNREADABLE") from exc
    try:
        _shape(doc)
    except (TypeError, ValueError, KeyError, AttributeError, IndexError) as exc:
        raise PackRefused("PACK_SHAPE", "a field of the wrong kind") from exc      # whatever its type, a bad field is one pack code
    keys = _trusted_map(trusted)
    if not keys:
        raise PackRefused("PACK_NO_TRUSTED_KEY")
    if doc["signed_by"] not in keys:
        raise PackRefused("PACK_KEY_UNKNOWN")
    try:
        signature = bytes.fromhex(doc["signature"])
        ed25519.Ed25519PublicKey.from_public_bytes(keys[doc["signed_by"]]).verify(
            signature, signing_bytes(doc))
    except (ValueError, InvalidSignature) as exc:
        raise PackRefused("PACK_SIGNATURE_INVALID") from exc
    if formula_version is not None and doc["grade_formula_version"] != formula_version:
        raise PackRefused("PACK_FORMULA_MISMATCH")
    missing = [k for k in required_keys() if k not in doc["fixes"]]
    if missing:
        raise PackRefused("PACK_INCOMPLETE", f"{len(missing)} rows, first {missing[0]}")      # the key is one of ours, never the file's
    return Pack(doc["pack_version"], doc["issued"], doc["grade_formula_version"],
                doc["signed_by"], dict(doc["fixes"]))
