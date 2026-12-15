"""One canonical byte form for a signed JSON document.

The receipt wire (`receipts/wire.py`) fixes the bytes of one short chain
record. A signed report or a data pack is a bigger document, so its bounds are
wider, but the rules that make "the bytes that were signed" mean one thing are
the same ones:

  * keys sorted, compact separators, UTF-8, one LF at the end;
  * no floats (two honest programs can print one float two ways);
  * no control characters and no lone surrogates inside a string;
  * a duplicate key is refused, never resolved (two readers could pick two
    values and see two different documents);
  * NaN and Infinity are refused.

`parse` reads any whitespace, then the caller signs or hashes `encode(doc)`.
A change to any value, key or the document's shape changes those bytes; a
change to whitespace alone does not, because whitespace carries no content.

No key, no file access and no network live here.
"""
from __future__ import annotations

import hashlib
import json

MAX_DEPTH = 12
MAX_STRING = 16384
MAX_KEYS = 256
MAX_ARRAY = 4096
MAX_INT = 2 ** 63 - 1
MIN_INT = -(2 ** 63)


class NotEncodable(ValueError):
    """This value has no canonical representation, so it may not be signed."""


class NotCanonical(ValueError):
    """These bytes are not a document this module will read."""


def check_value(value, *, depth: int = 0, path: str = "$") -> None:
    if depth > MAX_DEPTH:
        raise NotEncodable(f"{path}: nesting deeper than {MAX_DEPTH}")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, float):
        raise NotEncodable(f"{path}: a float has no single canonical form; use an integer")
    if isinstance(value, int):
        if not MIN_INT <= value <= MAX_INT:
            raise NotEncodable(f"{path}: integer outside the signed 64 bit range")
        return
    if isinstance(value, str):
        if len(value) > MAX_STRING:
            raise NotEncodable(f"{path}: string longer than {MAX_STRING}")
        for char in value:
            code = ord(char)
            if code < 0x20 or code == 0x7F:
                raise NotEncodable(f"{path}: control character U+{code:04X}")
            if 0xD800 <= code <= 0xDFFF:
                raise NotEncodable(f"{path}: lone surrogate U+{code:04X}")
        return
    if isinstance(value, list):
        if len(value) > MAX_ARRAY:
            raise NotEncodable(f"{path}: array longer than {MAX_ARRAY}")
        for index, item in enumerate(value):
            check_value(item, depth=depth + 1, path=f"{path}[{index}]")
        return
    if isinstance(value, dict):
        if len(value) > MAX_KEYS:
            raise NotEncodable(f"{path}: object with more than {MAX_KEYS} keys")
        for key, item in value.items():
            if not isinstance(key, str):
                raise NotEncodable(f"{path}: non string key")
            check_value(key, depth=depth + 1, path=f"{path}.<key>")
            check_value(item, depth=depth + 1, path=f"{path}.{key}")
        return
    raise NotEncodable(f"{path}: {type(value).__name__} has no canonical form here")


def encode(doc: dict) -> bytes:
    """The one canonical line for this document, with its single LF."""
    if not isinstance(doc, dict):
        raise NotEncodable("a signed document is an object")
    check_value(doc)
    text = json.dumps(doc, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)
    return text.encode("utf-8") + b"\n"


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise NotCanonical(f"duplicate key {key!r}")
        seen[key] = value
    return seen


def _refuse_constant(name):
    raise NotCanonical(f"{name} is not a value a signed document may carry")


def _refuse_float(text):
    raise NotCanonical(f"a number with a fraction or exponent ({text[:12]!r}) is not allowed")


def parse(raw: bytes, *, max_bytes: int) -> dict:
    """Read a document or refuse it. Never repairs, never guesses."""
    if not isinstance(raw, (bytes, bytearray)):
        raise NotCanonical("a document is bytes")
    if len(raw) > max_bytes:
        raise NotCanonical(f"larger than {max_bytes} bytes")
    if raw[:3] == b"\xef\xbb\xbf":
        raise NotCanonical("starts with a byte order mark")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NotCanonical(f"not valid UTF-8: {exc.reason}") from exc
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicates,
                         parse_constant=_refuse_constant, parse_float=_refuse_float)
    except NotCanonical:
        raise
    except RecursionError as exc:
        raise NotCanonical("nesting too deep") from exc
    except ValueError as exc:
        raise NotCanonical(f"not JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise NotCanonical("a signed document is an object")
    try:
        check_value(doc)
    except NotEncodable as exc:
        raise NotCanonical(f"parsed but not encodable: {exc}") from exc
    return doc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(doc: dict) -> str:
    """sha256 over the plain canonical bytes: anyone can recompute it."""
    return sha256_hex(encode(doc))
