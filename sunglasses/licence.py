"""The licence check for the paid report: one signed file, read offline.

The free grade never calls this. Paid output asks one question, "may the paid
parts run today?", and gets back a result with a status and one plain line.

  * The licence is a small signed file the buyer drops into `<home>/paid/`.
  * It is checked on this machine against public keys that ship in the
    package. No network, no clock server, no machine binding, no updater.
  * Anything that is not a valid, in-date licence (absent, malformed, edited,
    naming a key we do not trust, expired) falls back to the free summary
    with one plain line. Protection never switches off.

There is no signing code here and no private key anywhere in the package.
The vendor keypair is made outside any model session; the keys below are the
public halves only. An empty list fails closed: every licence is then
UNKNOWN_KEY.
"""
from __future__ import annotations

import dataclasses
import datetime
import json
import os
import pathlib
import re
import stat
import sys

from .receipts import wire

# Refuse a link when opening the file. Windows has no such flag, so there the check on the file before it is opened is the guard.
_NOFOLLOW = os.O_NOFOLLOW if sys.platform != "win32" else 0
# A named pipe swapped in after the check must not block the open.
_NONBLOCK = os.O_NONBLOCK if sys.platform != "win32" else 0

LICENCE_FORMAT = 1
LICENCE_FILE = "licence.json"
PACK_SUFFIX = ".sgpack"
PAID_DIR = "paid"
POINTER_FILE = "CURRENT"
_GEN_NAME = re.compile(r"^gen-[0-9a-f]{16}$")
MAX_LICENCE_BYTES = 8 * 1024
MAX_PACK_BYTES = 2 * 1024 * 1024
DOMAIN = b"sunglasses-licence/1\x00"

# Public halves of the vendor licence key, raw 32 bytes each (two slots so a
# key can be replaced). Empty until the real key exists: fails closed.
VENDOR_LICENCE_KEYS: tuple = ()

OK = "OK"
ABSENT = "ABSENT"
MALFORMED = "MALFORMED"
TAMPERED = "TAMPERED"
UNKNOWN_KEY = "UNKNOWN_KEY"
EXPIRED = "EXPIRED"
NOT_YET = "NOT_YET"
UNAVAILABLE = "UNAVAILABLE"

PACK_OK = "PACK_OK"
PACK_ABSENT = "PACK_ABSENT"
PACK_REFUSED = "PACK_REFUSED"
PACK_TOO_NEW = "PACK_TOO_NEW"
PACK_NOT_CHECKED = "PACK_NOT_CHECKED"

_FIELDS = ("v", "licence_id", "org", "plan", "issued", "expires", "key_id")
_TEXT = {"licence_id": 64, "org": 120, "plan": 48}

_LINES = {
    OK: "Licence ok.",
    ABSENT: "No licence file found; showing the free summary.",
    MALFORMED: "The licence file could not be read; showing the free summary.",
    TAMPERED: "The licence file does not match its signature; showing the free summary.",
    UNKNOWN_KEY: "The licence names a key this version does not trust; showing the free summary.",
    EXPIRED: "The licence has expired; showing the free summary.",
    NOT_YET: "The licence is not valid yet; showing the free summary.",
    UNAVAILABLE: "Checking a licence needs the receipts extra (pip install \"sunglasses[receipts]\"); showing the free summary.",
}


@dataclasses.dataclass(frozen=True)
class LicenceResult:
    status: str
    line: str
    org: str = ""
    plan: str = ""
    licence_id: str = ""
    issued: str = ""
    expires: str = ""

    @property
    def ok(self) -> bool:
        return self.status == OK


@dataclasses.dataclass(frozen=True)
class PaidState:
    licence: LicenceResult
    pack_status: str
    pack_line: str
    pack: object = None

    @property
    def unlocked(self) -> bool:
        return self.licence.ok and self.pack_status == PACK_OK

    @property
    def line(self) -> str:
        if not self.licence.ok:
            return self.licence.line
        if self.pack_status != PACK_OK:
            return self.pack_line
        return self.licence.line


def _result(status, **fields) -> LicenceResult:
    return LicenceResult(status, _LINES[status], **fields)


def drop_dir(home=None) -> pathlib.Path:
    if home is None:
        from .firewall import sunglasses_home
        home = sunglasses_home()
    return pathlib.Path(home) / PAID_DIR


def live_folder(home=None) -> pathlib.Path:
    """The folder the paid report reads its licence and pack from. After an install that
    is the generation folder the small pointer file names; with no pointer it is the paid
    folder itself (files dropped by hand). A pointer that cannot be read raises ValueError."""
    root = drop_dir(home)
    raw = _read_regular(root / POINTER_FILE, 64)
    if raw is None:
        return root
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("pointer is not text") from None
    name = text[:-1] if text.endswith("\n") else text
    if not _GEN_NAME.match(name):
        raise ValueError("pointer names nothing usable")
    return root / name


def _today(today) -> datetime.date:
    if today is None:
        return datetime.datetime.now(datetime.timezone.utc).date()
    if isinstance(today, datetime.datetime):
        return today.date()
    if isinstance(today, datetime.date):
        return today
    return datetime.date.fromisoformat(today)


def _date(value) -> datetime.date | None:
    if not isinstance(value, str) or len(value) != 10:
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


class _Unstable(ValueError):
    """The file could not be read completely, or changed while it was read."""


def _read_some(fd: int, count: int) -> bytes:
    return os.read(fd, count)


def _read_regular(path: pathlib.Path, limit: int) -> bytes | None:
    """Bytes of a plain file, or None when absent. A symlink, a folder or a
    file over `limit` is refused (ValueError) rather than followed. The file is
    read to its end; one that ends early or changes size while it is read is
    refused (_Unstable) rather than returned in part."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("not a regular file")
    if info.st_size > limit:
        raise ValueError("too large")
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW | _NONBLOCK)
    try:
        opened = os.fstat(fd)                  # the file we hold, not the name we looked at
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise _Unstable("the file changed while it was opened")
        chunks = []
        total = 0
        while True:
            chunk = _read_some(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError("too large")
        data = b"".join(chunks)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    if len(data) != opened.st_size or after.st_size != opened.st_size:
        raise _Unstable("the file ended early or changed while it was read")
    return data


def _strict_loads(data: bytes) -> dict:
    text = data.decode("utf-8")
    record = json.loads(text, object_pairs_hook=wire._reject_duplicate_keys,
                        parse_constant=wire._reject_constant)
    if not isinstance(record, dict):
        raise ValueError("not an object")
    return record


def _shape_ok(record: dict) -> bool:
    if set(record) != set(_FIELDS) | {wire.SIGNATURE_MEMBER}:
        return False
    if record["v"] != LICENCE_FORMAT or isinstance(record["v"], bool):
        return False
    for name, limit in _TEXT.items():
        value = record[name]
        if not isinstance(value, str) or not value or len(value) > limit:
            return False
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            return False
    issued, expires = _date(record["issued"]), _date(record["expires"])
    if issued is None or expires is None or expires < issued:
        return False
    if not isinstance(record["key_id"], str) or len(record["key_id"]) != 64:
        return False
    signature = record[wire.SIGNATURE_MEMBER]
    return isinstance(signature, str) and len(signature) == 128


def _trusted(trusted_keys) -> dict:
    """fingerprint -> raw public bytes."""
    keys = VENDOR_LICENCE_KEYS if trusted_keys is None else trusted_keys
    return {wire.key_fingerprint(bytes(raw)): bytes(raw) for raw in keys}


def signing_bytes(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k != wire.SIGNATURE_MEMBER}
    return DOMAIN + wire.encode(body)


def check_licence(home=None, *, today=None, trusted_keys=None, path=None) -> LicenceResult:
    """Read `<home>/paid/licence.json` (or `path`) and say what it is worth today."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError:
        return _result(UNAVAILABLE)
    try:
        target = pathlib.Path(path) if path else live_folder(home) / LICENCE_FILE
        data = _read_regular(target, MAX_LICENCE_BYTES)
    except (ValueError, OSError):
        return _result(MALFORMED)
    if data is None:
        return _result(ABSENT)
    try:
        record = _strict_loads(data)
        shape = _shape_ok(record)
    except (ValueError, UnicodeDecodeError, RecursionError, wire.NotCanonical):
        return _result(MALFORMED)
    if not shape:
        return _result(MALFORMED)
    keys = _trusted(trusted_keys)
    public = keys.get(record["key_id"])
    if public is None:
        return _result(UNKNOWN_KEY)
    try:
        signature = bytes.fromhex(record[wire.SIGNATURE_MEMBER])
        ed25519.Ed25519PublicKey.from_public_bytes(public).verify(
            signature, signing_bytes(record))
    except (InvalidSignature, ValueError, wire.NotEncodable):
        return _result(TAMPERED)
    fields = dict(org=record["org"], plan=record["plan"], licence_id=record["licence_id"],
                  issued=record["issued"], expires=record["expires"])
    now = _today(today)
    if now > _date(record["expires"]):
        return _result(EXPIRED, **fields)
    if now < _date(record["issued"]):
        return _result(NOT_YET, **fields)
    return _result(OK, **fields)


def _pack_line(status: str, detail: str = "") -> str:
    lines = {
        PACK_ABSENT: "Licence ok, but no pack file was found in the paid folder; showing the free summary.",
        PACK_REFUSED: "The pack file was refused: " + detail + "; showing the free summary.",
        PACK_TOO_NEW: "The pack was issued after this licence ends; showing the free summary.",
        PACK_NOT_CHECKED: "Licence ok; the pack was not checked.",
        PACK_OK: "Licence and pack ok.",
    }
    return lines[status]


def _find_pack(folder: pathlib.Path):
    """The pack files in the folder; None when the folder cannot be listed."""
    try:
        names = sorted(n for n in os.listdir(folder) if n.endswith(PACK_SUFFIX))
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError:
        return None
    return [folder / n for n in names]


_PACK_WHY = {
    "PACK_UNREADABLE": "the file is not a fix pack",
    "PACK_SHAPE": "the file is not a fix pack",
    "PACK_FORMAT_UNKNOWN": "the file is a pack format this version does not know",
    "PACK_NO_TRUSTED_KEY": "this version has no pack key to check it against",
    "PACK_KEY_UNKNOWN": "the pack names a key this version does not trust",
    "PACK_SIGNATURE_INVALID": "the pack does not match its signature",
    "PACK_FORMULA_MISMATCH": "the pack was written for a different grade formula",
    "PACK_INCOMPLETE": "the pack lacks a fix the grade needs",
    "FORMULA_UNKNOWN": "this version cannot tell which grade formula it runs",
}


def _refusal_words(exc: Exception) -> str:
    """Why a pack was refused, in plain words with the checker's code after it in brackets.
    A refusal that carries no code this module knows keeps the class name alone."""
    code = _refusal_name(exc)
    why = _PACK_WHY.get(code)
    return f"{why} ({code})" if why else f"the checker refused it ({code})"


def _refusal_name(exc: Exception) -> str:
    """The checker's own short code when it has one, else the class name.
    Never the message: it can carry file content."""
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) and code.isupper() and len(code) <= 40 else type(exc).__name__


class _FormulaUnknown(Exception):
    """The running version cannot say which grade formula it uses."""
    code = "FORMULA_UNKNOWN"


def _no_formula(raw, **kwargs):
    raise _FormulaUnknown()


def running_formula():
    """The grade formula number this version runs, or None when it cannot be told."""
    try:
        from .grade import FORMULA_VERSION
    except ImportError:
        return None
    return FORMULA_VERSION if type(FORMULA_VERSION) is int else None


def _pack_checker(verify_pack, formula_version):
    """The pack checker the buyer commands use. Without a formula number to hold the
    pack against, no pack is accepted, whichever checker is given: a pack for another
    formula must not install or load."""
    if formula_version is None:
        return _no_formula
    if verify_pack is not None:
        return verify_pack
    try:
        from .packfile import verify_pack as real
    except ImportError:
        return None
    return real


def load_pack(licence: LicenceResult, home=None, *, verify_pack=None,
              formula_version=None, folder=None) -> PaidState:
    """The pack from the local drop folder, only behind a good licence.

    `verify_pack(raw_bytes)` is the pack checker (`packfile.verify_pack`): it
    returns the checked pack (any object with `.issued`, or a dict with
    "issued") and raises on any refusal. This module never parses pack
    content itself. The pack is held against the grade formula this version
    runs unless a number is given: where this version cannot tell which formula
    it runs, no pack is accepted. Exactly one `*.sgpack` file is read, from the
    drop folder, never a URL. `folder` is the folder the licence was read from.
    """
    if not licence.ok:
        return PaidState(licence, PACK_NOT_CHECKED, licence.line)
    try:
        where = folder if folder is not None else live_folder(home)
    except (ValueError, OSError):
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, "it is not a plain file that can be read"))
    files = _find_pack(where)
    if files is None:
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, "the paid folder cannot be listed"))
    if not files:
        return PaidState(licence, PACK_ABSENT, _pack_line(PACK_ABSENT))
    if len(files) > 1:
        return PaidState(licence, PACK_REFUSED,
                         _pack_line(PACK_REFUSED, "there is more than one pack file; keep only the newest"))
    try:
        raw = _read_regular(files[0], MAX_PACK_BYTES)
    except (ValueError, OSError):
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, "it is not a plain file that can be read"))
    if raw is None:
        return PaidState(licence, PACK_ABSENT, _pack_line(PACK_ABSENT))
    if formula_version is None:
        formula_version = running_formula()
    checker = _pack_checker(verify_pack, formula_version)
    if checker is None:
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, "the pack checker is not installed"))
    try:
        pack = checker(raw, formula_version=formula_version)
    except Exception as exc:                      # the checker's own refusal types
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, _refusal_words(exc)))
    issued = _date(pack.get("issued") if isinstance(pack, dict) else getattr(pack, "issued", None))
    if issued is None:
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, "it has no issue date"))
    if issued > _date(licence.expires):
        return PaidState(licence, PACK_TOO_NEW, _pack_line(PACK_TOO_NEW))
    return PaidState(licence, PACK_OK, _pack_line(PACK_OK), pack)


def paid_state(home=None, *, today=None, trusted_keys=None, verify_pack=None,
               formula_version=None) -> PaidState:
    """Licence first, then the pack, both from the one folder the pointer names.
    Anything short of both = the free summary."""
    try:
        folder = live_folder(home)
    except (ValueError, OSError):
        licence = _result(MALFORMED)
        return PaidState(licence, PACK_NOT_CHECKED, licence.line)
    licence = check_licence(home, today=today, trusted_keys=trusted_keys, path=folder / LICENCE_FILE)
    return load_pack(licence, home, verify_pack=verify_pack, formula_version=formula_version, folder=folder)
