"""The licence check for the paid report: one signed file, read offline.

The free grade never calls this. Paid output asks one question, "may the paid
parts run today?", and gets back a result with a status and one plain line.

  * The licence is a small signed file the buyer drops into `<home>/paid/`.
  * It is checked on this machine against public keys that ship in the
    package. No network, no clock server, no machine binding, no updater.
  * Anything that is not a valid, in-date licence (absent, malformed, edited,
    signed by a key we do not trust, expired) falls back to the free summary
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

LICENCE_FORMAT = 1
LICENCE_FILE = "licence.json"
PACK_SUFFIX = ".sgpack"
PAID_DIR = "paid"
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
    UNKNOWN_KEY: "The licence is signed by a key this version does not trust; showing the free summary.",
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


def _read_regular(path: pathlib.Path, limit: int) -> bytes | None:
    """Bytes of a plain file, or None when absent. A symlink, a folder or a
    file over `limit` is refused (ValueError) rather than followed."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("not a regular file")
    if info.st_size > limit:
        raise ValueError("too large")
    flags = os.O_RDONLY | _NOFOLLOW
    fd = os.open(path, flags)
    try:
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ValueError("too large")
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
    target = pathlib.Path(path) if path else drop_dir(home) / LICENCE_FILE
    try:
        data = _read_regular(target, MAX_LICENCE_BYTES)
    except (ValueError, OSError):
        return _result(MALFORMED)
    if data is None:
        return _result(ABSENT)
    return check_licence_bytes(data, today=today, trusted_keys=trusted_keys)


def check_licence_bytes(data: bytes, *, today=None, trusted_keys=None) -> LicenceResult:
    """What these exact bytes are worth today. The installer checks the bytes it
    is about to copy, so what was checked is what lands."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError:
        return _result(UNAVAILABLE)
    if len(data) > MAX_LICENCE_BYTES:
        return _result(MALFORMED)
    try:
        record = _strict_loads(data)
        shape = _shape_ok(record)
    except (ValueError, UnicodeDecodeError, wire.NotCanonical):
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
    if now < _date(record["issued"]) - datetime.timedelta(days=1):
        return _result(NOT_YET, **fields)
    return _result(OK, **fields)


_DOCTOR_TAIL = " The free report still works."
_DOCTOR_LINES = {
    ABSENT: "Licence: none installed. The free report does not need one.",
    MALFORMED: "Licence: the file could not be read." + _DOCTOR_TAIL,
    TAMPERED: "Licence: altered, it does not match its signature." + _DOCTOR_TAIL,
    UNKNOWN_KEY: ("Licence: signed by a key this version does not trust. "
                  "Update sunglasses, or get a new file." + _DOCTOR_TAIL),
    UNAVAILABLE: ('Licence: cannot be checked without the receipts extra '
                  '(pip install "sunglasses[receipts]").' + _DOCTOR_TAIL),
}
DOCTOR_UNCHECKED = "Licence: could not be checked." + _DOCTOR_TAIL


def doctor_line(home=None, *, today=None, trusted_keys=None) -> str:
    """The one line `sunglasses doctor` prints about the paid licence. Read-only and offline.

    A machine with no licence file is told so even when the receipts extra is absent: the
    file is looked for first, so a free user is never asked to install anything."""
    target = drop_dir(home) / LICENCE_FILE
    if not os.path.lexists(target):
        return _DOCTOR_LINES[ABSENT]
    result = check_licence(home, today=today, trusted_keys=trusted_keys)
    if result.status == OK:
        org = "".join(ch if ch.isprintable() else "?" for ch in result.org)
        return f"Licence: ok until {result.expires} for {org}."
    if result.status == EXPIRED:
        return f"Licence: expired on {result.expires}." + _DOCTOR_TAIL
    if result.status == NOT_YET:
        return f"Licence: not valid until {result.issued}." + _DOCTOR_TAIL
    return _DOCTOR_LINES.get(result.status, DOCTOR_UNCHECKED)


def _pack_line(status: str, detail: str = "") -> str:
    lines = {
        PACK_ABSENT: "Licence ok, but no pack file was found in the paid folder; showing the free summary.",
        PACK_REFUSED: "The pack file was refused (" + detail + "); showing the free summary.",
        PACK_TOO_NEW: "The pack was issued after this licence ends; showing the free summary.",
        PACK_NOT_CHECKED: "Licence ok; the pack was not checked.",
        PACK_OK: "Licence and pack ok.",
    }
    return lines[status]


def _find_pack(folder: pathlib.Path):
    try:
        names = sorted(n for n in os.listdir(folder) if n.endswith(PACK_SUFFIX))
    except (FileNotFoundError, NotADirectoryError):
        return []
    return [folder / n for n in names]


def _refusal_name(exc: Exception) -> str:
    """The checker's own short code when it has one, else the class name.
    Never the message: it can carry file content."""
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) and code.isupper() and len(code) <= 40 else type(exc).__name__


def load_pack(licence: LicenceResult, home=None, *, verify_pack=None,
              formula_version=None) -> PaidState:
    """The pack from the local drop folder, only behind a good licence.

    `verify_pack(raw_bytes)` is the pack checker (`packfile.verify_pack`): it
    returns the checked pack (any object with `.issued`, or a dict with
    "issued") and raises on any refusal. This module never parses pack
    content itself; `formula_version` is handed to the checker when given.
    Exactly one `*.sgpack` file is read, from the drop folder, never a URL.
    """
    if not licence.ok:
        return PaidState(licence, PACK_NOT_CHECKED, licence.line)
    files = _find_pack(drop_dir(home))
    if not files:
        return PaidState(licence, PACK_ABSENT, _pack_line(PACK_ABSENT))
    if len(files) > 1:
        return PaidState(licence, PACK_REFUSED,
                         _pack_line(PACK_REFUSED, "more than one pack file; keep only the newest"))
    try:
        raw = _read_regular(files[0], MAX_PACK_BYTES)
    except (ValueError, OSError):
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, "not a plain readable file"))
    if raw is None:
        return PaidState(licence, PACK_ABSENT, _pack_line(PACK_ABSENT))
    if verify_pack is None:
        try:
            from .packfile import verify_pack as verify_pack
        except ImportError:
            return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, "pack checker not installed"))
    try:
        if formula_version is None:
            pack = verify_pack(raw)
        else:
            pack = verify_pack(raw, formula_version=formula_version)
    except Exception as exc:                      # the checker's own refusal types
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, _refusal_name(exc)))
    issued = _date(pack.get("issued") if isinstance(pack, dict) else getattr(pack, "issued", None))
    if issued is None:
        return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, "no issue date"))
    if issued > _date(licence.expires):
        return PaidState(licence, PACK_TOO_NEW, _pack_line(PACK_TOO_NEW))
    return PaidState(licence, PACK_OK, _pack_line(PACK_OK), pack)


def paid_state(home=None, *, today=None, trusted_keys=None, verify_pack=None,
               formula_version=None) -> PaidState:
    """Licence first, then the pack. Anything short of both = the free summary."""
    licence = check_licence(home, today=today, trusted_keys=trusted_keys)
    return load_pack(licence, home, verify_pack=verify_pack, formula_version=formula_version)


# ------------------------------------------------------------------ the buyer's commands

@dataclasses.dataclass(frozen=True)
class CommandResult:
    ok: bool
    code: int
    lines: tuple


PACK_NAME = re.compile(r"^[A-Za-z0-9._-]{1,80}" + re.escape(PACK_SUFFIX) + r"$")
DEFAULT_PACK_NAME = "report-card-pack" + PACK_SUFFIX
_WHY = {
    MALFORMED: "it could not be read as a licence",
    TAMPERED: "it does not match its signature",
    UNKNOWN_KEY: "it is signed by a key this version does not trust",
    EXPIRED: "it has expired",
    NOT_YET: "it is not valid yet",
    UNAVAILABLE: "checking it needs the receipts extra (pip install \"sunglasses[receipts]\")",
}


def _refused(code: int, line: str) -> CommandResult:
    return CommandResult(False, code, (line,))


def _plain_source(path, limit: int):
    """Bytes of a file the buyer named: a plain file only. Returns (bytes, None)
    or (None, CommandResult) when it cannot be read as one."""
    try:
        data = _read_regular(pathlib.Path(path), limit)
    except (ValueError, OSError):
        data = None
    if data is None:
        return None, _refused(2, "Cannot read that file. Give the path of a plain file, not a link or a folder.")
    return data, None


def status(home=None, *, today=None, trusted_keys=None, verify_pack=None, formula_version=None) -> CommandResult:
    """One plain line per state. Code 0 only when the paid report would run."""
    state = paid_state(home, today=today, trusted_keys=trusted_keys, verify_pack=verify_pack,
                       formula_version=formula_version)
    lic = state.licence
    if not lic.ok:
        return CommandResult(False, 1, (lic.line,))
    lines = [f"Licence ok: {lic.org}, valid until {lic.expires}."]
    lines.append("Pack ok." if state.pack_status == PACK_OK else state.pack_line)
    return CommandResult(state.unlocked, 0 if state.unlocked else 1, tuple(lines))


def _new_pack_name(source) -> str:
    name = pathlib.Path(source).name
    return name if PACK_NAME.match(name) else DEFAULT_PACK_NAME


def _stage(folder: pathlib.Path, data: bytes, tag: str) -> pathlib.Path:
    """A new owner-only temp file in `folder`, never replacing anything."""
    path = folder / f".{tag}.{os.getpid()}.tmp"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        if sys.platform != "win32":
            os.fchmod(fd, 0o600)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return path


def install(file, pack=None, *, home=None, today=None, trusted_keys=None, verify_pack=None,
            formula_version=None) -> CommandResult:
    """Check FILE (and PACK) completely, then copy. A file that fails any check
    is never copied, and a good licence is never replaced by a worse one."""
    data, problem = _plain_source(file, 1024 * 1024)
    if problem:
        return problem
    new = check_licence_bytes(data, today=today, trusted_keys=trusted_keys)
    if not new.ok:
        return _refused(1, f"Not installed: {_WHY.get(new.status, 'it is not a valid licence')}.")

    pack_bytes = None
    if pack is not None:
        pack_bytes, problem = _plain_source(pack, MAX_PACK_BYTES + 1)
        if problem:
            return problem
        if len(pack_bytes) > MAX_PACK_BYTES:
            return _refused(1, "Not installed: the pack file is too large.")
        if verify_pack is None:
            try:
                from .packfile import verify_pack
            except ImportError:
                return _refused(1, "Not installed: the pack checker is not available in this version.")
        try:
            checked = (verify_pack(pack_bytes) if formula_version is None
                       else verify_pack(pack_bytes, formula_version=formula_version))
        except Exception as exc:
            return _refused(1, f"Not installed: the pack was refused ({_refusal_name(exc)}).")
        issued = _date(checked.get("issued") if isinstance(checked, dict) else getattr(checked, "issued", None))
        if issued is None:
            return _refused(1, "Not installed: the pack has no issue date.")
        if issued > _date(new.expires):
            return _refused(1, "Not installed: the pack was issued after this licence ends.")

    folder = drop_dir(home)
    if folder.is_symlink():
        return _refused(1, "Not installed: the paid folder is a link.")
    existing = check_licence(home, today=today, trusted_keys=trusted_keys)
    if existing.ok and _date(existing.expires) > _date(new.expires):
        return _refused(1, f"Not installed: the licence already here runs longer (until {existing.expires}).")
    target = folder / LICENCE_FILE
    if target.is_symlink():
        return _refused(1, "Not installed: the licence path in the paid folder is a link.")

    staged = []
    try:
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o700)
        pack_target = None
        if pack_bytes is not None:
            pack_target = folder / _new_pack_name(pack)
            if pack_target.is_symlink():
                return _refused(1, "Not installed: the pack path in the paid folder is a link.")
            staged.append((_stage(folder, pack_bytes, "pack"), pack_target))
        staged.append((_stage(folder, data, "licence"), target))
        for temp, final in staged:                       # the licence last
            os.replace(temp, final)
        staged = []
        if pack_target is not None:
            for other in _find_pack(folder):
                if other != pack_target and not other.is_dir():
                    other.unlink()
    except OSError:
        return _refused(1, "Not installed: the files could not be written. Nothing was changed.")
    finally:
        for temp, _ in staged:
            try:
                temp.unlink()
            except OSError:
                pass
    lines = [f"Licence installed: {new.org}, valid until {new.expires}."]
    if pack_bytes is not None:
        lines.append("Pack installed.")
    return CommandResult(True, 0, tuple(lines))
