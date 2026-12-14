"""The licence check for the paid report: one signed file, read offline.

The free grade never calls this. Paid output asks one question, "may the paid
parts run today?", and gets back a result with a status and one plain line.

  * The licence is a small signed file. `sunglasses licence install` puts it (and the
    pack) in a new folder under `<home>/paid/` and then switches to that folder with one
    rename of the small `CURRENT` file; files placed straight into `<home>/paid/` by hand
    are read when there is no `CURRENT`.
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
import errno
import json
import os
import pathlib
import re
import secrets
import stat
import sys
import time

from .receipts import wire
from .receipts._shown import printable

# Refuse a link when opening the file. Windows has no such flag, so there the check on the file before it is opened is the guard.
_NOFOLLOW = os.O_NOFOLLOW if sys.platform != "win32" else 0
# A named pipe swapped in after the check must not block the open.
_NONBLOCK = os.O_NONBLOCK if sys.platform != "win32" else 0
_O_DIRECTORY = os.O_DIRECTORY if sys.platform != "win32" else 0

LICENCE_FORMAT = 1
LICENCE_FILE = "licence.json"
PACK_SUFFIX = ".sgpack"
PAID_DIR = "paid"
POINTER_FILE = "CURRENT"
WRITTEN_FILE = "installed-files.list"      # inside each folder this program makes: the names it put there, one per line
_GEN_NAME = re.compile(r"gen-[0-9a-f]{16}")                   # used with fullmatch: no line break at the end
_POINTER_TEMP = re.compile(r"\.pointer\.[0-9]+\.[0-9a-f]{8}\.tmp")       # what an install that was stopped leaves behind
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
    pack_detail: str = ""             # the reason, in fixed words, when the pack was refused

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
    if not _GEN_NAME.fullmatch(name):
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


_DATE_SHAPE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_HEX_64 = re.compile(r"[0-9a-f]{64}")
_HEX_128 = re.compile(r"[0-9a-f]{128}")


def _date(value) -> datetime.date | None:
    # The shape first: one file reads the same on every Python (3.11 and later also read other ISO spellings of ten characters).
    if not isinstance(value, str) or not _DATE_SHAPE.fullmatch(value):
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


class _Unstable(ValueError):
    """The file could not be read completely, or changed while it was read. `renamed` is True
    when the name pointed at another file (or none) once the bytes were read."""

    def __init__(self, text, renamed=False, grew=False):
        super().__init__(text)
        self.renamed = renamed
        self.grew = grew                       # the file passed the size check, then grew past the limit while it was read


def _read_some(fd: int, count: int) -> bytes:
    return os.read(fd, count)


def _read_regular(path, limit: int, *, dir_fd=None) -> bytes | None:
    """Bytes of a plain file, or None when absent. A symlink, a folder or a
    file over `limit` is refused (ValueError) rather than followed. With `dir_fd`
    the name is looked up inside that open directory and nowhere else. The file is
    read to its end; one that ends early or changes size while it is read is
    refused (_Unstable) rather than returned in part."""
    try:
        info = os.lstat(path, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("not a regular file")
    if info.st_size > limit:
        raise ValueError("too large")
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW | _NONBLOCK, dir_fd=dir_fd)
    try:
        opened = os.fstat(fd)                  # the file we hold, not the name we looked at
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise _Unstable("the file changed while it was opened", renamed=True)
        chunks = []
        total = 0
        while True:
            chunk = _read_some(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise _Unstable("the file grew past the size limit while it was read", grew=True)
        data = b"".join(chunks)
        after = os.fstat(fd)
        if len(data) != opened.st_size or after.st_size != opened.st_size:
            raise _Unstable("the file ended early or changed while it was read", grew=after.st_size > limit)
        # The name once more, after the bytes and while the file is still held open (a held file's number cannot be given to
        # another file): it must still designate the file that was read.
        try:
            named = os.lstat(path, dir_fd=dir_fd)
        except OSError:
            raise _Unstable("the name no longer designates the file that was read", renamed=True) from None
        if not stat.S_ISREG(named.st_mode) or (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino):
            raise _Unstable("the name designates another file than the one that was read", renamed=True)
        if named.st_size != len(data):
            raise _Unstable("the file changed size while it was read", grew=named.st_size > limit)
    finally:
        os.close(fd)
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
    if not isinstance(record["key_id"], str) or not _HEX_64.fullmatch(record["key_id"]):
        return False
    signature = record[wire.SIGNATURE_MEMBER]
    return isinstance(signature, str) and bool(_HEX_128.fullmatch(signature))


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


_DOCTOR_TAIL = " The free report still works."
_DOCTOR_LINES = {
    ABSENT: "Licence: none installed. The free report does not need one.",
    MALFORMED: "Licence: the file could not be read." + _DOCTOR_TAIL,
    TAMPERED: "Licence: the file does not match its signature." + _DOCTOR_TAIL,
    UNKNOWN_KEY: ("Licence: names a key this version does not trust. "
                  "Update sunglasses, or get a new file." + _DOCTOR_TAIL),
    UNAVAILABLE: ('Licence: cannot be checked without the receipts extra '
                  '(pip install "sunglasses[receipts]").' + _DOCTOR_TAIL),
}
DOCTOR_UNCHECKED = "Licence: could not be checked." + _DOCTOR_TAIL


ORG_SHOWN = 60


def _short_org(text: str, show=printable) -> str:
    """The buyer's organisation name, cut to a length that keeps the rest of the line whole, and
    made plain. The name is the one part of a licence line that comes from outside, so it is the one
    part cut. It is cut before it is made plain, so no escape is cut in two."""
    return show(text) if len(text) <= ORG_SHOWN else show(text[:ORG_SHOWN - 3]) + "..."


def doctor_line(home=None, *, today=None, trusted_keys=None) -> str:
    """The one line `sunglasses doctor` prints about the paid licence. Read-only and offline.

    A machine with no licence file is told so even when the receipts extra is absent: the
    file is looked for first, so a free user is never asked to install anything."""
    try:
        target = live_folder(home) / LICENCE_FILE
    except (ValueError, OSError):
        return _DOCTOR_LINES[MALFORMED]
    try:
        os.lstat(target)
    except (FileNotFoundError, NotADirectoryError):
        return _DOCTOR_LINES[ABSENT]                     # nothing is there
    except OSError:
        return _DOCTOR_LINES[MALFORMED]                  # the path cannot be looked at, which is not the same as nothing there
    result = check_licence(home, today=today, trusted_keys=trusted_keys)
    if result.status == OK:
        org = _short_org(result.org, lambda t: "".join(ch if ch.isprintable() else "?" for ch in t))
        return f"Licence: ok until {result.expires} (UTC) for {org}."
    if result.status == EXPIRED:
        return f"Licence: expired on {result.expires} (UTC)." + _DOCTOR_TAIL
    if result.status == NOT_YET:
        return f"Licence: not valid until {result.issued} (UTC)." + _DOCTOR_TAIL
    return _DOCTOR_LINES.get(result.status, DOCTOR_UNCHECKED)


def _pack_line(status: str, detail: str = "") -> str:
    lines = {
        PACK_ABSENT: "Licence ok, but no pack file was found in the paid folder; showing the free summary.",
        PACK_REFUSED: "The pack file was refused: " + detail + "; showing the free summary.",
        PACK_TOO_NEW: "The pack was issued after this licence ends; showing the free summary.",
        PACK_NOT_CHECKED: "Licence ok; the pack was not checked.",
        PACK_OK: "Licence and pack ok.",
    }
    return lines[status]


def _pack_refused(licence: LicenceResult, detail: str) -> PaidState:
    return PaidState(licence, PACK_REFUSED, _pack_line(PACK_REFUSED, detail), pack_detail=detail)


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
    "PACK_WORDS": "a text in the pack uses a word this product does not use",
}


def _refusal_words(exc: Exception, with_code: bool = True) -> str:
    """Why a pack was refused, in plain words, and with the checker's code after it in brackets unless `with_code` is False
    (the install command speaks in words alone). A refusal that carries no code this module knows keeps the class name alone."""
    code = _refusal_name(exc)
    why = _PACK_WHY.get(code)
    if not with_code:
        return why or "the checker refused it"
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
        return _pack_refused(licence, "it is not a plain file that can be read")
    files = _find_pack(where)
    if files is None:
        return _pack_refused(licence, "the paid folder cannot be listed")
    if not files:
        return PaidState(licence, PACK_ABSENT, _pack_line(PACK_ABSENT))
    if len(files) > 1:
        return _pack_refused(licence, "there is more than one pack file; keep only the newest")
    try:
        raw = _read_regular(files[0], MAX_PACK_BYTES)
    except (ValueError, OSError):
        return _pack_refused(licence, "it is not a plain file that can be read")
    if raw is None:
        return PaidState(licence, PACK_ABSENT, _pack_line(PACK_ABSENT))
    if formula_version is None:
        formula_version = running_formula()
    checker = _pack_checker(verify_pack, formula_version)
    if checker is None:
        return _pack_refused(licence, "the pack checker is not installed")
    try:
        pack = checker(raw, formula_version=formula_version)
    except Exception as exc:                      # the checker's own refusal types
        return _pack_refused(licence, _refusal_words(exc))
    issued = _date(pack.get("issued") if isinstance(pack, dict) else getattr(pack, "issued", None))
    if issued is None:
        return _pack_refused(licence, "it has no issue date")
    if issued > _date(licence.expires):
        return PaidState(licence, PACK_TOO_NEW, _pack_line(PACK_TOO_NEW),
                         pack_detail="the pack was issued after this licence ends")
    return PaidState(licence, PACK_OK, _pack_line(PACK_OK), pack)


def _read_pair(home, folder, today, trusted_keys, verify_pack, formula_version):
    licence = check_licence(home, today=today, trusted_keys=trusted_keys, path=folder / LICENCE_FILE)
    return licence, load_pack(licence, home, verify_pack=verify_pack, formula_version=formula_version, folder=folder)


def paid_state(home=None, *, today=None, trusted_keys=None, verify_pack=None,
               formula_version=None) -> PaidState:
    """Licence first, then the pack, both from the one folder the pointer names.
    Anything short of both = the free summary.

    A renewal can finish while the pair is being read: the pointer moves, and a file of the folder that was
    named goes away or is seen to change. Whenever the first read is not a good pair, the pointer is read ONCE
    more; if it names another folder, both files are read again from that folder, and that second read is the
    answer. The pointer is read twice in all, whether the first read gave a folder or failed."""
    try:
        folder = live_folder(home)
    except (ValueError, OSError):
        # A renewal can replace the pointer while it is read: that read is the one retry, and its folder is the answer.
        try:
            folder = live_folder(home)
        except (ValueError, OSError):
            licence = _result(MALFORMED)
            return PaidState(licence, PACK_NOT_CHECKED, licence.line)
        return _read_pair(home, folder, today, trusted_keys, verify_pack, formula_version)[1]
    licence, state = _read_pair(home, folder, today, trusted_keys, verify_pack, formula_version)
    if licence.ok and state.pack_status in (PACK_OK, PACK_TOO_NEW):
        return state
    try:
        again = live_folder(home)
    except (ValueError, OSError):
        return state
    if again == folder:
        return state
    return _read_pair(home, again, today, trusted_keys, verify_pack, formula_version)[1]


# ------------------------------------------------------------------ the buyer's commands

@dataclasses.dataclass(frozen=True)
class CommandResult:
    ok: bool
    code: int
    lines: tuple


PACK_NAME = re.compile(r"[A-Za-z0-9._-]{1,80}" + re.escape(PACK_SUFFIX))        # used with fullmatch: no line break at the end
DEFAULT_PACK_NAME = "report-card-pack" + PACK_SUFFIX
_WHY = {
    MALFORMED: "it could not be read as a licence",
    TAMPERED: "it does not match its signature",
    UNKNOWN_KEY: "it names a key this version does not trust",
    EXPIRED: "it has expired",
    NOT_YET: "it is not valid yet",
    UNAVAILABLE: "checking it needs the receipts extra (pip install \"sunglasses[receipts]\")",
}


WINDOWS_INSTALL_LINE = "Not installed: on Windows this version cannot lock the licence folder to your account yet."


def _windows() -> bool:
    return sys.platform == "win32"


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


def _without_summary(line: str) -> str:
    """The state line as the status command shows it. The grade prints the free summary after its own line; this command prints none,
    so it does not promise one."""
    tail = "; showing the free summary."
    return line[:-len(tail)] + "." if line.endswith(tail) else line


def status(home=None, *, today=None, trusted_keys=None, verify_pack=None, formula_version=None) -> CommandResult:
    """One plain line per state. Code 0 only when the paid report would run."""
    state = paid_state(home, today=today, trusted_keys=trusted_keys, verify_pack=verify_pack,
                       formula_version=formula_version)
    lic = state.licence
    if not lic.ok:
        return CommandResult(False, 1, (_without_summary(lic.line),))
    lines = [f"Licence ok: {_short_org(lic.org)}, valid until {lic.expires} (UTC)."]
    lines.append("Pack ok." if state.pack_status == PACK_OK else _without_summary(state.pack_line))
    return CommandResult(state.unlocked, 0 if state.unlocked else 1, tuple(lines))


def _new_pack_name(source) -> str:
    name = pathlib.Path(source).name
    return name if PACK_NAME.fullmatch(name) else DEFAULT_PACK_NAME


# ------------------------------------------------------------------ writing, one directory at a time
#
# The licence and the pack are published as one pair. Both are written into a new folder
# (`gen-<16 hex>`) that nothing refers to yet; one rename of the small `CURRENT` file then
# makes that folder the one the paid report reads. Until that rename the earlier pair is
# untouched and fully readable, and after it the new pair is: there is no moment with
# a licence from one install and a pack from another. The earlier folder is removed after.
#
# Every step goes through an open folder (a descriptor), so a folder swapped for a link
# mid-install cannot send a write somewhere else. One lock on the paid folder covers:
# read what is installed, compare the end dates, publish.

NO_PACK_LINE = ("No pack is installed yet, so the paid report stays locked. "
                "Download the pack from your order and run this command again with --pack FILE.")
LOCK_WAIT_SECONDS = 5.0


def _busy_line(wait: float) -> str:
    return ("Not installed: another install, or a program that has the paid folder open, was still using it "
            f"after {wait:g} seconds. Close it or wait for it to finish, then run this command again. "
            "Your earlier files are unchanged.")


def _waiting_line(wait: float) -> str:
    return (f"Another install, or a program that has the paid folder open, is using it; "
            f"waiting up to {wait:g} seconds for it to finish.")


LOCK_BUSY_LINE = _busy_line(LOCK_WAIT_SECONDS)
SYNC_LINE = ("The new files could not be confirmed as written to disk (the folder did not accept a sync). "
             "If the computer loses power soon, run this command again.")
DOTDOT_LINE = ("Not installed: SUNGLASSES_HOME has a '..' in it. Set it to a plain folder path with no '..' "
               "and no links in it, or leave it unset.")
SWITCHED_LINE = ("The new licence is installed, but a later step stopped. Run `sunglasses licence status` to see what the "
                 "paid report reads now.")
CHANGED_LINE = ("Not installed: the paid folder changed while the files were being written. "
                "Your earlier licence and pack are unchanged.")
SEARCH_ONLY_LINE = ("Not installed: a folder on the way to the paid folder cannot be listed. Copy the licence "
                    "and pack files into the paid folder yourself, or set SUNGLASSES_HOME to a folder you own.")
LINK_LINE = ("Not installed: the paid folder is a link. Set SUNGLASSES_HOME to the folder it points to, "
             "or copy the licence and pack files into the paid folder yourself.")
ANCESTOR_LINK_LINE = ("Not installed: a folder on the way to the paid folder is a link (on macOS /tmp and /var are links). "
                      "Set SUNGLASSES_HOME to the real path, or copy the licence and pack files into the paid folder yourself.")


class _Refuse(Exception):
    def __init__(self, line):
        super().__init__(line)
        self.line = line


class _Walk:
    """The folders opened on the way to the paid folder, and the ones this install made."""

    def __init__(self):
        self.fds = []
        self.made = []                         # (parent descriptor, name), outermost first
        self.steps = []                        # (parent descriptor, name, descriptor) for every folder opened by name

    def close(self) -> None:
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []

    def undo(self) -> int:
        """Remove the folders this install made, innermost first. Returns how many stay."""
        left = 0
        for parent_fd, name in reversed(self.made):
            try:
                os.rmdir(name, dir_fd=parent_fd)
            except OSError:
                left += 1
        self.made = []
        return left


def _open_dir_at(parent_fd: int, name: str, walk: _Walk, last: bool) -> int:
    """Open a folder inside another, making it owner-only (0700) when it is new. A link is refused."""
    flags = os.O_RDONLY | _O_DIRECTORY | _NOFOLLOW
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
        walk.fds.append(fd)
        walk.steps.append((parent_fd, name, fd))
        return fd
    except FileNotFoundError:
        pass
    except OSError:
        try:
            linked = stat.S_ISLNK(os.lstat(name, dir_fd=parent_fd).st_mode)
        except OSError:
            linked = False
        if linked:
            raise _Refuse(LINK_LINE if last else ANCESTOR_LINK_LINE) from None
        if not last and sys.exc_info()[1].errno in (errno.EACCES, errno.EPERM):
            raise _Refuse(SEARCH_ONLY_LINE) from None
        raise
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        walk.made.append((parent_fd, name))
    except FileExistsError:
        pass
    fd = os.open(name, flags, dir_fd=parent_fd)
    walk.fds.append(fd)
    walk.steps.append((parent_fd, name, fd))
    if (parent_fd, name) in walk.made:
        os.fchmod(fd, 0o700)                   # the process umask never narrows or widens it
    return fd


def _path_parts(folder: pathlib.Path):
    """Where the walk starts and the folder names below it. Only the user's home folder is
    resolved (it may itself sit behind a link); a path outside it is walked from the root."""
    absolute = os.path.abspath(folder)
    home = os.path.abspath(os.path.expanduser("~"))
    prefix = home.rstrip(os.sep) + os.sep
    if absolute.startswith(prefix):
        return os.path.realpath(home), pathlib.PurePosixPath(absolute[len(prefix):]).parts
    return os.sep, pathlib.PurePosixPath(absolute).parts[1:]


def _open_paid_dir(folder: pathlib.Path, walk: _Walk) -> int:
    """An open descriptor for the paid folder. Every folder below the user's home is opened
    without following a link, and one that does not exist yet is made owner-only. A link
    anywhere on the way is refused before anything is created."""
    start, parts = _path_parts(folder)
    fd = os.open(start, os.O_RDONLY | _O_DIRECTORY)
    walk.fds.append(fd)
    for index, part in enumerate(parts):
        fd = _open_dir_at(fd, part, walk, index == len(parts) - 1)
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    done = 0
    while done < len(view):
        count = os.write(fd, view[done:])
        if count <= 0:
            raise OSError(errno.EIO, "the write stopped early")
        done += count
    if done != len(data):
        raise OSError(errno.EIO, "the write stopped early")


def _forget(dir_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=dir_fd)
    except OSError:
        pass


def _stage(dir_fd: int, data: bytes, tag: str, name=None) -> str:
    """A new owner-only file inside the open folder holding exactly `data`: a temp name
    unless `name` is given. Its name is returned; on any failure the file is gone."""
    name = name or f".{tag}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        _forget(dir_fd, name)
        raise
    return name


def _unreadable(what: str) -> _Refuse:
    return _Refuse(f"Not installed: your current {what} cannot be read in full. Your earlier files are unchanged.")


def _current_file(dir_fd: int, name: str, limit: int, what: str):
    """Bytes of what is installed now: None when there is nothing, b"" when it is there but
    too large to be a valid file. A link, a non-file, a read error, a file that ends early or
    changes while it is read all refuse: the earlier file must be read completely before it is replaced."""
    try:
        info = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise _unreadable(what) from None
    if stat.S_ISLNK(info.st_mode):
        raise _Refuse(f"Not installed: the {what} path in the paid folder is a link.")
    if not stat.S_ISREG(info.st_mode):
        raise _Refuse(f"Not installed: the {what} path in the paid folder is not a plain file.")
    try:
        return _read_regular(name, limit, dir_fd=dir_fd)
    except _Unstable as moved:
        if moved.grew:
            raise _Refuse(f"Not installed: the {what} file grew past its size limit while it was being read, run again. "
                          f"Your earlier licence and pack are unchanged.") from None
        if moved.renamed:
            raise _Refuse(f"Not installed: the {what} file changed while it was being read, run again. "
                          f"Your earlier licence and pack are unchanged.") from None
        raise _unreadable(what) from None
    except ValueError:
        return b""
    except OSError:
        raise _unreadable(what) from None


def _live_dir(root_fd: int):
    """(descriptor, generation name) of the folder the paid report reads now. The descriptor is
    the paid folder itself when no pointer exists (files put there by hand) and None when the
    pointer names a folder that is gone."""
    try:
        raw = _read_regular(POINTER_FILE, 64, dir_fd=root_fd)
    except (ValueError, OSError):
        raise _Refuse("Not installed: the pointer file in the paid folder cannot be read. "
                      "Delete the file named " + POINTER_FILE + " there, then install again. "
                      "Your earlier files are unchanged.") from None
    if raw is None:
        return root_fd, None
    text = raw.decode("ascii", "replace")
    name = text[:-1] if text.endswith("\n") else text
    if not _GEN_NAME.fullmatch(name):
        raise _Refuse("Not installed: the pointer file in the paid folder names nothing usable. "
                      "Delete the file named " + POINTER_FILE + " there, then install again. "
                      "Your earlier files are unchanged.")
    try:
        return os.open(name, os.O_RDONLY | _O_DIRECTORY | _NOFOLLOW, dir_fd=root_fd), name
    except FileNotFoundError:
        return None, name
    except OSError:
        raise _unreadable("licence and pack folder") from None


class _GenLeft(OSError):
    """Making the new folder failed, and the part-made folder could not be removed either; `name` is what stays."""

    def __init__(self, name):
        super().__init__(errno.EIO, "a folder made for this install could not be set up")
        self.name = name


def _make_gen(root_fd: int) -> tuple:
    """A new owner-only folder for the next pair: (name, descriptor, (device, number)). When setting it up fails
    and the folder cannot be removed, _GenLeft names what stays, so the install can say so."""
    name = "gen-" + secrets.token_hex(8)
    os.mkdir(name, 0o700, dir_fd=root_fd)
    fd = None
    ident = None
    try:
        made = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        ident = (made.st_dev, made.st_ino)
        fd = os.open(name, os.O_RDONLY | _O_DIRECTORY | _NOFOLLOW, dir_fd=root_fd)
        os.fchmod(fd, 0o700)
        held = os.fstat(fd)
        if (held.st_dev, held.st_ino) != ident:
            raise OSError(errno.ESTALE, "the new folder is not the one that was made")
        return name, fd, ident
    except BaseException as why:
        gone = ident is not None and _remove_gen(root_fd, name, expect=ident, fd=fd, known=[])
        if fd is not None:
            os.close(fd)
        if not gone:
            raise _GenLeft(name) from why
        raise


def _writable_name(name: str) -> bool:
    """A name the one-name-per-line list can carry whole: a plain name with no path part and no control character (a line
    break among them), made of characters that encode."""
    if not name or name in (".", "..", WRITTEN_FILE) or "/" in name or len(name) > 255:
        return False
    return all(31 < ord(ch) != 127 and not 0x80 <= ord(ch) <= 0x9F and ch not in "\u2028\u2029" and not 0xD800 <= ord(ch) <= 0xDFFF
               for ch in name)


def _listed_names(fd: int):
    """The names our own list file in this folder gives, or None when there is no usable list. Only names of the shape this
    program writes are taken: plain names, with no path part; any other line makes the whole list unusable."""
    try:
        raw = _read_regular(WRITTEN_FILE, 4096, dir_fd=fd)
    except (ValueError, OSError):
        return None
    if raw is None:
        return None
    try:
        names = raw.decode("utf-8").split("\n")
    except UnicodeError:
        return None
    if names and names[-1] == "":
        names.pop()
    if not names or len(names) > 2 or len(set(names)) != len(names):
        return None
    for name in names:
        if not _writable_name(name):
            return None
    if sum(1 for n in names if n == LICENCE_FILE) != 1 or sum(1 for n in names if n.endswith(PACK_SUFFIX)) > 1:
        return None                           # a generation of ours always lists its licence; a list without it is not ours
    if any(n != LICENCE_FILE and not n.endswith(PACK_SUFFIX) for n in names):
        return None                           # a name this program never writes: the list is not ours
    return names


def _remove_gen(root_fd: int, name: str, expect=None, fd=None, known=None) -> bool:
    """Remove one generation folder this program made: exactly the files its own list file names, the list, then the
    folder if nothing else is in it. A folder with no list of ours is never touched, unless `expect` (device, number)
    says this install made it a moment ago and it is still that folder: then only an empty one is removed (nothing in it
    is unlinked). With `fd`, the folder is the one that descriptor holds (the caller closes it), so the folder is not
    opened a second time by name. `known` (with `expect`) is what this install put in the folder: those names go, whatever
    the list says, because this install wrote them. False when the folder stays."""
    own = fd is None
    if own:
        try:
            fd = os.open(name, os.O_RDONLY | _O_DIRECTORY | _NOFOLLOW, dir_fd=root_fd)
        except FileNotFoundError:
            return True
        except OSError:
            if expect is None:
                return False                      # not a folder we can hold, and not made by this install: not ours to remove
            fd = None                             # made by this install but not readable: only an empty one goes, below
    try:
        if fd is None:
            names, held = None, None
        else:
            held = os.fstat(fd)
            if expect is not None and (held.st_dev, held.st_ino) != tuple(expect):
                return False
            names = list(known) if (known is not None and expect is not None) else _listed_names(fd)
        if names is None:
            if expect is None:
                return False                      # no list of ours and not made by this install: never touched
        else:
            gone = True
            for entry in names:
                try:
                    if stat.S_ISREG(os.lstat(entry, dir_fd=fd).st_mode):
                        os.unlink(entry, dir_fd=fd)
                except FileNotFoundError:
                    pass
                except OSError:
                    gone = False
            if not gone:
                return False                      # our list stays until every file it names is gone, so a later sweep can finish
            try:
                os.unlink(WRITTEN_FILE, dir_fd=fd)
            except FileNotFoundError:
                if known is None:
                    return False
            except OSError:
                return False
    except OSError:
        return False
    finally:
        if own and fd is not None:
            os.close(fd)
    try:
        if expect is not None and not _same_dir(root_fd, name, expect):
            return False
        os.rmdir(name, dir_fd=root_fd)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _same_dir(root_fd: int, name: str, ident) -> bool:
    try:
        now = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISDIR(now.st_mode) and (now.st_dev, now.st_ino) == tuple(ident)


def _forget_pointer_temp(root_fd: int, name: str) -> bool:
    """Remove what an install that was stopped left as its pointer temp: a plain file holding exactly one generation name
    and a line break, which is all this program ever writes there. Anything else of that name stays."""
    try:
        if not stat.S_ISREG(os.lstat(name, dir_fd=root_fd).st_mode):
            return False
        data = _read_regular(name, 64, dir_fd=root_fd)
        if data is None or not re.fullmatch(rb"gen-[0-9a-f]{16}\n", data):
            return False
        os.unlink(name, dir_fd=root_fd)
    except FileNotFoundError:
        return True
    except (ValueError, OSError):
        return False
    return True


def _sweep(root_fd: int, keep: str, previous):
    """After the new pair is live: remove older generation folders. The folder this install
    replaced stays (a reader may still be in it); it goes with the next install. A licence or pack
    left loose in the paid folder (put there by hand) stays and is counted: the pointer decides what is read, and what this
    program did not write is not deleted. A generation folder goes only through its own list file (see _remove_gen); one
    without our list stays and is counted, empty or not. A stopped install's pointer temp goes when its content is the
    one line this program writes. Returns (how many items
    stay, True), or (0, False) when the paid folder could not be listed."""
    stuck = 0
    try:
        names = sorted(os.listdir(root_fd))
    except OSError:
        return 0, False
    for name in names:
        if name == keep or name == previous:
            continue
        if _GEN_NAME.fullmatch(name):
            stuck += 0 if _remove_gen(root_fd, name) else 1
        elif name == LICENCE_FILE or name.endswith(PACK_SUFFIX):
            stuck += 1                            # put there by hand: the pointer decides what is read, and it is not ours to delete
        elif _POINTER_TEMP.fullmatch(name):
            stuck += 0 if _forget_pointer_temp(root_fd, name) else 1
    return stuck, True


def _carried_packs(live_fd, pack_bytes) -> list:
    """The packs of the current pair that move into the new one when no new pack is given. Every name that ends in the
    pack suffix counts: whether a pack is expected is decided from the names, before anything is read. One that is not a
    plain file, is empty or is over the size bound refuses the install (it is never left behind), and so do two packs
    (the reader refuses a folder with two)."""
    if pack_bytes is not None or live_fd is None:
        return []
    try:
        names = sorted(n for n in os.listdir(live_fd) if n.endswith(PACK_SUFFIX))
    except OSError:
        raise _unreadable("pack") from None
    if len(names) > 1:
        raise _Refuse("Not installed: the pack kept from your earlier install is refused (there is more than one pack file; "
                      "keep only the newest). Run this command again with --pack FILE and the current pack from your order. "
                      "Your earlier licence and pack are unchanged.")
    carried = []
    for name in names:
        if not _writable_name(name):
            raise _Refuse("Not installed: the pack kept from your earlier install has a name this program cannot record "
                          "(a line break or another control character in it). Run this command again with --pack FILE and the "
                          "current pack from your order. Your earlier licence and pack are unchanged.")
        try:
            plain = stat.S_ISREG(os.lstat(name, dir_fd=live_fd).st_mode)
        except OSError:
            raise _unreadable("pack") from None
        data = _current_file(live_fd, name, MAX_PACK_BYTES, "pack") if plain else None
        if not data:
            raise _Refuse("Not installed: the pack kept from your earlier install is empty, too large or not a plain file. "
                          "Run this command again with --pack FILE and the current pack from your order. "
                          "Your earlier licence and pack are unchanged.")
        carried.append((name, data))
    return carried


def _close_quietly(fd) -> None:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


def _path_held(walk: _Walk) -> bool:
    """True while every folder on the way to the paid folder still is the folder this install
    opened. Each name is looked at inside the folder that holds it, without following a link:
    a name swapped for a link, even one that leads to the same folder, is a change."""
    for parent_fd, name, fd in walk.steps:
        try:
            now = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            held = os.fstat(fd)
        except OSError:
            return False
        if stat.S_ISLNK(now.st_mode) or (now.st_dev, now.st_ino) != (held.st_dev, held.st_ino):
            return False
    return True


def _name_holds(root_fd: int, name: str, fd: int) -> bool:
    """True while `name` inside the paid folder is the generation folder this install holds open."""
    try:
        now = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        held = os.fstat(fd)
    except OSError:
        return False
    return stat.S_ISDIR(now.st_mode) and (now.st_dev, now.st_ino) == (held.st_dev, held.st_ino)


class _Progress:
    """What one install has to say besides its result: notes, each once."""

    def __init__(self):
        self.notes = []
        self.sync_failed = False               # a folder did not accept a sync: nothing older is deleted in this run
        self.switched = False                  # the pointer has moved: the new pair is what is read now

    def note(self, line: str) -> None:
        if line not in self.notes:
            self.notes.append(line)


def _sync(fd: int, progress: _Progress) -> None:
    try:
        os.fsync(fd)
    except OSError:
        progress.sync_failed = True
        progress.note(SYNC_LINE)


def _staged_problem(gen_path, expect_pack, kept, *, today, trusted_keys, verify_pack, formula_version):
    """None when the reader's own loader takes the staged folder as it will be read: a good licence,
    and exactly one pack that checks, for the formula this version runs, with a fitting issue date.
    Otherwise the reason, in fixed words."""
    licence = check_licence(None, today=today, trusted_keys=trusted_keys, path=gen_path / LICENCE_FILE)
    if not licence.ok:
        return ("Not installed: the new licence did not read back as a good one. "
                "Your earlier licence and pack are unchanged.")
    state = load_pack(licence, folder=gen_path, verify_pack=verify_pack, formula_version=formula_version)
    if state.pack_status == PACK_OK or (state.pack_status == PACK_ABSENT and not expect_pack):
        return None
    which = "the pack kept from your earlier install" if kept else "the pack you gave"
    why = state.pack_detail or "the pack was not found in the new folder"
    return (f"Not installed: {which} is refused ({why}). Run this command again with --pack FILE and the "
            f"current pack from your order. Your earlier licence and pack are unchanged.")


def _publish(root_fd, walk, folder, data, new, pack_bytes, pack_name, progress, *, today, trusted_keys,
             verify_pack, formula_version) -> CommandResult:
    """The part of an install that needs the folder lock. Nothing is switched until the staged
    folder has been read back through the reader's own loader and every folder on the way is the one
    that was opened."""
    live_fd, live_name = _live_dir(root_fd)
    try:
        existing = _current_file(live_fd, LICENCE_FILE, MAX_LICENCE_BYTES, "licence") if live_fd is not None else None
        if existing:
            current = check_licence_bytes(existing, today=today, trusted_keys=trusted_keys)
            if current.ok and _date(current.expires) > _date(new.expires):
                raise _Refuse(f"Not installed: the licence already here runs longer (until {current.expires} (UTC)).")
        if pack_name is not None and live_fd is not None:
            _current_file(live_fd, pack_name, MAX_PACK_BYTES, "pack")      # a link or a folder in its place refuses
        carried = _carried_packs(live_fd, pack_bytes)
    finally:
        if live_fd is not None and live_fd != root_fd:
            os.close(live_fd)
    os.fchmod(root_fd, 0o700)                                  # only after every check above passed

    gen_name = gen_fd = gen_ident = pointer_temp = None
    left_name = None
    put = []
    try:
        try:
            gen_name, gen_fd, gen_ident = _make_gen(root_fd)
            put = [LICENCE_FILE] + ([pack_name] if pack_bytes is not None else []) + [n for n, _kept in carried]
            _stage(gen_fd, ("\n".join(put) + "\n").encode("utf-8"), "list", name=WRITTEN_FILE)      # first: a stop leaves the list naming what may be there
            _stage(gen_fd, data, "licence", name=LICENCE_FILE)
            if pack_bytes is not None:
                _stage(gen_fd, pack_bytes, "pack", name=pack_name)
            for name, kept in carried:
                _stage(gen_fd, kept, "pack", name=name)
            _sync(gen_fd, progress)
            if not _path_held(walk) or not _name_holds(root_fd, gen_name, gen_fd):
                raise _Refuse(CHANGED_LINE)                    # the loader below reads by name: first be sure the name is ours
            problem = _staged_problem(folder / gen_name, pack_bytes is not None or bool(carried), pack_bytes is None,
                                      today=today, trusted_keys=trusted_keys, verify_pack=verify_pack,
                                      formula_version=formula_version)
            if problem:
                raise _Refuse(problem)
            pointer_temp = _stage(root_fd, (gen_name + "\n").encode("ascii"), "pointer")
            if not _path_held(walk) or not _name_holds(root_fd, gen_name, gen_fd):
                raise _Refuse(CHANGED_LINE)
            try:
                os.replace(pointer_temp, POINTER_FILE, src_dir_fd=root_fd, dst_dir_fd=root_fd)     # the one step that switches the pair
                progress.switched = True
            except OSError:
                raise _Refuse("Not installed: the files could not be put in place. "
                              "Your earlier licence and pack are unchanged.") from None
        except _Refuse as refusal:
            line = refusal.line
        except OSError as why:
            if isinstance(why, _GenLeft):
                left_name = why.name
            line = "Not installed: the files could not be written. Your earlier licence and pack are unchanged."
        else:
            line = None
    except BaseException:
        _close_quietly(gen_fd)
        raise
    if line is None:
        _close_quietly(gen_fd)                                # held open until the pointer has moved
    else:
        if pointer_temp is not None:
            _forget(root_fd, pointer_temp)
        extra = ()
        try:
            removed = gen_name is None or _remove_gen(root_fd, gen_name, expect=gen_ident, fd=gen_fd, known=put)     # through the held folder
        finally:
            _close_quietly(gen_fd)
        if not removed:
            left_name = gen_name
        if left_name is not None:
            extra = (f"A folder made for this install ({left_name}) was left in place in the paid folder; "
                     f"the paid report does not use it, so delete it when you can.",)
        return CommandResult(False, 1, (line,) + extra + tuple(progress.notes))

    # From here the new pair is live. Nothing below may say the earlier files are unchanged.
    lines = [f"Licence installed: {_short_org(new.org)}, valid until {new.expires} (UTC)."]
    if pack_bytes is not None:
        lines.append("Pack installed.")
    elif not carried:
        lines.append(NO_PACK_LINE)
    else:
        lines.append("Pack kept.")
    try:
        _sync(root_fd, progress)
        if progress.sync_failed:
            stuck, listed = 0, True                  # a folder did not accept a sync: nothing older is deleted in this run
        else:
            stuck, listed = _sweep(root_fd, gen_name, live_name)
    except Exception:
        stuck, listed = 0, None
    lines.extend(progress.notes)
    if listed is None:
        lines.append(f"Tidying up the older files stopped early; the paid report does not use them. "
                     f"Folder: {printable(str(folder))}")
    elif progress.sync_failed:
        lines.append("Older files were left in place because the new files could not be confirmed on disk; the paid report "
                     "does not use them. Run this command again once it can.")
    elif not listed:
        lines.append(f"Older files in the paid folder could not be listed, so none were tidied up; the paid report "
                     f"does not use them. Folder: {printable(str(folder))}")
    elif stuck:
        lines.append(f"{stuck} older folder(s) or file(s) in the paid folder were left in place: they hold files this program "
                     f"did not write, or could not be removed. The paid report does not use them, so delete them when you "
                     f"can. Folder: {printable(str(folder))}")
    return CommandResult(True, 0, tuple(lines))


def _undone(walk: _Walk, result: CommandResult) -> CommandResult:
    """A refused install leaves no new folder behind; one that cannot be removed is said so."""
    left = walk.undo()
    if left:
        return CommandResult(result.ok, result.code, result.lines + (
            f"{left} folder(s) made for this install were left in place.",))
    return result


def _take_lock(fd: int, wait: float, notify=None) -> None:
    """The exclusive lock on the paid folder, asked for without blocking and tried again for up to
    `wait` seconds. The first time it is busy, `notify` is given a line that says how long this
    will wait; after the wait, a refusal line instead of a command that never returns."""
    import fcntl
    end = time.monotonic() + wait
    told = False
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if not told and notify is not None:
                told = True
                notify(_waiting_line(wait))
            if time.monotonic() >= end:
                raise _Refuse(_busy_line(wait)) from None
            time.sleep(0.05)


def install(file, pack=None, *, home=None, today=None, trusted_keys=None, verify_pack=None,
            formula_version=None, lock_wait=LOCK_WAIT_SECONDS, notify=None) -> CommandResult:
    """Check FILE (and PACK) completely, then copy. A file that fails any check
    is never copied, and a good licence is never replaced by a worse one."""
    if _windows():
        return _refused(2, WINDOWS_INSTALL_LINE)
    data, problem = _plain_source(file, 1024 * 1024)
    if problem:
        return problem
    new = check_licence_bytes(data, today=today, trusted_keys=trusted_keys)
    if not new.ok:
        return _refused(1, f"Not installed: {_WHY.get(new.status, 'it is not a valid licence')}.")

    if formula_version is None:
        formula_version = running_formula()
    pack_bytes = None
    if pack is not None:
        pack_bytes, problem = _plain_source(pack, MAX_PACK_BYTES + 1)
        if problem:
            return problem
        if len(pack_bytes) > MAX_PACK_BYTES:
            return _refused(1, "Not installed: the pack file is too large.")
        checker = _pack_checker(verify_pack, formula_version)
        if checker is None:
            return _refused(1, "Not installed: the pack checker is not available in this version.")
        try:
            checked = (checker(pack_bytes) if formula_version is None
                       else checker(pack_bytes, formula_version=formula_version))
        except Exception as exc:
            return _refused(1, f"Not installed: {_refusal_words(exc, with_code=False)}.")
        issued = _date(checked.get("issued") if isinstance(checked, dict) else getattr(checked, "issued", None))
        if issued is None:
            return _refused(1, "Not installed: the pack has no issue date.")
        if issued > _date(new.expires):
            return _refused(1, "Not installed: the pack was issued after this licence ends.")

    folder = drop_dir(home)
    if ".." in pathlib.PurePath(str(folder)).parts:           # before any path is made absolute: a '..' would hide a link from the walk
        return _refused(1, DOTDOT_LINE)
    pack_name = _new_pack_name(pack) if pack_bytes is not None else None
    walk = _Walk()
    progress = _Progress()
    try:
        try:
            dir_fd = _open_paid_dir(folder, walk)
        except _Refuse as refusal:
            return _undone(walk, _refused(1, refusal.line))
        except OSError:
            return _undone(walk, _refused(1, "Not installed: the paid folder could not be opened safely. "
                                             "Your earlier licence and pack are unchanged."))
        try:
            _take_lock(dir_fd, lock_wait, notify)
            result = _publish(dir_fd, walk, folder, data, new, pack_bytes, pack_name, progress, today=today,
                              trusted_keys=trusted_keys, verify_pack=verify_pack, formula_version=formula_version)
        except (_Refuse, OSError) as why:
            if progress.switched:
                # The pointer has moved: the new pair is what is read now, whatever stopped after it.
                result = CommandResult(True, 0, (SWITCHED_LINE,) + tuple(progress.notes))
            elif isinstance(why, _Refuse):
                result = CommandResult(False, 1, (why.line,) + tuple(progress.notes))
            else:
                result = CommandResult(False, 1, ("Not installed: the files could not be written. Your earlier licence and pack "
                                                  "are unchanged.",) + tuple(progress.notes))
        return result if result.ok else _undone(walk, result)
    finally:
        walk.close()
