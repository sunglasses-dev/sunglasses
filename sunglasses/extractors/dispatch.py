"""
File → text routing for scanning.

`SunglassesEngine.scan_file()` was a raw `open().read()`, so the
CLI's `scan --file` read PDFs and images as bytes and reported "no threats detected"
on files whose payload lived in a compressed content stream. The extractors in this
package existed and worked; nothing routed to them. (The MCP `scan_file` tool was
never affected — it already went through `SunglassesScanner.scan_auto()`. Two
surfaces, two answers for the same file, which is how the audit found it.)

The routing lives here, in one place, because BOTH file-scanning entry points now
use it: `engine.scan_file()` and `SunglassesScanner.scan_fast()`. Leaving them with
separate extension tables and separate extractor calls is how the two surfaces
disagreed in the first place — one file, one owner.

Contract:
    extract_file_sources(path) -> ExtractionResult

`complete` is the field that matters. False means we could not read part of the file,
and a caller must not present the verdict as a clean bill of health. A scanner that
cannot read a file and says "clean" is worse than no scanner, so the failure is
carried in the return value rather than swallowed.
"""

import os
import stat

from . import archive_listing
from .member import Member, display_name

IMAGE_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tiff", ".tif", ".webp",
}
PDF_EXTENSIONS = {".pdf"}

# Set SUNGLASSES_DISABLE_EXTRACTORS=1 to force the raw-text path. Used by the test
# suite to exercise the degraded branch on a machine that has the extras installed,
# and available to a user who wants byte-level scanning on purpose.
_DISABLE_ENV = "SUNGLASSES_DISABLE_EXTRACTORS"


class UnreadableFile(OSError):
    """The file exists but could not be read: permissions, I/O error, bad symlink.

    This is an OPERATIONAL failure, not a verdict, and it has to be raised as its
    own type rather than left to escape as a bare OSError. An uncaught OSError
    terminates the process with Python's default exit code 1 — which is the code
    this package uses for "threat found" — so before this guard a permissions
    problem was reported to the caller as an agent-targeted injection. Callers
    map this to the usage/operational exit code (2), never to a finding.
    """

    def __init__(self, path, cause):
        self.path = path
        self.cause = cause
        detail = getattr(cause, "strerror", None) or str(cause)
        super().__init__(f"could not read {path}: {detail}")


class NonRegularFile(UnreadableFile):
    """The path exists but is not a regular file: FIFO, socket, device, directory.

    v0.5.6 round 4. ``_probe_readable`` used to prove readability by
    OPENING the path. Opening a read-only FIFO with no writer BLOCKS in the kernel,
    so an MCP ``scan_file`` on a named pipe never returned a result at all -- the
    server simply stopped answering, which is worse than a wrong answer because a
    caller cannot even time it out meaningfully. The CLI reached exit 2 only
    because it happened to hit a different guard first.

    So the type check now happens on ``os.stat`` metadata, before any file object
    exists. This subclasses ``UnreadableFile`` deliberately: every caller in the
    package -- CLI, MCP, library helpers -- already maps that to the operational
    outcome (exit 2 / ``isError: true``), and an operational refusal is exactly the
    right answer for "this is not a thing we can scan". Inheriting the mapping is
    subtraction; a parallel error path would be one more place to disagree.
    """

    def __init__(self, path, kind):
        self.path = path
        self.kind = kind
        # Deliberately NOT an OSError cause: nothing failed, we refused. The
        # sentence has to survive into the CLI/MCP message unchanged.
        OSError.__init__(self, f"not a regular file: {path} is a {kind}")


def _describe_file_type(mode) -> str:
    """Name the thing we were handed, so the refusal is checkable by a human."""
    for predicate, label in (
        (stat.S_ISDIR, "directory"),
        (stat.S_ISFIFO, "named pipe (FIFO)"),
        (stat.S_ISSOCK, "socket"),
        (stat.S_ISCHR, "character device"),
        (stat.S_ISBLK, "block device"),
        (stat.S_ISLNK, "symbolic link"),
    ):
        if predicate(mode):
            return label
    return "non-regular file"


class ExtractionResult:
    """Text pulled out of a file, plus an honest account of what we could not read."""

    __slots__ = ("sources", "warnings", "complete")

    def __init__(self, sources, warnings=None, complete=True):
        self.sources = sources              # list[(label, text)]
        self.warnings = warnings or []      # list[str], user-facing
        self.complete = complete            # False => verdict is not a clean bill

    @property
    def text(self) -> str:
        return "\n".join(text for _, text in self.sources if text)

    @property
    def labels(self) -> list:
        return [label for label, _ in self.sources]


def _extractors_disabled() -> bool:
    return os.environ.get(_DISABLE_ENV) in ("1", "true", "yes")


def _read_raw(path: str) -> str:
    """Bytes as text, dropping what will not decode. Prefer `read_text_source()`.

    Kept because two callers want the lossy string and already report incomplete
    for their own reasons (the PDF raw-bytes fallback, the extractors-disabled
    branch). Anything that reports on coverage must use `read_text_source()`.
    """
    return read_text_source(path)[0]


def decode_lossy(raw: bytes):
    """Decode UTF-8 keeping every byte that decodes, and count exactly those that do not.

    Returns ``(text, undecodable_bytes, first_bad_offset)``.

    v0.5.6 round 5. The previous version decoded with
    ``errors="replace"``, counted the U+FFFD characters and then stripped every
    U+FFFD from the result. Three things were wrong with that:

      * a two-byte unfinished sequence produces ONE replacement character, so it
        was reported as one unread byte when two went unread;
      * a file containing a LEGITIMATE U+FFFD -- a perfectly valid character --
        had it counted as damage and then deleted from the text we scanned, so a
        payload could hide behind a real replacement character;
      * the count was therefore a number about the decoder's output rather than
        about the input, while being published as a statement about the input.

    The bytes are counted where the failure actually is: each ``UnicodeDecodeError``
    reports the exact ``[start, end)`` span it could not decode, so the count is
    the sum of those spans. Everything outside them is kept verbatim, U+FFFD
    included.
    """
    if not raw:
        return "", 0, None

    parts = []
    undecodable = 0
    first_bad = None
    index = 0
    while index < len(raw):
        try:
            parts.append(raw[index:].decode("utf-8"))
            break
        except UnicodeDecodeError as exc:
            parts.append(raw[index:index + exc.start].decode("utf-8"))
            if first_bad is None:
                first_bad = index + exc.start
            undecodable += exc.end - exc.start
            index += exc.end
    return "".join(parts), undecodable, first_bad


def read_text_source(path: str):
    """Return (text, warnings). Bytes we could not decode are named, not hidden.

    Every text read in this package was `open(..., errors="ignore")`,
    which DROPS undecodable bytes and reports nothing. A 256-byte file of 0xff/0x00
    pairs scanned as 128 bytes and came back `inspection_complete: true, is_clean:
    true`: half the file was discarded and the document claimed a full inspection.
    That is the release's own invariant -- content we did not read cannot be counted
    as content we cleared -- and it was reachable from `scan --file` on any file that
    is not valid UTF-8.

    Latin-1 text, a mis-labelled binary and a truncated multi-byte sequence all land
    here. We still scan what decodes (dropping the file entirely would lose real
    coverage), but the answer is INCOMPLETE and says how many bytes went unread.
    """
    if isinstance(path, Member):
        raw = bytes(path)
    else:
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            raise UnreadableFile(path, exc) from exc

    text, undecodable, first_bad = decode_lossy(raw)
    if not undecodable:
        return text, []
    return text, [
        f"{display_name(path)} is not valid UTF-8 — {undecodable} byte(s) could "
        f"not be decoded and were NOT inspected (first at offset {first_bad}). "
        f"Only the text that decoded was scanned."
    ]


def _extract_image(path: str):
    """OCR + EXIF/text-chunk metadata + any QR codes in the image."""
    sources, warnings, complete = [], [], True

    try:
        from .image import ImageExtractor
        extractor = ImageExtractor()
        sources.extend(extractor.extract(path))
        for failure in getattr(extractor, "failures", []):
            # OCR (or another sub-extractor) did not run. Name it, and mark the scan
            # incomplete: an image whose text was never read is not a clean image.
            complete = False
            warnings.append(
                f"{display_name(path)} not fully read — {failure}."
            )
    except ImportError:
        complete = False
        warnings.append(
            "Image text not extracted (OCR/metadata) — install: pip install 'sunglasses[media]'"
        )
    except Exception as exc:  # a corrupt image must not take the scan down
        complete = False
        warnings.append(f"Image extraction failed ({exc.__class__.__name__}) — text not read.")

    from .qr import ZbarLibraryMissing   # qr.py imports nothing heavy, so this cannot fail the way the decoder can
    try:
        from .qr import QRExtractor
        qr_extractor = QRExtractor()
        sources.extend(("qr:" + label, text) for label, text in qr_extractor.extract(path))
        for failure in getattr(qr_extractor, "failures", []):
            # The QR extractor's `failures` list is read here, not only the case where the
            # whole decoder fails. A frame the decoder skipped is a coverage loss: without
            # this loop the image would come back complete because nothing asked the
            # decoder what it had not looked at.
            complete = False
            warnings.append(
                f"{display_name(path)} not fully read — {failure}."
            )
    except ZbarLibraryMissing:
        # The Python side is installed; what is absent is the system library. Telling a person who just
        # installed the extra to install it again sends them in a circle.
        complete = False
        warnings.append(
            "QR codes not decoded — the zbar system library is missing: brew install zbar (Mac; "
            "on an Apple-silicon Mac also export DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib) "
            "or apt install libzbar0 (Linux)"
        )
    except ImportError:
        # QR is a narrower claim than OCR; say so separately rather than lumping them.
        complete = False
        warnings.append(
            "QR codes not decoded — install: pip install 'sunglasses[media]'"
        )
    except Exception as exc:
        complete = False
        warnings.append(f"QR decoding failed ({exc.__class__.__name__}).")

    return ExtractionResult(sources, warnings, complete)


def _extract_pdf(path: str):
    """Page text + document metadata + annotations.

    v0.5.6 round 4: the extractor's ``failures`` list was never read
    here. A valid PDF whose annotation array held one malformed element made
    ``_extract_annotations`` abandon the loop, the following instruction-bearing
    annotation was never extracted, and this returned ``complete=True`` -- CLI
    exit 0, clean, no warning. The sub-parser knew it had given up; nothing asked.
    """
    try:
        from .pdf import PDFExtractor
        extractor = PDFExtractor()
        sources = extractor.extract(path)
        failures = list(getattr(extractor, "failures", []))
        if failures:
            return ExtractionResult(
                sources,
                [f"PDF partly unread — {failure}. That content was NOT inspected."
                 for failure in failures],
                complete=False,
            )
        return ExtractionResult(sources)
    except ImportError:
        # Fall back to the raw bytes so an uncompressed PDF still gets looked at —
        # but flag it, because the common case (FlateDecode) yields nothing and a
        # silent PASS here is exactly the bug this module exists to kill.
        return ExtractionResult(
            [("pdf:raw-bytes", _read_raw(path))],
            [
                "PDF text layer not extracted — install: pip install 'sunglasses[media]'. "
                "Only uncompressed text was visible; a normal PDF stores text compressed."
            ],
            complete=False,
        )
    except Exception as exc:
        return ExtractionResult(
            [],
            [f"PDF extraction failed ({exc.__class__.__name__}) — file not read."],
            complete=False,
        )


# --------------------------------------------------------------------------
# Format identification by CONTENT (v0.5.6).
#
# The extension is a claim made by whoever named the file. Routing on it meant a
# ZIP called `notes.txt` had its raw deflate bytes scanned as prose, matched
# nothing — compressed bytes never do — and was reported as a complete, clean
# scan. The suffix is now a hint; the first bytes decide.
# --------------------------------------------------------------------------

# (magic bytes, offset, label) for things we can route to a real extractor.
_MAGIC_PDF = (b"%PDF-", 0)
_MAGIC_IMAGE = [
    (b"\x89PNG\r\n\x1a\n", 0),
    (b"\xff\xd8\xff", 0),          # JPEG
    (b"GIF87a", 0), (b"GIF89a", 0),
    (b"BM", 0),                      # BMP
    (b"II*\x00", 0), (b"MM\x00*", 0),  # TIFF
]

# Containers and binaries we deliberately do NOT parse. Not scanning them is a
# defensible choice; reporting them CLEAN was not. v0.5.6 adds no archive parser —
# it stops lying about the ones it cannot read.
_MAGIC_OPAQUE = [
    (b"PK\x03\x04", 0, "ZIP archive"),
    (b"PK\x05\x06", 0, "empty ZIP archive"),
    (b"PK\x07\x08", 0, "spanned ZIP archive"),
    (b"\x1f\x8b", 0, "gzip stream"),
    (b"BZh", 0, "bzip2 stream"),
    (b"\xfd7zXZ\x00", 0, "xz stream"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive"),
    (b"Rar!\x1a\x07", 0, "RAR archive"),
    (b"ustar", 257, "tar archive"),
    (b"\x7fELF", 0, "ELF executable"),
    (b"MZ", 0, "PE/DOS executable"),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O executable"),
    (b"\xce\xfa\xed\xfe", 0, "Mach-O executable"),
    (b"\xd0\xcf\x11\xe0", 0, "OLE compound document"),
    (b"SQLite format 3\x00", 0, "SQLite database"),
]

# Media: a real extractor exists, but only behind --deep. Without it nothing is
# transcribed, so the honest answer is "not inspected", never "clean".
_MAGIC_MEDIA = [
    (b"ID3", 0, "MP3 audio"),
    (b"\xff\xfb", 0, "MP3 audio"), (b"\xff\xf3", 0, "MP3 audio"), (b"\xff\xf2", 0, "MP3 audio"),
    (b"OggS", 0, "Ogg stream"),
    (b"fLaC", 0, "FLAC audio"),
    (b"RIFF", 0, "RIFF container (WAV/AVI)"),
    (b"ftyp", 4, "ISO media (MP4/MOV/M4A)"),
    (b"\x1a\x45\xdf\xa3", 0, "Matroska/WebM"),
    (b"FORM", 0, "AIFF audio"),
]


def _is_pyc(head: bytes) -> bool:
    """Compiled Python: a 2-byte version magic, then CR LF, then a flags word.

    PEP 552 lays the header out as four 32-bit words: magic number, a bit field of which
    only bits 0 and 1 are defined, then the timestamp and size (or a source hash). The
    version magic changes with every Python minor, so it is not matched; the CR LF at
    offset 2 and a flags word of 0..3 are the same in all of them, and a text file has no
    NUL bytes to fill the top three bytes of that word.
    """
    return len(head) >= 8 and head[2:4] == b"\r\n" and head[4] <= 3 and head[5:8] == b"\0\0\0"


def _cafebabe_label(head: bytes):
    """Label for the 4 bytes 0xCAFEBABE, which open two unrelated formats.

    A Java class file follows them with minor_version and major_version (2 bytes each) and
    the JVM specification (section 4.1) puts the lowest supported major at 45. A Mach-O fat
    binary follows them with `nfat_arch`, a 32-bit count of architectures (mach-o/fat.h),
    which is a handful, so its low two bytes sit far below 45. When those two bytes are 45
    or more it is a class file; below that the bytes cannot say, and the label names both.
    """
    if head[:4] != b"\xca\xfe\xba\xbe":
        return None
    if len(head) >= 8 and int.from_bytes(head[6:8], "big") >= 45:
        return "Java class file"
    return "Mach-O fat binary or Java class file"

_SNIFF_BYTES = 512


def _sniff(path: str) -> bytes:
    if isinstance(path, Member):
        return bytes(path[:_SNIFF_BYTES])
    try:
        with open(path, "rb") as fh:
            return fh.read(_SNIFF_BYTES)
    except OSError:
        return b""


def _probe_readable(path: str) -> None:
    """Raise UnreadableFile unless this is a regular file we can actually read.

    This runs BEFORE identify(), deliberately. identify() falls back to the file
    suffix when the magic sniff comes back empty, and `_sniff` swallows OSError --
    so an unreadable `.png` was routed to the image branch, which never attempts a
    read, and the scan came back "incomplete" (3) instead of "operational error" (2).
    Guarding the branches that read is not enough when a branch that does not read
    can be selected by filename alone. Checking first covers every branch at once.

    ORDER MATTERS (round 4). The file TYPE is checked on stat metadata
    first, because the readability check opens the path and opening a FIFO with no
    writer blocks forever. A probe that hangs is not a probe.
    """
    if isinstance(path, Member):
        return          # already read: there is no file left to probe
    try:
        st = os.stat(path)
    except OSError as exc:
        raise UnreadableFile(path, exc) from exc

    if not stat.S_ISREG(st.st_mode):
        raise NonRegularFile(path, _describe_file_type(st.st_mode))

    try:
        with open(path, "rb") as fh:
            fh.read(1)
    except OSError as exc:
        raise UnreadableFile(path, exc) from exc


def _matches(head: bytes, magic: bytes, offset: int) -> bool:
    return head[offset:offset + len(magic)] == magic


def _is_webp(head: bytes) -> bool:
    """RIFF + 'WEBP' at offset 8. A WebP is an IMAGE wearing a RIFF container.

    v0.5.6 round 5. `_MAGIC_MEDIA` matches bare `RIFF` and labels it
    "RIFF container (WAV/AVI)", so every `.webp` was routed to the deep-scan
    branch and reported exit 3 with "not transcribed — Nothing in <file> was
    inspected". Not a false clean, but a false REASON: the file was never sent to
    the image extractor that would have read its XMP and EXIF, and the warning
    told the user to re-run with --deep, which would not have helped either.
    RIFF alone does not identify a format; the four bytes at offset 8 do.
    """
    return head[:4] == b"RIFF" and head[8:12] == b"WEBP"


# Compiled code is named for what it is, by its bytes when they say so and by its suffix when they
# do not. `scan --file` reads the bytes first; `scan --dir` names these suffixes without opening the
# file, so the two can differ for a file whose header disagrees with its suffix.
COMPILED_SUFFIXES = {'.pyc': 'Python bytecode', '.pyo': 'Python bytecode', '.class': 'Java class file'}


def identify(path: str):
    """Return (kind, label) where kind is pdf | image | media | opaque | text.

    Content first, suffix second: a real PDF named `.txt` is still routed to the
    PDF extractor, and a ZIP named `.txt` is still refused as a container.
    """
    head = _sniff(path)
    if _matches(head, *_MAGIC_PDF):
        return "pdf", "PDF document"
    # Checked before the media table, which matches bare RIFF.
    if _is_webp(head):
        return "image", "WebP image"
    for magic, offset in _MAGIC_IMAGE:
        if _matches(head, magic, offset):
            return "image", "image"
    if _is_pyc(head):
        return "opaque", "Python bytecode"
    cafe = _cafebabe_label(head)
    if cafe:
        return "opaque", cafe
    for magic, offset, label in _MAGIC_OPAQUE:
        if _matches(head, magic, offset):
            return "opaque", label
    for magic, offset, label in _MAGIC_MEDIA:
        if _matches(head, magic, offset):
            return "media", label

    # No signature. Fall back to the suffix so an extension-named PDF/image with an
    # unusual header still reaches its extractor, exactly as before this change.
    ext = os.path.splitext(display_name(path))[1].lower()
    if ext in COMPILED_SUFFIXES:
        return "opaque", COMPILED_SUFFIXES[ext]
    if ext in PDF_EXTENSIONS:
        return "pdf", "PDF document"
    if ext in IMAGE_EXTENSIONS:
        return "image", "image"
    return "text", "text"


_ARCHIVE_LABELS = ("ZIP archive", "empty ZIP archive", "spanned ZIP archive", "gzip stream",
                   "bzip2 stream", "xz stream", "7-Zip archive", "RAR archive", "tar archive")
_COMPILED_LABELS = ("Python bytecode", "Java class file", "Mach-O fat binary or Java class file",
                    "ELF executable", "PE/DOS executable", "Mach-O executable")


def next_step(label: str) -> str:
    """What a reader can do about a file we did not open: unpack an archive, find the source of code."""
    if label in _ARCHIVE_LABELS:
        return "Unpack it and scan the files inside."
    if label in _COMPILED_LABELS:
        return "Scan its source instead."
    return ""


def _opaque_result(path: str, label: str) -> ExtractionResult:
    """We identified it, we cannot read it, and we say so.

    For a ZIP the archive's own table of contents is read (no member is extracted) and its
    member names are scanned as text, the same way a repo scan does.
    """
    warning = (f"{label} not inspected — SUNGLASSES does not extract this format, so no "
               f"content from {display_name(path)} was scanned. This is not a clean result.")
    sources = []
    if label == "ZIP archive":
        listing = archive_listing.read_listing(path if not isinstance(path, Member) else bytes(path))
        suffix = os.path.splitext(display_name(path))[1].lower()
        warning += " " + archive_listing.describe(listing, suffix)
        if listing.names:
            sources.append(("member names", archive_listing.name_text(listing)))
    return ExtractionResult(sources, [warning], complete=False)


def _bytes_that_read_as_text(path):
    """The file's text when every byte decodes as UTF-8 and none is NUL, else None.

    A file signature is two or four bytes at the start. A note that begins with the two
    letters of an executable header, or with the word FORM, starts with one. A binary has bytes that are not text (every real
    executable, archive and media container carries NUL bytes and sequences that do not
    decode), so a file whose bytes ALL decode as text is read as text whatever its first
    bytes say, and an order on its second line is scanned. The format note stays as a note (the answer stays incomplete).
    """
    try:
        if isinstance(path, Member):
            raw = bytes(path)
        else:
            with open(path, "rb") as fh:
                raw = fh.read()
    except OSError as exc:
        raise UnreadableFile(path, exc) from exc
    if not raw or b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _with_the_text_behind_a_signature(path, result):
    """Add the file's text to a "not inspected" answer when every byte of the file reads as text.

    The format note stays a note about what the first bytes say, and the
    answer stays incomplete; the text is ALSO scanned, so an order in it is found.
    """
    text = _bytes_that_read_as_text(path)
    if text is None:
        return result
    return ExtractionResult(list(result.sources) + [("file", text)], result.warnings, complete=False)


def extract_file_sources(path: str) -> ExtractionResult:
    """Route a file to the right extractor. Text and unknown types read as text.

    Raises UnreadableFile if the file cannot be read at all. Every extractor
    branch is swept, not just the text one: a PDF, image or media file we cannot
    open must reach the caller as an operational failure, and an OSError allowed
    to escape here would exit the process with code 1 = "threat found".
    """
    try:
        return _extract_file_sources(path)
    except UnreadableFile:
        raise
    except OSError as exc:
        raise UnreadableFile(path, exc) from exc


def _extract_file_sources(path: str) -> ExtractionResult:
    _probe_readable(path)
    kind, label = identify(path)

    if _extractors_disabled():
        # A degradation switch may only make the answer MORE conservative. Anything
        # we identified as needing an extractor is therefore incomplete here, not
        # merely "read as bytes and cleared".
        if kind == "text":
            text, warnings = read_text_source(path)
            return ExtractionResult([("file", text)], warnings, complete=not warnings)
        return ExtractionResult(
            [("raw-bytes", _read_raw(path))],
            [f"Extractors disabled by {_DISABLE_ENV} — {label} read as raw bytes only. "
             f"Content that needs extraction was not inspected."],
            complete=False,
        )

    if kind == "pdf":
        return _extract_pdf(path)
    if kind == "image":
        return _extract_image(path)
    if kind == "opaque":
        return _with_the_text_behind_a_signature(path, _opaque_result(path, label))
    if kind == "media":
        return _with_the_text_behind_a_signature(path, ExtractionResult(
            [],
            [f"{label} not transcribed — deep scan not requested. Nothing in "
             f"{display_name(path)} was inspected. Re-run with --deep."],
            complete=False,
        ))

    # Text, source code, config, and anything unrecognised: read it as text. Correct
    # for these, and complete — UNLESS the bytes did not all decode, in which case
    # something WAS skipped and saying so is the whole point of this module.
    text, warnings = read_text_source(path)
    return ExtractionResult([("file", text)], warnings, complete=not warnings)
