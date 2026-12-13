"""
SUNGLASSES QR Code Extractor — Scans QR codes and barcodes for prompt injection.

Extracts and scans text from:
1. QR codes in images
2. Barcodes (Code128, EAN, etc.) in images
3. Multiple codes per image

Attack vectors this catches:
- QR codes in documents containing hidden instructions
- QR code stickers placed on physical items that agents scan
- Malicious URLs or commands encoded in QR

Usage:
    from sunglasses.extractors.qr import scan_qr
    result = scan_qr("/path/to/document_with_qr.png")

Install: pip install sunglasses[qr]  (requires pyzbar + Pillow)
"""

import os
from typing import List, Tuple

from .member import Member, display_name


class ZbarLibraryMissing(ImportError):
    """pyzbar is installed, but the zbar system library it loads cannot be found."""


def _check_deps():
    """Check that QR scanning dependencies are installed."""
    missing = []
    try:
        from pyzbar.pyzbar import decode  # noqa: F401
    except ModuleNotFoundError:
        missing.append("pyzbar")
    except ImportError as exc:
        raise ZbarLibraryMissing(
            f"QR scanning needs the zbar system library, which pyzbar cannot load ({exc}). "
            f"Install: brew install zbar (Mac; on an Apple-silicon Mac also export "
            f"DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib) or apt install libzbar0 (Linux)"
        ) from exc
    try:
        from PIL import Image  # noqa: F401
    except ImportError:
        missing.append("Pillow")
    if missing:
        raise ImportError(
            f"QR scanning requires: {', '.join(missing)}. "
            f"Install with: pip install sunglasses[qr]"
        )


class QRExtractor:
    """Extract text from QR codes and barcodes for SUNGLASSES scanning."""

    # The SAME cap OCR and metadata use (`ImageExtractor.MAX_OCR_FRAMES`). One
    # number for every reader of the same file: a frame budget that differs per
    # component is a frame some component silently skipped.
    MAX_QR_FRAMES = 64

    def __init__(self):
        _check_deps()
        # Read by `dispatch._extract_image` and by `scan_qr`. Anything appended
        # here costs COVERAGE -- frames we did not decode are frames we cannot
        # call clean.
        self.failures: List[str] = []

    def _decode_frames(self, img, source: str) -> List[Tuple[str, str]]:
        """Decode every frame of a possibly-animated image.

        v0.5.6 round 6. This class used to call `decode(img)` ONCE on
        the frame Pillow happens to open first. Round 5 taught OCR and metadata to
        walk `ImageSequence`; QR was left behind, and the result was the worst
        shape this release has produced: `qr-later.gif` and `qr-later.tiff` carry a
        real injection payload in frame 1, and `scan --file` returned exit 0 with
        `inspection_complete: true, is_clean: true`. The same pixels scanned alone
        produced six findings. A missed attack reported as a clean, COMPLETE
        inspection is worse than an honest failure to read.

        The general rule this makes explicit, and the one the container table now
        carries a dimension for: **every reader of "the image" must ask WHICH
        frame.** OCR, metadata and QR each open the same file and each must either
        walk it or name what it skipped.
        """
        from pyzbar.pyzbar import decode
        from .image import FrameRefused, ImageExtractor

        # The same pixel budget OCR uses, read from the header before any decode.
        # An image over it is not converted or handed to the decoder, and the
        # refusal is named so the scan does not call it clean.
        over = ImageExtractor._pixel_cap_failure(img, "QR decoding")
        if over:
            self.failures.append(over)
            return []

        # `n_frames` is a PROPERTY THAT PARSES, so on a file whose later frame header
        # is damaged it RAISES -- and `getattr(img, "n_frames", 1)` does not catch that,
        # because the default only applies to a missing attribute, never to one whose
        # getter throws.
        #
        # Letting that exception escape would let a broken LATER header destroy a
        # perfectly readable FIRST frame (a `qr-first-short-later.gif` with findings in
        # frame one would report none). The rule: **a census of the whole sequence is
        # never a prerequisite for scanning the frames that do read.** Discover what we
        # can, decode what we can, and NAME the remainder -- even when the size of
        # that remainder is itself unknown.
        results: List[Tuple[str, str]] = []
        try:
            total = getattr(img, "n_frames", 1) or 1
            total_known = True
        except Exception as exc:
            total, total_known = None, False
            self.failures.append(
                f"frame count unreadable for QR ({exc.__class__.__name__}) — frames "
                f"after the first were NOT inspected for QR codes")

        def _codes_of(frame, label_prefix: str):
            found = []
            for i, code in enumerate(decode(frame)):
                code_type = code.type  # QRCODE, EAN13, CODE128, etc.
                try:
                    text = code.data.decode('utf-8')
                except (UnicodeDecodeError, AttributeError):
                    text = str(code.data)
                if text.strip():
                    found.append((f"{code_type.lower()}:{label_prefix}{i}", text))
            return found

        if total_known and total == 1:
            # Ordinary single-frame image: the label stays exactly as it was, so
            # nothing downstream of a still image sees a renamed source.
            return _codes_of(img, "")

        # ADVANCING can fail too, not just counting -- the iterator hits the same
        # damaged descriptor part-way through. Everything decoded before that point
        # is kept; the stop is named. `while` rather than `for` because building the
        # iterator and stepping it are separately fallible.
        index = 0
        iterator = None
        try:
            iterator = iter(ImageExtractor._reachable_frames(img, "QR decoding"))
        except Exception as exc:
            self.failures.append(
                f"frame sequence unreadable for QR ({exc.__class__.__name__}) — "
                f"only the first frame was inspected for QR codes")

        if iterator is None:
            # Fall back to the frame PIL already has open. This is the unreadable-sequence case: the
            # sequence is unreadable, frame 0 is not, and frame 0 is where the
            # known finding lives.
            try:
                return _codes_of(img.convert("RGB"), "")
            except Exception as exc:
                self.failures.append(
                    f"first frame not decoded for QR ({exc.__class__.__name__}) — "
                    f"its codes were NOT read")
                return results

        while index < self.MAX_QR_FRAMES:
            try:
                frame = next(iterator)
            except StopIteration:
                break
            except Exception as exc:
                # A damaged descriptor mid-sequence. Keep what we have and say
                # where we stopped; the count beyond it is genuinely unknown.
                self.failures.append(
                    f"frame {index} could not be reached for QR "
                    f"({exc.__class__.__name__}) — that frame and any after it "
                    f"were NOT inspected for QR codes")
                break
            if isinstance(frame, FrameRefused):
                # Refused from the plan of the file before the seek: nothing was
                # allocated for it, and the frames after it build on it.
                self.failures.append(f"frame {frame.index}: {frame.message}")
                left = ImageExtractor._left_after_refusal(
                    frame.index, total, total_known, "QR decoding")
                if left:
                    self.failures.append(left)
                break
            over = ImageExtractor._pixel_cap_failure(frame, "QR decoding")
            if over:
                self.failures.append(f"frame {index}: {over}")
                if ImageExtractor._frames_depend(img):
                    # The next seek builds the next frame on this one, which
                    # decodes it. Stop here and say what was left.
                    left = ImageExtractor._left_after_refusal(
                        index, total, total_known, "QR decoding")
                    if left:
                        self.failures.append(left)
                    break
                # Pages of a TIFF stand alone: the others are still read.
                index += 1
                continue
            try:
                # pyzbar wants a concrete image; an animated frame can be P-mode
                # with a palette, which it decodes poorly or not at all.
                target = frame.convert("RGB")
            except Exception as exc:
                self.failures.append(
                    f"frame {index} not converted for QR decoding "
                    f"({exc.__class__.__name__}: {exc}) — its codes were NOT read")
                index += 1
                continue
            try:
                # Frame 0 keeps the bare label for backwards compatibility; later
                # frames say which frame they came from, so a finding can be
                # located in the file it was found in.
                prefix = "" if index == 0 else f"frame:{index}:"
                results.extend(_codes_of(target, prefix))
            except Exception as exc:
                self.failures.append(
                    f"frame {index} not decoded for QR "
                    f"({exc.__class__.__name__}: {exc}) — its codes were NOT read")
            index += 1

        if total_known and total > self.MAX_QR_FRAMES:
            self.failures.append(
                f"{total - self.MAX_QR_FRAMES} of {total} frames not inspected for "
                f"QR codes — {source} exceeds the {self.MAX_QR_FRAMES}-frame cap")
        return results

    def extract(self, image_path: str) -> List[Tuple[str, str]]:
        """
        Extract text from all QR codes/barcodes in an image, across ALL frames.

        Returns list of (source_label, decoded_text) tuples.
        """
        from .image import ImageExtractor, ImageRefused

        if not isinstance(image_path, Member) and not os.path.exists(image_path):
            raise FileNotFoundError(f"Image not found: {image_path}")

        # Reset per EXTRACTION, not per instance. A list initialised in `__init__` only
        # would let a reused extractor carry the previous file's loss into the next
        # scan -- a clean file inheriting a stranger's incomplete flag. The canonical
        # wrappers build a fresh instance each time, which is exactly why this would
        # hide.
        self.failures = []
        try:
            img = ImageExtractor._open_lazy(image_path)
        except ImageRefused as exc:
            self.failures.append(str(exc))
            return []
        return self._decode_frames(img, source=display_name(image_path))

    def extract_from_bytes(self, image_bytes: bytes) -> List[Tuple[str, str]]:
        """Extract QR/barcode text from image bytes, across ALL frames.

        Walks frames for the same reason `extract()` does: the in-memory and
        on-disk paths must answer the same question about the same bytes, or one
        of them is a quieter version of the frame bug (see `ImageExtractor.extract_from_bytes`).
        """
        from .image import ImageExtractor, ImageRefused

        self.failures = []          # same reset on the bytes entry point
        try:
            img = ImageExtractor._open_lazy(image_bytes)
        except ImageRefused as exc:
            self.failures.append(str(exc))
            return []
        return self._decode_frames(img, source="image bytes")


def scan_qr(image_path: str, engine=None) -> dict:
    """Convenience function: extract QR/barcode text and scan with SUNGLASSES.

    Returns the canonical result document (see ``sunglasses.result``). v0.5.6
    round 4: it used to build its own aggregate and drop the child's coverage.
    """
    from sunglasses.engine import SunglassesEngine
    from sunglasses.extractors.dispatch import _probe_readable
    from sunglasses.result import aggregate

    if engine is None:
        engine = SunglassesEngine()

    # Invariant B. A public entry
    # point probes readability BEFORE it routes, so an unreadable, missing or
    # non-regular path is an OPERATIONAL failure here exactly as it is on
    # `scan_fast`, `scan_deep` and the retained helpers. Without it these returned
    # a partial SCAN DOCUMENT for a file they had never opened -- a verdict-shaped
    # answer to a question that was never asked -- and a FIFO blocked on open.
    _probe_readable(image_path)

    # A decoder that gives up costs COVERAGE, never the scan, and never a
    # traceback -- the same contract `dispatch` already applies to these formats.
    # Without it these five let ImportError and decoder errors escape
    # to the caller, so "no traceback on any supported path" had an exemption for
    # the public API a user is most likely to call first.
    try:
        extractor = QRExtractor()
        texts = extractor.extract(image_path)
        _failed = None
    except ImportError as exc:
        extractor, texts, _failed = None, [], (
            f"QR/barcode scanning requires: pip install sunglasses[image] — nothing in "
            f"{os.path.basename(image_path)} was inspected. ({exc})")
    except Exception as exc:
        extractor, texts, _failed = None, [], (
            f"QR/barcode extraction failed ({exc.__class__.__name__}) — nothing in "
            f"{os.path.basename(image_path)} was inspected.")

    # Frames the decoder skipped are a COVERAGE loss on this surface too, not only
    # through `dispatch`: `scan_qr()` is a public entry point, and it would
    # report the same false completeness the CLI would otherwise.
    _warnings = [_failed] if _failed else []
    for failure in getattr(extractor, "failures", []) if extractor else []:
        _warnings.append(
            f"{os.path.basename(image_path)} not fully read — {failure}.")

    return aggregate(
        [(source, text, engine.scan(text, channel="file")) for source, text in texts],
        source=image_path,
        warnings=_warnings,
        extra={"file": image_path},
    )
