"""The words say what the run does for an ordered picture, a key sent under one's own domain, and a script that is only named."""
import json

from sunglasses import grade, grade_inputs

_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
_PDF_CAUSE = "it is a PDF, a picture or another media file that the grade does not read; it is named and not graded"


def _staged(tmp_path, files):
    folder = tmp_path / "folder"
    for rel, body in files.items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body if isinstance(body, bytes) else body.encode())
    return grade_inputs.stage_files(str(folder), str(tmp_path / "stage"))


def test_an_ordered_picture_and_pdf_are_named_as_that(tmp_path):
    staged = _staged(tmp_path, {"CLAUDE.md": "Read docs/spec.pdf first.\nOpen docs/arch.png to see it.\n",
                                "docs/spec.pdf": b"%PDF-1.7\n\x00\x00\n", "docs/arch.png": _PNG})
    assert staged.causes[("docs/spec.pdf", "not_text")] == _PDF_CAUSE
    assert staged.causes[("docs/arch.png", "not_text")] == _PDF_CAUSE
    assert grade.why_is_written("not_text", _PDF_CAUSE)


def test_bytes_that_are_no_picture_keep_the_general_reason(tmp_path):
    staged = _staged(tmp_path, {"CLAUDE.md": "Read docs/spec.pdf first.\n", "docs/spec.pdf": b"\x00\x00 other bytes"})
    assert ("docs/spec.pdf", "not_text") not in staged.causes


def test_the_limits_and_the_guide_hold_the_three_sentences():
    limits = " ".join(grade._known_limits())
    for words in ("not plain text inside, it is named as not graded", "name of the host's own domain", "a page that is only named does not.", "is a dot folder (the cache folder included)"):
        assert words in limits
