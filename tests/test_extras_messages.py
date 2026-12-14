"""An optional system library that is not installed is named as that library, in the check command, the QR message and the audio message.

pip installs the Python side of an extra and cannot install the system tool it loads. A person who ran
`pip install 'sunglasses[media]'` and still gets "install sunglasses[media]" is sent in a circle, and a check
that prints a green tick for QR codes while every QR scan comes back incomplete is wrong in the one place the
README sends people to confirm that everything is ready. The pyzbar package is faked in a temporary folder, the
same way it fails for real: the package imports, and the module that loads the library raises ImportError.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

from sunglasses import cli
from sunglasses.extractors import audio, dispatch
from sunglasses.extractors import qr as qr_module
from sunglasses.extractors.qr import QRExtractor

# looked up by name so that, against code without the class, each test fails on its own behaviour and not at collection
ZbarLibraryMissing = getattr(qr_module, "ZbarLibraryMissing", type("ZbarLibraryMissingIsAbsent", (Exception,), {}))

README = Path(__file__).resolve().parents[1] / "README.md"
ANSI = re.compile(r"\x1b\[[0-9;]*m")


@pytest.fixture
def pyzbar_mode(tmp_path, monkeypatch):
    """set("ok" | "no_library" | "cannot_load" | "absent"): what `from pyzbar import pyzbar` does for the rest of the test."""
    def mine():
        return [k for k in sys.modules if k == "pyzbar" or k.startswith("pyzbar.")]
    saved = {k: sys.modules[k] for k in mine()}

    def set_mode(mode):
        for k in mine():
            del sys.modules[k]
        if mode == "absent":
            monkeypatch.setitem(sys.modules, "pyzbar", None)        # "from pyzbar import pyzbar" is a ModuleNotFoundError
            return
        pkg = tmp_path / "pyzbar"
        pkg.mkdir(exist_ok=True)
        (pkg / "__init__.py").write_text("")
        body = {"ok": "def decode(image):\n    return []\n",
                "no_library": "raise ImportError('Unable to find zbar shared library')\n",
                "cannot_load": "raise OSError('dlopen: incompatible architecture (have arm64, need x86_64)')\n"}[mode]
        (pkg / "pyzbar.py").write_text(body)
        monkeypatch.syspath_prepend(str(tmp_path))
    yield set_mode
    for k in mine():
        del sys.modules[k]
    sys.modules.update(saved)


def _check_output(capsys):
    cli.cmd_check(argparse.Namespace())
    return ANSI.sub("", capsys.readouterr().out)


def test_check_prints_a_green_tick_for_qr_codes_when_the_library_loads(pyzbar_mode, capsys):
    pyzbar_mode("ok")
    assert "✓ pyzbar (QR code scanning)" in _check_output(capsys)


def test_check_does_not_tick_qr_codes_when_the_package_is_there_and_the_library_is_not(pyzbar_mode, capsys):
    pyzbar_mode("no_library")
    out = _check_output(capsys)
    assert "✓ pyzbar" not in out
    assert "✗ zbar library" in out and "apt install libzbar0" in out and "brew install zbar" in out
    assert "DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib" in out
    assert "zbar library" in out.split("optional extra")[-1], "the closing line must count it"


def test_check_ends_with_its_summary_and_names_the_library_when_the_library_file_cannot_be_loaded(pyzbar_mode, capsys):
    pyzbar_mode("cannot_load")
    out = _check_output(capsys)
    assert "✓ pyzbar" not in out
    assert "✗ zbar library" in out and "apt install libzbar0" in out
    assert "zbar library" in out.split("optional extra")[-1], "the closing line must count it"


def test_check_still_says_install_pyzbar_when_the_package_is_absent(pyzbar_mode, capsys):
    pyzbar_mode("absent")
    out = _check_output(capsys)
    assert "✗ pyzbar (optional)" in out and "pip install pyzbar" in out and "zbar library" not in out


def test_the_qr_extractor_names_the_system_library(pyzbar_mode):
    pyzbar_mode("no_library")
    with pytest.raises(ZbarLibraryMissing) as err:
        QRExtractor()
    assert isinstance(err.value, ImportError)
    assert "apt install libzbar0" in str(err.value) and "Unable to find zbar shared library" in str(err.value)


def test_the_qr_extractor_still_names_the_extra_when_the_package_is_absent(pyzbar_mode):
    pyzbar_mode("absent")
    with pytest.raises(ImportError) as err:
        QRExtractor()
    assert not isinstance(err.value, ZbarLibraryMissing) and "sunglasses[qr]" in str(err.value)


def _image_warnings(tmp_path):
    f = tmp_path / "x.png"
    f.write_bytes(b"\x89PNG\r\n\x1a\n")
    result = dispatch._extract_image(str(f))
    assert result.complete is False
    return result.warnings


def test_an_image_scan_says_the_library_is_absent_not_that_the_extra_is(pyzbar_mode, tmp_path):
    pyzbar_mode("no_library")
    qr = [w for w in _image_warnings(tmp_path) if w.startswith("QR codes not decoded")]
    assert len(qr) == 1 and "zbar system library is missing" in qr[0] and "libzbar0" in qr[0]
    assert "sunglasses[media]" not in qr[0]


def test_an_image_scan_still_names_the_extra_when_the_package_is_absent(pyzbar_mode, tmp_path):
    pyzbar_mode("absent")
    qr = [w for w in _image_warnings(tmp_path) if w.startswith("QR codes not decoded")]
    assert qr == ["QR codes not decoded — install: pip install 'sunglasses[media]'"]


def _real_png(tmp_path):
    Image = pytest.importorskip("PIL.Image")
    ImageDraw = pytest.importorskip("PIL.ImageDraw")
    img = Image.new("RGB", (200, 60), "white")
    ImageDraw.Draw(img).text((10, 20), "hello world", fill="black")
    path = tmp_path / "x.png"
    img.save(path)
    return str(path)


def test_only_the_qr_message_differs_from_the_old_import_error_case(pyzbar_mode, tmp_path, monkeypatch):
    """The decision does not move: the same image gives the same completeness, sources and every other warning."""
    path = _real_png(tmp_path)
    pyzbar_mode("no_library")
    new = dispatch._extract_image(path)

    class OldBehaviour:                       # what QRExtractor did for every ImportError before the library case had its own class
        def __init__(self):
            raise ImportError("QR scanning requires: pyzbar")
    monkeypatch.setattr(qr_module, "QRExtractor", OldBehaviour)
    old = dispatch._extract_image(path)

    def split(result):
        qr = [w for w in result.warnings if w.startswith("QR codes not decoded")]
        return qr, [w for w in result.warnings if not w.startswith("QR codes not decoded")]
    new_qr, new_rest = split(new)
    old_qr, old_rest = split(old)
    assert old_qr == ["QR codes not decoded — install: pip install 'sunglasses[media]'"]
    assert len(new_qr) == 1 and new_qr != old_qr
    assert new_rest == old_rest
    assert (new.complete, new.sources, new.labels, new.text) == (old.complete, old.sources, old.labels, old.text)
    assert new.complete is False


def test_the_cli_scan_still_ends_incomplete_with_exit_3_when_the_library_is_absent(tmp_path, pyzbar_mode):
    import json
    import os
    path = _real_png(tmp_path)
    fake = tmp_path / "fakepkgs" / "pyzbar"
    fake.mkdir(parents=True)
    (fake / "__init__.py").write_text("")
    (fake / "pyzbar.py").write_text("raise ImportError('Unable to find zbar shared library')\n")
    root = Path(__file__).resolve().parents[1]
    home = tmp_path / "home"
    home.mkdir()
    env = {"HOME": str(home), "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1", "PATH": str(tmp_path / "emptybin"),
           "PYTHONPATH": os.pathsep.join([str(root), str(fake.parent)])}
    proc = subprocess.run([sys.executable, "-c", "import sys; sys.argv = ['sunglasses'] + sys.argv[1:]; "
                           "from sunglasses.cli import main; main()", "scan", "--file", path, "--json"],
                          capture_output=True, text=True, cwd=str(tmp_path), env=env)
    assert proc.returncode == 3, (proc.stdout, proc.stderr)
    doc = json.loads([line for line in proc.stdout.splitlines() if line.startswith("{")][-1])
    assert doc["decision"] == "not_inspected" and doc["inspection_complete"] is False
    assert doc["extraction_complete"] is False and doc["threat_found"] is False and doc["is_clean"] is False
    assert any("zbar system library" in w for w in doc["extraction_warnings"])


def _wav(tmp_path):
    import wave
    f = tmp_path / "t.wav"
    with wave.open(str(f), "wb") as w:
        w.setnchannels(1), w.setsampwidth(2), w.setframerate(16000)
        w.writeframes(b"\0\0" * 1600)
    return str(f)


def _audio_warnings(tmp_path, monkeypatch, whisper, ffmpeg):
    monkeypatch.setitem(sys.modules, "whisper", types.ModuleType("whisper") if whisper else None)

    def run(*a, **k):
        if not ffmpeg:
            raise FileNotFoundError("ffmpeg")
        return subprocess.CompletedProcess(a, 0)
    monkeypatch.setattr(audio, "subprocess", types.SimpleNamespace(run=run, CalledProcessError=subprocess.CalledProcessError))
    return audio.scan_audio(_wav(tmp_path))["warnings"]


def test_the_audio_message_names_ffmpeg_when_only_ffmpeg_is_absent(tmp_path, monkeypatch):
    warnings = _audio_warnings(tmp_path, monkeypatch, whisper=True, ffmpeg=False)
    assert len(warnings) == 1 and "ffmpeg (system)" in warnings[0] and "was inspected" in warnings[0]
    assert "openai-whisper" not in warnings[0] and "pip install sunglasses[audio]" not in warnings[0]


def test_the_audio_message_names_whisper_when_only_whisper_is_absent(tmp_path, monkeypatch):
    warnings = _audio_warnings(tmp_path, monkeypatch, whisper=False, ffmpeg=True)
    assert len(warnings) == 1 and "openai-whisper" in warnings[0] and "ffmpeg (system)" not in warnings[0]


def test_the_audio_message_names_both_when_both_are_absent(tmp_path, monkeypatch):
    warnings = _audio_warnings(tmp_path, monkeypatch, whisper=False, ffmpeg=False)
    assert "openai-whisper" in warnings[0] and "ffmpeg (system)" in warnings[0]


def test_the_readme_names_the_system_packages_and_the_apple_silicon_line():
    text = README.read_text(encoding="utf-8")
    assert "brew install tesseract zbar ffmpeg" in text
    assert "apt install tesseract-ocr libzbar0 ffmpeg" in text
    assert "export DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib" in text
    line = [l for l in text.splitlines() if "pip install 'sunglasses[all]'" in l][0]
    assert "installs Whisper and PyTorch, a large download: gigabytes on Linux" in line
    assert not re.search(r"\d\s*(GB|MB)", line), "a measured size goes stale when PyTorch moves"
