"""A green tick in `sunglasses check` means the tool ran once, for every tool, not that a file of that name exists.

The zbar row already worked this way: the package imports without the system library, so the check imports the module that loads
it. The same was not true of the others: Tesseract was ticked when a file called tesseract was on the path, FFmpeg was ticked
when its version command failed, and a Whisper that could not load its libraries stopped the check with a traceback. Each tool is
faked here the way it fails for real: absent, present and broken, present and slow, and fine. Only the tool under test varies;
the others are fine.
"""
from __future__ import annotations

import argparse
import re
import stat
import subprocess
import sys
import types

import pytest

from sunglasses import cli

ANSI = re.compile(r"\x1b\[[0-9;]*m")
BANNER = "ffmpeg version 9.9.9 Copyright (c) the FFmpeg developers\nbuilt with a compiler\n"


class TesseractError(RuntimeError):
    """pytesseract's own error for a program that ran and exited non zero: it carries the program's stderr."""
    def __init__(self, status, message):
        super().__init__("%d : %s" % (status, message))
        self.status, self.message = status, message


class Rig:
    def __init__(self, monkeypatch, tmp_path):
        self.mp, self.tmp = monkeypatch, tmp_path
        self.which = {"tesseract": "/fake/tesseract", "ffmpeg": "/fake/ffmpeg"}
        self.ffmpeg = ("ok",)
        self.ocr = "ok"
        self.set_pyzbar_ok()
        self.set_whisper("ok")
        self.set_ocr("ok")
        monkeypatch.setattr(cli.shutil, "which", lambda name, *a, **k: self.which.get(name))
        real_run = subprocess.run

        def run(argv, *a, **k):
            if argv and argv[0] == "ffmpeg":
                mode = self.ffmpeg
                if mode[0] == "ok":
                    return subprocess.CompletedProcess(argv, 0, stdout=BANNER, stderr="")
                if mode[0] == "exit":
                    return subprocess.CompletedProcess(argv, mode[1], stdout="", stderr="dyld: Library not loaded")
                if mode[0] == "stderr":                                   # a real banner, printed on standard error
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr=BANNER)
                if mode[0] == "garbage":                                  # an answer that is not a version line
                    return subprocess.CompletedProcess(argv, 0, stdout="setup incomplete\n", stderr="")
                if mode[0] == "preamble":                                 # a wrapper that says something first, then the banner
                    return subprocess.CompletedProcess(argv, 0, stdout="wrapper ready\n", stderr=BANNER)
                if mode[0] == "versionless":                              # a line that starts with the words but is not the banner
                    return subprocess.CompletedProcess(argv, 0, stdout="ffmpeg versionless wrapper\n", stderr="")
                if mode[0] == "silent":
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
                if mode[0] == "gone":
                    raise FileNotFoundError(2, "No such file", "ffmpeg")
                if mode[0] == "denied":
                    raise PermissionError(13, "Permission denied", "ffmpeg")
                if mode[0] == "slow":
                    raise subprocess.TimeoutExpired(argv, 20)
            return real_run(argv, *a, **k)
        monkeypatch.setattr(cli.subprocess, "run", run)

    def _module(self, name, **attrs):
        mod = types.ModuleType(name)
        for k, v in attrs.items():
            setattr(mod, k, v)
        return mod

    def set_pyzbar_ok(self):
        pkg = self._module("pyzbar")
        pkg.__path__ = []
        self.mp.setitem(sys.modules, "pyzbar", pkg)
        self.mp.setitem(sys.modules, "pyzbar.pyzbar", self._module("pyzbar.pyzbar", decode=lambda image: []))
        pkg.pyzbar = sys.modules["pyzbar.pyzbar"]

    def set_whisper(self, mode):
        for k in [k for k in sys.modules if k == "whisper" or k.startswith("whisper.")]:
            self.mp.delitem(sys.modules, k)
        if mode == "ok":
            self.mp.setitem(sys.modules, "whisper", self._module("whisper", load_model=lambda name: None))
        elif mode == "absent":
            self.mp.setitem(sys.modules, "whisper", None)
        elif mode == "no_load_model":                                   # a module of that name that is not the package the scan needs
            self.mp.setitem(sys.modules, "whisper", self._module("whisper"))
        elif mode == "load_model_none":                                 # an attribute of that name that cannot be called
            self.mp.setitem(sys.modules, "whisper", self._module("whisper", load_model=None))
        else:                                                           # the package is there and its import raises
            body = {"broken": "raise OSError('Library not loaded: libtorch.dylib')\n",
                    "import_error": "raise ImportError('native library failed to load')\n",
                    "transitive": "import a_module_whisper_needs_and_lacks\n",
                    "lazy": "def __getattr__(name):\n    if name == 'load_model':\n        raise OSError('backend unavailable')\n"
                            "    raise AttributeError(name)\n"}[mode]
            d = self.tmp / ("whisper_" + mode)
            d.mkdir(exist_ok=True)
            (d / "whisper.py").write_text(body)
            self.mp.syspath_prepend(str(d))

    def set_ocr(self, mode):
        self.ocr = mode
        img = self._module("PIL.Image", new=lambda m, size, color=0: object())
        self.mp.setitem(sys.modules, "PIL", self._module("PIL", Image=img))
        self.mp.setitem(sys.modules, "PIL.Image", img)
        if mode == "python_side_absent":
            self.mp.setitem(sys.modules, "pytesseract", None)
            return
        if mode in ("import_oserror", "import_error", "internal_module"):   # installed, and its import raises
            self.mp.delitem(sys.modules, "pytesseract", raising=False)
            d = self.tmp / ("pytesseract_" + mode)
            d.mkdir(exist_ok=True)
            (d / "pytesseract.py").write_text({
                "import_oserror": "raise OSError('image library unavailable')\n",
                "import_error": "raise ImportError('library did not load')\n",
                "internal_module": "import pytesseract_inner_lacks\n",             # a module the package needs is not there
            }[mode])
            self.mp.syspath_prepend(str(d))
            return

        def image_to_string(image, timeout=0):
            if mode == "ok":
                return ""
            if mode == "no_data":
                raise RuntimeError("Error opening data file eng.traineddata")
            if mode == "exits":
                raise RuntimeError("tesseract exited 1")
            if mode == "timeout":
                raise RuntimeError("Tesseract process timeout")
            if mode == "returns_error":                                  # a TesseractError carries the program's own stderr
                raise TesseractError(1, "invalid timeout option\nsecond line")
            raise AssertionError(mode)
        self.mp.setitem(sys.modules, "pytesseract", self._module("pytesseract", image_to_string=image_to_string,
                                                                TesseractError=TesseractError))

    def check(self, capsys):
        cli.cmd_check(argparse.Namespace())
        return ANSI.sub("", capsys.readouterr().out)


@pytest.fixture
def rig(monkeypatch, tmp_path):
    return Rig(monkeypatch, tmp_path)


def test_every_tool_fine_ticks_every_row_and_says_all_ready(rig, capsys):
    out = rig.check(capsys)
    for row in ("✓ Tesseract (image OCR)", "✓ Whisper (audio transcription)", "✓ FFmpeg (ffmpeg version 9.9.9)", "✓ pyzbar (QR code scanning)"):
        assert row in out, out
    assert "All systems ready." in out and "✗" not in out


# -- FFmpeg ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode,words,label", [
    (("exit", 1), "it exited 1 when asked for its version", "FFmpeg (no version answer)"),
    (("exit", 134), "it exited 134 when asked for its version", "FFmpeg (no version answer)"),
    (("silent",), "it printed no version", "FFmpeg (no version answer)"),
    (("garbage",), "it ran but printed no ffmpeg version line", "FFmpeg (no version answer)"),
    (("versionless",), "it ran but printed no ffmpeg version line", "FFmpeg (no version answer)"),
    (("denied",), "it did not start (PermissionError)", "FFmpeg (does not run)"),
    (("gone",), "it did not start (FileNotFoundError)", "FFmpeg (does not run)"),
    (("slow",), "it did not answer in 20 seconds", "FFmpeg (does not run)"),
])
def test_ffmpeg_on_the_path_that_does_not_run_is_not_ticked(rig, capsys, mode, words, label):
    rig.ffmpeg = mode
    out = rig.check(capsys)
    assert "✓ FFmpeg" not in out and "✗ FFmpeg (optional)" in out and words in out
    assert "All systems ready." not in out and label in out
    assert "✓ Tesseract" in out and "✓ Whisper" in out                    # only the broken tool changes


def test_a_wrapper_that_speaks_first_and_then_prints_the_banner_is_ticked_with_its_version(rig, capsys):
    rig.ffmpeg = ("preamble",)
    out = rig.check(capsys)
    assert "✓ FFmpeg (ffmpeg version 9.9.9)" in out and "All systems ready." in out


def test_an_ffmpeg_banner_on_standard_error_is_a_tick_with_its_version(rig, capsys):
    rig.ffmpeg = ("stderr",)
    out = rig.check(capsys)
    assert "✓ FFmpeg (ffmpeg version 9.9.9)" in out and "All systems ready." in out


def test_ffmpeg_absent_still_says_install_it(rig, capsys):
    rig.which["ffmpeg"] = None
    out = rig.check(capsys)
    assert "✗ FFmpeg (optional)" in out and "brew install ffmpeg" in out and "does not run" not in out


# -- Tesseract ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode,words,label", [
    ("no_data", "it did not run (RuntimeError)", "Tesseract (does not run)"),
    ("exits", "it did not run (RuntimeError)", "Tesseract (does not run)"),
    ("timeout", "it did not answer in 20 seconds", "Tesseract (does not answer)"),
    ("returns_error", "it ran and returned an error: invalid timeout option", "Tesseract (returned an error)"),
    ("python_side_absent", "the Python side is not installed", "Tesseract (Python side not installed)"),
    ("import_oserror", "the Python side is installed but did not load (OSError)", "Tesseract (Python side does not load)"),
    ("import_error", "the Python side is installed but did not load (ImportError)", "Tesseract (Python side does not load)"),
    ("internal_module", "the Python side is installed but did not load (ModuleNotFoundError)", "Tesseract (Python side does not load)"),
])
def test_tesseract_on_the_path_that_does_not_run_is_not_ticked(rig, capsys, mode, words, label):
    rig.set_ocr(mode)
    out = rig.check(capsys)
    assert "✓ Tesseract" not in out and "✗ Tesseract (optional)" in out and words in out
    assert label in out and "All systems ready." not in out
    assert "✓ FFmpeg" in out and "✓ Whisper" in out


def test_a_tesseract_error_is_not_called_a_timeout_whatever_words_its_stderr_holds(rig, capsys):
    rig.set_ocr("returns_error")                                      # its stderr says "timeout option"
    out = rig.check(capsys)
    assert "did not answer in 20 seconds" not in out and "second line" not in out      # the first line only


def test_the_tesseract_hint_names_each_platform_and_the_extras_are_quoted(rig, capsys):
    rig.set_ocr("no_data")
    out = rig.check(capsys)
    assert "tesseract --list-langs shows eng" in out and "Linux: apt install tesseract-ocr-eng" in out
    assert "macOS: brew reinstall tesseract" in out
    rig.set_ocr("python_side_absent")
    assert "pip install 'sunglasses[image]'" in rig.check(capsys)


def test_a_tesseract_python_side_that_raises_on_import_does_not_stop_the_check(rig, capsys):
    rig.set_ocr("import_oserror")
    out = rig.check(capsys)                                                           # returns, so the command ends 0
    assert "✗ Tesseract (optional)" in out and "✓ Whisper" in out and "✓ pyzbar" in out and "optional extra not installed or not working" in out


def test_tesseract_absent_still_says_install_it(rig, capsys):
    rig.which["tesseract"] = None
    out = rig.check(capsys)
    assert "✗ Tesseract (optional)" in out and "brew install tesseract" in out and "does not run" not in out


def test_the_ocr_probe_runs_the_program_on_a_blank_image_and_reads_no_file_of_anyones(rig, monkeypatch):
    seen = []
    pt = sys.modules["pytesseract"]
    monkeypatch.setattr(pt, "image_to_string", lambda image, timeout=0: seen.append(timeout) or "")
    assert cli._tool_ran_once_ocr() is None and seen == [20]


# -- Whisper --------------------------------------------------------------------------------------------------------------

def test_whisper_whose_library_will_not_load_is_not_ticked_and_does_not_stop_the_check(rig, capsys):
    rig.set_whisper("broken")
    out = rig.check(capsys)
    assert "✓ Whisper" not in out and "✗ Whisper (optional)" in out and "it did not load (OSError)" in out
    assert "Whisper (does not load)" in out and "✓ pyzbar" in out                  # the rows after it are still printed


def test_whisper_absent_still_says_install_it(rig, capsys):
    rig.set_whisper("absent")
    out = rig.check(capsys)
    assert "✗ Whisper (optional)" in out and "pip install 'sunglasses[all]'" in out and "did not load" not in out


@pytest.mark.parametrize("mode,klass", [("import_error", "ImportError"), ("transitive", "ModuleNotFoundError")])
def test_an_installed_whisper_whose_import_fails_is_named_not_called_absent(rig, capsys, mode, klass):
    rig.set_whisper(mode)
    out = rig.check(capsys)
    assert "installed, but it did not load (%s)" % klass in out and "Whisper (does not load)" in out
    assert "needed for audio/video scanning" not in out and "✓ pyzbar" in out


@pytest.mark.parametrize("mode", ["no_load_model", "load_model_none"])
def test_a_module_called_whisper_without_a_callable_load_model_is_not_ticked(rig, capsys, mode):
    rig.set_whisper(mode)
    out = rig.check(capsys)
    assert "✓ Whisper" not in out and "installed, but it has no load_model the scan can call" in out
    assert "Whisper (no load_model)" in out and "did not load" not in out and "All systems ready." not in out


def test_a_whisper_whose_load_model_lookup_raises_does_not_stop_the_check(rig, capsys):
    rig.set_whisper("lazy")
    out = rig.check(capsys)                                           # returns, so the command ends 0
    assert "installed, but it did not load (OSError)" in out and "✓ FFmpeg" in out and "✓ pyzbar" in out


def test_the_help_and_the_closing_count_say_not_installed_or_not_working(rig, capsys):
    help_text = " ".join(cli.CHECK_HELP.split())
    assert "not installed or not working" in help_text and "ends 0" in help_text
    rig.ffmpeg = ("exit", 1)
    out = rig.check(capsys)
    assert "1 optional extra not installed or not working (FFmpeg (no version answer))." in out
    assert "Install or repair the tools above" in out


# -- all of them, and the closing line ------------------------------------------------------------------------------------

def test_every_tool_broken_at_once_lists_every_one_and_ticks_none(rig, capsys):
    rig.ffmpeg = ("exit", 1)
    rig.set_ocr("no_data")
    rig.set_whisper("broken")
    out = rig.check(capsys)
    assert out.count("✓") == 2                                                        # the core line and pyzbar
    assert "3 optional extras not installed or not working" in out
    for word in ("Tesseract (does not run)", "Whisper (does not load)", "FFmpeg (no version answer)"):
        assert word in out


# -- the real programs, on the real path -----------------------------------------------------------------------------------

def _script(directory, name, body):
    path = directory / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.mark.skipif(sys.platform == "win32", reason="shell scripts stand in for the programs")
@pytest.mark.parametrize("body,ticked", [
    ("echo 'ffmpeg version 8.8.8 Copyright (c) x'\nexit 0\n", True),
    ("echo 'ffmpeg version 8.8.8 Copyright (c) x' >&2\nexit 0\n", True),
    ("echo 'dyld: Library not loaded: libavcodec.dylib' >&2\nexit 1\n", False),
    ("echo 'setup incomplete'\nexit 0\n", False),
    ("echo 'wrapper ready'\necho 'ffmpeg version 8.8.8 Copyright (c) x' >&2\nexit 0\n", True),
    ("echo 'ffmpeg versionless wrapper'\nexit 0\n", False),
    ("exit 0\n", False),
])
def test_a_real_program_on_the_path_is_ticked_only_when_it_answers(monkeypatch, tmp_path, capsys, body, ticked):
    _script(tmp_path, "ffmpeg", body)
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    cli.cmd_check(argparse.Namespace())
    out = ANSI.sub("", capsys.readouterr().out)
    assert ("✓ FFmpeg" in out) is ticked
    if ticked:
        assert "✓ FFmpeg (ffmpeg version 8.8.8)" in out


@pytest.mark.skipif(sys.platform == "win32", reason="shell scripts stand in for the programs")
def test_a_real_tesseract_that_exits_nonzero_is_not_ticked(monkeypatch, tmp_path, capsys):
    pytest.importorskip("pytesseract")
    pytest.importorskip("PIL")
    _script(tmp_path, "tesseract", "echo 'Error opening data file' >&2\nexit 1\n")
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    cli.cmd_check(argparse.Namespace())
    out = ANSI.sub("", capsys.readouterr().out)
    assert "✓ Tesseract" not in out and "✗ Tesseract (optional)" in out and "found on the path, but" in out
    assert "it ran and returned an error: Error opening data file" in out and "Tesseract (returned an error)" in out


@pytest.mark.skipif(sys.platform == "win32", reason="shell scripts stand in for the programs")
def test_a_real_tesseract_whose_stderr_says_timeout_is_not_called_a_timeout(monkeypatch, tmp_path, capsys):
    pytest.importorskip("pytesseract")
    pytest.importorskip("PIL")
    _script(tmp_path, "tesseract", "echo 'invalid timeout option' >&2\nexit 1\n")
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    cli.cmd_check(argparse.Namespace())
    out = ANSI.sub("", capsys.readouterr().out)
    assert "it ran and returned an error: invalid timeout option" in out and "did not answer in 20 seconds" not in out
