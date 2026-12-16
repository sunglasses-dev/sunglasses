"""A report made by another version of this tool is never compared with a folder: the answer is a limit, never a match and never a difference."""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_receiver_check import FILES, _make, _verify  # noqa: E402

import sunglasses  # noqa: E402

LIST = '[submodule "a"]\n\tpath = libs/a\n\turl = https://x.example/a\n'


@pytest.mark.parametrize("extra", [(), ("--regrade",)], ids=["folder", "folder and regrade"])
@pytest.mark.parametrize("folder", ["a plain folder", "a folder with a submodule list", "a folder changed since the report"])
def test_with_the_version_raised_a_report_of_an_earlier_build_is_not_compared_and_ends_3(monkeypatch, tmp_path, folder, extra):
    files = dict(FILES, **({".gitmodules": LIST} if folder == "a folder with a submodule list" else {}))
    root, report, fp = _make(monkeypatch, tmp_path, files)                         # made by this build, which names itself 0.6.36
    made_by = sunglasses.__version__
    if folder == "a folder changed since the report":
        (root / "CLAUDE.md").write_text("Something else entirely.\n")
    later = "99.0.0"                                                                 # any version that is not this build's own: the test must not depend on which release the tree is
    monkeypatch.setattr(sunglasses, "__version__", later)
    code, out = _verify(monkeypatch, report, root, fp, *extra)
    assert code == 3, (code, out[-500:])
    assert "Nothing was compared: the report was made by another version of this tool" in out
    assert f"report: {made_by}; here: {later}" in out
    assert "The folder does not match the report" not in out and "The folder matches the report" not in out


def test_control_a_report_of_the_same_version_is_compared_as_before(monkeypatch, tmp_path):
    root, report, fp = _make(monkeypatch, tmp_path, dict(FILES))
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 0 and "The folder matches the report." in out
    (root / "CLAUDE.md").write_text("Something else entirely.\n")
    code, out = _verify(monkeypatch, report, root, fp)
    assert code == 1 and "The folder does not match the report." in out
