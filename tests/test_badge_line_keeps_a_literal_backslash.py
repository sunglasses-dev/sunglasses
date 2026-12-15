"""On POSIX a backslash in the badge name is a letter of the name, not a separator, so the link must name the same file."""
from __future__ import annotations

import os
import sys
from urllib.parse import unquote

import pytest

from sunglasses import grade

DOC = {"letter": "A"}


def _link(reference):
    line = grade.badge_markdown(DOC, reference)
    return line[line.index("](") + 2:line.index(")](")]


@pytest.mark.skipif(os.sep == "\\", reason="on Windows a backslash is the separator")
@pytest.mark.parametrize("name", ["a\\b.svg", "docs/a b\\c d.svg", "x\\\\y.svg", "\\lead.svg", "trail\\.svg"])
def test_a_literal_backslash_in_the_name_is_percent_encoded_and_the_link_decodes_to_the_name(name):
    link = _link(name)
    assert "\\" not in link and "%5C" in link
    assert unquote(link) == name


@pytest.mark.skipif(os.sep == "\\", reason="on Windows a backslash is the separator")
def test_a_name_with_a_space_and_a_backslash_decodes_to_the_intended_relative_name():
    assert _link("docs/badge one\\two.svg") == "docs/badge%20one%5Ctwo.svg"


def test_a_name_without_a_backslash_is_as_before():
    assert _link("docs/grade badge.svg") == "docs/grade%20badge.svg"
    assert _link("x).svg") == "x%29.svg"


def test_on_windows_the_separator_still_becomes_a_slash(monkeypatch):
    monkeypatch.setattr(os, "sep", "\\")
    assert _link("a\\b.svg") == "a/b.svg"
