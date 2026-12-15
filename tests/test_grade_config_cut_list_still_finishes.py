"""A settings file whose list of failing lines is cut still gets the two checks every other settings file gets:
the credit for a config the checks finished on, and the note that the reader cut something silently.

A cut list says only that the lines it shows are not all of them. It says nothing about whether the config reader
finished the file, so neither check may be skipped because the list was cut."""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade_checks_config as cc, grade_inputs as gi  # noqa: E402
from test_grade_cut_counts_and_lists import SETTINGS, _settings  # noqa: E402

CUT_AT = 50          # fewer lines than the file below fails on, so the list is cut


def _stage(text, monkeypatch):
    monkeypatch.setattr(cc, "MAX_LINES", CUT_AT)
    root, dest = tempfile.mkdtemp(), tempfile.mkdtemp()
    target = os.path.join(root, SETTINGS)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w") as fh:
        fh.write(text)
    return gi.stage_files(root, dest)


def _too_long_a_string():
    """A string longer than the reader reads: valid JSON, a note of no harm, past what is read."""
    return _settings(80).replace('"permissions"', '"note": "' + "x" * (cc._MAX_COMMAND + 100) + '",\n  "permissions"', 1)


def test_a_settings_file_with_a_cut_list_that_the_reader_finished_is_counted_as_finished(monkeypatch):
    st = _stage(_settings(80), monkeypatch)
    assert SETTINGS in st.cut_files and st.not_graded == [] and st.skipped == 0
    assert st.finished_other == 1


def test_a_settings_file_with_a_cut_list_and_a_string_past_what_is_read_is_named_read_in_part(monkeypatch):
    st = _stage(_too_long_a_string(), monkeypatch)
    assert SETTINGS in st.cut_files
    assert (SETTINGS, "read_in_part") in st.not_graded and st.skipped == 1
    assert st.finished_other == 0


def test_the_same_file_without_a_cut_list_is_still_named_read_in_part(monkeypatch):
    st = _stage(_too_long_a_string().replace('"Bash(*)"', '"Read"'), monkeypatch)
    assert SETTINGS not in st.cut_files and (SETTINGS, "read_in_part") in st.not_graded and st.finished_other == 0
