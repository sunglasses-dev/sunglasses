"""test_receiver_submodule_list.py: a `.gitmodules` that appears, vanishes or changes after the report is a difference, by name and hash.

The receiver never has to agree with the grade's reader about what the file means: the report names the file with the hash of the bytes the
grade read, and the receiver compares name and bytes. The page also counts as read only the files the checks and the scan took.
"""
import pathlib
import shutil
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_receiver_check import FILES, _make, _verify                              # noqa: E402

PLAIN = '[submodule "libs/a"]\n\tpath = libs/a\n\turl = https://example.invalid/a.git\n'
SPELLINGS = {
    "plain": PLAIN,
    "a comment ending in a backslash": '# keep this \\\n[submodule "libs/a"]\n\tpath = libs/a\n\turl = https://example.invalid/a.git\n',
    "a no-break space after the path": '[submodule "libs/a"]\n\tpath = libs/a \n\turl = https://example.invalid/a.git\n',
    "an escape outside quotes": '[submodule "libs/a"]\n\tpath = libs\\057a\n\turl = https://example.invalid/a.git\n',
    "a form feed in the section line": '[submodule "libs/a"]\x0c\n\tpath = libs/a\n',
    "a list git would refuse": '[submodule "libs/a"\n\tpath = libs/a\n',
}


def _copy(root, tmp_path, name="same"):
    target = tmp_path / name
    shutil.copytree(root, target, symlinks=True)
    return target


def _run(monkeypatch, report, folder, fp, *extra):
    return _verify(monkeypatch, report, folder, fp, *extra)


@pytest.mark.parametrize("extra", [(), ("--regrade",)], ids=["lists", "regrade"])
@pytest.mark.parametrize("spelling", sorted(SPELLINGS))
def test_a_submodule_list_that_appears_after_the_report_is_a_difference_by_name_whatever_its_spelling(monkeypatch, tmp_path, spelling, extra):
    root, report, fp = _make(monkeypatch, tmp_path, FILES)
    folder = _copy(root, tmp_path)
    (folder / ".gitmodules").write_text(SPELLINGS[spelling])
    (folder / "libs" / "a").mkdir(parents=True)
    code, out = _run(monkeypatch, report, folder, fp, *extra)
    assert code == 1 and "The folder does not match the report." in out and ".gitmodules" in out and "The folder matches" not in out, out


@pytest.mark.parametrize("extra", [(), ("--regrade",)], ids=["lists", "regrade"])
def test_a_submodule_list_that_vanishes_or_changes_is_a_difference_and_one_that_stays_is_a_match(monkeypatch, tmp_path, extra):
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, ".gitmodules": PLAIN, "libs/a/README.txt": "a fetched submodule\n"})
    code, out = _run(monkeypatch, report, _copy(root, tmp_path, "unchanged"), fp, *extra)
    assert code == 0 and "The folder matches the report." in out, out
    gone = _copy(root, tmp_path, "gone")
    (gone / ".gitmodules").unlink()
    code, out = _run(monkeypatch, report, gone, fp, *extra)
    assert code == 1 and "missing" in out and ".gitmodules" in out, out
    changed = _copy(root, tmp_path, "changed")
    (changed / ".gitmodules").write_text(SPELLINGS["a comment ending in a backslash"])
    code, out = _run(monkeypatch, report, changed, fp, *extra)
    assert code == 1 and "differs" in out and ".gitmodules" in out, out


def test_the_report_names_the_submodule_list_with_the_hash_of_the_bytes_the_grade_read(monkeypatch, tmp_path):
    import hashlib
    import json
    root, report, fp = _make(monkeypatch, tmp_path, {**FILES, ".gitmodules": PLAIN})
    listed = {e["file"]: e["sha256"] for e in json.loads(report.read_text())["files_read"]["files"]}
    assert listed[".gitmodules"] == hashlib.sha256(PLAIN.encode()).hexdigest()


def test_a_file_the_grade_named_and_did_not_grade_is_not_counted_as_read_on_the_verify_page(monkeypatch, tmp_path):
    import json
    files = {**FILES, ".gitmodules": PLAIN, "libs/a/README.txt": "a fetched submodule\n", "docs/CLAUDE.md": "notes\x00with a NUL byte\n"}
    root, report, fp = _make(monkeypatch, tmp_path, files)
    doc = json.loads(report.read_text())
    taken = doc["read_counts"]["instruction_files_read"] + doc["read_counts"]["config_files_read"]
    assert doc["files_read"]["count"] > taken                                       # the list names more files than the checks and the scan took
    code, out = _run(monkeypatch, report, None, fp)
    line = [l for l in out.splitlines() if l.startswith("  counts")][0]
    assert "%d file(s) read;" % taken in line and "%d file(s) read" % doc["files_read"]["count"] not in line, line
