"""A file that was read in part stands in the report's lists of files with a gap, so their headings do not say it was not read at all."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def report(tmp_path, files):
    for rel, text in files.items():
        path = tmp_path / "folder" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]), HOME=str(tmp_path))
    return subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--no-machine", str(tmp_path / "folder")],
                          cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=600).stdout


def under(text, start):
    block = text[text.index("\n" + start) + 1:]
    return block[:block.index("\n\n")]


def test_a_file_read_in_part_is_not_listed_as_not_read(tmp_path):
    long_line = "const a = [" + "1," * 2500 + "];\n"
    out = report(tmp_path, {"CLAUDE.md": "The engine is in `engine/big.js`.\n", "engine/big.js": long_line})
    block = under(out, "Not read")
    assert "read only in part" in block
    assert block.splitlines()[0] == "Not read  not read, or read only in part, and not a file the agent obeys or runs under (an archive first)"
    assert "found, not read" not in out and "found and left out" not in out
