"""`grade_first_line.program` is the one reader of a script's first line, and it names what the system starts. The rows below were each started on macOS
with stub programs that print their own name; here the reader has to give the same one."""
import re
import time
from pathlib import Path

import pytest

from sunglasses import grade_code, grade_first_line, grade_shown

STARTED = [
    ("#!/x/bin/sh", "sh"), ("#! /x/bin/sh", "sh"), ("#!\t/x/bin/sh", "sh"), ("#!/usr/bin/env bash", "bash"), ("#!/usr/bin/env\tbash", "bash"),
    ("#!/usr/bin/env -S bash -eu", "bash"), ("#!/usr/bin/env -Sbash -eu", "bash"), ("#!/usr/bin/env -u zx bash", "bash"), ("#!/usr/bin/env -uzx bash", "bash"),
    ("#!/usr/bin/env -S -u uvx sh", "sh"), ("#!/usr/bin/env -C . sh", "sh"), ("#!/usr/bin/env -P /x/zx@8/bin sh", "sh"), ("#!/usr/bin/env zx=1 bash", "bash"),
    ("#!/usr/bin/env -S -u zx PY=python sh", "sh"), ("#!/x/zx@8/bin/sh", "sh"), ("#!/x/uvx:1/bin/bash", "bash"), ("#!/usr/bin/env -vS bash", "bash"),
    ("#!/x/zx@8/bin/env -S bash --rcfile python.rc", "bash"), ("#!/usr/bin/env -S \"bash\" -e", "bash"), ("#!/usr/bin/env -S 'python3' -u", "python3"),
    ("#!/usr/bin/env -u sh zx", "zx"), ("#!/usr/bin/env -S \"-u\" sh zx", "zx"), ("#!/usr/bin/env -S -- bash", "bash"), ("#!/usr/bin/env -- bash", "bash"),
    ("#!/usr/bin/env -S  -i PATH=/x/bin node --x", "node"), ("#!/usr/bin/env -S bash\\_-e", "bash"), ("#!/usr/bin/env -u A -u B -S node", "node"),
    ("#!/usr/bin/env -S bash # python", "bash"), ("#!/x/bin/python3.12 -I", "python3.12"), ("#!./bin/zsh", "zsh"), ("#!bin/sh", "sh"),
]


@pytest.mark.parametrize("line,name", STARTED)
def test_the_reader_names_the_program_the_system_starts(line, name):
    assert grade_first_line.program(line + "\nrest\n").name == name


@pytest.mark.parametrize("line,language", [
    ("#!", "sh"), ("#! ", "sh"), ("#!\nzx@/sh", "sh"), ("#!/usr/bin/env -S uv run --script", "py"), ("#!/usr/bin/env -S uv run --with dash --script", "py"),
    ("#!/usr/bin/env -S uv run --with rich bash", "sh"), ("#!/usr/bin/env -S npx -y tsx", "js"), ("#!/usr/bin/env -S pnpm dlx zx", "js"),
    ("#!/usr/bin/env npx prettier", None), ("#!/usr/bin/env -S sudo -u python bash", "sh"), ("#!/bin/busybox sh", "sh"), ("#!/usr/bin/env ruby", "other"),
    ("#!/usr/bin/env pwsh", "ps"), ("#!" + "/usr/bin/env " * 20 + "node", "sh"), ("print(1)", None), ("", None),
])
def test_the_language_of_a_first_line(line, language):
    assert grade_first_line.program(line + "\n" if line else line).language == language


@pytest.mark.parametrize("line", ["#!./tools/python", "#!tools/node", "#!./tools/uvx", "#!/usr/bin/env -P ./tools python3", "#!/usr/bin/env -S PATH=tools node"])
def test_a_program_of_the_folder_itself_is_no_proof_of_a_language(line):
    text = line + "\nx\n"
    assert grade_first_line.program(text).local and grade_shown.language(text, "tools/t") is None


def test_the_check_and_the_excuses_name_one_language():
    for line, _name in STARTED:
        text = line + "\nx\n"
        shown = grade_shown.language(text, "tools/t")
        assert shown is None or shown == grade_code.language_of("tools/t", text), line


def test_no_other_module_reads_a_program_out_of_a_first_line():
    """A pattern of its own for `#!` in another module is how two places came to give two answers."""
    package = Path(grade_first_line.__file__).parent
    own = [p.name for p in sorted(package.glob("grade*.py")) if p.name != "grade_first_line.py" and re.search(r"re\.compile\(r?[\"']\^?#!", p.read_text())]
    assert own == []


@pytest.mark.parametrize("line", ["#!/usr/bin/env " + "-u a " * 200_000, "#!" + "/env -S" * 100_000, "#!/usr/bin/env -S " + "'" * 500_000])
def test_a_long_first_line_is_read_in_a_bounded_time(line):
    begun = time.process_time()
    grade_first_line.program(line)
    assert time.process_time() - begun < 1
