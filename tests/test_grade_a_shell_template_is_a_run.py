"""A run written in the shell template of a script runtime (Bun, zx, execa) opens the file it runs, as the call form does."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sunglasses import grade_follow as f  # noqa: E402

RUNS = {
    "plain": "await $`sh scripts/install.sh`;",
    "the file itself": "await $`./scripts/install.sh`;",
    "with Bun": "await Bun.$`sh scripts/install.sh`;",
    "after a method": "await $.cwd(root)`sh scripts/install.sh`;",
    "after a method with a call inside": "await $.cwd(path.join(a, b))`sh scripts/install.sh`;",
    "with options": "const r = $({ cwd })`sh scripts/install.sh`;",
    "a chain of methods": "await $.nothrow().quiet()`sh scripts/install.sh`;",
    "on its own line": "$`sh scripts/install.sh`",
    "a line of several": "await $`\n  cd .\n  sh scripts/install.sh\n`;",
    "with a value put in": "await $`sh scripts/install.sh ${version}`;",
}


@pytest.mark.parametrize("case", sorted(RUNS))
def test_the_file_a_shell_template_runs_is_read_as_a_command(case):
    lines = f.command_strings("scripts/release.ts", RUNS[case] + "\n")
    assert any("scripts/install.sh" in name for line in lines for name in f.command_names(line).files)


NOT_A_TEMPLATE = {
    "a text that ends with a dollar sign": "const a = `cost $`; const b = 'sh scripts/install.sh'; const c = `x`",
    "a name that ends with a dollar sign": "const a = el$`sh scripts/install.sh`;",
    "a member called dollar": "const a = query.$`sh scripts/install.sh`;",
}


@pytest.mark.parametrize("case", sorted(NOT_A_TEMPLATE))
def test_what_is_no_shell_template_is_left_alone(case):
    assert f.command_strings("scripts/release.ts", NOT_A_TEMPLATE[case] + "\n") == []


def test_only_a_javascript_file_has_shell_templates():
    assert f.command_strings("scripts/release.py", "await $`sh scripts/install.sh`\n") == []


def test_a_long_run_of_openings_is_read_quickly():
    import time
    began = time.monotonic()
    f.command_strings("a.js", "(" * 2000 + "$(" * 4000 + "\n" + "$.a(" * 4000 + "\n" + ("= $" + " " * 50) * 2000 + "\n" + "= $`" + "x" * 200000 + "\n")
    assert time.monotonic() - began < 5
