"""One list of options serves five shells, and they differ. tests/fixtures/program_options/shell_letters.txt holds, for each letter with either sign, what
bash 3.2.57, sh, zsh 5.9, dash and ksh each did in a run on made files: `script`, the word behind the letter is run as the script; `value`, a name behind it
is taken and the script after that runs; `neither`, no file runs. The reader follows the file that runs."""
from pathlib import Path

import pytest

from sunglasses import grade_follow as g

ROWS = [line.split() for line in (Path(__file__).parent / "fixtures" / "program_options" / "shell_letters.txt").read_text(encoding="utf-8").splitlines()]
SHELLS = ("bash", "sh", "zsh", "dash", "ksh")
def followed(line, path):
    return path in [name[2:] if name.startswith("./") else name for name in g.run_under_names("run.sh", line + "\n").files]


def test_the_table_holds_every_letter_for_every_shell():
    assert len(ROWS) == 104
    assert all([cell.split("=")[0] for cell in cells] == list(SHELLS) for _option, *cells in ROWS)
    assert sum(len({cell.split("=")[1] for cell in cells}) > 1 for _option, *cells in ROWS) > 50          # the shells differ


@pytest.mark.parametrize("shell", SHELLS)
def test_the_file_a_shell_runs_behind_a_letter_is_followed(shell):
    missed = []
    for option, *cells in ROWS:
        said = dict(cell.split("=") for cell in cells)[shell]
        if said == "script":
            words = ["tools/a.sh", "./tools/a.sh", "a.sh", "tools/a"]
        elif said == "value":
            words = [("extglob " if option[1] == "O" else "errexit ") + path for path in ("tools/a.sh", "./tools/a.sh", "a.sh", "tools/a")]
        else:
            continue
        for word in words:
            line = "%s %s %s" % (shell, option, word)
            path = word.split()[-1]
            if not followed(line, path[2:] if path.startswith("./") else path):
                missed.append(line)
    assert missed == []


@pytest.mark.parametrize("line", ["zsh -O tools/a.sh -c x", "zsh +O tools/a.sh -c x", "zsh -O tools/a -c x"], ids=["line%d" % number for number in range(3)])
def test_what_stands_after_the_script_of_that_shell_is_its_own(line):
    assert followed(line, line.split()[2])
