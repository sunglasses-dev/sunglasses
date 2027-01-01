"""One list of options serves the package runners and one serves the fetch runners, and the programs differ. The two tables in
tests/fixtures/program_options hold, for each option, what each installed program did with the words behind it in a run on made files:
`script`, the word straight behind the option is what runs; `value`, that word is taken and the one after it runs; `neither`, nothing made runs.

runner_options.txt: npm 11.21.3 (`npm run`). pnpm and yarn read the same list and are not installed on the machine that made the table.
fetcher_options.txt: npx 11.21.3, bunx 1.3.11, uvx 0.10.7. pnpx is not installed there."""
from pathlib import Path

import pytest

from sunglasses import grade_follow as g

TABLES = Path(__file__).parent / "fixtures" / "program_options"
FILES = {"npm": "runner_options.txt", "npx": "fetcher_options.txt", "bunx": "fetcher_options.txt", "uvx": "fetcher_options.txt"}
# rows the reader reads another way than the program does, all as it read them before this table was made: a count, so that a change either way shows
READ_AS_BEFORE = {"npm": 19, "npx": 8, "bunx": 6, "uvx": 4}


def rows(program):
    lines = (TABLES / FILES[program]).read_text(encoding="utf-8").splitlines()
    return [(option, dict(cell.split("=") for cell in cells)[program]) for option, *cells in (line.split() for line in lines)]


def named(program, option, said):
    """True when the reader names the word that runs."""
    if program == "npm":
        before, runs = ("first", "second") if said == "script" else ("silent", "second")
        got = g.run_under_names("run.sh", "npm run %s %s %s\n" % (option, before, runs))
        return ("npm", "first" if said == "script" else "second") in got.scripts
    before, runs = ("./bin/first", "./tools/second") if said == "script" else ("x", "./tools/second")
    got = g.run_under_names("run.sh", "%s %s %s %s\n" % (program, option, before, runs))
    want = before if said == "script" else runs
    return want[2:] in [name[2:] if name.startswith("./") else name for name in got.files]


def test_the_tables_hold_every_option_for_every_program():
    for program in FILES:
        assert len(rows(program)) > 70
        assert {said for _option, said in rows(program)} <= {"script", "value", "neither"}
    assert any(dict(rows("npx"))[option] != said for option, said in rows("bunx"))          # the programs differ


@pytest.mark.parametrize("program", sorted(FILES))
def test_the_word_a_runner_runs_behind_an_option_is_named(program):
    missed = [option for option, said in rows(program) if said != "neither" and not named(program, option, said)]
    assert len(missed) == READ_AS_BEFORE[program], missed
