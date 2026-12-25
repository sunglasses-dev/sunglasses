"""The row that says a file is not in the folder names a file: an address, a redirect, a pattern, a call or a word before a colon is none."""
import pytest

from sunglasses import grade, grade_starters


def printed(name, why="no such file in the folder"):
    return grade._clean_not_followed([("run.sh", "%s (%s)" % (name, why))])


@pytest.mark.parametrize("name", [
    "https://registry.example/pkg.js", "fetch(http://127.0.0.1:8080/a.js", ">/dev/null", "2>/dev/null", "</svg>", "net/http:", "./tool:",
    "gs://*", "^[[:space:]]*//", "s/^name/", "src/**/*.ts", "\\.github/workflows/a\\.yml", "v[0-9]+/run.sh", "a|b.sh", "(?:x)/y.js",
    "requests.post(url,", "os.system(cmd)", "subprocess.run([name,", "fetch(url,", "__import__(mod).system(line)",
])
def test_what_names_no_file_prints_no_such_row(name):
    assert printed(name) == []
    assert printed(name, "no such file in the folder it changes into") == []


@pytest.mark.parametrize("name", [
    "scripts/build.sh", "app/[user-id]/page.tsx", "app/[...slug]/route.ts", "app/(shop)/cart.ts", "tools\\dev.ps1", "scripts\\setup.sh",
    "s/run.sh", "./gone", "dist/my file.js", "$DIR/run.sh", "docs/notes(1).md", "run(old).sh",
])
def test_a_file_that_is_not_there_keeps_its_row(name):
    assert len(printed(name)) == 1


@pytest.mark.parametrize("name,kept", [("tools/*.sh", 1), ("run.?", 1), ("gs://*", 0), ("^tools/*.sh", 0), ("tools/*.sh:", 0)])
def test_a_plain_pattern_a_settings_file_runs_keeps_its_row(name, kept):
    assert len(grade._clean_not_followed([(".claude/settings.json", "%s (no such file in the folder)" % name)])) == kept


def test_other_rows_are_printed_as_before():
    assert len(printed("https://example.org/x.sh", "a folder the grade cannot place")) == 1


@pytest.mark.parametrize("budget,says", [(0, "for the whole folder"), (grade_starters.MAX_CANDIDATES, "more than %d command" % grade_starters.MAX_CANDIDATES)])
def test_the_limit_row_of_a_page_says_which_limit(budget, says):
    text = "\n".join("Run `bash a%d.sh`." % n for n in range(grade_starters.MAX_CANDIDATES + 5))
    _orders, _read, notes = grade_starters.page_orders("docs/a.md", text, grade_starters._follow.Resolver(lambda rel: False, lambda rel: None), budget)
    assert any(says in note for note in notes), notes
