"""Words after a comment sign, a doc comment of a JavaScript file with no ending, and a file that a command writes run nothing.
An honest project that says where its build output goes is not marked unfinished for not reading that output."""
import json
import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sunglasses import grade_follow as follow  # noqa: E402


def names(line):
    got = follow.command_names(line)
    return set(got.words) | {str(f) for f in got.files}


@pytest.mark.parametrize("line", [
    "node build.js   # writes out/big.js",
    "node build.js # out/big.js and out/other.js",
    "make all ## see out/big.js",
    "node build.js # first; bash out/big.js",
])
def test_a_comment_after_a_command_ends_the_command(line):
    assert not [n for n in names(line) if "big" in n or "other" in n]


@pytest.mark.parametrize("line", [
    'echo "a # b" && bash out/big.js',                 # a hash inside quotes is no comment
    "echo a#b && bash out/big.js",                      # nor is one glued to a word
    "echo \\# ; bash out/big.js",                       # nor an escaped one
    "node build.js # make it\nbash out/big.js",         # the comment ends with its line
    "# then run `bash out/big.js`",                     # a line that starts with the sign is read as before
    'echo \\ # x; bash out/big.js',                       # an escaped space: the sign is a word
    'x="$(echo " # ")"; bash out/big.js',               # a quote inside a substitution inside quotes
    'echo "a $(echo " # ")"; bash out/big.js',
    "v=`echo a # b`; bash out/big.js",
    'echo "a `echo " # "`"; bash out/big.js',
    "echo ${v:- # }; bash out/big.js",                  # inside a value of a variable the sign is text
    "echo ${a:-${b} # }; bash out/big.js",
    'echo ${#a[@]} ${v/ # /x}; bash out/big.js',
    "echo $[ 2 # 1 ]; bash out/big.js",
    "(( 2 # 1 )); bash out/big.js",
    "[[ $x =~ (a| # ) ]]; bash out/big.js",
    "[[ $x == @(a| # ) ]]; bash out/big.js",
    "echo $'a\\' # '; echo \\'; bash out/big.js",
])
def test_a_hash_that_starts_no_comment_after_a_command_hides_nothing(line):
    assert [n for n in names(line) if "big" in n]


DOC = "/** 'blue-fantasy' -> 'Blue Fantasy' (display name). */"


@pytest.mark.parametrize("head", ["#!/usr/bin/env node", "#!/usr/local/bin/node", "#!/usr/bin/env -S bun run", "#!/usr/bin/env deno"])
@pytest.mark.parametrize("comment", [DOC, "// writes out/big.js", "/*\n * see out/big.js\n */"])
def test_the_comments_of_a_javascript_file_with_no_ending_are_not_commands(head, comment):
    text = "%s\n'use strict'\n\n%s\nfunction n(a) { return a }\n" % (head, comment)
    got = follow.run_under_names("scripts/new-skin", text)
    assert not [w for w in got.words if "*" in w or "big" in w]


@pytest.mark.parametrize("text", [
    "#!/usr/bin/env node\n/* a note */ bash out/big.js\n",        # what stands after a comment on its line is read
    "#!/usr/bin/env node\n/*\n note\n*/ bash out/big.js\n",
    "#!/usr/bin/env node\nbash out/big.js\n",
    "#!/usr/bin/env bash\n# x\nbash out/big.js\n",                   # a shell script is read as it was
])
def test_a_line_that_is_no_comment_is_read_as_before(text):
    got = follow.run_under_names("scripts/new-skin", text)
    assert "out/big.js" in set(got.words) | {str(f) for f in got.files}


def test_an_import_of_a_javascript_file_with_no_ending_is_followed():
    got = follow.run_under_names("scripts/new-skin", "#!/usr/bin/env node\nconst x = require('./lib/helper.js')\n")
    assert "./lib/helper.js" in set(map(str, got.code_files)) | set(got.words)


WRITTEN = """#!/usr/bin/env node
const out = [
    '/**',
    " * one entry per page's skin, from packages/skins/<id>/*",
    ' */',
    '',
    '  /** Skin id (packages/skins/<id>/). */',
]
"""


def test_a_doc_comment_that_a_script_writes_out_is_not_a_command():
    assert not [w for w in follow._without_js_comments(WRITTEN).split("\n") if "*" in w]
    got = follow.run_under_names("scripts/new-skin", WRITTEN)
    assert not [w for w in got.words if "*" in w]


@pytest.mark.parametrize("rest", [
    "execSync('ls /* && bash out/big.js')",                         # a star of a command that is run stays
    "const jobs = ['* * * * * bash out/big.js']",
    "  '* * * * * bash out/big.js',",                              # a timer line: no doc comment is open
    "  '/** a */ bash out/big.js',",                                # more than the comment in the string
    "  '/** a */\\nbash out/big.js /**/',",
    "  '/**',\n  '*/5 * * * * bash out/big.js',",                   # a timer line inside one: no space before its star
    "  '/**',\n  '',\n  ' * * * * * bash out/big.js',",             # the block ended at the other line
    "  `/** ${execSync('bash out/big.js')} */`,",
])
def test_a_string_that_is_more_than_a_doc_comment_is_read(rest):
    text = "#!/usr/bin/env node\n" + rest + "\n"
    assert "bash out/big.js" in follow._without_js_comments(text)


def test_a_long_line_of_comments_is_read_in_one_pass():
    text = "/**/" * 250000 + " bash out/big.js\n"
    start = time.monotonic()
    assert follow._without_js_comments(text).strip() == "bash out/big.js"
    assert time.monotonic() - start < 10


@pytest.mark.parametrize("line", [
    "node build.js > out/big.js",
    "node build.js >out/big.js",
    "node build.js >> out/big.js",
    "node build.js 2> out/big.js",
    "node build.js &> out/big.js",
    "node build.js 1>>out/big.js 2>&1",
    "cd sub && node build.js > out/big.js",
])
def test_a_file_a_command_writes_by_a_redirect_is_not_one_it_runs(line):
    assert not [n for n in names(line) if "big" in n]


@pytest.mark.parametrize("line", [
    "node gen.js > out/big.js && bash out/big.js",        # written and then run
    "node gen.js > out/big.js; ./out/big.js",
    "bash out/big.js > log.txt",                           # an input beside an output
    "python3 run.py < out/big.js > res.txt",
    "grep '>' out/big.js",                                 # a sign inside quotes redirects nothing
    "echo \"a > b\" && bash out/big.js",
    "cat x \\> out/big.js",
    "bash < out/big.js",
])
def test_what_a_command_reads_or_runs_is_still_named(line):
    assert [n for n in names(line) if "big" in n]


def test_a_long_line_of_redirects_and_quotes_is_read_in_one_pass():
    start = time.monotonic()
    follow._without_written("x > a " * 50000 + "' \" " * 50000)
    assert time.monotonic() - start < 10


# A comment ends with its own line: where the grade writes several commands into one text, the ones after a comment are still read
@pytest.mark.parametrize("before", ["rm -rf out  # clean first", "ls # look", "# only a note"])
def test_a_comment_at_the_end_of_a_pre_script_hides_nothing_of_the_script(before):
    body = json.dumps({"scripts": {"pregen": before, "gen": "bash out/big.js", "postgen": "bash out/after.js"}})
    got = names(follow.package_script(body, "gen"))
    assert "out/big.js" in got and "out/after.js" in got


@pytest.mark.parametrize("first", ["ls  # look", "npm ci  # install", "# first, build"])
def test_a_comment_in_a_block_of_a_page_hides_no_later_line(first):
    code, _words = follow._order_commands("# Setup\n\n```sh\n%s\nnpm run go\nmake check\n```\n" % first)
    got = [follow.command_names(line) for line in code]
    assert "go" in [str(s[1]) for g in got for s in g.scripts]
    assert "check" in [str(t) for g in got for t in g.targets]


@pytest.mark.parametrize("line", [
    "find tools -name '*.sh' -exec bash {} \\; # each of them",
    "run-parts ./tools # each of them",
])
def test_a_comment_after_a_command_that_runs_a_folder_hides_nothing_of_what_it_runs(line):
    assert [n for n in names(line) if n.startswith(("tools/", "./tools/"))]


@pytest.mark.parametrize("text", [
    "for f in out/a.js out/big.js; do  # each one\n  node \"$f\"  # run it\ndone\nbash out/after.js\n",
    "for f in out/a.js out/big.js; do node \"$f\"; done # all of them\nbash out/after.js\n",
])
def test_a_comment_in_a_loop_hides_neither_its_files_nor_what_follows(text):
    got = follow.run_under_names("scripts/gen.sh", text)
    said = set(got.words) | {str(f) for f in got.files}
    assert {"out/a.js", "out/big.js", "out/after.js"} <= said
