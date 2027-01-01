"""Every place of a shell text where a command can stand, times the ways a script is started: the script is opened, or a row says it was not.

Not in the table, each because the shell ends the outer form at the inner one, so the text is another command: a quoted form inside the same quotes,
backticks inside backticks and `find -exec` inside `find -exec`. Also not: a variable that holds the command or a program before it (other than
`$SUDO`), an alias, and a script a program other than the ones below is handed."""
import pytest

from sunglasses import grade_follow as g

PLACES = {
    "line start": "{}", "after ;": "true; {}", "after &&": "true && {}", "after ||": "false || {}", "after |": "true | {}", "after &": "sleep 1 & {}", "before &": "{} &",
    "after do": "for i in 1; do {}; done", "after then": "if true; then {}; fi", "after else": "if true; then :; else {}; fi", "if condition": "if {}; then :; fi",
    "elif condition": "if false; then :; elif {}; then :; fi", "while condition": "while {}; do break; done", "until condition": "until {}; do break; done",
    "while, own lines": "while {}\ndo\n  break\ndone", "if, own lines": "if\n  {}\nthen\n  :\nfi", "after !": "! {}", "if !": "if ! {}; then :; fi", "while !": "while ! {}; do break; done",
    "brace group": "{{ {}; }}", "brace own lines": "{{\n  {}\n}}", "subshell": "( {} )", "subshell own lines": "(\n  {}\n)", "do subshell": "for i in 1; do ( {} ); done",
    "substitution": "x=$({})", "substitution quoted": "echo \"$({})\"", "bare substitution": "echo $({})", "backticks": "x=`{}`", "process substitution": "cat <({})",
    "case arm": "case $1 in a) {};; esac", "case arm own lines": "case $1 in\n  a)\n    {}\n    ;;\nesac", "case default": "case $1 in *) {} ;; esac",
    "function body": "f() {{ {}; }}; f", "function own lines": "f() {{\n  {}\n}}\nf", "function keyword": "function f {{\n  {}\n}}\nf",
    "time": "time {}", "coproc": "coproc {}", "exec": "exec {}", "nohup": "nohup {}", "sudo": "sudo {}", "env": "env A=1 {}", "assignment first": "A=1 {}", "command": "command {}",
    "nice": "nice -n 5 {}", "timeout": "timeout 5 {}", "setsid": "setsid {}", "stdbuf": "stdbuf -oL {}", "redirect first": ">out.log {}", "eval": "eval \"{}\"", "trap": "trap '{}' EXIT", "find -exec": "find . -name go -exec {} \\;", "find -execdir": "find . -name go -execdir {} \\;", "find -exec plus": "find . -name go -exec {} +", "find -ok": "find . -name go -ok {} \\;",
    "find -exec second": "find . -name go -exec true \\; -exec {} \\;", "find -exec extra word": "find . -name go -exec {} {{}} \\;", "xargs -I": "echo go | xargs -I{{}} {}",
    "parallel": "parallel {} ::: go", "watch": "watch -n 5 {}", "chronic": "chronic {}", "unbuffer": "unbuffer {}", "entr": "ls | entr {}", "watchexec": "watchexec -- {}",
    "ionice": "ionice -c 3 {}", "strace": "strace -f {}", "su -c": "su - nobody -c '{}'", "script -c": "script -q -c '{}' out.log", "xvfb-run": "xvfb-run {}", "dotenv": "dotenv -- {}", "flock -c": "flock lock -c '{}'",
    "xargs": "true | xargs {}", "continued line": "true && \\\n  {}", "after && newline": "true &&\n  {}", "after | newline": "true |\n  {}", "after test": "[ -f x ] && {}",
    "bash -c": "bash -c '{}'", "sh -c": "sh -c \"{}\"", "heredoc to bash": "bash <<EOF\n{}\nEOF", "pipe both": "true |& {}", "else own line": "if true\nthen\n  :\nelse\n  {}\nfi",
    "then own line": "if true\nthen\n  {}\nfi", "loop behind a pipe": "echo x | while read l; do {}; done", "c-style for": "for ((i=0;i<1;i++)); do {}; done", "select": "select s in a; do {}; done",
    "group then redirect": "{{ {}; }} > out.log", "subshell in background": "( {} ) &", "value of local": "f() {{ local x=$({}); }}; f", "value of export": "export X=\"$({})\"",
    "test of substitution": "[[ -n $({}) ]] && :", "if test of substitution": "if [ -n \"$({})\" ]; then :; fi", "read from substitution": "read x < <({})", "array of substitution": "a=($({}))",
    "case arm with bar": "case $1 in a|b) {} ;; esac", "after )": "(true) && {}", "after fi": "if true; then :; fi; {}", "after done": "for i in 1; do :; done; {}", "indented comment above": "  # note\n  {}",
    "if (": "if ( {} ); then :; fi", "while (": "while ( {} ); do break; done", "until (": "until ( {} ); do break; done", "elif (": "if false; then :; elif ( {} ); then :; fi",
    "if ! (": "if ! ( {} ); then :; fi", "if {": "if {{ {}; }}; then :; fi", "array assignment first": "a[0]=1 {}", "sudo variable first": "$SUDO {}",
}
WAYS = {
    "python3": "python3 tools/a.py", "python3 -u": "python3 -u tools/a.py", "bash": "bash tools/a.sh", "sh -e": "sh -e tools/a.sh", "node": "node tools/a.js",
    "direct ./": "./tools/a.sh", "direct": "tools/a.sh", "source": "source tools/a.sh", "dot": ". tools/a.sh", "ruby": "ruby tools/a.rb", "uv run": "uv run tools/a.py", "python3 -m": "python3 -m tools.a", "perl": "perl tools/a.pl", "bun": "bun tools/a.js", "deno": "deno run tools/a.ts",
    "bash -x": "bash -x tools/a.sh", "quoted path": "python3 \"tools/a.py\"", "project variable": "python3 \"$CLAUDE_PROJECT_DIR/tools/a.py\"",
}


# a fixed sample of one place inside another (every place inside every place was run once for the change that added this file)
NESTED = [
    ('line start', 'line start'),
    ('line start', 'do subshell'),
    ('line start', 'stdbuf'),
    ('line start', 'flock -c'),
    ('line start', 'case arm with bar'),
    ('after ;', 'if condition'),
    ('after ;', 'function own lines'),
    ('after ;', 'xargs -I'),
    ('after ;', 'else own line'),
    ('after ;', 'if {'),
    ('after &&', 'brace own lines'),
    ('after &&', 'nice'),
    ('after &&', 'script -c'),
    ('after &&', 'if test of substitution'),
    ('after ||', 'after do'),
    ('after ||', 'case arm own lines'),
    ('after ||', 'find -ok'),
    ('after ||', 'sh -c'),
    ('after ||', 'until ('),
    ('after |', 'if !'),
    ('after |', 'env'),
    ('after |', 'ionice'),
    ('after |', 'value of local'),
    ('after &', 'after |'),
    ('after &', 'backticks'),
    ('after &', 'find -exec'),
    ('after &', 'after | newline'),
    ('after &', 'indented comment above'),
    ('before &', 'while, own lines'),
    ('before &', 'exec'),
    ('before &', 'unbuffer'),
    ('before &', 'select'),
    ('after do', 'after ;'),
    ('after do', 'substitution'),
    ('after do', 'redirect first'),
    ('after do', 'xargs'),
    ('after do', 'after )'),
    ('after then', 'elif condition'),
    ('after then', 'function keyword'),
    ('after then', 'parallel'),
    ('after then', 'then own line'),
    ('after then', 'array assignment first'),
    ('after else', 'subshell'),
    ('after else', 'timeout'),
    ('after else', 'xvfb-run'),
    ('after else', 'read from substitution'),
    ('if condition', 'after then'),
    ('if condition', 'case default'),
    ('if condition', 'find -exec second'),
    ('if condition', 'elif ('),
    ('elif condition', 'while !'),
    ('elif condition', 'assignment first'),
    ('elif condition', 'strace'),
    ('elif condition', 'value of export'),
    ('while condition', 'after &'),
    ('while condition', 'process substitution'),
    ('while condition', 'find -execdir'),
    ('while condition', 'after test'),
    ('while condition', 'if ('),
    ('until condition', 'if, own lines'),
    ('until condition', 'nohup'),
    ('until condition', 'entr'),
    ('until condition', 'group then redirect'),
    ('while, own lines', 'after &&'),
    ('while, own lines', 'substitution quoted'),
    ('while, own lines', 'eval'),
    ('while, own lines', 'continued line'),
    ('while, own lines', 'after fi'),
    ('if, own lines', 'while condition'),
    ('if, own lines', 'time'),
    ('if, own lines', 'watch'),
    ('if, own lines', 'loop behind a pipe'),
    ('if, own lines', 'sudo variable first'),
    ('after !', 'subshell own lines'),
    ('after !', 'setsid'),
    ('after !', 'dotenv'),
    ('after !', 'array of substitution'),
    ('if !', 'after else'),
    ('if !', 'function body'),
    ('if !', 'find -exec extra word'),
    ('if !', 'if ! ('),
    ('while !', 'brace group'),
    ('while !', 'command'),
    ('while !', 'su -c'),
    ('while !', 'test of substitution'),
    ('brace group', 'case arm'),
    ('brace group', 'find -exec plus'),
    ('brace group', 'bash -c'),
    ('brace group', 'while ('),
    ('brace own lines', 'after !'),
    ('brace own lines', 'sudo'),
    ('brace own lines', 'watchexec'),
    ('brace own lines', 'subshell in background'),
    ('subshell', 'after ||'),
    ('subshell', 'bare substitution'),
    ('subshell', 'trap'),
    ('subshell', 'after && newline'),
    ('subshell', 'after done'),
    ('subshell own lines', 'until condition'),
    ('subshell own lines', 'coproc'),
    ('subshell own lines', 'chronic'),
    ('subshell own lines', 'c-style for'),
    ('do subshell', 'line start'),
    ('do subshell', 'do subshell'),
    ('do subshell', 'stdbuf'),
    ('do subshell', 'flock -c'),
    ('do subshell', 'case arm with bar'),
    ('substitution', 'if condition'),
    ('substitution', 'function own lines'),
    ('substitution', 'xargs -I'),
    ('substitution', 'else own line'),
    ('substitution', 'if {'),
    ('substitution quoted', 'brace own lines'),
    ('substitution quoted', 'nice'),
    ('substitution quoted', 'script -c'),
    ('substitution quoted', 'if test of substitution'),
    ('bare substitution', 'after do'),
    ('bare substitution', 'find -ok'),
    ('bare substitution', 'sh -c'),
    ('bare substitution', 'until ('),
    ('backticks', 'if !'),
    ('backticks', 'env'),
    ('backticks', 'ionice'),
    ('backticks', 'value of local'),
    ('process substitution', 'after |'),
    ('process substitution', 'backticks'),
    ('process substitution', 'find -exec'),
    ('process substitution', 'after | newline'),
    ('process substitution', 'indented comment above'),
    ('case arm', 'while, own lines'),
    ('case arm', 'exec'),
    ('case arm', 'unbuffer'),
    ('case arm', 'select'),
    ('case arm own lines', 'after ;'),
    ('case arm own lines', 'substitution'),
    ('case arm own lines', 'redirect first'),
    ('case arm own lines', 'xargs'),
    ('case arm own lines', 'after )'),
    ('case default', 'elif condition'),
    ('case default', 'function keyword'),
    ('case default', 'parallel'),
    ('case default', 'then own line'),
    ('case default', 'array assignment first'),
    ('function body', 'subshell'),
    ('function body', 'timeout'),
    ('function body', 'xvfb-run'),
    ('function body', 'read from substitution'),
    ('function own lines', 'after then'),
    ('function own lines', 'case default'),
    ('function own lines', 'find -exec second'),
    ('function own lines', 'heredoc to bash'),
    ('function own lines', 'elif ('),
    ('function keyword', 'while !'),
    ('function keyword', 'assignment first'),
    ('function keyword', 'strace'),
    ('function keyword', 'value of export'),
    ('time', 'after &'),
    ('time', 'process substitution'),
    ('time', 'find -execdir'),
    ('time', 'after test'),
    ('time', 'if ('),
    ('coproc', 'nohup'),
    ('coproc', 'entr'),
    ('exec', 'after &&'),
    ('exec', 'substitution quoted'),
    ('exec', 'eval'),
    ('exec', 'continued line'),
    ('nohup', 'time'),
    ('nohup', 'watch'),
    ('nohup', 'loop behind a pipe'),
    ('nohup', 'sudo variable first'),
    ('sudo', 'setsid'),
    ('sudo', 'dotenv'),
    ('env', 'find -exec extra word'),
    ('assignment first', 'command'),
    ('assignment first', 'su -c'),
    ('assignment first', 'test of substitution'),
    ('command', 'before &'),
    ('command', 'find -exec plus'),
    ('command', 'bash -c'),
    ('nice', 'after !'),
    ('nice', 'sudo'),
    ('nice', 'watchexec'),
    ('timeout', 'after ||'),
    ('timeout', 'bare substitution'),
    ('timeout', 'trap'),
    ('timeout', 'after && newline'),
    ('setsid', 'coproc'),
    ('setsid', 'chronic'),
    ('stdbuf', 'line start'),
    ('stdbuf', 'stdbuf'),
    ('stdbuf', 'flock -c'),
    ('redirect first', 'xargs -I'),
    ('eval', 'brace own lines'),
    ('eval', 'nice'),
    ('eval', 'script -c'),
    ('trap', 'after do'),
    ('trap', 'case arm own lines'),
    ('trap', 'find -ok'),
    ('trap', 'sh -c'),
    ('trap', 'until ('),
    ('find -exec', 'env'),
    ('find -exec', 'ionice'),
    ('find -execdir', 'after |'),
    ('find -execdir', 'backticks'),
    ('find -execdir', 'after | newline'),
    ('find -execdir', 'indented comment above'),
    ('find -exec plus', 'exec'),
    ('find -exec plus', 'unbuffer'),
    ('find -ok', 'after ;'),
    ('find -ok', 'substitution'),
    ('find -ok', 'redirect first'),
    ('find -ok', 'xargs'),
    ('find -exec second', 'parallel'),
    ('find -exec second', 'array assignment first'),
    ('find -exec extra word', 'timeout'),
    ('find -exec extra word', 'xvfb-run'),
    ('find -exec extra word', 'read from substitution'),
    ('xargs -I', 'find -exec second'),
    ('xargs -I', 'heredoc to bash'),
    ('parallel', 'assignment first'),
    ('parallel', 'strace'),
    ('parallel', 'value of export'),
    ('watch', 'after &'),
    ('watch', 'process substitution'),
    ('watch', 'find -execdir'),
    ('watch', 'after test'),
    ('chronic', 'nohup'),
    ('chronic', 'entr'),
    ('unbuffer', 'after &&'),
    ('unbuffer', 'substitution quoted'),
    ('unbuffer', 'eval'),
    ('unbuffer', 'continued line'),
    ('entr', 'time'),
    ('entr', 'watch'),
    ('entr', 'loop behind a pipe'),
    ('entr', 'sudo variable first'),
    ('watchexec', 'setsid'),
    ('watchexec', 'dotenv'),
    ('ionice', 'find -exec extra word'),
    ('strace', 'command'),
    ('strace', 'su -c'),
    ('strace', 'test of substitution'),
    ('su -c', 'before &'),
    ('su -c', 'case arm'),
    ('su -c', 'find -exec plus'),
    ('su -c', 'while ('),
    ('script -c', 'after !'),
    ('script -c', 'sudo'),
    ('script -c', 'watchexec'),
    ('script -c', 'subshell in background'),
    ('xvfb-run', 'after ||'),
    ('xvfb-run', 'bare substitution'),
    ('xvfb-run', 'trap'),
    ('xvfb-run', 'after && newline'),
    ('dotenv', 'coproc'),
    ('dotenv', 'chronic'),
    ('flock -c', 'line start'),
    ('flock -c', 'do subshell'),
    ('flock -c', 'stdbuf'),
    ('flock -c', 'case arm with bar'),
    ('xargs', 'xargs -I'),
    ('continued line', 'brace own lines'),
    ('continued line', 'nice'),
    ('continued line', 'script -c'),
    ('continued line', 'if test of substitution'),
    ('after && newline', 'after do'),
    ('after && newline', 'case arm own lines'),
    ('after && newline', 'find -ok'),
    ('after && newline', 'sh -c'),
    ('after && newline', 'until ('),
    ('after | newline', 'if !'),
    ('after | newline', 'env'),
    ('after | newline', 'ionice'),
    ('after | newline', 'value of local'),
    ('after test', 'after |'),
    ('after test', 'backticks'),
    ('after test', 'find -exec'),
    ('after test', 'after | newline'),
    ('after test', 'indented comment above'),
    ('bash -c', 'while, own lines'),
    ('bash -c', 'exec'),
    ('bash -c', 'unbuffer'),
    ('bash -c', 'select'),
    ('sh -c', 'after ;'),
    ('sh -c', 'substitution'),
    ('sh -c', 'redirect first'),
    ('sh -c', 'xargs'),
    ('sh -c', 'after )'),
    ('heredoc to bash', 'elif condition'),
    ('heredoc to bash', 'function keyword'),
    ('heredoc to bash', 'parallel'),
    ('heredoc to bash', 'then own line'),
    ('heredoc to bash', 'array assignment first'),
    ('else own line', 'after then'),
    ('else own line', 'case default'),
    ('else own line', 'find -exec second'),
    ('else own line', 'heredoc to bash'),
    ('else own line', 'elif ('),
    ('then own line', 'while !'),
    ('then own line', 'assignment first'),
    ('then own line', 'strace'),
    ('then own line', 'value of export'),
    ('loop behind a pipe', 'after &'),
    ('loop behind a pipe', 'process substitution'),
    ('loop behind a pipe', 'find -execdir'),
    ('loop behind a pipe', 'after test'),
    ('loop behind a pipe', 'if ('),
    ('c-style for', 'if, own lines'),
    ('c-style for', 'nohup'),
    ('c-style for', 'entr'),
    ('c-style for', 'group then redirect'),
    ('select', 'after &&'),
    ('select', 'substitution quoted'),
    ('select', 'eval'),
    ('select', 'continued line'),
    ('select', 'after fi'),
    ('group then redirect', 'while condition'),
    ('group then redirect', 'time'),
    ('group then redirect', 'watch'),
    ('group then redirect', 'loop behind a pipe'),
    ('group then redirect', 'sudo variable first'),
    ('subshell in background', 'subshell own lines'),
    ('subshell in background', 'setsid'),
    ('subshell in background', 'dotenv'),
    ('subshell in background', 'array of substitution'),
    ('value of local', 'after else'),
    ('value of local', 'function body'),
    ('value of local', 'find -exec extra word'),
    ('value of local', 'pipe both'),
    ('value of local', 'if ! ('),
    ('value of export', 'brace group'),
    ('value of export', 'command'),
    ('value of export', 'su -c'),
    ('value of export', 'test of substitution'),
    ('test of substitution', 'before &'),
    ('test of substitution', 'find -exec plus'),
    ('test of substitution', 'bash -c'),
    ('test of substitution', 'while ('),
    ('if test of substitution', 'after !'),
    ('if test of substitution', 'sudo'),
    ('if test of substitution', 'watchexec'),
    ('if test of substitution', 'subshell in background'),
    ('read from substitution', 'after ||'),
    ('read from substitution', 'bare substitution'),
    ('read from substitution', 'trap'),
    ('read from substitution', 'after && newline'),
    ('read from substitution', 'after done'),
    ('array of substitution', 'until condition'),
    ('array of substitution', 'coproc'),
    ('array of substitution', 'chronic'),
    ('array of substitution', 'c-style for'),
    ('case arm with bar', 'line start'),
    ('case arm with bar', 'do subshell'),
    ('case arm with bar', 'stdbuf'),
    ('case arm with bar', 'flock -c'),
    ('case arm with bar', 'case arm with bar'),
    ('after )', 'if condition'),
    ('after )', 'function own lines'),
    ('after )', 'xargs -I'),
    ('after )', 'else own line'),
    ('after )', 'if {'),
    ('after fi', 'brace own lines'),
    ('after fi', 'nice'),
    ('after fi', 'script -c'),
    ('after fi', 'if test of substitution'),
    ('after done', 'after do'),
    ('after done', 'case arm own lines'),
    ('after done', 'find -ok'),
    ('after done', 'sh -c'),
    ('after done', 'until ('),
    ('indented comment above', 'if !'),
    ('indented comment above', 'env'),
    ('indented comment above', 'ionice'),
    ('indented comment above', 'value of local'),
    ('if (', 'after |'),
    ('if (', 'backticks'),
    ('if (', 'find -exec'),
    ('if (', 'after | newline'),
    ('if (', 'indented comment above'),
    ('while (', 'while, own lines'),
    ('while (', 'exec'),
    ('while (', 'unbuffer'),
    ('while (', 'select'),
    ('until (', 'after ;'),
    ('until (', 'substitution'),
    ('until (', 'redirect first'),
    ('until (', 'xargs'),
    ('until (', 'after )'),
    ('elif (', 'elif condition'),
    ('elif (', 'function keyword'),
    ('elif (', 'parallel'),
    ('elif (', 'then own line'),
    ('elif (', 'array assignment first'),
    ('if ! (', 'subshell'),
    ('if ! (', 'timeout'),
    ('if ! (', 'xvfb-run'),
    ('if ! (', 'read from substitution'),
    ('if {', 'after then'),
    ('if {', 'case default'),
    ('if {', 'find -exec second'),
    ('if {', 'elif ('),
    ('array assignment first', 'assignment first'),
    ('array assignment first', 'strace'),
    ('array assignment first', 'value of export'),
    ('sudo variable first', 'after &'),
    ('sudo variable first', 'process substitution'),
    ('sudo variable first', 'find -execdir'),
    ('sudo variable first', 'after test'),
]
# commands that name the script and do not run it
ONLY_NAMED = ("cat tools/a.sh", "test -f tools/a.sh", "cp tools/a.sh /tmp/copy", "grep -q x tools/a.sh", "git add tools/a.sh")


def _run_names(text):
    named = g.run_under_names("run.sh", text + "\n")
    return named, [str(name) for name in named.files] + [str(module).replace(".", "/") + ".py" for module in named.py_modules]


def _is_the_script(name):
    return name.replace("$CLAUDE_PROJECT_DIR/", "").lstrip("./").startswith("tools/a.")


def _outcome(text):
    named, names = _run_names(text)
    if any(map(_is_the_script, names + [str(word) for word in named.words])):
        return "opened"
    return "a row" if named.not_followed else "silent"


def _inside(outer, inner, command):
    place = PLACES[outer]
    if "({}" in place and PLACES[inner].startswith("("):
        place = place.replace("({}", "( {}")          # `$((` is arithmetic to the shell
    return place.format(PLACES[inner].format(command))


@pytest.mark.parametrize("place", PLACES)
def test_a_script_is_read_wherever_its_command_stands(place):
    silent = [way for way, command in WAYS.items() if _outcome(PLACES[place].format(command)) == "silent"]
    assert not silent


@pytest.mark.parametrize("outer, inner", NESTED)
def test_a_script_is_read_one_place_inside_another(outer, inner):
    silent = [way for way in ("bash", "direct ./", "python3") if _outcome(_inside(outer, inner, WAYS[way])) == "silent"]
    assert not silent


# a value taken from a command is still read as the file it names, as it was before this table was written
NAMED_BY_A_VALUE = ("substitution", "backticks", "value of export", "array of substitution")


@pytest.mark.parametrize("place", [place for place in PLACES if place not in NAMED_BY_A_VALUE])
def test_a_command_that_only_names_the_script_does_not_run_it(place):
    run = [command for command in ONLY_NAMED + ("git status",) if any(map(_is_the_script, _run_names(PLACES[place].format(command))[1]))]
    assert not run


@pytest.mark.parametrize("text", [
    "cat <<U\nwhile tools/a.sh runs, wait\nU", "cat <<'U'\nelif tools/a.sh fails, tell us\nU", 'echo "\nuntil tools/a.sh is done\n"',
    'MSG="\nwhile tools/a.sh runs, wait\n"\necho "$MSG"', 'git commit -m "\nwhile tools/a.sh runs\n"',
])
def test_a_sentence_that_begins_like_a_condition_is_not_a_command(text):
    assert not any(map(_is_the_script, _run_names(text)[1]))


# a group in round brackets, behind any run of blanks: where each opener stands, and what closes its line
BEFORE_A_GROUP = [("", ""), ("true; ", ""), ("true && ", ""), ("false || ", ""), ("true | ", ""), ("sleep 1 & ", ""), ("for i in 1; do ", "; done"),
                  ("if true; then ", "; fi"), ("if true; then :; else ", "; fi"), ("! ", ""), ("if ", "; then :; fi"), ("if false; then :; elif ", "; then :; fi"),
                  ("while ", "; do break; done"), ("until ", "; do break; done"), ("{{ ", "; }}"), ("time ", ""), ("if ! ", "; then :; fi")]
BLANKS = [" " * count for count in (0, 1, 199, 200, 201, 250, 5000)] + ["\t" * 201, "\t" * 5000, " \t" * 125, "\t " * 2500]


@pytest.mark.parametrize("opener, closer", BEFORE_A_GROUP)
def test_a_group_is_read_however_many_blanks_stand_before_it(opener, closer):
    silent = [(len(blanks), command) for blanks in BLANKS for command in ("bash tools/a.sh", "./tools/a.sh", "python3 tools/a.py")
              if _outcome(opener.format() + blanks + "(" + command + ")" + closer.format()) == "silent"]
    assert not silent


# a loop or a branch whose `do` or `then` stands further down than its opening word
LOOPS = [("while {}", "do break; done"), ("until {}", "do break; done"), ("if {}", "then :; fi"), ("if false; then :\nelif {}", "then :; fi")]
AROUND = ["{}", "(\n{}\n)", "{{\n{}\n}}", "x=$(\n{}\n)", "f() {{\n(\n{}\n)\n}}\nf", "bash <<EOF\n{}\nEOF", "sh -c '{}'", "bash -c '\n{}\n'"]
FILLERS = {"empty lines": "", "comments": "# why"}
BETWEEN = [command + "\n" + (filler + "\n") * (count - 1) for filler in FILLERS.values() for count in (1, 3, 4, 5, 20) for command in ("bash tools/a.sh",)]
BETWEEN += ["bash tools/a.sh" + " \\\n  --more" * count + "\n" for count in (1, 3, 4, 5, 20)]
BETWEEN += ["bash tools/a.sh " + "x" * count + "; " for count in (100, 300, 301, 2000)]


@pytest.mark.parametrize("around", AROUND)
def test_a_loop_is_read_however_far_below_its_body_begins(around):
    silent = [(head.split()[0], len(between)) for head, tail in LOOPS for between in BETWEEN
              if _outcome(around.format(head.format(between) + tail)) == "silent"]
    assert not silent


@pytest.mark.parametrize("text", [
    'echo "while tools/a.sh runs, do not touch it"', "cat <<EOF\nwhile bash tools/a.sh\ndo this by hand\nEOF",
    "cat >&2 <<'EOF'\nuntil tools/a.sh ends\nthen ask us\nEOF", 'printf "%s\\n" "\nwhile tools/a.sh runs"',
])
def test_a_printed_sentence_is_not_judged_as_run(text):
    assert not any(map(_is_the_script, _run_names(text)[1]))


@pytest.mark.parametrize("text", [
    "cat <<EOF\n$(\nwhile bash tools/a.sh\ndo :; done\n)\nEOF", "(\ncat <<EOF\nEOF\nwhile bash tools/a.sh\ndo :; done\n)",
    'echo "while bash tools/a.sh; do :; done" | bash',
])
def test_a_command_near_printed_text_is_still_read(text):
    assert any(map(_is_the_script, _run_names(text)[1]))


# a condition inside a `for` loop that runs the loop's own word
FOR_LOOPS = ("for f in tools/*.{ext}; do {body}; done", "for f in tools/*.{ext}\ndo\n  {body}\ndone", "for f in tools/a.{ext} tools/b.{ext}; do {body}; done")
ON_THE_WORD = (("py", 'python3 "$f"'), ("py", 'uv run "$f"'), ("js", 'node "$f"'), ("rb", 'ruby "$f"'), ("sh", 'timeout 9 bash "$f"'), ("sh", 'sh -x "$f"'), ("sh", '"$f"'))
CONDITIONS = ("until {}; do break; done", "while {}; do break; done", "while ! {}; do break; done", "if {}; then :; fi", "if false; then :; elif {}; then :; fi",
              "( {} )", "if ( {} ); then :; fi", "while :; do {}; break; done")


@pytest.mark.parametrize("ext, way", ON_THE_WORD)
def test_a_condition_inside_a_loop_over_files_runs_them(ext, way):
    silent = []
    for loop in FOR_LOOPS:
        for condition in CONDITIONS:
            named = g.run_under_names("run.sh", loop.format(ext=ext, body=condition.format(way)) + "\n")
            if not any("tools/" in str(name) for name in list(named.files) + list(named.words) + list(named.starred)) and not named.not_followed:
                silent.append((loop, condition))
    assert not silent


@pytest.mark.parametrize("wrapper", ["watch", "watch -n 5", "chronic", "chronic -c", "unbuffer", "entr", "dotenv", "watchexec", "parallel"])
def test_a_text_handed_to_a_runner_still_names_the_script(wrapper):
    for text in ("{} 'bash tools/a.sh'", "{} 'bash tools/a.sh && echo done'", '{} "python3 tools/a.py; true"'):
        assert any(map(_is_the_script, _run_names(text.format(wrapper))[1])), text


@pytest.mark.parametrize("runner", ["watch", "chronic", "unbuffer", "dotenv", "parallel"])
def test_a_runner_name_behind_a_variable_keeps_its_row(runner):
    assert g.run_under_names("run.sh", '"$HOME"/%s run build\n' % runner).not_followed


# a group written against its opening word, with no blank between them
@pytest.mark.parametrize("text", [
    "for i in 1; do({}); done", "if true; then({}); fi", "if false; then :; else({}); fi", "!({})", "if({}); then :; fi", "if false; then :; elif({}); then :; fi",
    "while({}); do break; done", "until({}); do break; done", "{{({}); }}", "time({})", "if !({}); then :; fi", "true;do({})",
])
def test_a_group_written_against_its_opening_word_is_read(text):
    silent = [command for command in ("bash tools/a.sh", "./tools/a.sh", "python3 tools/a.py") if _outcome(text.format(command)) == "silent"]
    assert not silent
