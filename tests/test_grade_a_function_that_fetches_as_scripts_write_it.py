"""A function that fetches is a download however it is written, when its output reaches a shell."""
import pytest

from sunglasses import grade_checks

URL = "https://get.example.invalid/i.sh"
FETCH = "  curl -fsSL %s\n" % URL


@pytest.mark.parametrize("script", [
    "dl()\n{\n%s}\ndl | sh\n" % FETCH,                                                    # the brace on the next line
    "dl()\n# fetch it\n{\n%s}\ndl | sh\n" % FETCH,
    'dl() { local u="${1:-%s}"\n  curl -fsSL "$u"\n}\ndl | sh\n' % URL,                  # a closing brace on the first line
    "dl() ( curl -fsSL %s )\ndl | sh\n" % URL,                                            # a body in round brackets
    'dl() {\n  [ -n "$HOME" ] || {\n    echo "no home }"; return 1\n  }\n%s}\ndl | sh\n' % FETCH,
    "dl() {\n%s}\nif dl | sh; then echo ok; fi\n" % FETCH,
    "dl() {\n%s}\n{ dl; } | sh\n" % FETCH,
    "dl() {\n%s}\n(dl) | bash\n" % FETCH,
    "dl() {\n" + "  # step\n" * 80 + FETCH + "}\ndl | sh\n",
    "dl() {\n  echo }\n%s}\ndl | sh\n" % FETCH,                                           # a brace that is a word closes nothing
    'dl() {\n  : "${1:-}" }\n%s}\ndl | sh\n' % FETCH,
    'dl() {\n  msg="open\n  x } close"\n%s}\ndl | sh\n' % FETCH])
def test_the_call_of_a_fetching_function_is_a_download(script):
    assert grade_checks.script_fetch_and_run(script, "setup.sh")


@pytest.mark.parametrize("script", [
    "dl()\n{\n%s}\ndl | jq .name\n" % FETCH,
    "dl() {\n%s}\ndl > /tmp/i.json\njq . /tmp/i.json\n" % FETCH,
    "dl() {\n%s}\ndl > LATEST\nLATEST=$(cat LATEST)\n" % FETCH,                           # a variable named like the file it is read from
    "dl() {\n%s}\ndl > count; count=$(wc -l < count)\n" % FETCH,
    "say() {\n  echo \"{\"\n}\n%ssay | sh\n" % FETCH.strip().replace("curl", "# curl"),
    "say() ( echo hi )\n%s > /tmp/i.sh\nsay | sh\n" % FETCH.strip(),
    "say() {\n  echo hi\n}\nget() {\n%s}\nget > /tmp/a.json; say | sh\n" % FETCH])
def test_a_download_that_no_shell_reads_is_none(script):
    assert not grade_checks.script_fetch_and_run(script, "setup.sh")


def test_a_name_passed_on_from_the_answer_is_still_the_answer():
    js = "const r = await fetch('%s');\nconst t = await r.text();\nconst code = t.trim();\neval(code);\n" % URL
    assert grade_checks.script_fetch_and_run(js, "setup.mjs") == [4]
    assert not grade_checks.script_fetch_and_run(js.replace("const code = t.trim();", "const code = pick(t);"), "setup.mjs")
