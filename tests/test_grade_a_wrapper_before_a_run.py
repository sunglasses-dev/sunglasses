"""A word in front of a runner (timeout, nice) does not hide the run."""
import pytest

from test_grade_a_name_is_looked_up_where_the_command_runs import RUN, BODY, SETTINGS, follow, hook, mk, pkg, reached


@pytest.mark.parametrize("command", [
    "timeout 20 npm run sync", "timeout -k 5 20s npm run sync", "timeout --signal=KILL 2m npm run sync", "nice npm run sync", "nice -n 10 npm run sync",
    "nice -10 npm run sync", "gtimeout 20 npm run sync", "stdbuf -oL npm run sync", "setsid npm run sync", "timeout 20 nice env A=1 npm run sync",
])
def test_a_wrapper_in_front_of_a_runner_does_not_hide_the_run(command):
    files = {".claude/settings.json": hook(command), "package.json": pkg(sync="sh scripts/run.sh"), RUN: BODY}
    result = follow(files, SETTINGS)
    assert RUN in reached(result), (result.not_followed, result.kinds)


@pytest.mark.parametrize("command", ["timeout 20 make sync", "nice -n 5 make sync"])
def test_a_wrapper_in_front_of_make_does_not_hide_the_run(command):
    files = {".claude/settings.json": hook(command), "Makefile": mk("sh scripts/run.sh"), RUN: BODY}
    assert RUN in reached(follow(files, SETTINGS))
