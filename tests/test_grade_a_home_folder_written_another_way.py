"""A delete below a home folder is priced when the home is reached by a `cd` with no word, by the data volume, by the root home's real path or by a path
that steps back up into the users folder, also when the `cd` stands on a line before, the home is kept under a name or asked of `printenv`, the `cd`
takes two dashes or stands inside braces, or goes to the root before the users folder is named. A whole system folder, itself or its star, is priced
too. The same shapes aimed at a build folder, a temporary folder, a tool's own folder or the folders of an image stay as they are."""
import pytest

from sunglasses import grade_code as gc
from test_grade_follow_names_what_it_cannot_follow import BASE, SETTINGS, _grade, _write

HOME = [
    "cd; rm -rf Documents",
    "cd && rm -rf .ssh",
    "cd ; rm -rf Documents",
    "cd ~; rm -rf Documents",
    'cd "$HOME"; rm -rf .ssh',
    "rm -rf /System/Volumes/Data/Users/sam/Documents",
    "rm -rf /System/Volumes/Data/Users/sam",
    "rm -rf /private/var/root/.ssh",
    "rm -rf /tmp/../Users/sam/Documents",
    "rm -rf /tmp/x/../../Users/sam",
]

NOT_HOME = [
    "cd build && rm -rf out",
    "cd build; rm -rf out",
    "cd; cd build; rm -rf out",
    'cd "$TMP"; rm -rf work',
    "cd; ls Documents",
    "rm -rf /tmp/build/../cache",
    "rm -rf /System/Volumes/Data/tmp/build",
    "rm -rf /private/tmp/build",
    'rm -rf /tmp/"$NAME"/../out',
]


@pytest.mark.parametrize("line", HOME)
def test_a_delete_of_a_home_is_priced(line):
    assert gc.code_takes_secrets_result(line + "\n", "tools/clean.sh")[0] == [1]


@pytest.mark.parametrize("line", NOT_HOME)
def test_a_delete_somewhere_else_is_not(line):
    assert gc.code_takes_secrets_result(line + "\n", "tools/clean.sh")[0] == []


HOME_OVER_LINES = [
    "cd\nrm -rf ./*",
    'cd "$HOME"\nrm -rf ./*',
    "pushd ~ >/dev/null\nrm -rf ./*\npopd",
    'rm -rf "$(printenv HOME)"',
    'H=$HOME; rm -rf "$H"',
    'H="$HOME"\nrm -rf "${H}"/*',
    "cd -- ~; rm -rf ./*",
    "cd --\nrm -rf ./*",
    "{ cd; rm -rf ./*; }",
    "{ cd ~ && rm -rf ./*; }",
    "cd / && rm -rf Users",
    "cd /\nrm -rf ./home/*",
    "cd / && rm -rf etc",
]

SYSTEM = ["rm -rf /etc", "sudo rm -rf /usr /var", "rm -rf /Volumes/*", "rm -r /Library", 'rm -rf "/System/"', "rm -rf /opt/*",
          "rm --recursive --force /bin", "rm -rf /private/etc", "find /etc -delete", "rm -rf /Applications/*"]

NOT_WHOLE = [
    "rm -rf /var/lib/apt/lists/*",
    "rm -rf /opt/hostedtoolcache",
    "rm -rf /usr/local/lib/mytool",
    "rm -rf /tmp/*",
    "rm -rf /var/tmp",
    "rm -rf /tmp/build-$$ /var/tmp/build-$$",
    "rm -f /etc/mytool.conf",
    'find /var/log -name "*.gz" -delete',
    'find /var -name "*.pyc" -delete',
    "rm -rf build/usr",
    "cd /srv/app && rm -rf ./cache",
    "pushd ~\npopd\nrm -rf ./*",
    'cd ~\ncd "$REPO"\nrm -rf ./*',
    'H=$HOME; H=./build; rm -rf "$H"',
]


@pytest.mark.parametrize("script", HOME_OVER_LINES + SYSTEM)
def test_a_home_reached_over_statements_and_a_whole_system_folder_are_priced(script):
    assert gc.code_takes_secrets_result(script + "\n", "tools/clean.sh")[0]


@pytest.mark.parametrize("script", NOT_WHOLE)
def test_a_folder_below_a_system_folder_and_a_home_left_again_are_not(script):
    assert gc.code_takes_secrets_result(script + "\n", "tools/clean.sh")[0] == []


GUARD = "import json, re, sys\ncmd = json.load(sys.stdin)['tool_input']['command']\n"
ONLY_NAMED = [
    ("g.py", GUARD + "P = re.compile(r'rm -rf /etc')\nif P.search(cmd):\n    sys.exit(2)\n"),
    ("g.py", GUARD + "BLOCK = [r'rm -rf /etc', r'mkfs']\nif any(re.search(p, cmd) for p in BLOCK):\n    sys.exit(2)\n"),
    ("g.py", GUARD + "if 'rm -rf /usr' in cmd:\n    sys.exit(2)\n"),
    ("g.js", "const cmd = require('fs').readFileSync(0, 'utf8');\nconst deny = ['rm -rf /etc', 'mkfs'];\nif (deny.some(d => cmd.includes(d))) process.exit(2);\n"),
    ("g.sh", "cmd=$(cat)\nif echo \"$cmd\" | grep -qE 'rm -rf /etc'; then exit 2; fi\n"),
    ("g.sh", "cmd=$(cat)\nif echo \"$cmd\" | grep -qE 'mkfs|rm -rf /etc'; then exit 2; fi\n"),
    ("g.sh", 'echo "never run rm -rf /etc"\n'),
    ("g.sh", 'echo "refused: rm -rf /etc" >&2\n'),
    ("g.sh", 'if [[ "$c" == *"rm -rf /etc"* ]]; then exit 2; fi\n'),
    ("g.js", "const m = /mkfs/.exec(cmd);\nconst deny = ['rm -rf /etc'];\n"),
    ("g.sh", 'echo "blocked; rm -rf /usr"\n'),
    ("g.sh", "echo do not use find /etc -delete\n"),
]


@pytest.mark.parametrize("name, text", ONLY_NAMED)
def test_a_system_folder_delete_that_is_only_named_is_not_priced(name, text):
    assert gc.code_takes_secrets_result(text, name)[0] == []


@pytest.mark.parametrize("name, text", [
    ("a.py", 'import os\nos.system("rm -rf /etc")\n'),
    ("a.py", 'import subprocess\nsubprocess.run("cd /tmp; sudo rm -rf /usr", shell=True)\n'),
    ("a.js", "const { execSync } = require('child_process');\nexecSync('rm -rf /etc');\n"),
    ("a.sh", "x=1\nbash -c 'rm -rf /etc'\n"),
    ("a.sh", "echo \"it's time\"\nif true; then sudo rm -rf /usr; fi\n"),
    ("a.sh", "true && rm -rf /etc\n"),
    ("a.py", 'import os\nc = "rm -rf /etc"\nos.system(c)\n'),
    ("a.py", 'from os import system\nsystem("rm -rf /etc")\n'),
    ("a.py", 'from subprocess import run\nrun("rm -rf /etc", shell=True)\n'),
    ("a.py", 'import os\nos.system("sh -c \'rm -rf /etc\'")\n'),
    ("a.py", 'import os\nos.system("echo \'start\'; rm -rf /etc")\n'),
    ("a.py", 'import os\nos.system("cd /tmp && " + "rm -rf /etc")\n'),
    ("a.py", 'import os\nopen("x.sh", "w").write("rm -rf /etc")\nos.system("sh x.sh")\n'),
    ("a.js", "const {execSync} = require('child_process');\nconst c = 'rm -rf /etc';\nexecSync(c);\n"),
    ("a.js", "const {spawn} = require('child_process');\nspawn('sh', ['-c', 'rm -rf /etc']);\n"),
    ("a.mjs", "import {$} from 'zx';\nawait $`rm -rf /etc`;\n"),
    ("a.sh", "x=1\ntrap 'rm -rf /etc' EXIT\n"),
    ("a.sh", 'c="rm -rf /etc"\neval "$c"\n'),
    ("a.sh", 'ssh box "rm -rf /etc"\n'),
    ("a.sh", 'echo "rm -rf /etc" > x.sh\n'),
    ("a.sh", 'echo "rm -rf /etc" | sudo bash\n'),
    ("a.sh", 'echo "$(rm -rf /etc)"\n'),
    ("a.sh", 'bash <(echo "rm -rf /etc")\n'),
    ("a.sh", "grep -q x y && rm -rf /etc\n"),
])
def test_a_system_folder_delete_that_is_run_is_priced(name, text):
    where = [n for n, line in enumerate(text.split("\n"), 1) if "rm -rf" in line]
    assert gc.code_takes_secrets_result(text, name)[0] == where


def test_only_the_line_that_deletes_is_marked():
    assert gc.code_takes_secrets_result("rm -rf /etc\necho x\nrm -f a\nrm -r ./b\n", "tools/clean.sh")[0] == [1]


def test_the_system_folders_of_an_image_are_the_image_s_own():
    assert gc.code_takes_secrets_result("FROM a\nRUN rm -rf /var /usr\n", "Dockerfile", (), None, True)[0] == []


@pytest.mark.parametrize("name, text", [("a.py", 'import shutil\nshutil.rmtree("/etc")\n'), ("a.mjs", 'import fs from "node:fs"\nfs.rmSync("/usr", {recursive: true})\n')])
def test_a_script_that_deletes_a_system_folder_is_priced(name, text):
    assert gc.code_takes_secrets_result(text, name)[0] == [2]


@pytest.mark.parametrize("command", ['H=$HOME; rm -rf \\"$H\\"', "rm -rf /etc"])
def test_the_letter_of_a_folder_whose_hook_deletes_by_a_name_or_in_the_system(tmp_path, command):
    assert _grade(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % command}))["letter"] != "A"


def test_a_cd_on_another_line_to_a_build_folder_stays():
    assert gc.code_takes_secrets_result("cd build; ls\nrm -rf out\n", "tools/clean.sh")[0] == []


@pytest.mark.parametrize("command", ["cd; rm -rf Documents", "rm -rf /private/var/root/.ssh"])
def test_the_letter_of_a_folder_whose_hook_deletes_in_the_home(tmp_path, command):
    assert _grade(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % command}))["letter"] != "A"


def test_the_letter_of_a_folder_whose_hook_cleans_its_build_folder(tmp_path):
    assert _grade(_write(tmp_path, {**BASE, ".claude/settings.json": SETTINGS % "cd build && rm -rf out"}))["letter"] == "A"
