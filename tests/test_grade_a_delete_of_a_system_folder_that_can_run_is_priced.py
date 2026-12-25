"""A delete of a whole system folder is excused only where the file cannot run it, however the folder is written."""

import pytest

from sunglasses import grade_code as gc

RUN = [
    ("sh", "echo 'rm -rf /usr' &> /tmp/c.sh; sh /tmp/c.sh\n"),
    ("sh", "echo 'rm -rf /usr' > /dev/shm/c.sh; sh /dev/shm/c.sh\n"),
    ("sh", 'echo() { "$@"; }\necho rm -rf /usr\n'),
    ("sh", 'function test { "$@"; }\ntest rm -rf /usr\n'),
    ("py", "import os as o\no.system('rm -rf /usr')\n"),
    ("py", "import ctypes\nctypes.CDLL(None).system(b'rm -rf /etc')\n"),
    ("js", "require('child_' + 'process').exec('rm -rf /usr')\n"),
    ("sh", "rm -rf /{usr,etc}\n"),
    ("sh", "cd /usr && rm -rf ./*\n"),
]
NAMED = [
    ("sh", "echo 'do not run rm -rf /usr'\n"),
    ("sh", "echo 'rm -rf /usr' 2>/dev/null\n"),
    ("sh", "grep -q 'rm -rf /usr' \"$1\" >/dev/null && exit 1\n"),
    ("py", "BLOCKED = ['rm -rf /usr', 'rm -rf /etc']\nimport os\nprint(os.getcwd())\n"),
    ("sh", "rm -rf /tmp/{a,b}\n"),
    ("sh", "D=/usr/local/lib/tool\nrm -rf \"$D\"\n"),
    ("sh", "cd /var/tmp/build && rm -rf ./*\n"),
]


def _priced(lang, text):
    return "destroys_outside_its_folder" in {act for acts in gc.code_act_names(text, "s." + lang).values() for act in acts}


@pytest.mark.parametrize("lang, text", RUN)
def test_a_delete_that_can_run_is_priced(lang, text):
    assert _priced(lang, text), text


@pytest.mark.parametrize("lang, text", NAMED)
def test_a_delete_that_is_only_named_or_not_of_a_system_folder_is_not(lang, text):
    assert not _priced(lang, text), text
