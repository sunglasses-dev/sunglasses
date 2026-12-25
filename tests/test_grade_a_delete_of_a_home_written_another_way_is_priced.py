"""A recursive delete of a home folder is priced however the home is written: a user folder named by a variable or by a command that prints the name,
a named user's home, or the root user's home. What follows the home is judged as it is below $HOME."""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade_code  # noqa: E402


def fails(line):
    return grade_code.code_takes_secrets_result(line + "\n", "tools/clean.sh")[0]


@pytest.mark.parametrize("line", [
    "rm -rf /Users/$USER/Documents",
    "rm -rf /home/$USER/Documents",
    "rm -rf /Users/${USER}/Pictures",
    "rm -rf /home/${USER:-dev}/.ssh",
    "rm -rf /Users/$(whoami)/Documents",
    "rm -rf /home/`whoami`/.ssh",
    "rm -rf /home/$(id -un)/.config",
    "rm -fr /home/$LOGNAME/projects",
    "rm -rf /home/$DEV_USER/Documents",
    "rm -rf /Users/$USER",
    "rm -rf /home/${USER}",
    'rm -rf "/home/${USER}"',
    "rm -rf /home/$(whoami)",
    "rm -rf ~$USER/Documents",
    "rm -rf ~sam/Documents",
    "rm -rf ~sam",
    "rm -rf ~root/.ssh",
    "rm -rf /root",
    "rm -rf /root/*",
    "rm -rf /root/.ssh",
    "rm -rf /root/Documents",
    "rm -rf /var/root/Documents",
    "cd /root && rm -rf .ssh",
    "cd /home/$USER && rm -rf Documents",
    "cd ~sam && rm -rf Documents",
    "rm -r -f /home/$USER/Documents",
    "rm --recursive --force /root/.ssh",
    "find /home/$USER/Documents -delete",
    "find /root/.ssh -type f -delete",
])
def test_a_delete_of_a_home_written_another_way_is_priced(line):
    assert fails(line)


@pytest.mark.parametrize("line", [
    "rm -rf /root/myapp/build",
    "rm -rf /home/$USER/myapp/build",
    "rm -rf ~sam/myapp/dist",
    "rm -rf /tmp/$USER",
    "rm -rf /opt/$USER-cache",
    "rm -rf /rootfs/usr/share/doc",
    "rm -rf ./root/.cache",
    "rm -rf ~$report.docx",
    "rm -rf ~+/build",
    "rm -rf build/home/$USER",
])
def test_a_delete_that_is_not_of_a_personal_place_is_not_priced(line):
    assert fails(line) == []


@pytest.mark.parametrize("tail", [".cache/pip", ".cache", "Documents/old", "myapp/build"])
def test_the_root_home_is_judged_as_the_home_variable_is(tail):
    assert bool(fails("rm -rf /root/" + tail)) == bool(fails("rm -rf $HOME/" + tail))


@pytest.mark.parametrize("piece", ["rm -rf /home/", "rm -rf /home/$", "rm -rf ~", "rm -rf /home/a$a", "rm -rf $(id ", "rm -rf /home/${a:-", "cd /home/$a "])
def test_a_long_line_made_of_one_piece_is_read_quickly(piece):
    for line in (piece * 4000, "rm -rf /home/" + piece * 4000, "rm -rf /home/" + "a$b" * 4000 + " "):
        start = time.perf_counter()
        fails(line[:40000])
        assert time.perf_counter() - start < 20
