"""A file's text held in a variable and then handed to a shell is run, as `bash` on the file runs it. A variable that is only shown or searched runs nothing.

The fixtures are data; nothing here runs them.
"""
import time

import pytest

from sunglasses.grade_follow import _fed_written_out


@pytest.mark.parametrize("line", [
    's=$(cat vendor/x.sh); eval "$s"', 's=$(cat vendor/x.sh); echo "$s" | sh', 's="$(cat vendor/x.sh)"; bash -c "$s"', 's=$(<vendor/x.sh); sh <<< "$s"',
    's=$(cat vendor/x.sh) && eval "${s}"', 's=$(cat vendor/x.sh); printf "%s" "$s" | bash',
    's=$(cat vendor/x.sh); echo "$a $s" | sh', 's=$(cat vendor/x.sh); echo "$s $a" | sh', 's=$(cat vendor/x.sh); eval "$a"; eval "$s"', 's=$(cat vendor/x.sh); echo ' + "x " * 45 + 'echo "$s" | sh',
])
def test_held_text_that_is_run_names_its_file(line):
    assert ". vendor/x.sh" in _fed_written_out(line)


@pytest.mark.parametrize("line", [
    's=$(cat vendor/x.sh); echo "$s"', 's=$(cat vendor/x.sh); echo "$s" | grep x', 's=$(cat vendor/x.sh); t=ls; eval "$t"', "s=$(cat vendor/x.sh); echo 'eval \"$s\"'",
    's=$(cat vendor/x.sh); s=ls; eval "$s"', 's=$(cat vendor/x.sh); sum=ls; eval "$sum"', 's=$(cat vendor/x.sh); eval "echo $s"',
])
def test_held_text_that_is_only_looked_at_names_nothing(line):
    assert ". vendor/x.sh" not in _fed_written_out(line)


@pytest.mark.parametrize("line", ["s=$(cat a) " * 6_000, "s=$(cat a); " + "eval " * 12_000, "s=$(cat a); echo $s " * 3_000, "s=$(cat " * 8_000])
def test_a_long_line_keeps_its_time(line):
    start = time.perf_counter()
    _fed_written_out(line)
    assert time.perf_counter() - start < 3
