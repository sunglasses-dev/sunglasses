"""A shell command that goes on over many comment lines is joined in one pass: four times the lines takes about four times the time, not sixteen."""
import time

from sunglasses.grade_code import _strip_and_join


def _seconds(lines):
    text = "true && " + "# a \n" * lines + "echo done\n"
    best = None
    for _ in range(3):
        start = time.process_time()
        got = _strip_and_join(text, "sh")
        spent = time.process_time() - start
        best = spent if best is None else min(best, spent)
    assert got and got[0].text.startswith("true &&") and got[-1].text.endswith("echo done")
    return best


def test_four_times_the_lines_is_not_sixteen_times_the_time():
    small, large = _seconds(3000), _seconds(12000)
    assert large < max(small, 0.005) * 9
