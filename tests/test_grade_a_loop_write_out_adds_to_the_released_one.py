"""The write-out of a loop adds to the released one: where it is not sure to say the same commands, what 0.6.49 writes is read too."""
import pytest

from sunglasses import grade_follow as f

RUN = '; do sh "$f"; done\n'


def test_a_continued_list_too_long_for_the_reader_keeps_what_the_released_one_read():
    words = ["tools/n%03d.sh" % k for k in range(1, 151)]
    listed = " \\\n    ".join(" ".join(words[i:i + 5]) for i in range(0, 150, 5))
    got = f._loops_with_the_released("for f in " + listed + RUN)
    assert all(any(line.lstrip().startswith(word) for line in got.split("\n")) for word in words[5:146:5])
    assert "sh tools/n001.sh" in got


@pytest.mark.parametrize("written,name", [('"tools/n\'x.sh"', "tools/n'x.sh"), ("'tools/n\"x.sh'", 'tools/n"x.sh'), ("tools/n\\'x.sh", "tools/n\\'x.sh")])
def test_a_name_that_holds_a_quote_sign_is_written_out_as_released_too(written, name):
    text = "for f in " + written + " tools/b.sh" + RUN
    assert any("sh " + name in line for _at, line in f._also_as_released(text, f._loops_written_out(text)))


@pytest.mark.parametrize("listed", ["a.sh b.sh c.sh", "\"a.sh\" 'b.sh' tools/c.sh", "\"tools\"/a.sh b.sh"])
def test_a_plain_list_is_written_out_once(listed):
    text = "for f in " + listed + RUN
    assert f._loops_with_the_released(text) == f._loops_written_out(text)


def test_an_added_loop_does_not_make_a_folder_change_a_second_time():
    text = 'cd tools && for f in "n\'x.sh" b.sh' + RUN + "sh c.sh\n"
    added = [line for _at, line in f._also_as_released(text, f._loops_written_out(text))]
    assert added and added[0].startswith("for f in ") and "cd " not in added[0]
