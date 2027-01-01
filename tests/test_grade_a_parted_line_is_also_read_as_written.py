"""A line that is parted to find more commands is also read as it is written, and that reading only adds."""
import pytest

from sunglasses import grade_follow as f

FILE = "t/tool.sh"


@pytest.mark.parametrize("text", [
    'R="${R:-sh}"\nout="$("$R" t/tool.sh env \\\n    --x 2>&1)" || s=$?\n',          # the program in a variable with a value to fall back on
    'out=$("$R" t/tool.sh \\\n    --x)\n',                                            # never set
    'R=sh\nout=$("$R" t/tool.sh \\\n    --x)\n',                                      # set
    'out=$($R t/tool.sh \\\n    --x)\n',                                              # no quotes
    'out=`"$R" t/tool.sh \\\n    --x`\n',                                             # backticks
    'echo a\nout=$("$R" t/tool.sh \\\n    --x)\necho b\n',                            # lines before and after
    'echo a\nout=$("$R" t/tool.sh \\\n    --x)\n',                                    # the last line of the file
    'a=($("$R" t/tool.sh \\\n    "$@"))\n',                                           # inside the round brackets of a list
])
def test_the_file_of_a_split_command_in_a_substitution_is_followed(text):
    assert any(name.rstrip(")`") == FILE for name in f.run_under_names("run.sh", "#!/bin/sh\n" + text).files)


def test_a_folder_change_inside_a_substitution_does_not_move_the_lines_below():
    text = "#!/bin/sh\ny=$(cd t && \\\n  pwd)\nsh t/tool.sh\n"
    assert FILE in [str(name) for name in f.run_under_names("run.sh", text).files if getattr(name, "cwd", None) is None]


def test_the_second_reading_takes_no_room_from_the_later_lines():
    text = 'out=$("$R" t/tool.sh \\\n    --x)\n'
    parted = f.command_strings("run.sh", f._as_commands_stand(text))
    before = f._LINES_READ[0]
    f.run_under_names("run.sh", text)
    assert len(parted) == 3 and f._LINES_READ[0] - before == len(parted) + len(f._joined(parted))


def test_a_line_that_is_not_parted_is_read_once(monkeypatch):
    asked = []
    real = f.command_names
    monkeypatch.setattr(f, "command_names", lambda line, cwd=None, *a: asked.append(line) or real(line, cwd, *a))
    f.run_under_names("run.sh", "sh t/tool.sh\n")
    assert asked.count("sh t/tool.sh") == 1
