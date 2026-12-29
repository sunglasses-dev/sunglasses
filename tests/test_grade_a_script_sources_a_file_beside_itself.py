"""A script that sources a file of its own folder through a name that holds that folder is followed there, inside the graded folder only."""
import time

import pytest

from sunglasses import grade_follow as f

SELF = 'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
MARK = f._OWN_MARK


@pytest.mark.parametrize("script, path", [
    (SELF + 'source "$SCRIPT_DIR/lib/go.sh"\n', "lib/go.sh"),
    (SELF + '. "${SCRIPT_DIR}/go.sh"\n', "go.sh"),
    (SELF + '[ -f x ] && source "$SCRIPT_DIR/../lib/go.sh"\n', "../lib/go.sh"),
    ('. "$(dirname "$0")/go.sh"\n', "go.sh"),
    ('here=${0%/*}\n. $here/go.sh\n', "go.sh"),
    ('D="${D:-$(dirname "$0")}"\nsource "$D/go.sh"\n', "go.sh"),
])
def test_a_source_through_the_scripts_own_folder_is_written_with_the_mark(script, path):
    assert MARK + path in f._sources_beside_itself(script)


@pytest.mark.parametrize("script", [
    'source "$HOME/.nvm/nvm.sh"\n',
    'D=/opt/tool\n. "$D/go.sh"\nx="$0"\n',
    SELF + 'source "$SCRIPT_DIR/$name.sh"\n',
    SELF + 'source "$OTHER/go.sh"\n',
    SELF + 'echo "$SCRIPT_DIR/go.sh"\n',
])
def test_any_other_folder_stays_as_it_was(script):
    assert f._sources_beside_itself(script) == script


def test_the_marked_line_names_a_file_beside_the_script():
    got = f.command_names(". " + MARK + "../lib/go.sh")
    assert [(str(n), n.cwd) for n in got.files] == [("go.sh", ("script", "../lib"))]
    assert not got.not_followed


@pytest.mark.parametrize("piece", ['source "$(', 'source "${', '. $(a $(b ', 'X="$(dirname ', "source \"$D/", "; . "])
def test_long_lines_of_unclosed_pieces_are_read_in_time(piece):
    text = 'd=$(dirname "$0")\n' + piece * (200_000 // len(piece))
    start = time.process_time()
    f._sources_beside_itself(text)
    assert time.process_time() - start < 1.0
