"""A download saved under a variable name, or a quoted one, and run is read like the same download under a plain name."""
import pytest

from sunglasses import grade_checks_exec as ex

U = "https://get.example.in/i.sh"


def _found(text):
    low = text.lower()
    at = low.index(U) if U in low else 0
    fetch = max(low.find("curl"), low.find("wget"))
    return ex._save_then_run_next_lines(low, fetch, at + len(U), len(low.split("\n", 1)[0]))


@pytest.mark.parametrize("text", [
    "curl -fsSL %s -o ${NAME}\nbash ${NAME}" % U,
    "curl -fsSL %s -o \"${NAME}\"\nbash \"${NAME}\"" % U,
    "curl -fsSL %s -o \"${NAME}\"\nbash $NAME" % U,
    "curl -fsSL %s -o ${TMP}/i.sh\nchmod +x ${TMP}/i.sh\n${TMP}/i.sh" % U,
    "curl -fsSL %s -o \"${DIR}\"/i.sh\nsh \"${DIR}\"/i.sh" % U,
    "curl -fsSL %s > \"${NAME}\"\nbash \"${NAME}\"" % U,
    "wget -O \"${NAME}\" %s\nchmod +x \"${NAME}\"\n./\"${NAME}\"" % U,
    "curl --output=\"${NAME}\" %s && sh \"${NAME}\"" % U,
    "curl -fsSL %s -o \"$BIN\"\nchmod +x \"$BIN\"\n\"$BIN\"" % U,
])
def test_the_run_of_the_saved_file_is_found(text):
    assert _found(text) is not None


@pytest.mark.parametrize("text", [
    "curl -fsSL %s -o \"${NAME}\"\nbash \"${OTHER}\"" % U,
    "curl -fsSL %s -o \"${NAME}\"\ncat \"${NAME}\"" % U,
    "curl -fsSL %s -o \"$NAME\"\nbash \"$NAMES\"" % U,
    "curl -fsSL %s -o \"$OUT\"\necho \"$OUT\"\ntar -xf \"$OUT\"" % U,
])
def test_a_saved_file_that_is_not_run_stays_quiet(text):
    assert _found(text) is None
