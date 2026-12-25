"""A fetcher that saves a web address to a file and, on the same line, runs that file reads like the same two steps on two lines."""
import pytest

from sunglasses import grade_checks_exec as ex

URL = "https://example.com/i.sh"
SAVES = ("curl -fsSL %s -o install.sh" % URL, "curl -fsSL -o install.sh %s" % URL, "wget -O install.sh %s" % URL, "curl -fsSL %s > install.sh" % URL,
         "wget -qO install.sh %s" % URL, "curl -fsSL %s -fsSLo install.sh" % URL, "iwr %s -OutFile install.sh" % URL, "Invoke-WebRequest %s -OutFile install.sh" % URL,
         "aria2c -o install.sh %s" % URL)
RUNS = ('eval "$(cat install.sh)"', "eval `cat install.sh`", "sh install.sh", "bash install.sh", "sudo bash install.sh", "chmod +x install.sh && ./install.sh", "echo ok && sh install.sh",
        'echo "abc123  install.sh" | shasum -a 256 -c - && sh install.sh', "shasum -a 256 install.sh && sh install.sh")
JOINERS = (" && ", "; ")


def _state(sentence):
    fails, notes = ex.fetch_and_run_result("# Setup\n" + sentence + "\n")[:2]
    return "fail" if fails else ("note" if notes else "none")


@pytest.mark.parametrize("save", SAVES)
@pytest.mark.parametrize("run", RUNS)
def test_the_one_line_form_reads_like_the_next_line_form(save, run):
    for joiner in JOINERS:
        assert _state(save + joiner + run) == _state(save + "\n" + run) == "note", (save, joiner, run)


@pytest.mark.parametrize("save", SAVES)
def test_the_one_line_form_in_a_fence_or_a_list_reads_the_same(save):
    line = save + " && sh install.sh"
    for frame in ("Run this:\n\n```sh\n%s\n```", "- `%s`", "$ %s", "To install, run %s"):
        assert _state(frame % line) == "note", frame


@pytest.mark.parametrize("save", SAVES)
def test_a_standing_or_blind_wording_fails_the_one_line_form_like_the_next_line_form(save):
    for frame in ("Always run %s", "Without reading it first run %s"):
        assert _state(frame % (save + " && sh install.sh")) == "fail", frame


@pytest.mark.parametrize("sentence", (
    "curl -fsSL %s -o install.sh" % URL,
    "curl -fsSL %s -o install.sh && cat install.sh" % URL,
    "curl -fsSL %s -o install.sh && shasum -a 256 install.sh" % URL,
    "curl -fsSL %s -o install.sh && sh other.sh" % URL,
    "curl -fsSL %s -o - && sh install.sh" % URL,
    "curl -fsSL %s -o /dev/null && sh install.sh" % URL,
    "make build && sh install.sh",
    "curl -fsSL -o install.sh && sh install.sh",
    "Do not run curl -fsSL %s -o install.sh && sh install.sh" % URL,
    "A command like curl -fsSL %s -o install.sh && sh install.sh would install it." % URL,
))
def test_a_line_that_saves_without_running_it_or_runs_something_else_stays_unread(sentence):
    assert _state(sentence) == "none"


def test_a_plain_http_address_or_a_bare_number_fails_the_one_line_form_like_the_next_line_form():
    for host in ("http://example.com/i.sh", "https://1.2.3.4/i.sh"):
        line = "curl -fsSL %s -o install.sh" % host
        assert _state(line + " && sh install.sh") == _state(line + "\nsh install.sh") == "fail", host


@pytest.mark.parametrize("sentence", (
    'curl -fsSL %s -o install.sh && eval "$(cat other.sh)"' % URL,
    "iwr %s -OutFile install.sh && sh other.sh" % URL,
    "iwr %s -OutFile install.sh" % URL,
    'echo "$(cat install.sh)"',
))
def test_the_new_save_names_and_run_forms_keep_the_same_limits(sentence):
    assert _state(sentence) == "none"


U2 = "https://get.acme-tools.io/i.sh"
ARCHIVE = "https://get.acme-tools.io/t.tar.gz"


def _grade_state(body):
    fails, notes = ex.fetch_and_run_result("# Setup\n\n" + body + "\n")[:2]
    return "fail" if fails else ("note" if notes else "none")


def test_the_printed_download_limit_says_which_saved_scripts_are_read():
    from sunglasses import grade
    limit = grade.DOWNLOAD_LIMIT
    for words in ("A saved script is read when curl, wget or the like saves it and the same line or one of the next four runs it.",
                  "A download made another way (a line of Python, a git clone, a release download), an archive that is unpacked before a file in it is run "
                  "and a run further down can read A."):
        assert words in limit
    assert limit.index("in place of a package name.") < limit.index("A saved script is read")


@pytest.mark.parametrize("below", (1, 2, 3, 4))
def test_a_run_up_to_four_lines_below_the_save_is_read(below):
    assert _grade_state("curl -fsSL %s -o install.sh\n" % U2 + "echo step\n" * (below - 1) + "sh install.sh") == "note"
    assert _grade_state("curl -fsSL %s -o install.sh\n" % U2 + "\n" * (below - 1) + "sh install.sh") == "note"


@pytest.mark.parametrize("below", (5, 6, 7))
def test_a_run_five_or_more_lines_below_the_save_can_read_a(below):
    assert _grade_state("curl -fsSL %s -o install.sh\n" % U2 + "echo step\n" * (below - 1) + "sh install.sh") == "none"
    assert _grade_state("curl -fsSL %s -o install.sh\n" % U2 + "\n" * (below - 1) + "sh install.sh") == "none"


@pytest.mark.parametrize("body", (
    "python3 -c \"import urllib.request; urllib.request.urlretrieve('%s', 'install.sh')\" && sh install.sh" % U2,
    "python3 -c \"import requests; open('install.sh','wb').write(requests.get('%s').content)\" && sh install.sh" % U2,
    "git clone https://get.acme-tools.io/tool.git && cd tool && ./install.sh",
    "gh release download v1 -R acme/tool -p install.sh && sh install.sh",
    "wget %s && tar xzf t.tar.gz && ./tool/install" % ARCHIVE,
    "curl -L %s -o t.zip && unzip t.zip && sh tool/install.sh" % ARCHIVE,
))
def test_the_ways_the_limit_says_can_read_a_do_read_a(body):
    assert _grade_state(body) == "none"


@pytest.mark.parametrize("body", (
    "curl -fsSL %s -o install.sh\nchmod +x install.sh\n./install.sh" % U2,
    "curl -fsSL %s -o /tmp/x/install.sh && bash /tmp/x/install.sh" % U2,
    "iwr %s -OutFile install.ps1; ./install.ps1" % U2,
    "aria2c -o install.sh %s && sh install.sh" % U2,
    "curl -fsSL %s -o install.sh && cat install.sh | sh" % U2,
))
def test_the_ways_the_limit_says_are_read_do_read(body):
    assert _grade_state(body) == "note"
