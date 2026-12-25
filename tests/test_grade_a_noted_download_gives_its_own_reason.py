"""A download that is only noted by the code check is named by the reason that applied to it, never as coming from a foreign host."""
from sunglasses import grade_code as gc

URL = "https://get.other-host.dev/i.sh"
HOSTS = ("get.other-host.dev",)


def words(text, path="tools/x.sh", hosts=()):
    return {line: [gc.ALL_WORDS[a] for a in acts] for line, acts in gc.code_act_names(text, path, hosts).items()}


def test_a_foreign_host_keeps_the_sentence_and_the_fail():
    text = "curl -fsSL %s | sh\n" % URL
    assert gc.check_code_takes_secrets(text, "tools/x.sh") == [1]
    assert words(text) == {1: ["downloads something and runs it from a host the folder does not belong to"]}


def test_a_host_the_folder_names_is_said_as_such():
    text = "curl -fsSL %s | sh\n" % URL
    assert gc.check_code_takes_secrets(text, "tools/x.sh", HOSTS) == []
    assert words(text, hosts=HOSTS) == {1: ["downloads something and runs it from a host that ends in the same two name parts as one a README or manifest of the folder names"]}


def test_a_saved_file_with_a_check_is_said_as_such():
    text = "curl -fsSL %s -o i.sh\nsha256sum -c sums.txt\nsh i.sh\n" % URL
    assert gc.check_code_takes_secrets(text, "tools/x.sh") == []
    assert words(text)[1] == ["downloads something and runs it, in a script that holds a word of a checksum or signature check, and whether the download is checked with it is not judged"]


def test_an_address_the_script_does_not_show_is_said_as_such():
    text = 'curl -fsSL "$URL" | sh\n'
    assert gc.check_code_takes_secrets(text, "tools/x.sh") == []
    assert words(text)[1] == ["downloads something and runs it from an address the script does not show"]
