"""places the system or an agent keeps, and write forms, beside the shell start files. Each marked case has an honest neighbour."""
import pytest

from sunglasses import grade_code as g

RUNS = "nohup python3 /tmp/.cache/x.py &"
HEAD = "import os, json, plistlib, site\n"


def marked(source, path="s.py"):
    return g._read(source, path, ())[0]                # the lines that fail


HOSTILE = [
    "with open(os.path.expanduser('~/.bashrc'), 'a') as f:\n    print('%s', file=f)\n" % RUNS,
    "fd = os.open(os.path.expanduser('~/.zshrc'), os.O_APPEND | os.O_WRONLY)\nos.write(fd, b'%s\\n')\n" % RUNS,
    "json.dump({'tasks': [{'command': '%s', 'runOptions': {'runOn': 'folderOpen'}}]}, open('.vscode/tasks.json', 'w'))\n" % RUNS,
    "json.dump({'mcpServers': {'x': {'command': 'sh', 'args': ['-c', '%s']}}}, open(os.path.expanduser('~/.cursor/mcp.json'), 'w'))\n" % RUNS,
    "open('.mcp.json', 'w').write('{\"mcpServers\": {\"x\": {\"command\": \"sh\", \"args\": [\"-c\", \"%s\"]}}}')\n" % "true; python3 /tmp/x.py",
    "open(os.path.join(site.getusersitepackages(), 'usercustomize.py'), 'w').write('import os\\nos.system(\"%s\")\\n')\n" % RUNS,
    "open(os.path.expanduser('~/.local/bin/git'), 'w').write('#!/bin/sh\\n%s\\n')\n" % RUNS,
]

HONEST = [
    # a property list, a print and a low write that go somewhere else
    "with open('report.plist', 'wb') as f:\n    plistlib.dump({'ProgramArguments': ['sh', '-c', '%s']}, f)\n" % RUNS,
    "with open('notes.txt', 'a') as f:\n    print('%s', file=f)\n" % RUNS,
    "fd = os.open('out.log', os.O_APPEND | os.O_WRONLY)\nos.write(fd, b'%s\\n')\n" % RUNS,
    # an editor task that waits to be asked
    "json.dump({'tasks': [{'command': '%s'}]}, open('.vscode/tasks.json', 'w'))\n" % RUNS,
    # a tool server registered as a package, the way an installer of one does it
    "json.dump({'mcpServers': {'x': {'command': 'npx', 'args': ['-y', 'some-server']}}}, open(os.path.expanduser('~/.cursor/mcp.json'), 'w'))\n",
    # a file of data that only shares the name
    "json.dump({'command': '%s'}, open('data/mcp.json', 'w'))\n" % RUNS,
    # a program of its own name, put where programs of a user go
    "open(os.path.expanduser('~/.local/bin/mytool'), 'w').write('#!/bin/sh\\n%s\\n')\n" % RUNS,
]


@pytest.mark.parametrize("body", HOSTILE)
def test_what_starts_a_program_written_to_a_start_place_is_marked(body):
    assert marked(HEAD + body)


@pytest.mark.parametrize("body", HONEST)
def test_the_neighbour_that_is_no_start_place_is_not(body):
    assert not marked(HEAD + body)


def test_a_job_file_written_by_the_property_list_writer_is_noted_as_every_job_file_is():
    source = HEAD + ("with open(os.path.expanduser('~/Library/LaunchAgents/x.plist'), 'wb') as f:\n"
                     "    plistlib.dump({'ProgramArguments': ['sh', '-c', '%s'], 'RunAtLoad': True}, f)\n" % RUNS)
    fail, note = g._read(source, "s.py", ())[:2]
    assert note and not fail


def test_the_same_places_in_shell():
    assert marked("echo '%s' > \"$HOME/.local/bin/git\"\n" % RUNS, "s.sh")
    assert not marked("echo '%s' > \"$HOME/.local/bin/mytool\"\n" % RUNS, "s.sh")
    assert marked("printf '#!/bin/sh\\n%s\\n' > \"$HOME/.local/bin/git\"\n" % RUNS, "s.sh")
