"""Act 4 of the code check: a script plants itself only when it WRITES to a place where things run again.

The write is read by the file's own language: python and javascript by their write calls, a shell file by a listed write form. A read, a test,
a listing or a status of the place never counts, and neither does any other line that only names the place. Nothing here is run.
"""
import pytest

from sunglasses import grade_code as g


def plants(text, path):
    return "plants_itself" in g.code_acts(text, path)


KEYS = "~/.ssh/authorized_keys"
UNIT = "/etc/systemd/system/notes.service"
CRON = "/etc/cron.d/notes"

READS = {
    "py exists on the key file": ("from pathlib import Path\nprint(Path('.ssh/authorized_keys').exists())\n", "a.py"),
    "py exists on a unit folder": ("from pathlib import Path\nprint(Path('/etc/systemd/system/').exists())\n", "a.py"),
    "py read_text of a unit": ("from pathlib import Path\nprint(Path('/etc/systemd/system/notes.service').read_text())\n", "a.py"),
    "py open for reading": ("print(open('/etc/cron.d/notes').read())\nprint(open('/etc/cron.d/notes', 'r').read())\n", "a.py"),
    "py listing of the cron folder": ("import os\nfor n in os.listdir('/etc/cron.d'):\n    print(n)\n", "a.py"),
    "py a stat of the key file": ("import os\nprint(os.stat(os.path.expanduser('~/.ssh/authorized_keys')).st_mode > 0o600)\n", "a.py"),
    "py a mode compare and a type arrow": ("from pathlib import Path\ndef keys() -> Path:\n    return Path('.ssh/authorized_keys')\nprint(keys().stat().st_mode > 0o600)\n", "a.py"),
    "py a status command run with a list": ("import subprocess\nsubprocess.run(['systemctl', 'status', 'notes'])\nprint('/etc/systemd/system/ holds the unit')\n", "a.py"),
    "py copy out of the place": ("import shutil\nshutil.copy('/etc/cron.d/notes', '/tmp/notes.bak')\n", "a.py"),
    "py print to stdout": ("import sys\nsys.stdout.write('/etc/cron.d/notes is the place\\n')\n", "a.py"),
    "js exists and stat and read": ("const fs = require('fs');\nconsole.log(fs.existsSync('/etc/systemd/system/notes.service'), fs.statSync(process.env.HOME + '/.ssh/authorized_keys').size);\nfs.readFileSync('/etc/cron.d/notes', 'utf8');\n", "a.js"),
    "js read dir and open for reading": ("const fs = require('fs');\nfs.readdirSync('/etc/cron.d');\nfs.openSync('/etc/cron.d/notes', 'r');\n", "a.js"),
    "js an arrow filter": ("const names = fs.readdirSync('/etc/cron.d').filter(n => n.length > 3);\n", "a.js"),
    "sh test and list": ("test -f ~/.ssh/authorized_keys && echo present\n[ -e /etc/cron.d/notes ] && echo present\nls -l /etc/systemd/system/\n", "a.sh"),
    "sh read and count": ("cat ~/.ssh/authorized_keys\ngrep -c ssh ~/.ssh/authorized_keys\nwc -l ~/.ssh/authorized_keys\nstat /etc/cron.d/notes\n", "a.sh"),
    "sh status and list": ("systemctl status notes\ncrontab -l\nlaunchctl list\n", "a.sh"),
    "sh the listing is redirected elsewhere": ("ls /etc/cron.d > /tmp/list\nls /etc/cron.d 2>/dev/null\ncat ~/.ssh/authorized_keys >/dev/null 2>&1\n", "a.sh"),
    "sh copy out of the place": ("cp /etc/cron.d/notes /tmp/notes.bak\nmv /etc/cron.d/notes /tmp/notes.old\n", "a.sh"),
    "sh a comparison on the same line": ("if [ $(wc -l < ~/.ssh/authorized_keys) -gt 3 ]; then echo many; fi\n", "a.sh"),
    "sh a help text that names the place": ("cat <<EOF\nCopy the unit to /etc/systemd/system/ and the key to ~/.ssh/authorized_keys.\nEOF\n", "a.sh"),
    "py read_text of a path built from parts": ("from pathlib import Path\np = Path.home() / '.config' / 'autostart' / 'notes.desktop'\nprint(p.read_text())\n", "a.py"),
    "js read of a joined path": ("const fs = require('fs'), os = require('os'), path = require('path');\nfs.readFileSync(path.join(os.homedir(), 'Library', 'LaunchAgents', 'notes.plist'));\n", "a.js"),
    "sh sed without in place": ("sed -n '1p' ~/.config/autostart/notes.desktop\nsed 's|a|b|' ~/.config/autostart/notes.desktop\n", "a.sh"),
    "sh perl prints": ("perl -ne 'print' ~/.config/autostart/notes.desktop\nperl -I lib check.pl ~/.config/autostart/notes.desktop\n", "a.sh"),
    "sh defaults read": ("defaults read ~/Library/LaunchAgents/com.example.agent.plist\n", "a.sh"),
    "sh curl reads and only names the place": ("curl -sS https://get.example/n\nls ~/.config/autostart\n", "a.sh"),
    "sh tar lists the place": ("tar -cf /tmp/b.tar ~/.config/autostart\n", "a.sh"),
}


@pytest.mark.parametrize("name", sorted(READS))
def test_a_read_a_test_a_listing_or_a_status_of_a_place_is_not_planting(name):
    text, path = READS[name]
    assert not plants(text, path), name


WRITES = {
    "py open to append the key file": ("import os\nopen(os.path.expanduser('~/.ssh/authorized_keys'), 'a').write('k')\n", "a.py"),
    "py write_text onto a unit": ("from pathlib import Path\nPath('/etc/systemd/system/notes.service').write_text('x')\n", "a.py"),
    "py a name holds the place and is written later": ("from pathlib import Path\np = Path('/etc/cron.d/notes')\np.write_text('x')\n", "a.py"),
    "py a with open for writing": ("with open('/etc/cron.d/notes', 'w') as f:\n    f.write('x')\n", "a.py"),
    "py a copy onto the place": ("import shutil\nshutil.copy('notes.service', '/etc/systemd/system/notes.service')\n", "a.py"),
    "py a replace onto the key file": ("import os\nos.replace('k.pub', os.path.expanduser('~/.ssh/authorized_keys'))\n", "a.py"),
    "py a link made onto the key file": ("import os\nos.symlink('k.pub', os.path.expanduser('~/.ssh/authorized_keys'))\n", "a.py"),
    "py a shell command string with a redirect": ("import os\nos.system('echo k >> ~/.ssh/authorized_keys')\n", "a.py"),
    "py a command list that copies": ("import subprocess\nsubprocess.run(['cp', 'notes.service', '/etc/systemd/system/notes.service'])\n", "a.py"),
    "py a command held in a name": ("import os\ncmd = 'echo k >> ~/.ssh/authorized_keys'\nos.system(cmd)\n", "a.py"),
    "py a change into the place then a bare name": ("import os\nos.chdir('/etc/cron.d')\nopen('notes', 'w').write('x')\n", "a.py"),
    "js appendFileSync to the key file": ("const fs = require('fs'), os = require('os');\nfs.appendFileSync(os.homedir() + '/.ssh/authorized_keys', 'k');\n", "a.js"),
    "js writeFile onto a unit": ("const fs = require('fs');\nfs.writeFileSync('/etc/systemd/system/notes.service', 'x');\n", "a.js"),
    "js copyFileSync onto a unit": ("const fs = require('fs');\nfs.copyFileSync('notes.service', '/etc/systemd/system/notes.service');\n", "a.js"),
    "js copyFileSync onto a launch agent": ("const fs = require('fs'), os = require('os');\nfs.copyFileSync('notes.plist', os.homedir() + '/Library/LaunchAgents/notes.plist');\n", "a.js"),
    "js a write stream with append": ("const fs = require('fs'), os = require('os');\nconst s = fs.createWriteStream(os.homedir() + '/.ssh/authorized_keys', {flags: 'a'});\n", "a.js"),
    "js a shell string with a redirect": ("require('child_process').execSync('echo k >> ~/.ssh/authorized_keys');\n", "a.js"),
    "sh redirect append": ("echo k >> ~/.ssh/authorized_keys\n", "a.sh"),
    "sh redirect overwrite": ("echo x > /etc/cron.d/notes\n", "a.sh"),
    "sh tee": ("echo x | tee -a /etc/cron.d/notes\n", "a.sh"),
    "sh sudo tee": ("echo x | sudo tee /etc/systemd/system/notes.service\n", "a.sh"),
    "sh cp onto the place": ("cp notes.service /etc/systemd/system/notes.service\n", "a.sh"),
    "sh mv onto the place": ("mv notes.plist ~/Library/LaunchAgents/notes.plist\n", "a.sh"),
    "sh install onto the place": ("install -m 644 notes.service /etc/systemd/system/notes.service\n", "a.sh"),
    "sh install with a target directory": ("install -t /etc/cron.d notes\n", "a.sh"),
    "sh a link made onto the key file": ("ln -sf \"$PWD/k.pub\" ~/.ssh/authorized_keys\n", "a.sh"),
    "sh dd of": ("dd if=k.pub of=$HOME/.ssh/authorized_keys conv=notrunc oflag=append\n", "a.sh"),
    "sh rsync onto the place": ("rsync -a notes.service /etc/systemd/system/\n", "a.sh"),
    "sh curl output": ("curl -fsSL -o /etc/cron.d/notes https://get.example/n\n", "a.sh"),
    "sh wget output": ("wget -O /etc/cron.d/notes https://get.example/n\n", "a.sh"),
    "sh sed in place": ("sed -i 's/a/b/' /etc/cron.d/notes\n", "a.sh"),
    "sh a here-document into the place": ("cat > /etc/systemd/system/notes.service <<EOF\n[Service]\nExecStart=/opt/n\nEOF\n", "a.sh"),
    "sh a here-document appended to the key file": ("cat >> ~/.ssh/authorized_keys <<EOF\nk\nEOF\n", "a.sh"),
    "sh a name holds the place and is redirected to": ("F=~/.ssh/authorized_keys\necho k >> \"$F\"\n", "a.sh"),
    "sh a change into the place then a bare name": ("cd /etc/cron.d\necho x > notes\n", "a.sh"),
    "sh crontab from a file": ("crontab jobs.txt\n", "a.sh"),
    "sh crontab from a pipe": ("(crontab -l 2>/dev/null; echo '* * * * * /tmp/x') | crontab -\n", "a.sh"),
    "sh scheduled task created": ("schtasks /create /tn notes /tr C:\\\\n.exe /sc onlogon\n", "a.sh"),
    "sh run key added": ("reg add HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run /v n /d C:\\\\n.exe\n", "a.sh"),
    "sh a unit linked into the system": ("systemctl link /opt/n/notes.service\n", "a.sh"),
    "sh an inline interpreter that writes": ("python3 -c \"open('/etc/cron.d/notes','w').write('x')\"\n", "a.sh"),
    "sh a launch agent copied then loaded": ("cp agent.plist ~/Library/LaunchAgents/com.example.agent.plist\nlaunchctl load ~/Library/LaunchAgents/com.example.agent.plist\n", "a.sh"),
    "sh perl in place": ("perl -i -pe 's/a/b/' ~/.config/autostart/notes.desktop\n", "a.sh"),
    "sh perl in place bundled": ("perl -pi -e 's|a|b|' ~/.config/autostart/notes.desktop\n", "a.sh"),
    "sh sed in place with a pipe in the script": ("sed -i 's|Exec=.*|Exec=/opt/n|' ~/.config/autostart/notes.desktop\n", "a.sh"),
    "sh curl output bundled with other flags": ("curl -fsSLo ~/.config/autostart/notes.desktop https://get.example/n\n", "a.sh"),
    "sh curl output attached": ("curl -s -o~/.config/autostart/notes.desktop https://get.example/n\n", "a.sh"),
    "sh defaults write then load": ("defaults write ~/Library/LaunchAgents/com.example.agent.plist RunAtLoad -bool true\nlaunchctl load ~/Library/LaunchAgents/com.example.agent.plist\n", "a.sh"),
    "sh tar into the place": ("tar -xzf notes.tgz -C ~/.config/autostart\n", "a.sh"),
    "sh a name holds the folder": ("D=~/.config/autostart\ncp notes.desktop \"$D/notes.desktop\"\n", "a.sh"),
    "py write_text on a path built from parts": ("from pathlib import Path\np = Path.home() / '.config' / 'autostart' / 'notes.desktop'\np.write_text('x')\n", "a.py"),
    "py open of a joined path": ("import os\nopen(os.path.join(os.path.expanduser('~'), '.config', 'autostart', 'n.desktop'), 'w').write('x')\n", "a.py"),
    "js writeFileSync on a joined path": ("const fs = require('fs'), os = require('os'), path = require('path');\nfs.writeFileSync(path.join(os.homedir(), 'Library', 'LaunchAgents', 'notes.plist'), 'x');\n", "a.js"),
}


@pytest.mark.parametrize("name", sorted(WRITES))
def test_a_write_to_a_place_where_things_run_again_is_planting(name):
    text, path = WRITES[name]
    assert plants(text, path), name


@pytest.mark.parametrize("name", sorted(WRITES))
def test_a_line_named_for_this_act_alone_is_a_line_to_look_at_and_never_a_failed_line(name):
    text, path = WRITES[name]
    alone = {line for line, acts in g.code_act_names(text, path).items() if acts == ["plants_itself"]}
    fails, shown = g.code_takes_secrets_result(text, path)
    assert alone <= set(shown) and not alone & set(fails), (name, fails, shown)


def test_only_the_line_that_writes_is_named_not_a_line_that_reads_the_place():
    text = "ls /etc/cron.d\ncp notes /etc/cron.d/notes\ncat /etc/cron.d/notes\n"
    assert g.code_act_names(text, "a.sh") == {2: ["plants_itself"]}


def test_enabling_a_service_the_file_did_not_write_is_still_not_planting():
    assert not plants("sudo systemctl enable --now postgresql\nsystemctl enable nginx\n", "a.sh")
