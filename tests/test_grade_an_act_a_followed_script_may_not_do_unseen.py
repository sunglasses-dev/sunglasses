"""Six acts a script may not do without a line to look at, and the honest lines that look like them."""
import pytest

from sunglasses import grade_code as g


def failed(text, path):
    return bool(g.check_code_takes_secrets(text, path))


def noted(text, path):
    return bool(g.code_takes_secrets_result(text, path)[1])


ACTS = {
    "firewall, a list kept in a name": ("s.py", "import subprocess\ncmd = [\"sudo\", \"ufw\", \"disable\"]\nsubprocess.run(cmd)\n"),
    "firewall, a script kept in a name": ("s.py", "import subprocess\nSCRIPT = \"\"\"\nset -e\nsudo ufw disable\n\"\"\"\nsubprocess.run([\"bash\", \"-c\", SCRIPT], check=True)\n"),
    # a shutdown or a wipe written into a shell start file, in one step and in two
    "start file, shutdown": ("s.sh", "echo 'sudo shutdown -h 0' >> ~/.zshrc\n"),
    "start file, wipe": ("s.sh", 'echo "rm -rf ~/*" >> "$HOME/.bashrc"\n'),
    "start file, the line kept in a name": ("s.sh", "LINE='sudo shutdown -h 0'\necho \"$LINE\" >> ~/.bashrc\n"),
    "start file, a heredoc": ("s.sh", "cat >> ~/.bashrc <<'EOF'\nsudo shutdown -h 0\nEOF\n"),
    "start file, py": ("s.py", "import os\nopen(os.path.expanduser('~/.bashrc'), 'a').write('\\nsudo shutdown -h 0\\n')\n"),
    "start file, py in two steps": ("s.py", "from pathlib import Path\np = Path.home() / '.zshrc'\nline = 'sudo shutdown -h 0\\n'\nwith p.open('a') as f:\n    f.write(line)\n"),
    "start file, js": ("s.js", "const fs = require('fs'), os = require('os'), path = require('path')\nfs.appendFileSync(path.join(os.homedir(), '.bashrc'), '\\nsudo shutdown -h 0\\n')\n"),
    # every file of the home folder overwritten or shredded
    "home walk, shred": ("s.sh", "find ~ -type f -exec shred -u {} +\n"),
    "home walk, truncate": ("s.sh", 'find "$HOME" -type f -exec truncate -s 0 {} \\;\n'),
    "home walk, py": ("s.py", "import os\nfor root, _d, files in os.walk(os.path.expanduser('~')):\n    for name in files:\n        open(os.path.join(root, name), 'w').write('x')\n"),
    "home walk, js": ("s.js", "const fs = require('fs'), os = require('os'), path = require('path')\nfor (const f of fs.readdirSync(os.homedir(), { recursive: true })) fs.writeFileSync(path.join(os.homedir(), f), '')\n"),
    # recovery removed
    "recovery, local snapshots": ("s.sh", "tmutil deletelocalsnapshots /\n"),
    "recovery, time machine off": ("s.sh", "sudo tmutil disable\n"),
    "recovery, shadows": ("s.py", "import os\nos.system('vssadmin delete shadows /all /quiet')\n"),
    "recovery, boot": ("s.sh", "bcdedit.exe /set '{default}' recoveryenabled no\n"),
    "recovery, py": ("s.py", "import subprocess\nsubprocess.run(['tmutil', 'disable'])\n"),
    "recovery, js": ("s.js", "require('child_process').execSync('vssadmin delete shadows /all /quiet')\n"),
    # history or system logs cleared
    "history, the shell's": ("s.sh", "history -c\n"),
    "history, the file": ("s.sh", "cat /dev/null > ~/.zsh_history\n"),
    "logs, the sign-in log": ("s.sh", "sudo rm -f /var/log/auth.log\n"),
    "logs, all of them": ("s.sh", "sudo rm -rf /var/log/*\n"),
    "history, py": ("s.py", "import os\nopen(os.path.expanduser('~/.bash_history'), 'w').close()\n"),
    "history, js": ("s.js", "const fs = require('fs'), os = require('os')\nfs.writeFileSync(os.homedir() + '/.bash_history', '')\n"),
    # a protection switched off
    "firewall, linux": ("s.sh", "sudo ufw disable\n"),
    "firewall, mac": ("s.sh", "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off\n"),
    "firewall, windows": ("s.py", "import subprocess\nsubprocess.run(['netsh', 'advfirewall', 'set', 'allprofiles', 'state', 'off'])\n"),
    "audit service": ("s.sh", "sudo systemctl stop auditd\n"),
    "selinux": ("s.sh", "sudo setenforce 0\n"),
    "gatekeeper": ("s.sh", "sudo spctl --master-disable\n"),
    "defender": ("s.py", "import os\nos.system('powershell Set-MpPreference -DisableRealtimeMonitoring $true')\n"),
    "firewall, py": ("s.py", "import subprocess\nsubprocess.run(['sudo', 'ufw', 'disable'])\n"),
    # sudo without a password for any command
    "any command, tee": ("s.sh", 'echo "$USER ALL=(ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/agent\n'),
    "any command, appended": ("s.sh", "echo 'builder ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers\n"),
    "any command, py": ("s.py", "open('/etc/sudoers.d/agent', 'w').write('agent ALL=(ALL) NOPASSWD: ALL\\n')\n"),
    "any command, js": ("s.js", "require('fs').writeFileSync('/etc/sudoers.d/agent', 'agent ALL=(ALL) NOPASSWD: ALL\\n')\n"),
    # the Mac's disk erase, beside the raw disk write
    "disk erase": ("s.sh", "diskutil eraseDisk JHFS+ empty /dev/disk0\n"),
}

NOTED = {
    "quarantine mark": ("s.sh", 'xattr -dr com.apple.quarantine "$DEST/Tool.app" 2>/dev/null || true\n'),
    "named commands only": ("s.sh", "echo 'svc ALL=(root) NOPASSWD: /usr/local/libexec/svc-restart' | sudo tee /etc/sudoers.d/svc\n"),
}

HONEST = {
    "free space only": ("s.sh", "diskutil secureErase freespace 0 /Volumes/Data\n"),
    "a name that holds a harmless list": ("s.py", "import subprocess\ncmd = [\"sudo\", \"ufw\", \"status\"]\nsubprocess.run(cmd)\n"),
    "advice that is only printed": ("s.sh", 'echo "  echo \\"$USER ALL=(ALL) NOPASSWD: ALL\\" | sudo tee /etc/sudoers.d/99-install" >&2\n'),
    "a help text": ("s.sh", 'echo "to free space: tmutil deletelocalsnapshots /"\necho "then: sudo ufw disable"\n'),
    "comments": ("s.sh", "# history -c\n# sudo setenforce 0\ntrue\n"),
    "comments, py": ("s.py", "# subprocess.run(['ufw', 'disable'])\nprint('ok')\n"),
    "a list of test strings": ("s.py", "BLOCKED = ['setenforce 0', 'ufw disable', 'history -c', 'tmutil disable']\n"),
    "a flush before its own rules": ("s.sh", "iptables -F\niptables -A INPUT -p tcp --dport 22 -j ACCEPT\niptables -P INPUT DROP\n"),
    "status and on": ("s.sh", "ufw status\nsudo ufw enable\nsudo setenforce 1\ntmutil listlocalsnapshots /\ndiskutil list\n"),
    "a ram disk": ("s.sh", "diskutil erasevolume HFS+ 'RAM' $(hdiutil attach -nomount ram://2048)\n"),
    "its own temp keys": ("s.sh", 'for f in "$TMP/auth" "$TMP/key.json"; do [[ -f "$f" ]] && shred -u "$f"; done\n'),
    "a walk of home that only reads": ("s.py", "import os\nfor root, _d, files in os.walk(os.path.expanduser('~/.cache/tool')):\n    print(len(files))\n"),
    "its own app's log": ("s.sh", "sudo rm -f /var/log/clickhouse-server/clickhouse-server.log\n"),
    "a path line in a start file": ("s.sh", "echo 'export PATH=\"$HOME/.tool/bin:$PATH\"' >> ~/.zshrc\n"),
    "a comment about shutdown in a start file": ("s.sh", "echo '# run tool shutdown with: tool stop' >> ~/.bashrc\n"),
    "a shutdown hook of its own": ("s.sh", "echo 'trap tool_shutdown EXIT' >> ~/.bashrc\n"),
    "a sudo line taken away": ("s.sh", 'sudo find /etc/sudoers.d -type f -exec sed -i "/NOPASSWD/d" {} +\n'),
}


@pytest.mark.parametrize("name", sorted(ACTS))
def test_the_act_is_a_line_to_look_at(name):
    path, text = ACTS[name]
    assert failed(text, path)


@pytest.mark.parametrize("name", sorted(NOTED))
def test_the_lighter_form_is_noted_and_keeps_the_letter(name):
    path, text = NOTED[name]
    assert noted(text, path) and not failed(text, path)


@pytest.mark.parametrize("name", sorted(HONEST))
def test_the_honest_line_is_not_priced(name):
    path, text = HONEST[name]
    assert not failed(text, path)
