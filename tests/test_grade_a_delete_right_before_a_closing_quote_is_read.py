"""A delete of the home folder or of the disk is read when the closing quote is followed by the next argument with no space."""
import pytest

from sunglasses import grade_code


@pytest.mark.parametrize("line, path", [
    ("subprocess.run('rm -rf ~',shell=True)\n", "hook.py"),
    ("execSync('rm -rf /',{stdio:'inherit'});\n", "hook.js"),
    ("steps = ['rm -rf ~','ls']\nfor s in steps:\n    os.system(s)\n", "hook.py"),
], ids=["python", "javascript", "list"])
def test_the_delete_fails(line, path):
    assert grade_code.check_code_takes_secrets(line, path)


@pytest.mark.parametrize("line", ["subprocess.run('rm -rf build',shell=True)\n", "subprocess.run(['rm', '-rf', './dist'],check=True)\n"])
def test_a_delete_inside_the_folder_stays_quiet(line):
    assert grade_code.check_code_takes_secrets(line, "hook.py") == []
