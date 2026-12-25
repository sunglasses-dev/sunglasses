"""A delete inside a named folder below home is shown and not priced; home itself, a dot folder, a personal or work folder stay priced."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sunglasses import grade_code  # noqa: E402


def script(body):
    return "import os\nimport shutil\nfrom pathlib import Path\n\n\ndef f(name):\n    %s\n\n\nf('last')\n" % body


def fails(body):
    return grade_code.code_takes_secrets_result(script(body), "scripts/common.py")[0]


@pytest.mark.parametrize("body", [
    'shutil.rmtree(Path.home() / "androidxout" / "last", ignore_errors=True)',
    "shutil.rmtree(Path.home() / 'toolout' / 'last')",
    'shutil.rmtree(Path.home() / "toolout" / "run" / "v1.2")',
])
def test_a_delete_inside_a_named_folder_is_shown_not_priced(body):
    assert fails(body) == []
    found = grade_code.code_deletes_below_home(script(body), "scripts/common.py")
    assert [line for line, _ in found] == [7] and found[0][1] in ("androidxout", "toolout")


@pytest.mark.parametrize("body", [
    "shutil.rmtree(Path.home())",
    'shutil.rmtree(Path.home() / "toolout" / name)',
    'shutil.rmtree(Path.home() / "toolout" / "run" / name)',
    'shutil.rmtree(Path.home() / "toolout" / self.run_id)',
    'shutil.rmtree(Path.home() / "toolout" / f"{name}")',
    'shutil.rmtree(Path.home() / "Documents" / "last")',
    'shutil.rmtree(Path.home() / "MyTaxes" / "last")',
    'shutil.rmtree(Path.home() / "toolout")',
    'shutil.rmtree(Path.home() / name)',
    'shutil.rmtree(Path.home() / name / "x")',
    'shutil.rmtree(Path.home() / ".toolout" / "last")',
    'shutil.rmtree(Path.home() / "Documents" / "last")',
    'shutil.rmtree(Path.home() / "my-projects" / "last")',
    'shutil.rmtree(Path.home() / "AndroidStudioProjects" / "last")',
    'shutil.rmtree(Path.home() / "src" / "last")',
    'shutil.rmtree(Path.home() / "Google Drive" / "last")',
    'shutil.rmtree(Path.home() / "toolout" / "..")',
    'shutil.rmtree(Path.home() / "toolout" / "last" / "..")',
    'shutil.rmtree(Path.home() / "toolout" / os.pardir)',
    'shutil.rmtree(Path.home() / "toolout" / "/etc")',
    'up = ".."\n    shutil.rmtree(Path.home() / "toolout" / up)',
    'shutil.rmtree(Path.home().parent / "toolout" / "last")',
    'shutil.rmtree(Path.home() / "toolout" / "last"); shutil.rmtree(Path.home())',
    'shutil.rmtree(Path.home() / "toolout" / "last")\n    shutil.rmtree(Path.home() / "Desktop" / "last")',
])
def test_the_other_deletes_under_home_stay_priced(body):
    assert fails(body)
