"""The help says the paid report is not on sale for as long as the build trusts no licence key, and stops saying it when one is put in."""
import subprocess
import sys
from pathlib import Path

from sunglasses import licence

ROOT = Path(__file__).resolve().parents[1]


def _help(*words):
    out = subprocess.run([sys.executable, "-m", "sunglasses", *words, "--help"], cwd=ROOT, capture_output=True, text=True, timeout=60, check=True)
    return " ".join(out.stdout.split())


def test_the_command_list_and_the_report_flag_say_what_the_key_list_says():
    open_for_sale = bool(licence.VENDOR_LICENCE_KEYS)
    listed = _help()
    flag = _help("grade")
    assert ("not on sale yet" in listed) is not open_for_sale
    assert ("The paid report is not on sale yet." in flag) is not open_for_sale
