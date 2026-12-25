"""Every command builds the whole parser, so the parser must not load the grade: a fault there, or a platform piece that is not there, would stop all of them."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CODE = """
import contextlib, io, sys
sys.path.insert(0, sys.argv[1])
sys.argv = ["sunglasses", "--help"]
from sunglasses.cli import main
with contextlib.redirect_stdout(io.StringIO()):
    try:
        main()
    except SystemExit:
        pass
print(" ".join(sorted(m for m in sys.modules if m in ("sunglasses.grade", "sunglasses.grade_inputs", "sunglasses.grade_provenance"))))
"""


def test_building_the_command_help_loads_no_grade_module():
    cp = subprocess.run([sys.executable, "-I", "-c", CODE, str(ROOT)], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    assert cp.returncode == 0, cp.stderr[-2000:]
    assert cp.stdout.strip() == ""
