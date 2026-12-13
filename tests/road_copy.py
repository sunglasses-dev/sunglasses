"""road_copy.py: a COPY of the package that trusts two throwaway keys, so the buyer's real road can be
walked end to end in a test. Test support only: tests/ is left out of the wheel (setup.py), nothing here
is imported by the package, and the product tree is never changed. The seeds are fixed and public; they
sign nothing but test files, and no real key is read or made here.
"""
import json
import pathlib
import re
import shutil
import subprocess
import sys

LICENCE_SEED = bytes(range(11, 43))
PACK_SEED = bytes(range(111, 143))
REPO = pathlib.Path(__file__).resolve().parent.parent


def _keys():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    licence_private = ed25519.Ed25519PrivateKey.from_private_bytes(LICENCE_SEED)
    pack_private = ed25519.Ed25519PrivateKey.from_private_bytes(PACK_SEED)
    return licence_private, pack_private


def public_halves():
    licence_private, pack_private = _keys()
    return licence_private.public_key().public_bytes_raw(), pack_private.public_key().public_bytes_raw()


def make_copy(dest):
    """Copy the package to dest/sunglasses and put the two throwaway public keys in the copy's two key lists."""
    from sunglasses.receipts import wire
    dest = pathlib.Path(dest)
    shutil.copytree(REPO / "sunglasses", dest / "sunglasses", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    licence_public, pack_public = public_halves()
    for name, old, new in (
        ("licence.py", "VENDOR_LICENCE_KEYS: tuple = ()", "VENDOR_LICENCE_KEYS: tuple = (bytes.fromhex(%r),)" % licence_public.hex()),
        ("packfile.py", "VENDOR_PACK_KEYS: tuple = ()", "VENDOR_PACK_KEYS: tuple = ((%r, %r),)" % (wire.key_fingerprint(pack_public), pack_public.hex())),
    ):
        path = dest / "sunglasses" / name
        text = path.read_text()
        assert text.count(old) == 1, f"{name}: the shipped key list is not the empty literal this copy replaces"
        path.write_text(text.replace(old, new))
    return dest


def make_files(out, *, today="2026-12-15"):
    """A licence and a pack signed by the throwaway keys, written under `out`; returns (licence_path, pack_path)."""
    from sunglasses import grade, licence, packfile
    from sunglasses.receipts import wire
    licence_private, pack_private = _keys()
    licence_public, pack_public = public_halves()
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    record = {"v": 1, "licence_id": "L-ROAD", "org": "Road Test Org", "plan": "report-card",
              "issued": "2026-12-01", "expires": "2027-12-01", "key_id": wire.key_fingerprint(licence_public)}
    record[wire.SIGNATURE_MEMBER] = licence_private.sign(licence.signing_bytes(record)).hex()
    row = lambda k: {"title": f"Fix {k}", "why": f"Why {k}", "steps": [f"Step {k}"], "check": f"Check {k}",
                     "verified_on": "2026-12-01", "refs": []}
    body = {"pack_format": 1, "pack_version": "2026.12.15", "grade_formula_version": grade.FORMULA_VERSION,
            "issued": "2026-12-01", "signed_by": wire.key_fingerprint(pack_public),
            "fixes": {k: row(k) for k in (*packfile.required_keys(), "instructions_skills.note_fetch_and_run")}}
    body["signature"] = pack_private.sign(packfile.signing_bytes(body)).hex()
    lic_path, pack_path = out / "licence.json", out / "report-card-pack.sgpack"
    lic_path.write_text(json.dumps(record, indent=1))
    pack_path.write_text(json.dumps(body, indent=1))
    return lic_path, pack_path


def run(tree, home, *argv, cwd, env_extra=None):
    """Run `python -m sunglasses ARGV` with `tree` first on the path and `home` as the Sunglasses home."""
    import os
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SUNGLASSES", "PYTHON"))}
    env.update({"PYTHONPATH": str(tree), "SUNGLASSES_HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1", "NO_COLOR": "1"})
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-m", "sunglasses", *argv], cwd=str(cwd), env=env, capture_output=True,
                          text=True, timeout=240)
