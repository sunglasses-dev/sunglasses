"""The hosted scan on sunglasses.dev reads at most 100,000 bytes of a file. A README over that is not inspected there,
and a visitor who scans this repository on the page would see NOT INSPECTED for the page of the package itself."""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEMO_READ_CAP = 100_000
README_CAP = 96_000


def test_readme_is_under_the_size_the_hosted_demo_reads():
    size = len((ROOT / "README.md").read_bytes())
    assert size <= README_CAP, (
        f"README.md is {size:,} bytes. The hosted scan on sunglasses.dev reads at most {DEMO_READ_CAP:,} bytes of a file, "
        f"and this README is held to {README_CAP:,} so that it stays inside that read. Move a whole reference section "
        f"into docs/ and leave one link line."
    )


def test_the_moved_firewall_section_is_in_docs():
    text = (ROOT / "docs" / "firewall.md").read_text(encoding="utf-8")
    assert text.startswith("## The Firewall, from detector to control (v0.4)\n")
